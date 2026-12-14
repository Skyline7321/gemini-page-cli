"""First-run experience & multi-instance isolation regression tests for gemini-page-gateway."""
from __future__ import annotations

import json
from pathlib import Path
import threading
import time
import urllib.request

import pytest
import uvicorn

import gateway.addon_ops as addon_ops
from gateway.addon_ops import run_gateway_perms, run_gateway_start, run_gateway_status
from gateway.config import GatewayConfig, RESERVED_AUTO_ALLOC_PORTS, compute_instance_id
from gateway.persistence import (
    EntryConfig,
    ServiceConfig,
    default_workspace_dir,
    ensure_instance_service_ready,
    load_permissions,
    load_service_config,
    permissions_path,
    save_entry_config,
    save_permissions,
    save_service_config,
)
from gateway.server import create_gateway_runtime


def _create_clean_portable_bundle(bundle_dir: Path) -> tuple[Path, Path]:
    """Create a clean portable bundle layout matching packaging/build_exe.py."""
    (bundle_dir / "workspace").mkdir(parents=True, exist_ok=True)
    (bundle_dir / "chrome-profile").mkdir(parents=True, exist_ok=True)
    gw_home = bundle_dir / "data" / "gateway"
    cli_home = bundle_dir / "data" / "page-cli"
    gw_home.mkdir(parents=True, exist_ok=True)
    cli_home.mkdir(parents=True, exist_ok=True)
    (gw_home / "service.json").write_text(
        json.dumps(
            {
                "schema": "gemini-gateway/service/v1",
                "workspace_root": "./workspace",
                "port": None,
                "browser_cdp_port": None,
                "browser_expected_profile": "./chrome-profile",
                "searxng_url": None,
                "browser_allowed_domains": [],
                "web_fetch_allowed_domains": [],
                "orca": {
                    "cli_path": None,
                    "appdata": None,
                    "worktree": None,
                    "from_handle": None,
                    "dispatch_timeout_s": 60,
                },
                "updated_at": None,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (cli_home / "config.json").write_text(
        json.dumps(
            {
                "default_profile": "default",
                "profiles": {
                    "default": {
                        "chrome": {
                            "cdp_port": None,
                            "user_data_dir": "./chrome-profile",
                            "window_mode": "offscreen",
                        },
                        "gateway": {
                            "health_url": None,
                            "base_url": None,
                        },
                    }
                },
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return gw_home, cli_home


def _start_live_gateway(gw_home: Path, ws: Path, port: int, *, read_only: bool = True):
    cfg = GatewayConfig(
        home_dir=gw_home,
        port=port,
        workspace_root=ws,
        read_only=read_only,
        enforce_owner_only_acl=False,
        persisted_mode=("readonly" if read_only else "standard"),
        perms_source="persisted",
        perms_path=str(permissions_path(gw_home)),
    )
    rt = create_gateway_runtime(cfg)
    server = uvicorn.Server(uvicorn.Config(rt.app, host="127.0.0.1", port=port, log_level="critical", access_log=False))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with opener.open(f"http://127.0.0.1:{port}/health", timeout=0.5) as resp:
                if resp.status == 200:
                    break
        except Exception:
            time.sleep(0.05)
    return cfg, rt, server, th


def test_relative_paths_resolve_against_app_dir_regardless_of_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = tmp_path / "bundle-a"
    other_cwd = tmp_path / "unrelated-cwd"
    other_cwd.mkdir()
    gw_home, _cli_home = _create_clean_portable_bundle(bundle)

    monkeypatch.chdir(other_cwd)
    svc = load_service_config(gw_home, env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle)})
    assert svc.workspace_root == str((bundle / "workspace").resolve())
    assert svc.browser_expected_profile == str((bundle / "chrome-profile").resolve())
    assert svc.port_configured is False
    assert svc.cdp_port_configured is False

    # Auto-allocating ports preserves relative paths on disk (never freezes absolute path into service.json)
    ready = ensure_instance_service_ready(
        gw_home,
        env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle)},
        enforce_acl=False,
    )
    assert ready.port_configured is True
    assert ready.cdp_port_configured is True
    assert ready.port not in RESERVED_AUTO_ALLOC_PORTS
    assert ready.browser_cdp_port not in RESERVED_AUTO_ALLOC_PORTS
    assert ready.port != ready.browser_cdp_port
    raw_disk = json.loads((gw_home / "service.json").read_text(encoding="utf-8"))
    assert raw_disk["workspace_root"] == "./workspace"
    assert raw_disk["browser_expected_profile"] == "./chrome-profile"
    assert raw_disk["port"] == ready.port
    assert raw_disk["browser_cdp_port"] == ready.browser_cdp_port


def test_copied_bundles_a_and_b_isolated_ports_identity_permissions_and_lifecycle(tmp_path: Path) -> None:
    bundle_a = tmp_path / "gemini-copy-a"
    bundle_b = tmp_path / "gemini-copy-b"
    gw_a, cli_a = _create_clean_portable_bundle(bundle_a)
    gw_b, cli_b = _create_clean_portable_bundle(bundle_b)

    svc_a = ensure_instance_service_ready(gw_a, cli_home=cli_a, enforce_acl=False)
    svc_b = ensure_instance_service_ready(gw_b, cli_home=cli_b, enforce_acl=False)

    # Distinct ports & never reserved 8787/8790/9322
    assert svc_a.port != svc_b.port
    assert svc_a.browser_cdp_port != svc_b.browser_cdp_port
    assert {svc_a.port, svc_a.browser_cdp_port, svc_b.port, svc_b.browser_cdp_port}.isdisjoint(RESERVED_AUTO_ALLOC_PORTS)
    assert svc_a.workspace_root == str((bundle_a / "workspace").resolve())
    assert svc_b.workspace_root == str((bundle_b / "workspace").resolve())
    assert svc_a.browser_expected_profile == str((bundle_a / "chrome-profile").resolve())
    assert svc_b.browser_expected_profile == str((bundle_b / "chrome-profile").resolve())
    assert compute_instance_id(gw_a) != compute_instance_id(gw_b)

    # Mutating A's permissions does NOT affect B
    res_pa, rc_pa = run_gateway_perms(gw_a, mode="standard", enforce_acl=False, fetch_live_fn=lambda *a, **k: (False, None, None))
    assert rc_pa == 0 and res_pa["effective_after"] == "standard"
    assert load_permissions(gw_a).mode == "standard"
    assert load_permissions(gw_b).mode == "readonly"

    # Run both live gateways concurrently and verify identity isolation + A stop does not break B
    cfg_a, rt_a, srv_a, th_a = _start_live_gateway(gw_a, bundle_a / "workspace", svc_a.port, read_only=False)
    cfg_b, rt_b, srv_b, th_b = _start_live_gateway(gw_b, bundle_b / "workspace", svc_b.port, read_only=True)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{svc_a.port}/health", timeout=2.0) as ra:
            ha = json.loads(ra.read().decode("utf-8"))
        with opener.open(f"http://127.0.0.1:{svc_b.port}/health", timeout=2.0) as rb:
            hb = json.loads(rb.read().decode("utf-8"))
        assert ha["instance_id"] == compute_instance_id(gw_a)
        assert hb["instance_id"] == compute_instance_id(gw_b)
        assert ha["instance_id"] != hb["instance_id"]
        assert ha["tool_count"] == 13 and hb["tool_count"] == 13

        # If a misconfigured B is pointed at A's port, run_gateway_start MUST refuse to reuse A's gateway!
        save_service_config(
            gw_b,
            ServiceConfig(
                workspace_root="./workspace",
                port=svc_a.port,
                browser_cdp_port=svc_b.browser_cdp_port,
                browser_expected_profile="./chrome-profile",
            ),
            enforce_acl=False,
        )
        res_cross, rc_cross = run_gateway_start(
            gw_b,
            local_only=True,
            enforce_acl=False,
            check_cdp_fn=lambda p: (True, True, "Chrome"),
            verify_chrome_fn=lambda s: (True, "ok"),
        )
        assert rc_cross == 3
        assert res_cross["classification"] == "gateway_instance_mismatch"

        # Restore B's port -> B reuses its OWN gateway cleanly
        save_service_config(
            gw_b,
            ServiceConfig(
                workspace_root="./workspace",
                port=svc_b.port,
                browser_cdp_port=svc_b.browser_cdp_port,
                browser_expected_profile="./chrome-profile",
            ),
            enforce_acl=False,
        )
        res_b_ok, rc_b_ok = run_gateway_start(
            gw_b,
            local_only=True,
            enforce_acl=False,
            check_cdp_fn=lambda p: (True, True, "Chrome"),
            verify_chrome_fn=lambda s: (True, "ok"),
        )
        assert rc_b_ok == 0
        assert res_b_ok["instance_id"] == compute_instance_id(gw_b)

        # Stop A -> B continues serving healthy 13 tools!
        srv_a.should_exit = True
        th_a.join(timeout=5.0)
        rt_a.close()

        st_b, rc_stb = run_gateway_status(cfg_b, check_cdp_fn=lambda p: (True, True, "Chrome"))
        assert rc_stb == 0
        assert st_b["service"]["gateway"]["running"] is True
        assert st_b["service"]["gateway"]["tool_count"] == 13
    finally:
        srv_a.should_exit = True
        srv_b.should_exit = True
        th_a.join(timeout=5.0)
        th_b.join(timeout=5.0)
        rt_a.close()
        rt_b.close()


def test_service_json_missing_workspace_falls_back_to_default_workspace(tmp_path: Path) -> None:
    bundle = tmp_path / "missing-ws-bundle"
    gw_home = bundle / "data" / "gateway"
    gw_home.mkdir(parents=True)
    # Valid service.json WITHOUT workspace_root or browser_expected_profile
    (gw_home / "service.json").write_text(
        json.dumps({"schema": "gemini-gateway/service/v1", "port": 18881, "browser_cdp_port": 29881}),
        encoding="utf-8",
    )

    seen_ws: list[str] = []

    def _fake_restart(h, svc, perms, entry, **kw):
        seen_ws.append(str(svc.workspace_root))
        return True, None, 44444

    gw_up = [False]

    def _fake_live(port, timeout=1.5):
        if not gw_up[0]:
            gw_up[0] = True
            return False, None, None
        return (
            True,
            {"ok": True, "tool_count": 13, "instance_id": compute_instance_id(gw_home)},
            {"policy": {"mode": "read_only", "perms_path": str(permissions_path(gw_home))}},
        )

    res, rc = run_gateway_start(
        gw_home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=_fake_live,
        restart_fn=_fake_restart,
    )
    assert rc == 0
    expected_ws = str((bundle / "workspace").resolve())
    assert res["workspace"] == expected_ws
    assert seen_ws == [expected_ws]
    assert (bundle / "workspace").is_dir()
    assert (bundle / "chrome-profile").is_dir()


def test_gateway_reuse_refuses_missing_identity_without_killing(tmp_path: Path) -> None:
    bundle = tmp_path / "no-id-bundle"
    gw_home, _ = _create_clean_portable_bundle(bundle)
    ensure_instance_service_ready(gw_home, enforce_acl=False)

    killed: list[int] = []
    res, rc = run_gateway_start(
        gw_home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        verify_chrome_fn=lambda s: (True, "ok"),
        # Gateway responds 200 ok but lacks instance_id & perms_path -> MUST refuse reuse!
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True, "tool_count": 13}, {"policy": {"mode": "read_only"}}),
        terminate_fn=lambda pid: killed.append(pid) or True,
    )
    assert rc == 3
    assert res["classification"] == "gateway_instance_mismatch"
    assert res["reason"] == "gateway_identity_missing"
    assert killed == []


def test_multi_instance_entry_conflict_tailscale_and_domain(tmp_path: Path) -> None:
    bundle_b = tmp_path / "entry-conflict-b"
    gw_b, _ = _create_clean_portable_bundle(bundle_b)
    svc_b = ensure_instance_service_ready(gw_b, enforce_acl=False)
    iid_b = compute_instance_id(gw_b)

    live_b = lambda port, timeout=1.5: (
        True,
        {"ok": True, "tool_count": 13, "instance_id": iid_b},
        {
            "policy": {
                "mode": "read_only",
                "persisted_mode": "readonly",
                "perms_path": str(permissions_path(gw_b)),
                "public_base_url": "https://box.example.ts.net",
            }
        },
    )

    # 1. Tailscale Funnel port 443 already mapped to another instance's port -> explicit conflict error, NEVER overwrites!
    save_entry_config(
        gw_b,
        EntryConfig(mode="tailscale", public_url="https://box.example.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )
    ts_cmds: list[list[str]] = []

    def _ts_conflict_cmd(cmd, timeout=10.0):
        ts_cmds.append(list(cmd))
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return (
                0,
                json.dumps(
                    {
                        "Web": {"box.example.ts.net:443": {"Handlers": {"/": {"Proxy": f"http://127.0.0.1:{svc_b.port + 1}"}}}},
                        "AllowFunnel": {"box.example.ts.net:443": True},
                    }
                ),
                "",
            )
        return 0, "", ""

    res_ts, rc_ts = run_gateway_start(
        gw_b,
        local_only=False,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=live_b,
        cmd_fn=_ts_conflict_cmd,
    )
    assert rc_ts == 3
    assert res_ts["classification"] == "tailscale_https_port_in_use"
    assert not any("--bg" in c for c in ts_cmds)

    # 2. Domain entry already served by another instance -> explicit entry_conflict, NEVER silently shares!
    save_entry_config(
        gw_b,
        EntryConfig(mode="domain", public_url="https://shared.example.com", domain_tunnel_name="tun-a", domain_hostname="shared.example.com"),
        enforce_acl=False,
    )
    live_b_dom = lambda port, timeout=1.5: (
        True,
        {"ok": True, "tool_count": 13, "instance_id": iid_b},
        {
            "policy": {
                "mode": "read_only",
                "persisted_mode": "readonly",
                "perms_path": str(permissions_path(gw_b)),
                "public_base_url": "https://shared.example.com",
            }
        },
    )
    res_dom, rc_dom = run_gateway_start(
        gw_b,
        local_only=False,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=live_b_dom,
        http_probe_fn=lambda url, method="GET", timeout=5.0: (200, json.dumps({"ok": True}), 0.01, None),
    )
    assert rc_dom == 3
    assert res_dom["classification"] == "entry_conflict"


def test_unwritable_dir_and_git_repo_home_rejected_with_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Home inside git repo -> clear home_in_git_repo error
    git_root = tmp_path / "repo"
    (git_root / ".git").mkdir(parents=True)
    gw_in_git = git_root / "bundle" / "data" / "gateway"
    gw_in_git.mkdir(parents=True)
    res_git, rc_git = run_gateway_start(gw_in_git, enforce_acl=False)
    assert rc_git == 3
    assert res_git["classification"] == "home_in_git_repo"
    assert "Git 仓库" in (res_git["error"] or "")

    # 2. Unwritable directory -> clear dir_not_writable error + move-directory guidance, NEVER writes elsewhere
    ro_bundle = tmp_path / "readonly-bundle"
    gw_ro = ro_bundle / "data" / "gateway"
    gw_ro.mkdir(parents=True)
    monkeypatch.setattr(addon_ops, "check_directory_writable", lambda p: (False, "PermissionError: Access is denied"))
    res_ro, rc_ro = run_gateway_start(gw_ro, enforce_acl=False)
    assert rc_ro == 3
    assert res_ro["classification"] == "dir_not_writable"
    assert "目录不可写" in (res_ro["error"] or "")
    assert "可写目录" in (res_ro["error"] or "")
