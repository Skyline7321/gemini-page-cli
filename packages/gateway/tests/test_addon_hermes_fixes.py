"""Hermes audit remediation tests for gateway (M1-M4, M6, M7 endpoint, S1-S6, S12)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Optional

from click.testing import CliRunner
import httpx

from gateway.addon_ops import (
    _atomic_restore_bytes_owner_only,
    _build_gateway_serve_cmd,
    _spawn_managed_cloudflared_tunnel,
    _verify_cdp_chrome_for_reuse,
    run_gateway_pair_check,
    run_gateway_perms,
    run_gateway_setup,
    run_gateway_start,
    run_gateway_status,
    run_gateway_stop,
)
from gateway.cli import cli
from gateway.config import GatewayConfig
from gateway.persistence import (
    EntryConfig,
    PermissionsConfig,
    ServiceConfig,
    load_entry_config,
    load_managed_pids,
    load_permissions,
    permissions_path,
    record_managed_pid,
    save_entry_config,
    save_permissions,
    save_service_config,
)
from gateway.server import create_gateway_runtime
from gateway.storage import GatewayStorage


# ---------------------------------------------------------------------------
# M1: `start` reusing CDP Chrome MUST validate profile & read-only account guard
# ---------------------------------------------------------------------------

def test_m1_verify_cdp_chrome_for_reuse_rejects_untrusted_and_accepts_verified(tmp_path: Path) -> None:
    ded_prof = tmp_path / "dedicated-chrome"
    ded_prof.mkdir()

    # 1. Missing browser_expected_profile -> fail-closed
    ok0, det0 = _verify_cdp_chrome_for_reuse(ServiceConfig(browser_cdp_port=19322, browser_expected_profile=None))
    assert ok0 is False
    assert "browser_expected_profile" in det0

    svc = ServiceConfig(browser_cdp_port=19322, browser_expected_profile=str(ded_prof))

    def _fake_http(url: str, timeout: float = 1.5):
        if url.endswith("/json/version"):
            return True, 200, {"Browser": "Chrome/158"}, None
        if url.endswith("/json/list"):
            return True, 200, [
                {"id": "T1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1:19322/T1"}
            ], None
        return False, 404, None, "not found"

    # 2. Missing actual profile path -> fail-closed
    ok1, det1 = _verify_cdp_chrome_for_reuse(
        svc,
        http_local_fn=_fake_http,
        get_profile_fn=lambda port, ver: None,
        probe_account_fn=lambda ws: (True, "ok"),
    )
    assert ok1 is False
    assert "profile" in det1.lower()

    # 3. Default personal Chrome User Data -> fail-closed
    ok2, det2 = _verify_cdp_chrome_for_reuse(
        svc,
        http_local_fn=_fake_http,
        get_profile_fn=lambda port, ver: r"C:\Users\alice\AppData\Local\Google\Chrome\User Data",
        probe_account_fn=lambda ws: (True, "ok"),
    )
    assert ok2 is False
    assert "forbidden" in det2.lower()

    # 4. Mismatched profile -> fail-closed
    ok3, det3 = _verify_cdp_chrome_for_reuse(
        svc,
        http_local_fn=_fake_http,
        get_profile_fn=lambda port, ver: str(tmp_path / "other-profile"),
        probe_account_fn=lambda ws: (True, "ok"),
    )
    assert ok3 is False
    assert "mismatch" in det3.lower()

    # 5. Profile matches, but account guard fails -> fail-closed
    ok4, det4 = _verify_cdp_chrome_for_reuse(
        svc,
        http_local_fn=_fake_http,
        get_profile_fn=lambda port, ver: str(ded_prof),
        probe_account_fn=lambda ws: (False, "account_guard_failed (wrong_account)"),
    )
    assert ok4 is False
    assert "account_guard_failed" in det4

    # 6. Profile matches + Gemini target + account guard passes -> True
    ok5, det5 = _verify_cdp_chrome_for_reuse(
        svc,
        http_local_fn=_fake_http,
        get_profile_fn=lambda port, ver: str(ded_prof),
        probe_account_fn=lambda ws: (True, "account_guard=ok"),
    )
    assert ok5 is True
    assert "profile_verified" in det5


def test_m1_start_refuses_unverified_cdp_chrome_without_killing(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    save_permissions(home, mode="standard", enforce_acl=False)
    save_service_config(home, ServiceConfig(workspace_root=str(ws), port=18791, browser_cdp_port=19322), enforce_acl=False)

    killed: list[int] = []
    res, rc = run_gateway_start(
        home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda port: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda svc: (False, "account_guard_failed (wrong_account)"),
        terminate_fn=lambda pid: killed.append(pid) or True,
    )
    assert rc == 3
    assert res["classification"] == "chrome_unmanaged_mismatch"
    assert killed == []


# ---------------------------------------------------------------------------
# M2: `setup local` ownership check & funnel off failure handling
# ---------------------------------------------------------------------------

def test_m2_setup_local_funnel_off_failure_does_not_write_local(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    save_service_config(home, ServiceConfig(port=18790), enforce_acl=False)
    save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )

    def _cmd_fail_off(cmd, timeout=15.0):
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }), ""
        if "off" in cmd:
            return 1, "", "access denied"
        return 0, "", ""

    res, rc = run_gateway_setup(
        home,
        "local",
        enforce_acl=False,
        cmd_fn=_cmd_fail_off,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc == 3
    assert res["classification"] == "tailscale_funnel_disable_failed"
    assert load_entry_config(home).mode == "tailscale"  # MUST NOT overwrite to local!


def test_m2_setup_local_skips_unmanaged_other_owner_funnel(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    save_service_config(home, ServiceConfig(port=8790), enforce_acl=False)
    save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )

    seen_cmds: list[list[str]] = []

    def _cmd_other_owner(cmd, timeout=15.0):
        seen_cmds.append(list(cmd))
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            # Port 443 belongs to 8787 (another service), NOT 8790!
            return 0, json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }), ""
        return 0, "", ""

    res, rc = run_gateway_setup(
        home,
        "local",
        enforce_acl=False,
        cmd_fn=_cmd_other_owner,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc == 0
    assert not any("off" in c for c in seen_cmds)  # NEVER turned off someone else's Funnel!
    dis_step = next(s for s in res["steps"] if s["step"] == "disable_tailscale_funnel")
    assert dis_step["action"] == "skipped_unmanaged"
    assert load_entry_config(home).mode == "local"


# ---------------------------------------------------------------------------
# M3: `stop` entry close failure returns 3 & verifies ownership
# ---------------------------------------------------------------------------

def test_m3_stop_entry_funnel_off_failure_returns_3_and_respects_ownership(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    save_service_config(home, ServiceConfig(port=8790), enforce_acl=False)
    save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )

    # 1. Owned mapping, funnel off fails -> MUST return exit 3!
    def _cmd_fail(cmd, timeout=15.0):
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8790"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }), ""
        if "off" in cmd:
            return 1, "", "permission denied"
        return 0, "", ""

    res, rc = run_gateway_stop(home, yes=True, enforce_acl=False, cmd_fn=_cmd_fail)
    assert rc == 3
    assert res["state"] == "error"
    assert "entry(tailscale:443" in (res["error"] or "")

    # 2. Other owner's mapping (8787) -> MUST skip without calling `funnel off`, exit 0
    seen: list[list[str]] = []

    def _cmd_other(cmd, timeout=15.0):
        seen.append(list(cmd))
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }), ""
        return 0, "", ""

    res2, rc2 = run_gateway_stop(home, yes=True, enforce_acl=False, cmd_fn=_cmd_other)
    assert rc2 == 0
    assert not any("off" in c for c in seen)
    assert res2["steps"][0]["action"] == "skipped_unmanaged"


# ---------------------------------------------------------------------------
# M4 & S6: `setup domain` launches managed cloudflared tunnel, rolls back, & closes old entry
# ---------------------------------------------------------------------------

def test_m4_and_s6_setup_domain_launches_tunnel_closes_old_tailscale_and_rolls_back(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    save_service_config(home, ServiceConfig(port=18790), enforce_acl=False)

    # 1. Missing cloudflared -> clear error + doc_url, exit 3
    res_no_cf, rc_no_cf = run_gateway_setup(
        home,
        "domain",
        hostname="gw.example.com",
        tunnel_name="my-tun",
        enforce_acl=False,
        cmd_fn=lambda cmd, timeout=10.0: (127, "", "command not found: cloudflared"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc_no_cf == 3
    assert res_no_cf["classification"] == "cloudflared_not_installed"
    assert res_no_cf["doc_url"]

    # 2. Verify `_spawn_managed_cloudflared_tunnel` passes exact `cloudflared tunnel run --url ...` cmd and records PID
    spawned_cmds: list[list[str]] = []

    class _FakeProc:
        pid = 42424

        def poll(self):
            return None

    def _fake_spawn(cmd):
        spawned_cmds.append(list(cmd))
        return _FakeProc()

    ok_sp, sp_pid, _ = _spawn_managed_cloudflared_tunnel(
        home,
        ServiceConfig(port=18790),
        "my-tun",
        owner="setup",
        enforce_acl=False,
        spawn_fn=_fake_spawn,
        wait_s=0.0,
    )
    assert ok_sp is True
    assert sp_pid == 42424
    assert spawned_cmds == [["cloudflared", "tunnel", "run", "--url", "http://127.0.0.1:18790", "my-tun"]]
    assert load_managed_pids(home)["services"]["tunnel"]["pid"] == 42424

    # 3. Switch Tailscale -> Domain: probes fail -> kills newly started tunnel & keeps Tailscale entry!
    save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )
    terminated: list[int] = []

    def _cf_cmd(cmd, timeout=10.0):
        if cmd[:2] == ["cloudflared", "--version"]:
            return 0, "cloudflared version 2026.1.0", ""
        if cmd[:3] == ["cloudflared", "tunnel", "info"]:
            return 0, "NAME: my-tun", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }), ""
        if "off" in cmd:
            return 0, "off", ""
        return 0, "", ""

    def _good_http_for(base_url: str):
        def _fn(url, method="GET", timeout=10):
            if url == f"{base_url}/health":
                return 200, json.dumps({"ok": True}), 0.01, None
            if url == f"{base_url}/.well-known/oauth-authorization-server":
                return 200, json.dumps({"issuer": base_url}), 0.01, None
            if url == f"{base_url}/.well-known/oauth-protected-resource/mcp":
                return 200, json.dumps({"resource": f"{base_url}/mcp"}), 0.01, None
            if url == f"{base_url}/mcp" and method == "POST":
                return 401, "", 0.01, None
            if url.startswith(base_url):
                return 404, "", 0.01, None
            return 502, "", 0.01, None
        return _fn

    def _mk_spawn(pid_val: int):
        def _sp(h, s, t, **kw):
            record_managed_pid(h, "tunnel", pid=pid_val, owner="setup", enforce_acl=False)
            return True, pid_val, f"pid={pid_val}"
        return _sp

    res_rb, rc_rb = run_gateway_setup(
        home,
        "domain",
        hostname="gw.example.com",
        tunnel_name="my-tun",
        enforce_acl=False,
        cmd_fn=_cf_cmd,
        http_probe_fn=_good_http_for("https://box.ts.net"),  # new domain fails probes; old tailscale passes rollback!
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 1111),
        spawn_tunnel_fn=_mk_spawn(77777),
        terminate_fn=lambda pid: terminated.append(pid) or True,
        probe_retry_delay_s=0.0,
    )
    assert rc_rb == 3
    assert res_rb["classification"] == "probe_failed"
    assert 77777 in terminated  # new tunnel cleaned up!
    assert load_entry_config(home).mode == "tailscale"

    # 4. Switch Tailscale -> Domain succeeds AND closes old owned Tailscale Funnel (S6)!
    ts_off_called = [False]

    def _cf_cmd_track(cmd, timeout=10.0):
        if "off" in cmd and "tailscale" in cmd[0]:
            ts_off_called[0] = True
        return _cf_cmd(cmd, timeout=timeout)

    res_dom, rc_dom = run_gateway_setup(
        home,
        "domain",
        hostname="gw.example.com",
        tunnel_name="my-tun",
        enforce_acl=False,
        cmd_fn=_cf_cmd_track,
        http_probe_fn=_good_http_for("https://gw.example.com"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 1111),
        spawn_tunnel_fn=_mk_spawn(88888),
        terminate_fn=lambda pid: terminated.append(pid) or True,
        probe_retry_delay_s=0.0,
    )
    assert rc_dom == 0
    assert res_dom["tunnel_pid"] == 88888
    assert ts_off_called[0] is True  # S6: old Tailscale Funnel closed!
    assert load_entry_config(home).mode == "domain"

    # 5. S6 reverse switch: Domain -> Tailscale stops old managed tunnel PID!
    import os as _os
    cur_pid = _os.getpid()
    record_managed_pid(home, "tunnel", pid=cur_pid, owner="setup", enforce_acl=False)
    stopped_rev: list[int] = []
    ts_on = [False]

    def _ts_cmd_rev(cmd, timeout=10.0):
        if cmd[:2] == ["tailscale", "version"]:
            return 0, "1.82.0", ""
        if cmd[:2] == ["tailscale", "status"]:
            return 0, json.dumps({
                "BackendState": "Running",
                "CertDomains": ["box.ts.net"],
                "CurrentTailnet": {"MagicDNSEnabled": True},
                "Self": {"Capabilities": ["funnel"]},
                "Health": [],
            }), ""
        if cmd[:3] == ["tailscale", "debug", "derp-map"]:
            return 0, json.dumps({"Regions": {"1": {"RegionID": 1}}}), ""
        if cmd[:3] == ["tailscale", "funnel", "--bg"]:
            ts_on[0] = True
            return 0, "ok", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            if ts_on[0]:
                return 0, json.dumps({
                    "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}},
                    "AllowFunnel": {"box.ts.net:443": True},
                }), ""
            return 0, "{}", ""
        return 0, "", ""

    res_rev, rc_rev = run_gateway_setup(
        home,
        "tailscale",
        enforce_acl=False,
        cmd_fn=_ts_cmd_rev,
        http_probe_fn=_good_http_for("https://box.ts.net"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 2222),
        terminate_fn=lambda pid: stopped_rev.append(pid) or True,
        probe_retry_delay_s=0.0,
    )
    assert rc_rev == 0
    assert cur_pid in stopped_rev
    assert "tunnel" not in load_managed_pids(home)["services"]


# ---------------------------------------------------------------------------
# M6: `perms --restart` complete rollback (deletes new file if none existed, restarts prior)
# ---------------------------------------------------------------------------

def test_m6_perms_restart_failure_deletes_new_file_and_restarts_prior(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    assert not permissions_path(home).exists()

    restart_calls: list[tuple[str, str]] = []

    def _restart_fail_then_recover(h, svc, perms_cfg, entry, owner="perms", **kw):
        restart_calls.append((owner, perms_cfg.mode))
        if owner == "perms":
            return False, "gateway_start_timeout", None
        return True, None, 9999

    res, rc = run_gateway_perms(
        home,
        mode="advanced",
        allow_exec=True,
        restart=True,
        yes=True,
        enforce_acl=False,
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True}, {"policy": {"mode": "read_only"}}),
        restart_fn=_restart_fail_then_recover,
    )
    assert rc == 3
    assert not permissions_path(home).exists()  # M6: newly created advanced file DELETED!
    assert restart_calls == [("perms", "advanced"), ("perms_rollback", "readonly")]
    assert "删除新建权限文件" in res["error"]

    # Case 2: Both restart and rollback restart fail -> explicitly reports gateway_down & deletes file
    res2, rc2 = run_gateway_perms(
        home,
        mode="standard",
        restart=True,
        yes=True,
        enforce_acl=False,
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True}, {"policy": {"mode": "read_only"}}),
        restart_fn=lambda *a, **kw: (False, "gateway_start_timeout", None),
    )
    assert rc2 == 3
    assert res2["classification"] == "gateway_down"
    assert not permissions_path(home).exists()

    # Case 3: Prior file existed (`standard`); readback mismatch restores prior atomically & restarts `standard`
    save_permissions(home, mode="standard", enforce_acl=False)
    rb_calls: list[tuple[str, str]] = []

    def _restart_ok(h, svc, perms_cfg, entry, owner="perms", **kw):
        rb_calls.append((owner, perms_cfg.mode))
        return True, None, 2222

    res3, rc3 = run_gateway_perms(
        home,
        mode="advanced",
        allow_exec=True,
        restart=True,
        yes=True,
        enforce_acl=False,
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True}, {"policy": {"mode": "standard"}}),  # mismatched!
        restart_fn=_restart_ok,
    )
    assert rc3 == 3
    assert res3["classification"] == "perms_mismatch"
    assert load_permissions(home).mode == "standard"
    assert rb_calls[-1] == ("perms_rollback", "standard")


# ---------------------------------------------------------------------------
# S1, S2, S3, S4, S5, S12 & M7 gateway endpoint
# ---------------------------------------------------------------------------

def test_s1_perms_advanced_yes_prints_risk_to_stderr(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    runner = CliRunner()
    r = runner.invoke(cli, ["perms", "advanced", "--allow-exec", "--yes", "--home", str(home)])
    assert r.exit_code == 0
    assert "EXEC" in r.stderr
    assert "高风险" in r.stderr


def test_s2_pair_check_gateway_down_and_unreadable_audit_exit_3(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    cfg = GatewayConfig(home_dir=home, port=18799, enforce_owner_only_acl=False)
    st = GatewayStorage(cfg.db_path)
    st.close()

    # 1. Gateway not running -> exit 3 (NOT 2/UNKNOWN!)
    res1, rc1 = run_gateway_pair_check(
        cfg,
        timeout=0.0,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc1 == 3
    assert res1["reason"] == "gateway_not_running"

    # 2. Gateway running, audit path is a directory (unreadable) -> exit 3 (NOT 2!)
    cfg.audit_log_path.mkdir(parents=True)
    res2, rc2 = run_gateway_pair_check(
        cfg,
        timeout=0.0,
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True}, None),
    )
    assert rc2 == 3
    assert res2["reason"] == "audit_unreadable"


def test_s3_serve_config_validation_error_exits_64(tmp_path: Path) -> None:
    runner = CliRunner()
    r1 = runner.invoke(cli, ["serve", "--port", "99999", "--home", str(tmp_path)])
    assert r1.exit_code == 64

    r2 = runner.invoke(cli, ["serve", "--port", "8787", "--home", str(tmp_path), "--json"])
    assert r2.exit_code == 64
    assert json.loads(r2.stdout.strip())["classification"] == "usage"


def test_s4_start_reuse_gateway_requires_v1_perms_and_checks_entry_mismatch(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    ws = tmp_path / "ws"
    prof = tmp_path / "prof"
    home.mkdir()
    ws.mkdir()
    prof.mkdir()
    save_permissions(home, mode="standard", enforce_acl=False)
    save_service_config(
        home,
        ServiceConfig(workspace_root=str(ws), port=18790, browser_cdp_port=19322, browser_expected_profile=str(prof)),
        enforce_acl=False,
    )

    # 1. live_perms is None -> MUST NOT reuse (perms_mismatch, exit 3)
    res1, rc1 = run_gateway_start(
        home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True, "tool_count": 13}, None),
    )
    assert rc1 == 3
    assert res1["classification"] == "perms_mismatch"

    # 2. Entry public_url mismatch -> MUST fail with entry_mismatch (exit 3)
    save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )
    res2, rc2 = run_gateway_start(
        home,
        local_only=False,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=lambda port, timeout=1.5: (
            True,
            {"ok": True, "tool_count": 13},
            {
                "policy": {
                    "mode": "standard",
                    "persisted_mode": "standard",
                    "perms_path": str(permissions_path(home)),
                    "public_base_url": None,
                }
            },
        ),
    )
    assert rc2 == 3
    assert res2["classification"] == "entry_mismatch"


def test_s5_status_queries_real_entry_state_instead_of_stale_last_probe(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    save_service_config(home, ServiceConfig(port=18790, browser_cdp_port=19322), enforce_acl=False)
    # Stale last_probe_ok=True in entry.json
    save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443, last_probe_ok=True),
        enforce_acl=False,
    )
    cfg = GatewayConfig(home_dir=home, enforce_owner_only_acl=False)
    live_fn = lambda port, timeout=1.5: (True, {"ok": True, "tool_count": 13}, {"policy": {"mode": "read_only"}})

    # 1. Actual Funnel is OFF -> actual_active MUST be False despite stale last_probe_ok=True!
    st1, rc1 = run_gateway_status(
        cfg,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        fetch_live_fn=live_fn,
        cmd_fn=lambda cmd, timeout=10.0: (0, "{}", ""),
    )
    assert rc1 == 3
    assert st1["service"]["entry"]["actual_active"] is False

    # 2. Tailscale command error -> actual_active MUST be None (unknown), exit 3
    st2, rc2 = run_gateway_status(
        cfg,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        fetch_live_fn=live_fn,
        cmd_fn=lambda cmd, timeout=10.0: (127, "", "not found"),
    )
    assert rc2 == 3
    assert st2["service"]["entry"]["actual_active"] is None

    # 3. Actual Funnel is ON pointing to 18790 -> actual_active True, exit 0
    st3, rc3 = run_gateway_status(
        cfg,
        check_cdp_fn=lambda p: (True, True, "Chrome"),
        fetch_live_fn=live_fn,
        cmd_fn=lambda cmd, timeout=10.0: (
            0,
            json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }),
            "",
        ),
    )
    assert rc3 == 0
    assert st3["service"]["entry"]["actual_active"] is True


def test_s12_build_gateway_serve_cmd_never_passes_cli_perm_overrides(tmp_path: Path) -> None:
    cmd = _build_gateway_serve_cmd(
        tmp_path,
        ServiceConfig(workspace_root=str(tmp_path / "ws"), port=18790),
        PermissionsConfig(mode="advanced", allow_exec=True, allow_browser_write=True, allow_dispatch=True, source="persisted"),
        EntryConfig(mode="local"),
    )
    for forbidden in ("--read-only", "--allow-write", "--allow-exec", "--allow-browser-write", "--allow-dispatch"):
        assert forbidden not in cmd


def test_m7_gateway_v1_task_snapshots_endpoint_and_loopback_boundary(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    target_file = ws / "hello.txt"
    target_file.write_text("v1", encoding="utf-8")

    cfg = GatewayConfig(
        home_dir=home,
        workspace_root=ws,
        read_only=False,
        enforce_owner_only_acl=False,
        persisted_mode="standard",
        perms_source="persisted",
    )
    rt = create_gateway_runtime(cfg)
    try:
        assert rt.toolset_v1 is not None
        snap = rt.toolset_v1.snapshot_store.create_snapshot("task-snap-1", ["hello.txt"])
        sid = snap["snapshot_id"]

        async def _check():
            transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 50000))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                r_ok = await client.get("/v1/tasks/task-snap-1/snapshots")
                assert r_ok.status_code == 200
                body = r_ok.json()
                assert body["base_snapshot"] == sid
                assert body["snapshots"][0]["snapshot_id"] == sid

                # Proxied/public request MUST get 404
                r_pub = await client.get("/v1/tasks/task-snap-1/snapshots", headers={"X-Forwarded-For": "203.0.113.10"})
                assert r_pub.status_code == 404

                # /v1/perms exposes public_base_url (for S4) and perms_source="persisted" (for S12)
                r_perms = await client.get("/v1/perms")
                assert r_perms.status_code == 200
                pol = r_perms.json()["policy"]
                assert "public_base_url" in pol
                assert pol["perms_source"] == "persisted"

        asyncio.run(_check())
    finally:
        rt.close()


# ---------------------------------------------------------------------------
# Hermes Recheck Fixes: N1 (close_old_entry failure & unmanaged warning), R1, R5
# ---------------------------------------------------------------------------

def test_n1_setup_close_old_entry_failure_returns_3_and_unmanaged_warns(tmp_path: Path) -> None:
    import os as _os

    def _good_http_for(base_url: str):
        def _fn(url, method="GET", timeout=10):
            if url == f"{base_url}/health":
                return 200, json.dumps({"ok": True}), 0.01, None
            if url == f"{base_url}/.well-known/oauth-authorization-server":
                return 200, json.dumps({"issuer": base_url}), 0.01, None
            if url == f"{base_url}/.well-known/oauth-protected-resource/mcp":
                return 200, json.dumps({"resource": f"{base_url}/mcp"}), 0.01, None
            if url == f"{base_url}/mcp" and method == "POST":
                return 401, "", 0.01, None
            return 404, "", 0.01, None
        return _fn

    def _mk_spawn(pid_val: int):
        def _sp(h, s, t, **kw):
            record_managed_pid(h, "tunnel", pid=pid_val, owner="setup", enforce_acl=False)
            return True, pid_val, f"pid={pid_val}"
        return _sp

    # 1a. tailscale -> domain: close_old_entry fails (tailscale funnel status rc=1) -> rc=3, state=partial, error names old entry
    home1 = tmp_path / "gw-n1-dom-fail"
    home1.mkdir()
    save_service_config(home1, ServiceConfig(port=18790), enforce_acl=False)
    save_entry_config(
        home1,
        EntryConfig(mode="tailscale", public_url="https://old.example.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )

    def _cf_cmd_ts_status_fail(cmd, timeout=10.0):
        if cmd[:2] == ["cloudflared", "--version"]:
            return 0, "cloudflared version 2026.1.0", ""
        if cmd[:3] == ["cloudflared", "tunnel", "info"]:
            return 0, "NAME: my-tun", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 1, "", "tailscale daemon unavailable"
        return 0, "", ""

    res1, rc1 = run_gateway_setup(
        home1,
        "domain",
        hostname="gw.example.com",
        tunnel_name="my-tun",
        enforce_acl=False,
        cmd_fn=_cf_cmd_ts_status_fail,
        http_probe_fn=_good_http_for("https://gw.example.com"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 1111),
        spawn_tunnel_fn=_mk_spawn(51001),
        probe_retry_delay_s=0.0,
    )
    assert rc1 == 3
    assert res1["state"] == "partial"
    assert res1["classification"] == "close_old_entry_failed"
    assert "新入口已生效" in (res1["error"] or "")
    assert "tailscale:443" in (res1["error"] or "")
    assert "https://old.example.ts.net" in (res1["error"] or "")
    assert "tailscale funnel status" in (res1["error"] or "")
    close_step1 = next(s for s in res1["steps"] if s["step"] == "close_old_entry")
    assert close_step1["ok"] is False

    # 1b. tailscale -> domain: old 443 belongs to another service (skipped_unmanaged) -> NOT counted as ok; recorded as warning
    home2 = tmp_path / "gw-n1-dom-unmanaged"
    home2.mkdir()
    save_service_config(home2, ServiceConfig(port=18790), enforce_acl=False)
    save_entry_config(
        home2,
        EntryConfig(mode="tailscale", public_url="https://old.example.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )
    seen_cmds_2: list[list[str]] = []

    def _cf_cmd_ts_other_owner(cmd, timeout=10.0):
        seen_cmds_2.append(list(cmd))
        if cmd[:2] == ["cloudflared", "--version"]:
            return 0, "cloudflared version 2026.1.0", ""
        if cmd[:3] == ["cloudflared", "tunnel", "info"]:
            return 0, "NAME: my-tun", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, json.dumps({
                "Web": {"old.example.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}},
                "AllowFunnel": {"old.example.ts.net:443": True},
            }), ""
        return 0, "", ""

    res2, rc2 = run_gateway_setup(
        home2,
        "domain",
        hostname="gw.example.com",
        tunnel_name="my-tun",
        enforce_acl=False,
        cmd_fn=_cf_cmd_ts_other_owner,
        http_probe_fn=_good_http_for("https://gw.example.com"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 1112),
        spawn_tunnel_fn=_mk_spawn(51002),
        probe_retry_delay_s=0.0,
    )
    assert rc2 == 0
    assert not any("off" in c for c in seen_cmds_2)
    close_step2 = next(s for s in res2["steps"] if s["step"] == "close_old_entry")
    assert close_step2["ok"] is False
    assert close_step2["warning"] is True
    assert close_step2["action"] == "skipped_unmanaged"
    assert res2.get("warnings") and any("tailscale:443" in w for w in res2["warnings"])

    # 2. domain -> tailscale: stopping old managed tunnel fails -> rc=3, state=partial, error names old domain/pid
    home3 = tmp_path / "gw-n1-ts-fail"
    home3.mkdir()
    save_service_config(home3, ServiceConfig(port=18790), enforce_acl=False)
    save_entry_config(
        home3,
        EntryConfig(mode="domain", public_url="https://old-gw.example.com", domain_tunnel_name="old-tun", domain_hostname="old-gw.example.com"),
        enforce_acl=False,
    )
    cur_pid = _os.getpid()
    record_managed_pid(home3, "tunnel", pid=cur_pid, owner="setup", enforce_acl=False)
    ts_on = [False]

    def _ts_cmd_ok(cmd, timeout=10.0):
        if cmd[:2] == ["tailscale", "version"]:
            return 0, "1.82.0", ""
        if cmd[:2] == ["tailscale", "status"]:
            return 0, json.dumps({
                "BackendState": "Running",
                "CertDomains": ["box.ts.net"],
                "CurrentTailnet": {"MagicDNSEnabled": True},
                "Self": {"Capabilities": ["funnel"]},
                "Health": [],
            }), ""
        if cmd[:3] == ["tailscale", "debug", "derp-map"]:
            return 0, json.dumps({"Regions": {"1": {"RegionID": 1}}}), ""
        if cmd[:3] == ["tailscale", "funnel", "--bg"]:
            ts_on[0] = True
            return 0, "ok", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            if ts_on[0]:
                return 0, json.dumps({
                    "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}},
                    "AllowFunnel": {"box.ts.net:443": True},
                }), ""
            return 0, "{}", ""
        return 0, "", ""

    res3, rc3 = run_gateway_setup(
        home3,
        "tailscale",
        enforce_acl=False,
        cmd_fn=_ts_cmd_ok,
        http_probe_fn=_good_http_for("https://box.ts.net"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 2222),
        terminate_fn=lambda pid: False,
        probe_retry_delay_s=0.0,
    )
    assert rc3 == 3
    assert res3["state"] == "partial"
    assert res3["classification"] == "close_old_entry_failed"
    assert "新入口已生效" in (res3["error"] or "")
    assert "https://old-gw.example.com" in (res3["error"] or "")
    assert f"pid={cur_pid}" in (res3["error"] or "")
    assert "tunnel" in load_managed_pids(home3)["services"]
    close_step3 = next(s for s in res3["steps"] if s["step"] == "close_old_entry")
    assert close_step3["ok"] is False

    # 3. tailscale:443 -> tailscale:8443: old funnel off fails rc=1 -> rc=3, state=partial, error names old tailscale:443
    home4 = tmp_path / "gw-n1-ts-port-fail"
    home4.mkdir()
    save_service_config(home4, ServiceConfig(port=18790), enforce_acl=False)
    save_entry_config(
        home4,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )
    ts8443_on = [False]

    def _ts_cmd_8443_old_off_fail(cmd, timeout=10.0):
        if cmd[:2] == ["tailscale", "version"]:
            return 0, "1.82.0", ""
        if cmd[:2] == ["tailscale", "status"]:
            return 0, json.dumps({
                "BackendState": "Running",
                "CertDomains": ["box.ts.net"],
                "CurrentTailnet": {"MagicDNSEnabled": True},
                "Self": {"Capabilities": ["funnel"]},
                "Health": [],
            }), ""
        if cmd[:3] == ["tailscale", "debug", "derp-map"]:
            return 0, json.dumps({"Regions": {"1": {"RegionID": 1}}}), ""
        if cmd[:3] == ["tailscale", "funnel", "--bg"]:
            ts8443_on[0] = True
            return 0, "ok", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            web = {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}}
            allow = {"box.ts.net:443": True}
            if ts8443_on[0]:
                web["box.ts.net:8443"] = {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}
                allow["box.ts.net:8443"] = True
            return 0, json.dumps({"Web": web, "AllowFunnel": allow}), ""
        if "off" in cmd:
            return 1, "", "permission denied"
        return 0, "", ""

    res4, rc4 = run_gateway_setup(
        home4,
        "tailscale",
        https_port=8443,
        enforce_acl=False,
        cmd_fn=_ts_cmd_8443_old_off_fail,
        http_probe_fn=_good_http_for("https://box.ts.net:8443"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 2223),
        probe_retry_delay_s=0.0,
    )
    assert rc4 == 3
    assert res4["state"] == "partial"
    assert res4["classification"] == "close_old_entry_failed"
    assert "tailscale:443" in (res4["error"] or "")
    assert "https://box.ts.net" in (res4["error"] or "")


def test_r1_start_local_only_reuses_running_public_gateway_while_checking_perms(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    ws = tmp_path / "ws"
    prof = tmp_path / "prof"
    home.mkdir()
    ws.mkdir()
    prof.mkdir()
    save_permissions(home, mode="standard", enforce_acl=False)
    save_service_config(
        home,
        ServiceConfig(workspace_root=str(ws), port=18790, browser_cdp_port=19322, browser_expected_profile=str(prof)),
        enforce_acl=False,
    )
    save_entry_config(home, EntryConfig(mode="local", public_url=None), enforce_acl=False)

    live_public_gw = lambda port, timeout=1.5: (
        True,
        {"ok": True, "tool_count": 13},
        {
            "policy": {
                "mode": "standard",
                "persisted_mode": "standard",
                "perms_path": str(permissions_path(home)),
                "allow_exec": False,
                "allow_browser_write": False,
                "allow_dispatch": False,
                "public_base_url": "https://box.example.ts.net",
            }
        },
    )

    # 1. `start --local-only` MUST reuse running public gateway when permissions match (NOT entry_mismatch!)
    res_ok, rc_ok = run_gateway_start(
        home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=live_public_gw,
    )
    assert rc_ok == 0
    assert res_ok["ok"] is True
    gw_step = next(s for s in res_ok["steps"] if s["step"] == "gateway")
    assert gw_step["state"] == "reused"
    assert "https://box.example.ts.net" in gw_step["detail"]

    # 2. `start --local-only` MUST still reject mismatched permissions (mode/allow_*)
    res_bad_perm, rc_bad_perm = run_gateway_start(
        home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=lambda port, timeout=1.5: (
            True,
            {"ok": True, "tool_count": 13},
            {
                "policy": {
                    "mode": "read_only",
                    "persisted_mode": "readonly",
                    "perms_path": str(permissions_path(home)),
                    "public_base_url": "https://box.example.ts.net",
                }
            },
        ),
    )
    assert rc_bad_perm == 3
    assert res_bad_perm["classification"] == "perms_mismatch"

    # 3. Non-local-only `start` with entry=local vs live public_base_url still reports entry_mismatch (S4 preserved)
    res_em, rc_em = run_gateway_start(
        home,
        local_only=False,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda s: (True, "ok"),
        fetch_live_fn=live_public_gw,
    )
    assert rc_em == 3
    assert res_em["classification"] == "entry_mismatch"


def test_r5_atomic_restore_bytes_preserves_lf_byte_for_byte(tmp_path: Path) -> None:
    # 1. Direct helper preserves exact LF bytes (no Windows text-mode LF -> CRLF corruption)
    p = tmp_path / "sample.json"
    raw_lf = b'{\n  "schema": "gemini-gateway/permissions/v1",\n  "mode": "standard"\n}\n'
    _atomic_restore_bytes_owner_only(p, raw_lf, enforce_acl=False)
    restored = p.read_bytes()
    assert restored == raw_lf
    assert b"\r\n" not in restored

    # 2. End-to-end M6 `perms --restart` rollback restores permissions.json byte-for-byte
    home = tmp_path / "gw-home"
    home.mkdir()
    save_permissions(home, mode="standard", enforce_acl=False)
    p_path = permissions_path(home)
    prior_bytes = p_path.read_bytes()
    assert b"\n" in prior_bytes and b"\r\n" not in prior_bytes

    res, rc = run_gateway_perms(
        home,
        mode="advanced",
        allow_exec=True,
        restart=True,
        yes=True,
        enforce_acl=False,
        fetch_live_fn=lambda port, timeout=1.5: (True, {"ok": True}, {"policy": {"mode": "standard"}}),
        restart_fn=lambda h, svc, perms_cfg, entry, owner="perms", **kw: (
            (False, "gateway_start_timeout", None) if owner == "perms" else (True, None, 9999)
        ),
    )
    assert rc == 3
    assert p_path.read_bytes() == prior_bytes
