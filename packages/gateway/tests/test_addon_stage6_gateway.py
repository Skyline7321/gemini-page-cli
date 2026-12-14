"""Stage 6 offline tests: gateway perms persistence, pair --check, logs --export, setup + 4 probes + rollback, start/stop/status."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time
from typing import Any, Optional

from click.testing import CliRunner
import httpx
import pytest

from gateway.addon_ops import (
    run_four_probes,
    run_gateway_logs,
    run_gateway_pair,
    run_gateway_pair_check,
    run_gateway_perms,
    run_gateway_setup,
    run_gateway_start,
    run_gateway_status,
    run_gateway_stop,
)
from gateway.audit import AuditLogger
from gateway.cli import cli
from gateway.config import GatewayConfig
from gateway.persistence import (
    EntryConfig,
    ServiceConfig,
    load_entry_config,
    load_permissions,
    permissions_path,
    record_managed_pid,
    save_entry_config,
    save_permissions,
    save_service_config,
)
from gateway.server import create_gateway_runtime
from gateway.storage import AccessTokenRecord, AuthRequestRecord, GatewayStorage, OAuthClientRecord


def test_perms_three_tiers_confirmation_corrupt_repair_and_init_does_not_reset(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    runner = CliRunner()

    # 1. Default readonly (no file created yet)
    r0 = runner.invoke(cli, ["perms", "--home", str(home), "--json"])
    assert r0.exit_code == 0
    d0 = json.loads(r0.stdout.strip())
    assert d0["effective_after"] == "readonly"
    assert d0["persisted"] is False

    # 2. Switch to standard -> persisted
    r1 = runner.invoke(cli, ["perms", "standard", "--home", str(home), "--json"])
    assert r1.exit_code == 0
    d1 = json.loads(r1.stdout.strip())
    assert d1["effective_after"] == "standard"
    assert d1["persisted"] is True

    # 3. `init` MUST NOT reset persisted permissions.json!
    r_init = runner.invoke(cli, ["init", "--home", str(home), "--json"])
    assert r_init.exit_code == 0
    assert load_permissions(home).mode == "standard"

    # 4. Advanced without explicit item -> exit 64
    r_adv0 = runner.invoke(cli, ["perms", "advanced", "--home", str(home), "--json"])
    assert r_adv0.exit_code == 64
    assert json.loads(r_adv0.stdout.strip())["reason"] == "advanced_requires_explicit_item"

    # 5. Advanced non-TTY without --yes -> exit 64 confirmation_required (file unchanged!)
    r_adv_nc = runner.invoke(cli, ["perms", "advanced", "--allow-exec", "--home", str(home), "--json"])
    assert r_adv_nc.exit_code == 64
    assert json.loads(r_adv_nc.stdout.strip())["reason"] == "confirmation_required"
    assert load_permissions(home).mode == "standard"

    # 6. Advanced with --yes -> succeeds and persists
    r_adv_yes = runner.invoke(cli, ["perms", "advanced", "--allow-exec", "--yes", "--home", str(home), "--json"])
    assert r_adv_yes.exit_code == 0
    d_adv = json.loads(r_adv_yes.stdout.strip())
    assert d_adv["effective_after"] == "advanced"
    assert d_adv["allow_exec"] is True
    assert load_permissions(home).mode == "advanced"

    # 7. Corrupt file -> refused without --repair; repaired with --repair + backup
    permissions_path(home).write_text("{corrupt", encoding="utf-8")
    r_corrupt = runner.invoke(cli, ["perms", "readonly", "--home", str(home), "--json"])
    assert r_corrupt.exit_code == 3
    assert json.loads(r_corrupt.stdout.strip())["classification"] == "perms_config_corrupt"

    r_rep = runner.invoke(cli, ["perms", "readonly", "--repair", "--home", str(home), "--json"])
    assert r_rep.exit_code == 0
    assert load_permissions(home).mode == "readonly"
    corrupt_backups = list(home.glob("permissions.json.corrupt-*"))
    assert len(corrupt_backups) == 1


def test_v1_perms_reports_advanced_mode_and_persisted_metadata(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = GatewayConfig(
        home_dir=home,
        workspace_root=ws,
        read_only=False,
        allow_exec=True,
        enforce_owner_only_acl=False,
        persisted_mode="advanced",
        perms_source="persisted",
        perms_path=str(home / "permissions.json"),
    )
    runtime = create_gateway_runtime(cfg)

    async def _run():
        transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
            resp = await client.get("/v1/perms")
            assert resp.status_code == 200
            pol = resp.json()["policy"]
            assert pol["mode"] == "advanced"
            assert pol["persisted_mode"] == "advanced"
            assert pol["perms_source"] == "persisted"

    try:
        asyncio.run(_run())
    finally:
        runtime.close()


def test_pair_timing_guard_and_pair_check_evidence(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    cfg = GatewayConfig(home_dir=home, enforce_owner_only_acl=False)
    home.mkdir()
    (home / "logs").mkdir()

    # 1. No pending auth request -> exit 3 no_pending_auth_request, no code emitted
    p_ref, rc_ref = run_gateway_pair(cfg, force=False)
    assert rc_ref == 3
    assert p_ref["classification"] == "no_pending_auth_request"
    assert p_ref["code"] is None

    # 2. Insert a pending auth_request -> pair succeeds (exit 0)
    st = GatewayStorage(cfg.db_path)
    now = time.time()
    st.create_client(
        OAuthClientRecord(
            client_id="c1",
            client_secret_hash="h",
            client_name="Gemini",
            redirect_uris=("https://oauth-redirect.googleusercontent.com/r/x",),
            grant_types=("authorization_code",),
            response_types=("code",),
            token_endpoint_auth_method="client_secret_post",
            scope="mcp:tools",
            created_at=now,
            created_ip="127.0.0.1",
        )
    )
    st.create_auth_request(
        AuthRequestRecord(
            req_id="req1",
            client_id="c1",
            redirect_uri="https://oauth-redirect.googleusercontent.com/r/x",
            scope="mcp:tools",
            state="s1",
            code_challenge="a" * 43,
            code_challenge_method="S256",
            resource="https://example.ts.net/mcp",
            created_at=now,
            expires_at=now + 300,
            consumed_at=None,
        )
    )
    st.close()

    p_ok, rc_ok = run_gateway_pair(cfg, force=False)
    assert rc_ok == 0
    assert len(p_ok["code"]) == 9
    # Pairing code MUST NEVER appear in audit log!
    audit_text = cfg.audit_log_path.read_text(encoding="utf-8")
    assert p_ok["code"] not in audit_text

    _live_ok = lambda port, timeout=1.5: (True, {"ok": True}, None)
    # 3. pair --check without token -> waiting_token, exit 2 (UNKNOWN)
    chk1, rc1 = run_gateway_pair_check(cfg, timeout=0.0, interval=0.2, fetch_live_fn=_live_ok)
    assert rc1 == 2
    assert chk1["reason"] == "waiting_token"

    # 4. Issue active token without gateway_ping receipt (only tool.call_started) -> still waiting_ping, exit 2
    st2 = GatewayStorage(cfg.db_path)
    t_tok = time.time() + 1.0
    st2.create_access_token(
        AccessTokenRecord(
            token_hash="th1",
            token_id="tid1",
            client_id="c1",
            scope="mcp:tools",
            resource="https://example.ts.net/mcp",
            refresh_token_hash=None,
            created_at=t_tok,
            expires_at=t_tok + 3600,
            revoked_at=None,
        )
    )
    st2.close()
    audit = AuditLogger(cfg.audit_log_path)
    audit.log("tool.call_started", ok=True, actor="c1", detail={"tool": "gateway_ping"})
    chk2, rc2 = run_gateway_pair_check(cfg, timeout=0.0, interval=0.2, fetch_live_fn=_live_ok)
    assert rc2 == 2
    assert chk2["reason"] == "waiting_ping"

    # 5. Record real tool.receipt for gateway_ping -> exit 0!
    audit.log_tool_receipt(
        task_id="t1",
        call_id="c1",
        tool_name="gateway_ping",
        actor="c1",
        ok=True,
        started_at="2099-01-01T00:00:00Z",
        finished_at="2099-01-01T00:00:01Z",
        duration_ms=10.0,
        args_summary={},
    )
    chk3, rc3 = run_gateway_pair_check(cfg, timeout=0.0, interval=0.2, fetch_live_fn=_live_ok)
    assert rc3 == 0
    assert chk3["state"] == "ok"
    assert chk3["gateway_ping_receipt_at"] is not None


def test_gateway_logs_export_blocks_sensitive_and_exports_clean(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    cfg = GatewayConfig(home_dir=home, enforce_owner_only_acl=False)
    (home / "logs").mkdir(parents=True)

    # Dirty audit log containing raw prompt & pairing code -> export MUST be blocked (exit 3) and file NOT written!
    cfg.audit_log_path.write_text(
        json.dumps({"ts": "2026-12-13T12:00:00Z", "event": "tool.receipt", "ok": True, "detail": {"tool": "gateway_ping"}}) + "\n"
        + json.dumps({"ts": "2026-12-13T12:01:00Z", "event": "bad", "ok": True, "detail": {"prompt": "leak", "note": "A2B3-C4D5"}}) + "\n",
        encoding="utf-8",
    )
    exp_bad = tmp_path / "blocked.jsonl"
    res_b, rc_b = run_gateway_logs(cfg, export_path=exp_bad)
    assert rc_b == 3
    assert res_b["classification"] == "export_blocked"
    assert len(res_b["export"]["blocked_lines"]) == 1
    assert res_b["export"]["blocked_lines"][0]["line"] == 2
    assert not exp_bad.exists()

    # Clean log -> exports cleanly and masks emails
    cfg.audit_log_path.write_text(
        json.dumps({"ts": "2026-12-13T12:00:00Z", "event": "tool.receipt", "ok": True, "detail": {"tool": "gateway_ping", "owner": "alice@example.com"}}) + "\n",
        encoding="utf-8",
    )
    exp_ok = tmp_path / "clean.jsonl"
    res_ok, rc_ok = run_gateway_logs(cfg, export_path=exp_ok)
    assert rc_ok == 0
    assert exp_ok.exists()
    content = exp_ok.read_text(encoding="utf-8")
    assert "alice@example.com" not in content
    assert "[EMAIL]" in content

    # Overwrite refused without --force (exit 64)
    _, rc_ov = run_gateway_logs(cfg, export_path=exp_ok, force=False)
    assert rc_ov == 64


def test_setup_tailscale_step_errors_four_probes_and_rollback(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    save_service_config(home, ServiceConfig(workspace_root=str(tmp_path), port=8790), enforce_acl=False)

    # 1. Not installed -> tailscale_not_installed
    res1, rc1 = run_gateway_setup(
        home,
        "tailscale",
        enforce_acl=False,
        cmd_fn=lambda cmd, timeout=10: (127, "", "not found"),
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc1 == 3
    assert res1["classification"] == "tailscale_not_installed"
    assert res1["doc_url"] is not None

    # 2. Port 443 already occupied by another service (e.g. 8787) -> https_port_in_use
    def _cmd_port_conflict(cmd, timeout=10):
        if cmd[:2] == ["tailscale", "version"]:
            return 0, "1.104.7", ""
        if cmd[:2] == ["tailscale", "status"]:
            return 0, json.dumps({
                "BackendState": "Running",
                "CertDomains": ["box.ts.net"],
                "CurrentTailnet": {"MagicDNSEnabled": True},
                "Self": {"Capabilities": ["funnel", "https"]},
                "Health": [],
            }), ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }), ""
        return 0, "{}", ""

    res2, rc2 = run_gateway_setup(
        home,
        "tailscale",
        https_port=443,
        enforce_acl=False,
        cmd_fn=_cmd_port_conflict,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc2 == 3
    assert res2["classification"] == "tailscale_https_port_in_use"

    # 3. Custom DERP detected -> stops unless --force
    def _cmd_custom_derp(cmd, timeout=10):
        if cmd[:2] == ["tailscale", "version"]:
            return 0, "1.104.7", ""
        if cmd[:2] == ["tailscale", "status"]:
            return 0, json.dumps({
                "BackendState": "Running",
                "CertDomains": ["box.ts.net"],
                "CurrentTailnet": {"MagicDNSEnabled": True},
                "Self": {"Capabilities": ["funnel", "https"]},
                "Health": [],
            }), ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            return 0, "{}", ""
        if cmd[:3] == ["tailscale", "debug", "derp-map"]:
            return 0, json.dumps({"Regions": {"900": {"RegionID": 900, "RegionCode": "custom"}}}), ""
        return 0, "", ""

    res3, rc3 = run_gateway_setup(
        home,
        "tailscale",
        enforce_acl=False,
        cmd_fn=_cmd_custom_derp,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc3 == 3
    assert res3["classification"] == "tailscale_custom_derp_detected"

    # 4. Probe failure triggers rollback to old entry.json and turns off new funnel
    funnel_cmds: list[list[str]] = []
    funnel_on = [False]

    def _cmd_full(cmd, timeout=10):
        funnel_cmds.append(list(cmd))
        if cmd[:2] == ["tailscale", "version"]:
            return 0, "1.104.7", ""
        if cmd[:2] == ["tailscale", "status"]:
            return 0, json.dumps({
                "BackendState": "Running",
                "CertDomains": ["box.ts.net"],
                "CurrentTailnet": {"MagicDNSEnabled": True},
                "Self": {"Capabilities": ["funnel", "https"]},
                "Health": [],
            }), ""
        if cmd[:3] == ["tailscale", "debug", "derp-map"]:
            return 0, json.dumps({"Regions": {"1": {"RegionID": 1}}}), ""
        if cmd[:3] == ["tailscale", "funnel", "--bg"]:
            funnel_on[0] = True
            return 0, "ok", ""
        if "off" in cmd:
            funnel_on[0] = False
            return 0, "off", ""
        if cmd[:3] == ["tailscale", "funnel", "status"]:
            if funnel_on[0]:
                return 0, json.dumps({
                    "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8790"}}}},
                    "AllowFunnel": {"box.ts.net:443": True},
                }), ""
            return 0, "{}", ""
        return 0, "", ""

    def _bad_http(url, method="GET", timeout=10):
        if url.endswith("/health"):
            return 200, json.dumps({"ok": True, "version": "leaked"}), 0.01, None  # leaks extra key!
        return 404, "", 0.01, None

    res4, rc4 = run_gateway_setup(
        home,
        "tailscale",
        enforce_acl=False,
        cmd_fn=_cmd_full,
        http_probe_fn=_bad_http,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 1234),
        probe_retry_delay_s=0.0,
    )
    assert rc4 == 3
    assert res4["classification"] == "probe_failed"
    assert funnel_on[0] is False  # rolled back!
    assert load_entry_config(home).mode == "local"

    # 5. All 4 probes pass -> setup tailscale succeeds!
    def _good_http(url, method="GET", timeout=10):
        if url.endswith("/health"):
            return 200, json.dumps({"ok": True}), 0.01, None
        if url.endswith("/.well-known/oauth-authorization-server"):
            return 200, json.dumps({"issuer": "https://box.ts.net"}), 0.01, None
        if url.endswith("/.well-known/oauth-protected-resource/mcp"):
            return 200, json.dumps({"resource": "https://box.ts.net/mcp"}), 0.01, None
        if url.endswith("/mcp") and method == "POST":
            return 401, "", 0.01, None
        return 404, "", 0.01, None

    res5, rc5 = run_gateway_setup(
        home,
        "tailscale",
        enforce_acl=False,
        cmd_fn=_cmd_full,
        http_probe_fn=_good_http,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
        restart_fn=lambda *a, **kw: (True, None, 1234),
        probe_retry_delay_s=0.0,
    )
    assert rc5 == 0
    assert res5["public_url"] == "https://box.ts.net"
    assert load_entry_config(home).mode == "tailscale"

    # 6. setup local disables funnel and reverts to local
    res6, rc6 = run_gateway_setup(
        home,
        "local",
        enforce_acl=False,
        cmd_fn=_cmd_full,
        fetch_live_fn=lambda port, timeout=1.5: (False, None, None),
    )
    assert rc6 == 0
    assert load_entry_config(home).mode == "local"
    assert "连接器公网不可用" in res6["notice"]


def test_start_stop_status_orchestration_and_corrupt_stop(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()

    # Corrupt permissions.json stops `start` with exit 3 without rewriting!
    permissions_path(home).write_text("{broken", encoding="utf-8")
    r_bad, rc_bad = run_gateway_start(home, enforce_acl=False)
    assert rc_bad == 3
    assert r_bad["classification"] == "perms_config_corrupt"
    assert permissions_path(home).read_text(encoding="utf-8") == "{broken"

    # Fix permissions + explicit invalid workspace (inside home_dir) -> workspace_not_configured
    save_permissions(home, mode="standard", enforce_acl=False)
    bad_ws = home / "inside-home-ws"
    bad_ws.mkdir()
    save_service_config(home, ServiceConfig(workspace_root=str(bad_ws), port=18790, browser_cdp_port=19322), enforce_acl=False)
    r_ws, rc_ws = run_gateway_start(home, enforce_acl=False)
    assert rc_ws == 3
    assert r_ws["classification"] == "workspace_not_configured"

    # Happy start (reuses verified dedicated Chrome, starts gateway, local entry)
    ded_prof = tmp_path / "dedicated-chrome-profile"
    ded_prof.mkdir()
    save_service_config(
        home,
        ServiceConfig(
            workspace_root=str(ws),
            port=18790,
            browser_cdp_port=19322,
            browser_expected_profile=str(ded_prof),
        ),
        enforce_acl=False,
    )
    gw_running = [False]

    def _fake_live(port, timeout=1.5):
        if gw_running[0]:
            return True, {"ok": True, "tool_count": 13}, {"policy": {"mode": "standard"}}
        return False, None, None

    def _fake_restart(h, svc, perms, entry, **kw):
        gw_running[0] = True
        record_managed_pid(h, "gateway", pid=54321, owner="start", enforce_acl=False)
        return True, None, 54321

    r_ok, rc_ok = run_gateway_start(
        home,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda port: (True, True, "Chrome/158"),
        verify_chrome_fn=lambda svc: (True, "profile_verified, account_guard=ok"),
        fetch_live_fn=_fake_live,
        restart_fn=_fake_restart,
    )
    assert rc_ok == 0
    assert r_ok["ok"] is True
    assert r_ok["tool_count"] == 13

    # status returns exit 0 when healthy and preserves original top-level fields
    cfg = GatewayConfig(home_dir=home, enforce_owner_only_acl=False)
    st_res, st_rc = run_gateway_status(
        cfg,
        check_cdp_fn=lambda port: (True, True, "Chrome/158"),
        fetch_live_fn=_fake_live,
    )
    assert st_rc == 0
    assert st_res["service_healthy"] is True
    assert "telemetry_last_seq" in st_res
    assert st_res["service"]["permissions"]["persisted_mode"] == "standard"

    # stop without --yes non-TTY -> exit 64
    _, rc_stop_nc = run_gateway_stop(home, yes=False, is_tty=False, enforce_acl=False)
    assert rc_stop_nc == 64

    # stop --yes stops managed gateway and skips unmanaged Chrome!
    stopped_pids: list[int] = []
    st_stop, rc_stop = run_gateway_stop(
        home,
        yes=True,
        enforce_acl=False,
        terminate_fn=lambda pid: stopped_pids.append(pid) or True,
    )
    assert rc_stop == 0
    chrome_step = next(s for s in st_stop["steps"] if s["service"] == "chrome")
    assert chrome_step["action"] == "skipped_unmanaged"
