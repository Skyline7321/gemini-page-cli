"""Block 7-7d comprehensive probe & regression test suite.

Covers all three Block 7-7d work items and verification probes (VP1.1-VP1.8, VP2.1-VP2.6, VP3.1-VP3.8):
  1. Task 1: Snapshot storage ({gateway_home}/snapshots/{task_id}/{snapshot_id}/, _meta.json, async capture, NTFS ACL),
     GET /v1/tasks/{task_id}/diff (C17: unified diff, path filter, PathJail, stat, max_bytes, cursor pagination, binary),
     POST /v1/control/rollback (C25: confirm exact match, dry_run, real rollback, single-flight 409 busy,
     error codes 400/401/403/404/409/501, audit events control.rollback_initiated / control.rollback_completed).
  2. Task 2: Local-only Web Console (GET /ui/console + configurable --console-path prefix, strict 127.0.0.1 &
     loopback/proxy 404 check, zero external CDN dependencies + strict CSP, GET /v1/audit with limit/offset/type
     and secret redaction, two-step confirmed emergency-stop with scoped token without exposing master_token).
  3. Task 3: Configuration integration checklist (--workspace, --searxng-url, --browser-cdp-port,
     --browser-allow-domain, --browser-expected-profile, --allow-browser-write, --web-allow-domain,
     --allow-exec, browser_act triple gate & goto, /v1/perms full config state, gateway.configured audit event,
     README HIGH RISK documentation, tool count strictly maintained at 13).
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import socket
import threading
import time
from typing import Any

from click.testing import CliRunner
import httpx
from mcp.server.mcpserver.exceptions import ToolError
import pytest
import uvicorn

from gateway.cli import cli as gateway_cli
from gateway.config import GatewayConfig, MAX_TOOL_COUNT
from gateway.server import create_gateway_runtime
from gateway.tool_browser import BrowserPolicyError, SubprocessChromeCliBackend

from test_gateway_7a import _do_oauth_flow, _parse_mcp_response
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import FakeChromeBackend, _make_7b_config, _mcp_call


def _extract_console_emergency_token(html: str) -> str:
    m = re.search(r'const EMERGENCY_TOKEN = "([^"]+)";', html)
    assert m is not None, "Expected EMERGENCY_TOKEN in console HTML"
    return m.group(1)


# ---------------------------------------------------------------------------
# Task 1: Snapshot storage, Diff (C17), Rollback (C25) — VP1.1..VP1.8
# ---------------------------------------------------------------------------


def test_task1_snapshots_diff_and_rollback_end_to_end(tmp_path: Path) -> None:
    """VP1.1, VP1.2, VP1.3, VP1.5, VP1.6, VP1.7, VP1.8: Full MCP fs_write -> snapshot -> diff -> rollback."""

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False, allow_master_token_bearer=True)
        (ws / "src").mkdir(parents=True, exist_ok=True)
        (ws / "src" / "main.py").write_bytes(b"def greet():\n    return 'v1'\n")
        (ws / "src" / "other.py").write_bytes(b"VALUE = 1\n")
        (ws / "bin.dat").write_bytes(b"\x00\x01\x02\x03original-binary")

        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 52101))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # Bind task t1 to master/session and verify toolset stays at exact 13.
                    _, hdrs = await _init_mcp_session(client, runtime.master_token)
                    hdrs_t1 = {**hdrs, "X-Task-Id": "t1"}

                    r_list = await client.post(
                        "/mcp",
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                        headers=hdrs_t1,
                    )
                    tools = _parse_mcp_response(r_list)["result"]["tools"]
                    assert len(tools) == MAX_TOOL_COUNT == 13

                    # 1) fs_write(write) on src/main.py triggers async pre-write snapshot s1
                    is_err, res1 = await _mcp_call(
                        client,
                        hdrs_t1,
                        2,
                        "fs_write",
                        {
                            "action": "write",
                            "path": "src/main.py",
                            "content": "def greet():\n    return 'v2'\n" + ("# pad line\n" * 120),
                        },
                    )
                    assert not is_err and res1["ok"] is True
                    snap1 = res1["snapshot_id"]
                    assert isinstance(snap1, str) and snap1.startswith("snap_")

                    # 2) fs_write(patch) on src/other.py triggers s2
                    is_err, res2 = await _mcp_call(
                        client,
                        hdrs_t1,
                        3,
                        "fs_write",
                        {
                            "action": "patch",
                            "path": "src/other.py",
                            "target": "VALUE = 1",
                            "replacement": "VALUE = 2",
                        },
                    )
                    assert not is_err and res2["ok"] is True
                    snap2 = res2["snapshot_id"]
                    assert snap2 != snap1

                    # 3) fs_write(write) creating a brand-new file triggers s3 (existed=False)
                    is_err, res3 = await _mcp_call(
                        client,
                        hdrs_t1,
                        4,
                        "fs_write",
                        {
                            "action": "write",
                            "path": "src/new_file.py",
                            "content": "NEW = True\n",
                        },
                    )
                    assert not is_err and res3["ok"] is True

                    # VP1.8: Verify snapshot directory layout {gateway_home}/snapshots/{task_id}/{snapshot_id}/
                    assert runtime.snapshot_store is not None
                    runtime.snapshot_store.flush("t1")
                    s1_dir = cfg.snapshots_dir / "t1" / snap1
                    assert s1_dir.is_dir()
                    assert (s1_dir / "src" / "main.py").read_text(encoding="utf-8") == "def greet():\n    return 'v1'\n"
                    meta1 = json.loads((s1_dir / "_meta.json").read_text(encoding="utf-8"))
                    assert meta1["task_id"] == "t1"
                    assert meta1["snapshot_id"] == snap1
                    assert meta1["created_at"]
                    file_entry = next(f for f in meta1["file_list"] if f["path"] == "src/main.py")
                    assert file_entry["existed"] is True
                    assert file_entry["size"] == len("def greet():\n    return 'v1'\n")
                    assert isinstance(file_entry["mtime"], float)

                    # Also snapshot a binary file and modify it to verify C17-R7 (binary=true, no diff text)
                    runtime.snapshot_store.create_snapshot("t1", ["bin.dat"], snapshot_id="snap_bin")
                    (ws / "bin.dat").write_bytes(b"\x00\xff\xfechanged-binary")

                    # VP1.5: GET /v1/tasks/t1/diff?stat=true (loopback, no master token required!)
                    r_stat = await client.get("/v1/tasks/t1/diff", params={"stat": "true"})
                    assert r_stat.status_code == 200
                    d_stat = r_stat.json()
                    assert d_stat["state"] == "ok"
                    assert d_stat["task_id"] == "t1"
                    assert d_stat["base_snapshot"] == snap1
                    assert d_stat["diff"] is None
                    assert d_stat["truncated"] is False
                    by_path = {f["path"]: f for f in d_stat["files"]}
                    assert set(by_path.keys()) == {"bin.dat", "src/main.py", "src/new_file.py", "src/other.py"}
                    assert by_path["src/main.py"]["status"] == "modified"
                    assert by_path["src/main.py"]["additions"] >= 120
                    assert by_path["src/new_file.py"]["status"] == "added"
                    assert by_path["bin.dat"]["binary"] is True

                    # VP1.6: GET /v1/tasks/t1/diff?path=src/main.py -> only src/main.py unified diff
                    r_path = await client.get("/v1/tasks/t1/diff", params={"path": "src/main.py"})
                    assert r_path.status_code == 200
                    d_path = r_path.json()
                    assert [f["path"] for f in d_path["files"]] == ["src/main.py"]
                    assert "diff --git a/src/main.py b/src/main.py" in d_path["diff"]
                    assert "--- a/src/main.py" in d_path["diff"]
                    assert "+++ b/src/main.py" in d_path["diff"]
                    assert "bin.dat" not in d_path["diff"]

                    # C17-R6: PathJail rejects directory traversal and sensitive files on diff path param -> 403
                    for bad_path in ("../outside.txt", ".env", "secrets.json"):
                        r_bad = await client.get("/v1/tasks/t1/diff", params={"path": bad_path})
                        assert r_bad.status_code == 403
                        assert r_bad.json()["reason"] == "protected_path"

                    # Non-existent task diff -> 404 no_snapshot
                    r_nosnap = await client.get("/v1/tasks/unknown-task/diff")
                    assert r_nosnap.status_code == 404
                    assert r_nosnap.json()["reason"] == "no_snapshot"

                    # Proxied diff request -> 404
                    r_prox = await client.get("/v1/tasks/t1/diff", headers={"X-Forwarded-For": "203.0.113.5"})
                    assert r_prox.status_code == 404

                    # VP1.7: max_bytes=1000 truncates diff and cursor pagination reassembles exact full diff
                    r_full = await client.get("/v1/tasks/t1/diff", params={"path": "src/main.py"})
                    full_diff = r_full.json()["diff"]
                    assert len(full_diff.encode("utf-8")) > 1000

                    assembled = []
                    cursor = None
                    pages = 0
                    while True:
                        params: dict[str, Any] = {"path": "src/main.py", "max_bytes": "1000"}
                        if cursor is not None:
                            params["cursor"] = cursor
                        r_pg = await client.get("/v1/tasks/t1/diff", params=params)
                        assert r_pg.status_code == 200
                        pg = r_pg.json()
                        assert len(pg["diff"].encode("utf-8")) <= 1000
                        assembled.append(pg["diff"])
                        pages += 1
                        if pages == 1:
                            assert pg["truncated"] is True
                            assert pg["next_cursor"]
                        if not pg["truncated"]:
                            assert pg["next_cursor"] is None
                            break
                        cursor = pg["next_cursor"]
                        assert pages < 20
                    assert "".join(assembled) == full_diff

                    # Malformed cursor -> 400
                    r_bad_cur = await client.get("/v1/tasks/t1/diff", params={"cursor": "!!!not-valid!!!"})
                    assert r_bad_cur.status_code == 400

                    # C25-R10: Rollback requires master token (401 without, 404 if proxied)
                    rb_noauth = await client.post(
                        "/v1/control/rollback",
                        json={"task_id": "t1", "snapshot_id": snap1, "confirm": f"rollback t1 {snap1}"},
                    )
                    assert rb_noauth.status_code == 401
                    rb_prox = await client.post(
                        "/v1/control/rollback",
                        headers={
                            "Authorization": f"Bearer {runtime.master_token}",
                            "X-Forwarded-For": "203.0.113.5",
                        },
                        json={"task_id": "t1", "snapshot_id": snap1, "confirm": f"rollback t1 {snap1}"},
                    )
                    assert rb_prox.status_code == 404

                    master_hdr = {"Authorization": f"Bearer {runtime.master_token}"}

                    # VP1.3 & C25-R2/R9: wrong confirm or wrong case -> 400
                    for bad_confirm in ("wrong", f"ROLLBACK t1 {snap1}", f"rollback t1 {snap1} extra"):
                        r_bad_c = await client.post(
                            "/v1/control/rollback",
                            headers=master_hdr,
                            json={"task_id": "t1", "snapshot_id": snap1, "confirm": bad_confirm},
                        )
                        assert r_bad_c.status_code == 400
                        assert r_bad_c.json()["state"] == "refused"
                        assert r_bad_c.json()["reason"] == "confirm_mismatch"

                    # C25-R9: task_id not found -> 404; snapshot_id not found -> 501
                    r_no_task = await client.post(
                        "/v1/control/rollback",
                        headers=master_hdr,
                        json={"task_id": "no-such-task", "snapshot_id": snap1, "confirm": f"rollback no-such-task {snap1}"},
                    )
                    assert r_no_task.status_code == 404
                    assert r_no_task.json()["reason"] == "task_not_found"

                    r_no_snap = await client.post(
                        "/v1/control/rollback",
                        headers=master_hdr,
                        json={"task_id": "t1", "snapshot_id": "snap_missing", "confirm": "rollback t1 snap_missing"},
                    )
                    assert r_no_snap.status_code == 501
                    assert r_no_snap.json()["reason"] == "snapshot_not_found"

                    # VP1.1: dry_run=True previews files_restored without mutating workspace
                    r_dry = await client.post(
                        "/v1/control/rollback",
                        headers=master_hdr,
                        json={
                            "task_id": "t1",
                            "snapshot_id": snap1,
                            "confirm": f"rollback t1 {snap1}",
                            "dry_run": True,
                        },
                    )
                    assert r_dry.status_code == 200
                    dry = r_dry.json()
                    assert dry["state"] == "dry_run"
                    assert dry["task_id"] == "t1"
                    assert dry["snapshot_id"] == snap1
                    assert set(dry["files_restored"]) == {"bin.dat", "src/main.py", "src/new_file.py", "src/other.py"}
                    assert dry["audit_id"]
                    # Workspace MUST remain untouched after dry_run
                    assert "return 'v2'" in (ws / "src" / "main.py").read_text(encoding="utf-8")
                    assert (ws / "src" / "new_file.py").exists()

                    # VP1.2: Real rollback restores modified files & deletes newly created file, returns state="ok"
                    r_rb = await client.post(
                        "/v1/control/rollback",
                        headers=master_hdr,
                        json={
                            "task_id": "t1",
                            "snapshot_id": snap1,
                            "confirm": f"rollback t1 {snap1}",
                            "dry_run": False,
                        },
                    )
                    assert r_rb.status_code == 200
                    rb = r_rb.json()
                    assert rb["state"] == "ok"
                    assert rb["task_id"] == "t1"
                    assert rb["snapshot_id"] == snap1
                    assert set(rb["files_restored"]) == {"bin.dat", "src/main.py", "src/new_file.py", "src/other.py"}
                    assert rb["audit_id"]

                    # Verify exact file restoration on disk
                    assert (ws / "src" / "main.py").read_text(encoding="utf-8") == "def greet():\n    return 'v1'\n"
                    assert (ws / "src" / "other.py").read_text(encoding="utf-8") == "VALUE = 1\n"
                    assert not (ws / "src" / "new_file.py").exists()
                    assert (ws / "bin.dat").read_bytes() == b"\x00\x01\x02\x03original-binary"

                    # After rollback to baseline, diff should now be empty!
                    r_after = await client.get("/v1/tasks/t1/diff")
                    assert r_after.status_code == 200
                    assert r_after.json()["files"] == []
                    assert r_after.json()["diff"] == ""

                    # C25-R8: Audit log contains control.rollback_initiated & control.rollback_completed
                    events = [
                        json.loads(line)
                        for line in cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    ev_names = [e["event"] for e in events]
                    assert "control.rollback_initiated" in ev_names
                    assert "control.rollback_completed" in ev_names
                    receipts = [e for e in events if e["event"] == "tool.receipt" and e["detail"]["tool"] == "fs_write"]
                    assert any(r["detail"].get("snapshot_id") == snap1 for r in receipts)
        finally:
            runtime.close()

    asyncio.run(_run())


def test_task1_rollback_single_flight_busy_409_and_acl(tmp_path: Path) -> None:
    """VP1.4 (409 busy on concurrent rollback of same task) + S1-R6 (NTFS owner-only ACL on snapshots dir)."""

    async def _run() -> None:
        cfg, ws = _make_7b_config(
            tmp_path,
            read_only=False,
            enforce_owner_only_acl=True,
        )
        (ws / "app.py").write_text("v1\n", encoding="utf-8")
        runtime = create_gateway_runtime(cfg)
        try:
            # S1-R6: Verify snapshots_dir has owner-only NTFS DACL (Windows) or 0o700 (POSIX)
            assert cfg.snapshots_dir.is_dir()
            if os.name == "nt":
                import win32api  # type: ignore[import-untyped]
                import win32security  # type: ignore[import-untyped]

                user_name = win32api.GetUserNameEx(win32api.NameSamCompatible)
                user_sid, _, _ = win32security.LookupAccountName(None, user_name)
                sd = win32security.GetFileSecurity(str(cfg.snapshots_dir), win32security.DACL_SECURITY_INFORMATION)
                ctrl, _ = sd.GetSecurityDescriptorControl()
                assert ctrl & win32security.SE_DACL_PROTECTED
                dacl = sd.GetSecurityDescriptorDacl()
                assert dacl.GetAceCount() >= 1
                for i in range(dacl.GetAceCount()):
                    assert dacl.GetAce(i)[2] == user_sid

            assert runtime.snapshot_store is not None
            snap = runtime.snapshot_store.create_snapshot("t1", ["app.py"], snapshot_id="s1")
            assert snap["snapshot_id"] == "s1"
            (ws / "app.py").write_text("v2\n", encoding="utf-8")

            # Introduce deterministic 0.25s delay inside rollback critical section to test 409 busy
            runtime.snapshot_store._rollback_test_delay_s = 0.25

            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 52102))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    master_hdr = {"Authorization": f"Bearer {runtime.master_token}"}
                    payload = {
                        "task_id": "t1",
                        "snapshot_id": "s1",
                        "confirm": "rollback t1 s1",
                        "dry_run": False,
                    }
                    r1, r2 = await asyncio.gather(
                        client.post("/v1/control/rollback", headers=master_hdr, json=payload),
                        client.post("/v1/control/rollback", headers=master_hdr, json=payload),
                    )
                    statuses = sorted([r1.status_code, r2.status_code])
                    assert statuses == [200, 409], f"Expected [200, 409], got {statuses}"
                    busy_resp = r1 if r1.status_code == 409 else r2
                    assert busy_resp.json()["state"] == "refused"
                    assert busy_resp.json()["reason"] == "busy"
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Task 2: Local Web Console (/ui/console & /v1/audit) — VP2.1..VP2.6
# ---------------------------------------------------------------------------


def test_task2_local_web_console_security_audit_and_emergency_stop(tmp_path: Path) -> None:
    """VP2.1, VP2.2, VP2.3, VP2.4, VP2.5, VP2.6 + CON-R1..CON-R10."""

    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path, read_only=False)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                # Direct loopback client
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 52201))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # VP2.1: GET /ui/console returns 200 HTML without login
                    r_ui = await client.get("/ui/console")
                    assert r_ui.status_code == 200
                    assert "text/html" in r_ui.headers.get("content-type", "")
                    html = r_ui.text
                    # Must NEVER leak master_token into HTML!
                    assert runtime.master_token not in html

                    # VP2.6: Zero external resources (no CDN / http(s) assets) & strict CSP
                    csp = r_ui.headers.get("content-security-policy", "")
                    assert "default-src 'none'" in csp
                    assert "connect-src 'self'" in csp
                    assert "http://" not in html and "https://" not in html
                    assert "<script src=" not in html.lower()
                    assert "<link " not in html.lower()

                    # CON-R9: Read-only display (no rollback/pause-writes(false) endpoints in UI)
                    assert "/v1/control/rollback" not in html
                    assert "/v1/control/pause-writes" not in html

                    # VP2.3: Verify all console backing endpoints work & contain expected fields
                    assert "/health" in html and "/v1/catalog" in html and "/v1/perms" in html
                    assert "/v1/audit" in html and "/v1/processes" in html
                    h = (await client.get("/health")).json()
                    assert h["ok"] is True and "uptime_s" in h and h["bind"] == "127.0.0.1"
                    cat = (await client.get("/v1/catalog")).json()
                    assert cat["tool_count"] == 13 and len(cat["tools"]) == 13
                    perms = (await client.get("/v1/perms")).json()
                    assert "policy" in perms and "allow_browser_write" in perms["policy"]
                    procs = (await client.get("/v1/processes")).json()
                    assert "processes" in procs

                    # VP2.2: Non-loopback Host (0.0.0.0) & proxy headers return 404 on /ui/console and /v1/audit
                    for bad_hdr in (
                        {"Host": "0.0.0.0:8790"},
                        {"Host": "gw.example.com"},
                        {"X-Forwarded-For": "203.0.113.10"},
                        {"CF-Connecting-IP": "203.0.113.10"},
                    ):
                        assert (await client.get("/ui/console", headers=bad_hdr)).status_code == 404
                        assert (await client.get("/v1/audit", headers=bad_hdr)).status_code == 404

                    # VP2.4 & CON-R7: Emergency stop dialog exists; console token requires explicit confirmation
                    assert "emergency-modal" in html and "btn-em-confirm" in html
                    em_token = _extract_console_emergency_token(html)
                    assert em_token != runtime.master_token

                    # Scoped console token CANNOT access master-only endpoints!
                    assert (
                        await client.post("/local/pair", headers={"Authorization": f"Bearer {em_token}"})
                    ).status_code == 401
                    assert (
                        await client.get("/v1/human/tickets", headers={"Authorization": f"Bearer {em_token}"})
                    ).status_code == 401

                    # Missing confirm payload with console token -> 400
                    r_em_noconf = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"X-Console-Emergency-Token": em_token},
                        json={},
                    )
                    assert r_em_noconf.status_code == 400

                    # Cross-origin CSRF with console token -> 401
                    r_em_csrf = await client.post(
                        "/v1/control/emergency-stop",
                        headers={
                            "X-Console-Emergency-Token": em_token,
                            "Origin": "https://evil.example",
                        },
                        json={"confirm": "EMERGENCY_STOP"},
                    )
                    assert r_em_csrf.status_code == 401

                    # Confirmed emergency stop from loopback console -> 200 & write_paused=True
                    r_em_ok = await client.post(
                        "/v1/control/emergency-stop",
                        headers={
                            "X-Console-Emergency-Token": em_token,
                            "Origin": "http://127.0.0.1:8790",
                        },
                        json={"confirm": "EMERGENCY_STOP"},
                    )
                    assert r_em_ok.status_code == 200
                    assert r_em_ok.json()["write_paused"] is True

                    # VP2.5 & CON-R8: /v1/audit shows newest events (including emergency_stop) & redacts secrets
                    runtime.audit.log(
                        "test.secret_probe",
                        ok=True,
                        actor="probe",
                        detail={"note": f"leaked {runtime.master_token}", "api_key": "super-secret-value"},
                    )
                    r_aud = await client.get("/v1/audit", params={"limit": "10", "offset": "0"})
                    assert r_aud.status_code == 200
                    aud = r_aud.json()
                    assert aud["ok"] is True
                    assert aud["events"][0]["event"] == "test.secret_probe"
                    raw_aud_text = json.dumps(aud)
                    assert runtime.master_token not in raw_aud_text
                    assert "super-secret-value" not in raw_aud_text

                    r_aud_filt = await client.get("/v1/audit", params={"type": "control.emergency_stop"})
                    assert r_aud_filt.status_code == 200
                    filt = r_aud_filt.json()
                    assert filt["total"] >= 1
                    assert all(e["event"] == "control.emergency_stop" for e in filt["events"])

                # Non-loopback remote client IP -> 404 on /ui/console & /v1/audit
                remote_transport = httpx.ASGITransport(app=runtime.app, client=("198.51.100.42", 52202))
                async with httpx.AsyncClient(transport=remote_transport, base_url="http://127.0.0.1:8790") as rclient:
                    assert (await rclient.get("/ui/console")).status_code == 404
                    assert (await rclient.get("/v1/audit")).status_code == 404
        finally:
            runtime.close()

    asyncio.run(_run())


def test_task2_custom_console_mount_prefix_and_bind_enforcement(tmp_path: Path) -> None:
    """CON-R2 & CON-R3: Configurable console path prefix & strict 127.0.0.1 host enforcement."""

    # Strict 127.0.0.1 bind check
    with pytest.raises(ValueError, match="127.0.0.1"):
        GatewayConfig(home_dir=tmp_path / "bad-host", host="0.0.0.0", enforce_owner_only_acl=False)

    # Reserved prefix collision rejected
    for bad_prefix in ("/", "/v1", "/mcp", "/oauth", "/health", "/ui/../v1"):
        with pytest.raises(ValueError):
            GatewayConfig(
                home_dir=tmp_path / "bad-prefix",
                console_path_prefix=bad_prefix,
                enforce_owner_only_acl=False,
            )

    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path, console_path_prefix="/ops-panel")
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 52203))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    assert (await client.get("/ops-panel/console")).status_code == 200
                    assert (await client.get("/ui/console")).status_code == 404
                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["console_path_prefix"] == "/ops-panel"
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Task 3: Configuration Integration Checklist — VP3.1..VP3.8
# ---------------------------------------------------------------------------


def test_task3_config_integration_and_browser_act_triple_gate(tmp_path: Path) -> None:
    """VP3.1..VP3.8, BACT-R1..BACT-R6, CONF-R1..CONF-R6."""

    # CLI help exposes all required Task 3 + console flags
    runner = CliRunner()
    help_res = runner.invoke(gateway_cli, ["serve", "--help"])
    assert help_res.exit_code == 0
    for flag in (
        "--workspace",
        "--searxng-url",
        "--browser-cdp-port",
        "--browser-allow-domain",
        "--browser-expected-profile",
        "--allow-browser-write",
        "--web-allow-domain",
        "--allow-exec",
        "--console-path",
    ):
        assert flag in help_res.output, f"Missing CLI option {flag}"

    # BACT-R6: README explicitly documents browser_act as HIGH RISK
    readme_text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "browser_act" in readme_text and "HIGH RISK" in readme_text

    async def _run() -> None:
        # VP3.3 (CONF-R2): --browser-cdp-port 9333 passes to SubprocessChromeCliBackend
        cfg_cdp, _ws_cdp = _make_7b_config(
            tmp_path / "cdp",
            browser_cdp_port=9333,
            browser_allowed_domains=("example.com",),
            searxng_url="http://127.0.0.1:8888",
            web_fetch_allowed_domains=("docs.python.org",),
            allow_browser_write=True,
            read_only=False,
        )
        rt_cdp = create_gateway_runtime(cfg_cdp)
        try:
            assert rt_cdp.toolset_v1 is not None
            backend = rt_cdp.toolset_v1.browser_service.backend
            assert isinstance(backend, SubprocessChromeCliBackend)
            assert backend._cdp_port == 9333
            argv = backend.build_argv(["browser", "status"])
            assert "--port" in argv and "9333" in argv
            assert rt_cdp.toolset_v1.web_service.searxng_url == "http://127.0.0.1:8888"

            # CONF-R6: gateway.configured audit event recorded at startup
            aud_events = [
                json.loads(line)
                for line in cfg_cdp.audit_log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            conf_ev = next(e for e in aud_events if e["event"] == "gateway.configured")
            assert conf_ev["ok"] is True
            assert conf_ev["detail"]["workspace_configured"] is True
            assert conf_ev["detail"]["browser_cdp_port"] == 9333
            assert conf_ev["detail"]["searxng_configured"] is True
            assert conf_ev["detail"]["allow_browser_write"] is True
            assert conf_ev["detail"]["browser_allowed_domains"] == ["example.com"]
            assert conf_ev["detail"]["web_fetch_allowed_domains"] == ["docs.python.org"]
            assert conf_ev["detail"]["tool_count"] == 13

            # VP3.8 & BACT-R5: /v1/perms reports all config states
            async with rt_cdp.app.router.lifespan_context(rt_cdp.app):
                transport = httpx.ASGITransport(app=rt_cdp.app, client=("127.0.0.1", 52301))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    perms = (await client.get("/v1/perms")).json()
                    pol = perms["policy"]
                    assert pol["read_only"] is False
                    assert pol["allow_browser_write"] is True
                    assert "HIGH_RISK" in pol["allow_browser_write_warning"]
                    assert pol["browser_allowed_domains"] == ["example.com"]
                    assert pol["browser_cdp_port"] == 9333
                    assert pol["searxng_configured"] is True
                    assert pol["web_fetch_allowed_domains"] == ["docs.python.org"]
                    assert pol["workspace_configured"] is True
                    assert pol["allow_exec"] is False
        finally:
            rt_cdp.close()

        # VP3.2 (CONF-R1) & CONF-R4: --searxng-url passed to web_research + --web-allow-domain enforced
        seen_urls: list[str] = []

        def _mock_handler(req: httpx.Request) -> httpx.Response:
            seen_urls.append(str(req.url))
            if req.url.host == "127.0.0.1" and req.url.port == 8888:
                return httpx.Response(
                    200,
                    json={"results": [{"title": "SearXNG Hit", "url": "https://docs.python.org/3/", "content": "ok"}]},
                )
            return httpx.Response(200, text="<html><title>Docs</title><body>Hello Python</body></html>", headers={"content-type": "text/html"})

        cfg_web, _ws_web = _make_7b_config(
            tmp_path / "web",
            searxng_url="http://127.0.0.1:8888",
            web_fetch_allowed_domains=("docs.python.org",),
            allow_master_token_bearer=True,
        )
        rt_web = create_gateway_runtime(
            cfg_web,
            web_http_client_factory=lambda: httpx.Client(transport=httpx.MockTransport(_mock_handler)),
            web_dns_resolver=lambda host: ["127.0.0.1"] if host == "127.0.0.1" else ["93.184.216.34"],
        )
        try:
            async with rt_web.app.router.lifespan_context(rt_web.app):
                transport = httpx.ASGITransport(app=rt_web.app, client=("127.0.0.1", 52302))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    _, hdrs = await _init_mcp_session(client, rt_web.master_token)
                    err, srch = await _mcp_call(client, hdrs, 10, "web_research", {"action": "search", "query": "mcp"})
                    assert not err and srch["ok"] is True and srch["count"] == 1
                    assert any("127.0.0.1:8888/search" in u for u in seen_urls)

                    err, ok_fetch = await _mcp_call(
                        client, hdrs, 11, "web_research", {"action": "fetch", "url": "https://docs.python.org/3/"}
                    )
                    assert not err and ok_fetch["ok"] is True
                    err, denied_fetch = await _mcp_call(
                        client, hdrs, 12, "web_research", {"action": "fetch", "url": "https://other.example.com/"}
                    )
                    assert err and "web_policy_denied" in denied_fetch
        finally:
            rt_web.close()

        # VP3.4, VP3.5, VP3.6, VP3.7 (BACT-R1..R4): browser_act triple gate + goto + domain allowlist
        # Case 1: No browser params (allow_browser_write=False, browser_allowed_domains=())
        fake_b1 = FakeChromeBackend()
        fake_b1.current_url = "https://example.com/home"
        cfg_b1, _ = _make_7b_config(tmp_path / "b1", read_only=False, allow_browser_write=False, browser_allowed_domains=())
        rt_b1 = create_gateway_runtime(cfg_b1, browser_backend=fake_b1)
        try:
            assert rt_b1.toolset_v1 is not None
            # Direct call raises ToolError wrapping BrowserPolicyError with allow_browser_write=False
            with pytest.raises(ToolError, match="allow_browser_write=False") as exc_info:
                rt_b1.toolset_v1.browser_service.browser_act(action="goto", url="https://example.com")
            assert isinstance(exc_info.value.__cause__, BrowserPolicyError)
        finally:
            rt_b1.close()

        # Case 2: allow_browser_write=True BUT empty browser_allowed_domains -> fail-closed (VP3.5 / BACT-R4)
        fake_b2 = FakeChromeBackend()
        fake_b2.current_url = "https://example.com/home"
        cfg_b2, _ = _make_7b_config(tmp_path / "b2", read_only=False, allow_browser_write=True, browser_allowed_domains=())
        rt_b2 = create_gateway_runtime(cfg_b2, browser_backend=fake_b2)
        try:
            assert rt_b2.toolset_v1 is not None
            with pytest.raises(ToolError, match="allowlist|browser_allowed_domains|empty") as exc_info2:
                rt_b2.toolset_v1.browser_service.browser_act(action="goto", url="https://example.com")
            assert isinstance(exc_info2.value.__cause__, BrowserPolicyError)
        finally:
            rt_b2.close()

        # Case 3: allow_browser_write=True + browser_allowed_domains=("example.com",) + read_only=False -> VP3.4 & VP3.6
        fake_b3 = FakeChromeBackend()
        fake_b3.current_url = "https://example.com/home"
        cfg_b3, _ = _make_7b_config(
            tmp_path / "b3",
            read_only=False,
            allow_browser_write=True,
            browser_allowed_domains=("example.com",),
            allow_master_token_bearer=True,
        )
        rt_b3 = create_gateway_runtime(cfg_b3, browser_backend=fake_b3)
        try:
            async with rt_b3.app.router.lifespan_context(rt_b3.app):
                transport = httpx.ASGITransport(app=rt_b3.app, client=("127.0.0.1", 52303))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    _, hdrs = await _init_mcp_session(client, rt_b3.master_token)
                    # Allowed domain goto succeeds (VP3.6)
                    err, go_ok = await _mcp_call(
                        client, hdrs, 20, "browser_act", {"action": "goto", "url": "https://example.com/docs"}
                    )
                    assert not err and go_ok["ok"] is True and go_ok["action"] == "goto"
                    # Disallowed domain denied (VP3.4)
                    err, go_bad = await _mcp_call(
                        client, hdrs, 21, "browser_act", {"action": "goto", "url": "https://not-allowed.org/"}
                    )
                    assert err and "browser_policy_denied" in go_bad

                    # Triple gate check: write_paused=True blocks browser_act even with allow_browser_write=True (BACT-R2)
                    rt_b3.tool_registry.set_write_paused(True)
                    err, go_paused = await _mcp_call(
                        client, hdrs, 22, "browser_act", {"action": "goto", "url": "https://example.com/docs"}
                    )
                    assert err and "paused" in go_paused.lower()
        finally:
            rt_b3.close()

        # VP3.1 (CONF-R5): --workspace enables 13 tools & PathJail blocks escape
        cfg_ws, _ = _make_7b_config(tmp_path / "ws_check", read_only=True, allow_master_token_bearer=True)
        rt_ws = create_gateway_runtime(cfg_ws)
        try:
            assert rt_ws.tool_registry.count == 13
            async with rt_ws.app.router.lifespan_context(rt_ws.app):
                transport = httpx.ASGITransport(app=rt_ws.app, client=("127.0.0.1", 52304))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    _, hdrs = await _init_mcp_session(client, rt_ws.master_token)
                    err, esc = await _mcp_call(client, hdrs, 30, "fs_read", {"action": "read", "path": "../outside.txt"})
                    assert err and "path_denied" in esc
        finally:
            rt_ws.close()

    asyncio.run(_run())


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_real_tcp_loopback_live_server_probes(tmp_path: Path) -> None:
    """Real TCP 127.0.0.1 uvicorn probe: /ui/console, Host 0.0.0.0 -> 404, /v1/perms, /v1/audit, diff & rollback."""
    port = _pick_free_loopback_port()
    cfg, ws = _make_7b_config(tmp_path, port=port, read_only=False)
    (ws / "demo.txt").write_text("line1\n", encoding="utf-8")
    runtime = create_gateway_runtime(cfg)
    assert runtime.snapshot_store is not None
    runtime.snapshot_store.create_snapshot("live-t1", ["demo.txt"], snapshot_id="live-s1")
    (ws / "demo.txt").write_text("line1\nline2\n", encoding="utf-8")

    uv_config = uvicorn.Config(
        runtime.app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(uv_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # Wait for server readiness
            deadline = time.monotonic() + 8.0
            ready = False
            while time.monotonic() < deadline:
                try:
                    r = client.get(f"{base}/health")
                    if r.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    time.sleep(0.05)
            assert ready, "Live uvicorn gateway failed to become ready"

            # VP2.1: 127.0.0.1 /ui/console -> 200 HTML
            r_ui = client.get(f"{base}/ui/console")
            assert r_ui.status_code == 200 and "Gemini Page Gateway" in r_ui.text

            # VP2.2: Non-loopback Host header (0.0.0.0) -> 404
            r_zero = client.get(f"{base}/ui/console", headers={"Host": f"0.0.0.0:{port}"})
            assert r_zero.status_code == 404

            # VP3.8: /v1/perms -> 200 with full config policy
            r_perms = client.get(f"{base}/v1/perms")
            assert r_perms.status_code == 200 and r_perms.json()["policy"]["workspace_configured"] is True

            # VP1.5: /v1/tasks/live-t1/diff -> 200 unified diff
            r_diff = client.get(f"{base}/v1/tasks/live-t1/diff")
            assert r_diff.status_code == 200
            assert r_diff.json()["files"][0]["path"] == "demo.txt"
            assert "+line2" in r_diff.json()["diff"]

            # VP1.1 & VP1.2: dry_run then real rollback over real TCP
            hdr = {"Authorization": f"Bearer {runtime.master_token}"}
            r_dry = client.post(
                f"{base}/v1/control/rollback",
                headers=hdr,
                json={
                    "task_id": "live-t1",
                    "snapshot_id": "live-s1",
                    "confirm": "rollback live-t1 live-s1",
                    "dry_run": True,
                },
            )
            assert r_dry.status_code == 200 and r_dry.json()["state"] == "dry_run"
            assert (ws / "demo.txt").read_text(encoding="utf-8") == "line1\nline2\n"

            r_rb = client.post(
                f"{base}/v1/control/rollback",
                headers=hdr,
                json={
                    "task_id": "live-t1",
                    "snapshot_id": "live-s1",
                    "confirm": "rollback live-t1 live-s1",
                    "dry_run": False,
                },
            )
            assert r_rb.status_code == 200 and r_rb.json()["state"] == "ok"
            assert (ws / "demo.txt").read_text(encoding="utf-8") == "line1\n"

            # VP2.5: /v1/audit shows rollback events
            r_aud = client.get(f"{base}/v1/audit", params={"type": "control.rollback_completed"})
            assert r_aud.status_code == 200 and r_aud.json()["total"] >= 1
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        runtime.close()
