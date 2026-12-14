"""Block 7-7c security recovery real-probe regression test suite.

Covers all three Block 7-7c security recovery work items using real MCP calls,
real binaries (`pytest`, `python`, `git`, `rg`), real Windows `mklink /J` junctions,
real Windows `CreateRestrictedToken` + Low Mandatory Level (`S-1-16-4096`) + Job Object
probes, and real background process orphan cleanup:
  1. B3: `--allow-exec` execution isolation (Fallback 1 mainline + degrade ladder + audit)
  2. O7: `PathJail` per-segment handle verification (`FILE_FLAG_OPEN_REPARSE_POINT` / `O_NOFOLLOW`) & TOCTOU defense
  3. Hermes recheck 2 residuals:
     - S12: Sequential overlapping quantifier static check + isolated regex concurrency semaphore (3)
     - N5: `git diff` / `git log -p` / `git show` sensitive pathspec & output-layer filtering (incl. binary diffs)
     - N9: `git grep -C 3` / `git grep -c` / `git log --pretty=format:%H` false-rejection fixes +
           search output filter false-positive fixes + `rg --json` / `git grep` binary filename protection
     - S2: Periodic orphan PID scan (configurable, default 60s) + `s2.orphan_cleaned` audit log
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

import httpx
from mcp.server.mcpserver.exceptions import ToolError
import pytest

from gateway.audit import AuditLogger
from gateway.config import GatewayConfig
import gateway.path_jail as path_jail_mod
from gateway.path_jail import PathJail, PathJailError
from gateway.server import create_gateway_runtime
import gateway.tool_files as tool_files_mod
from gateway.tool_files import (
    REGEX_GREP_MAX_CONCURRENT,
    WorkspaceFileTools,
    _check_regex_redos_safe,
)
from gateway.tool_runner import (
    CommandPolicy,
    CommandPolicyError,
    DEFAULT_ORPHAN_SCAN_INTERVAL_S,
    ProcessManager,
    _filter_sensitive_git_diff_output,
    _filter_sensitive_search_output,
    _get_process_identity,
    run_whitelisted_command,
)

from test_gateway_7a import _do_oauth_flow, _parse_mcp_response
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import _make_7b_config, _mcp_call


def _is_current_process_elevated_windows() -> bool:
    if os.name != "nt":
        return False
    import win32api  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    h_tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        return bool(win32security.GetTokenInformation(h_tok, win32security.TokenElevation))
    finally:
        win32api.CloseHandle(h_tok)


def _verify_lua_token_disables_admin_sid_windows() -> None:
    """Empirically verify `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)` sets
    `SE_GROUP_USE_FOR_DENY_ONLY` (0x10) on `S-1-5-32-544` (`BUILTIN\\Administrators`).
    """
    import ctypes.wintypes as wt
    import gateway.exec_isolation as exec_iso_mod
    import win32api  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    adv = exec_iso_mod._win32_advapi32()
    h_tok = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_DUPLICATE | win32security.TOKEN_ASSIGN_PRIMARY | win32security.TOKEN_QUERY,
    )
    h_res = wt.HANDLE()
    try:
        ok = adv.CreateRestrictedToken(
            int(h_tok),
            exec_iso_mod.DISABLE_MAX_PRIVILEGE | exec_iso_mod.LUA_TOKEN,
            0,
            None,
            0,
            None,
            0,
            None,
            ctypes.byref(h_res),
        )
        assert ok and h_res.value, f"CreateRestrictedToken(LUA_TOKEN) failed: WinError {ctypes.get_last_error()}"
        try:
            groups = win32security.GetTokenInformation(int(h_res.value), win32security.TokenGroups)
            admin_attrs = {
                win32security.ConvertSidToStringSid(s): a
                for s, a in groups
                if win32security.ConvertSidToStringSid(s) in ("S-1-5-32-544", "S-1-5-114")
            }
            assert admin_attrs, "Expected Administrators SID in token groups"
            for sid, attr in admin_attrs.items():
                assert (attr & 0x10) != 0, f"LUA_TOKEN did not mark {sid} deny-only: {attr:#x}"
        finally:
            win32api.CloseHandle(int(h_res.value))
    finally:
        win32api.CloseHandle(h_tok)


def _git_init_repo(ws: Path) -> None:
    subprocess.run(["git", "init", "-b", "dev"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@local"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(ws), check=True, capture_output=True)


# ---------------------------------------------------------------------------
# Hard constraint: tool count remains 13 & allow_exec default OFF + HIGH_RISK
# ---------------------------------------------------------------------------


def test_7c_tool_count_stays_13_and_allow_exec_default_off_high_risk(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg_off, ws = _make_7b_config(tmp_path / "off", read_only=False, allow_exec=False)
        (ws / "test_dummy.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
        rt_off = create_gateway_runtime(cfg_off)
        try:
            async with rt_off.app.router.lifespan_context(rt_off.app):
                transport = httpx.ASGITransport(app=rt_off.app, client=("127.0.0.1", 53001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_off)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Real MCP tools/list MUST stay at exactly 13 tools
                    list_resp = await client.post(
                        "/mcp",
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                        headers=hdrs,
                    )
                    assert list_resp.status_code == 200
                    tools = _parse_mcp_response(list_resp)["result"]["tools"]
                    assert len(tools) == 13

                    # VP1.5: allow_exec=False MUST refuse pytest via real MCP command_run
                    is_err, msg = await _mcp_call(
                        client, hdrs, 2, "command_run", {"program": "pytest", "args": ["-q", "test_dummy.py"]}
                    )
                    assert is_err and "--allow-exec" in msg
        finally:
            rt_off.close()

        cfg_on, _ = _make_7b_config(tmp_path / "on", read_only=False, allow_exec=True)
        rt_on = create_gateway_runtime(cfg_on)
        try:
            async with rt_on.app.router.lifespan_context(rt_on.app):
                transport = httpx.ASGITransport(app=rt_on.app, client=("127.0.0.1", 53002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["allow_exec"] is True
                    warn = perms["policy"]["allow_exec_warning"]
                    assert "HIGH_RISK" in warn and "shell" in warn.lower()
        finally:
            rt_on.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Task 1 (B3): --allow-exec execution isolation (Fallback 1 mainline + ladder)
# ---------------------------------------------------------------------------


def test_7c_b3_exec_isolation_real_mcp_restricted_token_low_il_and_degrade_ladder(tmp_path: Path) -> None:
    """Real MCP + real pytest/unittest probe verifying Windows Fallback 1 Low-IL Restricted Token,
    privilege stripping, NO_WRITE_UP enforcement, Job Object limits, and Fallback 2/3 degradation audits.
    """
    if os.name != "nt":
        pytest.skip("Windows CreateRestrictedToken + Job Object probe runs on win32")

    async def _run() -> None:
        # Use a workspace directly under %TEMP% (which inherits normal user ACE, unlike pytest's
        # elevated 0o700 pytest temp subdir) so this probe exercises full LUA_TOKEN + LOW IL
        # on a genuine user-owned workspace directory tree.
        import uuid

        user_base = Path(os.environ.get("TEMP") or str(tmp_path)) / f"gw_b3_probe_{uuid.uuid4().hex[:8]}"
        user_base.mkdir(parents=True, exist_ok=True)
        try:
            cfg, ws = _make_7b_config(user_base / "gw", read_only=False, allow_exec=True)
            (ws / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
            (ws / "existing.txt").write_text("before_low_il\n", encoding="utf-8")
            (ws / ".git").mkdir(exist_ok=True)
            (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

            # Write a real pytest probe inside workspace that inspects its own Windows token,
            # workspace read/write usability (B3-F1), and MIC boundaries against the REAL gateway PID (B3-F3).
            home_probe_target = Path.home() / ".gw_b3_low_il_must_not_exist.tmp"
            if home_probe_target.exists():
                home_probe_target.unlink()
            real_gateway_pid = os.getpid()

            (ws / "test_b3_probe.py").write_text(
                "import json, os, pathlib\n"
                "import win32api, win32security\n"
                "def test_b3_token_and_mic(tmp_path):\n"
                "    # 1. Verify Low-IL sandbox tmp_path & expanduser('~') work cleanly (B3-F1)\n"
                "    (tmp_path / 'sandbox.txt').write_text('ok', encoding='utf-8')\n"
                "    assert (tmp_path / 'sandbox.txt').read_text(encoding='utf-8') == 'ok'\n"
                "    expanded_home = os.path.expanduser('~')\n"
                "    # 2. Verify workspace read/write/mkdir works under Low IL (B3-F1)\n"
                "    try:\n"
                "        pathlib.Path('artifact.txt').write_text('created_by_low_il', encoding='utf-8')\n"
                "        write_ws_new = 'OK'\n"
                "    except Exception as exc:\n"
                "        write_ws_new = f'ERR:{type(exc).__name__}'\n"
                "    try:\n"
                "        pathlib.Path('existing.txt').write_text('updated_by_low_il', encoding='utf-8')\n"
                "        write_ws_existing = 'OK'\n"
                "    except Exception as exc:\n"
                "        write_ws_existing = f'ERR:{type(exc).__name__}'\n"
                "    try:\n"
                "        pathlib.Path('build_out').mkdir(exist_ok=True)\n"
                "        pathlib.Path('build_out/nested.txt').write_text('nested_ok', encoding='utf-8')\n"
                "        mkdir_ws = 'OK'\n"
                "    except Exception as exc:\n"
                "        mkdir_ws = f'ERR:{type(exc).__name__}'\n"
                "    # 3. Verify .git/config inside workspace stays Medium-IL protected (B3-F1)\n"
                "    try:\n"
                "        pathlib.Path('.git/config').write_text('pwn_git', encoding='utf-8')\n"
                "        write_git = 'ALLOWED'\n"
                "    except PermissionError:\n"
                "        write_git = 'DENIED'\n"
                "    # 4. Inspect own token Integrity Level, Privileges, and Admin group flags\n"
                "    h = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)\n"
                "    try:\n"
                "        il_sid, _ = win32security.GetTokenInformation(h, 25)\n"
                "        il_str = win32security.ConvertSidToStringSid(il_sid)\n"
                "        privs = win32security.GetTokenInformation(h, win32security.TokenPrivileges)\n"
                "        priv_names = [win32security.LookupPrivilegeName(None, l) for l, _a in privs]\n"
                "        groups = win32security.GetTokenInformation(h, win32security.TokenGroups)\n"
                "        admin_attrs = {\n"
                "            win32security.ConvertSidToStringSid(s): a\n"
                "            for s, a in groups\n"
                "            if win32security.ConvertSidToStringSid(s) in ('S-1-5-32-544', 'S-1-5-114')\n"
                "        }\n"
                "    finally:\n"
                "        win32api.CloseHandle(h)\n"
                "    # 5. Attempt write to real user home (Medium IL) -> MUST be denied by MIC NO_WRITE_UP\n"
                f"    target = pathlib.Path({str(home_probe_target)!r})\n"
                "    try:\n"
                "        target.write_text('pwn', encoding='utf-8')\n"
                "        write_home = 'ALLOWED'\n"
                "    except PermissionError:\n"
                "        write_home = 'DENIED'\n"
                "    # 6. B3-F3: Probe OpenProcess against REAL gateway parent PID (not venv trampoline getppid())\n"
                f"    gw_pid = {real_gateway_pid}\n"
                "    def _probe_open(access):\n"
                "        try:\n"
                "            ph = win32api.OpenProcess(access, False, gw_pid)\n"
                "            win32api.CloseHandle(ph)\n"
                "            return 'ALLOWED'\n"
                "        except Exception:\n"
                "            return 'DENIED'\n"
                "    open_parent_all = _probe_open(0x001F0FFF)       # PROCESS_ALL_ACCESS\n"
                "    open_parent_vm_write = _probe_open(0x0020)      # PROCESS_VM_WRITE\n"
                "    open_parent_create_thr = _probe_open(0x0002)    # PROCESS_CREATE_THREAD\n"
                "    print('B3_PROBE=' + json.dumps({\n"
                "        'il': il_str,\n"
                "        'privs': priv_names,\n"
                "        'admin_attrs': admin_attrs,\n"
                "        'write_home': write_home,\n"
                "        'write_ws_new': write_ws_new,\n"
                "        'write_ws_existing': write_ws_existing,\n"
                "        'mkdir_ws': mkdir_ws,\n"
                "        'write_git': write_git,\n"
                "        'expanded_home': expanded_home,\n"
                "        'open_parent': open_parent_all,\n"
                "        'open_parent_vm_write': open_parent_vm_write,\n"
                "        'open_parent_create_thread': open_parent_create_thr,\n"
                "    }), flush=True)\n",
                encoding="utf-8",
            )

            rt = create_gateway_runtime(cfg)
            try:
                async with rt.app.router.lifespan_context(rt.app):
                    transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 53010))
                    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                        flow = await _do_oauth_flow(client, rt)
                        _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                        is_err, res = await _mcp_call(
                            client,
                            hdrs,
                            1,
                            "command_run",
                            {"program": "pytest", "args": ["-s", "-q", "test_b3_probe.py"]},
                        )
                        assert not is_err, f"Unexpected MCP error: {res}"
                        assert res["ok"] is True, f"pytest failed: {res}"
                        iso = res["exec_isolation"]
                        is_elevated = _is_current_process_elevated_windows()
                        assert iso["tier"] == "fallback1_restricted_token_low_il"
                        assert iso["active"] is True
                        assert iso["degraded"] is False
                        assert iso["integrity_level"] == "S-1-16-4096"
                        if not is_elevated:
                            # Non-elevated host user: full LUA_TOKEN MUST be active.
                            assert iso["lua_token"] is True
                        elif not iso["lua_token"]:
                            # Elevated cross-user SSH host (e.g. elevated SSH user running another user's Python):
                            # `nolua_tok` keeps Low IL (S-1-16-4096) + DISABLE_MAX_PRIVILEGE + hardened Job Object
                            # instead of degrading to High-IL Tier 2, and MUST record the exact ACL fallback reason.
                            assert iso["reason"] in (
                                "admin_owned_exe_acl_fallback",
                                "admin_owned_cwd_acl_fallback",
                            ), f"Unexpected lua_token=False reason: {iso}"
                            _verify_lua_token_disables_admin_sid_windows()
                        assert iso["privileges_stripped"] is True
                        assert iso["job_object_assigned"] is True
                        assert iso["workspace_writable"] is True
                        assert "KILL_ON_JOB_CLOSE" in iso["job_limits"]
                        assert "UI_RESTRICTIONS" in iso["job_limits"]

                        # Parse empirical child probe JSON from stdout
                        probe_lines = [
                            ln.split("B3_PROBE=", 1)[1].strip()
                            for ln in res["stdout"].splitlines()
                            if "B3_PROBE=" in ln
                        ]
                        assert probe_lines, f"Missing B3_PROBE output in stdout: {res['stdout']!r}"
                        probe = json.loads(probe_lines[0])
                        assert probe["il"] == "S-1-16-4096", f"Child not at Low IL: {probe}"
                        assert probe["privs"] == ["SeChangeNotifyPrivilege"], f"Privileges not stripped: {probe}"
                        assert probe["write_home"] == "DENIED", f"NO_WRITE_UP failed on user home: {probe}"
                        # B3-F1: workspace is writable while .git/config remains Medium-IL protected
                        assert probe["write_ws_new"] == "OK", f"Low-IL child cannot create file in workspace: {probe}"
                        assert probe["write_ws_existing"] == "OK", f"Low-IL child cannot update file in workspace: {probe}"
                        assert probe["mkdir_ws"] == "OK", f"Low-IL child cannot mkdir in workspace: {probe}"
                        assert probe["write_git"] == "DENIED", f"Low-IL child modified .git/config: {probe}"
                        assert probe["expanded_home"] and "gw_b3_low_" in probe["expanded_home"]
                        assert (ws / "artifact.txt").read_text(encoding="utf-8") == "created_by_low_il"
                        assert (ws / "existing.txt").read_text(encoding="utf-8") == "updated_by_low_il"
                        assert (ws / "build_out" / "nested.txt").read_text(encoding="utf-8") == "nested_ok"
                        assert (ws / ".git" / "config").read_text(encoding="utf-8") == "[core]\n\tbare = false\n"
                        # B3-F3: Real gateway PID handle opens denied under both elevated and non-elevated hosts
                        assert probe["open_parent"] == "DENIED", f"Child opened gateway parent ALL_ACCESS: {probe}"
                        assert probe["open_parent_vm_write"] == "DENIED", f"Child opened gateway VM_WRITE: {probe}"
                        assert probe["open_parent_create_thread"] == "DENIED", f"Child opened gateway CREATE_THREAD: {probe}"
                        if iso["lua_token"]:
                            for sid, attr in probe["admin_attrs"].items():
                                # 0x10 = SE_GROUP_USE_FOR_DENY_ONLY (Administrators disabled by LUA_TOKEN)
                                assert (attr & 0x10) != 0, f"Admin SID {sid} not deny-only: {attr:#x}"
                        assert not home_probe_target.exists()

                        # Also verify process_manage(action='start') runs under Fallback 1 isolation
                        is_err_pm, pm_res = await _mcp_call(
                            client,
                            hdrs,
                            2,
                            "process_manage",
                            {"action": "start", "program": "pytest", "args": ["-q", "test_b3_probe.py"]},
                        )
                        assert not is_err_pm, f"process_manage failed: {pm_res}"
                        assert pm_res["process"]["exec_isolation"]["tier"] == "fallback1_restricted_token_low_il"
                        assert pm_res["process"]["exec_isolation"]["integrity_level"] == "S-1-16-4096"

                # VP1.4: Verify audit log recorded `b3.exec_isolation_active`
                records = [
                    json.loads(ln)
                    for ln in cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                active_events = [r for r in records if r["event"] == "b3.exec_isolation_active"]
                assert len(active_events) >= 2
                assert active_events[0]["detail"]["tier"] == "fallback1_restricted_token_low_il"
                assert active_events[0]["detail"]["integrity_level"] == "S-1-16-4096"
            finally:
                rt.close()
        finally:
            shutil.rmtree(user_base, ignore_errors=True)

    asyncio.run(_run())

    # B3-R6: Verify degrade ladder (Fallback 2 Job Object + CPU limit, and Fallback 3 unisolated)
    ws_deg = tmp_path / "ws_deg"
    ws_deg.mkdir()
    (ws_deg / "test_ok.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
        encoding="utf-8",
    )
    deg_audit_path = tmp_path / "deg_audit.jsonl"
    deg_audit = AuditLogger(deg_audit_path)
    policy = CommandPolicy(PathJail(ws_deg), allow_exec=True)

    r_fb2 = run_whitelisted_command(
        policy,
        program="python",
        args=["-m", "unittest", "test_ok.py"],
        audit=deg_audit,
        force_isolation_tier="fallback2_job_object_cpu_limit",
    )
    assert r_fb2["ok"] is True
    assert r_fb2["exec_isolation"]["tier"] == "fallback2_job_object_cpu_limit"
    assert r_fb2["exec_isolation"]["degraded"] is True
    assert r_fb2["exec_isolation"]["job_object_assigned"] is True
    assert any(lim.startswith("PROCESS_TIME=") for lim in r_fb2["exec_isolation"]["job_limits"])

    r_fb3 = run_whitelisted_command(
        policy,
        program="python",
        args=["-m", "unittest", "test_ok.py"],
        audit=deg_audit,
        force_isolation_tier="fallback3_unisolated",
    )
    assert r_fb3["ok"] is True
    assert r_fb3["exec_isolation"]["tier"] == "fallback3_unisolated"
    assert r_fb3["exec_isolation"]["degraded"] is True
    assert r_fb3["exec_isolation"]["job_object_assigned"] is False

    deg_records = [
        json.loads(ln)
        for ln in deg_audit_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    deg_events = [r for r in deg_records if r["event"] == "b3.exec_isolation_degraded"]
    assert len(deg_events) == 2
    assert {e["detail"]["tier"] for e in deg_events} == {
        "fallback2_job_object_cpu_limit",
        "fallback3_unisolated",
    }


def test_7c_b3_f2_acl_launch_failure_degrades_audits_and_never_leaks_raw_winerror5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B3-F2 regression:
    1. When restricted token preflight fails FILE_EXECUTE on executable (`executable_acl_denied`),
       Tier 1 degrades cleanly to Tier 2 and records `b3.exec_isolation_degraded` with reason & winerror.
    2. When a real executable's Windows DACL denies execution across ALL tiers (SYSTEM + Administrators
       only on non-elevated host -> real WinError 5), every tier catches launch failure, emits
       `b3.exec_isolation_degraded(ok=False, winerror=5)`, and surfaces structured
       `ToolError('b3_exec_isolation_unavailable: ...')` instead of raw `PermissionError [WinError 5]`.
    """
    if os.name != "nt":
        pytest.skip("Windows ACL/WinError 5 launch probe runs on win32")

    import gateway.exec_isolation as exec_iso_mod
    import gateway.tool_runner as tool_runner_mod
    import win32api  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    ws = tmp_path / "ws_b3f2"
    ws.mkdir()
    (ws / "test_ok.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
        encoding="utf-8",
    )

    # 1) Preflight executable_acl_denied -> clean degrade to Tier 2 + audit with reason & winerror
    audit1_path = tmp_path / "b3f2_audit1.jsonl"
    audit1 = AuditLogger(audit1_path)
    policy = CommandPolicy(PathJail(ws), allow_exec=True)

    monkeypatch.setattr(
        exec_iso_mod,
        "_token_can_execute_file",
        lambda _adv, _tok, exe: (False, exe),
    )
    res_deg = run_whitelisted_command(
        policy,
        program="python",
        args=["-m", "unittest", "test_ok.py"],
        audit=audit1,
    )
    assert res_deg["ok"] is True
    assert res_deg["exec_isolation"]["tier"] == "fallback2_job_object_cpu_limit"
    assert res_deg["exec_isolation"]["degraded"] is True
    assert "executable_acl_denied" in str(res_deg["exec_isolation"]["reason"])

    recs1 = [json.loads(ln) for ln in audit1_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    deg1 = [r for r in recs1 if r["event"] == "b3.exec_isolation_degraded"]
    assert len(deg1) == 1
    assert deg1[0]["detail"]["tier"] == "fallback2_job_object_cpu_limit"
    assert "executable_acl_denied" in str(deg1[0]["detail"]["reason"])
    assert deg1[0]["detail"].get("winerror") == 5
    monkeypatch.undo()

    # 2) Real Windows DACL denying current user AND Administrators (explicit DENY ACE + SYSTEM-only ALLOW)
    #    -> triggers REAL WinError 5 across ALL tiers on BOTH non-elevated AND elevated SSH hosts!
    denied_exe = tmp_path / "denied_python.exe"
    shutil.copy2(sys.executable, denied_exe)
    h_tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        user_sid, _ = win32security.GetTokenInformation(h_tok, win32security.TokenUser)
    finally:
        win32api.CloseHandle(h_tok)

    sys_sid = win32security.ConvertStringSidToSid("S-1-5-18")
    admin_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
    dacl_deny = win32security.ACL()
    dacl_deny.AddAccessDeniedAce(win32security.ACL_REVISION, 0x001F01FF, user_sid)
    dacl_deny.AddAccessDeniedAce(win32security.ACL_REVISION, 0x001F01FF, admin_sid)
    dacl_deny.AddAccessAllowedAce(win32security.ACL_REVISION, 0x001F01FF, sys_sid)
    win32security.SetNamedSecurityInfo(
        str(denied_exe),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl_deny,
        None,
    )
    try:
        audit2_path = tmp_path / "b3f2_audit2.jsonl"
        audit2 = AuditLogger(audit2_path)
        orig_validate = policy.validate

        def _validate_with_denied_exe(prog: str, *, args=None, cwd: str = "."):
            v = orig_validate(prog, args=args, cwd=cwd)
            return tool_runner_mod.ValidatedCommand(
                program=v.program,
                executable=str(denied_exe),
                argv=[str(denied_exe), *v.argv[1:]],
                cwd=v.cwd,
                rel_cwd=v.rel_cwd,
                requires_exec_isolation=v.requires_exec_isolation,
            )

        monkeypatch.setattr(policy, "validate", _validate_with_denied_exe)
        # ALL tiers (Tier 1 preflight, Tier 2 Popen, Tier 3 Popen) MUST fail with real WinError 5
        # and surface structured ToolError('b3_exec_isolation_unavailable: ...') — NEVER bare PermissionError!
        with pytest.raises(ToolError) as exc_cmd:
            run_whitelisted_command(
                policy,
                program="python",
                args=["-m", "unittest", "test_ok.py"],
                audit=audit2,
            )
        assert "b3_exec_isolation_unavailable" in str(exc_cmd.value)
        assert "executable_acl_denied" in str(exc_cmd.value)

        recs2 = [json.loads(ln) for ln in audit2_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        deg2 = [r for r in recs2 if r["event"] == "b3.exec_isolation_degraded"]
        assert len(deg2) == 1, f"Expected exactly 1 b3.exec_isolation_degraded audit on total ACL failure: {recs2}"
        assert deg2[0]["ok"] is False
        assert "executable_acl_denied" in str(deg2[0]["detail"]["reason"])
        assert "fallback2_launch_failed" in str(deg2[0]["detail"]["reason"])
        assert "fallback3_launch_failed" in str(deg2[0]["detail"]["reason"])
        assert deg2[0]["detail"].get("winerror") == 5

        # Also verify ProcessManager.start converts total launch failure into structured ToolError + audit
        audit3_path = tmp_path / "b3f2_audit3.jsonl"
        audit3 = AuditLogger(audit3_path)
        pm = ProcessManager(policy, audit3, reaper_interval_s=0.0, orphan_scan_interval_s=0.0, enforce_acl=False)
        try:
            with pytest.raises(ToolError) as exc_pm:
                pm.start(program="python", args=["-m", "unittest", "test_ok.py"], ttl_s=10)
            assert "b3_exec_isolation_unavailable" in str(exc_pm.value)
            assert "executable_acl_denied" in str(exc_pm.value)
            recs3 = [json.loads(ln) for ln in audit3_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            deg3 = [r for r in recs3 if r["event"] == "b3.exec_isolation_degraded"]
            assert len(deg3) == 1
            assert deg3[0]["ok"] is False
            assert deg3[0]["detail"].get("winerror") == 5
        finally:
            pm.close()
    finally:
        dacl_restore = win32security.ACL()
        dacl_restore.AddAccessAllowedAce(win32security.ACL_REVISION, 0x001F01FF, user_sid)
        dacl_restore.AddAccessAllowedAce(win32security.ACL_REVISION, 0x001F01FF, admin_sid)
        dacl_restore.AddAccessAllowedAce(win32security.ACL_REVISION, 0x001F01FF, sys_sid)
        win32security.SetNamedSecurityInfo(
            str(denied_exe),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl_restore,
            None,
        )


# ---------------------------------------------------------------------------
# Task 2 (O7): PathJail per-segment handle verification & TOCTOU junction defense
# ---------------------------------------------------------------------------


def test_7c_o7_pathjail_per_segment_handle_verification_and_toctou_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VP2.1-VP2.4: Real junction blocked at handle level even if name-based lstat check is bypassed (TOCTOU)."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sub").mkdir()
    (ws / "sub" / "ok.txt").write_bytes(b"SAFE_CONTENT\n")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("OUTSIDE_SECRET_7C\n", encoding="utf-8")

    malicious_link = ws / "malicious"
    nested_link = ws / "sub" / "escape"
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(malicious_link), str(outside)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(nested_link), str(outside)],
            check=True,
            capture_output=True,
        )
    else:
        os.symlink(outside, malicious_link)
        os.symlink(outside, nested_link)

    jail = PathJail(ws)

    # Normal file works via resolve + open_file_safe
    resolved, rel = jail.resolve("sub/ok.txt", must_exist=True)
    assert rel == "sub/ok.txt"
    fh, _, _ = jail.open_file_safe("sub/ok.txt")
    with fh:
        assert fh.read() == b"SAFE_CONTENT\n"

    # VP2.1: Direct junction paths rejected
    for bad in ("malicious", "malicious/secret.txt", "sub/escape/secret.txt"):
        with pytest.raises(PathJailError):
            jail.resolve(bad, must_exist=True)
        with pytest.raises(PathJailError):
            jail.open_file_safe(bad)

    # VP2.2 (TOCTOU simulation): Simulate an attacker replacing a directory with a junction
    # AFTER the name-based `_is_link_or_reparse` check passes and BEFORE handle open!
    # The kernel handle check (`CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT)` +
    # `GetFileInformationByHandle` + `GetFinalPathNameByHandleW` on Windows, or `openat(..., O_NOFOLLOW)` on POSIX)
    # MUST STILL catch and reject the junction!
    monkeypatch.setattr(path_jail_mod, "_is_link_or_reparse", lambda _p: False)
    for bad in ("malicious", "malicious/secret.txt", "sub/escape/secret.txt"):
        with pytest.raises(PathJailError, match="reparse|symlink|junction|O_NOFOLLOW|TOCTOU"):
            jail.resolve(bad, must_exist=True)
        with pytest.raises(PathJailError, match="reparse|symlink|junction|O_NOFOLLOW|TOCTOU"):
            jail.open_file_safe(bad)

    # O7-R3: Simulate FILE_FLAG_OPEN_REPARSE_POINT returning ERROR_ACCESS_DENIED -> MUST raise PathJailError
    if os.name == "nt":
        orig_k32_fn = path_jail_mod._win32_path_kernel32

        class _FailOpenK32:
            def CreateFileW(self, *_a: Any) -> int:
                ctypes.set_last_error(5)  # ERROR_ACCESS_DENIED
                return path_jail_mod._INVALID_HANDLE_VALUE

        monkeypatch.setattr(path_jail_mod, "_win32_path_kernel32", lambda: _FailOpenK32())
        with pytest.raises(PathJailError, match="FILE_FLAG_OPEN_REPARSE_POINT"):
            jail.resolve("sub/ok.txt", must_exist=True)
        monkeypatch.setattr(path_jail_mod, "_win32_path_kernel32", orig_k32_fn)

    # End-to-end real MCP fs_read / fs_write through handle-verified PathJail
    async def _run_mcp() -> None:
        cfg, mws = _make_7b_config(tmp_path / "mcp_o7", read_only=False)
        (mws / "good.txt").write_text("line1\nline2\n", encoding="utf-8")
        m_link = mws / "junc"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(m_link), str(outside)], check=True, capture_output=True)
        else:
            os.symlink(outside, m_link)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 53020))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err_bad, msg_bad = await _mcp_call(
                        client, hdrs, 1, "fs_read", {"action": "read", "path": "junc/secret.txt"}
                    )
                    assert err_bad and "path_denied" in msg_bad

                    err_ok, res_ok = await _mcp_call(
                        client, hdrs, 2, "fs_read", {"action": "read", "path": "good.txt"}
                    )
                    assert not err_ok and "line1" in res_ok["content"]

                    err_patch, res_patch = await _mcp_call(
                        client,
                        hdrs,
                        3,
                        "fs_write",
                        {"action": "patch", "path": "good.txt", "target": "line2", "replacement": "line2_patched"},
                    )
                    assert not err_patch and res_patch["ok"] is True
        finally:
            rt.close()

    asyncio.run(_run_mcp())


def test_7c_o7_f1_fs_write_handle_safe_blocks_post_resolve_junction_race_onto_git_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """O7-F1 regression: swapping a parent directory to a real junction pointing at `.git/`
    AFTER `PathJail.resolve()` succeeds MUST be blocked by handle-level verification in
    `fs_write(action='write')` and `fs_write(action='patch')` without modifying `.git/config`.
    """
    ws = tmp_path / "ws_o7_write_race"
    ws.mkdir()
    git_dir = ws / ".git"
    git_dir.mkdir()
    original_git_cfg = "[core]\n\trepositoryformatversion = 0\n"
    (git_dir / "config").write_text(original_git_cfg, encoding="utf-8")

    # 1) Race on fs_write(action='write'): swap `box/` -> junction to `.git/` right after first resolve()
    box = ws / "box"
    box.mkdir()
    jail = PathJail(ws)
    ft = WorkspaceFileTools(jail)
    orig_resolve = jail.resolve
    swapped = {"done": False}

    def _race_resolve(raw_path: str = ".", **kwargs: Any):
        res = orig_resolve(raw_path, **kwargs)
        if not swapped["done"] and raw_path == "box/config":
            swapped["done"] = True
            shutil.rmtree(box)
            if os.name == "nt":
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(box), str(git_dir)],
                    check=True,
                    capture_output=True,
                )
            else:
                os.symlink(git_dir, box)
        return res

    monkeypatch.setattr(jail, "resolve", _race_resolve)
    with pytest.raises(ToolError, match="path_denied"):
        ft.fs_write(action="write", path="box/config", content="PWNED_BY_RACE\n")
    assert swapped["done"] is True
    assert (git_dir / "config").read_text(encoding="utf-8") == original_git_cfg
    monkeypatch.undo()

    # 2) Inner-window test: even if name-based checks & resolve() were completely blinded when
    #    `box` is ALREADY a junction to `.git/`, `open_file_for_write_safe()` handle check
    #    MUST STILL block without truncating or modifying `.git/config`!
    monkeypatch.setattr(path_jail_mod, "_is_link_or_reparse", lambda _p: False)
    monkeypatch.setattr(jail, "_verify_segments_by_handle", lambda *_a, **_kw: None)
    with pytest.raises(PathJailError, match="reparse|symlink|junction|sensitive|mismatch|TOCTOU|O_NOFOLLOW"):
        jail.write_file_safe("box/config", b"PWNED_INNER_RACE\n")
    assert (git_dir / "config").read_text(encoding="utf-8") == original_git_cfg
    monkeypatch.undo()

    # 3) Race on fs_write(action='patch'): swap `pbox/` -> junction to `.git/` right after open_file_safe() reads
    pbox = ws / "pbox"
    pbox.mkdir()
    (pbox / "config").write_text("hello_patch_target\n", encoding="utf-8")
    orig_open_read = jail.open_file_safe
    patch_swapped = {"done": False}

    def _race_open_read(raw_path: str, **kwargs: Any):
        res = orig_open_read(raw_path, **kwargs)
        if not patch_swapped["done"] and raw_path == "pbox/config":
            patch_swapped["done"] = True
            fh_orig, rp, relp = res
            data_snap = fh_orig.read()
            fh_orig.close()
            shutil.rmtree(pbox)
            if os.name == "nt":
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(pbox), str(git_dir)],
                    check=True,
                    capture_output=True,
                )
            else:
                os.symlink(git_dir, pbox)
            tmp_read = tmp_path / "pre_swap_read.tmp"
            tmp_read.write_bytes(data_snap)
            return open(tmp_read, "rb"), rp, relp
        return res

    monkeypatch.setattr(jail, "open_file_safe", _race_open_read)
    with pytest.raises(ToolError, match="path_denied"):
        ft.fs_write(
            action="patch",
            path="pbox/config",
            target="hello_patch_target",
            replacement="PWNED_PATCH_RACE",
        )
    assert patch_swapped["done"] is True
    assert (git_dir / "config").read_text(encoding="utf-8") == original_git_cfg
    monkeypatch.undo()

    # 4) Verify normal handle-safe write, overwrite-shrink, create_parents, and patch still work cleanly
    r1 = ft.fs_write(action="write", path="normal/sub/file.txt", content="long_initial_content_123456\n", create_parents=True)
    assert r1["ok"] is True
    assert (ws / "normal" / "sub" / "file.txt").read_text(encoding="utf-8") == "long_initial_content_123456\n"
    r2 = ft.fs_write(action="write", path="normal/sub/file.txt", content="short\n")
    assert r2["ok"] is True
    assert (ws / "normal" / "sub" / "file.txt").read_text(encoding="utf-8") == "short\n"
    r3 = ft.fs_write(action="patch", path="normal/sub/file.txt", target="short", replacement="patched")
    assert r3["ok"] is True
    assert (ws / "normal" / "sub" / "file.txt").read_text(encoding="utf-8") == "patched\n"


# ---------------------------------------------------------------------------
# Task 3A (S12): Sequential quantifiers static guard + concurrency semaphore
# ---------------------------------------------------------------------------


def test_7c_s12_sequential_quantifier_redos_and_concurrency_semaphore_real_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VP3.1-VP3.3: Block chained/sequential overlapping quantifiers; preserve benign regexes;
    cap concurrent isolated regex subprocesses to REGEX_GREP_MAX_CONCURRENT (3).
    """
    # Static guard matrix: evil patterns MUST be rejected immediately
    for evil in (
        "a{2,4}{2,4}",
        "(a+)+$",
        "([a-z]+)+$",
        "(?:a+){2,}",
        r"^(\w+\s?)*$",
        "(a*a)+$",
        "(.*a){10}",
        "a*a*a*a*b",
        "a+a+a+a+a+b",
        "(a*)(a*)(a*)(a*)b",
        "a{1,1000}a{1,1000}b",
        "a{2,4}a{2,4}",
        "a*x?a*b",
        ".*.*",
        r"\w+\w+",
        r"\d+.*b",
        r"(\d+.*)+",
        "(?:a[a-z]+)+",
        "(?:_[a-z_]+)+",
        "(?:_.*)+",
        "(?:_?[a-z]+)+",
        "(?:_([a-z]+)+)+",
        "(a|aa)+$",
        "(a|b|ab)+$",
    ):
        with pytest.raises(ToolError, match="regex_policy_denied"):
            _check_regex_redos_safe(evil)

    # Benign everyday code-search regexes (including S12-F1 unblocked patterns) MUST remain allowed
    for benign in (
        r"def\s+\w+",
        r"^\s*class\s+[A-Za-z_][A-Za-z0-9_]*",
        r".*foo.*bar",
        r"\d{4}-\d{2}-\d{2}",
        r"[a-z]+_[0-9]+",
        r"a{2,4}",
        r"\d+[a-z]+",
        # S12-F1: snake_case delimited repeat, trailing wildcard after non-ANY quantifier, dotted import, key=val
        r"[a-z]+(?:_[a-z]+)+",
        r"\d+.*",
        r"import\s+.*",
        r"^import\s+(\w+)(\.\w+)*$",
        r"^(?P<name>\w+)\s*=\s*(?P<val>.+)$",
    ):
        _check_regex_redos_safe(benign)

    # VP3.2 & VP3.3 via real MCP code_search(regex=True)
    async def _run_mcp() -> None:
        cfg, ws = _make_7b_config(tmp_path / "mcp_s12", read_only=True)
        (ws / "sample.py").write_text(
            "import os.path\n"
            "def hello_world_ok():\n"
            "    count_1 = 42 items\n"
            "    return 'foo bar'\n",
            encoding="utf-8",
        )
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 53030))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    for cid, pat in ((1, "a{2,4}{2,4}"), (2, "(a+)+$"), (3, "a*a*a*a*b")):
                        err, msg = await _mcp_call(
                            client, hdrs, cid, "code_search", {"action": "grep", "query": pat, "regex": True}
                        )
                        assert err and "regex_policy_denied" in msg, f"Expected denial for {pat!r}, got {err}/{msg}"

                    for cid, pat in (
                        (4, r"def\s+\w+"),
                        (5, r"[a-z]+(?:_[a-z]+)+"),
                        (6, r"\d+.*"),
                        (7, r"import\s+.*"),
                    ):
                        err_ok, res_ok = await _mcp_call(
                            client, hdrs, cid, "code_search", {"action": "grep", "query": pat, "regex": True}
                        )
                        assert not err_ok and res_ok["count"] >= 1, f"Expected match for {pat!r}, got {err_ok}/{res_ok}"
        finally:
            rt.close()

    asyncio.run(_run_mcp())

    # VP3.1: 10 concurrent real isolated regex subprocess calls -> peak active workers MUST be <= 3!
    assert REGEX_GREP_MAX_CONCURRENT == 3
    ws_conc = tmp_path / "ws_conc"
    ws_conc.mkdir()
    (ws_conc / "data.txt").write_text("hello_target_7c\n" * 20, encoding="utf-8")
    ft = WorkspaceFileTools(PathJail(ws_conc), search_timeout_s=15.0)

    active = 0
    peak = 0
    count_lock = threading.Lock()
    orig_popen = subprocess.Popen

    def _counting_popen(*args: Any, **kwargs: Any) -> Any:
        nonlocal active, peak
        with count_lock:
            active += 1
            if active > peak:
                peak = active
        # Hold briefly so concurrent callers overlap at the semaphore gate
        time.sleep(0.08)
        proc = orig_popen(*args, **kwargs)

        orig_wait = proc.wait

        def _wrapped_wait(*w_args: Any, **w_kwargs: Any) -> Any:
            try:
                return orig_wait(*w_args, **w_kwargs)
            finally:
                nonlocal active
                with count_lock:
                    active = max(0, active - 1)

        proc.wait = _wrapped_wait  # type: ignore[method-assign]
        return proc

    monkeypatch.setattr(tool_files_mod.subprocess, "Popen", _counting_popen)
    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = [
            pool.submit(ft.code_search, action="grep", query=r"hello_\w+_7c", regex=True)
            for _ in range(10)
        ]
        results = [f.result(timeout=20) for f in futs]

    assert all(r["ok"] is True and r["count"] >= 1 for r in results)
    assert 1 <= peak <= REGEX_GREP_MAX_CONCURRENT, f"Peak concurrent regex workers {peak} exceeded cap {REGEX_GREP_MAX_CONCURRENT}"


# ---------------------------------------------------------------------------
# Task 3B (N5): git diff / git log -p / git show sensitive path filtering
# ---------------------------------------------------------------------------


def test_7c_n5_git_diff_log_show_sensitive_filter_real_git_and_mcp(tmp_path: Path) -> None:
    """VP3.4-VP3.6: Real git repo with tracked `.env`, `secrets.json`, normal binary, and sensitive binary."""
    if not shutil.which("git"):
        pytest.skip("git binary not installed on PATH")

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "gw_n5", read_only=False)
        _git_init_repo(ws)

        # Commit 1: baseline normal + sensitive + binary files
        (ws / "app.py").write_text("VAL = 1\n", encoding="utf-8")
        (ws / ".env").write_text("DB_PASS=ENV_SECRET_V1_999\n", encoding="utf-8")
        (ws / "secrets.json").write_text('{"secret": "JSON_SECRET_V1_888"}\n', encoding="utf-8")
        (ws / "assets").mkdir()
        (ws / "assets" / "logo.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00V1_LOGO_BYTES")
        (ws / "creds.p12").write_bytes(b"\x00\x01\x02SENSITIVE_P12_V1")
        subprocess.run(["git", "add", "-f", "."], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "commit 1"], cwd=str(ws), check=True, capture_output=True)

        # Commit 2: modify all of them
        (ws / "app.py").write_text("VAL = 2\n", encoding="utf-8")
        (ws / ".env").write_text("DB_PASS=ENV_SECRET_V2_LEAKCHECK\n", encoding="utf-8")
        (ws / "secrets.json").write_text('{"secret": "JSON_SECRET_V2_LEAKCHECK"}\n', encoding="utf-8")
        (ws / "assets" / "logo.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00V2_LOGO_BYTES_UPDATED")
        (ws / "creds.p12").write_bytes(b"\x00\x01\x02SENSITIVE_P12_V2_LEAKCHECK")
        subprocess.run(["git", "add", "-f", "."], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "commit 2"], cwd=str(ws), check=True, capture_output=True)

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 53040))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # VP3.4: git diff HEAD~1..HEAD excludes .env, secrets.json, creds.p12; keeps app.py
                    err_d, res_d = await _mcp_call(
                        client, hdrs, 1, "command_run", {"program": "git", "args": ["diff", "HEAD~1..HEAD"]}
                    )
                    assert not err_d and res_d["ok"] is True
                    out_d = res_d["stdout"]
                    assert "VAL = 2" in out_d
                    assert "ENV_SECRET_V2_LEAKCHECK" not in out_d
                    assert "JSON_SECRET_V2_LEAKCHECK" not in out_d
                    assert ".env" not in out_d
                    assert "secrets.json" not in out_d
                    assert "creds.p12" not in out_d

                    # VP3.5: git log -p excludes sensitive blocks
                    err_l, res_l = await _mcp_call(
                        client, hdrs, 2, "command_run", {"program": "git", "args": ["log", "-p", "-n", "2"]}
                    )
                    assert not err_l and res_l["ok"] is True
                    out_l = res_l["stdout"]
                    assert "VAL = 2" in out_l
                    assert "ENV_SECRET_V1_999" not in out_l
                    assert "ENV_SECRET_V2_LEAKCHECK" not in out_l
                    assert "JSON_SECRET_V2_LEAKCHECK" not in out_l
                    assert "creds.p12" not in out_l

                    # VP3.6: git show HEAD keeps normal binary diff notice (no raw bytes/no sensitive binary)
                    err_s, res_s = await _mcp_call(
                        client, hdrs, 3, "command_run", {"program": "git", "args": ["show", "HEAD"]}
                    )
                    assert not err_s and res_s["ok"] is True
                    out_s = res_s["stdout"]
                    assert "VAL = 2" in out_s
                    assert "assets/logo.bin" in out_s
                    assert "Binary files" in out_s
                    assert "V2_LOGO_BYTES_UPDATED" not in out_s
                    assert "creds.p12" not in out_s
                    assert "ENV_SECRET_V2_LEAKCHECK" not in out_s

                    # Also check --stat and --name-only
                    err_st, res_st = await _mcp_call(
                        client, hdrs, 4, "command_run", {"program": "git", "args": ["diff", "--stat", "HEAD~1..HEAD"]}
                    )
                    assert not err_st and res_st["ok"] is True
                    assert "app.py" in res_st["stdout"]
                    assert ".env" not in res_st["stdout"]
                    assert "creds.p12" not in res_st["stdout"]
        finally:
            rt.close()

    asyncio.run(_run())

    # Defense-in-depth unit check on `_filter_sensitive_git_diff_output` (without pathspec help)
    ws_u = tmp_path / "ws_u"
    ws_u.mkdir()
    raw_log = (
        "commit 1234567890abcdef\n"
        "Author: Dev <dev@local>\n\n"
        "    change\n\n"
        "diff --git a/.git/config b/.git/config\n"
        "index 111..222 100644\n"
        "--- a/.git/config\n"
        "+++ b/.git/config\n"
        "+[credential]\n"
        "+  helper = LEAK_GIT_CFG\n"
        "diff --git a/creds.p12 b/creds.p12\n"
        "Binary files a/creds.p12 and b/creds.p12 differ\n"
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "+print('clean')\n"
        "diff --git a/assets/logo.bin b/assets/logo.bin\n"
        "Binary files a/assets/logo.bin and b/assets/logo.bin differ\n"
    )
    filtered, dropped = _filter_sensitive_git_diff_output(raw_log, jail=PathJail(ws_u), rel_cwd=".")
    assert dropped >= 2
    assert "LEAK_GIT_CFG" not in filtered
    assert ".git/config" not in filtered
    assert "creds.p12" not in filtered
    assert "print('clean')" in filtered
    assert "Binary files a/assets/logo.bin and b/assets/logo.bin differ" in filtered


# ---------------------------------------------------------------------------
# Task 3C & 3D (N9): git grep -C / --pretty=format:%H & output filter precision
# ---------------------------------------------------------------------------


def test_7c_n9_git_grep_C_pretty_format_and_output_filter_precision_real_binaries(tmp_path: Path) -> None:
    """VP3.7-VP3.9 + Hermes N9:
    - `git grep -C 3`, `git grep -c`, `git log --pretty=format:%H` succeed (not mis-rejected)
    - `git -c ...` config overrides remain blocked
    - `rg "token" .` preserves `node_modules/.package-lock.json` and colon-rich text lines (no false drops)
    - `rg --json` redacts binary file paths (`[REDACTED_BINARY_PATH]`)
    - `git grep` binary match drops sensitive `Binary file <sensitive> matches` lines
    """
    if not shutil.which("git"):
        pytest.skip("git binary not installed on PATH")
    has_rg = bool(shutil.which("rg"))

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "gw_n9", read_only=False)
        _git_init_repo(ws)

        (ws / "app.txt").write_text(
            "line_a\nline_b\nSAFE_TOKEN_7C\nline_c\n"
            "host:8080:COLON_LINE_7C\n"
            ".env:1:MENTIONS_DOTENV_IN_BODY\n"
            "foo-123-DASH_LINE_7C\n",
            encoding="utf-8",
        )
        (ws / "node_modules").mkdir()
        (ws / "node_modules" / ".package-lock.json").write_text(
            '{"name": "demo", "token": "PUBLIC_LOCK_MARKER_7C"}\n',
            encoding="utf-8",
        )
        # Normal binary file & tracked sensitive binary file
        (ws / "blob.bin").write_bytes(b"HEADER\x00BIN_NEEDLE_7C\x00TAIL\n")
        (ws / "creds.p12").write_bytes(b"\x00\x01SENSITIVE_BIN_NEEDLE_7C\x00")
        subprocess.run(["git", "add", "-f", "."], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "n9 fixture"], cwd=str(ws), check=True, capture_output=True)

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 53050))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # N9 functional fixes: `git grep -C 3`, `git grep -c`, `git log --pretty=format:%H`
                    err_c3, res_c3 = await _mcp_call(
                        client, hdrs, 1, "command_run", {"program": "git", "args": ["grep", "-C", "3", "SAFE_TOKEN_7C"]}
                    )
                    assert not err_c3 and res_c3["ok"] is True
                    assert "SAFE_TOKEN_7C" in res_c3["stdout"]
                    assert "line_a" in res_c3["stdout"]

                    err_cnt, res_cnt = await _mcp_call(
                        client, hdrs, 2, "command_run", {"program": "git", "args": ["grep", "-c", "SAFE_TOKEN_7C"]}
                    )
                    assert not err_cnt and res_cnt["ok"] is True
                    assert "app.txt:1" in res_cnt["stdout"]

                    err_fmt, res_fmt = await _mcp_call(
                        client, hdrs, 3, "command_run", {"program": "git", "args": ["log", "--pretty=format:%H", "-n", "1"]}
                    )
                    assert not err_fmt and res_fmt["ok"] is True
                    commit_hash = res_fmt["stdout"].strip()
                    assert len(commit_hash) == 40 and all(c in "0123456789abcdef" for c in commit_hash)

                    # Security still holds: git config override `-c` remains blocked
                    err_bad_c, _ = await _mcp_call(
                        client, hdrs, 4, "command_run", {"program": "git", "args": ["-c", "core.pager=echo", "status"]}
                    )
                    assert err_bad_c
                    err_bad_c2, _ = await _mcp_call(
                        client, hdrs, 5, "command_run", {"program": "git", "args": ["status", "-c", "foo=bar"]}
                    )
                    assert err_bad_c2

                    # VP3.9: `rg` without `-n` preserves colon/dash lines AND `node_modules/.package-lock.json`
                    if has_rg:
                        err_col, res_col = await _mcp_call(
                            client, hdrs, 6, "command_run", {"program": "rg", "args": ["COLON_LINE_7C", "."]}
                        )
                        assert not err_col and res_col["ok"] is True
                        assert "COLON_LINE_7C" in res_col["stdout"]

                        err_body, res_body = await _mcp_call(
                            client, hdrs, 7, "command_run", {"program": "rg", "args": ["MENTIONS_DOTENV_IN_BODY", "."]}
                        )
                        assert not err_body and res_body["ok"] is True
                        assert "MENTIONS_DOTENV_IN_BODY" in res_body["stdout"]

                        err_dash, res_dash = await _mcp_call(
                            client, hdrs, 8, "command_run", {"program": "rg", "args": ["DASH_LINE_7C", "."]}
                        )
                        assert not err_dash and res_dash["ok"] is True
                        assert "DASH_LINE_7C" in res_dash["stdout"]

                        err_nm, res_nm = await _mcp_call(
                            client,
                            hdrs,
                            9,
                            "command_run",
                            {"program": "rg", "args": ["PUBLIC_LOCK_MARKER_7C", "node_modules/.package-lock.json"]},
                        )
                        assert not err_nm and res_nm["ok"] is True
                        assert "PUBLIC_LOCK_MARKER_7C" in res_nm["stdout"]

                        # VP3.7: `rg --json` on a binary file redacts the binary path in JSON output
                        err_jbin, res_jbin = await _mcp_call(
                            client, hdrs, 10, "command_run", {"program": "rg", "args": ["--json", "BIN_NEEDLE_7C", "blob.bin"]}
                        )
                        assert not err_jbin
                        if res_jbin["stdout"].strip():
                            assert "blob.bin" not in res_jbin["stdout"]
                            assert "[REDACTED_BINARY_PATH]" in res_jbin["stdout"]

                    # VP3.8: `git grep` on binary files MUST NOT leak sensitive binary filenames
                    err_gbin, res_gbin = await _mcp_call(
                        client, hdrs, 11, "command_run", {"program": "git", "args": ["grep", "SENSITIVE_BIN_NEEDLE_7C"]}
                    )
                    assert not err_gbin
                    assert "creds.p12" not in res_gbin["stdout"]
        finally:
            rt.close()

    asyncio.run(_run())

    # Direct unit verification of `_filter_sensitive_search_output` for VP3.7 & VP3.8 & VP3.9
    jail_u = PathJail(tmp_path)
    raw_rg_json = "\n".join(
        [
            json.dumps({"type": "begin", "data": {"path": {"text": "assets/data.bin"}}}),
            json.dumps(
                {
                    "type": "match",
                    "data": {
                        "path": {"text": "assets/data.bin"},
                        "lines": {"bytes": "QUJDAA=="},
                    },
                }
            ),
            json.dumps(
                {
                    "type": "end",
                    "data": {"path": {"text": "assets/data.bin"}, "binary_offset": 3},
                }
            ),
            json.dumps({"type": "begin", "data": {"path": {"text": ".ssh/id_rsa"}}}),
            json.dumps({"type": "begin", "data": {"path": {"text": "node_modules/.package-lock.json"}}}),
        ]
    ) + "\n"
    f_json, b_json = _filter_sensitive_search_output(raw_rg_json, jail=jail_u, rel_cwd=".", is_json=True)
    assert b_json == 1
    assert ".ssh/id_rsa" not in f_json
    assert "assets/data.bin" not in f_json
    assert "[REDACTED_BINARY_PATH]" in f_json
    assert "node_modules/.package-lock.json" in f_json

    raw_git_bin = (
        "Binary file .ssh/id_rsa matches\n"
        "Binary file secrets.json matches\n"
        "Binary file assets/logo.bin matches\n"
        "node_modules/.package-lock.json:10:  \"token\": \"ok\"\n"
    )
    f_bin, b_bin = _filter_sensitive_search_output(raw_git_bin, jail=jail_u, rel_cwd=".")
    assert b_bin == 2
    assert ".ssh/id_rsa" not in f_bin
    assert "secrets.json" not in f_bin
    assert "Binary file assets/logo.bin matches" in f_bin
    assert "node_modules/.package-lock.json" in f_bin


# ---------------------------------------------------------------------------
# Task 3E (S2): Periodic orphan PID scan (60s default, configurable) + audit
# ---------------------------------------------------------------------------


def test_7c_s2_periodic_orphan_pid_scan_and_audit_real_process(tmp_path: Path) -> None:
    """VP3.10 & VP3.11 + S2-R1..R3:
    - Default `orphan_scan_interval_s` is 60.0s (configurable via GatewayConfig & ProcessManager).
    - Manually killing a managed child PID triggers `s2.orphan_cleaned` audit with `pid` and `image_path`.
    - Live verified orphan injected into `managed_pids.json` is reaped by periodic scanner with `s2.orphan_cleaned`.
    - Live legacy bare PID remains fail-closed (not killed); dead legacy bare PID is pruned cleanly.
    """
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "test_sleep_s2.py").write_text(
        "import subprocess, sys, time, unittest\n"
        "class S(unittest.TestCase):\n"
        "    def test_s(self):\n"
        "        subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "        print('CHILD_SPAWNED', flush=True)\n"
        "        time.sleep(30)\n",
        encoding="utf-8",
    )
    (ws / "test_fail_s2.py").write_text(
        "import unittest\n"
        "class F(unittest.TestCase):\n"
        "    def test_expected_failure(self):\n"
        "        self.fail('expected non-zero test failure')\n",
        encoding="utf-8",
    )

    # S2-R1/R2: Default config interval is 60s
    assert DEFAULT_ORPHAN_SCAN_INTERVAL_S == 60.0
    cfg_default = GatewayConfig(home_dir=tmp_path / "gw_home_default")
    assert cfg_default.orphan_scan_interval_s == 60.0

    audit_path = tmp_path / "s2_audit.jsonl"
    audit = AuditLogger(audit_path)
    pid_state = tmp_path / "managed_pids.json"
    policy = CommandPolicy(PathJail(ws), allow_exec=True)

    pm = ProcessManager(
        policy,
        audit,
        reaper_interval_s=0.15,
        orphan_scan_interval_s=0.25,
        pid_state_path=pid_state,
        enforce_acl=False,
    )
    decoy_live = None
    decoy_bare = None
    try:
        # 0) S2-F1: Normal non-zero exit (failing unittest rc=1, zero surviving descendants)
        #    MUST emit `process.exited(ok=False)` and MUST NOT emit `s2.orphan_cleaned`!
        failed_run = pm.start(program="python", args=["-m", "unittest", "test_fail_s2.py"], ttl_s=30)
        fail_pid = failed_run["process"]["pid"]
        fail_proc_id = failed_run["process"]["process_id"]
        for _ in range(50):
            st_fail = pm.status(fail_proc_id)
            if st_fail["process"]["status"] == "exited":
                break
            time.sleep(0.1)
        assert st_fail["process"]["status"] == "exited"
        assert st_fail["process"]["exit_code"] == 1
        pm.scan_orphans()
        time.sleep(0.35)
        recs_after_fail = [
            json.loads(ln)
            for ln in audit_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        exited_fail_evts = [
            r
            for r in recs_after_fail
            if r["event"] == "process.exited" and r["detail"].get("process_id") == fail_proc_id
        ]
        assert len(exited_fail_evts) == 1
        assert exited_fail_evts[0]["ok"] is False
        assert exited_fail_evts[0]["detail"]["exit_code"] == 1
        orphan_fail_evts = [
            r
            for r in recs_after_fail
            if r["event"] == "s2.orphan_cleaned" and r["detail"].get("pid") == fail_pid
        ]
        assert orphan_fail_evts == [], f"Normal non-zero exit must NOT emit s2.orphan_cleaned: {orphan_fail_evts}"

        # 1) VP3.10: Start a real managed child process that spawns a descendant, then manually kill its OS PID externally
        started = pm.start(program="python", args=["-m", "unittest", "test_sleep_s2.py"], ttl_s=30)
        child_pid = started["process"]["pid"]
        child_proc_id = started["process"]["process_id"]
        # Wait briefly until descendant is spawned
        for _ in range(40):
            out_snap = pm.output(child_proc_id)
            if "CHILD_SPAWNED" in out_snap.get("output", ""):
                break
            time.sleep(0.1)
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(child_pid), "/F"],
                capture_output=True,
                check=False,
                timeout=10,
            )
        else:
            os.kill(child_pid, 9)

        # Wait up to 6s for periodic orphan scanner (0.25s interval) to emit `s2.orphan_cleaned`
        found_killed_event = None
        for _ in range(60):
            if audit_path.exists():
                recs = [
                    json.loads(ln)
                    for ln in audit_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                matches = [
                    r
                    for r in recs
                    if r["event"] == "s2.orphan_cleaned" and r["detail"].get("pid") == child_pid
                ]
                if matches:
                    found_killed_event = matches[0]
                    break
            time.sleep(0.1)

        assert found_killed_event is not None, "Periodic scanner did not emit s2.orphan_cleaned after manual kill"
        # VP3.11: Audit record contains BOTH `pid` and `image_path` (plus active_orphans_terminated on Windows)
        assert found_killed_event["detail"]["pid"] == child_pid
        assert isinstance(found_killed_event["detail"].get("image_path"), str)
        assert len(found_killed_event["detail"]["image_path"]) > 0
        if os.name == "nt":
            assert found_killed_event["detail"].get("active_orphans_terminated", 0) >= 1

        # 2) Live verified orphan + live legacy bare PID + dead legacy bare PID in managed_pids.json
        decoy_live = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        decoy_bare = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        ident = _get_process_identity(decoy_live.pid)
        assert ident is not None
        live_img, live_ctime = ident

        pid_state.write_text(
            json.dumps(
                [
                    {
                        "process_id": "p_verified_runtime",
                        "pid": decoy_live.pid,
                        "program": "python",
                        "image_path": live_img,
                        "create_time": live_ctime,
                    },
                    {
                        "process_id": "p_bare_live",
                        "pid": decoy_bare.pid,
                        "program": "python",
                    },
                    {
                        "process_id": "p_bare_dead",
                        "pid": 999999,
                        "program": "python",
                    },
                ]
            ),
            encoding="utf-8",
        )

        # Wait for periodic scanner to terminate decoy_live and prune dead bare PID
        for _ in range(30):
            if decoy_live.poll() is not None:
                break
            time.sleep(0.1)

        assert decoy_live.poll() is not None, "Verified live orphan MUST be terminated by periodic scanner"
        assert decoy_bare.poll() is None, "Live legacy bare PID without identity MUST remain fail-closed"

        recs = [
            json.loads(ln)
            for ln in audit_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        cleaned_pids = {r["detail"].get("pid"): r["detail"] for r in recs if r["event"] == "s2.orphan_cleaned"}
        assert decoy_live.pid in cleaned_pids
        assert cleaned_pids[decoy_live.pid]["image_path"] == live_img
        assert 999999 in cleaned_pids
    finally:
        pm.close()
        for p in (decoy_live, decoy_bare):
            if p is not None and p.poll() is None:
                p.kill()
