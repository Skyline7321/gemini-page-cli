"""Block 10 tests for `dispatch_task` Orca CLI bridge (safe stub default, enabled dispatch, security, audit)."""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any

from click.testing import CliRunner
import httpx
import pytest

from gateway.cli import cli as gateway_cli
from gateway.config import DEFAULT_ORCA_DISPATCH_TIMEOUT_S, GatewayConfig
from gateway.server import create_gateway_runtime
from gateway.tool_human_and_stubs import SUPPORTED_HOST_ORCA_AGENTS

from test_gateway_7a import _do_oauth_flow, _parse_mcp_response
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import EXPECTED_V1_TOOL_NAMES, _make_7b_config, _mcp_call


def _read_audit_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_block10_default_disabled_stays_stub_and_13_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[Any] = []

    def _forbid_run(*args: Any, **kwargs: Any) -> Any:
        called.append((args, kwargs))
        raise AssertionError("subprocess.run must NOT be called when allow_dispatch=False")

    monkeypatch.setattr(subprocess, "run", _forbid_run)

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "stub_default", read_only=False)
        (ws / "README.md").write_text("# Demo\n", encoding="utf-8")
        assert cfg.allow_dispatch is False
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 59001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Tool inventory stays strictly 13
                    r_list = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    )
                    tools = _parse_mcp_response(r_list)["result"]["tools"]
                    assert len(tools) == 13
                    assert [t["name"] for t in tools] == EXPECTED_V1_TOOL_NAMES

                    # /v1/perms reports allow_dispatch=False
                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["allow_dispatch"] is False

                    secret_instr = "UNIQUE_STUB_INSTRUCTION_PLAINTEXT_9981"
                    is_err, res = await _mcp_call(
                        client,
                        hdrs,
                        2,
                        "dispatch_task",
                        {
                            "target_agent": "codex",
                            "instruction": secret_instr,
                            "context_paths": ["README.md"],
                            "require_approval": True,
                        },
                    )
                    assert not is_err
                    assert res["ok"] is False
                    assert res["implemented"] is False
                    assert res["status"] == "stub_deferred_block10"
                    assert res["reason"] == "orca_bridge_scheduled_block10"
                    assert called == []

                    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
                    assert secret_instr not in raw_audit
                    events = _read_audit_events(cfg.audit_log_path)
                    stub_evs = [e for e in events if e["event"] == "stub.dispatch_task_invoked"]
                    assert len(stub_evs) == 1
                    assert stub_evs[0]["detail"]["instruction_chars"] == len(secret_instr)
                    assert stub_evs[0]["detail"]["instruction_sha256"] == hashlib.sha256(
                        secret_instr.encode("utf-8")
                    ).hexdigest()
        finally:
            rt.close()

    asyncio.run(_run())


def test_block10_enabled_dispatch_success_and_agent_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak-into-orca-env")

    def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
        idx = len(calls)
        if idx == 1:
            payload = {
                "ok": True,
                "result": {
                    "taskId": "task_111",
                    "dispatchId": "ctx_222",
                    "runId": "run_333",
                    "state": "ready",
                    "stage": "input_accepted",
                    "workspace": "repo::C:/ws",
                    "terminal": "structworker_abc",
                },
            }
        elif idx == 2:
            # Nested id variant
            payload = {
                "ok": True,
                "result": {
                    "task": {"id": "task_444"},
                    "dispatch": {"id": "ctx_555"},
                    "run": {"id": "run_666"},
                    "worker": {"id": "worker_777"},
                },
            }
        else:
            # Flat snake_case variant
            payload = {
                "ok": True,
                "task_id": "task_888",
                "dispatch_id": "ctx_999",
                "run_id": "run_000",
            }
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps(payload),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)

    async def _run() -> None:
        cfg, ws = _make_7b_config(
            tmp_path / "enabled_ok",
            read_only=False,
            allow_dispatch=True,
            orca_cli_path=r"C:\fake\orca.exe",
            orca_appdata=r"C:\fake\AppData\Roaming",
            orca_worktree="branch:block10",
            orca_dispatch_timeout_s=45,
        )
        (ws / "README.md").write_text("# Demo\n", encoding="utf-8")
        (ws / "src").mkdir()
        (ws / "src" / "main.py").write_text("print('ok')\n", encoding="utf-8")
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 59002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["allow_dispatch"] is True
                    assert "HIGH_RISK" in perms["policy"]["allow_dispatch_warning"]
                    assert perms["policy"]["orca_worktree"] == "branch:block10"
                    assert perms["policy"]["orca_dispatch_timeout_s"] == 45

                    # 1. codex -> codex (with context_paths & high priority)
                    instr1 = "UNIQUE_DISPATCH_INSTR_ALPHA_42 && rm -rf /not-executed"
                    is_err, r1 = await _mcp_call(
                        client,
                        hdrs,
                        10,
                        "dispatch_task",
                        {
                            "target_agent": "codex",
                            "instruction": instr1,
                            "priority": "high",
                            "context_paths": ["README.md", "src/main.py"],
                            "require_approval": True,
                        },
                    )
                    assert not is_err
                    assert r1["ok"] is True
                    assert r1["implemented"] is True
                    assert r1["status"] == "dispatched"
                    assert r1["target_agent"] == "codex"
                    assert r1["orca_agent"] == "codex"
                    assert r1["worktree"] == "branch:block10"
                    assert r1["task_id"] == "task_111"
                    assert r1["dispatch_id"] == "ctx_222"
                    assert r1["run_id"] == "run_333"
                    assert r1["receipt"]["state"] == "ready"
                    assert r1["receipt"]["stage"] == "input_accepted"

                    c1 = calls[0]
                    assert c1["argv"][:4] == [r"C:\fake\orca.exe", "orchestration", "worker-start", "--spec"]
                    assert instr1 in c1["argv"][4]
                    assert "README.md" in c1["argv"][4]
                    assert "src/main.py" in c1["argv"][4]
                    assert "Priority: high" in c1["argv"][4]
                    assert c1["argv"][5:] == ["--agent", "codex", "--worktree", "branch:block10", "--json"]
                    assert c1["kwargs"]["shell"] is False
                    assert c1["kwargs"]["timeout"] == 45
                    assert c1["kwargs"]["env"]["APPDATA"] == r"C:\fake\AppData\Roaming"
                    assert "OPENAI_API_KEY" not in c1["kwargs"]["env"]

                    # 2. antigravity -> antigravity (leading '-' safely prefixed)
                    instr2 = "--flag-like-instruction UNIQUE_DISPATCH_INSTR_BETA_43"
                    is_err, r2 = await _mcp_call(
                        client,
                        hdrs,
                        11,
                        "dispatch_task",
                        {
                            "target_agent": "antigravity",
                            "instruction": instr2,
                            "require_approval": True,
                        },
                    )
                    assert not is_err and r2["ok"] is True and r2["status"] == "dispatched"
                    assert r2["orca_agent"] == "antigravity"
                    assert r2["task_id"] == "task_444"
                    assert r2["dispatch_id"] == "ctx_555"
                    assert r2["run_id"] == "run_666"
                    assert calls[1]["argv"][4].startswith("Task:\n--flag-like-instruction")
                    assert calls[1]["argv"][6] == "antigravity"

                    # 3. hermes -> hermes
                    instr3 = "UNIQUE_DISPATCH_INSTR_GAMMA_44"
                    is_err, r3 = await _mcp_call(
                        client,
                        hdrs,
                        12,
                        "dispatch_task",
                        {
                            "target_agent": "hermes",
                            "instruction": instr3,
                            "require_approval": True,
                        },
                    )
                    assert not is_err and r3["ok"] is True and r3["status"] == "dispatched"
                    assert r3["orca_agent"] == "hermes"
                    assert r3["task_id"] == "task_888"
                    assert r3["dispatch_id"] == "ctx_999"
                    assert r3["run_id"] == "run_000"
                    assert calls[2]["argv"][6] == "hermes"

                    # Audit log records dispatched with length/hash ONLY (never plaintext instruction!)
                    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
                    for raw_instr in (instr1, instr2, instr3):
                        assert raw_instr not in raw_audit
                    events = _read_audit_events(cfg.audit_log_path)
                    disp_evs = [e for e in events if e["event"] == "dispatch.task_dispatched"]
                    assert len(disp_evs) == 3
                    assert disp_evs[0]["ok"] is True
                    assert disp_evs[0]["detail"]["status"] == "dispatched"
                    assert disp_evs[0]["detail"]["task_id"] == "task_111"
                    assert disp_evs[0]["detail"]["dispatch_id"] == "ctx_222"
                    assert disp_evs[0]["detail"]["run_id"] == "run_333"
                    assert disp_evs[0]["detail"]["instruction_chars"] == len(instr1)
                    assert disp_evs[0]["detail"]["instruction_sha256"] == hashlib.sha256(
                        instr1.encode("utf-8")
                    ).hexdigest()
        finally:
            rt.close()

    asyncio.run(_run())


def test_block10_unsupported_host_agents_rejected_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.run must NOT be called for unsupported host agents")

    monkeypatch.setattr(subprocess, "run", _forbid_run)

    async def _run() -> None:
        cfg, _ws = _make_7b_config(
            tmp_path / "unsupported_agents",
            read_only=False,
            allow_dispatch=True,
            orca_cli_path=r"C:\fake\orca.exe",
            orca_worktree="current",
        )
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 59003))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    for idx, unsup in enumerate(("claude", "local"), start=20):
                        instr = f"SECRET_UNSUP_INSTR_{unsup}_999"
                        is_err, res = await _mcp_call(
                            client,
                            hdrs,
                            idx,
                            "dispatch_task",
                            {"target_agent": unsup, "instruction": instr, "require_approval": True},
                        )
                        assert not is_err
                        assert res["ok"] is False
                        assert res["implemented"] is True
                        assert res["status"] == "failed"
                        assert res["reason"] == "unsupported_agent_on_host"
                        assert res["target_agent"] == unsup
                        assert res["supported_host_agents"] == sorted(SUPPORTED_HOST_ORCA_AGENTS)
                        assert instr not in cfg.audit_log_path.read_text(encoding="utf-8")

                    events = _read_audit_events(cfg.audit_log_path)
                    fail_evs = [e for e in events if e["event"] == "dispatch.task_failed"]
                    assert len(fail_evs) == 2
                    assert all(e["detail"]["reason"] == "unsupported_agent_on_host" for e in fail_evs)
        finally:
            rt.close()

    asyncio.run(_run())


def test_block10_orca_failures_return_ok_false_without_uncaught_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenarios = [
        # 1. Non-zero exit with structured JSON error
        lambda argv, **kw: subprocess.CompletedProcess(
            args=argv,
            returncode=1,
            stdout=json.dumps({"ok": False, "error": {"code": "runtime_unavailable", "message": "Orca offline"}}),
            stderr="",
        ),
        # 2. Non-zero exit with plain stderr
        lambda argv, **kw: subprocess.CompletedProcess(
            args=argv,
            returncode=2,
            stdout="",
            stderr="fatal: unknown worktree selector",
        ),
        # 3. Exit 0 with ok=false JSON
        lambda argv, **kw: subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps({"ok": False, "reason": "agent_not_enabled", "message": "disabled"}),
            stderr="",
        ),
        # 4. Exit 0 with non-JSON output
        lambda argv, **kw: subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout="unexpected plain text output",
            stderr="",
        ),
        # 5. Subprocess timeout
        lambda argv, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd=argv, timeout=kw.get("timeout", 10))),
        # 6. Missing binary
        lambda argv, **kw: (_ for _ in ()).throw(FileNotFoundError("No such file: orca.exe")),
    ]
    step = {"i": 0}

    def _dispatch_scenario(argv: list[str], **kwargs: Any) -> Any:
        fn = scenarios[step["i"]]
        step["i"] += 1
        return fn(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", _dispatch_scenario)

    async def _run() -> None:
        cfg, _ws = _make_7b_config(
            tmp_path / "orca_failures",
            read_only=False,
            allow_dispatch=True,
            orca_cli_path=r"C:\fake\orca.exe",
            orca_worktree="current",
            orca_dispatch_timeout_s=15,
        )
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 59004))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    expected_reasons = [
                        "runtime_unavailable",
                        "orca_dispatch_failed",
                        "agent_not_enabled",
                        "orca_invalid_json_response",
                        "orca_timeout",
                        "orca_cli_not_found",
                    ]
                    for idx, want_reason in enumerate(expected_reasons, start=30):
                        instr = f"FAIL_CASE_RAW_INSTR_{idx}_DO_NOT_LOG"
                        is_err, res = await _mcp_call(
                            client,
                            hdrs,
                            idx,
                            "dispatch_task",
                            {"target_agent": "codex", "instruction": instr, "require_approval": True},
                        )
                        assert not is_err
                        assert res["ok"] is False
                        assert res["implemented"] is True
                        assert res["status"] == "failed"
                        assert res["reason"] == want_reason
                        assert res["error"]
                        assert instr not in cfg.audit_log_path.read_text(encoding="utf-8")

                    events = _read_audit_events(cfg.audit_log_path)
                    fail_evs = [e for e in events if e["event"] == "dispatch.task_failed"]
                    assert len(fail_evs) == len(expected_reasons)
                    assert [e["detail"]["reason"] for e in fail_evs] == expected_reasons
                    assert all(e["ok"] is False and e["detail"]["status"] == "failed" for e in fail_evs)
        finally:
            rt.close()

    asyncio.run(_run())


def test_block10_policy_and_input_rejections_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.run must NOT be called when input/policy is rejected")

    monkeypatch.setattr(subprocess, "run", _forbid_run)

    async def _run() -> None:
        # Case A: read_only=True still blocks dispatch_task even if allow_dispatch=True
        cfg_ro, _ws_ro = _make_7b_config(
            tmp_path / "ro_gate",
            read_only=True,
            allow_dispatch=True,
            orca_worktree="current",
        )
        rt_ro = create_gateway_runtime(cfg_ro)
        try:
            async with rt_ro.app.router.lifespan_context(rt_ro.app):
                transport = httpx.ASGITransport(app=rt_ro.app, client=("127.0.0.1", 59005))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_ro)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    is_err, _ = await _mcp_call(
                        client,
                        hdrs,
                        40,
                        "dispatch_task",
                        {"target_agent": "codex", "instruction": "hello", "require_approval": True},
                    )
                    assert is_err
        finally:
            rt_ro.close()

        # Case B: allow_dispatch=True, read_only=False, missing orca_worktree -> fails closed
        cfg_nowt, ws_nowt = _make_7b_config(
            tmp_path / "no_wt",
            read_only=False,
            allow_dispatch=True,
            orca_worktree=None,
        )
        (ws_nowt / ".env").write_text("SECRET=1\n", encoding="utf-8")
        rt_nowt = create_gateway_runtime(cfg_nowt)
        try:
            async with rt_nowt.app.router.lifespan_context(rt_nowt.app):
                transport = httpx.ASGITransport(app=rt_nowt.app, client=("127.0.0.1", 59006))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_nowt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Missing orca_worktree -> ok=False with reason
                    is_err, res = await _mcp_call(
                        client,
                        hdrs,
                        41,
                        "dispatch_task",
                        {"target_agent": "codex", "instruction": "run tests", "require_approval": True},
                    )
                    assert not is_err
                    assert res["ok"] is False
                    assert res["status"] == "failed"
                    assert res["reason"] == "orca_worktree_not_configured"

                    # Unknown agent -> ToolError
                    assert (
                        await _mcp_call(
                            client,
                            hdrs,
                            42,
                            "dispatch_task",
                            {"target_agent": "evilbot", "instruction": "hi", "require_approval": True},
                        )
                    )[0]

                    # require_approval=False -> ToolError
                    assert (
                        await _mcp_call(
                            client,
                            hdrs,
                            43,
                            "dispatch_task",
                            {"target_agent": "codex", "instruction": "hi", "require_approval": False},
                        )
                    )[0]

                    # instruction > 4000 -> ToolError
                    assert (
                        await _mcp_call(
                            client,
                            hdrs,
                            44,
                            "dispatch_task",
                            {"target_agent": "codex", "instruction": "x" * 4001, "require_approval": True},
                        )
                    )[0]

                    # sensitive context_paths -> ToolError
                    assert (
                        await _mcp_call(
                            client,
                            hdrs,
                            45,
                            "dispatch_task",
                            {
                                "target_agent": "codex",
                                "instruction": "hi",
                                "context_paths": [".env"],
                                "require_approval": True,
                            },
                        )
                    )[0]
        finally:
            rt_nowt.close()

    asyncio.run(_run())


def test_block10_config_env_validation_and_cli_options(tmp_path: Path) -> None:
    home = tmp_path / "gw_home"
    ws = tmp_path / "ws"
    ws.mkdir()

    # Default env -> allow_dispatch=False
    cfg_default = GatewayConfig.from_env(home_dir=home, workspace_root=ws, env={})
    assert cfg_default.allow_dispatch is False
    assert cfg_default.orca_cli_path is None
    assert cfg_default.orca_appdata is None
    assert cfg_default.orca_worktree is None
    assert cfg_default.orca_from_handle is None
    assert cfg_default.orca_dispatch_timeout_s == DEFAULT_ORCA_DISPATCH_TIMEOUT_S

    # Configured env
    cfg_env = GatewayConfig.from_env(
        home_dir=home,
        workspace_root=ws,
        env={
            "GATEWAY_ALLOW_DISPATCH": "1",
            "GATEWAY_ORCA_CLI_PATH": r"C:\orca\orca.exe",
            "GATEWAY_ORCA_APPDATA": r"C:\Users\example\AppData\Roaming",
            "GATEWAY_ORCA_WORKTREE": "branch:block10",
            "GATEWAY_ORCA_FROM_HANDLE": "orca_session_id:test-session-1",
            "GATEWAY_ORCA_DISPATCH_TIMEOUT_S": "90",
        },
    )
    assert cfg_env.allow_dispatch is True
    assert cfg_env.orca_cli_path == r"C:\orca\orca.exe"
    assert cfg_env.orca_appdata == r"C:\Users\example\AppData\Roaming"
    assert cfg_env.orca_worktree == "branch:block10"
    assert cfg_env.orca_from_handle == "orca_session_id:test-session-1"
    assert cfg_env.orca_dispatch_timeout_s == 90

    # Invalid worktree / from_handle leading '-' rejected
    with pytest.raises(ValueError, match="orca_worktree"):
        GatewayConfig(home_dir=home, workspace_root=ws, orca_worktree="--inject")
    with pytest.raises(ValueError, match="orca_from_handle"):
        GatewayConfig(home_dir=home, workspace_root=ws, orca_from_handle="--inject")

    # Control characters rejected
    with pytest.raises(ValueError, match="control characters"):
        GatewayConfig(home_dir=home, workspace_root=ws, orca_appdata="C:\\bad\npath")
    with pytest.raises(ValueError, match="control characters"):
        GatewayConfig(home_dir=home, workspace_root=ws, orca_from_handle="term\nbad")

    # Invalid timeout rejected
    with pytest.raises(ValueError, match="orca_dispatch_timeout_s"):
        GatewayConfig(home_dir=home, workspace_root=ws, orca_dispatch_timeout_s=0)
    with pytest.raises(ValueError, match="orca_dispatch_timeout_s"):
        GatewayConfig(home_dir=home, workspace_root=ws, orca_dispatch_timeout_s=301)

    # CLI serve --help lists all Block 10 options
    runner = CliRunner()
    res = runner.invoke(gateway_cli, ["serve", "--help"])
    assert res.exit_code == 0
    for flag in (
        "--allow-dispatch",
        "--orca-cli-path",
        "--orca-appdata",
        "--orca-worktree",
        "--orca-from-handle",
        "--orca-dispatch-timeout",
    ):
        assert flag in res.output


def test_block10_orca_from_handle_and_terminal_handle_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps(
                {
                    "ok": True,
                    "result": {
                        "taskId": "task_from_1",
                        "dispatchId": "ctx_from_1",
                        "runId": "run_from_1",
                    },
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-must-not-leak")

    async def _run() -> None:
        # Case 1: Explicit orca_from_handle -> passes --from <handle>, does NOT inject host ORCA_TERMINAL_HANDLE
        monkeypatch.setenv("ORCA_TERMINAL_HANDLE", "host_term_handle_ignored")
        cfg_explicit, _ws1 = _make_7b_config(
            tmp_path / "from_explicit",
            read_only=False,
            allow_dispatch=True,
            orca_cli_path=r"C:\fake\orca.exe",
            orca_worktree="branch:block10",
            orca_from_handle="orca_session_id:caller-99",
        )
        rt1 = create_gateway_runtime(cfg_explicit)
        try:
            async with rt1.app.router.lifespan_context(rt1.app):
                transport = httpx.ASGITransport(app=rt1.app, client=("127.0.0.1", 59007))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt1)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["orca_from_handle_configured"] is True

                    is_err, r1 = await _mcp_call(
                        client,
                        hdrs,
                        60,
                        "dispatch_task",
                        {"target_agent": "codex", "instruction": "run check", "require_approval": True},
                    )
                    assert not is_err and r1["ok"] is True and r1["status"] == "dispatched"
        finally:
            rt1.close()

        assert calls[0]["argv"] == [
            r"C:\fake\orca.exe",
            "orchestration",
            "worker-start",
            "--spec",
            "run check",
            "--agent",
            "codex",
            "--worktree",
            "branch:block10",
            "--from",
            "orca_session_id:caller-99",
            "--json",
        ]
        assert "ORCA_TERMINAL_HANDLE" not in calls[0]["kwargs"]["env"]
        assert "OPENAI_API_KEY" not in calls[0]["kwargs"]["env"]

        # Case 2: orca_from_handle unset + host ORCA_TERMINAL_HANDLE present -> injected into child env, no --from
        monkeypatch.setenv("ORCA_TERMINAL_HANDLE", "term_handle_from_host_env")
        cfg_env_fallback, _ws2 = _make_7b_config(
            tmp_path / "from_env_fallback",
            read_only=False,
            allow_dispatch=True,
            orca_cli_path=r"C:\fake\orca.exe",
            orca_worktree="branch:block10",
            orca_from_handle=None,
        )
        rt2 = create_gateway_runtime(cfg_env_fallback)
        try:
            async with rt2.app.router.lifespan_context(rt2.app):
                transport = httpx.ASGITransport(app=rt2.app, client=("127.0.0.1", 59008))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt2)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["orca_from_handle_configured"] is False

                    is_err, r2 = await _mcp_call(
                        client,
                        hdrs,
                        61,
                        "dispatch_task",
                        {"target_agent": "hermes", "instruction": "check status", "require_approval": True},
                    )
                    assert not is_err and r2["ok"] is True and r2["status"] == "dispatched"
        finally:
            rt2.close()

        assert "--from" not in calls[1]["argv"]
        assert calls[1]["kwargs"]["env"]["ORCA_TERMINAL_HANDLE"] == "term_handle_from_host_env"
        assert "OPENAI_API_KEY" not in calls[1]["kwargs"]["env"]

        # Case 3: both unset -> no --from and no ORCA_TERMINAL_HANDLE in child env
        monkeypatch.delenv("ORCA_TERMINAL_HANDLE", raising=False)
        cfg_none, _ws3 = _make_7b_config(
            tmp_path / "from_none",
            read_only=False,
            allow_dispatch=True,
            orca_cli_path=r"C:\fake\orca.exe",
            orca_worktree="branch:block10",
            orca_from_handle=None,
        )
        rt3 = create_gateway_runtime(cfg_none)
        try:
            async with rt3.app.router.lifespan_context(rt3.app):
                transport = httpx.ASGITransport(app=rt3.app, client=("127.0.0.1", 59009))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt3)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    is_err, r3 = await _mcp_call(
                        client,
                        hdrs,
                        62,
                        "dispatch_task",
                        {"target_agent": "antigravity", "instruction": "hello", "require_approval": True},
                    )
                    assert not is_err and r3["ok"] is True and r3["status"] == "dispatched"
        finally:
            rt3.close()

        assert "--from" not in calls[2]["argv"]
        assert "ORCA_TERMINAL_HANDLE" not in calls[2]["kwargs"]["env"]

    asyncio.run(_run())

