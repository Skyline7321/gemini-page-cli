"""Block 7b comprehensive test suite for the finalized 13-tool v1 toolset & security gates.

Covers:
1. Toolset count (exact 13 <= 13), mandatory annotations, freeze, catalog/perms, static add_tool guard.
2. `fs_read` & `fs_write` (read/outline/list/write/patch, TASKS.md, PathJail, symlink/junction block, sensitive blacklist, output redaction, audit changed_files).
3. `code_search` (grep/glob/outline/symbol/references, sensitive filtering).
4. `command_run` (whitelisted argv runner, RCE bypass rejections, protected branch guard, sanitized env).
5. `process_manage` (start/status/chunked output/stop/kill_all, concurrency cap, TTL reap, local emergency-stop endpoint, audit trail).
6. `web_research` (SearXNG unconfigured & mock search, HTML fetch, SSRF private/loopback/DNS/redirect blocks, 429/CAPTCHA immediate stop).
7. `browser_read` & `browser_act` (cli-anything-chrome argv wrapper, fail-closed allowlist, hard-denied Google/Gemini domains, forbidden profile guard, L3 triple gate, Always-Allow & password fill guards, eval ban).
8. `ask_human` (non-blocking queue outside workspace, works in read_only/write_paused, loopback reply endpoint) + `generate_image` & `dispatch_task` validated stubs.
9. 7b GatewayConfig validation & strict 127.0.0.1 / non-8787 invariants unchanged.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Optional

import httpx
import pytest

from gateway.config import GatewayConfig
from gateway.path_jail import PathJail, PathJailError
from gateway.server import create_gateway_runtime
from gateway.tool_browser import BrowserPolicyError, SubprocessChromeCliBackend
from gateway.tool_runner import CommandPolicy, CommandPolicyError, build_sanitized_env
from gateway.tools import ToolRegistry
from mcp_types import ToolAnnotations

from test_gateway_7a import FakeClock, _do_oauth_flow, _parse_mcp_response
from test_gateway_7a_hermes_fixes import _init_mcp_session

EXPECTED_V1_TOOL_NAMES = [
    "gateway_ping",
    "fs_read",
    "fs_write",
    "code_search",
    "command_run",
    "process_manage",
    "web_research",
    "browser_read",
    "browser_act",
    "ask_human",
    "generate_image",
    "dispatch_task",
    "task_board",
]


def _make_7b_config(tmp_path: Path, **overrides: Any) -> tuple[GatewayConfig, Path]:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    home = tmp_path / "gw-home"
    kwargs: dict[str, Any] = {
        "home_dir": home,
        "port": 8790,
        "workspace_root": ws,
        "read_only": True,
        "enforce_owner_only_acl": False,
        "json_response": True,
    }
    kwargs.update(overrides)
    return GatewayConfig(**kwargs), ws


async def _mcp_call(
    client: httpx.AsyncClient,
    mcp_headers: dict[str, str],
    req_id: int,
    name: str,
    arguments: dict[str, Any],
) -> tuple[bool, Any]:
    resp = await client.post(
        "/mcp",
        headers=mcp_headers,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200, resp.text
    result = _parse_mcp_response(resp)["result"]
    is_err = bool(result.get("isError", False))
    text = result["content"][0]["text"]
    if is_err:
        return True, text
    return False, json.loads(text)


class FakeChromeBackend:
    """In-memory mock of `cli-anything-chrome` JSON CLI for deterministic offline testing."""

    def __init__(self, *, profile: str = "C:/Users/example/isolated-chrome-test") -> None:
        self.profile = profile
        self.current_url = "https://app.example.com/"
        self.redirect_to: Optional[str] = None
        self.page_title = "Tower Defense Demo"
        self.page_text = "Wave 1 Gold 100"
        self.tabs: list[dict[str, str]] = [
            {"id": "tab-1", "url": "https://app.example.com/", "title": "Tower Defense Demo"},
            {"id": "tab-private", "url": "https://mail.google.com/mail/u/0/", "title": "Private Mail"},
        ]
        self.elements: dict[str, list[dict[str, str]]] = {
            "#play": [{"tag": "button", "id": "play", "text": "Start Wave"}],
            "#allow-btn": [{"tag": "button", "id": "allow-btn", "text": "Always allow"}],
            "#allow-cn": [{"tag": "button", "id": "allow-cn", "text": "始终允许此工具"}],
        }
        self.calls: list[list[str]] = []

    def invoke(self, args: list[str], *, timeout_s: int = 20) -> dict[str, Any]:
        self.calls.append(list(args))
        # Strip optional leading --target <id>
        cmd = list(args)
        if len(cmd) >= 2 and cmd[0] == "--target":
            cmd = cmd[2:]
        if cmd[:2] == ["browser", "status"]:
            return {"running": True, "port": 9229, "tabs": len(self.tabs), "profile": self.profile}
        if cmd[:2] == ["tab", "list"]:
            return {"tabs": self.tabs}
        if cmd[:2] == ["tab", "new"]:
            self.current_url = cmd[2]
            return {"id": "tab-new-1", "url": cmd[2]}
        if cmd[:2] == ["tab", "close"]:
            return {"closed": cmd[2]}
        if cmd[0] == "goto":
            self.current_url = self.redirect_to or cmd[1]
            return {"url": self.current_url, "title": self.page_title}
        if cmd[0] == "url":
            return {"url": self.current_url}
        if cmd[0] == "text":
            return {"text": self.page_text}
        if cmd[0] == "query":
            sel = cmd[1]
            return {"elements": self.elements.get(sel, [{"tag": "div", "id": "", "text": "item"}])}
        if cmd[0] == "links":
            return {
                "links": [
                    {"text": "Docs", "href": "https://app.example.com/docs"},
                    {"text": "External", "href": "https://evil.example.com/phish"},
                ]
            }
        if cmd[0] == "screenshot":
            out_path = Path(cmd[1])
            out_path.write_bytes(b"\x89PNG\r\n\x1a\nFAKEPNGDATA")
            return {"path": cmd[1]}
        if cmd[0] in ("click", "fill", "press", "wait"):
            return {"ok": True, "action": cmd[0]}
        raise AssertionError(f"Unexpected fake chrome command: {args!r}")


# ---------------------------------------------------------------------------
# 1. Finalized 13-tool inventory, annotations, freeze, and catalog/perms
# ---------------------------------------------------------------------------


def test_v1_toolset_count_cap_annotations_and_catalog_perms(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path, read_only=True)
        runtime = create_gateway_runtime(cfg)
        try:
            assert runtime.tool_registry.count == 13
            assert runtime.tool_registry.frozen is True
            registered_names = [t.name for t in runtime.tool_registry.list_registered()]
            assert registered_names == EXPECTED_V1_TOOL_NAMES

            # Desktop and spreadsheet/table MUST NOT exist in v1; Block 8 adds task_board.
            for excluded in ("desktop", "spreadsheet", "table"):
                assert all(excluded not in n for n in registered_names)
            assert "task_board" in registered_names

            # Frozen registry & direct add_tool guard still hold.
            with pytest.raises(RuntimeError, match="frozen"):
                runtime.tool_registry.register(
                    lambda: None,
                    name="tool_13",
                    title="T13",
                    description="T13",
                    annotations=ToolAnnotations(
                        read_only_hint=True,
                        destructive_hint=False,
                        idempotent_hint=True,
                        open_world_hint=False,
                    ),
                    mutating=False,
                )
            with pytest.raises(RuntimeError, match="Direct mcp_server.add_tool"):
                runtime.mcp_server.add_tool(lambda: None, name="bypass")

            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    _sid, mcp_headers = await _init_mcp_session(client, flow["access_token"])

                    list_resp = await client.post(
                        "/mcp",
                        headers=mcp_headers,
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    )
                    assert list_resp.status_code == 200
                    tools_list = _parse_mcp_response(list_resp)["result"]["tools"]
                    assert len(tools_list) == 13
                    for tool in tools_list:
                        ann = tool.get("annotations") or {}
                        for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                            assert isinstance(ann.get(key), bool), f"{tool['name']} missing bool {key}"

                    cat = (await client.get("/v1/catalog")).json()
                    assert cat["tool_count"] == 13
                    assert cat["max_tools"] == 13
                    cat_by_name = {t["name"]: t for t in cat["tools"]}
                    assert cat_by_name["browser_read"]["permission_level"] == "L1_BROWSER_READ"
                    assert cat_by_name["browser_act"]["permission_level"] == "L3_BROWSER_WRITE"
                    assert cat_by_name["browser_act"]["confirmation"] == "explicit_per_call"
                    assert cat_by_name["command_run"]["permission_level"] == "L2_WORKSPACE_EXEC"

                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["always_allow_offered"] is False
                    assert perms["policy"]["allow_browser_write"] is False
                    assert perms["policy"]["workspace_configured"] is True
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. fs_read & fs_write: PathJail, junction/symlink, blacklist, redaction, TASKS.md
# ---------------------------------------------------------------------------


def test_fs_read_and_fs_write_path_jail_sensitive_blacklist_and_tasks_md(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg_ro, ws = _make_7b_config(tmp_path / "ro", read_only=True)
        (ws / "hello.py").write_text(
            "def greet(name):\n    return f'hi {name}'\n\nAPI = 'sk-abcdefghijklmnopqrstuvwxyz123456'\n",
            encoding="utf-8",
        )
        (ws / ".env").write_text("SECRET_KEY=super_secret_env_val\n", encoding="utf-8")
        (ws / "id_rsa").write_text("PRIVATE KEY DATA\n", encoding="utf-8")
        (ws / "Cookies").write_text("chrome cookie sqlite\n", encoding="utf-8")
        (ws / ".git").mkdir()
        (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (ws / ".ssh").mkdir()
        (ws / ".ssh" / "config").write_text("Host *\n", encoding="utf-8")

        # Create a real external directory and link it inside workspace (junction on Windows, symlink on POSIX)
        outside_dir = tmp_path / "outside-secret"
        outside_dir.mkdir()
        (outside_dir / "leak.txt").write_text("OUTSIDE_SECRET_DATA", encoding="utf-8")
        link_path = ws / "linked_out"
        if os.name == "nt":
            res = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(outside_dir)],
                capture_output=True,
                check=False,
            )
            link_created = res.returncode == 0
        else:
            os.symlink(outside_dir, link_path)
            link_created = True
        assert link_created

        # Read-only mode: fs_read works, fs_write blocked!
        rt_ro = create_gateway_runtime(cfg_ro)
        try:
            async with rt_ro.app.router.lifespan_context(rt_ro.app):
                transport = httpx.ASGITransport(app=rt_ro.app, client=("127.0.0.1", 51002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_ro)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, read_res = await _mcp_call(
                        client, hdrs, 10, "fs_read", {"action": "read", "path": "hello.py", "start_line": 1, "end_line": 4}
                    )
                    assert not err
                    assert "def greet" in read_res["content"]
                    # API key scrubbed!
                    assert "sk-abcdefghijklmnopqrstuvwxyz123456" not in read_res["content"]
                    assert "[REDACTED_API_KEY]" in read_res["content"]

                    err, outline_res = await _mcp_call(
                        client, hdrs, 11, "fs_read", {"action": "outline", "path": "hello.py"}
                    )
                    assert not err
                    assert outline_res["symbols"][0]["name"] == "greet"

                    err, list_res = await _mcp_call(client, hdrs, 12, "fs_read", {"action": "list", "path": "."})
                    assert not err
                    listed_names = {e["name"] for e in list_res["entries"]}
                    assert "hello.py" in listed_names
                    # Sensitive files, .git, and junction MUST NOT appear!
                    for hidden in (".env", "id_rsa", "Cookies", ".git", ".ssh", "linked_out"):
                        assert hidden not in listed_names

                    # Sensitive reads & escapes rejected!
                    for bad_path in (
                        ".env",
                        "id_rsa",
                        "Cookies",
                        ".git/config",
                        ".ssh/config",
                        "../outside-secret/leak.txt",
                        str(outside_dir / "leak.txt"),
                        "linked_out/leak.txt",
                        "CON",
                        "\\\\server\\share\\file.txt",
                    ):
                        is_err, msg = await _mcp_call(client, hdrs, 13, "fs_read", {"action": "read", "path": bad_path})
                        assert is_err, f"Expected denial for {bad_path!r}, got {msg!r}"

                    # fs_write denied in read_only=True mode!
                    is_err, msg = await _mcp_call(
                        client, hdrs, 14, "fs_write", {"action": "write", "path": "TASKS.md", "content": "- [ ] task 1\n"}
                    )
                    assert is_err and "read_only" in msg
        finally:
            rt_ro.close()

        # Standard write mode: write + patch TASKS.md & verify changed_files in audit receipt!
        cfg_rw, ws2 = _make_7b_config(tmp_path / "rw", read_only=False)
        rt_rw = create_gateway_runtime(cfg_rw)
        try:
            async with rt_rw.app.router.lifespan_context(rt_rw.app):
                transport = httpx.ASGITransport(app=rt_rw.app, client=("127.0.0.1", 51003))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_rw)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, wr = await _mcp_call(
                        client,
                        hdrs,
                        20,
                        "fs_write",
                        {"action": "write", "path": "TASKS.md", "content": "# Tasks\n- [ ] Build 7b\n"},
                    )
                    assert not err and wr["changed_files"] == ["TASKS.md"]

                    err, pr = await _mcp_call(
                        client,
                        hdrs,
                        21,
                        "fs_write",
                        {
                            "action": "patch",
                            "path": "TASKS.md",
                            "target": "- [ ] Build 7b",
                            "replacement": "- [x] Build 7b",
                        },
                    )
                    assert not err and pr["replacements"] == 1
                    assert "- [x] Build 7b" in (ws2 / "TASKS.md").read_text(encoding="utf-8")

                    # Sensitive write still blocked even in rw mode!
                    err, _ = await _mcp_call(
                        client, hdrs, 22, "fs_write", {"action": "write", "path": ".env", "content": "A=1"}
                    )
                    assert err

                    receipts = [
                        json.loads(line)
                        for line in cfg_rw.audit_log_path.read_text(encoding="utf-8").splitlines()
                        if '"tool.receipt"' in line
                    ]
                    write_receipts = [r for r in receipts if r["detail"]["tool"] == "fs_write" and r["ok"]]
                    assert any("TASKS.md" in r["detail"]["changed_files"] for r in write_receipts)
        finally:
            rt_rw.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. code_search (grep, glob, outline, symbol, references)
# ---------------------------------------------------------------------------


def test_code_search_grep_glob_outline_symbol_references(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=True)
        (ws / "src").mkdir()
        (ws / "src" / "tower.py").write_text(
            "class ArcherTower:\n"
            "    def fire_arrow(self, dmg):\n"
            "        return dmg * 2\n\n"
            "def compute_dps(t):\n"
            "    return t.fire_arrow(10)\n",
            encoding="utf-8",
        )
        (ws / "src" / "ui.js").write_text(
            "export function renderHud(score) {\n  return score;\n}\n",
            encoding="utf-8",
        )
        (ws / ".env").write_text("fire_arrow=SECRET_SHOULD_NEVER_MATCH\n", encoding="utf-8")

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 51004))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, g = await _mcp_call(
                        client, hdrs, 30, "code_search", {"action": "grep", "query": "fire_arrow"}
                    )
                    assert not err and g["count"] == 2
                    assert all(m["path"] != ".env" for m in g["matches"])

                    err, gl = await _mcp_call(
                        client, hdrs, 31, "code_search", {"action": "glob", "query": "*.py"}
                    )
                    assert not err and gl["matches"] == ["src/tower.py"]

                    err, out = await _mcp_call(
                        client, hdrs, 32, "code_search", {"action": "outline", "path": "src"}
                    )
                    assert not err and out["file_count"] == 2

                    err, sym = await _mcp_call(
                        client, hdrs, 33, "code_search", {"action": "symbol", "query": "ArcherTower.fire_arrow"}
                    )
                    assert not err and sym["count"] == 1
                    assert "return dmg * 2" in sym["definitions"][0]["snippet"]

                    err, refs = await _mcp_call(
                        client, hdrs, 34, "code_search", {"action": "references", "query": "fire_arrow"}
                    )
                    assert not err
                    assert refs["definition_count"] == 1
                    assert refs["reference_count"] == 1
                    assert all(r["path"] != ".env" for r in refs["references"])
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. command_run: allowlist, RCE bypass blocks, protected branch, sanitized env
# ---------------------------------------------------------------------------


def test_command_run_whitelisted_and_rce_bypass_rejections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Verify sanitized environment strips sensitive tokens/keys
    monkeypatch.setenv("GATEWAY_MASTER_TOKEN", "should_not_leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak-1234567890")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-leak")
    clean_env = build_sanitized_env()
    for secret_var in ("GATEWAY_MASTER_TOKEN", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY"):
        assert secret_var not in clean_env
    assert clean_env["GIT_TERMINAL_PROMPT"] == "0"

    # Static policy checks for all RCE / bypass vectors
    ws = tmp_path / "pol-ws"
    ws.mkdir()
    jail = PathJail(ws)
    # Default allow_exec=False permits pure analysis/VCS only; allow_exec=True permits workspace test/build.
    policy_safe = CommandPolicy(jail, protected_branches=("main", "master"), allow_exec=False, resolve_executables=False)
    policy = CommandPolicy(jail, protected_branches=("main", "master"), allow_exec=True, resolve_executables=False)

    # Allowed examples (safe mode + exec mode)
    assert policy_safe.validate("git", ["status", "--short"]).program == "git"
    assert policy_safe.validate("rg", ["TODO", "."]).program == "rg"
    assert policy_safe.validate("ruff", ["check", "."]).program == "ruff"
    assert policy.validate("python", ["-m", "pytest", "-q"]).program == "python"
    assert policy.validate("go", ["test", "./..."]).program == "go"
    assert policy.validate("cargo", ["check"]).program == "cargo"
    assert policy.validate("npm", ["run", "test"]).program == "npm"

    # RCE & privilege escalation bypass vectors MUST fail!
    forbidden_cases = [
        ("cmd", ["/c", "dir"]),
        ("powershell", ["-Command", "Get-Process"]),
        ("bash", ["-c", "id"]),
        ("C:\\Windows\\System32\\cmd.exe", ["/c", "echo hi"]),
        ("python", ["-c", "import os; print(os.environ)"]),
        ("python", ["evil.py"]),
        ("python", ["-m", "http.server"]),
        ("git", ["-c", "core.sshCommand=calc.exe", "status"]),
        ("git", ["-ccore.fsmonitor=evil", "status"]),
        ("git", ["--exec-path=/tmp", "status"]),
        ("git", ["--git-dir=../other", "status"]),
        ("git", ["push", "origin", "main"]),
        ("git", ["config", "--list"]),
        ("git", ["branch", "-D", "feature"]),
        ("git", ["commit", "--no-verify", "-m", "x"]),
        ("git", ["switch", "main"]),
        ("go", ["test", "-exec=calc", "./..."]),
        ("go", ["test", "-toolexec=evil", "./..."]),
        ("go", ["run", "main.go"]),
        ("cargo", ["run"]),
        ("cargo", ["test", "--config", "build.rustc-wrapper='evil'"]),
        ("npm", ["install", "evil-pkg"]),
        ("npm", ["run", "postinstall"]),
        ("rg", ["--pre=evil", "foo"]),
        ("pytest", ["-p", "evil_plugin"]),
        ("pytest", ["-o", "addopts=--help"]),
        ("ruff", ["format", "."]),  # missing --check
        ("mypy", ["--python-executable=/bin/sh", "."]),
    ]
    for prog, args in forbidden_cases:
        with pytest.raises(CommandPolicyError):
            policy.validate(prog, args)

    # Path escape via cwd or argument rejected
    with pytest.raises(CommandPolicyError):
        policy.validate("git", ["status"], cwd="..")
    with pytest.raises(CommandPolicyError):
        policy.validate("rg", ["secret", ".env"])

    # End-to-end execution via MCP: real python -m py_compile & git protected branch check
    async def _run() -> None:
        cfg, run_ws = _make_7b_config(tmp_path / "exec", read_only=False)
        (run_ws / "sample.py").write_text("x = 1 + 2\n", encoding="utf-8")

        # Initialize a temporary git repo on protected branch `master`
        subprocess.run(["git", "init", "-b", "master"], cwd=str(run_ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@local"], cwd=str(run_ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=str(run_ws), check=True, capture_output=True)

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 51005))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, py_res = await _mcp_call(
                        client,
                        hdrs,
                        40,
                        "command_run",
                        {"program": "python", "args": ["-m", "py_compile", "sample.py"]},
                    )
                    assert not err and py_res["ok"] is True and py_res["exit_code"] == 0

                    err, git_st = await _mcp_call(
                        client, hdrs, 41, "command_run", {"program": "git", "args": ["status", "--short"]}
                    )
                    assert not err and git_st["ok"] is True and "sample.py" in git_st["stdout"]

                    # Protected branch `master` blocks `git commit`!
                    is_err, msg = await _mcp_call(
                        client, hdrs, 42, "command_run", {"program": "git", "args": ["commit", "-m", "nope"]}
                    )
                    assert is_err and "protected branch" in msg
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. process_manage: start, status, chunked output, stop, kill_all, emergency-stop
# ---------------------------------------------------------------------------


def test_process_manage_lifecycle_chunked_output_emergency_stop_and_audit(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg, ws = _make_7b_config(
            tmp_path,
            read_only=False,
            allow_exec=True,
            max_background_processes=1,
            max_process_ttl_s=60,
        )
        # Create a small unittest file inside workspace (runs via allowlisted `python -m unittest`).
        (ws / "test_long_job.py").write_text(
            "import sys, time, unittest\n"
            "class LongJob(unittest.TestCase):\n"
            "    def test_tick(self):\n"
            "        for i in range(60):\n"
            "            print(f'TICK_{i}', flush=True)\n"
            "            time.sleep(0.15)\n",
            encoding="utf-8",
        )

        rt = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 51006))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # 1. Start allowlisted long process
                    err, started = await _mcp_call(
                        client,
                        hdrs,
                        50,
                        "process_manage",
                        {"action": "start", "program": "python", "args": ["-m", "unittest", "test_long_job.py"]},
                    )
                    assert not err and started["process"]["status"] == "running"
                    pid1 = started["process"]["process_id"]

                    # 2. Concurrency limit (max=1) blocks a second concurrent start
                    err2, msg2 = await _mcp_call(
                        client,
                        hdrs,
                        51,
                        "process_manage",
                        {"action": "start", "program": "python", "args": ["-m", "unittest", "test_long_job.py"]},
                    )
                    assert err2 and "max_background_processes" in msg2

                    # 3. Poll briefly for streamed real-time output and test chunked offset reads
                    out1: dict[str, Any] = {"output": "", "next_offset": 0}
                    for _ in range(25):
                        err, out1 = await _mcp_call(
                            client,
                            hdrs,
                            52,
                            "process_manage",
                            {"action": "output", "process_id": pid1, "offset": 0, "max_bytes": 256},
                        )
                        assert not err
                        if "TICK_" in out1["output"]:
                            break
                        await asyncio.sleep(0.1)
                    assert "TICK_" in out1["output"]
                    assert out1["next_offset"] >= len(out1["output"].encode("utf-8"))

                    # 4. Direct loopback read-only /v1/processes sees it running
                    proc_list = (await client.get("/v1/processes")).json()
                    assert proc_list["running_count"] == 1

                    # 5. Control plane emergency-stop: 401 unauth, 404 proxied, 200 with master token!
                    assert (await client.post("/v1/control/emergency-stop")).status_code == 401
                    assert (
                        await client.post(
                            "/v1/control/emergency-stop",
                            headers={"X-Forwarded-For": "203.0.113.9", "Authorization": f"Bearer {rt.master_token}"},
                        )
                    ).status_code == 404

                    es = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                    )
                    assert es.status_code == 200
                    es_body = es.json()
                    assert es_body["write_paused"] is True
                    assert es_body["killed_count"] == 1
                    assert pid1 in es_body["killed_process_ids"]

                    # 6. After emergency-stop, writes are paused and blocked!
                    is_err, msg = await _mcp_call(
                        client, hdrs, 53, "fs_write", {"action": "write", "path": "blocked.txt", "content": "x"}
                    )
                    assert is_err and "paused" in msg

                    # 7. Unpause writes, start another process, test TTL expiration & kill_all via MCP
                    unp = await client.post(
                        "/v1/control/pause-writes",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                        json={"paused": False},
                    )
                    assert unp.status_code == 200 and unp.json()["write_paused"] is False

                    err, s2 = await _mcp_call(
                        client,
                        hdrs,
                        54,
                        "process_manage",
                        {
                            "action": "start",
                            "program": "python",
                            "args": ["-m", "unittest", "test_long_job.py"],
                            "ttl_s": 5,
                        },
                    )
                    assert not err
                    pid2 = s2["process"]["process_id"]
                    clock.advance(10.0)
                    err, st2 = await _mcp_call(
                        client, hdrs, 55, "process_manage", {"action": "status", "process_id": pid2}
                    )
                    assert not err and st2["process"]["status"] == "timed_out"

                    # 8. Verify audit log captured full process lifecycle & emergency stop
                    events = [
                        json.loads(ln)["event"]
                        for ln in cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
                        if ln.strip()
                    ]
                    assert "process.started" in events
                    assert "process.emergency_killed" in events
                    assert "control.emergency_stop" in events
                    assert "process.timed_out" in events
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 6. web_research: SearXNG, HTML fetch, SSRF protection, 429/CAPTCHA immediate stop
# ---------------------------------------------------------------------------


def test_web_research_searxng_fetch_ssrf_and_captcha_stop(tmp_path: Path) -> None:
    async def _run() -> None:
        request_log: list[str] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            url_str = str(request.url)
            request_log.append(url_str)
            if url_str.startswith("http://127.0.0.1:8888/search"):
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "title": "Python Docs",
                                "url": "https://docs.python.org/3/",
                                "content": "Official docs sk-123456789012345678901234567890",
                                "engine": "duckduckgo",
                            }
                        ]
                    },
                )
            if url_str == "https://docs.example.org/guide":
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    text="<html><head><title>Guide</title><script>evil()</script></head>"
                    "<body><h1>Hello World</h1><p>Useful text.</p></body></html>",
                )
            if url_str == "https://docs.example.org/redirect-ssrf":
                return httpx.Response(302, headers={"location": "http://127.0.0.1:8787/secret"})
            if url_str == "https://docs.example.org/rate-limit":
                return httpx.Response(429, text="Too Many Requests")
            if url_str == "https://docs.example.org/captcha":
                return httpx.Response(
                    403,
                    headers={"content-type": "text/html"},
                    text="<html><body>Please verify you are human (cf-turnstile)</body></html>",
                )
            return httpx.Response(404, text="not found")

        def fake_dns(host: str) -> list[str]:
            if host == "rebind.example.org":
                return ["192.168.1.50"]
            return ["93.184.216.34"]

        transport_mock = httpx.MockTransport(mock_handler)
        cfg, _ws = _make_7b_config(
            tmp_path,
            read_only=True,
            searxng_url="http://127.0.0.1:8888",
            web_fetch_allowed_domains=("docs.example.org",),
        )
        rt = create_gateway_runtime(
            cfg,
            web_http_client_factory=lambda: httpx.Client(transport=transport_mock, follow_redirects=False),
            web_dns_resolver=fake_dns,
        )
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 51007))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # 1. SearXNG search works & redacts secrets
                    err, sr = await _mcp_call(
                        client, hdrs, 60, "web_research", {"action": "search", "query": "python mcp"}
                    )
                    assert not err and sr["count"] == 1
                    assert "[REDACTED_API_KEY]" in sr["results"][0]["snippet"]

                    # 2. Fetch HTML strips script & extracts clean text
                    err, fr = await _mcp_call(
                        client, hdrs, 61, "web_research", {"action": "fetch", "url": "https://docs.example.org/guide"}
                    )
                    assert not err and fr["title"] == "Guide"
                    assert "Hello World" in fr["content"] and "evil()" not in fr["content"]

                    # 3. SSRF & hard-denied domains blocked BEFORE any HTTP request!
                    before_count = len(request_log)
                    for bad_url in (
                        "http://127.0.0.1:8790/health",
                        "http://localhost:8787/",
                        "http://169.254.169.254/latest/meta-data/",
                        "http://10.0.0.1/admin",
                        "file:///C:/Windows/win.ini",
                        "https://rebind.example.org/secret",
                        "https://accounts.google.com/ServiceLogin",
                        "https://gemini.google.com/app",
                    ):
                        is_err, _ = await _mcp_call(
                            client, hdrs, 62, "web_research", {"action": "fetch", "url": bad_url}
                        )
                        assert is_err, f"SSRF/denied URL was not blocked: {bad_url}"
                    assert len(request_log) == before_count  # zero outbound calls!

                    # 4. Redirect to loopback blocked!
                    is_err, msg = await _mcp_call(
                        client,
                        hdrs,
                        63,
                        "web_research",
                        {"action": "fetch", "url": "https://docs.example.org/redirect-ssrf"},
                    )
                    assert is_err and "SSRF" in msg

                    # 5. HTTP 429 & CAPTCHA immediately stop (1 request, 0 retries)
                    n_before = len(request_log)
                    err, rl = await _mcp_call(
                        client,
                        hdrs,
                        64,
                        "web_research",
                        {"action": "fetch", "url": "https://docs.example.org/rate-limit"},
                    )
                    assert not err and rl["stopped"] is True
                    assert rl["stopped_reason"] == "verification_or_rate_limit_detected"
                    assert len(request_log) == n_before + 1

                    n_before2 = len(request_log)
                    err, cap = await _mcp_call(
                        client,
                        hdrs,
                        65,
                        "web_research",
                        {"action": "fetch", "url": "https://docs.example.org/captcha"},
                    )
                    assert not err and cap["stopped"] is True
                    assert cap["stopped_reason"] == "verification_or_rate_limit_detected"
                    assert len(request_log) == n_before2 + 1
        finally:
            rt.close()

        # Unconfigured SearXNG returns explicit not_configured without making any request
        cfg_no_sx, _ = _make_7b_config(tmp_path / "no-sx", read_only=True, searxng_url=None)
        rt2 = create_gateway_runtime(cfg_no_sx)
        try:
            async with rt2.app.router.lifespan_context(rt2.app):
                transport = httpx.ASGITransport(app=rt2.app, client=("127.0.0.1", 51008))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt2)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    err, res = await _mcp_call(
                        client, hdrs, 66, "web_research", {"action": "search", "query": "test"}
                    )
                    assert not err and res["status"] == "not_configured"
        finally:
            rt2.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. browser_read & browser_act: cli-anything-chrome wrapper, allowlist, L3 gate, redlines
# ---------------------------------------------------------------------------


def test_browser_read_and_browser_act_allowlist_privilege_separation_and_redlines(tmp_path: Path) -> None:
    # Verify real SubprocessChromeCliBackend argv builder & subcommand ban
    real_backend = SubprocessChromeCliBackend(cdp_port=9229)
    argv = real_backend.build_argv(["goto", "https://app.example.com"])
    assert "--json" in argv and "--port" in argv and "9229" in argv and "--no-fallback" in argv
    with pytest.raises(BrowserPolicyError):
        real_backend.build_argv(["eval", "document.cookie"])
    with pytest.raises(BrowserPolicyError):
        real_backend.build_argv(["browser", "start"])
    with pytest.raises(BrowserPolicyError):
        SubprocessChromeCliBackend(cdp_port=None).build_argv(["tab", "list"])

    async def _run() -> None:
        # Case A: Fail-closed when browser_allowed_domains is empty
        fake_empty = FakeChromeBackend()
        cfg_empty, _ = _make_7b_config(tmp_path / "empty", read_only=True, browser_allowed_domains=())
        rt_empty = create_gateway_runtime(cfg_empty, browser_backend=fake_empty)
        try:
            async with rt_empty.app.router.lifespan_context(rt_empty.app):
                transport = httpx.ASGITransport(app=rt_empty.app, client=("127.0.0.1", 51009))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_empty)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    is_err, msg = await _mcp_call(
                        client, hdrs, 70, "browser_read", {"action": "text"}
                    )
                    assert is_err and "empty" in msg
        finally:
            rt_empty.close()

        # Case B: Read-only mode + allowlist -> current-page browser_read works, goto & browser_act blocked!
        fake = FakeChromeBackend()
        cfg_ro, ws_ro = _make_7b_config(
            tmp_path / "bro",
            read_only=True,
            allow_browser_write=True,  # still MUST be blocked because read_only=True!
            browser_allowed_domains=("app.example.com", "gemini.google.com"),  # gemini MUST still be hard-denied!
        )
        rt_ro = create_gateway_runtime(cfg_ro, browser_backend=fake)
        try:
            async with rt_ro.app.router.lifespan_context(rt_ro.app):
                transport = httpx.ASGITransport(app=rt_ro.app, client=("127.0.0.1", 51010))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_ro)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # tabs hides private Gmail tab!
                    err, tabs = await _mcp_call(client, hdrs, 71, "browser_read", {"action": "tabs"})
                    assert not err and tabs["count"] == 1 and tabs["hidden_non_allowlisted_count"] == 1
                    assert all("mail.google.com" not in t["url"] for t in tabs["tabs"])

                    # S6: goto navigation is blocked in read_only=True mode!
                    is_err, msg = await _mcp_call(
                        client, hdrs, 72, "browser_read", {"action": "goto", "url": "https://app.example.com/"}
                    )
                    assert is_err and "read_only" in msg

                    # Current-page inspection (text + screenshot) works in read_only=True with zero workspace files written!
                    err, txt = await _mcp_call(client, hdrs, 74, "browser_read", {"action": "text"})
                    assert not err and "Wave 1" in txt["text"]

                    err, shot = await _mcp_call(client, hdrs, 75, "browser_read", {"action": "screenshot"})
                    assert not err and shot["bytes"] > 0 and shot["png_base64"] is not None
                    assert list(ws_ro.iterdir()) == []  # zero workspace mutation!

                    # CAPTCHA page immediately stops
                    fake.page_text = "Please verify you are human before continuing"
                    err, cap = await _mcp_call(client, hdrs, 77, "browser_read", {"action": "text"})
                    assert not err and cap["stopped"] is True
                    fake.page_text = "Wave 1 Gold 100"

                    # browser_act blocked by read_only=True even when allow_browser_write=True
                    is_err, msg = await _mcp_call(
                        client, hdrs, 78, "browser_act", {"action": "click", "selector": "#play"}
                    )
                    assert is_err and "read_only" in msg
        finally:
            rt_ro.close()

        # Case C: read_only=False BUT allow_browser_write=False (default) -> browser_act STILL blocked!
        cfg_no_bw, _ = _make_7b_config(
            tmp_path / "no-bw",
            read_only=False,
            allow_browser_write=False,
            browser_allowed_domains=("app.example.com",),
        )
        rt_no_bw = create_gateway_runtime(cfg_no_bw, browser_backend=FakeChromeBackend())
        try:
            async with rt_no_bw.app.router.lifespan_context(rt_no_bw.app):
                transport = httpx.ASGITransport(app=rt_no_bw.app, client=("127.0.0.1", 51011))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_no_bw)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    is_err, msg = await _mcp_call(
                        client, hdrs, 79, "browser_act", {"action": "click", "selector": "#play"}
                    )
                    assert is_err and "L3_BROWSER_WRITE" in msg
        finally:
            rt_no_bw.close()

        # Case D: Full L3 browser_act enabled -> goto + safe clicks/fills work, redlines still hard-blocked!
        fake_w = FakeChromeBackend()
        cfg_bw, _ = _make_7b_config(
            tmp_path / "bw",
            read_only=False,
            allow_browser_write=True,
            browser_allowed_domains=("app.example.com", "gemini.google.com"),
        )
        rt_bw = create_gateway_runtime(cfg_bw, browser_backend=fake_w)
        try:
            async with rt_bw.app.router.lifespan_context(rt_bw.app):
                transport = httpx.ASGITransport(app=rt_bw.app, client=("127.0.0.1", 51012))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_bw)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Hard-denied Gemini / Google accounts rejected even if mistakenly listed in allowlist!
                    for forbidden_url in ("https://gemini.google.com/app", "https://accounts.google.com/"):
                        is_err, msg = await _mcp_call(
                            client, hdrs, 790, "browser_read", {"action": "goto", "url": forbidden_url}
                        )
                        assert is_err and "hard-denied" in msg

                    # Allowed domain goto works when read_only=False & allow_browser_write=True
                    err, go = await _mcp_call(
                        client, hdrs, 791, "browser_read", {"action": "goto", "url": "https://app.example.com/"}
                    )
                    assert not err and go["title"] == "Tower Defense Demo"

                    # Post-navigation redirect out of allowlist caught!
                    fake_w.redirect_to = "https://evil.example.com/landing"
                    is_err, _ = await _mcp_call(
                        client, hdrs, 792, "browser_read", {"action": "goto", "url": "https://app.example.com/go"}
                    )
                    assert is_err
                    fake_w.redirect_to = None
                    fake_w.current_url = "https://app.example.com/"

                    err, clk = await _mcp_call(
                        client, hdrs, 80, "browser_act", {"action": "click", "selector": "#play"}
                    )
                    assert not err and clk["ok"] is True

                    err, fl = await _mcp_call(
                        client, hdrs, 81, "browser_act", {"action": "fill", "selector": "#player-name", "text": "Alice"}
                    )
                    assert not err and fl["chars"] == 5

                    err, pr = await _mcp_call(client, hdrs, 82, "browser_act", {"action": "press", "key": "Enter"})
                    assert not err and pr["key"] == "Enter"

                    # Redlines: Always-Allow click (EN & CN), password fill, eval, dangerous key, default Chrome profile!
                    for bad_args in (
                        {"action": "click", "selector": "#allow-btn"},
                        {"action": "click", "selector": "#allow-cn"},
                        {"action": "fill", "selector": "input[type=password]", "text": "pw"},
                        {"action": "press", "key": "Alt+F4"},
                        {"action": "eval", "text": "document.cookie"},
                    ):
                        is_err, _ = await _mcp_call(client, hdrs, 83, "browser_act", bad_args)
                        assert is_err, f"Expected browser_act redline block for {bad_args!r}"

                    # Default personal Chrome User Data profile rejected!
                    fake_w.profile = "C:/Users/example/AppData/Local/Google/Chrome/User Data"
                    is_err, msg = await _mcp_call(
                        client, hdrs, 84, "browser_act", {"action": "click", "selector": "#play"}
                    )
                    assert is_err and "user data" in msg.lower()
        finally:
            rt_bw.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 8. ask_human + v1 stubs (generate_image, dispatch_task)
# ---------------------------------------------------------------------------


def test_ask_human_and_v1_stubs_generate_image_dispatch_task(tmp_path: Path) -> None:
    async def _run() -> None:
        # ask_human works even in read_only=True AND write_paused=True!
        cfg_ro, _ws_ro = _make_7b_config(tmp_path / "hum", read_only=True, write_paused=True)
        rt_ro = create_gateway_runtime(cfg_ro)
        try:
            async with rt_ro.app.router.lifespan_context(rt_ro.app):
                transport = httpx.ASGITransport(app=rt_ro.app, client=("127.0.0.1", 51013))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_ro)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, asked = await _mcp_call(
                        client,
                        hdrs,
                        90,
                        "ask_human",
                        {
                            "action": "ask",
                            "question": f"Should we raise tower damage? ref={rt_ro.master_token}",
                            "options": ["Yes (+20%)", "No (keep baseline)"],
                            "urgency": "normal",
                        },
                    )
                    assert not err
                    ticket = asked["ticket"]
                    tid = ticket["ticket_id"]
                    assert ticket["status"] == "pending" and ticket["blocking"] is False
                    assert rt_ro.master_token not in ticket["question"]
                    assert "[REDACTED_SECRET]" in ticket["question"]
                    assert cfg_ro.human_queue_path.exists()
                    # Stored outside workspace!
                    assert cfg_ro.workspace_root not in cfg_ro.human_queue_path.parents

                    # Reply via direct loopback master control plane (401 unauth, 404 proxied, 200 auth)
                    assert (
                        await client.post(f"/v1/human/tickets/{tid}/reply", json={"answer": "Yes"})
                    ).status_code == 401
                    assert (
                        await client.post(
                            f"/v1/human/tickets/{tid}/reply",
                            headers={"X-Forwarded-For": "1.2.3.4", "Authorization": f"Bearer {rt_ro.master_token}"},
                            json={"answer": "Yes"},
                        )
                    ).status_code == 404
                    rep = await client.post(
                        f"/v1/human/tickets/{tid}/reply",
                        headers={"Authorization": f"Bearer {rt_ro.master_token}"},
                        json={"answer": "Yes (+20%), keep cost unchanged", "answered_by": "boss"},
                    )
                    assert rep.status_code == 200

                    err, st = await _mcp_call(
                        client, hdrs, 91, "ask_human", {"action": "status", "ticket_id": tid}
                    )
                    assert not err and st["ticket"]["status"] == "answered"
                    assert "Yes (+20%)" in st["ticket"]["answer"]

                    # Stubs are blocked in read_only=True mode
                    is_err, _ = await _mcp_call(
                        client, hdrs, 92, "generate_image", {"prompt": "tower sprite", "output_path": "art/tower.png"}
                    )
                    assert is_err
                    is_err, _ = await _mcp_call(
                        client,
                        hdrs,
                        93,
                        "dispatch_task",
                        {"target_agent": "codex", "instruction": "run tests"},
                    )
                    assert is_err
        finally:
            rt_ro.close()

        # In read_only=False mode, stubs validate inputs strictly and return structured stub responses
        cfg_rw, ws_rw = _make_7b_config(tmp_path / "stubs", read_only=False)
        (ws_rw / "README.md").write_text("# Demo\n", encoding="utf-8")
        (ws_rw / ".env").write_text("SECRET=1\n", encoding="utf-8")
        rt_rw = create_gateway_runtime(cfg_rw)
        try:
            async with rt_rw.app.router.lifespan_context(rt_rw.app):
                transport = httpx.ASGITransport(app=rt_rw.app, client=("127.0.0.1", 51014))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_rw)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # generate_image valid stub call -> zero files created
                    err, img = await _mcp_call(
                        client,
                        hdrs,
                        94,
                        "generate_image",
                        {"prompt": "pixel art archer tower", "output_path": "art/tower.png", "aspect_ratio": "1:1"},
                    )
                    assert not err
                    assert img["ok"] is False and img["implemented"] is False and img["status"] == "stub_unwired"
                    assert not (ws_rw / "art" / "tower.png").exists()

                    # generate_image rejects path escape & bad ext
                    assert (
                        await _mcp_call(
                            client, hdrs, 95, "generate_image", {"prompt": "x", "output_path": "../escape.png"}
                        )
                    )[0]
                    assert (
                        await _mcp_call(
                            client, hdrs, 96, "generate_image", {"prompt": "x", "output_path": "script.py"}
                        )
                    )[0]

                    # dispatch_task valid stub call
                    err, disp = await _mcp_call(
                        client,
                        hdrs,
                        97,
                        "dispatch_task",
                        {
                            "target_agent": "codex",
                            "instruction": "Verify unit tests",
                            "context_paths": ["README.md"],
                            "require_approval": True,
                        },
                    )
                    assert not err
                    assert disp["ok"] is False and disp["implemented"] is False
                    assert disp["status"] == "stub_deferred_block10"

                    # dispatch_task rejects unknown agent, require_approval=False, and sensitive context_paths
                    assert (
                        await _mcp_call(
                            client, hdrs, 98, "dispatch_task", {"target_agent": "evilbot", "instruction": "hi"}
                        )
                    )[0]
                    assert (
                        await _mcp_call(
                            client,
                            hdrs,
                            99,
                            "dispatch_task",
                            {"target_agent": "codex", "instruction": "hi", "require_approval": False},
                        )
                    )[0]
                    assert (
                        await _mcp_call(
                            client,
                            hdrs,
                            100,
                            "dispatch_task",
                            {"target_agent": "codex", "instruction": "hi", "context_paths": [".env"]},
                        )
                    )[0]
        finally:
            rt_rw.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 9. Config 7b validation & 127.0.0.1 / port 8787 invariants unchanged
# ---------------------------------------------------------------------------


def test_config_7b_validation_and_strict_loopback_unchanged(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    home = tmp_path / "home"

    # Strict 127.0.0.1 & port != 8787 unchanged
    with pytest.raises(ValueError, match="127.0.0.1"):
        GatewayConfig(home_dir=home, host="0.0.0.0", workspace_root=ws)
    with pytest.raises(ValueError, match="8787"):
        GatewayConfig(home_dir=home, port=8787, workspace_root=ws)

    # home_dir inside workspace_root rejected, and workspace_root inside home_dir rejected
    with pytest.raises(ValueError, match="outside workspace_root"):
        GatewayConfig(home_dir=ws / "state", workspace_root=ws)
    nested_ws = home / "ws-inside-home"
    nested_ws.mkdir(parents=True)
    with pytest.raises(ValueError, match="inside home_dir"):
        GatewayConfig(home_dir=home, workspace_root=nested_ws)

    # browser_cdp_port cannot collide with 8787 or gateway port
    with pytest.raises(ValueError, match="conflicts"):
        GatewayConfig(home_dir=home, port=8790, workspace_root=ws, browser_cdp_port=8787)
    with pytest.raises(ValueError, match="conflicts"):
        GatewayConfig(home_dir=home, port=8790, workspace_root=ws, browser_cdp_port=8790)
