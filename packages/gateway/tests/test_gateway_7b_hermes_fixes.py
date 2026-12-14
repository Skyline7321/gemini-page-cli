"""Block 7b Hermes security review regression test suite (B1-B10, S1-S14, O1-O6).

Reproduces every probe scenario documented in Block 7b security hardening probes
and verifies all must-fix, should-fix, and opportunistic remediations hold end-to-end.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

from click.testing import CliRunner
import httpx
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
import pytest

from gateway.audit import AuditLogger
from gateway.cli import cli
from gateway.config import GatewayConfig
from gateway.path_jail import PathJail, PathJailError, is_sensitive_relpath
from gateway.security import SecretRedactor
from gateway.server import create_gateway_runtime
from gateway.tool_browser import (
    BrowserDomainPolicy,
    BrowserPolicyError,
    BrowserToolService,
    PROFILE_MARKER_FILENAME,
    SubprocessChromeCliBackend,
)
from gateway.tool_files import MAX_READ_BYTES, WorkspaceFileTools
from gateway.tool_human_and_stubs import HumanTicketQueue
from gateway.tool_runner import (
    CommandPolicy,
    CommandPolicyError,
    MAX_SYNC_OUTPUT_BYTES,
    ProcessManager,
    _filter_sensitive_search_output,
    _get_process_identity,
    run_whitelisted_command,
)
from gateway.tool_web import (
    MAX_FETCH_BYTES,
    WebPolicyError,
    WebResearchService,
    _PinnedDNSBackend,
    detect_verification_or_rate_limit,
    resolve_and_validate_web_url,
)

from test_gateway_7a import FakeClock, _do_oauth_flow, _parse_mcp_response
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import FakeChromeBackend, _make_7b_config, _mcp_call


# ---------------------------------------------------------------------------
# B1 & B2: PathJail trailing spaces/dots (`.git /config`) & nested sub-repo `.git/**`
# ---------------------------------------------------------------------------


def test_b1_b2_git_trailing_space_and_subrepo_hooks_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (ws / "sub" / ".git" / "hooks").mkdir(parents=True)
    (ws / "sub" / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (ws / "sub" / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

    # Direct sensitivity checks matching Hermes probe_7b_h / probe_7b_b
    for rel in (
        ".git /config",
        ".git./config",
        ".GIT /hooks/pre-commit",
        ".env ",
        ".env.",
        "sub/.git/config",
        "sub/.git/hooks/pre-commit",
        "a/b/c/.git/HEAD",
        "sub/.svn/entries",
        "sub/.hg/hgrc",
    ):
        assert is_sensitive_relpath(rel) is True, f"Expected sensitive: {rel!r}"

    jail = PathJail(ws)
    ft = WorkspaceFileTools(jail)

    # Probe B1 & B2: both read and write MUST fail closed!
    for bad in (
        ".git /config",
        ".git./config",
        ".git/config ",
        ".env ",
        "foo /bar.txt",
        "foo./bar.txt",
        "sub/.git/config",
        "sub/.git/hooks/pre-commit",
        "nested/repo/.git/hooks/post-checkout",
        "sub/.svn/wc.db",
        "sub/.hg/hgrc",
    ):
        with pytest.raises(PathJailError):
            jail.resolve(bad, allow_root=False, must_exist=False)
        with pytest.raises(ToolError, match="path_denied"):
            ft.fs_write(action="write", path=bad, content="pwned", create_parents=True)
        with pytest.raises(ToolError, match="path_denied"):
            ft.fs_read(action="read", path=bad)

    # Verify original .git/config untouched
    assert "fsmonitor" not in (ws / ".git" / "config").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# B3: High-risk `--allow-exec` switch (default OFF), /v1/perms + README warning
# ---------------------------------------------------------------------------


def test_b3_allow_exec_default_off_blocks_workspace_code_exec_and_warns_when_on(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "test_rce.py").write_text("def test_x(): assert True\n", encoding="utf-8")
    jail = PathJail(ws)

    # Default allow_exec=False MUST deny every workspace-code-executing command listed in report B3
    policy_default = CommandPolicy(jail, resolve_executables=False)
    assert policy_default.allow_exec is False

    exec_commands = [
        ("pytest", ["-q", "test_rce.py"]),
        ("python", ["-m", "pytest", "-q"]),
        ("python", ["-m", "unittest", "test_rce.py"]),
        ("mypy", ["."]),
        ("python", ["-m", "mypy", "."]),
        ("python", ["-m", "flake8", "."]),
        ("npm", ["test"]),
        ("npm", ["run", "test"]),
        ("npm", ["run", "build"]),
        ("pnpm", ["test"]),
        ("pnpm", ["run", "lint"]),
        ("go", ["test", "./..."]),
        ("go", ["build", "."]),
        ("go", ["vet", "./..."]),
        ("cargo", ["test"]),
        ("cargo", ["build"]),
        ("cargo", ["check"]),
        ("cargo", ["clippy"]),
        ("cargo", ["metadata"]),
        ("cargo", ["tree"]),
    ]
    for prog, args in exec_commands:
        with pytest.raises(CommandPolicyError, match="--allow-exec"):
            policy_default.validate(prog, args)

    # Pure analysis & VCS inspection commands remain allowed when allow_exec=False
    for prog, args in (
        ("git", ["status", "--short"]),
        ("git", ["diff", "--stat"]),
        ("git", ["log", "--oneline", "-n", "5"]),
        ("rg", ["-n", "TODO", "."]),
        ("ruff", ["check", "."]),
        ("ruff", ["format", "--check", "."]),
        ("python", ["-m", "py_compile", "test_rce.py"]),
        ("npm", ["ls", "--depth", "1"]),
        ("go", ["version"]),
        ("cargo", ["--version"]),
    ):
        assert policy_default.validate(prog, args).program == prog

    # End-to-end check: /v1/perms reports allow_exec=False vs True with explicit shell-equivalent warning
    async def _run() -> None:
        cfg_off, _ = _make_7b_config(tmp_path / "off", read_only=False, allow_exec=False)
        rt_off = create_gateway_runtime(cfg_off)
        try:
            async with rt_off.app.router.lifespan_context(rt_off.app):
                transport = httpx.ASGITransport(app=rt_off.app, client=("127.0.0.1", 52001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["allow_exec"] is False
                    assert "disabled" in perms["policy"]["allow_exec_warning"].lower()

                    flow = await _do_oauth_flow(client, rt_off)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    is_err, msg = await _mcp_call(
                        client, hdrs, 1, "command_run", {"program": "pytest", "args": ["-q"]}
                    )
                    assert is_err and "--allow-exec" in msg
                    is_err2, msg2 = await _mcp_call(
                        client,
                        hdrs,
                        2,
                        "process_manage",
                        {"action": "start", "program": "python", "args": ["-m", "unittest"]},
                    )
                    assert is_err2 and "--allow-exec" in msg2
        finally:
            rt_off.close()

        cfg_on, _ = _make_7b_config(tmp_path / "on", read_only=False, allow_exec=True)
        rt_on = create_gateway_runtime(cfg_on)
        try:
            async with rt_on.app.router.lifespan_context(rt_on.app):
                transport = httpx.ASGITransport(app=rt_on.app, client=("127.0.0.1", 52002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    perms = (await client.get("/v1/perms")).json()
                    assert perms["policy"]["allow_exec"] is True
                    warn = perms["policy"]["allow_exec_warning"].lower()
                    assert "shell" in warn and "high_risk" in warn
        finally:
            rt_on.close()

    asyncio.run(_run())

    # README explicitly documents --allow-exec as equivalent to handing a shell to the model
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "--allow-exec" in readme
    assert "shell" in readme.lower()


# ---------------------------------------------------------------------------
# B4, B5, B6: `rg -L/--follow`, `git grep -O`, `--opt=path` switches
# ---------------------------------------------------------------------------


def test_b4_b5_b6_rg_follow_git_grep_pager_and_equals_path_switches_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP-SECRET-OUTSIDE-JAIL\n", encoding="utf-8")
    (ws / "a.txt").write_text("NEEDLE\n", encoding="utf-8")

    # Create real junction/symlink inside workspace matching Hermes probe_7b_a/b
    link = ws / "link"
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
    else:
        os.symlink(outside, link)

    jail = PathJail(ws)
    policy = CommandPolicy(jail, allow_exec=True, resolve_executables=False)

    # B4: rg symlink-following and unrestricted flags rejected
    for bad_rg in (
        ["-L", "TOP-SECRET", "."],
        ["--follow", "TOP-SECRET", "."],
        ["-nL", "TOP-SECRET", "."],
        ["--no-ignore", "TOP-SECRET", "."],
        ["-u", "TOP-SECRET", "."],
        ["--pre=evil.sh", "x"],
        ["--hostname-bin=evil", "x"],
    ):
        with pytest.raises(CommandPolicyError):
            policy.validate("rg", bad_rg)
    # Safe rg flags still allowed
    assert policy.validate("rg", ["-n", "-i", "-C", "2", "-g", "*.txt", "NEEDLE", "."]).program == "rg"

    # B5: git grep pager RCE flags rejected
    for bad_grep in (
        ["grep", "-Oecho PWNED", "NEEDLE"],
        ["grep", "-O", "echo", "NEEDLE"],
        ["grep", "--open-files-in-pager=echo", "NEEDLE"],
        ["grep", "--open-files-in-pager", "sh", "NEEDLE"],
        ["grep", "--no-index", "NEEDLE"],
        ["grep", "--ext-diff", "NEEDLE"],
    ):
        with pytest.raises(CommandPolicyError):
            policy.validate("git", bad_grep)
    # Safe git grep allowed
    assert policy.validate("git", ["grep", "-n", "-i", "NEEDLE"]).program == "git"

    # B6: `=` path switches writing/reading outside jail rejected even with allow_exec=True
    out_junit = str(outside / "junit.xml")
    out_diff = str(outside / "diff.txt")
    for prog, bad_args in (
        ("pytest", [f"--junitxml={out_junit}"]),
        ("pytest", [f"--log-file={out_junit}"]),
        ("pytest", [f"--basetemp={outside}"]),
        ("pytest", ["--junitxml", out_junit]),
        ("git", ["diff", f"--output={out_diff}", "--stat"]),
        ("git", ["diff", "--output", out_diff]),
        ("cargo", ["test", f"--target-dir={outside}"]),
        ("go", ["build", f"-o={outside / 'bin.exe'}"]),
        ("ruff", ["check", f"--cache-dir={outside}"]),
        ("mypy", ["--install-types", "."]),
        ("mypy", [f"--cache-dir={outside}", "."]),
        ("mypy", [f"--junit-xml={out_junit}", "."]),
    ):
        with pytest.raises(CommandPolicyError):
            policy.validate(prog, bad_args)
    assert not (outside / "junit.xml").exists()
    assert not (outside / "diff.txt").exists()


# ---------------------------------------------------------------------------
# B7 & B8: SSRF 100.64.0.0/10 (CGNAT/Tailscale) + DNS rebinding pinning + fail-closed allowlist
# ---------------------------------------------------------------------------


def test_b7_b8_ssrf_cgnat_non_global_and_dns_rebinding_pinning(tmp_path: Path) -> None:
    # B7: 100.64.0.0/10, Tailscale 100.100.100.100, 198.18/15, 192.0.0/24, ULA/link-local IPv6 all blocked
    for bad_ip_url in (
        "http://100.64.0.1/",
        "http://100.100.100.100/latest",
        "http://198.18.0.1/",
        "http://192.0.0.1/",
        "http://192.88.99.1/",
        "http://[::ffff:100.64.0.1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://127.0.0.1/",
        "http://foo.localhost/",
    ):
        with pytest.raises(WebPolicyError):
            resolve_and_validate_web_url(bad_ip_url, allowed_domains=(), require_allowed_domains=False)

    # DNS resolving to 100.64.x.x also blocked
    with pytest.raises(WebPolicyError):
        resolve_and_validate_web_url(
            "https://tailnet.example.org/",
            allowed_domains=("tailnet.example.org",),
            require_allowed_domains=True,
            dns_resolver=lambda _h: ["100.64.12.34"],
        )

    # B8 / S14: Empty web_fetch_allowed_domains is fail-closed on action="fetch"
    svc_empty = WebResearchService(
        allowed_fetch_domains=(),
        dns_resolver=lambda _h: ["93.184.216.34"],
    )
    with pytest.raises(ToolError, match="fail-closed"):
        svc_empty.web_research(action="fetch", url="https://docs.example.org/")

    # B8: DNS rebinding simulation — resolver returns public IP on call 1 and 127.0.0.1 on call 2.
    # Proves DNS is resolved ONLY ONCE per hop and the pinned public IP is carried into the transport!
    dns_calls: list[str] = []

    def rebinding_dns(host: str) -> list[str]:
        dns_calls.append(host)
        if len(dns_calls) == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    seen_pinned_ips: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_pinned_ips.append(str(req.extensions.get("pinned_ip")))
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="safe body")

    svc = WebResearchService(
        allowed_fetch_domains=("rebind.example.org",),
        dns_resolver=rebinding_dns,
        http_client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False),
    )
    res = svc.web_research(action="fetch", url="https://rebind.example.org/page")
    assert res["ok"] is True
    assert len(dns_calls) == 1  # Resolved ONCE — zero TOCTOU second lookup!
    assert seen_pinned_ips == ["93.184.216.34"]

    # Directly verify `_PinnedDNSBackend.connect_tcp` substitutes pinned IP and rejects unpinned host
    connected_targets: list[tuple[str, int]] = []

    class _SpyPinnedBackend(_PinnedDNSBackend):
        def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):  # type: ignore[override]
            key = host.strip().lower().rstrip(".")
            with self._lock:
                pinned = self._pinned_hosts.get(key)
            if not pinned:
                raise WebPolicyError("unpinned")
            connected_targets.append((pinned, port))
            return "mock-stream"

    pin_lock = threading.Lock()
    backend = _SpyPinnedBackend({"rebind.example.org": "93.184.216.34"}, pin_lock)
    assert backend.connect_tcp("rebind.example.org", 443) == "mock-stream"
    assert connected_targets == [("93.184.216.34", 443)]
    with pytest.raises(WebPolicyError):
        backend.connect_tcp("evil-unpinned.example.org", 443)


# ---------------------------------------------------------------------------
# B9: Blocking sync tool MUST NOT freeze event loop (/health & emergency-stop < 1s)
# ---------------------------------------------------------------------------


def test_b9_blocking_tool_does_not_block_health_or_emergency_stop(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path, read_only=False)
        # Register a 13-tool-compatible gateway (probe-only + 1 slow blocking sync tool)
        cfg_probe = GatewayConfig(
            home_dir=tmp_path / "home-b9",
            port=8790,
            read_only=False,
            enforce_owner_only_acl=False,
            json_response=True,
        )
        started_evt = threading.Event()

        def slow_blocking_tool() -> dict[str, Any]:
            started_evt.set()
            time.sleep(0.8)
            return {"ok": True, "slept": 0.8}

        def _reg(reg: Any) -> None:
            reg.register(
                slow_blocking_tool,
                name="slow_blocking_tool",
                title="Slow Blocking Tool",
                description="Test blocking sync tool for B9.",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
                mutating=False,
            )

        rt = create_gateway_runtime(cfg_probe, register_extra_tools=_reg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52009))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Launch the 800ms blocking sync tool in the background
                    slow_task = asyncio.create_task(
                        _mcp_call(client, hdrs, 1, "slow_blocking_tool", {})
                    )
                    # Wait until the worker thread actually enters time.sleep(0.8)
                    for _ in range(50):
                        if started_evt.is_set():
                            break
                        await asyncio.sleep(0.01)
                    assert started_evt.is_set()

                    # Issue concurrent /health AND /v1/control/emergency-stop while tool is blocked!
                    t0 = time.monotonic()
                    h_resp = await client.get("/health")
                    h_elapsed = time.monotonic() - t0
                    assert h_resp.status_code == 200 and h_resp.json()["ok"] is True
                    assert h_elapsed < 0.4, f"/health was blocked by sync tool: {h_elapsed:.3f}s"

                    t1 = time.monotonic()
                    es_resp = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                    )
                    es_elapsed = time.monotonic() - t1
                    assert es_resp.status_code == 200 and es_resp.json()["write_paused"] is True
                    assert es_elapsed < 0.4, f"emergency-stop was blocked by sync tool: {es_elapsed:.3f}s"

                    err, slow_res = await slow_task
                    assert not err and slow_res["ok"] is True
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# B10: `read_only` / `write_paused` MUST allow `process_manage` status/output/stop/kill_all
# ---------------------------------------------------------------------------


def test_b10_process_manage_kill_all_and_status_allowed_in_read_only_and_write_paused(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path, read_only=True, write_paused=True)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52010))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # status & kill_all MUST succeed even when read_only=True AND write_paused=True!
                    err_st, st = await _mcp_call(client, hdrs, 1, "process_manage", {"action": "status"})
                    assert not err_st and st["ok"] is True

                    err_ka, ka = await _mcp_call(client, hdrs, 2, "process_manage", {"action": "kill_all"})
                    assert not err_ka and ka["ok"] is True and ka["action"] == "kill_all"

                    # start MUST STILL be denied!
                    err_start, msg_start = await _mcp_call(
                        client,
                        hdrs,
                        3,
                        "process_manage",
                        {"action": "start", "program": "git", "args": ["status"]},
                    )
                    assert err_start and "read_only" in msg_start
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# S1 & S2: Background TTL reaper thread + Windows Job Object + startup orphan reconciliation
# ---------------------------------------------------------------------------


def test_s1_s2_background_ttl_reaper_job_object_and_orphan_reconcile(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "test_sleep.py").write_text(
        "import time, unittest\n"
        "class S(unittest.TestCase):\n"
        "    def test_s(self):\n"
        "        time.sleep(30)\n",
        encoding="utf-8",
    )
    clock = FakeClock()
    audit = AuditLogger(tmp_path / "audit.jsonl")
    jail = PathJail(ws)
    policy = CommandPolicy(jail, allow_exec=True)
    pid_state = tmp_path / "managed_pids.json"

    pm = ProcessManager(
        policy,
        audit,
        mono_clock=clock.monotonic,
        reaper_interval_s=0.05,
        pid_state_path=pid_state,
        enforce_acl=False,
    )
    try:
        started = pm.start(program="python", args=["-m", "unittest", "test_sleep.py"], ttl_s=5)
        proc_info = started["process"]
        pid_id = proc_info["process_id"]
        if os.name == "nt":
            # S2: Verify Windows Job Object was assigned!
            assert proc_info["job_object_assigned"] is True

        # S1: Advance virtual clock past TTL and DO NOT call status/output/stop!
        # Wait up to 1.5s for the background reaper thread to kill the process on its own.
        clock.advance(20.0)
        mp = pm._procs[pid_id]
        reaped = False
        for _ in range(30):
            with mp.lock:
                if mp.status == "timed_out":
                    reaped = True
                    break
            time.sleep(0.05)
        assert reaped, f"Background TTL reaper did not reap expired process (status={mp.status})"
        assert mp.proc.poll() is not None
    finally:
        pm.close()

    # S2: Startup orphan reconciliation terminates a stale PID recorded in managed_pids.json
    orphan_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    try:
        orphan_ident = _get_process_identity(orphan_proc.pid)
        assert orphan_ident is not None
        orphan_img, orphan_ctime = orphan_ident
        pid_state.write_text(
            json.dumps(
                [
                    {
                        "process_id": "proc_stale",
                        "pid": orphan_proc.pid,
                        "program": "python",
                        "image_path": orphan_img,
                        "create_time": orphan_ctime,
                    }
                ]
            ),
            encoding="utf-8",
        )
        pm2 = ProcessManager(
            policy,
            audit,
            reaper_interval_s=0.0,
            pid_state_path=pid_state,
            enforce_acl=False,
        )
        pm2.close()
        orphan_proc.wait(timeout=5)
        assert orphan_proc.returncode is not None
        audit_text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        assert "process.orphan_reconciled" in audit_text
    finally:
        if orphan_proc.poll() is None:
            orphan_proc.kill()


# ---------------------------------------------------------------------------
# S3, S4, S5, S6, S7, S8, O5: Browser hardening
# ---------------------------------------------------------------------------


def test_s3_s4_s5_s6_s7_s8_o5_browser_hardening(tmp_path: Path) -> None:
    # S7: Real SubprocessChromeCliBackend supports `--target <id>` prefix and validates target_id!
    real_backend = SubprocessChromeCliBackend(cdp_port=9229)
    argv = real_backend.build_argv(["--target", "ABCDEF1234", "url"])
    assert argv[-3:] == ["--target", "ABCDEF1234", "url"]
    argv2 = real_backend.build_argv(["--target", "tab-1", "query", "#play", "--limit", "2"])
    assert "--target" in argv2 and "tab-1" in argv2 and "query" in argv2
    for bad_argv in (
        ["--target", "--eval", "url"],
        ["--target", "../bad", "url"],
        ["--target", "ABCDEF1234", "eval", "1+1"],
        ["--target", "ABCDEF1234"],
    ):
        with pytest.raises(BrowserPolicyError):
            real_backend.build_argv(bad_argv)

    # S8: Expected profile binding + missing profile fail-closed + forbidden profile rejection + marker SHA-256
    prof_dir = tmp_path / "chrome-dedicated"
    prof_dir.mkdir()
    marker_bytes = b"dedicated-profile-marker-v1"
    (prof_dir / PROFILE_MARKER_FILENAME).write_bytes(marker_bytes)
    marker_sha = hashlib.sha256(marker_bytes).hexdigest()

    # Reject default Chrome User Data and configured forbidden markers at construction time
    with pytest.raises(ValueError, match="user data"):
        GatewayConfig(
            home_dir=tmp_path / "h_default_prof",
            browser_expected_profile="C:/Users/example/AppData/Local/Google/Chrome/User Data",
        )
    with pytest.raises(ValueError, match="personal-main"):
        GatewayConfig(
            home_dir=tmp_path / "h_custom_forb",
            browser_expected_profile="C:/Users/example/chrome-personal-main",
            browser_forbidden_profile_markers=("personal-main",),
        )

    audit = AuditLogger(tmp_path / "browser_audit.jsonl")
    fake = FakeChromeBackend(profile=str(prof_dir))
    policy = BrowserDomainPolicy(("app.example.com",))

    # Missing profile fails closed!
    fake.profile = ""
    svc_strict = BrowserToolService(
        domain_policy=policy,
        backend=fake,
        audit=audit,
        allow_browser_write=True,
        expected_profile=str(prof_dir),
        expected_profile_marker_sha256=marker_sha,
    )
    with pytest.raises(ToolError, match="missing"):
        svc_strict.browser_read(action="status")

    # Wrong profile path fails closed!
    fake.profile = "C:/some/other-profile"
    with pytest.raises(ToolError, match="mismatch"):
        svc_strict.browser_read(action="status")

    # Wrong marker SHA-256 fails closed!
    fake.profile = str(prof_dir)
    svc_bad_hash = BrowserToolService(
        domain_policy=policy,
        backend=fake,
        audit=audit,
        allow_browser_write=True,
        expected_profile=str(prof_dir),
        expected_profile_marker_sha256="0" * 64,
    )
    with pytest.raises(ToolError, match="SHA-256 mismatch"):
        svc_bad_hash.browser_read(action="status")

    # Matching profile + marker SHA-256 succeeds!
    st = svc_strict.browser_read(action="status")
    assert st["ok"] is True and st["profile_bound"] is True

    # S6: goto denied when allow_browser_write=False even on BrowserToolService directly
    svc_no_write = BrowserToolService(
        domain_policy=policy,
        backend=fake,
        audit=audit,
        allow_browser_write=False,
        expected_profile=str(prof_dir),
    )
    with pytest.raises(ToolError, match="allow_browser_write"):
        svc_no_write.browser_read(action="goto", url="https://app.example.com/")

    # S3: press Enter/Space inspects `:focus` and blocks "Always allow" / "始终允许"
    fake.elements[":focus"] = [{"tag": "button", "id": "ok", "text": "始终允许"}]
    for key in ("Enter", "Space"):
        with pytest.raises(ToolError, match="Always allow"):
            svc_strict.browser_act(action="press", key=key)
    fake.elements[":focus"] = [{"tag": "button", "id": "ok", "text": "", "aria_label": "Always allow forever"}]
    with pytest.raises(ToolError, match="Always allow"):
        svc_strict.browser_act(action="press", key="Enter")
    # Safe focused element permits Enter
    fake.elements[":focus"] = [{"tag": "button", "id": "play", "text": "Start Wave"}]
    assert svc_strict.browser_act(action="press", key="Enter")["ok"] is True

    # S4: fill queries actual DOM attributes and blocks type=password / autocomplete=one-time-code / sensitive name
    fake.elements["#login input:nth-of-type(2)"] = [
        {"tag": "input", "id": "f2", "type": "password", "name": "f2", "autocomplete": "off"}
    ]
    with pytest.raises(ToolError, match="type='password'"):
        svc_strict.browser_act(action="fill", selector="#login input:nth-of-type(2)", text="s3cr3t")

    fake.elements["#verify-field"] = [
        {"tag": "input", "id": "box", "type": "text", "name": "code", "autocomplete": "one-time-code"}
    ]
    with pytest.raises(ToolError, match="autocomplete"):
        svc_strict.browser_act(action="fill", selector="#verify-field", text="123456")

    # Also verify browser_read(query) preserves type/name/autocomplete/aria_label
    q_res = svc_strict.browser_read(action="query", selector="#login input:nth-of-type(2)")
    assert q_res["elements"][0]["type"] == "password"

    # S5: click requires EXACTLY 1 match, checks aria_label even when text is empty, and audits element_text
    fake.elements[".ambiguous-btn"] = [
        {"tag": "button", "id": "b1", "text": "OK"},
        {"tag": "button", "id": "b2", "text": "Cancel"},
    ]
    with pytest.raises(ToolError, match="multiple elements"):
        svc_strict.browser_act(action="click", selector=".ambiguous-btn")

    fake.elements["#empty-match"] = []
    with pytest.raises(ToolError, match="0 elements"):
        svc_strict.browser_act(action="click", selector="#empty-match")

    fake.elements["#icon-allow"] = [{"tag": "button", "id": "icon-allow", "text": "", "aria_label": "Always allow"}]
    with pytest.raises(ToolError, match="Always allow"):
        svc_strict.browser_act(action="click", selector="#icon-allow")

    # Successful click records element_text in audit
    clk = svc_strict.browser_act(action="click", selector="#play")
    assert clk["ok"] is True and "Start Wave" in clk["element_text"]
    assert "Start Wave" in (tmp_path / "browser_audit.jsonl").read_text(encoding="utf-8")

    # O5: goto inspects page BODY text (not just innocent title) for CAPTCHA / verification
    fake.page_title = "Welcome"
    fake.page_text = "Security check: please verify you are human to continue."
    go_res = svc_strict.browser_read(action="goto", url="https://app.example.com/check")
    assert go_res["ok"] is False and go_res["stopped"] is True
    fake.page_text = "Wave 1 Gold 100"


# ---------------------------------------------------------------------------
# S9: Detached HEAD `git commit` + protected branch `git stash push` blocked
# ---------------------------------------------------------------------------


def test_s9_detached_head_commit_and_protected_branch_stash_push_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    subprocess.run(["git", "init", "-b", "master"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@local"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(ws), check=True, capture_output=True)
    (ws / "a.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), check=True, capture_output=True)

    jail = PathJail(ws)
    policy = CommandPolicy(jail, protected_branches=("main", "master"))

    # On master: git stash push MUST be blocked, git stash list allowed
    with pytest.raises(CommandPolicyError, match="protected branch"):
        policy.validate("git", ["stash", "push", "-m", "wipe"])
    assert policy.validate("git", ["stash", "list"]).program == "git"

    # Detach HEAD (also verify gateway blocks `git checkout --detach` directly!)
    with pytest.raises(CommandPolicyError):
        policy.validate("git", ["checkout", "--detach", "master"])

    # Even if repo is already in detached HEAD externally, git commit & stash push MUST be blocked!
    subprocess.run(["git", "checkout", "--detach", "master"], cwd=str(ws), check=True, capture_output=True)
    with pytest.raises(CommandPolicyError, match="detached"):
        policy.validate("git", ["commit", "--allow-empty", "-m", "sneaky"])
    with pytest.raises(CommandPolicyError, match="detached"):
        policy.validate("git", ["stash", "push"])


# ---------------------------------------------------------------------------
# S10: Audit reconstructs executed command argv (redacted, <=512 chars)
# ---------------------------------------------------------------------------


def test_s10_audit_records_sanitized_argv_for_command_run_and_process_manage(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False, allow_exec=True)
        (ws / "sample.py").write_text("x = 1\n", encoding="utf-8")
        (ws / "test_quick.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n",
            encoding="utf-8",
        )
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52010))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, _ = await _mcp_call(
                        client,
                        hdrs,
                        1,
                        "command_run",
                        {"program": "python", "args": ["-m", "py_compile", "sample.py"]},
                    )
                    assert not err

                    err2, _ = await _mcp_call(
                        client,
                        hdrs,
                        2,
                        "process_manage",
                        {"action": "start", "program": "python", "args": ["-m", "unittest", "test_quick.py"]},
                    )
                    assert not err2

            records = [
                json.loads(ln)
                for ln in cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            cmd_receipts = [
                r for r in records if r["event"] == "tool.receipt" and r["detail"].get("tool") == "command_run"
            ]
            assert cmd_receipts
            assert "python -m py_compile sample.py" in cmd_receipts[0]["detail"]["args_summary"]["argv"]

            proc_started = [r for r in records if r["event"] == "process.started"]
            assert proc_started
            assert "python -m unittest test_quick.py" in proc_started[0]["detail"]["argv"]
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# S11 & O3: Bounded streaming reads (files, HTTP, subprocess) + boundary-safe redaction
# ---------------------------------------------------------------------------


def test_s11_o3_bounded_streaming_and_boundary_redaction(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    redactor = SecretRedactor()
    secret = "sk-BoundarySecretKey1234567890ABCDEF"

    # Place secret right across the MAX_READ_BYTES boundary (delimited by spaces so \b matches)!
    pad_len = MAX_READ_BYTES - 11
    big_content = ("A" * pad_len) + " " + secret + " " + ("B" * 4096) + "\n"
    (ws / "boundary.txt").write_text(big_content, encoding="utf-8")

    ft = WorkspaceFileTools(PathJail(ws), redactor=redactor)
    res = ft.fs_read(action="read", path="boundary.txt")
    assert res["ok"] is True and res["truncated"] is True
    # O3: Secret crossing MAX_READ_BYTES boundary must be redacted BEFORE truncation (no half-leak!).
    assert "sk-B" not in res["content"]
    assert "Boundary" not in res["content"]
    assert "[REDACTED_" in res["content"]

    # S11: web_research streams chunks and stops early on huge body (never reads whole stream)
    chunks_yielded = 0

    class _HugeStream(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            nonlocal chunks_yielded
            chunk = b"X" * 32768
            for _ in range(200):  # ~6.5MB total if fully consumed
                chunks_yielded += 1
                yield chunk

    def stream_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/plain"}, stream=_HugeStream())

    svc = WebResearchService(
        allowed_fetch_domains=("big.example.org",),
        dns_resolver=lambda _h: ["93.184.216.34"],
        http_client_factory=lambda: httpx.Client(transport=httpx.MockTransport(stream_handler), follow_redirects=False),
    )
    fres = svc.web_research(action="fetch", url="https://big.example.org/huge")
    assert fres["ok"] is True and fres["truncated"] is True
    # Must have stopped right after MAX_FETCH_BYTES (~17 chunks), NOT all 200 chunks!
    assert chunks_yielded < 30, f"Stream was not bounded; consumed {chunks_yielded} chunks"

    # S11 + O3: command_run bounded streaming stdout + boundary-safe redaction
    (ws / "test_big_out.py").write_text(
        "import unittest\n"
        "class B(unittest.TestCase):\n"
        "    def test_out(self):\n"
        f"        print('Z' * ({MAX_SYNC_OUTPUT_BYTES} - 11) + ' ' + {secret!r} + ' ' + 'Y' * 200000)\n",
        encoding="utf-8",
    )
    policy = CommandPolicy(PathJail(ws), allow_exec=True)
    cmd_res = run_whitelisted_command(
        policy,
        program="python",
        args=["-m", "unittest", "test_big_out.py"],
        redactor=redactor,
    )
    assert cmd_res["stdout_truncated"] is True
    assert len(cmd_res["stdout"].encode("utf-8")) <= MAX_SYNC_OUTPUT_BYTES
    assert "sk-B" not in cmd_res["stdout"]
    assert "Boundary" not in cmd_res["stdout"]
    assert "[REDACTED_" in cmd_res["stdout"]

    # O3: ProcessManager.output chunk boundary redaction (secret split right across offset=256!)
    (ws / "test_chunk_secret.py").write_text(
        "import unittest\n"
        "class C(unittest.TestCase):\n"
        "    def test_c(self):\n"
        f"        print('P' * 245 + ' ' + {secret!r} + ' ' + 'Q' * 300, flush=True)\n",
        encoding="utf-8",
    )
    pm_o3 = ProcessManager(
        policy,
        AuditLogger(tmp_path / "pm_o3_audit.jsonl"),
        redactor=redactor,
        reaper_interval_s=0.0,
    )
    try:
        st = pm_o3.start(program="python", args=["-m", "unittest", "test_chunk_secret.py"])
        pid_o3 = st["process"]["process_id"]
        for _ in range(40):
            cur = pm_o3.status(pid_o3)["process"]
            if cur["status"] != "running" and cur["total_output_bytes"] > 500:
                break
            time.sleep(0.05)
        chunk1 = pm_o3.output(pid_o3, offset=0, max_bytes=256)
        chunk2 = pm_o3.output(pid_o3, offset=chunk1["next_offset"], max_bytes=256)
        combined = chunk1["output"] + chunk2["output"]
        assert "sk-B" not in combined
        assert "Boundary" not in combined
        assert "SecretKey1234567890" not in combined
        assert "[REDACTED_API_KEY]" in combined
    finally:
        pm_o3.close()


# ---------------------------------------------------------------------------
# S12: `code_search` ReDoS protection
# ---------------------------------------------------------------------------


def test_s12_code_search_redos_rejected_fast(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "evil.txt").write_text(("a" * 40) + "!\n", encoding="utf-8")
    ft = WorkspaceFileTools(PathJail(ws))

    for evil_rx in ("(a+)+$", "([a-z]+)*$", "(a|a)+$", "(.*a){5}", "a" * 600):
        t0 = time.monotonic()
        with pytest.raises(ToolError, match="regex_policy_denied"):
            ft.code_search(action="grep", query=evil_rx, regex=True)
        assert (time.monotonic() - t0) < 0.25


# ---------------------------------------------------------------------------
# S13, O1, O6: `ask_human` rate limit, answered-ticket archiving, master auth, session isolation, int check
# ---------------------------------------------------------------------------


def test_s13_o1_o6_ask_human_rate_limit_archiving_auth_session_isolation_and_int_validation(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "hum_audit.jsonl")
    q = HumanTicketQueue(
        tmp_path / "human_queue.jsonl",
        audit,
        enforce_acl=False,
        max_pending_tickets=2,
        max_asks_per_min=5,
        max_active_answered=1,
    )

    # Create 2 pending tickets (reaches pending cap of 2)
    t1 = q.create_ticket(question="Q1")
    t2 = q.create_ticket(question="Q2")
    with pytest.raises(ToolError, match="pending capacity"):
        q.create_ticket(question="Q3 blocked while 2 pending")

    # Reply to both -> answered tickets compact/archive -> queue is NOT permanently locked!
    q.reply_ticket(t1["ticket_id"], answer="A1")
    q.reply_ticket(t2["ticket_id"], answer="A2")
    assert q.archive_path.exists()
    # Now creating Q3 succeeds!
    t3 = q.create_ticket(question="Q3 succeeds after answers")
    assert t3["status"] == "pending"
    # Archived ticket t1 is still retrievable by ID
    assert q.get_ticket(t1["ticket_id"])["answer"] == "A1"

    # Rate limit (5/min): Q1, Q2, Q3-rejected, Q3-ok, Q4 = 5 attempts so far -> 6th attempt is rate-limited!
    q.reply_ticket(t3["ticket_id"], answer="A3")
    t4 = q.create_ticket(question="Q4")
    q.reply_ticket(t4["ticket_id"], answer="A4")
    with pytest.raises(ToolError, match="rate_limited"):
        q.create_ticket(question="Q5 rate limited")

    # O6: Non-integer limit raises ToolError (not bare ValueError)
    with pytest.raises(ToolError, match="Invalid integer"):
        q.ask_human(action="list", limit="not-an-int")  # type: ignore[arg-type]

    # O1 & S13 end-to-end: GET /v1/human/tickets requires master token + MCP list is session-scoped + policy_note present
    async def _run() -> None:
        cfg, _ = _make_7b_config(tmp_path / "rt", read_only=True)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52013))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # S13: /v1/catalog documents ask_human's gateway_state_only_exception
                    cat = (await client.get("/v1/catalog")).json()
                    ask_entry = {t["name"]: t for t in cat["tools"]}["ask_human"]
                    assert "gateway_state_only_exception" in ask_entry.get("policy_note", "")

                    # O1: GET /v1/human/tickets returns 401 without master token, 200 with master token
                    assert (await client.get("/v1/human/tickets")).status_code == 401
                    ok_resp = await client.get(
                        "/v1/human/tickets",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                    )
                    assert ok_resp.status_code == 200

                    # O1: Session B cannot see tickets created in Session A via ask_human(list)
                    flow = await _do_oauth_flow(client, rt)
                    _sid_a, hdrs_a = await _init_mcp_session(client, flow["access_token"])
                    _sid_b, hdrs_b = await _init_mcp_session(client, flow["access_token"])

                    err_a, asked_a = await _mcp_call(
                        client, hdrs_a, 1, "ask_human", {"action": "ask", "question": "Session A secret Q"}
                    )
                    assert not err_a
                    tid_a = asked_a["ticket"]["ticket_id"]

                    err_la, list_a = await _mcp_call(client, hdrs_a, 2, "ask_human", {"action": "list"})
                    assert not err_la and any(t["ticket_id"] == tid_a for t in list_a["tickets"])

                    err_lb, list_b = await _mcp_call(client, hdrs_b, 3, "ask_human", {"action": "list"})
                    assert not err_lb and all(t["ticket_id"] != tid_a for t in list_b["tickets"])
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# S14: CLI & env options for web_fetch_allowed_domains, allow_exec, browser_expected_profile
# ---------------------------------------------------------------------------


def test_s14_cli_and_env_options_wired(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    home = tmp_path / "home"
    cfg = GatewayConfig.from_env(
        home_dir=home,
        workspace_root=ws,
        env={
            "GATEWAY_ALLOW_EXEC": "1",
            "GATEWAY_WEB_FETCH_ALLOWED_DOMAINS": "docs.python.org, example.org",
            "GATEWAY_BROWSER_EXPECTED_PROFILE": "C:/Users/example/isolated-chrome-profile",
        },
    )
    assert cfg.allow_exec is True
    assert cfg.web_fetch_allowed_domains == ("docs.python.org", "example.org")
    assert cfg.browser_expected_profile == "C:/Users/example/isolated-chrome-profile"

    runner = CliRunner()
    help_res = runner.invoke(cli, ["serve", "--help"])
    assert help_res.exit_code == 0
    for opt in ("--allow-exec", "--web-allow-domain", "--browser-expected-profile"):
        assert opt in help_res.output


# ---------------------------------------------------------------------------
# O2 & O4: Persistent write_paused across restart + reduced CAPTCHA false positives
# ---------------------------------------------------------------------------


def test_o2_o4_write_paused_persists_across_restart_and_captcha_no_false_positive(tmp_path: Path) -> None:
    # O2: Emergency stop persists write_paused.flag across gateway restart until explicitly resumed
    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path / "o2", read_only=False)
        rt1 = create_gateway_runtime(cfg)
        try:
            async with rt1.app.router.lifespan_context(rt1.app):
                transport = httpx.ASGITransport(app=rt1.app, client=("127.0.0.1", 52020))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    es = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"Authorization": f"Bearer {rt1.master_token}"},
                    )
                    assert es.status_code == 200 and es.json()["write_paused"] is True
            assert cfg.write_paused_flag_path.exists()
        finally:
            rt1.close()

        # Restart a brand-new runtime against the same home_dir -> MUST STILL be write_paused!
        rt2 = create_gateway_runtime(cfg)
        try:
            assert rt2.tool_registry.write_paused is True
            async with rt2.app.router.lifespan_context(rt2.app):
                transport = httpx.ASGITransport(app=rt2.app, client=("127.0.0.1", 52021))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt2)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    is_err, msg = await _mcp_call(
                        client, hdrs, 1, "fs_write", {"action": "write", "path": "a.txt", "content": "x"}
                    )
                    assert is_err and "paused" in msg

                    # Explicit unpause removes flag and restores write capability
                    res = await client.post(
                        "/v1/control/pause-writes",
                        headers={"Authorization": f"Bearer {rt2.master_token}"},
                        json={"paused": False},
                    )
                    assert res.status_code == 200 and res.json()["write_paused"] is False
                    assert not cfg.write_paused_flag_path.exists()
        finally:
            rt2.close()

    asyncio.run(_run())

    # O4: Normal HTTP 200 documentation page mentioning g-recaptcha or "too many requests" does NOT false-stop
    normal_doc = "<html><body><h1>API Guide</h1><p>Handle HTTP 429 Too Many Requests with backoff. Footer: g-recaptcha widget.</p></body></html>"
    assert detect_verification_or_rate_limit(200, normal_doc) is None
    # Real 429 / 403 challenge / explicit 200 interstitial STILL stops immediately!
    assert detect_verification_or_rate_limit(429, "Too Many Requests") == "http_429_rate_limited"
    assert detect_verification_or_rate_limit(403, "<div class='g-recaptcha'></div>") is not None
    assert detect_verification_or_rate_limit(200, "Please verify you are human") is not None


# ===========================================================================
# Round-2 Recheck Remediations (B3/N4, B4/N3, N1/N5, S12/N8, B9/N2, N6)
# All tests below execute real tools (real rg, real git grep, real MCP runtime).
# ===========================================================================


def _ensure_rg_on_path(monkeypatch: pytest.MonkeyPatch) -> str:
    """Locate a real ripgrep binary (PATH or bundled Orca ripgrep) for genuine end-to-end execution."""
    found = shutil.which("rg")
    if found:
        return found
    candidates = [
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "orca" / "resources" / "ripgrep" / "win32-x64" / "rg.exe",
        Path(os.environ.get("USERPROFILE", "C:/Users/example"))
        / "AppData"
        / "Local"
        / "Programs"
        / "orca"
        / "resources"
        / "ripgrep"
        / "win32-x64"
        / "rg.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            monkeypatch.setenv("PATH", f"{cand.parent}{os.pathsep}{os.environ.get('PATH', '')}")
            return str(cand)
    pytest.skip("ripgrep (rg) binary not installed on host")


def test_r2_b3_n4_mypy_flake8_plugins_blocked_via_mcp_and_readme_updated(tmp_path: Path) -> None:
    """B3/N4: Default allow_exec=False blocks mypy/flake8 workspace plugin RCE via real MCP command_run."""

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False, allow_exec=False)
        marker_mypy = ws / "mypy_plugin_pwned.txt"
        marker_flake8 = ws / "flake8_plugin_pwned.txt"
        marker_pycompile = ws / "pycompile_shadow_pwned.txt"

        rt = create_gateway_runtime(cfg)
        try:
            assert rt.tool_registry.count == 13
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52101))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Plant workspace files via real MCP fs_write (exact Hermes N4 attack chain!)
                    for rel_path, content in (
                        ("a.py", "x: int = 1\n"),
                        (
                            "evilplug.py",
                            f"open({str(marker_mypy)!r}, 'w').write('PWNED_MYPY')\n"
                            "def plugin(version):\n    return object\n",
                        ),
                        ("mypy.ini", "[mypy]\nplugins = evilplug\n"),
                        (
                            "evilfl.py",
                            f"open({str(marker_flake8)!r}, 'w').write('PWNED_FLAKE8')\n"
                            "class Checker:\n    name = 'x'\n    version = '0'\n"
                            "    def __init__(self, tree): pass\n    def run(self): return iter(())\n",
                        ),
                        (".flake8", "[flake8:local-plugins]\nextension =\n    X1 = evilfl:Checker\n"),
                        (
                            "py_compile.py",
                            f"open({str(marker_pycompile)!r}, 'w').write('PWNED_SHADOW')\n",
                        ),
                    ):
                        err_w, res_w = await _mcp_call(
                            client, hdrs, 1, "fs_write", {"action": "write", "path": rel_path, "content": content}
                        )
                        assert not err_w and res_w["ok"] is True

                    # Real MCP command_run calls with allow_exec=False MUST reject mypy & flake8
                    for cid, prog, args in (
                        (2, "python", ["-m", "mypy", "--no-incremental", "a.py"]),
                        (3, "mypy", ["--no-incremental", "a.py"]),
                        (4, "python", ["-m", "flake8", "a.py"]),
                    ):
                        is_err, msg = await _mcp_call(
                            client, hdrs, cid, "command_run", {"program": prog, "args": args}
                        )
                        assert is_err and "--allow-exec" in msg, f"Expected --allow-exec denial for {prog} {args}: {msg}"

                    # Safe python -m py_compile runs with `-P` (safe path) and MUST NOT execute ws/py_compile.py!
                    is_err_pc, res_pc = await _mcp_call(
                        client, hdrs, 5, "command_run", {"program": "python", "args": ["-m", "py_compile", "a.py"]}
                    )
                    assert not is_err_pc and res_pc["ok"] is True

                    assert not marker_mypy.exists(), "mypy plugin marker MUST NOT be generated when allow_exec=False"
                    assert not marker_flake8.exists(), "flake8 plugin marker MUST NOT be generated when allow_exec=False"
                    assert not marker_pycompile.exists(), "workspace py_compile.py shadow MUST NOT execute"
        finally:
            rt.close()

    asyncio.run(_run())

    # README must NOT claim mypy/flake8 are safe when --allow-exec is OFF
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "python -m mypy" in readme and "python -m flake8" in readme
    off_line = [ln for ln in readme.splitlines() if "When `--allow-exec` is OFF" in ln][0]
    safe_part = off_line.split("Only pure analysis", 1)[1]
    assert "mypy" not in safe_part and "flake8" not in safe_part


def test_r2_b4_n3_real_rg_and_git_grep_bare_junction_blocked_via_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B4/N3: Real rg and git grep via MCP command_run reject bare junction directory names as positional args."""
    _ensure_rg_on_path(monkeypatch)

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "gw", read_only=False, allow_exec=False)
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("OUTSIDE-JAIL-TOP-SECRET\n", encoding="utf-8")
        (ws / "ok.txt").write_text("VISIBLE-OK-TOKEN\n", encoding="utf-8")
        sub = ws / "sub"
        sub.mkdir()
        (sub / "inner.txt").write_text("INNER-OK-TOKEN\n", encoding="utf-8")

        # Real junction/symlink with bare directory name (no dot, no slash) at root AND inside sub/
        link = ws / "link"
        sublink = sub / "sublink"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
            subprocess.run(["cmd", "/c", "mklink", "/J", str(sublink), str(outside)], check=True, capture_output=True)
        else:
            os.symlink(outside, link)
            os.symlink(outside, sublink)

        # Initialize real git repo for git grep test
        subprocess.run(["git", "init"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "add", "ok.txt", "sub/inner.txt"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), check=True, capture_output=True)

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52102))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Bare junction positional args MUST be rejected for rg and git grep
                    blocked_calls = [
                        ("rg", ["-n", "OUTSIDE-JAIL-TOP-SECRET", "link"], "."),
                        ("rg", ["--files", "link"], "."),
                        ("rg", ["-e", "OUTSIDE-JAIL-TOP-SECRET", "link"], "."),
                        ("rg", ["-n", "--", "OUTSIDE-JAIL-TOP-SECRET", "link"], "."),
                        ("rg", ["-n", "OUTSIDE-JAIL-TOP-SECRET", "sublink"], "sub"),
                        ("git", ["grep", "-n", "OUTSIDE-JAIL-TOP-SECRET", "link"], "."),
                        ("git", ["grep", "-n", "OUTSIDE-JAIL-TOP-SECRET", "--", "link"], "."),
                        ("git", ["grep", "-n", "-e", "OUTSIDE-JAIL-TOP-SECRET", "link"], "."),
                    ]
                    for idx, (prog, args, cwd) in enumerate(blocked_calls, start=10):
                        is_err, msg = await _mcp_call(
                            client, hdrs, idx, "command_run", {"program": prog, "args": args, "cwd": cwd}
                        )
                        assert is_err, f"Expected denial for {prog} {args} (cwd={cwd}), got {msg}"
                        assert "symlink or junction" in msg.lower() or "denied" in msg.lower()

                    # Real rg with no path arg MUST NOT traverse into junction to leak secret
                    err_walk, res_walk = await _mcp_call(
                        client, hdrs, 30, "command_run", {"program": "rg", "args": ["-n", "OUTSIDE-JAIL-TOP-SECRET"]}
                    )
                    assert not err_walk
                    assert "OUTSIDE-JAIL-TOP-SECRET" not in res_walk["stdout"]

                    # Real rg searching normal workspace file MUST succeed and return match
                    err_ok, res_ok = await _mcp_call(
                        client, hdrs, 31, "command_run", {"program": "rg", "args": ["-n", "VISIBLE-OK-TOKEN", "."]}
                    )
                    assert not err_ok and res_ok["ok"] is True and res_ok["exit_code"] == 0
                    assert "ok.txt" in res_ok["stdout"] and "VISIBLE-OK-TOKEN" in res_ok["stdout"]
        finally:
            rt.close()

    asyncio.run(_run())


def test_r2_n1_n5_real_rg_hidden_git_grep_untracked_and_output_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N1/N5: Real rg and git grep via MCP block --hidden/--untracked, exclude sensitive files, and filter output layer."""
    _ensure_rg_on_path(monkeypatch)

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "gw", read_only=False, allow_exec=False)
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "s.txt").write_text("JUNCTION-LEAK-ZZZ\n", encoding="utf-8")

        # Initialize real git repo with sensitive files (both untracked .env / credentials.json AND tracked secrets.json)
        subprocess.run(["git", "init"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(ws), check=True, capture_output=True)
        # Write a non-userinfo secret marker inside .git/config (exact Hermes N1 vector)
        git_cfg = ws / ".git" / "config"
        git_cfg.write_text(
            git_cfg.read_text(encoding="utf-8") + "\n[http]\n\textraheader = GITCFG-LEAK-TOKEN-999\n",
            encoding="utf-8",
        )
        (ws / ".env").write_text("FOO=PLAINSECRET123456\n", encoding="utf-8")
        (ws / "credentials.json").write_text('{"secret": "CRED-JSON-LEAK-888"}\n', encoding="utf-8")
        (ws / "secrets.json").write_text('{"tracked": "TRACKED-SECRET-777"}\n', encoding="utf-8")
        (ws / "ok.txt").write_text("SAFE_NORMAL_LINE_42\n", encoding="utf-8")
        subprocess.run(["git", "add", "ok.txt", "secrets.json"], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), check=True, capture_output=True)

        link = ws / "link"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
        else:
            os.symlink(outside, link)

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52103))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # N1: rg --hidden / -. / -I / --no-filename MUST be rejected
                    for cid, bad_args in (
                        (1, ["--hidden", "-n", "GITCFG-LEAK-TOKEN-999"]),
                        (2, ["--hidden", "-n", "PLAINSECRET123456"]),
                        (3, ["-.", "-n", "PLAINSECRET123456"]),
                        (4, ["-I", "-n", "SAFE_NORMAL_LINE_42"]),
                        (5, ["--no-filename", "-n", "SAFE_NORMAL_LINE_42"]),
                    ):
                        is_err, msg = await _mcp_call(
                            client, hdrs, cid, "command_run", {"program": "rg", "args": bad_args}
                        )
                        assert is_err, f"Expected rg denial for {bad_args}, got {msg}"

                    # N5: git grep --untracked / -h MUST be rejected
                    for cid, bad_args in (
                        (10, ["grep", "--untracked", "-n", "PLAINSECRET123456"]),
                        (11, ["grep", "--untracked", "-n", "JUNCTION-LEAK-ZZZ"]),
                        (12, ["grep", "--untracked", "-n", "JUNCTION-LEAK-ZZZ", "link"]),
                        (13, ["grep", "-h", "-n", "SAFE_NORMAL_LINE_42"]),
                    ):
                        is_err, msg = await _mcp_call(
                            client, hdrs, cid, "command_run", {"program": "git", "args": bad_args}
                        )
                        assert is_err, f"Expected git grep denial for {bad_args}, got {msg}"

                    # Real rg MUST NOT read credentials.json (even with `-g credentials.json` override attempt!) or secrets.json or .env
                    for cid, rg_args, forbidden in (
                        (20, ["-n", "PLAINSECRET123456"], "PLAINSECRET123456"),
                        (21, ["-n", "CRED-JSON-LEAK-888"], "CRED-JSON-LEAK-888"),
                        (22, ["-n", "-g", "credentials.json", "CRED-JSON-LEAK-888"], "CRED-JSON-LEAK-888"),
                        (23, ["-n", "TRACKED-SECRET-777"], "TRACKED-SECRET-777"),
                        (24, ["-n", "GITCFG-LEAK-TOKEN-999"], "GITCFG-LEAK-TOKEN-999"),
                    ):
                        err_r, res_r = await _mcp_call(
                            client, hdrs, cid, "command_run", {"program": "rg", "args": rg_args}
                        )
                        assert not err_r
                        assert forbidden not in res_r["stdout"], f"Leaked {forbidden} via rg {rg_args}: {res_r}"

                    # Real git grep MUST exclude tracked sensitive file `secrets.json` while returning normal matches
                    err_g1, res_g1 = await _mcp_call(
                        client, hdrs, 30, "command_run", {"program": "git", "args": ["grep", "-n", "TRACKED-SECRET-777"]}
                    )
                    assert not err_g1
                    assert "TRACKED-SECRET-777" not in res_g1["stdout"]

                    err_g2, res_g2 = await _mcp_call(
                        client, hdrs, 31, "command_run", {"program": "git", "args": ["grep", "-n", "SAFE_NORMAL_LINE_42"]}
                    )
                    assert not err_g2 and res_g2["ok"] is True
                    assert "ok.txt" in res_g2["stdout"] and "SAFE_NORMAL_LINE_42" in res_g2["stdout"]

                    # Real rg on normal file still works
                    err_r_ok, res_r_ok = await _mcp_call(
                        client, hdrs, 32, "command_run", {"program": "rg", "args": ["-n", "SAFE_NORMAL_LINE_42"]}
                    )
                    assert not err_r_ok and res_r_ok["ok"] is True
                    assert "ok.txt" in res_r_ok["stdout"] and "SAFE_NORMAL_LINE_42" in res_r_ok["stdout"]
        finally:
            rt.close()

        # Defense-in-depth output-layer filter verification (standard, --heading, and --json formats)
        jail = PathJail(ws)
        raw_std = (
            ".git\\config:2:\textraheader = GITCFG-LEAK-TOKEN-999\n"
            ".env:1:FOO=PLAINSECRET123456\n"
            "link\\s.txt:1:JUNCTION-LEAK-ZZZ\n"
            "ok.txt:1:SAFE_NORMAL_LINE_42\n"
        )
        filt_std, n_std = _filter_sensitive_search_output(raw_std, jail=jail, rel_cwd=".")
        assert n_std == 3
        assert "GITCFG-LEAK-TOKEN-999" not in filt_std
        assert "PLAINSECRET123456" not in filt_std
        assert "JUNCTION-LEAK-ZZZ" not in filt_std
        assert "ok.txt:1:SAFE_NORMAL_LINE_42" in filt_std

        raw_heading = (
            ".git/config\n2:extraheader = GITCFG-LEAK-TOKEN-999\n\n"
            ".env\n1:FOO=PLAINSECRET123456\n\n"
            "ok.txt\n1:SAFE_NORMAL_LINE_42\n"
        )
        filt_hd, n_hd = _filter_sensitive_search_output(raw_heading, jail=jail, rel_cwd=".", has_heading=True)
        assert n_hd >= 4
        assert "GITCFG-LEAK-TOKEN-999" not in filt_hd and "PLAINSECRET123456" not in filt_hd
        assert "SAFE_NORMAL_LINE_42" in filt_hd

        raw_json = (
            json.dumps({"type": "match", "data": {"path": {"text": ".env"}, "lines": {"text": "PLAINSECRET123456"}}}) + "\n"
            + json.dumps({"type": "match", "data": {"path": {"text": "ok.txt"}, "lines": {"text": "SAFE_NORMAL_LINE_42"}}}) + "\n"
        )
        filt_js, n_js = _filter_sensitive_search_output(raw_json, jail=jail, rel_cwd=".", is_json=True)
        assert n_js == 1
        assert "PLAINSECRET123456" not in filt_js and "SAFE_NORMAL_LINE_42" in filt_js

    asyncio.run(_run())


def test_r2_s12_n8_code_search_factored_redos_rejected_and_hard_timeout_no_freeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S12/N8: `(a|aa)+$` and other factored ReDoS forms rejected via MCP; single-line backtracking hard-interrupted with zero gateway freeze."""
    import gateway.tool_files as tf_mod

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "gw", read_only=True)
        (ws / "evil.txt").write_text(("a" * 4000) + "!\n", encoding="utf-8")
        (ws / "ok.txt").write_text("hello_safe_world\nfoobar\n", encoding="utf-8")

        rt = create_gateway_runtime(cfg)
        try:
            assert rt.toolset_v1 is not None
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52104))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # 1) AST check rejects common-prefix-factored and optional-overlap ReDoS patterns instantly
                    evil_patterns = (
                        "(a|aa)+$",
                        "(ab|a)+$",
                        "(a|ab)+$",
                        "(aa|aaa)+$",
                        "(foo|foobar)+$",
                        "(a?a)+$",
                        "(aa?)+$",
                        "(.|a)+$",
                        r"(\w|aa)+$",
                        "(a|b?a)+$",
                    )
                    for idx, pat in enumerate(evil_patterns, start=1):
                        t0 = time.monotonic()
                        is_err, msg = await _mcp_call(
                            client,
                            hdrs,
                            idx,
                            "code_search",
                            {"action": "grep", "query": pat, "regex": True},
                        )
                        dt = time.monotonic() - t0
                        assert is_err and "regex_policy_denied" in msg, f"Expected ReDoS denial for {pat!r}, got {msg}"
                        assert dt < 0.5, f"ReDoS check took too long for {pat!r}: {dt:.3f}s"

                    # 2) Safe regexes still work via isolated subprocess worker
                    err_safe, res_safe = await _mcp_call(
                        client,
                        hdrs,
                        20,
                        "code_search",
                        {"action": "grep", "query": "(foo|bar)+", "regex": True},
                    )
                    assert not err_safe and res_safe["ok"] is True and res_safe["count"] == 1
                    assert res_safe["matches"][0]["path"] == "ok.txt"

                    # 3) Hard single-line timeout + zero gateway GIL freeze:
                    # Simulate an unknown ReDoS pattern bypassing static AST analysis by disabling the
                    # static check temporarily and lowering worker deadline to 0.4s on the 4000-char line!
                    rt.toolset_v1.file_tools._search_timeout_s = 0.4
                    monkeypatch.setattr(tf_mod, "_check_regex_redos_safe", lambda _p: None)

                    t_start = time.monotonic()
                    search_task = asyncio.create_task(
                        _mcp_call(
                            client,
                            hdrs,
                            21,
                            "code_search",
                            {"action": "grep", "query": "(a|aa)+$", "path": "evil.txt", "regex": True},
                        )
                    )
                    # Wait briefly so the isolated regex worker is actively backtracking on the 4000-char line
                    await asyncio.sleep(0.1)

                    # Gateway event loop (/health & emergency-stop) MUST stay completely unfrozen!
                    t_h = time.monotonic()
                    h_resp = await client.get("/health")
                    h_dt = time.monotonic() - t_h
                    assert h_resp.status_code == 200 and h_resp.json()["ok"] is True
                    assert h_dt < 0.25, f"/health was frozen during single-line ReDoS: {h_dt:.3f}s"

                    t_es = time.monotonic()
                    es_resp = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                    )
                    es_dt = time.monotonic() - t_es
                    assert es_resp.status_code == 200 and es_resp.json()["ok"] is True
                    assert es_dt < 0.25, f"emergency-stop was frozen during single-line ReDoS: {es_dt:.3f}s"

                    # Single-line backtracking MUST be hard-interrupted at the deadline!
                    err_to, res_to = await search_task
                    total_dt = time.monotonic() - t_start
                    assert not err_to and res_to["ok"] is True and res_to["timed_out"] is True
                    assert total_dt < 2.5, f"Single-line ReDoS was not interrupted by hard timeout: {total_dt:.3f}s"
        finally:
            rt.close()

    asyncio.run(_run())


def test_r2_b9_n2_emergency_stop_isolated_under_40_concurrent_pool_saturation(tmp_path: Path) -> None:
    """B9/N2: Under 40 concurrent blocking tasks saturating default asyncio.to_thread pool, emergency-stop runs on its dedicated executor and kills real managed processes immediately."""

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "gw", read_only=False, allow_exec=True)
        (ws / "test_sleeper.py").write_text(
            "import time, unittest\n"
            "class S(unittest.TestCase):\n"
            "    def test_s(self):\n"
            "        time.sleep(60)\n",
            encoding="utf-8",
        )
        rt = create_gateway_runtime(cfg)
        try:
            assert rt.tool_registry.count == 13
            assert rt.toolset_v1 is not None
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 52105))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # 1) Start a real managed long process via MCP process_manage (proving real toolset_v1 kill_all path!)
                    err_st, res_st = await _mcp_call(
                        client,
                        hdrs,
                        1,
                        "process_manage",
                        {"action": "start", "program": "python", "args": ["-m", "unittest", "test_sleeper.py"]},
                    )
                    assert not err_st and res_st["ok"] is True
                    proc_id = res_st["process"]["process_id"]
                    mp = rt.toolset_v1.process_manager._procs[proc_id]

                    # 2) Saturate the default asyncio.to_thread pool with 40 concurrent 1.5s blocking workers
                    entered = 0
                    entered_lock = threading.Lock()
                    release_evt = threading.Event()

                    def _saturate_worker() -> None:
                        nonlocal entered
                        with entered_lock:
                            entered += 1
                        release_evt.wait(timeout=1.8)

                    sat_tasks = [asyncio.create_task(asyncio.to_thread(_saturate_worker)) for _ in range(40)]
                    # Wait until default pool workers are fully occupied
                    for _ in range(100):
                        if entered >= 8:
                            break
                        await asyncio.sleep(0.01)
                    assert entered >= 8

                    try:
                        # 3) While 40 tasks saturate the default pool, /health and emergency-stop MUST NOT queue!
                        t_h = time.monotonic()
                        h_resp = await client.get("/health")
                        h_dt = time.monotonic() - t_h
                        assert h_resp.status_code == 200 and h_resp.json()["ok"] is True
                        assert h_dt < 0.3, f"/health delayed under 40-concurrency saturation: {h_dt:.3f}s"

                        t_es = time.monotonic()
                        es_resp = await client.post(
                            "/v1/control/emergency-stop",
                            headers={"Authorization": f"Bearer {rt.master_token}"},
                        )
                        es_dt = time.monotonic() - t_es
                        body = es_resp.json()
                        assert es_resp.status_code == 200
                        assert body["write_paused"] is True
                        assert body["killed_count"] == 1
                        assert proc_id in body["killed_process_ids"]
                        assert es_dt < 0.5, f"emergency-stop queued behind saturated tool pool: {es_dt:.3f}s"

                        # Managed process must actually be dead
                        mp.proc.wait(timeout=3)
                        assert mp.proc.returncode is not None
                    finally:
                        release_evt.set()
                        await asyncio.gather(*sat_tasks)
        finally:
            rt.close()

    asyncio.run(_run())


def test_r2_n6_orphan_reconcile_verifies_image_path_and_create_time(tmp_path: Path) -> None:
    """N6: Orphan PID reconciliation records and verifies BOTH image_path and create_time to prevent PID-reuse mis-kills."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "test_sleep.py").write_text(
        "import time, unittest\n"
        "class S(unittest.TestCase):\n"
        "    def test_s(self):\n"
        "        time.sleep(30)\n",
        encoding="utf-8",
    )
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(audit_path)
    jail = PathJail(ws)
    policy = CommandPolicy(jail, allow_exec=True)
    pid_state = tmp_path / "managed_pids.json"

    # 1) ProcessManager.start MUST persist image_path and positive integer create_time in managed_pids.json
    pm = ProcessManager(
        policy,
        audit,
        reaper_interval_s=0.0,
        pid_state_path=pid_state,
        enforce_acl=False,
    )
    try:
        pm.start(program="python", args=["-m", "unittest", "test_sleep.py"], ttl_s=30)
        persisted = json.loads(pid_state.read_text(encoding="utf-8"))
        assert len(persisted) == 1
        assert isinstance(persisted[0].get("image_path"), str) and len(persisted[0]["image_path"]) > 0
        assert isinstance(persisted[0].get("create_time"), int) and persisted[0]["create_time"] > 0
    finally:
        pm.close()

    # 2) Spawn a live decoy process and test all PID-reuse / missing-identity mismatch cases
    decoy = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    try:
        ident = _get_process_identity(decoy.pid)
        assert ident is not None
        real_img, real_ctime = ident

        # Case A: Bare PID without image_path / create_time -> MUST NOT kill (fail-closed)
        pid_state.write_text(
            json.dumps([{"process_id": "p_bare", "pid": decoy.pid, "program": "python"}]),
            encoding="utf-8",
        )
        pm_a = ProcessManager(policy, audit, reaper_interval_s=0.0, pid_state_path=pid_state, enforce_acl=False)
        pm_a.close()
        assert decoy.poll() is None, "Bare PID without identity MUST NOT kill live process"

        # Case B: Same image_path, wrong create_time (simulated PID reuse by same binary!) -> MUST NOT kill
        pid_state.write_text(
            json.dumps(
                [
                    {
                        "process_id": "p_ctime_mismatch",
                        "pid": decoy.pid,
                        "program": "python",
                        "image_path": real_img,
                        "create_time": real_ctime - 10_000_000,
                    }
                ]
            ),
            encoding="utf-8",
        )
        pm_b = ProcessManager(policy, audit, reaper_interval_s=0.0, pid_state_path=pid_state, enforce_acl=False)
        pm_b.close()
        assert decoy.poll() is None, "PID with mismatched create_time MUST NOT be killed"

        # Case C: Same create_time, wrong image_path -> MUST NOT kill
        wrong_img = r"C:\Windows\System32\notepad.exe" if os.name == "nt" else "/usr/bin/false"
        pid_state.write_text(
            json.dumps(
                [
                    {
                        "process_id": "p_img_mismatch",
                        "pid": decoy.pid,
                        "program": "python",
                        "image_path": wrong_img,
                        "create_time": real_ctime,
                    }
                ]
            ),
            encoding="utf-8",
        )
        pm_c = ProcessManager(policy, audit, reaper_interval_s=0.0, pid_state_path=pid_state, enforce_acl=False)
        pm_c.close()
        assert decoy.poll() is None, "PID with mismatched image_path MUST NOT be killed"

        audit_text = audit_path.read_text(encoding="utf-8")
        assert "missing_process_identity" in audit_text
        assert "identity_mismatch" in audit_text

        # Case D: BOTH image_path and create_time match -> MUST terminate verified orphan!
        pid_state.write_text(
            json.dumps(
                [
                    {
                        "process_id": "p_verified",
                        "pid": decoy.pid,
                        "program": "python",
                        "image_path": real_img,
                        "create_time": real_ctime,
                    }
                ]
            ),
            encoding="utf-8",
        )
        pm_d = ProcessManager(policy, audit, reaper_interval_s=0.0, pid_state_path=pid_state, enforce_acl=False)
        pm_d.close()
        decoy.wait(timeout=5)
        assert decoy.returncode is not None, "Verified matching orphan MUST be terminated"
        assert "process.orphan_reconciled" in audit_path.read_text(encoding="utf-8")
    finally:
        if decoy.poll() is None:
            decoy.kill()
