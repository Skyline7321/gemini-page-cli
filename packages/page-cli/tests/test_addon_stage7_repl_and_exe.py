"""Stage 7 offline tests: REPL shell, forbidden commands, attachments, cursor, exe 6-step init, and single-instance mutex."""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import List, Tuple

from click.testing import CliRunner

from page_cli.cli import cli
from page_cli.config import load_config
from page_cli.exe_entry import ShellSingleInstanceMutex, main as exe_main, run_exe_startup_init
from page_cli.repl import ReplSession


def test_bare_page_cli_prints_help_and_repl_rejects_non_tty(tmp_path: Path) -> None:
    runner = CliRunner()
    r_bare = runner.invoke(cli, [])
    assert r_bare.exit_code == 0
    assert "Usage:" in r_bare.stdout

    r_repl = runner.invoke(cli, ["repl"], env={"PAGE_CLI_HOME": str(tmp_path)})
    assert r_repl.exit_code == 64

    # Exe with args passes through to one-shot CLI (never enters REPL)
    rc_ver = exe_main(["--version"])
    assert rc_ver == 0


def test_repl_commands_forbidden_attach_cursor_and_exit_lifecycle(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(home)})
    out = io.StringIO()
    err = io.StringIO()
    invoked_args: List[List[str]] = []
    stopped_called: List[bool] = []

    def fake_ask(args: List[str]) -> Tuple[int, str, str]:
        invoked_args.append(list(args))
        return 0, json.dumps({"state": "done", "answer": "reply-1", "conversation_url": "https://gemini.google.com/app/conv99887766"}), ""

    sess = ReplSession(
        cfg,
        invoke_ask_fn=fake_ask,
        stop_shell_services_fn=lambda yes: (stopped_called.append(yes) or True, "stopped"),
        out_stream=out,
        err_stream=err,
    )

    # 1. Forbidden lifecycle/entry commands refused in REPL
    for bad in ("/setup tailscale", "/pair", "/start", "/stop", "/perms standard", "/perms --always-allow"):
        rc = sess.handle_line(bad)
        assert rc == 64
        assert not invoked_args

    # 2. Unknown slash command -> error, never sends
    assert sess.handle_line("/nonexistent") == 64
    assert not invoked_args

    # 3. Leading `//` sends literal `/` prompt
    assert sess.handle_line("//literal slash") == 0
    assert invoked_args[-1][-1] == "/literal slash"
    assert sess.current_conv_url == "https://gemini.google.com/app/conv99887766"
    assert sess.last_answer == "reply-1"

    # 4. Pending attachment workflow: attach -> list -> next ask sends with --attach and --continue -> cleared on success
    f1 = tmp_path / "doc.txt"
    f1.write_text("hello", encoding="utf-8")
    assert sess.handle_line(f"/attach {f1}") == 0
    assert len(sess.pending_attachments) == 1
    assert sess.handle_line("/attach list") == 0
    assert "doc.txt" in out.getvalue()

    # Empty line with pending attachment -> refuses to send!
    before_n = len(invoked_args)
    assert sess.handle_line("   ") == 0
    assert len(invoked_args) == before_n

    # Normal prompt sends with --continue and --attach, then clears pending_attachments
    assert sess.handle_line("summarize doc") == 0
    last_call = invoked_args[-1]
    assert "--continue" in last_call
    assert "--attach" in last_call
    assert len(sess.pending_attachments) == 0

    # 5. Default `/quit` does NOT stop services!
    assert sess.handle_line("/quit") == 0
    assert stopped_called == []
    assert sess._running is False

    # 6. `/exit --stop` requires exact STOP confirmation and stops only shell-managed services
    sess._running = True
    assert sess.handle_line("/exit --stop", confirm_fn=lambda _: "NO") == 64
    assert stopped_called == []
    assert sess.handle_line("/exit --stop", confirm_fn=lambda _: "STOP") == 0
    assert stopped_called == [True]


def test_exe_six_step_startup_init_and_corrupt_stop(tmp_path: Path) -> None:
    home = tmp_path / "cli-home"
    gw_home = tmp_path / "gw-home"
    gw_home.mkdir()
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(home)})

    lines: List[str] = []
    errs: List[str] = []

    def fake_start(h):
        return (
            {
                "ok": True,
                "tool_count": 13,
                "steps": [
                    {"step": "chrome", "ok": True, "state": "reused"},
                    {"step": "gateway", "ok": True, "state": "started"},
                    {"step": "entry", "ok": True, "mode": "local"},
                ],
            },
            0,
        )

    def fake_doc(c):
        return (
            {
                "ok": True,
                "checks": [
                    {"id": "model.badge", "status": "pass", "detail": "Hydrogen"},
                    {"id": "quota.readability", "status": "warn", "detail": "unknown"},
                ],
            },
            0,
        )

    def fake_task(c):
        return ({"state": "ok", "url": "https://gemini.google.com/app", "mode": "task"}, 0)

    ok, err = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines.append,
        err_fn=errs.append,
        start_gateway_fn=fake_start,
        doctor_fn=fake_doc,
        ensure_task_fn=fake_task,
    )
    assert ok is True
    assert err is None
    assert len(lines) == 6
    assert lines[0].startswith("[1/6]")
    assert lines[5].startswith("[6/6]")

    # Single-instance Windows named mutex blocks second instance in same home!
    m1 = ShellSingleInstanceMutex(str(home))
    m2 = ShellSingleInstanceMutex(str(home))
    assert m1.acquire() is True
    try:
        assert m2.acquire() is False
    finally:
        m1.release()
    # After release, acquiring succeeds again
    assert m2.acquire() is True
    m2.release()
