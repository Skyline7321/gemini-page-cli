"""Browser dual-lifecycle mode tests for page-cli exe_entry and REPL."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sys
from typing import Any, List, Tuple

import pytest

import gateway.addon_ops as addon_ops
from page_cli.config import load_config
import page_cli.exe_entry as exe_entry
from page_cli.exe_entry import main as exe_main, run_exe_startup_init
from page_cli.repl import ReplSession


def _make_portable_bundle(bundle_dir: Path) -> tuple[Path, Path]:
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
            },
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
                            "window_mode": "minimized",
                        },
                        "gateway": {"health_url": None, "base_url": None},
                    }
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return gw_home, cli_home


def test_exe_help_and_background_stop_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert exe_main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "--background" in out
    assert "stop" in out
    assert "不附带 Chrome" in out

    assert exe_main(["--background", "--help"]) == 0
    out_bg = capsys.readouterr().out
    assert "--background" in out_bg
    assert "--show-chrome" in out_bg

    assert exe_main(["stop", "--help"]) == 0
    out_stop = capsys.readouterr().out
    assert "--yes" in out_stop
    assert "chrome-profile" in out_stop


def test_exe_background_and_stop_delegate_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = tmp_path / "bg-bundle"
    gw_home, _cli_home = _make_portable_bundle(bundle)
    env = {"GEMINI_PAGE_CLI_APP_DIR": str(bundle)}

    start_calls: list[dict[str, Any]] = []
    stop_calls: list[dict[str, Any]] = []

    def _fake_start(h: Path, **kw: Any):
        start_calls.append({"home": h, **kw})
        return (
            {
                "schema": "gemini-gateway/start/v1",
                "ok": True,
                "state": "ok",
                "lifecycle": "background",
                "steps": [{"step": "chrome", "ok": True, "detail": "started (minimized)"}],
            },
            0,
        )

    def _fake_stop(h: Path, **kw: Any):
        stop_calls.append({"home": h, **kw})
        return (
            {
                "schema": "gemini-gateway/stop/v1",
                "state": "ok",
                "steps": [{"service": "chrome", "action": "stopped", "ok": True}],
            },
            0,
        )

    monkeypatch.setattr(addon_ops, "run_gateway_start", _fake_start)
    monkeypatch.setattr(addon_ops, "run_gateway_stop", _fake_stop)

    assert exe_main(["--background", "--local-only", "--json"], env=env) == 0
    out_s = json.loads(capsys.readouterr().out.strip())
    assert out_s["ok"] is True
    assert len(start_calls) == 1
    assert start_calls[0]["background"] is True
    assert start_calls[0]["local_only"] is True
    assert start_calls[0]["home"] == gw_home.resolve()

    assert exe_main(["stop", "--yes", "--json"], env=env) == 0
    out_st = json.loads(capsys.readouterr().out.strip())
    assert out_st["state"] == "ok"
    assert len(stop_calls) == 1
    assert stop_calls[0]["yes"] is True


def test_exe_foreground_cleans_up_on_step5_failure_and_preserves_background_on_reuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    # Case 1: Foreground mode fails at step 5 (unlogged-in) -> pauses, then cleans up shell-owned services!
    bundle_fg = tmp_path / "fg-fail"
    _gw_fg, _cli_fg = _make_portable_bundle(bundle_fg)
    env_fg = {"GEMINI_PAGE_CLI_APP_DIR": str(bundle_fg)}

    stop_fg_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(sys, "stdin", _FakeTTY())
    monkeypatch.setattr(sys, "stdout", _FakeTTY())
    monkeypatch.setattr(
        exe_entry,
        "run_exe_startup_init",
        lambda cfg, out_state=None, **kw: (
            (out_state.update({"started_any": True, "reused_background": False}) if out_state is not None else None),
            (False, "account.marker(not logged in)"),
        )[1],
    )
    monkeypatch.setattr(
        addon_ops,
        "run_gateway_stop",
        lambda h, **kw: (stop_fg_calls.append({"home": h, **kw}) or {"state": "ok", "steps": []}, 0),
    )

    paused = [0]
    rc_fg = exe_main([], own_console=True, pause_fn=lambda: paused.__setitem__(0, paused[0] + 1), env=env_fg)
    assert rc_fg == 3
    assert paused[0] == 1
    assert len(stop_fg_calls) == 1
    assert stop_fg_calls[0]["only_owner"] == "shell"
    assert stop_fg_calls[0]["yes"] is True

    # Case 2: Foreground double-click reuses running background daemon -> exit MUST NOT stop background!
    bundle_bg = tmp_path / "bg-attach"
    _gw_bg, _cli_bg = _make_portable_bundle(bundle_bg)
    env_bg = {"GEMINI_PAGE_CLI_APP_DIR": str(bundle_bg)}

    stop_bg_calls: list[dict[str, Any]] = []
    repl_kwargs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        exe_entry,
        "run_exe_startup_init",
        lambda cfg, out_state=None, **kw: (
            (out_state.update({"started_any": False, "reused_background": True}) if out_state is not None else None),
            (True, None),
        )[1],
    )
    monkeypatch.setattr(
        exe_entry,
        "run_repl",
        lambda cfg, **kw: (repl_kwargs.append(kw) or 0),
    )
    monkeypatch.setattr(
        addon_ops,
        "run_gateway_stop",
        lambda h, **kw: (stop_bg_calls.append({"home": h, **kw}) or {"state": "ok", "steps": []}, 0),
    )

    rc_bg = exe_main([], own_console=False, env=env_bg)
    assert rc_bg == 0
    assert repl_kwargs[0]["auto_stop_on_exit"] is False
    assert repl_kwargs[0]["stop_shell_services_fn"] is None
    assert stop_bg_calls == []


def test_exe_step2_chrome_not_found_gives_chrome_install_hint(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw"
    cli_home = tmp_path / "cli"
    gw_home.mkdir()
    cli_home.mkdir()
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(cli_home)})

    lines: List[str] = []
    errs: List[str] = []
    ok, _err = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines.append,
        err_fn=errs.append,
        start_gateway_fn=lambda h: (
            {
                "ok": False,
                "classification": "chrome_not_found",
                "error": "未检测到本机安装的 Google Chrome（本发布包不附带 Chrome 本体）。",
                "steps": [{"step": "chrome_not_found", "ok": False}],
            },
            3,
        ),
    )
    assert ok is False
    joined_err = "\n".join(errs)
    assert "不附带 Chrome" in joined_err
    assert "CHROME_PATH" in joined_err


def test_repl_foreground_auto_stop_and_ctrl_c_cleanup(tmp_path: Path) -> None:
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(tmp_path / "home")})
    out = io.StringIO()
    err = io.StringIO()
    stopped: List[bool] = []

    sess = ReplSession(
        cfg,
        stop_shell_services_fn=lambda yes: (stopped.append(yes) or True, "已关闭本次启动的专用 Chrome 与本地网关。"),
        auto_stop_on_exit=True,
        ctrl_c_exits_on_empty=True,
        out_stream=out,
        err_stream=err,
    )
    # Normal /quit in foreground mode auto-stops without confirmation prompt
    assert sess.handle_line("/quit") == 0
    assert stopped == [True]
    assert sess._running is False

    # Ctrl-C on empty prompt in foreground mode exits 130 and auto-stops
    stopped.clear()
    sess2 = ReplSession(
        cfg,
        stop_shell_services_fn=lambda yes: (stopped.append(yes) or True, "已关闭"),
        auto_stop_on_exit=True,
        ctrl_c_exits_on_empty=True,
        out_stream=io.StringIO(),
        err_stream=io.StringIO(),
    )

    def _raise_ctrl_c(_prompt: str) -> str:
        raise KeyboardInterrupt()

    rc = sess2.run_loop(input_fn=_raise_ctrl_c)
    assert rc == 130
    assert stopped == [True]


def test_exe_show_and_hide_chrome_commands_and_help(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert exe_main(["--help"]) == 0
    top_help = capsys.readouterr().out
    assert "open-login-window.bat" in top_help
    assert ".\\gemini-page-cli.exe show-chrome" in top_help
    assert ".\\gemini-page-cli.exe hide-chrome" in top_help
    assert "gemini-page-cli show-chrome" not in top_help

    assert exe_main(["show-chrome", "--help"]) == 0
    show_help = capsys.readouterr().out
    assert "open-login-window.bat" in show_help
    assert ".\\gemini-page-cli.exe hide-chrome" in show_help
    assert "手动登录" in show_help

    assert exe_main(["hide-chrome", "--help"]) == 0
    hide_help = capsys.readouterr().out
    assert "open-login-window.bat" in hide_help
    assert ".\\gemini-page-cli.exe show-chrome" in hide_help

    bundle = tmp_path / "show-hide-bundle"
    gw_home, _cli_home = _make_portable_bundle(bundle)
    env = {"GEMINI_PAGE_CLI_APP_DIR": str(bundle)}

    calls: list[tuple[str, Path]] = []
    monkeypatch.setattr(
        addon_ops,
        "run_gateway_show_chrome",
        lambda h, **kw: (calls.append(("show", h)) or {"schema": "gemini-gateway/chrome/v1", "ok": True, "action": "show", "state": "shown", "cdp_port": 31001}, 0),
    )
    monkeypatch.setattr(
        addon_ops,
        "run_gateway_hide_chrome",
        lambda h, **kw: (calls.append(("hide", h)) or {"schema": "gemini-gateway/chrome/v1", "ok": True, "action": "hide", "state": "hidden", "cdp_port": 31001}, 0),
    )

    assert exe_main(["show-chrome", "--json"], env=env) == 0
    assert json.loads(capsys.readouterr().out.strip())["state"] == "shown"
    assert exe_main(["--show-chrome", "--json"], env=env) == 0
    assert json.loads(capsys.readouterr().out.strip())["action"] == "show"
    assert exe_main(["hide-chrome", "--json"], env=env) == 0
    assert json.loads(capsys.readouterr().out.strip())["state"] == "hidden"
    assert [c[0] for c in calls] == ["show", "show", "hide"]
    assert all(c[1] == gw_home.resolve() for c in calls)


def _fake_started_gateway(_h: Path) -> Tuple[dict, int]:
    return (
        {
            "ok": True,
            "port": 25001,
            "cdp_port": 35001,
            "tool_count": 13,
            "steps": [
                {"step": "chrome", "ok": True, "state": "started"},
                {"step": "gateway", "ok": True, "state": "started"},
                {"step": "entry", "ok": True, "mode": "local"},
            ],
        },
        0,
    )


def test_exe_step5_unlogged_in_hint_guides_show_chrome_and_continue(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw"
    cli_home = tmp_path / "cli"
    gw_home.mkdir()
    cli_home.mkdir()
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(cli_home)})

    lines: List[str] = []
    errs: List[str] = []
    sleeps: List[float] = []
    doctor_calls = [0]

    def _doctor_unlogged(_c: Any) -> Tuple[dict, int]:
        doctor_calls[0] += 1
        return (
            {"checks": [{"id": "account.marker", "status": "fail", "detail": "Gemini account not logged in"}]},
            3,
        )

    ok, _err = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines.append,
        err_fn=errs.append,
        start_gateway_fn=_fake_started_gateway,
        doctor_fn=_doctor_unlogged,
        sleep_fn=sleeps.append,
    )
    assert ok is False
    assert doctor_calls[0] == 1
    assert sleeps == []
    joined_err = "\n".join(errs)
    assert "open-login-window.bat" in joined_err
    assert ".\\gemini-page-cli.exe show-chrome" in joined_err
    assert ".\\gemini-page-cli.exe hide-chrome" in joined_err
    assert "解压后的包目录内打开终端" in joined_err
    assert "`gemini-page-cli show-chrome`" not in joined_err
    assert "绝不自动登录" in joined_err
    assert "无窗口静默启动" in joined_err


def test_exe_step5_retries_until_page_ready_and_selectors_pass(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw"
    cli_home = tmp_path / "cli"
    gw_home.mkdir()
    cli_home.mkdir()
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(cli_home)})

    now = [0.0]
    sleeps: List[float] = []

    def _sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += dt

    doctor_seq = [
        (
            {
                "ok": False,
                "checks": [
                    {"id": "account.marker", "status": "pass", "detail": "logged-in Gemini session detected"},
                    {"id": "page.ready", "status": "fail", "detail": "document.readyState='interactive'"},
                    {"id": "selectors.mode", "status": "fail", "detail": "mode buttons missing (task=False, chat=False)"},
                    {"id": "model.badge", "status": "fail", "detail": "model selector button missing"},
                ],
            },
            3,
        ),
        (
            {
                "ok": False,
                "checks": [
                    {"id": "account.marker", "status": "pass", "detail": "logged-in Gemini session detected"},
                    {"id": "page.ready", "status": "pass", "detail": "document.readyState='complete'"},
                    {"id": "selectors.mode", "status": "fail", "detail": "mode buttons missing (task=False, chat=False)"},
                    {"id": "model.badge", "status": "fail", "detail": "model selector button missing"},
                ],
            },
            3,
        ),
        (
            {
                "ok": True,
                "checks": [
                    {"id": "account.marker", "status": "pass", "detail": "logged-in Gemini session detected"},
                    {"id": "page.ready", "status": "pass", "detail": "document.readyState='complete'"},
                    {"id": "selectors.mode", "status": "pass", "detail": "task and chat mode toggle buttons matched"},
                    {"id": "model.badge", "status": "pass", "detail": "model badge readable (Hydrogen -> hydrogen)"},
                ],
            },
            0,
        ),
    ]
    idx = [0]

    def _doctor(_c: Any) -> Tuple[dict, int]:
        res = doctor_seq[idx[0]]
        idx[0] += 1
        return res

    lines: List[str] = []
    errs: List[str] = []
    out_state: dict[str, Any] = {}
    ok, err = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines.append,
        err_fn=errs.append,
        out_state=out_state,
        start_gateway_fn=_fake_started_gateway,
        doctor_fn=_doctor,
        ensure_task_fn=lambda c: ({"state": "ok", "url": "https://gemini.google.com/app", "mode": "task"}, 0),
        doctor_ready_timeout=30.0,
        doctor_poll_interval=1.0,
        sleep_fn=_sleep,
        monotonic_fn=lambda: now[0],
    )
    assert ok is True
    assert err is None
    assert idx[0] == 3
    assert sleeps == [1.0, 1.0]
    assert out_state["doctor_attempts"] == 3
    assert sum(1 for ln in lines if "页面加载中，限时等待就绪" in ln) == 1
    assert any(ln.startswith("[5/6] 自检 ... ok") and "Hydrogen" in ln for ln in lines)
    assert errs == []


def test_exe_step5_loading_then_true_unlogged_in_stops_immediately_with_login_guide(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw"
    cli_home = tmp_path / "cli"
    gw_home.mkdir()
    cli_home.mkdir()
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(cli_home)})

    now = [0.0]
    sleeps: List[float] = []

    def _sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += dt

    calls = [0]

    def _doctor(_c: Any) -> Tuple[dict, int]:
        calls[0] += 1
        if calls[0] == 1:
            return (
                {
                    "ok": False,
                    "checks": [
                        {"id": "page.ready", "status": "fail", "detail": "document.readyState='interactive'"},
                        {"id": "selectors.mode", "status": "fail", "detail": "mode buttons missing (task=False, chat=False)"},
                    ],
                },
                3,
            )
        return (
            {
                "ok": False,
                "checks": [
                    {"id": "account.marker", "status": "fail", "detail": "Gemini account not logged in"},
                ],
            },
            3,
        )

    errs: List[str] = []
    ok, _err = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lambda _: None,
        err_fn=errs.append,
        start_gateway_fn=_fake_started_gateway,
        doctor_fn=_doctor,
        doctor_ready_timeout=30.0,
        doctor_poll_interval=1.0,
        sleep_fn=_sleep,
        monotonic_fn=lambda: now[0],
    )
    assert ok is False
    assert calls[0] == 2
    assert sleeps == [1.0]
    joined_err = "\n".join(errs)
    assert "account.marker" in joined_err
    assert "open-login-window.bat" in joined_err


def test_exe_step5_non_login_failures_never_print_login_guide(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw"
    cli_home = tmp_path / "cli"
    gw_home.mkdir()
    cli_home.mkdir()
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(cli_home)})

    # 1. Timeout on page.ready + selectors.mode + model.badge -> retries until timeout, reports real items, NO login guide
    now = [0.0]
    sleeps: List[float] = []

    def _sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += dt

    errs_timeout: List[str] = []
    lines_timeout: List[str] = []
    ok_t, _err_t = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines_timeout.append,
        err_fn=errs_timeout.append,
        start_gateway_fn=_fake_started_gateway,
        doctor_fn=lambda _c: (
            {
                "ok": False,
                "checks": [
                    {"id": "account.marker", "status": "pass", "detail": "logged-in Gemini session detected"},
                    {"id": "page.ready", "status": "fail", "detail": "document.readyState='interactive'"},
                    {"id": "selectors.mode", "status": "fail", "detail": "mode buttons missing (task=False, chat=False)"},
                    {"id": "model.badge", "status": "fail", "detail": "model selector button missing"},
                ],
            },
            3,
        ),
        doctor_ready_timeout=5.0,
        doctor_poll_interval=1.0,
        sleep_fn=_sleep,
        monotonic_fn=lambda: now[0],
    )
    assert ok_t is False
    assert sleeps == [1.0, 1.0, 1.0, 1.0, 1.0]
    joined_t = "\n".join(errs_timeout)
    assert "等待页面就绪超时 5s" in joined_t
    assert "page.ready(document.readyState='interactive')" in joined_t
    assert "selectors.mode" in joined_t
    assert "model.badge" in joined_t
    assert "open-login-window.bat" not in joined_t
    assert "尚未登录" not in joined_t

    # 2. Timeout on selectors.mode + model.badge (page.ready passed) -> NO login guide
    now2 = [0.0]
    sleeps2: List[float] = []
    errs_sel: List[str] = []
    ok_sel, _ = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lambda _: None,
        err_fn=errs_sel.append,
        start_gateway_fn=_fake_started_gateway,
        doctor_fn=lambda _c: (
            {
                "ok": False,
                "checks": [
                    {"id": "account.marker", "status": "pass", "detail": "logged-in"},
                    {"id": "page.ready", "status": "pass", "detail": "document.readyState='complete'"},
                    {"id": "selectors.mode", "status": "fail", "detail": "mode buttons missing (task=False, chat=False)"},
                    {"id": "model.badge", "status": "fail", "detail": "model selector button missing"},
                ],
            },
            3,
        ),
        doctor_ready_timeout=2.0,
        doctor_poll_interval=1.0,
        sleep_fn=lambda dt: (sleeps2.append(dt), now2.__setitem__(0, now2[0] + dt)),
        monotonic_fn=lambda: now2[0],
    )
    assert ok_sel is False
    assert sleeps2 == [1.0, 1.0]
    joined_sel = "\n".join(errs_sel)
    assert "selectors.mode" in joined_sel
    assert "model.badge" in joined_sel
    assert "open-login-window.bat" not in joined_sel
    assert "尚未登录" not in joined_sel

    # 3. Non-retryable non-login failures -> 0 retries, truthful error & advice, NEVER login guide
    non_login_cases = [
        [{"id": "guards.captcha", "status": "fail", "detail": "captcha/human-verification marker detected"}],
        [{"id": "guards.quota", "status": "fail", "detail": "usage quota limit marker detected"}],
        [
            {"id": "account.marker", "status": "fail", "detail": "configured expected account marker missing"},
            {"id": "account.wrong", "status": "fail", "detail": "forbidden account marker detected"},
        ],
        [{"id": "chrome.reachable", "status": "fail", "detail": "cannot reach Chrome CDP port 35001"}],
        [{"id": "encoding", "status": "fail", "detail": "stdout=cp936", "hint": "Set PYTHONUTF8=1"}],
    ]
    for checks in non_login_cases:
        case_sleeps: List[float] = []
        case_errs: List[str] = []
        ok_c, _ = run_exe_startup_init(
            cfg,
            gw_home=gw_home,
            echo_fn=lambda _: None,
            err_fn=case_errs.append,
            start_gateway_fn=_fake_started_gateway,
            doctor_fn=lambda _c, chk=checks: ({"ok": False, "checks": chk}, 3),
            sleep_fn=case_sleeps.append,
        )
        assert ok_c is False
        assert case_sleeps == [], f"Non-retryable case {checks[0]['id']} should not sleep"
        joined_c = "\n".join(case_errs)
        assert checks[-1]["id"] in joined_c
        assert "open-login-window.bat" not in joined_c
        assert "尚未登录" not in joined_c
