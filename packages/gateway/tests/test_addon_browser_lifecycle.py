"""Browser dual-lifecycle mode tests for gemini-page-gateway."""
from __future__ import annotations

import os
from pathlib import Path

from click.testing import CliRunner
import pytest

import gateway.addon_ops as addon_ops
from gateway.addon_ops import (
    run_gateway_hide_chrome,
    run_gateway_show_chrome,
    run_gateway_start,
    run_gateway_stop,
)
from gateway.cli import cli
from gateway.config import compute_instance_id
from gateway.persistence import (
    ServiceConfig,
    ensure_instance_service_ready,
    load_managed_pids,
    permissions_path,
    record_managed_pid,
    save_permissions,
    save_service_config,
)


def _setup_instance(tmp_path: Path, name: str = "inst") -> tuple[Path, Path, Path]:
    root = tmp_path / name
    ws = root / "workspace"
    prof = root / "chrome-profile"
    gw_home = root / "data" / "gateway"
    ws.mkdir(parents=True)
    prof.mkdir(parents=True)
    gw_home.mkdir(parents=True)
    save_permissions(gw_home, mode="readonly", enforce_acl=False)
    save_service_config(
        gw_home,
        ServiceConfig(
            workspace_root=str(ws),
            port=19871,
            browser_cdp_port=29871,
            browser_expected_profile=str(prof),
        ),
        enforce_acl=False,
    )
    return gw_home, ws, prof


def test_background_start_refuses_while_foreground_shell_owns_instance(tmp_path: Path) -> None:
    gw_home, _ws, prof = _setup_instance(tmp_path, "fg-conflict")
    # Simulate an active foreground REPL shell owning Chrome (current process PID is alive)
    record_managed_pid(
        gw_home,
        "chrome",
        pid=os.getpid(),
        owner="shell",
        cmd_summary="chrome --remote-debugging-port=29871",
        extra={"lifecycle": "foreground", "cdp_port": 29871, "profile_dir": str(prof), "shell_pid": os.getpid()},
        enforce_acl=False,
    )
    killed: list[int] = []
    res, rc = run_gateway_start(
        gw_home,
        background=True,
        local_only=True,
        enforce_acl=False,
        terminate_fn=lambda pid: killed.append(pid) or True,
    )
    assert rc == 3
    assert res["classification"] == "foreground_session_active"
    assert killed == []


def test_foreground_start_reuses_background_daemon_and_shell_stop_never_kills_background(tmp_path: Path) -> None:
    gw_home, _ws, prof = _setup_instance(tmp_path, "bg-reuse")
    iid = compute_instance_id(gw_home)
    record_managed_pid(
        gw_home,
        "chrome",
        pid=os.getpid(),
        owner="background",
        cmd_summary="chrome --remote-debugging-port=29871",
        extra={"lifecycle": "background", "cdp_port": 29871, "profile_dir": str(prof)},
        enforce_acl=False,
    )
    record_managed_pid(
        gw_home,
        "gateway",
        pid=os.getpid(),
        owner="background",
        cmd_summary="gemini-gateway serve --port 19871",
        extra={"lifecycle": "background", "port": 19871},
        enforce_acl=False,
    )

    spawned: list[str] = []
    bound_pids: list[int] = []

    res, rc = run_gateway_start(
        gw_home,
        owner="shell",
        background=False,
        local_only=True,
        enforce_acl=False,
        bind_child_pid_fn=bound_pids.append,
        check_cdp_fn=lambda p: (True, False, "Chrome/158"),  # Background Chrome awaiting sign-in
        launch_chrome_fn=lambda *a, **k: (spawned.append("chrome") or True, 99999, "started"),
        fetch_live_fn=lambda port, timeout=1.5: (
            True,
            {"ok": True, "tool_count": 13, "instance_id": iid},
            {"policy": {"mode": "read_only", "persisted_mode": "readonly", "perms_path": str(permissions_path(gw_home))}},
        ),
        restart_fn=lambda *a, **k: (spawned.append("gw") or True, None, 88888),
    )
    assert rc == 0
    assert res["reused_background"] is True
    assert spawned == []
    assert bound_pids == []  # Background PIDs must NEVER be bound into foreground Job Object!

    # Closing foreground shell runs stop(only_owner="shell") -> MUST skip background Chrome & gateway!
    killed: list[int] = []
    stop_res, stop_rc = run_gateway_stop(
        gw_home,
        yes=True,
        only_owner="shell",
        enforce_acl=False,
        terminate_fn=lambda pid: killed.append(pid) or True,
    )
    assert stop_rc == 0
    assert killed == []
    actions = {s["service"]: s["action"] for s in stop_res["steps"]}
    assert actions["gateway"] == "skipped_other_owner"
    assert actions["chrome"] == "skipped_other_owner"

    # Explicit stop (without only_owner) stops BOTH background gateway and Chrome cleanly
    stop_all_res, stop_all_rc = run_gateway_stop(
        gw_home,
        yes=True,
        enforce_acl=False,
        terminate_fn=lambda pid: killed.append(pid) or True,
    )
    assert stop_all_rc == 0
    assert len(killed) == 2
    assert load_managed_pids(gw_home)["services"] == {}


def test_chrome_not_found_classification_and_guidance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gw_home, _ws, _prof = _setup_instance(tmp_path, "no-chrome")
    import cli_anything.chrome.chrome_cli as chrome_cli

    monkeypatch.setattr(chrome_cli, "find_chrome_binary", lambda explicit_path=None: None)
    res, rc = run_gateway_start(
        gw_home,
        background=True,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (False, False, "unreachable"),
    )
    assert rc == 3
    assert res["classification"] == "chrome_not_found"
    assert "CHROME_PATH" in (res["error"] or "")
    assert "不附带 Chrome" in (res["error"] or "")


def test_show_chrome_restores_existing_managed_window_in_place_without_killing(tmp_path: Path) -> None:
    gw_home, _ws, prof = _setup_instance(tmp_path, "show-in-place")
    iid = compute_instance_id(gw_home)
    record_managed_pid(
        gw_home,
        "chrome",
        pid=os.getpid(),
        owner="background",
        cmd_summary="chrome --remote-debugging-port=29871",
        extra={"lifecycle": "background", "cdp_port": 29871, "profile_dir": str(prof)},
        enforce_acl=False,
    )
    shown: list[int] = []
    killed: list[int] = []
    res, rc = run_gateway_start(
        gw_home,
        background=True,
        show_chrome=True,
        local_only=True,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        show_chrome_in_place_fn=lambda p: (shown.append(p) or True, "shown (window=1, state=normal)"),
        terminate_fn=lambda pid: killed.append(pid) or True,
        fetch_live_fn=lambda port, timeout=1.5: (
            True,
            {"ok": True, "tool_count": 13, "instance_id": iid},
            {"policy": {"mode": "read_only", "persisted_mode": "readonly", "perms_path": str(permissions_path(gw_home))}},
        ),
    )
    assert rc == 0
    assert shown == [29871]
    assert killed == []


def test_gateway_cli_help_documents_background_and_stop() -> None:
    runner = CliRunner()
    r_start = runner.invoke(cli, ["start", "--help"])
    assert r_start.exit_code == 0
    assert "--background" in r_start.stdout
    assert "--show-chrome" in r_start.stdout

    r_stop = runner.invoke(cli, ["stop", "--help"])
    assert r_stop.exit_code == 0
    assert "chrome-profile" in r_stop.stdout

    r_show = runner.invoke(cli, ["show-chrome", "--help"])
    assert r_show.exit_code == 0
    assert "foreground" in r_show.stdout.lower()

    r_hide = runner.invoke(cli, ["hide-chrome", "--help"])
    assert r_hide.exit_code == 0
    assert "silent" in r_hide.stdout.lower()


def test_show_chrome_and_hide_chrome_lifecycle_and_profile_guard(tmp_path: Path) -> None:
    gw_home, _ws, prof = _setup_instance(tmp_path, "show-hide")

    # 1. hide-chrome when not running -> idempotent ok
    h0, rc_h0 = run_gateway_hide_chrome(
        gw_home,
        check_cdp_fn=lambda p: (False, False, "unreachable"),
    )
    assert rc_h0 == 0
    assert h0["state"] == "not_running"

    # 2. show-chrome when not running -> launches visibly and records managed PID
    launched: list[bool] = []
    s0, rc_s0 = run_gateway_show_chrome(
        gw_home,
        enforce_acl=False,
        check_cdp_fn=lambda p: (False, False, "unreachable"),
        launch_chrome_fn=lambda svc, show_chrome=False: (launched.append(bool(show_chrome)) or True, os.getpid(), "started (visible)"),
    )
    assert rc_s0 == 0
    assert s0["state"] == "started_visible"
    assert launched == [True]
    assert load_managed_pids(gw_home)["services"]["chrome"]["owner"] == "show-chrome"

    # 3. show-chrome when running with matching dedicated profile -> unhides in-place without relaunch
    shown_ports: list[int] = []
    s1, rc_s1 = run_gateway_show_chrome(
        gw_home,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        get_profile_fn=lambda p, v: str(prof),
        show_chrome_in_place_fn=lambda p: (shown_ports.append(p) or True, "shown (window=1, visible_windows=1)"),
    )
    assert rc_s1 == 0
    assert s1["state"] == "shown"
    assert shown_ports == [29871]

    # 4. hide-chrome when running with matching dedicated profile -> hides in-place
    hidden_ports: list[int] = []
    h1, rc_h1 = run_gateway_hide_chrome(
        gw_home,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        get_profile_fn=lambda p, v: str(prof),
        hide_chrome_fn=lambda p: (hidden_ports.append(p) or True, "hidden (windows=1, visible=0)"),
    )
    assert rc_h1 == 0
    assert h1["state"] == "hidden"
    assert hidden_ports == [29871]

    # 5. Profile mismatch (e.g. another instance or personal Chrome) -> fail closed!
    bad_show, rc_bad_show = run_gateway_show_chrome(
        gw_home,
        enforce_acl=False,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        get_profile_fn=lambda p, v: r"C:\Users\example\AppData\Local\Google\Chrome\User Data",
    )
    assert rc_bad_show == 3
    assert bad_show["classification"] == "chrome_unmanaged_mismatch"

    bad_hide, rc_bad_hide = run_gateway_hide_chrome(
        gw_home,
        check_cdp_fn=lambda p: (True, True, "Chrome/158"),
        get_profile_fn=lambda p, v: r"C:\Users\example\AppData\Local\Google\Chrome\User Data",
    )
    assert rc_bad_hide == 3
    assert bad_hide["classification"] == "chrome_unmanaged_mismatch"


def test_extract_user_data_dir_from_cmdline_handles_spaces_and_parentheses() -> None:
    from gateway.addon_ops import _extract_user_data_dir_from_cmdline

    cmd_quoted_whole = (
        '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" '
        '--remote-debugging-port=32795 '
        '"--user-data-dir=D:\\data\\副本测试 (A)\\chrome-profile" '
        '--no-first-run'
    )
    assert _extract_user_data_dir_from_cmdline(cmd_quoted_whole) == r"D:\data\副本测试 (A)\chrome-profile"

    cmd_quoted_val = 'chrome.exe --user-data-dir="D:\\My Tools\\gemini (2)\\chrome-profile" --no-first-run'
    assert _extract_user_data_dir_from_cmdline(cmd_quoted_val) == r"D:\My Tools\gemini (2)\chrome-profile"

    cmd_plain = r"chrome.exe --user-data-dir=D:\Tools\gemini-page-cli\chrome-profile --no-first-run"
    assert _extract_user_data_dir_from_cmdline(cmd_plain) == r"D:\Tools\gemini-page-cli\chrome-profile"
