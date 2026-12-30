"""Unit tests for Section 6.2 background Chrome launch command construction."""
from __future__ import annotations

from cli_anything.chrome.chrome_cli import build_background_launch_cmd


def test_offscreen_background_launch_uses_no_startup_window_and_antithrottle() -> None:
    cmd = build_background_launch_cmd(
        "chrome.exe",
        9322,
        r"D:\profiles\dedicated",
        window_mode="offscreen",
        window_position="-32000,-32000",
        window_size="1280,900",
        url="https://gemini.google.com/app",
        show_chrome=False,
    )
    assert "--no-startup-window" in cmd
    assert "--window-position=-32000,-32000" in cmd
    assert "--disable-background-timer-throttling" in cmd
    assert "--disable-renderer-backgrounding" in cmd
    assert "--disable-backgrounding-occluded-windows" in cmd
    assert "--headless=new" not in cmd
    # Initial URL is opened via CDP Target.createTarget, not CLI startup arg
    assert "https://gemini.google.com/app" not in cmd


def test_show_chrome_opens_visible_window_with_url() -> None:
    cmd = build_background_launch_cmd(
        "chrome.exe",
        9322,
        r"D:\profiles\dedicated",
        url="https://gemini.google.com/app",
        show_chrome=True,
    )
    assert "--no-startup-window" not in cmd
    assert "--headless=new" not in cmd
    assert "--disable-background-timer-throttling" in cmd
    assert "--disable-renderer-backgrounding" in cmd
    assert "--disable-backgrounding-occluded-windows" in cmd
    assert "https://gemini.google.com/app" in cmd


def test_explicit_headless_mode() -> None:
    cmd = build_background_launch_cmd(
        "chrome.exe",
        9322,
        r"D:\profiles\dedicated",
        window_mode="headless",
        url="https://gemini.google.com/app",
        show_chrome=False,
    )
    assert "--headless=new" in cmd
    assert "--no-startup-window" not in cmd


def test_create_target_background_params_and_zero_activation_calls(monkeypatch) -> None:
    """Section 8 gap #12: verify Target.createTarget(background=True) and ZERO activation calls."""
    from cli_anything.chrome.utils import cdp

    sent_cdp_calls: list[tuple[str, dict]] = []
    activate_called: list[str] = []

    class _FakeBrowserSession:
        def __init__(self, ws_url, timeout=15):
            self.ws_url = ws_url

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None, timeout=15):
            sent_cdp_calls.append((method, dict(params or {})))
            if method == "Target.createTarget":
                return {"targetId": "BG_TARGET_1"}
            return {}

    monkeypatch.setattr(cdp, "get_browser_ws_url", lambda port, host="127.0.0.1": "ws://127.0.0.1:9322/devtools/browser/1")
    monkeypatch.setattr(cdp, "PageSession", _FakeBrowserSession)
    monkeypatch.setattr(
        cdp,
        "list_targets",
        lambda port, include_internal=True, host="127.0.0.1": [
            {"id": "BG_TARGET_1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1:9322/devtools/page/BG_TARGET_1"}
        ],
    )
    monkeypatch.setattr(cdp, "activate_target", lambda *a, **kw: activate_called.append("activate"))

    tgt = cdp.create_target_background(
        9322,
        url="https://gemini.google.com/app",
        new_window=True,
        left=-32000,
        top=-32000,
        width=1280,
        height=900,
    )
    assert tgt["id"] == "BG_TARGET_1"
    assert len(sent_cdp_calls) == 1
    method, params = sent_cdp_calls[0]
    assert method == "Target.createTarget"
    assert params["background"] is True
    assert params["newWindow"] is True
    assert params["left"] == -32000
    assert params["top"] == -32000
    assert activate_called == []
    assert all(m not in ("Page.bringToFront", "Target.activateTarget") for m, _ in sent_cdp_calls)


def test_minimized_mode_omits_offscreen_negative_coordinates() -> None:
    cmd = build_background_launch_cmd(
        "chrome.exe",
        9322,
        r"D:\profiles\dedicated",
        window_mode="minimized",
        window_position="-32000,-32000",
        window_size="1280,900",
        url="https://gemini.google.com/app",
        show_chrome=False,
    )
    assert "--no-startup-window" in cmd
    assert "--window-position=-32000,-32000" not in cmd
    assert "--disable-background-timer-throttling" in cmd


def test_show_browser_window_restores_minimized_and_rescues_offscreen(monkeypatch) -> None:
    from cli_anything.chrome.utils import cdp

    calls: list[tuple[str, dict]] = []
    state = {"bounds": {"left": -32000, "top": -32000, "width": 1280, "height": 900, "windowState": "minimized"}}

    class _FakeSess:
        def __init__(self, ws_url, timeout=5):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None, timeout=5):
            p = dict(params or {})
            calls.append((method, p))
            if method == "Browser.getWindowForTarget":
                return {"windowId": 42, "bounds": dict(state["bounds"])}
            if method == "Browser.setWindowBounds":
                state["bounds"].update(p.get("bounds") or {})
                return {}
            return {}

    monkeypatch.setattr(
        cdp,
        "list_targets",
        lambda port, include_internal=False, host="127.0.0.1": [
            {"id": "T_GEM", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1:9322/T_GEM"}
        ],
    )
    monkeypatch.setattr(cdp, "get_browser_ws_url", lambda port, host="127.0.0.1": "ws://127.0.0.1:9322/browser")
    monkeypatch.setattr(cdp, "PageSession", _FakeSess)

    res = cdp.show_browser_window(9322)
    assert res["target_id"] == "T_GEM"
    assert res["window_id"] == 42
    assert res["bounds"]["windowState"] == "normal"
    assert res["bounds"]["left"] == 80
    assert res["bounds"]["top"] == 60
    methods = [m for m, _ in calls]
    assert "Browser.setWindowBounds" in methods
    assert "Target.activateTarget" in methods


def test_hidden_mode_silent_launch_no_offscreen_and_sw_hide(monkeypatch) -> None:
    import os
    from cli_anything.chrome import chrome_cli

    cmd = build_background_launch_cmd(
        "chrome.exe",
        9322,
        r"D:\profiles\dedicated",
        window_mode="hidden",
        window_position="-32000,-32000",
        window_size="1280,900",
        url="https://gemini.google.com/app",
        show_chrome=False,
        extra_args=["--proxy-server=127.0.0.1:7897", "--proxy-bypass-list=localhost;127.0.0.1;fonts.gstatic.com"],
    )
    assert "--window-position=-32000,-32000" not in cmd
    assert "--no-startup-window" not in cmd
    assert "https://gemini.google.com/app" in cmd
    assert "--proxy-server=127.0.0.1:7897" in cmd
    assert "--proxy-bypass-list=localhost;127.0.0.1;fonts.gstatic.com" in cmd
    if os.name == "nt":
        assert "--headless=new" not in cmd
        assert "--disable-background-timer-throttling" in cmd

        captured = {}

        class _FakeProc:
            pid = 1234

        def _fake_popen(c, **kw):
            captured["cmd"] = c
            captured["kw"] = kw
            return _FakeProc()

        monkeypatch.setattr(chrome_cli.subprocess, "Popen", _fake_popen)
        chrome_cli._spawn_browser(cmd, no_activate=True, hide_window=True, breakaway_from_job=False)
        si = captured["kw"].get("startupinfo")
        assert si is not None
        assert si.wShowWindow == 0  # SW_HIDE


def test_detect_chrome_proxy_bypass_flags_behavior(monkeypatch) -> None:
    from cli_anything.chrome.chrome_cli import detect_chrome_proxy_bypass_flags

    monkeypatch.delenv("CHROME_PROXY_AUTO_BYPASS", raising=False)

    # Case 1: proxy fails fonts.gstatic.com & www.gstatic.com, succeeds fonts.googleapis.com; direct succeeds all
    def _probe_mixed(host, path, *, proxy_url=None, timeout=2.0):
        if proxy_url is None:
            return True
        return host == "fonts.googleapis.com"

    flags, hosts = detect_chrome_proxy_bypass_flags(
        proxy_info_fn=lambda: ("127.0.0.1:7897", "http://127.0.0.1:7897", "localhost;127.*;<local>"),
        probe_fn=_probe_mixed,
    )
    assert hosts == ["fonts.gstatic.com", "www.gstatic.com"]
    assert "--proxy-server=127.0.0.1:7897" in flags
    bypass_arg = [f for f in flags if f.startswith("--proxy-bypass-list=")][0]
    assert "localhost" in bypass_arg
    assert "127.0.0.1" in bypass_arg
    assert "<local>" in bypass_arg
    assert "fonts.gstatic.com" in bypass_arg
    assert "www.gstatic.com" in bypass_arg
    assert "fonts.googleapis.com" not in bypass_arg

    # Case 2: proxy works cleanly for all hosts -> emit zero flags
    flags_ok, hosts_ok = detect_chrome_proxy_bypass_flags(
        proxy_info_fn=lambda: ("127.0.0.1:7897", "http://127.0.0.1:7897", ""),
        probe_fn=lambda host, path, *, proxy_url=None, timeout=2.0: True,
    )
    assert flags_ok == [] and hosts_ok == []

    # Case 3: no active proxy -> emit zero flags
    flags_np, hosts_np = detect_chrome_proxy_bypass_flags(
        proxy_info_fn=lambda: (None, None, ""),
        probe_fn=lambda *a, **kw: False,
    )
    assert flags_np == [] and hosts_np == []

    # Case 4: both proxy and direct fail -> emit zero flags
    flags_both_fail, hosts_both_fail = detect_chrome_proxy_bypass_flags(
        proxy_info_fn=lambda: ("127.0.0.1:7897", "http://127.0.0.1:7897", ""),
        probe_fn=lambda *a, **kw: False,
    )
    assert flags_both_fail == [] and hosts_both_fail == []

    # Case 5: opt-out env var disables auto bypass
    monkeypatch.setenv("CHROME_PROXY_AUTO_BYPASS", "0")
    flags_off, hosts_off = detect_chrome_proxy_bypass_flags(
        proxy_info_fn=lambda: ("127.0.0.1:7897", "http://127.0.0.1:7897", ""),
        probe_fn=_probe_mixed,
    )
    assert flags_off == [] and hosts_off == []


def test_show_browser_window_rejects_headless_in_place(monkeypatch) -> None:
    import pytest
    from cli_anything.chrome.utils import cdp

    monkeypatch.setattr(cdp, "get_version", lambda port, host="127.0.0.1": {"User-Agent": "Mozilla/5.0 HeadlessChrome/158.0"})
    with pytest.raises(cdp.CDPError, match="headless mode"):
        cdp.show_browser_window(9322)
