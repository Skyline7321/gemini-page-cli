"""Unit tests: cross-platform state locking, CDP client, target resolution, CLI surface."""
import json
import os
import sys

import pytest
from click.testing import CliRunner

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))

from cli_anything.chrome.utils import state as state_mod
from cli_anything.chrome.utils import cdp as cdp_mod
from cli_anything.chrome import chrome_cli


# --------------------------------------------------------------- state

@pytest.fixture()
def state_file(tmp_path, monkeypatch):
    path = str(tmp_path / "state.json")
    monkeypatch.setenv("CHROME_CLI_STATE", path)
    monkeypatch.delenv("CHROME_CLI_PORT", raising=False)
    return path


def test_state_roundtrip(state_file):
    s = state_mod.default_state()
    s["port"] = 9333
    s["active_target"] = "ABC123"
    state_mod.save_state(s)
    loaded = state_mod.load_state()
    assert loaded["port"] == 9333
    assert loaded["active_target"] == "ABC123"


def test_state_missing_file_returns_defaults(state_file):
    loaded = state_mod.load_state()
    assert loaded["port"] == state_mod.default_port()
    assert loaded["pid"] is None
    assert not loaded["profile"].startswith("/data/chrome-cli")


def test_state_corrupt_file_returns_defaults(state_file):
    with open(state_file, "w", encoding="utf-8") as f:
        f.write("{not json")
    loaded = state_mod.load_state()
    assert loaded["pid"] is None


def test_state_double_save_stays_valid(state_file):
    s = state_mod.default_state()
    state_mod.save_state(s)
    s["port"] = 9444
    state_mod.save_state(s)
    with open(state_file, encoding="utf-8") as f:
        assert json.load(f)["port"] == 9444


# --------------------------------------------------------------- cdp client

class FakeWS:
    def __init__(self, incoming):
        self.incoming = list(incoming)
        self.sent = []

    def send(self, data):
        self.sent.append(json.loads(data))

    def recv(self):
        return json.dumps(self.incoming.pop(0))

    def settimeout(self, _):
        pass

    def close(self):
        pass


def make_session(monkeypatch, incoming):
    fake = FakeWS(incoming)
    monkeypatch.setattr(
        cdp_mod.websocket,
        "create_connection",
        lambda url, timeout=None, **kw: fake,
    )
    return cdp_mod.PageSession("ws://127.0.0.1:9322/devtools/page/1"), fake


def test_send_matches_response_by_id(monkeypatch):
    session, fake = make_session(monkeypatch, [
        {"method": "Page.loadEventFired", "params": {}},
        {"id": 1, "result": {"frameId": "F1"}},
    ])
    result = session.send("Page.navigate", {"url": "https://example.com"})
    assert result == {"frameId": "F1"}
    assert fake.sent[0]["method"] == "Page.navigate"


def test_send_surfaces_cdp_error(monkeypatch):
    session, _ = make_session(monkeypatch, [
        {"id": 1, "error": {"code": -32601, "message": "no such method"}},
    ])
    with pytest.raises(cdp_mod.CDPError):
        session.send("Nope.method")


def test_fetch_lite_blocks_images(monkeypatch):
    session, fake = make_session(monkeypatch, [
        {"method": "Fetch.requestPaused", "params": {"requestId": "r1", "resourceType": "Image"}},
        {"method": "Fetch.requestPaused", "params": {"requestId": "r2", "resourceType": "Document"}},
        {"id": 1, "result": {"ok": True}},
    ])
    session.fetch_block_types = {"Image", "Media", "Font"}
    session.send("Page.navigate", {"url": "https://example.com"})
    methods = [(m["method"], m["params"].get("requestId")) for m in fake.sent]
    assert ("Fetch.failRequest", "r1") in methods
    assert ("Fetch.continueRequest", "r2") in methods


# --------------------------------------------------------------- target resolution

SAMPLE_TARGETS = [
    {"id": "DEV1", "type": "page", "url": "devtools://devtools/bundled/inspector.html", "webSocketDebuggerUrl": "ws://1"},
    {"id": "NO_WS", "type": "page", "url": "https://detached.example", "webSocketDebuggerUrl": ""},
    {"id": "CHROME1", "type": "page", "url": "chrome://settings/", "webSocketDebuggerUrl": "ws://2"},
    {"id": "GEM1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://3"},
]


def test_list_targets_filters_internal_and_unattachable(monkeypatch):
    monkeypatch.setattr(cdp_mod, "_http", lambda port, path, **kw: SAMPLE_TARGETS)
    pages = cdp_mod.list_targets(9322)
    assert [p["id"] for p in pages] == ["CHROME1", "GEM1"]
    all_pages = cdp_mod.list_targets(9322, include_internal=True)
    assert len(all_pages) == 4


def test_find_target_prefers_regular_over_chrome_internal(monkeypatch):
    monkeypatch.setattr(cdp_mod, "_http", lambda port, path, **kw: SAMPLE_TARGETS)
    chosen, fell_back = cdp_mod.find_target(9322, preferred_id="STALE", allow_fallback=True)
    assert chosen["id"] == "GEM1"
    assert fell_back is True


def test_find_target_strict_no_fallback(monkeypatch):
    monkeypatch.setattr(cdp_mod, "_http", lambda port, path, **kw: SAMPLE_TARGETS)
    with pytest.raises(cdp_mod.CDPError):
        cdp_mod.find_target(9322, preferred_id="STALE", allow_fallback=False)
    with pytest.raises(cdp_mod.CDPError):
        cdp_mod.find_target(9322, target_id="MISSING")
    with pytest.raises(cdp_mod.CDPError):
        cdp_mod.find_target(9322, url_contains="nonexistent.invalid")


def test_find_target_url_match(monkeypatch):
    monkeypatch.setattr(cdp_mod, "_http", lambda port, path, **kw: SAMPLE_TARGETS)
    chosen, fell_back = cdp_mod.find_target(9322, url_contains="gemini.google.com")
    assert chosen["id"] == "GEM1"
    assert fell_back is False


# --------------------------------------------------------------- launch & CLI surface

def test_build_launch_cmd_headed_vs_headless():
    headed = chrome_cli.build_launch_cmd("chrome.exe", 9322, r"D:\profile", headless=False, url="https://gemini.google.com")
    assert "--headless=new" not in headed
    assert "--remote-debugging-port=9322" in headed
    assert "--user-data-dir=D:\\profile" in headed
    assert headed[-1] == "https://gemini.google.com"

    headless = chrome_cli.build_launch_cmd("chrome.exe", 9323, r"D:\profile", headless=True)
    assert "--headless=new" in headless
    if os.name == "nt":
        assert "--no-sandbox" not in headless


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(chrome_cli.cli, ["--help"])
    assert result.exit_code == 0
    for word in ("browser", "tab", "goto", "screenshot", "--port", "--url-match"):
        assert word in result.output


def test_status_json_when_not_running(state_file):
    s = state_mod.default_state()
    s["port"] = 9  # nothing listens there
    state_mod.save_state(s)
    runner = CliRunner()
    result = runner.invoke(chrome_cli.cli, ["--json", "browser", "status"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["running"] is False
