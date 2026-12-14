"""Comprehensive offline verification suite for Block 6 P1 read-only commands (C11-C17).

Covers every acceptance criterion in block6-cli-spec.md Sections 2.5-2.12, 6.2 (C11-C17),
and block6-p1-spec.md using fake CDP/PageSession, fake & local loopback HTTP gateways,
and strict assertions that ZERO clicks, typing, scrolling, navigation, new tabs,
single-flight lock acquisitions, local workspace reads, or git invocations occur.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from click.testing import CliRunner
import pytest

from cli_anything.chrome.utils.cdp import CDPError
from page_cli import __version__
from page_cli.adapter_gemini import (
    EXPECTED_ACCOUNT,
    FORBIDDEN_ACCOUNT_MARKERS,
    PROTECTED_CONVERSATION_IDS,
)
from page_cli.cli import cli
import page_cli.cli as cli_mod
from page_cli.gateway_client import GatewayHTTPResponse
from page_cli.single_flight import SingleFlightGuard
from page_cli.state_store import write_last_task


PROTECTED_ID = "protconv00000001"
PROTECTED_URL = f"https://gemini.google.com/app/{PROTECTED_ID}"

EXPECTED_DOCTOR_IDS = [
    "config.parse",
    "config.lock_dir",
    "paths.home",
    "chrome.reachable",
    "chrome.targets",
    "page.url",
    "page.ready",
    "selectors.prompt",
    "selectors.send",
    "selectors.stop",
    "selectors.mode",
    "account.marker",
    "account.wrong",
    "guards.captcha",
    "guards.quota",
    "guards.dialog",
    "cdp.runtime",
    "cdp.network",
    "dom.probe",
    "gateway.audit_log",
    "gateway.health",
    "gateway.catalog",
    "lock.state",
    "clipboard",
    "encoding",
    "protected",
    "quota.readability",
    "model.badge",
    "attach.limits",
    "perms.persistence",
    "entry.state",
    "pair.status",
    "logs.redaction",
    "account.guard",
]

FORBIDDEN_WRITE_CDP_METHODS = {
    "Input.insertText",
    "Input.dispatchKeyEvent",
    "Input.dispatchMouseEvent",
    "Page.navigate",
    "Page.reload",
}


class FakeReadonlyPageSession:
    """Fake CDP PageSession that records all commands/evals and forbids write/nav actions."""

    def __init__(
        self,
        ws_url: str = "ws://127.0.0.1:9322/devtools/page/TAB_APP",
        *,
        url: str = "https://gemini.google.com/app",
        title: str = "Google Gemini",
        ready: str = "complete",
        account_ok: bool = True,
        wrong_account: bool = False,
        prompt_present: bool = True,
        composer_empty: bool = True,
        task_button: bool = True,
        chat_button: bool = True,
        task_pressed: Optional[str] = "true",
        chat_pressed: Optional[str] = "false",
        send_button: bool = False,
        stop_button: bool = False,
        mic_button: bool = True,
        model_button: bool = True,
        model_aria: Optional[str] = "打开模式选择器，当前模式为“Neon”",
        model_text: Optional[str] = "Neon",
        answers: int = 0,
        captcha: bool = False,
        quota: bool = False,
        confirm_dialog: bool = False,
        sidebar_container_found: bool = True,
        sidebar_items: Optional[List[Dict[str, Any]]] = None,
        fail_runtime_enable: bool = False,
        fail_network_enable: bool = False,
    ) -> None:
        self.ws_url = ws_url
        self.url = url
        self.title = title
        self.ready = ready
        self.account_ok = account_ok
        self.wrong_account = wrong_account
        self.prompt_present = prompt_present
        self.composer_empty = composer_empty
        self.task_button = task_button
        self.chat_button = chat_button
        self.task_pressed = task_pressed
        self.chat_pressed = chat_pressed
        self.send_button = send_button
        self.stop_button = stop_button
        self.mic_button = mic_button
        self.model_button = model_button
        self.model_aria = model_aria
        self.model_text = model_text
        self.answers = answers
        self.captcha = captcha
        self.quota = quota
        self.confirm_dialog = confirm_dialog
        self.sidebar_container_found = sidebar_container_found
        self.sidebar_items = list(sidebar_items) if sidebar_items is not None else []
        self.fail_runtime_enable = fail_runtime_enable
        self.fail_network_enable = fail_network_enable

        self.commands: List[Tuple[str, Dict[str, Any]]] = []
        self.evals: List[str] = []
        self.secondary_dom_probe_called: bool = False
        self.sidebar_probe_called: bool = False

    def __enter__(self) -> "FakeReadonlyPageSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False

    def close(self) -> None:
        pass

    def send(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        self.commands.append((method, dict(params or {})))
        if method in FORBIDDEN_WRITE_CDP_METHODS:
            raise AssertionError(f"forbidden write/nav CDP command in read-only command: {method}")
        if method == "Runtime.enable" and self.fail_runtime_enable:
            raise CDPError("Runtime.enable failed")
        if method == "Network.enable" and self.fail_network_enable:
            raise CDPError("Network.enable failed")
        return {}

    def evaluate(self, expression: str, await_promise: bool = False) -> Any:
        self.evals.append(expression)
        assert ".click(" not in expression, f"read-only eval must never click: {expression}"
        assert ".focus(" not in expression, f"read-only eval must never focus: {expression}"
        assert "scrollIntoView" not in expression and "scrollTo" not in expression and "scrollBy" not in expression, (
            f"read-only eval must never scroll: {expression}"
        )
        assert "location.href =" not in expression and "location.assign" not in expression, (
            f"read-only eval must never navigate: {expression}"
        )

        # 1. Account gate probe
        if "account_ok:" in expression and "wrong_account:" in expression and "composer_empty:" not in expression:
            return {
                "url": self.url,
                "title": self.title,
                "ready": self.ready,
                "account_ok": self.account_ok,
                "wrong_account": self.wrong_account,
            }

        # 2. Full read-only page probe
        if "composer_empty:" in expression and "model_aria:" in expression:
            self.secondary_dom_probe_called = True
            return {
                "url": self.url,
                "title": self.title,
                "ready": self.ready,
                "prompt": self.prompt_present,
                "composer_empty": self.composer_empty,
                "task_button": self.task_button,
                "chat_button": self.chat_button,
                "task_pressed": self.task_pressed,
                "chat_pressed": self.chat_pressed,
                "send_button": self.send_button,
                "stop_button": self.stop_button,
                "mic_button": self.mic_button,
                "model_button": self.model_button,
                "model_aria": self.model_aria,
                "model_text": self.model_text,
                "answers": self.answers,
                "captcha": self.captcha,
                "quota": self.quota,
                "confirm_dialog": self.confirm_dialog,
            }

        # 3. Zero-reflow dom.probe
        if "text_content_len:" in expression and "panel_busy:" in expression:
            self.secondary_dom_probe_called = True
            return {
                "url": self.url,
                "answers_count": self.answers,
                "panel_present": self.answers > 0,
                "panel_busy": "false" if self.answers > 0 else None,
                "text_content_len": 42 if self.answers > 0 else 0,
            }

        # 4. Sidebar list probe
        if "container_found:" in expression:
            self.sidebar_probe_called = True
            return {
                "container_found": self.sidebar_container_found,
                "items": list(self.sidebar_items),
            }

        raise AssertionError(f"unexpected evaluate expression: {expression[:120]}")

    def assert_strictly_readonly(self) -> None:
        methods = [m for m, _ in self.commands]
        for forbidden in FORBIDDEN_WRITE_CDP_METHODS:
            assert forbidden not in methods, f"unexpected CDP method {forbidden}"


def _make_target(tid: str, url: str, title: str = "Google Gemini") -> Dict[str, Any]:
    return {
        "id": tid,
        "type": "page",
        "url": url,
        "title": title,
        "webSocketDebuggerUrl": f"ws://127.0.0.1:9322/devtools/page/{tid}",
    }


def _gw_unavailable(err: str = "connection refused") -> GatewayHTTPResponse:
    return GatewayHTTPResponse(ok=False, status_code=None, payload=None, error=err, network_error=True)


def _forbid_lock_acquire(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*args, **kwargs):
        raise AssertionError("read-only command MUST NOT acquire SingleFlightGuard lock")

    monkeypatch.setattr(SingleFlightGuard, "acquire", _boom)


def _forbid_new_target(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*args, **kwargs):
        raise AssertionError("read-only command MUST NOT open a new Chrome tab")

    monkeypatch.setattr(cli_mod, "new_target", _boom)


# ===========================================================================
# C11: status
# ===========================================================================

def test_c11_status_no_chrome_json_exit_3_no_traceback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: (_ for _ in ()).throw(CDPError("refused")))
    monkeypatch.setattr(cli_mod, "fetch_health", lambda url, timeout=2.0: _gw_unavailable())
    monkeypatch.setattr(cli_mod, "fetch_catalog", lambda base_url=None, timeout=3.0: _gw_unavailable())

    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    runner = CliRunner()
    res = runner.invoke(cli, ["status", "--json"], env=env)
    assert res.exit_code == 3
    assert "Traceback" not in res.output
    data = json.loads(res.stdout.strip())
    assert data["schema"] == "page-cli/status/v1"
    assert data["ok"] is False
    assert data["state"] == "adapter_broken"
    assert data["chrome"]["reachable"] is False
    assert data["chrome"]["targets"] == 0
    assert data["lock"]["state"] == "idle"
    assert data["gateway"]["health"] == "unavailable"
    assert data["gateway"]["catalog"] == "unavailable"

    # Real subprocess check with an unreachable port (verifies exit code 3 & zero traceback)
    pkg_root = Path(__file__).resolve().parents[1]
    chrome_root = pkg_root.parent / "cli-anything-chrome"
    sub_env = os.environ.copy()
    sub_env["PYTHONPATH"] = os.pathsep.join([str(pkg_root), str(chrome_root)])
    sub_env["PAGE_CLI_HOME"] = str(tmp_path / "home_sub")
    sub_env["PAGE_CLI_GATEWAY_HEALTH_URL"] = ""
    sub_env["PAGE_CLI_GATEWAY_BASE_URL"] = "http://127.0.0.1:1"
    proc = subprocess.run(
        [sys.executable, "-m", "page_cli.cli", "--cdp-port", "1", "status", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=sub_env,
        timeout=15,
    )
    assert proc.returncode == 3
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr
    sub_obj = json.loads(proc.stdout.strip())
    assert sub_obj["schema"] == "page-cli/status/v1"
    assert sub_obj["ok"] is False
    assert sub_obj["chrome"]["reachable"] is False


def test_c11_status_ready_fields_lock_pid_liveness_and_no_write_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)

    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    # Write a stale dead-PID lock state + last_task.json
    (home / "single_flight_state.json").write_text(
        json.dumps(
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": True,
                "task_id": "task-stale-1",
                "target_id": "TAB_APP",
                "reason": None,
                "pid": 99999991,
                "updated_at": 1700000000,
            }
        ),
        encoding="utf-8",
    )
    write_last_task(
        str(home),
        task_id="task-prev-1",
        state="done",
        target_id="TAB_APP",
        conversation_url="https://gemini.google.com/app/abcdef123456",
        mode="task",
        profile="default",
        telemetry_kind="none",
    )

    session = FakeReadonlyPageSession(
        url="https://gemini.google.com/app",
        model_aria="打开模式选择器，当前模式为“Neon”",
        task_pressed="true",
        chat_pressed="false",
        answers=0,
    )
    targets = [_make_target("TAB_APP", "https://gemini.google.com/app")]
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: list(targets))
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: session)
    monkeypatch.setattr(
        cli_mod,
        "fetch_health",
        lambda url, timeout=2.0: GatewayHTTPResponse(ok=True, status_code=200, payload={"ok": True}),
    )
    monkeypatch.setattr(
        cli_mod,
        "fetch_catalog",
        lambda base_url=None, timeout=3.0: GatewayHTTPResponse(
            ok=True, status_code=200, payload={"tools": [{"name": "gateway_ping"}]}
        ),
    )

    runner = CliRunner()
    res = runner.invoke(cli, ["status", "--json"], env={"PAGE_CLI_HOME": str(home)})
    # Spec 2.6: in_flight / queue_held / stale do NOT flip exit code when page is ready
    assert res.exit_code == 0
    data = json.loads(res.stdout.strip())
    assert data["schema"] == "page-cli/status/v1"
    assert data["state"] == "ready"
    assert data["ok"] is True
    assert data["version"] == __version__
    assert data["chrome"] == {"cdp_port": 9322, "reachable": True, "targets": 1}
    assert data["page"]["target_id"] == "TAB_APP"
    assert data["page"]["ready"] == "complete"
    assert data["page"]["protected_conversation"] is False
    assert data["selected_target"] == {
        "target_id": "TAB_APP",
        "url": "https://gemini.google.com/app",
        "would_open_new_tab": False,
    }
    assert data["account"] == {
        "configured": False,
        "marker_found": True,
        "wrong_marker_found": False,
    }
    assert data["mode"] == {"current": "task", "task_button": True, "chat_button": True}
    assert data["model_label"] == "Neon"
    assert data["guards"] == {"captcha": False, "quota": False, "confirm_dialog": False}
    assert data["lock"]["state"] == "stale"
    assert data["lock"]["in_flight"] is True
    assert data["lock"]["pid_alive"] == "dead"
    assert data["lock"]["task_id"] == "task-stale-1"
    assert data["last_task"]["task_id"] == "task-prev-1"
    assert data["gateway"] == {"telemetry_mode": "auto", "health": "available", "catalog": "available"}
    session.assert_strictly_readonly()


def test_c11_status_selected_target_and_protected_account_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)
    monkeypatch.setattr(cli_mod, "fetch_health", lambda url, timeout=2.0: _gw_unavailable())
    monkeypatch.setattr(cli_mod, "fetch_catalog", lambda base_url=None, timeout=3.0: _gw_unavailable())
    env = {
        "PAGE_CLI_HOME": str(tmp_path / "home"),
        "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
    }
    runner = CliRunner()

    # 1. Only a non-protected conversation tab (no `/app`) -> selected_target.would_open_new_tab=True
    conv_session = FakeReadonlyPageSession(url="https://gemini.google.com/app/conv999888", answers=2)
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [_make_target("TAB_CONV", "https://gemini.google.com/app/conv999888")],
    )
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: conv_session)
    r1 = runner.invoke(cli, ["status", "--json"], env=env)
    assert r1.exit_code == 0
    d1 = json.loads(r1.stdout.strip())
    assert d1["page"]["target_id"] == "TAB_CONV"
    assert d1["selected_target"] == {"target_id": None, "url": None, "would_open_new_tab": True}
    assert d1["conversation"] == {"id": "conv999888", "answers": 2}

    # 2. Only protected conversation tab -> NEVER opens WebSocket to it
    opened_ws: List[str] = []
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_PROT", PROTECTED_URL)])
    monkeypatch.setattr(
        cli_mod,
        "PageSession",
        lambda ws_url, timeout=30: opened_ws.append(ws_url) or conv_session,
    )
    r2 = runner.invoke(cli, ["status", "--json"], env=env)
    assert r2.exit_code == 3
    d2 = json.loads(r2.stdout.strip())
    assert opened_ws == []
    assert d2["page"]["protected_conversation"] is True
    assert d2["selected_target"] == {"target_id": None, "url": None, "would_open_new_tab": True}

    # 3. Wrong account -> state=wrong_account, stops immediately after account gate
    wrong_session = FakeReadonlyPageSession(account_ok=False, wrong_account=True)
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_APP", "https://gemini.google.com/app")])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: wrong_session)
    r3 = runner.invoke(cli, ["status", "--json"], env=env)
    assert r3.exit_code == 3
    d3 = json.loads(r3.stdout.strip())
    assert d3["state"] == "wrong_account"
    assert d3["ok"] is False
    assert d3["account"]["wrong_marker_found"] is True
    assert wrong_session.secondary_dom_probe_called is False


# ===========================================================================
# C12: doctor
# ===========================================================================

def test_c12_doctor_statuses_warn_only_exit_0_and_fail_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)
    home = tmp_path / "home"
    env = {"PAGE_CLI_HOME": str(home)}

    # Healthy idle /app page: send button hidden (composer empty + mic slot -> warn), catalog unavailable -> warn
    session = FakeReadonlyPageSession(
        url="https://gemini.google.com/app",
        send_button=False,
        composer_empty=True,
        mic_button=True,
        confirm_dialog=True,  # warn only, never clicked
    )
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_APP", "https://gemini.google.com/app")])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: session)
    monkeypatch.setattr(cli_mod, "fetch_health", lambda url, timeout=2.0: _gw_unavailable())
    monkeypatch.setattr(cli_mod, "fetch_catalog", lambda base_url=None, timeout=3.0: _gw_unavailable())

    runner = CliRunner()
    res = runner.invoke(cli, ["doctor", "--json"], env=env)
    assert res.exit_code == 0
    data = json.loads(res.stdout.strip())
    assert data["schema"] == "page-cli/doctor/v1"
    assert data["ok"] is True
    assert data["summary"]["fail"] == 0
    assert data["summary"]["warn"] >= 1
    assert [c["id"] for c in data["checks"]] == EXPECTED_DOCTOR_IDS
    by_id = {c["id"]: c for c in data["checks"]}
    for c in data["checks"]:
        assert c["status"] in ("pass", "warn", "fail", "skip")
    assert by_id["selectors.send"]["status"] == "warn"
    assert by_id["guards.dialog"]["status"] == "warn"
    assert by_id["gateway.catalog"]["status"] == "warn"
    assert by_id["gateway.audit_log"]["status"] == "skip"
    session.assert_strictly_readonly()

    # Now make prompt selector missing -> fail > 0 -> exit 3
    broken_session = FakeReadonlyPageSession(prompt_present=False, send_button=False, mic_button=False)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: broken_session)
    res_fail = runner.invoke(cli, ["doctor", "--json"], env=env)
    assert res_fail.exit_code == 3
    df = json.loads(res_fail.stdout.strip())
    assert df["ok"] is False
    assert df["summary"]["fail"] >= 2
    by_id_f = {c["id"]: c for c in df["checks"]}
    assert by_id_f["selectors.prompt"]["status"] == "fail"
    assert by_id_f["selectors.send"]["status"] == "fail"
    broken_session.assert_strictly_readonly()


def test_c12_doctor_bad_config_64_wrong_account_stops_and_protected_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)
    runner = CliRunner()

    # 1. Bad config JSON -> exit 64 immediately (no checks run)
    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text("{not valid json", encoding="utf-8")
    r_bad = runner.invoke(cli, ["--config", str(bad_cfg), "doctor", "--json"])
    assert r_bad.exit_code == 64
    d_bad = json.loads(r_bad.stdout.strip())
    assert d_bad["classification"] == "config_error"

    # 2. Invalid --timeout -> exit 64
    r_to = runner.invoke(cli, ["doctor", "--timeout", "0", "--json"], env={"PAGE_CLI_HOME": str(tmp_path / "h1")})
    assert r_to.exit_code == 64

    # 2b. Same cdp_port with conflicting lock_dir across profiles -> doctor config.lock_dir=fail, exit 3
    conflict_cfg = tmp_path / "conflict.json"
    conflict_cfg.write_text(
        json.dumps(
            {
                "default_profile": "default",
                "profiles": {
                    "default": {"chrome": {"cdp_port": 9322}, "paths": {"lock_dir": str(tmp_path / "lock_a")}},
                    "other": {"chrome": {"cdp_port": 9322}, "paths": {"lock_dir": str(tmp_path / "lock_b")}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_APP", "https://gemini.google.com/app")])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: FakeReadonlyPageSession())
    monkeypatch.setattr(cli_mod, "fetch_health", lambda url, timeout=2.0: _gw_unavailable())
    monkeypatch.setattr(cli_mod, "fetch_catalog", lambda base_url=None, timeout=3.0: _gw_unavailable())
    r_conf = runner.invoke(cli, ["--config", str(conflict_cfg), "doctor", "--json"])
    assert r_conf.exit_code == 3
    d_conf = json.loads(r_conf.stdout.strip())
    assert {c["id"]: c["status"] for c in d_conf["checks"]}["config.lock_dir"] == "fail"

    # 3. Protected tab open alongside nothing else -> reported in detail, NEVER opened
    opened_ws: List[str] = []
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_PROT", PROTECTED_URL)])
    monkeypatch.setattr(
        cli_mod,
        "PageSession",
        lambda ws_url, timeout=30: opened_ws.append(ws_url) or FakeReadonlyPageSession(),
    )
    monkeypatch.setattr(cli_mod, "fetch_health", lambda url, timeout=2.0: _gw_unavailable())
    monkeypatch.setattr(cli_mod, "fetch_catalog", lambda base_url=None, timeout=3.0: _gw_unavailable())

    r_prot = runner.invoke(
        cli,
        ["doctor", "--json"],
        env={
            "PAGE_CLI_HOME": str(tmp_path / "h2"),
            "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
        },
    )
    assert r_prot.exit_code == 0  # chrome.targets is warn, page checks skipped, no fail
    assert opened_ws == []
    d_prot = json.loads(r_prot.stdout.strip())
    by_id_p = {c["id"]: c for c in d_prot["checks"]}
    assert by_id_p["chrome.targets"]["status"] == "warn"
    assert "protected" in by_id_p["chrome.targets"]["detail"].lower()
    assert "TAB_PROT" in by_id_p["protected"]["detail"]

    # 4. Forbidden account -> account.wrong=fail, skips remaining page probes, zero secondary DOM reads
    s_wrong = FakeReadonlyPageSession(account_ok=False, wrong_account=True)
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_APP", "https://gemini.google.com/app")])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: s_wrong)
    r_wrong = runner.invoke(cli, ["doctor", "--json"], env={"PAGE_CLI_HOME": str(tmp_path / "h3")})
    assert r_wrong.exit_code == 3
    d_wrong = json.loads(r_wrong.stdout.strip())
    by_id_3 = {c["id"]: c for c in d_wrong["checks"]}
    assert by_id_3["account.marker"]["status"] == "fail"
    assert by_id_3["account.wrong"]["status"] == "fail"
    assert by_id_3["selectors.prompt"]["status"] == "skip"
    assert by_id_3["dom.probe"]["status"] == "skip"
    assert s_wrong.secondary_dom_probe_called is False


# ===========================================================================
# C13: queue (read-only view)
# ===========================================================================

def test_c13_queue_four_states_dead_pid_stale_corrupted_and_no_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    lock_dir = tmp_path / "lock"
    lock_dir.mkdir(parents=True, exist_ok=True)
    env = {"PAGE_CLI_HOME": str(lock_dir)}
    runner = CliRunner()

    # 1. idle (before any lock state file exists)
    _forbid_lock_acquire(monkeypatch)
    r_idle = runner.invoke(cli, ["queue", "--json"], env=env)
    assert r_idle.exit_code == 0
    d_idle = json.loads(r_idle.stdout.strip())
    assert d_idle["schema"] == "page-cli/queue/v1"
    assert d_idle["state"] == "idle"
    assert d_idle["in_flight"] is False
    assert d_idle["queue_held"] is False
    assert d_idle["recoverable"] is False

    # 2. in_flight while another live SingleFlightGuard holds the real OS lock!
    # Temporarily restore acquire ONLY to set up the real OS lock holder, then forbid it again.
    monkeypatch.undo()
    holder = SingleFlightGuard(str(lock_dir))
    holder.acquire("task-live-1", target_id="TAB_1")
    try:
        _forbid_lock_acquire(monkeypatch)
        r_inf = runner.invoke(cli, ["queue", "--json"], env=env)
        assert r_inf.exit_code == 0
        d_inf = json.loads(r_inf.stdout.strip())
        assert d_inf["state"] == "in_flight"
        assert d_inf["in_flight"] is True
        assert d_inf["pid_alive"] == "alive"
        assert d_inf["lock_held"] is True
        assert d_inf["task_id"] == "task-live-1"
    finally:
        holder.release(release_queue=True)

    state_file = lock_dir / "single_flight_state.json"

    # 3. held
    state_file.write_text(
        json.dumps(
            {
                "in_flight": False,
                "queue_held": True,
                "submitted": True,
                "task_id": "task-held-1",
                "target_id": "TAB_2",
                "reason": "turn_timeout",
                "pid": 99999992,
                "updated_at": 1700000100,
            }
        ),
        encoding="utf-8",
    )
    r_held = runner.invoke(cli, ["queue", "--json"], env=env)
    assert r_held.exit_code == 0
    d_held = json.loads(r_held.stdout.strip())
    assert d_held["state"] == "held"
    assert d_held["queue_held"] is True
    assert d_held["reason"] == "turn_timeout"
    assert d_held["recoverable"] is False

    # 4a. stale (PID dead, submitted=True -> recoverable=False)
    state_file.write_text(
        json.dumps(
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": True,
                "task_id": "task-stale-sub",
                "target_id": "TAB_3",
                "reason": None,
                "pid": 99999993,
                "updated_at": 1700000200,
            }
        ),
        encoding="utf-8",
    )
    r_st1 = runner.invoke(cli, ["queue", "--json"], env=env)
    assert r_st1.exit_code == 0
    d_st1 = json.loads(r_st1.stdout.strip())
    assert d_st1["state"] == "stale"
    assert d_st1["pid_alive"] == "dead"
    assert d_st1["submitted"] is True
    assert d_st1["recoverable"] is False

    # 4b. stale (PID dead, submitted=False -> recoverable=True)
    state_file.write_text(
        json.dumps(
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": False,
                "task_id": "task-stale-pre",
                "target_id": "TAB_3",
                "reason": None,
                "pid": 99999994,
                "updated_at": 1700000201,
            }
        ),
        encoding="utf-8",
    )
    r_st2 = runner.invoke(cli, ["queue", "--json"], env=env)
    assert r_st2.exit_code == 0
    d_st2 = json.loads(r_st2.stdout.strip())
    assert d_st2["state"] == "stale"
    assert d_st2["pid_alive"] == "dead"
    assert d_st2["submitted"] is False
    assert d_st2["recoverable"] is True

    # 5. Corrupted state file -> exit 3
    state_file.write_text("[1, 2, 3]", encoding="utf-8")
    r_bad = runner.invoke(cli, ["queue", "--json"], env=env)
    assert r_bad.exit_code == 3
    d_bad = json.loads(r_bad.stdout.strip())
    assert d_bad["state"] == "error"


# ===========================================================================
# C14: list
# ===========================================================================

def test_c14_list_visible_items_excludes_protected_and_truncates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)
    env = {
        "PAGE_CLI_HOME": str(tmp_path / "home"),
        "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
    }
    runner = CliRunner()

    session = FakeReadonlyPageSession(
        url="https://gemini.google.com/app/conv_a11111",
        sidebar_container_found=True,
        sidebar_items=[
            {"href": "/app/conv_a11111", "title": "First Visible", "active": True},
            {"href": f"/app/{PROTECTED_ID}", "title": "Protected Secret", "active": False},
            {"href": "/app/conv_b22222", "title": "Second Visible", "active": False},
            {"href": "/app/conv_c33333", "title": "Third Visible", "active": False},
        ],
    )
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [_make_target("TAB_CONV", "https://gemini.google.com/app/conv_a11111")],
    )
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: session)

    res = runner.invoke(cli, ["list", "--limit", "2", "--json"], env=env)
    assert res.exit_code == 0
    data = json.loads(res.stdout.strip())
    assert data["schema"] == "page-cli/list/v1"
    assert data["state"] == "ok"
    assert data["target_id"] == "TAB_CONV"
    assert data["visible_only"] is True
    assert data["excluded_protected"] == 1
    assert data["truncated"] is True
    assert len(data["conversations"]) == 2
    assert data["conversations"][0] == {
        "conversation_id": "conv_a11111",
        "title": "First Visible",
        "url": "https://gemini.google.com/app/conv_a11111",
        "active": True,
        "kind": "unknown",
        "protected": False,
    }
    assert data["conversations"][1]["conversation_id"] == "conv_b22222"
    assert all(c["conversation_id"] != PROTECTED_ID for c in data["conversations"])
    session.assert_strictly_readonly()

    # Invalid --limit -> exit 64
    assert runner.invoke(cli, ["list", "--limit", "0", "--json"], env=env).exit_code == 64
    assert runner.invoke(cli, ["list", "--limit", "101", "--json"], env=env).exit_code == 64


def test_c14_list_empty_exit_0_missing_selector_and_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    _forbid_new_target(monkeypatch)
    env = {
        "PAGE_CLI_HOME": str(tmp_path / "home"),
        "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
    }
    runner = CliRunner()

    # 1. Empty list with valid sidebar container -> exit 0
    empty_session = FakeReadonlyPageSession(sidebar_container_found=True, sidebar_items=[])
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_APP", "https://gemini.google.com/app")])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: empty_session)
    r_empty = runner.invoke(cli, ["list", "--json"], env=env)
    assert r_empty.exit_code == 0
    d_empty = json.loads(r_empty.stdout.strip())
    assert d_empty["state"] == "ok"
    assert d_empty["conversations"] == []
    assert d_empty["excluded_protected"] == 0
    assert d_empty["truncated"] is False

    # 2. Missing sidebar container selector -> exit 3 adapter_broken
    broken_session = FakeReadonlyPageSession(sidebar_container_found=False)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: broken_session)
    r_broken = runner.invoke(cli, ["list", "--json"], env=env)
    assert r_broken.exit_code == 3
    d_broken = json.loads(r_broken.stdout.strip())
    assert d_broken["state"] == "error"
    assert d_broken["classification"] == "adapter_broken"
    assert "conversations" not in d_broken

    # 3. Wrong account -> exit 3 account_guard, sidebar NEVER probed
    wrong_session = FakeReadonlyPageSession(account_ok=False, wrong_account=True)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: wrong_session)
    r_wrong = runner.invoke(cli, ["list", "--json"], env=env)
    assert r_wrong.exit_code == 3
    d_wrong = json.loads(r_wrong.stdout.strip())
    assert d_wrong["classification"] == "account_guard"
    assert wrong_session.sidebar_probe_called is False

    # 4. Explicit --target-id pointing at protected conversation -> exit 3 protected_conversation, NEVER opens WS
    opened_ws: List[str] = []
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_make_target("TAB_PROT", PROTECTED_URL)])
    monkeypatch.setattr(
        cli_mod,
        "PageSession",
        lambda ws_url, timeout=30: opened_ws.append(ws_url) or empty_session,
    )
    r_prot = runner.invoke(cli, ["list", "--target-id", "TAB_PROT", "--json"], env=env)
    assert r_prot.exit_code == 3
    d_prot = json.loads(r_prot.stdout.strip())
    assert d_prot["classification"] == "protected_conversation"
    assert opened_ws == []


# ===========================================================================
# Local loopback fake 7a gateway HTTP server fixture (for C15, C16, C17)
# ===========================================================================

class _FakeGatewayServer:
    def __init__(self) -> None:
        self.requests_seen: List[str] = []
        self.routes: Dict[str, Tuple[int, Dict[str, Any]]] = {}
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parent.requests_seen.append(self.path)
                base_path = self.path.split("?", 1)[0]
                status, body = parent.routes.get(
                    self.path,
                    parent.routes.get(base_path, (404, {"error": "not_found"})),
                )
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


# ===========================================================================
# C15: tools
# ===========================================================================

def test_c15_tools_catalog_missing_annotations_filter_and_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    monkeypatch.setattr(
        cli_mod,
        "PageSession",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("tools must never open CDP PageSession")),
    )
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("tools must never call CDP list_targets")),
    )

    gw = _FakeGatewayServer()
    try:
        gw.routes["/v1/catalog"] = (
            200,
            {
                "gateway": {"kind": "native", "health": "available", "version": "0.1.0"},
                "connector": {"last_sync_at": None, "permission_source": "gateway"},
                "tools": [
                    {
                        "name": "gateway_ping",
                        "title": "Gateway Health Ping",
                        "read_only": True,
                        "destructive": False,
                        "confirmation": "always",
                        "source": "gateway",
                    },
                    {
                        # Missing annotations MUST be treated as destructive + confirmation="always"
                        "name": "mystery_tool",
                    },
                ],
            },
        )
        env = {"PAGE_CLI_HOME": str(tmp_path / "home"), "PAGE_CLI_GATEWAY_BASE_URL": gw.base_url}
        runner = CliRunner()

        res = runner.invoke(cli, ["tools", "--json"], env=env)
        assert res.exit_code == 0
        data = json.loads(res.stdout.strip())
        assert data["schema"] == "page-cli/tools/v1"
        assert data["state"] == "ok"
        assert data["gateway"] == {"kind": "native", "health": "available"}
        assert len(data["tools"]) == 2
        assert data["tools"][0]["name"] == "gateway_ping"
        assert data["tools"][0]["read_only"] is True
        assert data["tools"][0]["destructive"] is False
        assert data["tools"][1] == {
            "name": "mystery_tool",
            "title": "mystery_tool",
            "read_only": False,
            "destructive": True,
            "confirmation": "always",
            "source": "gateway",
        }
        assert all(not p.startswith("/mcp") for p in gw.requests_seen)

        # Filter by NAME
        r_one = runner.invoke(cli, ["tools", "gateway_ping", "--json"], env=env)
        assert r_one.exit_code == 0
        d_one = json.loads(r_one.stdout.strip())
        assert [t["name"] for t in d_one["tools"]] == ["gateway_ping"]

        # GemBridge-like 404 on /v1/catalog -> state="unavailable", exit 3, empty tools (never fabricated)
        gw.routes.pop("/v1/catalog")
        r_404 = runner.invoke(cli, ["tools", "--json"], env=env)
        assert r_404.exit_code == 3
        d_404 = json.loads(r_404.stdout.strip())
        assert d_404["state"] == "unavailable"
        assert d_404["tools"] == []
    finally:
        gw.close()

    # Unreachable gateway -> state="unavailable", exit 3, tools=[]
    env_down = {"PAGE_CLI_HOME": str(tmp_path / "home"), "PAGE_CLI_GATEWAY_BASE_URL": "http://127.0.0.1:1"}
    r_down = CliRunner().invoke(cli, ["tools", "--json"], env=env_down)
    assert r_down.exit_code == 3
    d_down = json.loads(r_down.stdout.strip())
    assert d_down["schema"] == "page-cli/tools/v1"
    assert d_down["state"] == "unavailable"
    assert d_down["tools"] == []


# ===========================================================================
# C16: perms
# ===========================================================================

def test_c16_perms_ok_partial_exit_0_redlines_and_modify_args_64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("perms must never call CDP")),
    )
    runner = CliRunner()

    # 1. Gateway available -> state="ok", exit 0, local redlines immutable even if gateway lies
    gw = _FakeGatewayServer()
    try:
        gw.routes["/v1/perms"] = (
            200,
            {
                "gateway": {"available": True, "kind": "native", "version": "0.1.0"},
                "policy": {
                    "mode": "read_only",
                    "source": "gateway",
                    "write_pause": True,
                    "always_allow_offered": True,  # CLI MUST override to False!
                },
                "tools": [
                    {"name": "gateway_ping", "read_only": True, "destructive": False, "confirmation": "always"}
                ],
            },
        )
        env = {"PAGE_CLI_HOME": str(tmp_path / "home"), "PAGE_CLI_GATEWAY_BASE_URL": gw.base_url}
        r_ok = runner.invoke(cli, ["perms", "--json"], env=env)
        assert r_ok.exit_code == 0
        d_ok = json.loads(r_ok.stdout.strip())
        assert d_ok["schema"] == "page-cli/perms/v1"
        assert d_ok["state"] == "ok"
        assert d_ok["policy"]["always_allow_offered"] is False
        assert d_ok["policy"]["auto_retry_allowed"] is False
        assert d_ok["policy"]["protected_conversations_count"] == 0
        assert d_ok["policy"]["account_configured"] is False
        assert d_ok["policy"]["forbidden_account_markers_count"] == 0
        assert d_ok["policy"]["write_pause"] is True
        assert d_ok["gateway"] == {"available": True, "kind": "native"}
        assert d_ok["tools"][0]["name"] == "gateway_ping"

        # Human output explicitly states no Always Allow
        r_human = runner.invoke(cli, ["perms"], env=env)
        assert r_human.exit_code == 0
        assert "不提供「始终允许」" in r_human.stdout
    finally:
        gw.close()

    # 2. Gateway unreachable -> state="partial", exit 0, local redlines intact
    env_down = {"PAGE_CLI_HOME": str(tmp_path / "home"), "PAGE_CLI_GATEWAY_BASE_URL": "http://127.0.0.1:1"}
    r_part = runner.invoke(cli, ["perms", "--json"], env=env_down)
    assert r_part.exit_code == 0
    d_part = json.loads(r_part.stdout.strip())
    assert d_part["state"] == "partial"
    assert d_part["gateway"]["available"] is False
    assert d_part["policy"]["always_allow_offered"] is False
    assert d_part["policy"]["account_configured"] is False
    assert d_part["policy"]["protected_conversations_count"] == 0
    assert d_part["policy"]["forbidden_account_markers_count"] == 0

    # 3. Any modification argument -> exit 64
    for bad_args in (
        ["perms", "--set", "allow"],
        ["perms", "--allow", "gateway_ping"],
        ["perms", "--always"],
        ["perms", "allow"],
        ["perms", "--set", "allow", "--json"],
    ):
        r_mod = runner.invoke(cli, bad_args, env=env_down)
        assert r_mod.exit_code == 64, f"expected 64 for {bad_args}, got {r_mod.exit_code}"


# ===========================================================================
# C17: diff
# ===========================================================================

def test_c17_diff_501_no_task_ok_truncation_protected_and_no_local_fs_or_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _forbid_lock_acquire(monkeypatch)
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("diff must never call CDP")),
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("diff must never run git/subprocess")),
    )
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("diff must never run git/subprocess")),
    )

    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    runner = CliRunner()

    # Create a secret local file to ensure CLI never reads it directly
    secret_local = tmp_path / "secret.txt"
    secret_local.write_text("LOCAL_SECRET_MUST_NEVER_BE_READ", encoding="utf-8")

    # 1. No last_task.json and no --task -> exit 3 no_task
    r_none = runner.invoke(
        cli,
        ["diff", "--json"],
        env={"PAGE_CLI_HOME": str(home), "PAGE_CLI_GATEWAY_BASE_URL": "http://127.0.0.1:1"},
    )
    assert r_none.exit_code == 3
    d_none = json.loads(r_none.stdout.strip())
    assert d_none["schema"] == "page-cli/diff/v1"
    assert d_none["state"] == "no_task"
    assert d_none["reason"] == "no_task"

    # Write last_task.json for default profile
    write_last_task(
        str(home),
        task_id="task-diff-001",
        state="done",
        target_id="TAB_1",
        conversation_url="https://gemini.google.com/app/conv123456",
        mode="task",
        profile="default",
        telemetry_kind="none",
    )

    gw = _FakeGatewayServer()
    try:
        env = {"PAGE_CLI_HOME": str(home), "PAGE_CLI_GATEWAY_BASE_URL": gw.base_url}

        # 2. 7a gateway 501 capability_unavailable skeleton -> faithfully presented, exit 3, no fake diff
        gw.routes["/v1/tasks/task-diff-001/diff"] = (
            501,
            {
                "state": "unavailable",
                "reason": "capability_unavailable",
                "task_id": "task-diff-001",
                "error": "Snapshot diff capability is scheduled for Block 7b.",
            },
        )
        r_501 = runner.invoke(cli, ["diff", "--json"], env=env)
        assert r_501.exit_code == 3
        d_501 = json.loads(r_501.stdout.strip())
        assert d_501["schema"] == "page-cli/diff/v1"
        assert d_501["state"] == "unavailable"
        assert d_501["reason"] == "capability_unavailable"
        assert d_501["task_id"] == "task-diff-001"
        assert d_501["diff"] is None
        assert d_501["files"] == []
        assert "LOCAL_SECRET_MUST_NEVER_BE_READ" not in r_501.output

        # 3. Protected path rejected by gateway (403) -> exit 3, CLI never opens local file
        gw.routes["/v1/tasks/task-diff-002/diff"] = (
            403,
            {"state": "error", "reason": "path_outside_workspace", "error": "PathJail refused path"},
        )
        r_403 = runner.invoke(
            cli,
            ["diff", "--task", "task-diff-002", "--path", str(secret_local), "--json"],
            env=env,
        )
        assert r_403.exit_code == 3
        d_403 = json.loads(r_403.stdout.strip())
        assert d_403["state"] == "error"
        assert d_403["reason"] == "path_outside_workspace"
        assert "LOCAL_SECRET_MUST_NEVER_BE_READ" not in r_403.output

        # 4. 200 OK with files, diff, truncation & cursor
        gw.routes["/v1/tasks/task-diff-003/diff"] = (
            200,
            {
                "task_id": "task-diff-003",
                "base_snapshot": "snap-0001",
                "files": [
                    {"path": "a.txt", "status": "modified", "additions": 3, "deletions": 1, "binary": False},
                    {"path": "b.bin", "status": "weird_status", "additions": 0, "deletions": 0, "binary": True},
                ],
                "diff": "--- a/a.txt\n+++ b/a.txt\n+hello world 1234567890\n",
                "truncated": False,
                "next_cursor": "cur-2",
            },
        )
        r_ok = runner.invoke(
            cli,
            ["diff", "--task", "task-diff-003", "--max-bytes", "20", "--cursor", "cur-1", "--json"],
            env=env,
        )
        assert r_ok.exit_code == 0
        d_ok = json.loads(r_ok.stdout.strip())
        assert d_ok["state"] == "ok"
        assert d_ok["task_id"] == "task-diff-003"
        assert d_ok["base_snapshot"] == "snap-0001"
        assert d_ok["files"][0] == {
            "path": "a.txt",
            "status": "modified",
            "additions": 3,
            "deletions": 1,
            "binary": False,
        }
        assert d_ok["files"][1]["status"] == "unknown"
        assert d_ok["truncated"] is True
        assert len(d_ok["diff"].encode("utf-8")) <= 20
        assert d_ok["next_cursor"] == "cur-2"
        assert any("max_bytes=20" in p and "cursor=cur-1" in p for p in gw.requests_seen)

        # 5. --stat omits diff text
        r_stat = runner.invoke(cli, ["diff", "--task", "task-diff-003", "--stat", "--json"], env=env)
        assert r_stat.exit_code == 0
        d_stat = json.loads(r_stat.stdout.strip())
        assert d_stat["diff"] is None
        assert len(d_stat["files"]) == 2

        # 6. Invalid --max-bytes -> exit 64
        assert runner.invoke(cli, ["diff", "--max-bytes", "0", "--json"], env=env).exit_code == 64
    finally:
        gw.close()
