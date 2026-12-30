"""Comprehensive offline verification suite for Block 6 P0 (C01-C06).

Covers all acceptance criteria in block6-cli-spec.md Section 6.2 (C01-C06)
and Section 7.1 using fake CDP/PageSession and fake/file gateway telemetry.
Zero real Chrome connections, zero real Gemini sends, zero touches to
configured protected conversations or forbidden accounts.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from click.testing import CliRunner
import pytest

from page_cli import __version__
from page_cli.adapter_gemini import ADAPTER, EXPECTED_ACCOUNT, FORBIDDEN_ACCOUNT_MARKERS, PROTECTED_CONVERSATION_IDS
from page_cli.cli import cli
import page_cli.cli as cli_mod
from page_cli.config import ConfigError, load_config
from page_cli.gateway_telemetry import GatewayEvent, InMemoryGatewayTelemetry
from page_cli.single_flight import SingleFlightBusyError, SingleFlightGuard
from page_cli.state_store import (
    StateStoreError,
    append_operator_audit,
    held_marker_path,
    inspect_queue_state,
    last_task_path,
    operator_audit_path,
    read_held_marker,
    read_last_task,
    resolve_continue_last,
    write_held_marker,
    write_last_task,
)
from page_cli.target_selector import (
    TargetSelectionError,
    filter_list_conversations,
    select_target_for_ask,
    select_target_for_continue,
    select_target_for_list,
    select_target_for_new,
    select_target_for_resume,
)


PROTECTED_ID = "protconv00000001"
PROTECTED_URL = f"https://gemini.google.com/app/{PROTECTED_ID}"

ASK_ENVELOPE_KEYS = {
    "schema",
    "task_id",
    "state",
    "answer",
    "classification",
    "reason",
    "error",
    "queue_released",
    "retry_after",
    "held_task_id",
    "held_target_id",
    "target_id",
    "conversation_url",
    "mode",
    "timeout_seconds",
    "resume",
    "continued_from",
    "milestones",
    "started_at",
    "finished_at",
    "elapsed_seconds",
    "version",
}


# ---------------------------------------------------------------------------
# Fake CDP / PageSession harness
# ---------------------------------------------------------------------------

def _net_req(req_id: str, *, method: str, sid: str, gsid: str, req_type: Optional[str] = None, post_len: int = 0) -> Dict[str, Any]:
    qs = f"RID=100&VER=8&SID={sid}&gsessionid={gsid}"
    if req_type:
        qs += f"&TYPE={req_type}"
    req: Dict[str, Any] = {
        "url": f"https://geminiweb-pa.clients6.google.com/v1/processSession?{qs}",
        "method": method,
    }
    if post_len > 0:
        req["postData"] = "x" * post_len
    return {"method": "Network.requestWillBeSent", "params": {"requestId": req_id, "type": "XHR", "request": req}}


class FakePageSession:
    """In-memory fake CDP PageSession recording every command for strict assertions."""

    def __init__(
        self,
        *,
        url: str = "https://gemini.google.com/app",
        url_after_send: str = "https://gemini.google.com/app/conv_ok_1234",
        account_ok: bool = True,
        wrong_account: bool = False,
        captcha: bool = False,
        quota: bool = False,
        dialogs: bool = False,
        prompt_present: bool = True,
        answers_initial: int = 0,
        answer_text: str = "Fake Gemini Markdown Answer",
        echo_present: bool = True,
        send_click_raises: Optional[BaseException] = None,
        on_poll_events: Optional[Callable[["FakePageSession", int], None]] = None,
        on_query_contract: Optional[Callable[["FakePageSession", int], None]] = None,
        emit_normal_network: bool = True,
        readback_mismatch: bool = False,
        probe_hook: Optional[Callable[["FakePageSession", int], Optional[Dict[str, Any]]]] = None,
    ) -> None:
        self.url = url
        self.url_after_send = url_after_send
        self.account_ok = account_ok
        self.wrong_account = wrong_account
        self.captcha = captcha
        self.quota = quota
        self.dialogs = dialogs
        self.prompt_present = prompt_present
        self.answers = answers_initial
        self.answer_text = answer_text
        self.echo_present = echo_present
        self.send_click_raises = send_click_raises
        self.on_poll_events = on_poll_events
        self.on_query_contract = on_query_contract
        self.emit_normal_network = emit_normal_network
        self.readback_mismatch = readback_mismatch
        self.probe_hook = probe_hook

        self.event_handlers: List[Callable[[Dict[str, Any]], None]] = []
        self.commands: List[Tuple[str, Dict[str, Any]]] = []
        self.composer_text: str = ""
        self.mode_pressed: str = "task"
        self.sent_clicked: bool = False
        self._poll_calls: int = 0
        self._query_calls: int = 0
        self._probe_calls: int = 0
        self._net_emitted: bool = False

    def __enter__(self) -> "FakePageSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False

    def close(self) -> None:
        pass

    def _dispatch_event(self, ev: Dict[str, Any]) -> None:
        for h in list(self.event_handlers):
            h(ev)

    def send(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        p = dict(params or {})
        self.commands.append((method, p))
        if method == "Input.insertText":
            self.composer_text += str(p.get("text") or "")
            return {}
        if method == "Input.dispatchMouseEvent" and p.get("type") == "mouseReleased":
            if self.send_click_raises is not None:
                raise self.send_click_raises
            self.sent_clicked = True
            self.composer_text = ""
            self.answers += 1
            self.url = self.url_after_send
            return {}
        return {}

    def poll_events(self, duration: float = 0.1) -> List[Dict[str, Any]]:
        self._poll_calls += 1
        if self.on_poll_events is not None:
            self.on_poll_events(self, self._poll_calls)
        if self.sent_clicked and self.emit_normal_network and not self._net_emitted:
            self._net_emitted = True
            for ev in (
                _net_req("g1", method="GET", sid="FAKE_SID_VAL", gsid="FAKE_GSID_VAL", req_type="xmlhttp"),
                _net_req("p1", method="POST", sid="FAKE_SID_VAL", gsid="FAKE_GSID_VAL", post_len=256),
                {"method": "Network.responseReceived", "params": {"requestId": "g1", "response": {"status": 200}}},
                {"method": "Network.dataReceived", "params": {"requestId": "g1", "dataLength": 128}},
                _net_req("t1", method="POST", sid="FAKE_SID_VAL", gsid="FAKE_GSID_VAL", req_type="terminate"),
                {"method": "Network.loadingFailed", "params": {"requestId": "g1", "errorText": "net::ERR_ABORTED", "canceled": True}},
            ):
                self._dispatch_event(ev)
        return []

    def evaluate(self, expression: str, await_promise: bool = False) -> Any:
        # 1. query_contract
        if "placeholder:" in expression and "account:" in expression:
            self._query_calls += 1
            if self.on_query_contract is not None:
                self.on_query_contract(self, self._query_calls)
            return {
                "url": self.url,
                "title": "Google Gemini",
                "ready": "complete",
                "prompt": self.prompt_present,
                "task": True,
                "chat": True,
                "answers": self.answers,
                "placeholder": "问问 Gemini",
                "account": self.account_ok,
                "wrong": self.wrong_account,
                "captcha": self.captcha,
                "quota": self.quota,
                "dialogs": self.dialogs,
            }
        # 2. mode button aria-pressed / click
        if "getAttribute('aria-pressed')" in expression:
            return "true"
        if ").click()" in expression and "370080" in expression:
            self.mode_pressed = "task"
            return None
        if ").click()" in expression and "370079" in expression:
            self.mode_pressed = "chat"
            return None
        # 3. @Gembridge mention menu / chip
        if "aria-label')==='Gembridge'" in expression:
            self.composer_text = "Gembridge"
            return True
        if "data-chip-raw-text" in expression:
            return True
        # 4. composer read / focus
        if "return {text:e?.innerText||''" in expression:
            return {"text": self.composer_text, "html": "<div></div>"}
        if ".focus()" in expression:
            return None
        if "?.innerText||''" in expression:
            return self.composer_text
        # 5. send button rect
        if "getBoundingClientRect()" in expression:
            return {"html": "<button aria-label='发送'></button>", "disabled": False, "x": 100, "y": 200}
        # 6. send confirmation poll
        if "promptEcho:" in expression:
            return {
                "url": self.url,
                "composer": self.composer_text,
                "answers": self.answers,
                "promptEcho": self.echo_present,
            }
        # 7. resume echo check
        if "(document.body?.textContent||'').includes(" in expression:
            return self.echo_present
        # 8. probe_dom_fast
        if "unexplained_active_step" in expression:
            self._probe_calls += 1
            if self.probe_hook is not None:
                override = self.probe_hook(self, self._probe_calls)
                if override is not None:
                    return override
            return {
                "url": self.url,
                "answers_count": self.answers,
                "bound": self.answers > 0,
                "panel_present": self.answers > 0,
                "panel_busy": "false",
                "text_content_len": len(self.answer_text),
                "stop_present": False,
                "copy_present": True,
                "dialogs": self.dialogs,
                "captcha": self.captcha,
                "quota": self.quota,
                "account_ok": self.account_ok,
                "wrong_account": self.wrong_account,
                "unexplained_active_step": False,
            }
        # 9. read_full_current_turn_once
        if "markdown_text: md" in expression:
            tc_len = len(self.answer_text) + (99 if self.readback_mismatch else 0)
            return {
                "bound": True,
                "panel_present": True,
                "panel_busy": "false",
                "text_content_len": tc_len,
                "inner_text_len": tc_len,
                "markdown_text": self.answer_text,
            }
        return None


def _parse_stderr_jsonl(stderr: str) -> List[Dict[str, Any]]:
    lines = [ln for ln in stderr.splitlines() if ln.strip()]
    out = []
    for ln in lines:
        obj = json.loads(ln)
        assert isinstance(obj, dict), f"non-object JSONL line: {ln!r}"
        out.append(obj)
    return out


def _assert_valid_envelope(obj: Dict[str, Any], *, expected_state: str) -> None:
    assert set(obj.keys()) == ASK_ENVELOPE_KEYS
    assert obj["schema"] == "page-cli/ask/v1"
    assert obj["state"] == expected_state
    assert obj["version"] == __version__
    assert isinstance(obj["task_id"], str) and obj["task_id"]
    assert isinstance(obj["queue_released"], bool)
    assert isinstance(obj["started_at"], str) and ("+" in obj["started_at"] or "Z" in obj["started_at"])
    assert isinstance(obj["finished_at"], str) and ("+" in obj["finished_at"] or "Z" in obj["finished_at"])
    assert isinstance(obj["elapsed_seconds"], (int, float))
    if expected_state == "done":
        assert isinstance(obj["answer"], str) and len(obj["answer"]) > 0
        assert obj["classification"] is None
        assert obj["reason"] is None
        assert obj["error"] is None
        assert obj["queue_released"] is True
        assert obj["retry_after"] is None
        assert obj["milestones"] is None
    elif expected_state == "unknown":
        assert obj["answer"] is None
        assert obj["classification"] is None
        assert isinstance(obj["reason"], str) and obj["reason"]
        assert isinstance(obj["error"], str) and obj["error"]
        assert obj["queue_released"] is False
        assert isinstance(obj["milestones"], dict)
    elif expected_state == "error":
        assert obj["answer"] is None
        assert isinstance(obj["classification"], str) and obj["classification"]
        assert isinstance(obj["error"], str) and obj["error"]
        if obj["queue_released"]:
            assert obj["milestones"] is None
        else:
            assert isinstance(obj["milestones"], dict)
    elif expected_state == "busy":
        assert obj["answer"] is None
        assert obj["classification"] is None
        assert obj["reason"] in ("lock_busy", "queue_held")
        assert isinstance(obj["error"], str) and obj["error"]
        assert obj["queue_released"] is False
        assert obj["retry_after"] == 5
        assert obj["milestones"] is None


def _patch_cdp(
    monkeypatch: pytest.MonkeyPatch,
    targets: List[Dict[str, Any]],
    session: FakePageSession,
    *,
    new_tab_target: Optional[Dict[str, Any]] = None,
    opened_tabs: Optional[List[Tuple[int, str]]] = None,
) -> None:
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: list(targets))

    def _fake_new_target(port: int, url: str = "about:blank") -> Dict[str, Any]:
        if opened_tabs is not None:
            opened_tabs.append((port, url))
        return new_tab_target or {
            "id": "NEW_APP_TAB",
            "type": "page",
            "url": url,
            "webSocketDebuggerUrl": "ws://127.0.0.1:9322/devtools/page/NEW_APP_TAB",
        }

    monkeypatch.setattr(cli_mod, "new_target", _fake_new_target)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: session)


def _fast_resume_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    orig = cli_mod._resume_read_existing

    def _wrapped(*args, **kwargs):
        kwargs["sample_interval_s"] = 0.01
        return orig(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "_resume_read_existing", _wrapped)


# ===========================================================================
# C01: Configuration & Profiles
# ===========================================================================

def test_c01_no_config_defaults_and_orca_profile(tmp_path: Path):
    home = tmp_path / "home"
    env = {"PAGE_CLI_HOME": str(home)}
    cfg = load_config(env=env)
    assert cfg.config_exists is False
    assert not (home / "config.json").exists()  # must not auto-create
    assert cfg.profile == "default"
    assert cfg.cdp_port == 9322
    assert cfg.timeout_seconds == 600
    assert cfg.mode == "task"
    assert cfg.gateway_telemetry == "auto"
    assert cfg.gateway_audit_log is None  # no hardcoded lab path!
    assert cfg.gateway_health_url == "http://127.0.0.1:8790/health"
    from page_cli.gateway_telemetry import GemBridgeAuditTelemetry

    assert GemBridgeAuditTelemetry.DEFAULT_HEALTH_URL == "http://127.0.0.1:8790/health"
    assert cfg.lock_dir == os.path.abspath(str(home))

    # Built-in orca profile -> 480s timeout, inherits port/lock_dir
    orca = load_config(cli_profile="orca", env=env)
    assert orca.profile == "orca"
    assert orca.timeout_seconds == 480
    assert orca.cdp_port == 9322
    assert orca.lock_dir == os.path.abspath(str(home))

    # Config file with default customizations + orca deep merge
    home.mkdir(parents=True, exist_ok=True)
    cfg_file = home / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "default_profile": "default",
                "profiles": {
                    "default": {
                        "chrome": {"cdp_port": 9444},
                        "ask": {"timeout_seconds": 600, "mode": "chat"},
                        "gateway": {"audit_log": str(tmp_path / "a.jsonl")},
                    },
                    "orca": {
                        "ask": {"timeout_seconds": 480, "mode": None},  # null falls back to default ("chat")
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    merged_orca = load_config(cli_profile="orca", env=env)
    assert merged_orca.cdp_port == 9444
    assert merged_orca.timeout_seconds == 480
    assert merged_orca.mode == "chat"
    assert merged_orca.gateway_audit_log == str(tmp_path / "a.jsonl")


def test_c01_precedence_matrix_and_empty_env_semantics(tmp_path: Path):
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "default_profile": "work",
                "profiles": {
                    "default": {
                        "chrome": {"cdp_port": 9100},
                        "ask": {"timeout_seconds": 500, "mode": "chat"},
                        "gateway": {
                            "audit_log": str(tmp_path / "default_audit.jsonl"),
                            "health_url": "http://127.0.0.1:8790/health",
                        },
                    },
                    "work": {
                        "chrome": {"cdp_port": 9200},
                        "ask": {"timeout_seconds": 450},
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    # Layer 3 (work) > Layer 4 (default) > Layer 5 (builtin)
    c1 = load_config(cli_config=str(cfg_file), env={"PAGE_CLI_HOME": str(tmp_path)})
    assert c1.profile == "work"
    assert c1.cdp_port == 9200
    assert c1.timeout_seconds == 450
    assert c1.mode == "chat"
    assert c1.gateway_audit_log == str(tmp_path / "default_audit.jsonl")

    # Layer 2 (env) > Layer 3 (profile), plus empty env var rules
    c2 = load_config(
        cli_config=str(cfg_file),
        env={
            "PAGE_CLI_HOME": str(tmp_path),
            "PAGE_CLI_CDP_PORT": "9300",
            "PAGE_CLI_GATEWAY_AUDIT_LOG": "",
            "PAGE_CLI_GATEWAY_HEALTH_URL": "",
        },
    )
    assert c2.cdp_port == 9300
    assert c2.gateway_audit_log is None
    assert c2.gateway_health_url is None  # empty string skips HTTP

    # Layer 1 (CLI) > Layer 2 (env)
    c3 = load_config(
        cli_config=str(cfg_file),
        cli_cdp_port=9400,
        cli_timeout=120,
        cli_mode="task",
        cli_gateway_audit_log=str(tmp_path / "cli_audit.jsonl"),
        env={"PAGE_CLI_HOME": str(tmp_path), "PAGE_CLI_CDP_PORT": "9300"},
    )
    assert c3.cdp_port == 9400
    assert c3.timeout_seconds == 120
    assert c3.mode == "task"
    assert c3.gateway_audit_log == str(tmp_path / "cli_audit.jsonl")


def test_c01_bad_json_missing_profile_invalid_values_exit_64(tmp_path: Path):
    runner = CliRunner()
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")

    r1 = runner.invoke(
        cli,
        ["--config", str(bad_json), "ask", "--json", "hello"],
        env={"PAGE_CLI_HOME": str(tmp_path)},
    )
    assert r1.exit_code == 64
    env1 = json.loads(r1.stdout.strip())
    assert env1["classification"] == "config_error"
    assert env1["reason"] == "config_error"
    _parse_stderr_jsonl(r1.stderr)

    r2 = runner.invoke(
        cli,
        ["--profile", "no_such_profile", "ask", "--json", "hello"],
        env={"PAGE_CLI_HOME": str(tmp_path)},
    )
    assert r2.exit_code == 64
    env2 = json.loads(r2.stdout.strip())
    assert env2["classification"] == "config_error"

    bad_port = tmp_path / "bad_port.json"
    bad_port.write_text(json.dumps({"profiles": {"default": {"chrome": {"cdp_port": 70000}}}}), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cli_config=str(bad_port), env={"PAGE_CLI_HOME": str(tmp_path)})

    bad_host = tmp_path / "bad_host.json"
    bad_host.write_text(
        json.dumps({"profiles": {"default": {"gateway": {"health_url": "http://192.168.1.9:8790/health"}}}}),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(cli_config=str(bad_host), env={"PAGE_CLI_HOME": str(tmp_path)})


def test_c01_unknown_keys_warn_only_and_same_port_lock_conflict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg_warn = tmp_path / "warn.json"
    cfg_warn.write_text(
        json.dumps(
            {
                "extra_top": 123,
                "profiles": {
                    "default": {
                        "unknown_sec": {"x": 1},
                        "ask": {"timeout_seconds": 300, "future_opt": True},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    resolved = load_config(cli_config=str(cfg_warn), env={"PAGE_CLI_HOME": str(tmp_path)})
    assert len(resolved.warnings) == 3
    assert resolved.timeout_seconds == 300

    # Verify ask --json emits structured config_warning JSONL (zero plain prose on stderr)
    session = FakePageSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        session,
    )
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["--config", str(cfg_warn), "ask", "--json", "hello"],
        env={"PAGE_CLI_HOME": str(tmp_path)},
    )
    assert res.exit_code == 0
    events = _parse_stderr_jsonl(res.stderr)
    warn_events = [e for e in events if e["event"] == "config_warning"]
    assert len(warn_events) == 3
    assert all("task_id" in e for e in events)

    # Same cdp_port with different lock_dir -> doctor conflict detected & ask exits 64
    cfg_conflict = tmp_path / "conflict.json"
    cfg_conflict.write_text(
        json.dumps(
            {
                "profiles": {
                    "default": {"chrome": {"cdp_port": 9322}, "paths": {"lock_dir": str(tmp_path / "l1")}},
                    "alt": {"chrome": {"cdp_port": 9322}, "paths": {"lock_dir": str(tmp_path / "l2")}},
                }
            }
        ),
        encoding="utf-8",
    )
    c_diag = load_config(cli_config=str(cfg_conflict), env={"PAGE_CLI_HOME": str(tmp_path)}, enforce_port_lock_consistency=False)
    assert len(c_diag.port_lock_conflicts) == 1
    assert "9322" in c_diag.port_lock_conflicts[0]

    r_conf = runner.invoke(
        cli,
        ["--config", str(cfg_conflict), "ask", "--json", "hello"],
        env={"PAGE_CLI_HOME": str(tmp_path)},
    )
    assert r_conf.exit_code == 64
    env_conf = json.loads(r_conf.stdout.strip())
    assert env_conf["classification"] == "config_error"


# ===========================================================================
# C02: Exit Codes & Signal Discipline
# ===========================================================================

def test_c02_usage_errors_64_version_and_bare_help_0(tmp_path: Path):
    runner = CliRunner()
    bad_cfg = tmp_path / "broken.json"
    bad_cfg.write_text("{broken", encoding="utf-8")

    # --version exits 0 without reading broken config or touching Chrome
    rv = runner.invoke(cli, ["--version"], env={"PAGE_CLI_CONFIG": str(bad_cfg)})
    assert rv.exit_code == 0
    assert rv.stdout.strip() == f"page-cli {__version__}"

    # Bare page-cli prints help and exits 0
    rh = runner.invoke(cli, [])
    assert rh.exit_code == 0
    assert "ask" in rh.stdout

    # Usage errors exit 64 (NOT Click's default 2) and emit usage JSON in --json mode
    for args in (
        ["ask", "--json"],  # missing prompt
        ["ask", "--json", "--unknown-opt", "hi"],
        ["ask", "--json", "--timeout", "0", "hi"],
        ["ask", "--json", "--timeout", "3601", "hi"],
        ["ask", "--json", "--mode", "bogus", "hi"],
    ):
        res = runner.invoke(cli, args, env={"PAGE_CLI_HOME": str(tmp_path)})
        assert res.exit_code == 64, f"args={args} got {res.exit_code}"
        payload = json.loads(res.stdout.strip())
        _assert_valid_envelope(payload, expected_state="error")
        assert payload["classification"] == "usage"
        assert payload["reason"] == "usage"
        _parse_stderr_jsonl(res.stderr)


def test_c02_uncaught_exception_converges_to_3_no_traceback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner = CliRunner()

    # Pre-send uncaught RuntimeError
    def _boom_pre(session, **kwargs):
        raise RuntimeError("unexpected_pre_boom")

    session = FakePageSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        session,
    )
    monkeypatch.setattr(cli_mod, "open_task", _boom_pre)

    r1 = runner.invoke(cli, ["ask", "--json", "hello"], env={"PAGE_CLI_HOME": str(tmp_path / "pre")})
    assert r1.exit_code == 3
    assert "Traceback" not in r1.stdout
    assert "Traceback" not in r1.stderr
    env1 = json.loads(r1.stdout.strip())
    _assert_valid_envelope(env1, expected_state="error")
    assert env1["classification"] == "internal"
    assert env1["queue_released"] is True
    _parse_stderr_jsonl(r1.stderr)

    # Post-send uncaught RuntimeError -> exit 3, no traceback, queue HELD
    monkeypatch.undo()
    session2 = FakePageSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        session2,
    )
    monkeypatch.setattr(cli_mod, "wait_done", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("unexpected_post_boom")))
    r2 = runner.invoke(cli, ["ask", "--json", "hello"], env={"PAGE_CLI_HOME": str(tmp_path / "post")})
    assert r2.exit_code == 3
    assert "Traceback" not in r2.stdout
    assert "Traceback" not in r2.stderr
    env2 = json.loads(r2.stdout.strip())
    _assert_valid_envelope(env2, expected_state="error")
    assert env2["classification"] == "internal"
    assert env2["queue_released"] is False
    assert inspect_queue_state(str(tmp_path / "post"))["state"] == "held"


def test_c02_signals_pre_submit_130_post_submit_first_2_second_130_and_sigterm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()

    # 1. Pre-submit SIGINT -> exit 130, lock released, error/interrupted JSON envelope
    lock_pre = tmp_path / "sig_pre"
    sess_pre = FakePageSession(on_query_contract=lambda s, n: signal.raise_signal(signal.SIGINT))
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_pre,
    )
    r_pre = runner.invoke(cli, ["ask", "--json", "hello"], env={"PAGE_CLI_HOME": str(lock_pre)})
    assert r_pre.exit_code == 130
    env_pre = json.loads(r_pre.stdout.strip())
    _assert_valid_envelope(env_pre, expected_state="error")
    assert env_pre["classification"] == "interrupted"
    assert env_pre["reason"] == "interrupted"
    assert env_pre["queue_released"] is True
    assert inspect_queue_state(str(lock_pre))["state"] == "idle"
    assert not any(m == "Input.dispatchMouseEvent" for m, _ in sess_pre.commands)

    # 2. Post-submit first SIGINT -> exit 2, unknown/interrupted, queue held
    lock_post = tmp_path / "sig_post"
    sess_post = FakePageSession(
        emit_normal_network=False,
        on_poll_events=lambda s, n: signal.raise_signal(signal.SIGINT) if s.sent_clicked else None,
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_post,
    )
    r_post = runner.invoke(cli, ["ask", "--json", "hello post"], env={"PAGE_CLI_HOME": str(lock_post)})
    assert r_post.exit_code == 2
    env_post = json.loads(r_post.stdout.strip())
    _assert_valid_envelope(env_post, expected_state="unknown")
    assert env_post["reason"] == "interrupted"
    assert env_post["queue_released"] is False
    q_post = inspect_queue_state(str(lock_post))
    assert q_post["state"] == "held"
    assert q_post["submitted"] is True
    assert read_held_marker(str(lock_post)) == "hello post"

    # 3. Post-submit second SIGINT during cleanup -> exit 130, queue STILL held
    lock_post2 = tmp_path / "sig_post2"
    sess_post2 = FakePageSession(
        emit_normal_network=False,
        on_poll_events=lambda s, n: signal.raise_signal(signal.SIGINT) if s.sent_clicked else None,
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_post2,
    )
    orig_write_last = cli_mod.write_last_task

    def _trigger_second_sigint(*args, **kwargs):
        if kwargs.get("state") == "unknown":
            signal.raise_signal(signal.SIGINT)
        return orig_write_last(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "write_last_task", _trigger_second_sigint)
    r_post2 = runner.invoke(cli, ["ask", "--json", "hello twice"], env={"PAGE_CLI_HOME": str(lock_post2)})
    assert r_post2.exit_code == 130
    assert inspect_queue_state(str(lock_post2))["state"] == "held"
    monkeypatch.setattr(cli_mod, "write_last_task", orig_write_last)

    # 4. SIGTERM behaves like first Ctrl-C (pre-submit 130, post-submit 2 + held)
    if hasattr(signal, "SIGTERM"):
        lock_term_pre = tmp_path / "term_pre"
        sess_tpre = FakePageSession(on_query_contract=lambda s, n: signal.raise_signal(signal.SIGTERM))
        _patch_cdp(
            monkeypatch,
            [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
            sess_tpre,
        )
        rt1 = runner.invoke(cli, ["ask", "--json", "hello"], env={"PAGE_CLI_HOME": str(lock_term_pre)})
        assert rt1.exit_code == 130
        assert inspect_queue_state(str(lock_term_pre))["state"] == "idle"

        lock_term_post = tmp_path / "term_post"
        sess_tpost = FakePageSession(
            emit_normal_network=False,
            on_poll_events=lambda s, n: signal.raise_signal(signal.SIGTERM) if s.sent_clicked else None,
        )
        _patch_cdp(
            monkeypatch,
            [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
            sess_tpost,
        )
        rt2 = runner.invoke(cli, ["ask", "--json", "hello term"], env={"PAGE_CLI_HOME": str(lock_term_post)})
        assert rt2.exit_code == 2
        env_t2 = json.loads(rt2.stdout.strip())
        _assert_valid_envelope(env_t2, expected_state="unknown")
        assert env_t2["reason"] == "interrupted"
        assert inspect_queue_state(str(lock_term_post))["state"] == "held"


# ===========================================================================
# C03: ask JSON Envelope, Event Normalization & Trace-out
# ===========================================================================

def test_c03_four_terminal_states_events_normalization_and_trace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner = CliRunner()
    secret_prompt = "SECRET_PROMPT_DO_NOT_LEAK_XYZ"
    secret_answer = "SECRET_ANSWER_DO_NOT_LEAK_ABC"

    # 1. DONE (golden 22 fields, all events have task_id, done event, trace-out sanitized)
    home_done = tmp_path / "done"
    trace_done = tmp_path / "trace_done.json"
    sess_done = FakePageSession(answer_text=secret_answer)
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_done,
    )
    r_done = runner.invoke(
        cli,
        ["ask", "--json", "--trace-out", str(trace_done), secret_prompt],
        env={"PAGE_CLI_HOME": str(home_done)},
    )
    assert r_done.exit_code == 0
    env_done = json.loads(r_done.stdout.strip())
    _assert_valid_envelope(env_done, expected_state="done")
    assert env_done["answer"] == secret_answer
    assert env_done["target_id"] == "APP1"
    assert env_done["conversation_url"] == "https://gemini.google.com/app/conv_ok_1234"
    events_done = _parse_stderr_jsonl(r_done.stderr)
    assert all(e.get("task_id") == env_done["task_id"] for e in events_done)
    event_names = [e["event"] for e in events_done]
    for required in ("started", "config_loaded", "lock_acquired", "opened", "mode_confirmed", "send_target", "baseline_recorded", "send_confirmed", "submitted", "waiting", "wait_done_summary", "lock_released", "done"):
        assert required in event_names, f"missing event {required}"
    assert secret_prompt not in r_done.stderr
    assert secret_answer not in r_done.stderr
    assert trace_done.exists()
    trace_done_txt = trace_done.read_text(encoding="utf-8")
    assert secret_prompt not in trace_done_txt
    assert secret_answer not in trace_done_txt
    assert "FAKE_SID_VAL" not in trace_done_txt

    # Non-JSON DONE -> stdout is plain answer only
    sess_plain = FakePageSession(answer_text=secret_answer)
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_plain,
    )
    r_plain = runner.invoke(cli, ["ask", "plain prompt"], env={"PAGE_CLI_HOME": str(tmp_path / "plain")})
    assert r_plain.exit_code == 0
    assert r_plain.stdout.strip() == secret_answer

    # 2. UNKNOWN + trace-out + BUSY (queue_held)
    home_unk = tmp_path / "unk"
    trace_unk = tmp_path / "trace_unk.json"
    sess_unk = FakePageSession(answer_text=secret_answer, readback_mismatch=True)
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_unk,
    )
    r_unk = runner.invoke(
        cli,
        ["ask", "--json", "--trace-out", str(trace_unk), secret_prompt],
        env={"PAGE_CLI_HOME": str(home_unk)},
    )
    assert r_unk.exit_code == 2
    env_unk = json.loads(r_unk.stdout.strip())
    _assert_valid_envelope(env_unk, expected_state="unknown")
    assert env_unk["reason"] == "readback_mismatch"
    events_unk = _parse_stderr_jsonl(r_unk.stderr)
    assert all(e.get("task_id") == env_unk["task_id"] for e in events_unk)
    assert any(e["event"] == "unknown" for e in events_unk)
    assert trace_unk.exists()
    trace_unk_txt = trace_unk.read_text(encoding="utf-8")
    assert secret_prompt not in trace_unk_txt
    assert secret_answer not in trace_unk_txt

    # BUSY (queue_held)
    r_busy = runner.invoke(cli, ["ask", "--json", "another"], env={"PAGE_CLI_HOME": str(home_unk)})
    assert r_busy.exit_code == 4
    env_busy = json.loads(r_busy.stdout.strip())
    _assert_valid_envelope(env_busy, expected_state="busy")
    assert env_busy["reason"] == "queue_held"
    assert env_busy["held_task_id"] == env_unk["task_id"]
    assert env_busy["held_target_id"] == "APP1"
    events_busy = _parse_stderr_jsonl(r_busy.stderr)
    assert events_busy[-1]["event"] == "lock_rejected"

    # 3. ERROR (account_guard + trace-out + non-JSON trailing human line)
    home_err = tmp_path / "err"
    trace_err = tmp_path / "trace_err.json"
    sess_err = FakePageSession(account_ok=False, wrong_account=True)
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_err,
    )
    r_err = runner.invoke(
        cli,
        ["ask", "--json", "--trace-out", str(trace_err), secret_prompt],
        env={"PAGE_CLI_HOME": str(home_err)},
    )
    assert r_err.exit_code == 3
    env_err = json.loads(r_err.stdout.strip())
    _assert_valid_envelope(env_err, expected_state="error")
    assert env_err["classification"] == "account_guard"
    assert env_err["reason"] == "account_guard"
    assert env_err["queue_released"] is True
    assert trace_err.exists()
    assert secret_prompt not in trace_err.read_text(encoding="utf-8")

    # Non-JSON error: stdout empty, stderr ends with human line starting with "page-cli: "
    r_err_txt = runner.invoke(cli, ["ask", secret_prompt], env={"PAGE_CLI_HOME": str(home_err)})
    assert r_err_txt.exit_code == 3
    assert r_err_txt.stdout == ""
    last_stderr_line = [ln for ln in r_err_txt.stderr.splitlines() if ln.strip()][-1]
    assert last_stderr_line.startswith("page-cli: ")

    # 4. trace-out write failure warns ONLY, does not change DONE exit 0
    bad_trace_dir = tmp_path / "is_a_dir"
    bad_trace_dir.mkdir()
    sess_ok2 = FakePageSession(answer_text="ok answer")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_ok2,
    )
    r_twarn = runner.invoke(
        cli,
        ["ask", "--json", "--trace-out", str(bad_trace_dir), "hello"],
        env={"PAGE_CLI_HOME": str(tmp_path / "twarn")},
    )
    assert r_twarn.exit_code == 0
    twarn_events = _parse_stderr_jsonl(r_twarn.stderr)
    assert any(e["event"] == "trace_write_failed" for e in twarn_events)

    # 5. Post-send safety_stop normalization (account_guard & confirmation_blocked)
    for wait_reason, exp_cls, exp_rsn in (
        ("account_guard: wrong forbidden account", "account_guard", "account_guard"),
        ("confirmation_blocked: dialog seen", "safety_stop", "confirmation_blocked"),
    ):
        cls_code, rsn_code, human = cli_mod._normalize_wait_error("safety_stop", wait_reason)
        assert cls_code == exp_cls
        assert rsn_code == exp_rsn
        assert human.startswith("page-cli: ")


# ===========================================================================
# C04: Local State Storage & Crash Recovery
# ===========================================================================

def test_c04_state_files_sanitized_continue_profile_and_operator_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner = CliRunner()
    lock_dir = tmp_path / "state_home"
    secret_prompt = "PRIVATE_PROMPT_CONTENT_999"
    secret_answer = "PRIVATE_ANSWER_CONTENT_888"

    # UNKNOWN writes held_marker.txt and last_task.json (no prompt/answer in state files)
    sess_u = FakePageSession(answer_text=secret_answer, readback_mismatch=True)
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_C04", "type": "page", "url": "https://gemini.google.com/app", "url_after_send": "https://gemini.google.com/app/conv_c04", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_u,
    )
    # Fix target url_after_send properly on session
    sess_u.url_after_send = "https://gemini.google.com/app/conv_c04"
    r_u = runner.invoke(cli, ["ask", "--json", secret_prompt], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r_u.exit_code == 2
    tid = json.loads(r_u.stdout.strip())["task_id"]

    lt = read_last_task(str(lock_dir))
    assert lt is not None
    assert lt["task_id"] == tid
    assert lt["state"] == "unknown"
    assert lt["profile"] == "default"
    assert lt["conversation_url"] == "https://gemini.google.com/app/conv_c04"
    assert secret_prompt not in Path(last_task_path(str(lock_dir))).read_text(encoding="utf-8")
    assert secret_answer not in Path(last_task_path(str(lock_dir))).read_text(encoding="utf-8")
    assert secret_prompt not in (lock_dir / "single_flight_state.json").read_text(encoding="utf-8")
    assert secret_answer not in (lock_dir / "single_flight_state.json").read_text(encoding="utf-8")
    assert Path(held_marker_path(str(lock_dir))).exists()

    # Profile mismatch on --continue last -> no_previous_task
    with pytest.raises(StateStoreError) as exc_pm:
        resolve_continue_last(str(lock_dir), current_profile="orca")
    assert exc_pm.value.classification == "no_previous_task"
    assert exc_pm.value.reason == "no_previous_task"
    # Profile match -> succeeds
    ok_rec = resolve_continue_last(str(lock_dir), current_profile="default")
    assert ok_rec["conversation_url"] == "https://gemini.google.com/app/conv_c04"

    # Resume DONE deletes held_marker.txt
    _fast_resume_sleep(monkeypatch)
    sess_ok = FakePageSession(
        url="https://gemini.google.com/app/conv_c04",
        answers_initial=1,
        answer_text=secret_answer,
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_C04", "type": "page", "url": "https://gemini.google.com/app/conv_c04", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_ok,
    )
    r_res = runner.invoke(cli, ["ask", "--json", "--resume-task-id", tid], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r_res.exit_code == 0
    assert not Path(held_marker_path(str(lock_dir))).exists()
    assert read_last_task(str(lock_dir))["state"] == "done"

    # operator_audit.jsonl strips forbidden content keys
    entry = append_operator_audit(
        str(lock_dir),
        action="queue_clear",
        task_id=tid,
        reason="operator verified",
        profile="default",
        extra={"prompt": secret_prompt, "answer": secret_answer, "file_content": "secret", "audit_id": "aud-1"},
    )
    assert entry["audit_id"] == "aud-1"
    raw_audit = Path(operator_audit_path(str(lock_dir))).read_text(encoding="utf-8")
    assert secret_prompt not in raw_audit
    assert secret_answer not in raw_audit
    assert "file_content" not in raw_audit


def test_c04_crash_recovery_submitted_false_vs_true_and_cross_process_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()
    dead_pid = 999999  # guaranteed non-existent PID

    # Case A: kill -9 BEFORE submit (in_flight=True, submitted=False) -> stale recoverable=True -> auto-recovers!
    lock_a = tmp_path / "crash_pre"
    lock_a.mkdir()
    (lock_a / "single_flight_state.json").write_text(
        json.dumps(
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": False,
                "task_id": "dead-pre-task",
                "target_id": "TAB1",
                "reason": None,
                "pid": dead_pid,
                "updated_at": time.time() - 60,
            }
        ),
        encoding="utf-8",
    )
    q_a = inspect_queue_state(str(lock_a))
    assert q_a["state"] == "stale"
    assert q_a["pid_alive"] == "dead"
    assert q_a["recoverable"] is True

    sess_a = FakePageSession(answer_text="recovered ok")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_a,
    )
    r_a = runner.invoke(cli, ["ask", "--json", "hello after crash"], env={"PAGE_CLI_HOME": str(lock_a)})
    assert r_a.exit_code == 0
    events_a = _parse_stderr_jsonl(r_a.stderr)
    rec_evs = [e for e in events_a if e["event"] == "stale_state_recovered"]
    assert len(rec_evs) == 1
    assert rec_evs[0]["pid"] == dead_pid
    assert rec_evs[0]["submitted"] is False

    # Case B: kill -9 AFTER submit (in_flight=True, submitted=True) -> stale recoverable=False -> new ask exits 4!
    lock_b = tmp_path / "crash_post"
    lock_b.mkdir()
    (lock_b / "single_flight_state.json").write_text(
        json.dumps(
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": True,
                "task_id": "dead-post-task",
                "target_id": "TAB1",
                "reason": None,
                "pid": dead_pid,
                "updated_at": time.time() - 60,
            }
        ),
        encoding="utf-8",
    )
    q_b = inspect_queue_state(str(lock_b))
    assert q_b["state"] == "stale"
    assert q_b["pid_alive"] == "dead"
    assert q_b["submitted"] is True
    assert q_b["recoverable"] is False

    r_b = runner.invoke(cli, ["ask", "--json", "should fail 4"], env={"PAGE_CLI_HOME": str(lock_b)})
    assert r_b.exit_code == 4
    env_b = json.loads(r_b.stdout.strip())
    assert env_b["state"] == "busy"
    assert env_b["reason"] == "queue_held"
    assert env_b["held_task_id"] == "dead-post-task"
    # Queue state still reports stale (not overwritten)
    assert inspect_queue_state(str(lock_b))["state"] == "stale"

    # Case C: Cross-process OS lock fast-fail (<1s, exit 4, lock_busy, retry_after=5)
    lock_c = tmp_path / "cross_proc"
    g_parent = SingleFlightGuard(lock_dir=str(lock_c))
    g_parent.acquire("live-parent-task", target_id="TAB_LIVE")
    try:
        pkg_root = str(Path(__file__).resolve().parents[1])
        env_sub = os.environ.copy()
        env_sub["PYTHONPATH"] = pkg_root
        env_sub["PAGE_CLI_HOME"] = str(lock_c)
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "page_cli.cli", "ask", "--json", "concurrent"],
            env=env_sub,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        dt = time.monotonic() - t0
        assert proc.returncode == 4
        assert dt < 5.0
        sub_env = json.loads(proc.stdout.strip())
        _assert_valid_envelope(sub_env, expected_state="busy")
        assert sub_env["reason"] == "lock_busy"
        assert sub_env["retry_after"] == 5
        assert sub_env["held_task_id"] == "live-parent-task"
    finally:
        g_parent.release(release_queue=True)


# ===========================================================================
# C05: Target Selection & Protected Conversation Gate
# ===========================================================================

def test_c05_opens_new_tab_when_no_app_tab_and_rejects_non_gemini(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner = CliRunner()
    opened_tabs: List[Tuple[int, str]] = []
    # Only an existing conversation tab (NO /app tab) -> MUST open new tab, NOT reuse!
    targets = [
        {"id": "EXISTING_CONV", "type": "page", "url": "https://gemini.google.com/app/oldconv999", "webSocketDebuggerUrl": "ws://127.0.0.1/old"},
        {"id": "NON_GEMINI", "type": "page", "url": "https://example.com/", "webSocketDebuggerUrl": "ws://127.0.0.1/ex"},
    ]
    sess = FakePageSession(answer_text="fresh tab answer")
    _patch_cdp(monkeypatch, targets, sess, opened_tabs=opened_tabs)

    r_ok = runner.invoke(cli, ["ask", "--json", "fresh question"], env={"PAGE_CLI_HOME": str(tmp_path / "newtab")})
    assert r_ok.exit_code == 0
    assert opened_tabs == [(9322, ADAPTER["url"])]
    assert json.loads(r_ok.stdout.strip())["target_id"] == "NEW_APP_TAB"

    # Explicit --target-id pointing to non-Gemini page -> exit 3 target_not_gemini
    sess_ng = FakePageSession()
    _patch_cdp(monkeypatch, targets, sess_ng)
    r_ng = runner.invoke(
        cli,
        ["ask", "--json", "--target-id", "NON_GEMINI", "hi"],
        env={"PAGE_CLI_HOME": str(tmp_path / "nongem")},
    )
    assert r_ng.exit_code == 3
    env_ng = json.loads(r_ng.stdout.strip())
    assert env_ng["classification"] == "adapter_broken"
    assert env_ng["reason"] == "target_not_gemini"
    assert sess_ng.commands == []


def test_c05_protected_conversation_refused_in_all_paths_and_pre_input_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()
    fake_targets = [
        {"id": "PROT_TAB", "type": "page", "url": PROTECTED_URL, "webSocketDebuggerUrl": "ws://127.0.0.1/prot"},
        {"id": "SAFE_TAB", "type": "page", "url": "https://gemini.google.com/app/safe1234", "webSocketDebuggerUrl": "ws://127.0.0.1/safe"},
    ]
    sess = FakePageSession()
    _patch_cdp(monkeypatch, fake_targets, sess)

    # 1. ask targeting protected tab -> exit 3 protected_conversation, ZERO CDP commands!
    r_ask = runner.invoke(
        cli,
        ["ask", "--json", "--target-id", "PROT_TAB", "do not send"],
        env={
            "PAGE_CLI_HOME": str(tmp_path / "p_ask"),
            "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
        },
    )
    assert r_ask.exit_code == 3
    env_ask = json.loads(r_ask.stdout.strip())
    assert env_ask["classification"] == "protected_conversation"
    assert env_ask["reason"] == "protected_conversation"
    assert sess.commands == []
    events_ask = _parse_stderr_jsonl(r_ask.stderr)
    assert any(e["event"] == "protected_conversation_refused" and e["conversation_id"] == PROTECTED_ID for e in events_ask)

    # 2. resume targeting protected tab -> exit 3 protected_conversation, ZERO CDP commands!
    r_res = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", "t-prot", "--target-id", "PROT_TAB", "--marker", "m"],
        env={
            "PAGE_CLI_HOME": str(tmp_path / "p_res"),
            "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
        },
    )
    assert r_res.exit_code == 3
    assert json.loads(r_res.stdout.strip())["classification"] == "protected_conversation"
    assert sess.commands == []

    # 3. continue targeting protected URL -> TargetSelectionError(protected_conversation)
    with pytest.raises(TargetSelectionError) as exc_cont:
        select_target_for_continue(
            9322,
            conversation_url=PROTECTED_URL,
            protected_ids=(PROTECTED_ID,),
            list_targets_fn=lambda p: fake_targets,
        )
    assert exc_cont.value.classification == "protected_conversation"

    # 4. new targeting protected tab -> TargetSelectionError(protected_conversation); new_tab=True opens fresh tab
    with pytest.raises(TargetSelectionError) as exc_new:
        select_target_for_new(
            9322,
            target_id="PROT_TAB",
            new_tab=False,
            protected_ids=(PROTECTED_ID,),
            list_targets_fn=lambda p: fake_targets,
        )
    assert exc_new.value.classification == "protected_conversation"
    created, is_new = select_target_for_new(
        9322,
        target_id="PROT_TAB",
        new_tab=True,
        protected_ids=(PROTECTED_ID,),
        list_targets_fn=lambda p: fake_targets,
        new_target_fn=lambda p, u: {"id": "FRESH", "url": u, "webSocketDebuggerUrl": "ws://127.0.0.1/fresh"},
    )
    assert is_new is True and created["id"] == "FRESH"

    # 5. list skips protected tab automatically, refuses explicit protected --target-id, filters protected entries
    chosen = select_target_for_list(9322, protected_ids=(PROTECTED_ID,), list_targets_fn=lambda p: fake_targets)
    assert chosen["id"] == "SAFE_TAB"
    with pytest.raises(TargetSelectionError) as exc_list:
        select_target_for_list(
            9322,
            target_id="PROT_TAB",
            protected_ids=(PROTECTED_ID,),
            list_targets_fn=lambda p: fake_targets,
        )
    assert exc_list.value.classification == "protected_conversation"
    kept, excluded = filter_list_conversations(
        [
            {"conversation_id": PROTECTED_ID, "url": PROTECTED_URL, "title": "Protected"},
            {"conversation_id": "safe1234", "url": "https://gemini.google.com/app/safe1234", "title": "Safe"},
        ],
        protected_ids=(PROTECTED_ID,),
    )
    assert excluded == 1
    assert len(kept) == 1 and kept[0]["conversation_id"] == "safe1234"

    # 6. Post-attach DOM gate fires BEFORE any input/click (redirected to protected URL, wrong account, or dialog)
    for label, kw, exp_cls, exp_rsn in (
        ("redirect_protected", {"url": PROTECTED_URL}, "protected_conversation", "protected_conversation"),
        ("wrong_account", {"account_ok": False, "wrong_account": True}, "account_guard", "account_guard"),
        ("confirm_dialog", {"dialogs": True}, "safety_stop", "confirmation_blocked"),
    ):
        s_gate = FakePageSession(**kw)
        _patch_cdp(
            monkeypatch,
            [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
            s_gate,
        )
        r_g = runner.invoke(
            cli,
            ["ask", "--json", "blocked"],
            env={
                "PAGE_CLI_HOME": str(tmp_path / f"g_{label}"),
                "PAGE_CLI_PROTECTED_CONVERSATIONS": PROTECTED_ID,
            },
        )
        assert r_g.exit_code == 3, label
        env_g = json.loads(r_g.stdout.strip())
        assert env_g["classification"] == exp_cls
        assert env_g["reason"] == exp_rsn
        assert not any(m.startswith("Input.") for m, _ in s_gate.commands), f"{label} touched Input!"


# ===========================================================================
# C06: Resume Hardening & Telemetry Pre-check
# ===========================================================================

def test_c06_resume_anchor_fallback_and_missing_marker_64(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner = CliRunner()
    _fast_resume_sleep(monkeypatch)
    lock_dir = tmp_path / "res_anchor"

    # Hold queue WITHOUT held_marker.txt -> resume with no prompt/marker exits 64 AND keeps queue held!
    g = SingleFlightGuard(lock_dir=str(lock_dir))
    g.acquire("task-nomarker", target_id="TAB_R")
    g.mark_hold_queue("turn_timeout", target_id="TAB_R")
    g.release(release_queue=False)

    r_64 = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", "task-nomarker"],
        env={"PAGE_CLI_HOME": str(lock_dir)},
    )
    assert r_64.exit_code == 64
    env_64 = json.loads(r_64.stdout.strip())
    assert env_64["classification"] == "usage"
    assert env_64["reason"] == "marker_unknown"
    assert env_64["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"

    # Now write held_marker.txt -> resume with NO prompt reads anchor from held_marker.txt -> DONE!
    write_held_marker(str(lock_dir), "anchor_from_file")
    sess = FakePageSession(
        url="https://gemini.google.com/app/conv_r",
        answers_initial=1,
        answer_text="Resumed via held_marker!",
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_R", "type": "page", "url": "https://gemini.google.com/app/conv_r", "webSocketDebuggerUrl": "ws://127.0.0.1/r"}],
        sess,
    )
    r_ok = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", "task-nomarker"],
        env={"PAGE_CLI_HOME": str(lock_dir)},
    )
    assert r_ok.exit_code == 0
    env_ok = json.loads(r_ok.stdout.strip())
    _assert_valid_envelope(env_ok, expected_state="done")
    assert env_ok["answer"] == "Resumed via held_marker!"
    assert env_ok["resume"] is True
    assert inspect_queue_state(str(lock_dir))["state"] == "idle"
    assert not Path(held_marker_path(str(lock_dir))).exists()
    # Strictly read-only: zero Input.* and zero Page.navigate
    assert not any(m.startswith("Input.") or m == "Page.navigate" for m, _ in sess.commands)


def test_c06_telemetry_precheck_fail_closed_before_send_and_native_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()

    # 1. @Gembridge prompt with NO configured audit_log -> rejected BEFORE send (exit 3, queue_released=True)
    sess1 = FakePageSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess1,
    )
    r1 = runner.invoke(
        cli,
        ["ask", "--json", "@Gembridge check files"],
        env={"PAGE_CLI_HOME": str(tmp_path / "t1")},
    )
    assert r1.exit_code == 3
    env1 = json.loads(r1.stdout.strip())
    _assert_valid_envelope(env1, expected_state="error")
    assert env1["reason"] == "gateway_telemetry_unavailable"
    assert env1["queue_released"] is True
    assert not any(m.startswith("Input.") for m, _ in sess1.commands)
    assert inspect_queue_state(str(tmp_path / "t1"))["state"] == "idle"

    # 2. --gateway-telemetry native with missing events_log -> rejected BEFORE send (exit 3)
    sess2 = FakePageSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess2,
    )
    r2 = runner.invoke(
        cli,
        ["ask", "--json", "--gateway-telemetry", "native", "run tool"],
        env={"PAGE_CLI_HOME": str(tmp_path / "t2")},
    )
    assert r2.exit_code == 3
    assert json.loads(r2.stdout.strip())["reason"] == "gateway_telemetry_unavailable"
    assert not any(m.startswith("Input.") for m, _ in sess2.commands)

    # 3. --gateway-telemetry native with valid events file -> subscribes & succeeds
    ev_file = tmp_path / "events.jsonl"
    ev_file.write_text("", encoding="utf-8")
    sess3 = FakePageSession(answer_text="native telemetry ok")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess3,
    )
    r3 = runner.invoke(
        cli,
        ["ask", "--json", "--gateway-telemetry", "native", "--gateway-events", str(ev_file), "run tool"],
        env={"PAGE_CLI_HOME": str(tmp_path / "t3")},
    )
    assert r3.exit_code == 0
    evs3 = _parse_stderr_jsonl(r3.stderr)
    sub_evs = [e for e in evs3 if e["event"] == "gateway_subscribed"]
    assert len(sub_evs) == 1 and sub_evs[0]["kind"] == "native"


def test_c06_resume_telemetry_unavailable_unknown_and_in_flight_tool_veto(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()
    _fast_resume_sleep(monkeypatch)
    lock_dir = tmp_path / "res_tel"

    # Set up held queue + last_task with telemetry_kind="native"
    tid = "task-res-tel"
    g = SingleFlightGuard(lock_dir=str(lock_dir))
    g.acquire(tid, target_id="TAB_T")
    g.mark_hold_queue("turn_timeout", target_id="TAB_T")
    g.release(release_queue=False)
    write_held_marker(str(lock_dir), "tool_prompt")
    write_last_task(
        str(lock_dir),
        task_id=tid,
        state="unknown",
        target_id="TAB_T",
        conversation_url="https://gemini.google.com/app/conv_t",
        mode="task",
        profile="default",
        telemetry_kind="native",
    )

    sess = FakePageSession(
        url="https://gemini.google.com/app/conv_t",
        answers_initial=1,
        answer_text="Tool final answer",
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_T", "type": "page", "url": "https://gemini.google.com/app/conv_t", "webSocketDebuggerUrl": "ws://127.0.0.1/t"}],
        sess,
    )

    # 1. Resume with unavailable telemetry (events_log unset) -> direct UNKNOWN exit 2, queue held, no CDP attach!
    r_unavail = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", tid],
        env={"PAGE_CLI_HOME": str(lock_dir)},
    )
    assert r_unavail.exit_code == 2
    env_u = json.loads(r_unavail.stdout.strip())
    _assert_valid_envelope(env_u, expected_state="unknown")
    assert env_u["reason"] == "gateway_telemetry_unavailable"
    assert env_u["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"
    assert any(e["event"] == "unknown" for e in _parse_stderr_jsonl(r_unavail.stderr))
    assert sess.commands == []  # zero send, zero navigation, zero page attach!

    # 2. Resume with in-flight tool veto: tool is started, finishes on probe #3 -> blocks DONE until finished!
    tel = InMemoryGatewayTelemetry(healthy=True)
    tel.push(GatewayEvent(task_id=tid, call_id="c-1", phase="started", observed_at_monotonic_ms=10.0, tool_hint="pytest"))

    def _finish_tool_later(s: FakePageSession, call_n: int) -> None:
        if call_n == 3:
            tel.push(GatewayEvent(task_id=tid, call_id="c-1", phase="finished", observed_at_monotonic_ms=20.0, tool_hint="pytest"))
        return None

    sess2 = FakePageSession(
        url="https://gemini.google.com/app/conv_t",
        answers_initial=1,
        answer_text="Tool final answer",
        probe_hook=_finish_tool_later,
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_T", "type": "page", "url": "https://gemini.google.com/app/conv_t", "webSocketDebuggerUrl": "ws://127.0.0.1/t"}],
        sess2,
    )
    monkeypatch.setattr(cli_mod, "_create_telemetry", lambda kind, cfg: (tel, True, None))

    r_veto_ok = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", tid],
        env={"PAGE_CLI_HOME": str(lock_dir)},
    )
    assert r_veto_ok.exit_code == 0
    # Because tool was in-flight for probes 1..3, it could NOT complete on probe 3; needed >= 6 probes!
    assert sess2._probe_calls >= 6
    evs_v = _parse_stderr_jsonl(r_veto_ok.stderr)
    assert any(e["event"] == "gateway_tool_started" and e["call_id"] == "c-1" for e in evs_v)
    assert any(e["event"] == "gateway_tool_terminal" and e["call_id"] == "c-1" for e in evs_v)
    assert inspect_queue_state(str(lock_dir))["state"] == "idle"


def test_c06_resume_preserves_held_queue_on_any_failure_releases_only_on_done(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()
    _fast_resume_sleep(monkeypatch)
    lock_dir = tmp_path / "res_hold"
    tid = "task-hold-strict"

    # Initial held state
    g = SingleFlightGuard(lock_dir=str(lock_dir))
    g.acquire(tid, target_id="TAB_H")
    g.mark_hold_queue("turn_timeout", target_id="TAB_H")
    g.release(release_queue=False)
    write_held_marker(str(lock_dir), "strict_anchor")

    # Failure 1: target_not_found (exit 3) -> MUST keep queue held!
    _patch_cdp(monkeypatch, [], FakePageSession())
    r1 = runner.invoke(cli, ["ask", "--json", "--resume-task-id", tid], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r1.exit_code == 3
    assert json.loads(r1.stdout.strip())["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"
    assert read_held_marker(str(lock_dir)) == "strict_anchor"

    # Failure 2: account_guard (exit 3) -> MUST keep queue held!
    sess_bad_acct = FakePageSession(url="https://gemini.google.com/app/conv_h", account_ok=False, wrong_account=True)
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_H", "type": "page", "url": "https://gemini.google.com/app/conv_h", "webSocketDebuggerUrl": "ws://127.0.0.1/h"}],
        sess_bad_acct,
    )
    r2 = runner.invoke(cli, ["ask", "--json", "--resume-task-id", tid], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r2.exit_code == 3
    assert json.loads(r2.stdout.strip())["classification"] == "account_guard"
    assert json.loads(r2.stdout.strip())["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"

    # Failure 3: round_binding_failed (exit 3) -> MUST keep queue held!
    sess_no_echo = FakePageSession(url="https://gemini.google.com/app/conv_h", echo_present=False, answers_initial=1)
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_H", "type": "page", "url": "https://gemini.google.com/app/conv_h", "webSocketDebuggerUrl": "ws://127.0.0.1/h"}],
        sess_no_echo,
    )
    r3 = runner.invoke(cli, ["ask", "--json", "--resume-task-id", tid], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r3.exit_code == 3
    assert json.loads(r3.stdout.strip())["classification"] == "round_binding_failed"
    assert json.loads(r3.stdout.strip())["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"

    # Failure 4: readback_mismatch (exit 2 UNKNOWN) -> MUST keep queue held + emit unknown event!
    sess_mm = FakePageSession(url="https://gemini.google.com/app/conv_h", answers_initial=1, readback_mismatch=True)
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_H", "type": "page", "url": "https://gemini.google.com/app/conv_h", "webSocketDebuggerUrl": "ws://127.0.0.1/h"}],
        sess_mm,
    )
    r4 = runner.invoke(cli, ["ask", "--json", "--resume-task-id", tid], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r4.exit_code == 2
    assert json.loads(r4.stdout.strip())["queue_released"] is False
    assert any(e["event"] == "unknown" for e in _parse_stderr_jsonl(r4.stderr))
    assert inspect_queue_state(str(lock_dir))["state"] == "held"

    # Any new ask is STILL blocked with exit 4 (queue_held)
    r_blocked = runner.invoke(cli, ["ask", "--json", "new question"], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r_blocked.exit_code == 4
    assert json.loads(r_blocked.stdout.strip())["reason"] == "queue_held"

    # Finally: DONE releases queue and deletes held_marker!
    sess_done = FakePageSession(url="https://gemini.google.com/app/conv_h", answers_initial=1, answer_text="Finally done")
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_H", "type": "page", "url": "https://gemini.google.com/app/conv_h", "webSocketDebuggerUrl": "ws://127.0.0.1/h"}],
        sess_done,
    )
    r_done = runner.invoke(cli, ["ask", "--json", "--resume-task-id", tid], env={"PAGE_CLI_HOME": str(lock_dir)})
    assert r_done.exit_code == 0
    assert json.loads(r_done.stdout.strip())["queue_released"] is True
    assert inspect_queue_state(str(lock_dir))["state"] == "idle"
    assert not Path(held_marker_path(str(lock_dir))).exists()


def test_c02_c03_send_unknown_holds_queue_and_subprocess_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()
    lock_dir = tmp_path / "send_unk"
    trace_file = tmp_path / "send_unk_trace.json"
    sess = FakePageSession(send_click_raises=RuntimeError("ws dropped mid-click"))
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess,
    )
    r = runner.invoke(
        cli,
        ["ask", "--json", "--trace-out", str(trace_file), "mid click prompt"],
        env={"PAGE_CLI_HOME": str(lock_dir)},
    )
    assert r.exit_code == 2
    env = json.loads(r.stdout.strip())
    _assert_valid_envelope(env, expected_state="unknown")
    assert env["reason"] == "send_unknown"
    assert env["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"
    assert read_held_marker(str(lock_dir)) == "mid click prompt"
    assert trace_file.exists()

    # Subprocess exit-code smoke tests (0 for --version, 64 for usage error & bad config)
    pkg_root = str(Path(__file__).resolve().parents[1])
    sub_env = os.environ.copy()
    sub_env["PYTHONPATH"] = pkg_root
    sub_env["PAGE_CLI_HOME"] = str(tmp_path / "subproc_home")

    p_ver = subprocess.run(
        [sys.executable, "-m", "page_cli.cli", "--version"],
        env=sub_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert p_ver.returncode == 0
    assert p_ver.stdout.strip() == f"page-cli {__version__}"

    p_usage = subprocess.run(
        [sys.executable, "-m", "page_cli.cli", "ask", "--json"],
        env=sub_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert p_usage.returncode == 64
    usage_obj = json.loads(p_usage.stdout.strip())
    _assert_valid_envelope(usage_obj, expected_state="error")
    assert usage_obj["classification"] == "usage"
    assert "Traceback" not in p_usage.stderr


def test_c06_resume_structured_jsonl_file_in_flight_veto_and_seq_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner = CliRunner()
    _fast_resume_sleep(monkeypatch)
    lock_dir = tmp_path / "res_native_file"
    tid = "task-native-file"
    ev_path = tmp_path / "native_events.jsonl"
    # Pre-existing in-flight tool call (seq=1 started, no finished yet)
    ev_path.write_text(
        json.dumps({"seq": 1, "task_id": tid, "call_id": "tool-99", "phase": "started", "tool_hint": "read_file"}) + "\n",
        encoding="utf-8",
    )

    g = SingleFlightGuard(lock_dir=str(lock_dir))
    g.acquire(tid, target_id="TAB_NF")
    g.mark_hold_queue("turn_timeout", target_id="TAB_NF")
    g.release(release_queue=False)
    write_held_marker(str(lock_dir), "native_anchor")

    # Append seq=3 (SKIPPING seq=2!) on probe #2 -> fail-closed sequence gap -> UNKNOWN exit 2, queue held!
    def _inject_gap(s: FakePageSession, call_n: int) -> None:
        if call_n == 2:
            with open(ev_path, "a", encoding="utf-8") as f:
                f.write(
                    json.dumps({"seq": 3, "task_id": tid, "call_id": "tool-99", "phase": "finished"}) + "\n"
                )
        return None

    sess = FakePageSession(
        url="https://gemini.google.com/app/conv_nf",
        answers_initial=1,
        answer_text="should be vetoed by gap",
        probe_hook=_inject_gap,
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "TAB_NF", "type": "page", "url": "https://gemini.google.com/app/conv_nf", "webSocketDebuggerUrl": "ws://127.0.0.1/nf"}],
        sess,
    )
    r_gap = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", tid, "--gateway-telemetry", "native", "--gateway-events", str(ev_path)],
        env={"PAGE_CLI_HOME": str(lock_dir)},
    )
    assert r_gap.exit_code == 2
    env_gap = json.loads(r_gap.stdout.strip())
    _assert_valid_envelope(env_gap, expected_state="unknown")
    assert env_gap["reason"] == "tool_still_in_flight"
    assert env_gap["queue_released"] is False
    assert inspect_queue_state(str(lock_dir))["state"] == "held"
    evs = _parse_stderr_jsonl(r_gap.stderr)
    assert any(e["event"] == "gateway_telemetry_gap" and "sequence_gap:1->3" in str(e.get("reason")) for e in evs)


def test_c06_s1_native_telemetry_defaults_and_auto_alignment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from page_cli.gateway_telemetry import (
        DEFAULT_NATIVE_EVENTS_LOG,
        GemBridgeAuditTelemetry,
        StructuredJsonlTelemetry,
        default_native_events_log,
    )

    # 1. Default native events path honors GATEWAY_HOME / LOCALAPPDATA and never points to legacy gb-home
    custom_home = tmp_path / "gw-home"
    expected_from_env = os.path.join(os.path.abspath(str(custom_home)), "logs", "telemetry_events.jsonl")
    assert default_native_events_log({"GATEWAY_HOME": str(custom_home)}) == expected_from_env

    if os.name == "nt":
        fake_local = tmp_path / "localappdata"
        expected_win = os.path.join(
            os.path.abspath(str(fake_local)),
            "gemini-page-gateway",
            "logs",
            "telemetry_events.jsonl",
        )
        assert default_native_events_log({"LOCALAPPDATA": str(fake_local)}) == expected_win

    assert "gb-home" not in DEFAULT_NATIVE_EVENTS_LOG.lower()
    assert DEFAULT_NATIVE_EVENTS_LOG.endswith(os.path.join("logs", "telemetry_events.jsonl"))
    assert StructuredJsonlTelemetry.DEFAULT_EVENTS_LOG == DEFAULT_NATIVE_EVENTS_LOG
    assert StructuredJsonlTelemetry.DEFAULT_HEALTH_URL == "http://127.0.0.1:8790/health"
    assert GemBridgeAuditTelemetry.DEFAULT_AUDIT_LOG == DEFAULT_NATIVE_EVENTS_LOG
    assert StructuredJsonlTelemetry().events_path == DEFAULT_NATIVE_EVENTS_LOG

    # 2. With gateway.events_log configured and ask.gateway_telemetry='auto', ask prefers native telemetry
    runner = CliRunner()
    ev_file = tmp_path / "telemetry_events.jsonl"
    ev_file.write_text("", encoding="utf-8")

    home_ok = tmp_path / "pcli_ok"
    home_ok.mkdir(parents=True, exist_ok=True)
    (home_ok / "config.json").write_text(
        json.dumps(
            {
                "default_profile": "default",
                "profiles": {
                    "default": {
                        "gateway": {
                            "events_log": str(ev_file),
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    sess_ok = FakePageSession(answer_text="auto native ok")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_ok,
    )
    r_ok = runner.invoke(
        cli,
        ["ask", "--json", "check workspace"],
        env={"PAGE_CLI_HOME": str(home_ok)},
    )
    assert r_ok.exit_code == 0
    evs_ok = _parse_stderr_jsonl(r_ok.stderr)
    sub_ok = [e for e in evs_ok if e["event"] == "gateway_subscribed"]
    assert len(sub_ok) == 1 and sub_ok[0]["kind"] == "native"

    # 3. Auto mode with configured but missing events_log fails closed BEFORE send (exit 3)
    sess_missing = FakePageSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_missing,
    )
    r_missing = runner.invoke(
        cli,
        ["ask", "--json", "check workspace"],
        env={
            "PAGE_CLI_HOME": str(tmp_path / "pcli_missing"),
            "PAGE_CLI_GATEWAY_EVENTS_LOG": str(tmp_path / "does_not_exist.jsonl"),
        },
    )
    assert r_missing.exit_code == 3
    env_m = json.loads(r_missing.stdout.strip())
    _assert_valid_envelope(env_m, expected_state="error")
    assert env_m["reason"] == "gateway_telemetry_unavailable"
    assert not any(m.startswith("Input.") for m, _ in sess_missing.commands)


def test_send_enables_focus_emulation_and_ric_shim_and_restores(monkeypatch, tmp_path: Path) -> None:
    """Hidden/minimized tabs must receive focus emulation + bounded requestIdleCallback shim before send click, and restore both on exit."""
    runner = CliRunner()
    evals: List[str] = []
    ric_active = {"patched": False}

    class _TrackingSession(FakePageSession):
        def evaluate(self, expression: str, await_promise: bool = False) -> Any:
            evals.append(expression)
            if "__pageCliRicShim" in expression and "delete window.__pageCliRicShim" in expression:
                was_patched = ric_active["patched"]
                ric_active["patched"] = False
                return {"restored": was_patched}
            if "__pageCliRicShim" in expression and "window.__pageCliRicShim = {" in expression:
                ric_active["patched"] = True
                return {"vis": "visible", "patched": True}
            return super().evaluate(expression, await_promise=await_promise)

    sess = _TrackingSession(answer_text="minimized ok")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess,
    )
    res = runner.invoke(
        cli,
        ["ask", "--json", "--mode", "chat", "hello minimized"],
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_min")},
    )
    assert res.exit_code == 0, res.output
    emul_cmds = [(m, p) for m, p in sess.commands if m == "Emulation.setFocusEmulationEnabled"]
    assert emul_cmds == [
        ("Emulation.setFocusEmulationEnabled", {"enabled": True}),
        ("Emulation.setFocusEmulationEnabled", {"enabled": False}),
    ]
    # Focus emulation must be enabled BEFORE Input.dispatchMouseEvent and restored AFTER
    first_emul_idx = next(i for i, (m, _) in enumerate(sess.commands) if m == "Emulation.setFocusEmulationEnabled")
    send_click_idx = next(i for i, (m, _) in enumerate(sess.commands) if m == "Input.dispatchMouseEvent")
    last_emul_idx = max(i for i, (m, _) in enumerate(sess.commands) if m == "Emulation.setFocusEmulationEnabled")
    assert first_emul_idx < send_click_idx < last_emul_idx
    install_idxs = [i for i, e in enumerate(evals) if "window.__pageCliRicShim = {" in e]
    restore_idxs = [i for i, e in enumerate(evals) if "delete window.__pageCliRicShim" in e]
    assert len(install_idxs) == 1
    assert len(restore_idxs) == 1
    assert install_idxs[0] < restore_idxs[0]
    assert ric_active["patched"] is False
    evs = _parse_stderr_jsonl(res.stderr)
    send_ev = next(e for e in evs if e["event"] == "send_target")
    assert send_ev["focus_emulated"] is True
    assert send_ev["visibility_state"] == "visible"
    assert send_ev["ric_patched"] is True
    assert send_ev["ric_active"] is True


def test_send_restores_ric_shim_and_focus_emulation_on_error(monkeypatch, tmp_path: Path) -> None:
    """Even when send click raises an error, both rIC shim and focus emulation must be restored on exit."""
    from cli_anything.chrome.utils.cdp import CDPError

    runner = CliRunner()
    ric_active = {"patched": False}
    restore_calls = {"count": 0}

    class _FailingSendSession(FakePageSession):
        def evaluate(self, expression: str, await_promise: bool = False) -> Any:
            if "__pageCliRicShim" in expression and "delete window.__pageCliRicShim" in expression:
                restore_calls["count"] += 1
                ric_active["patched"] = False
                return {"restored": True}
            if "__pageCliRicShim" in expression and "window.__pageCliRicShim = {" in expression:
                ric_active["patched"] = True
                return {"vis": "visible", "patched": True}
            return super().evaluate(expression, await_promise=await_promise)

    sess = _FailingSendSession(send_click_raises=CDPError("mouse dispatch boom"))
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess,
    )
    res = runner.invoke(
        cli,
        ["ask", "--json", "--mode", "chat", "hello error restore"],
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_err_restore")},
    )
    assert res.exit_code == 2
    assert restore_calls["count"] == 1
    assert ric_active["patched"] is False
    emul_cmds = [(m, p) for m, p in sess.commands if m == "Emulation.setFocusEmulationEnabled"]
    assert emul_cmds == [
        ("Emulation.setFocusEmulationEnabled", {"enabled": True}),
        ("Emulation.setFocusEmulationEnabled", {"enabled": False}),
    ]


def test_send_tolerates_focus_emulation_cdp_error(monkeypatch, tmp_path: Path) -> None:
    """Emulation.setFocusEmulationEnabled CDPError must not block sending."""
    from cli_anything.chrome.utils.cdp import CDPError

    runner = CliRunner()

    class _NoEmulSession(FakePageSession):
        def send(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
            if method == "Emulation.setFocusEmulationEnabled":
                raise CDPError("Emulation domain unsupported")
            return super().send(method, params=params, timeout=timeout)

    sess = _NoEmulSession(answer_text="fallback ok")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess,
    )
    res = runner.invoke(
        cli,
        ["ask", "--json", "hello fallback"],
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_noemul")},
    )
    assert res.exit_code == 0, res.output
    evs = _parse_stderr_jsonl(res.stderr)
    send_ev = next(e for e in evs if e["event"] == "send_target")
    assert send_ev["focus_emulated"] is False


def test_multiline_prompt_quill_innertext_and_marker(monkeypatch, tmp_path: Path) -> None:
    """Multi-line prompts inserted into Quill expand \\n to \\n\\n in innerText and must not trigger input_failed."""
    from page_cli.cli import compute_prompt_marker

    multiline_prompt = (
        "[Console room] main group (group, big)\n"
        "[From] Alice (alice)\n\n"
        "@Gemini test: please reply with one line CONSOLE-RT03-OK\n\n"
        "Reply in full."
    )
    # Marker must be single-line so it matches user-query.textContent (which strips <p> boundaries)
    assert "\n" not in compute_prompt_marker(multiline_prompt)
    assert compute_prompt_marker(multiline_prompt) == "[Console room] main group (group, big)"

    class _QuillSession(FakePageSession):
        def send(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
            if method == "Input.insertText":
                raw = str((params or {}).get("text") or "")
                # Simulate Chromium innerText over Quill <p> paragraphs (\n -> \n\n, blank -> \n\n\n\n)
                self.composer_text += raw.replace("\n", "\n\n")
                self.commands.append((method, dict(params or {})))
                return {}
            return super().send(method, params=params, timeout=timeout)

    runner = CliRunner()
    sess = _QuillSession(answer_text="CONSOLE-RT03-OK")
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess,
    )
    res = runner.invoke(
        cli,
        ["ask", "--json", "--file", "-"],
        input=multiline_prompt,
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_ml")},
    )
    assert res.exit_code == 0, res.output
    env = json.loads(res.stdout.strip())
    assert env["state"] == "done"
    assert env["answer"] == "CONSOLE-RT03-OK"


def test_open_task_waits_for_new_tab_navigation_from_about_blank(monkeypatch, tmp_path: Path) -> None:
    """Newly created /app tabs briefly report location.href='about:blank' before commit; open_task must wait instead of failing adapter_broken."""
    from page_cli.cli import DriverError, open_task

    class _NavigatingSession(FakePageSession):
        def __init__(self, urls: List[str]) -> None:
            super().__init__(answer_text="nav ok")
            self._urls = list(urls)
            self._idx = 0

        def evaluate(self, expression: str, await_promise: bool = False) -> Any:
            if "placeholder:" in expression:
                cur_url = self._urls[min(self._idx, len(self._urls) - 1)]
                self._idx += 1
                ready = "complete" if cur_url.startswith("https://gemini.google.com/app") else "loading"
                return {
                    "url": cur_url,
                    "title": "Google Gemini" if ready == "complete" else "",
                    "ready": ready,
                    "prompt": ready == "complete",
                    "task": ready == "complete",
                    "chat": ready == "complete",
                    "answers": 0,
                    "placeholder": "Ask Gemini",
                    "account": True,
                    "wrong": False,
                    "captcha": False,
                    "quota": False,
                    "dialogs": False,
                }
            return super().evaluate(expression, await_promise=await_promise)

    monkeypatch.setattr("page_cli.cli.time.sleep", lambda *_a, **_kw: None)
    sess_ok = _NavigatingSession(["about:blank", "about:blank", "https://gemini.google.com/app"])
    st = open_task(sess_ok, timeout=5)
    assert st["url"] == "https://gemini.google.com/app"
    assert sess_ok._idx == 3

    # Settled non-Gemini URL must still fail immediately on first check
    sess_bad = _NavigatingSession(["https://example.com"])
    try:
        open_task(sess_bad, timeout=5)
        raise AssertionError("expected DriverError for non-Gemini URL")
    except DriverError as exc:
        assert exc.classification == "adapter_broken"
        assert sess_bad._idx == 1


def test_send_confirm_tolerates_transient_cdp_error_and_fails_closed_on_disconnect(monkeypatch, tmp_path: Path) -> None:
    """Transient CDPError during post-click confirmation retries; lost CDP connection exits 2 (send_unconfirmed), never 3 (internal)."""
    from cli_anything.chrome.utils.cdp import CDPError

    runner = CliRunner()

    class _TransientConfirmSession(FakePageSession):
        def __init__(self) -> None:
            super().__init__(answer_text="transient confirm ok")
            self.confirm_calls = 0

        def evaluate(self, expression: str, await_promise: bool = False) -> Any:
            if "promptEcho:" in expression:
                self.confirm_calls += 1
                if self.confirm_calls == 1:
                    raise CDPError("page JS error: Execution context was destroyed")
            return super().evaluate(expression, await_promise=await_promise)

    monkeypatch.setattr("page_cli.cli.time.sleep", lambda *_a, **_kw: None)
    sess_ok = _TransientConfirmSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_ok,
    )
    r_ok = runner.invoke(
        cli,
        ["ask", "--json", "transient test"],
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_trans")},
    )
    assert r_ok.exit_code == 0, r_ok.output
    assert sess_ok.confirm_calls >= 2
    assert json.loads(r_ok.stdout.strip())["answer"] == "transient confirm ok"

    class _DisconnectConfirmSession(FakePageSession):
        def evaluate(self, expression: str, await_promise: bool = False) -> Any:
            if "promptEcho:" in expression:
                raise CDPError("CDP connection lost while waiting for Runtime.evaluate")
            return super().evaluate(expression, await_promise=await_promise)

    sess_dc = _DisconnectConfirmSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess_dc,
    )
    r_dc = runner.invoke(
        cli,
        ["ask", "--json", "disconnect test"],
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_dc")},
    )
    assert r_dc.exit_code == 2, r_dc.output
    env_dc = json.loads(r_dc.stdout.strip())
    _assert_valid_envelope(env_dc, expected_state="unknown")
    assert env_dc["reason"] == "send_unconfirmed"
    assert env_dc["queue_released"] is False


def test_multiline_prompt_normalization_fail_closed_and_zwsp(monkeypatch, tmp_path: Path) -> None:
    """Normalization strips Quill zero-width artifacts and CRLF, but fails closed (input_failed, no send) on truncated multiline input."""
    from page_cli.cli import _normalize_editor_text

    assert _normalize_editor_text("line1\r\n\r\nline2\u200b\n\ufeffline3") == "line1\nline2\nline3"
    assert _normalize_editor_text("a\nb") != _normalize_editor_text("a")

    class _TruncatingSession(FakePageSession):
        def send(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
            if method == "Input.insertText":
                raw = str((params or {}).get("text") or "")
                # Drop second line to simulate truncated editor input
                self.composer_text = raw.split("\n")[0]
                self.commands.append((method, dict(params or {})))
                return {}
            return super().send(method, params=params, timeout=timeout)

    runner = CliRunner()
    sess = _TruncatingSession()
    _patch_cdp(
        monkeypatch,
        [{"id": "APP1", "type": "page", "url": "https://gemini.google.com/app", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}],
        sess,
    )
    res = runner.invoke(
        cli,
        ["ask", "--json", "line 1\nline 2"],
        env={"PAGE_CLI_HOME": str(tmp_path / "pcli_trunc")},
    )
    assert res.exit_code == 3, res.output
    env = json.loads(res.stdout.strip())
    assert env["classification"] == "input_failed"
    assert env["queue_released"] is True
    assert not any(m == "Input.dispatchMouseEvent" for m, _ in sess.commands)


def test_resume_enables_and_restores_focus_emulation(monkeypatch, tmp_path: Path) -> None:
    """Read-only --resume-task-id must enable and restore CDP focus emulation so minimized tabs do not freeze DOM flush."""
    runner = CliRunner()
    home = tmp_path / "pcli_res_focus"
    sess = FakePageSession(
        url="https://gemini.google.com/app/conv123456",
        answers_initial=1,
        answer_text="resumed minimized ok",
        echo_present=True,
    )
    _patch_cdp(
        monkeypatch,
        [{"id": "TABR", "type": "page", "url": "https://gemini.google.com/app/conv123456", "webSocketDebuggerUrl": "ws://127.0.0.1/r"}],
        sess,
    )
    res = runner.invoke(
        cli,
        ["ask", "--json", "--resume-task-id", "task-res-1", "--target-id", "TABR", "--marker", "hello"],
        env={"PAGE_CLI_HOME": str(home)},
    )
    assert res.exit_code == 0, res.output
    emul_cmds = [(m, p) for m, p in sess.commands if m == "Emulation.setFocusEmulationEnabled"]
    assert emul_cmds == [
        ("Emulation.setFocusEmulationEnabled", {"enabled": True}),
        ("Emulation.setFocusEmulationEnabled", {"enabled": False}),
    ]
