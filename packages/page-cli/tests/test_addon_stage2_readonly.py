"""Stage 2 offline tests: quota, model readonly, sessions, logs, status/doctor extensions, account_guard retry."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from click.testing import CliRunner
import pytest

from page_cli.addon_readonly import (
    build_quota_object,
    map_model_label_to_key,
    probe_account_gate_with_retry,
    self_check_log_redaction,
)
from page_cli.cli import cli
import page_cli.cli as cli_mod
from page_cli.gateway_client import GatewayHTTPResponse
from page_cli.state_store import append_operator_audit, write_last_task


class _FakeSession:
    def __init__(
        self,
        *,
        url: str = "https://gemini.google.com/app",
        account_ok: bool = True,
        wrong_account: bool = False,
        quota_hit: bool = False,
        model_found: bool = True,
        model_aria: str = "打开模式选择器，当前模式为“Hydrogen”",
        model_text: str = "Hydrogen",
        sidebar_found: bool = True,
        sidebar_items: List[Dict[str, Any]] | None = None,
    ) -> None:
        self.url = url
        self.account_ok = account_ok
        self.wrong_account = wrong_account
        self.quota_hit = quota_hit
        self.model_found = model_found
        self.model_aria = model_aria
        self.model_text = model_text
        self.sidebar_found = sidebar_found
        self.sidebar_items = sidebar_items if sidebar_items is not None else [
            {"href": "/app/conv000001", "title": "First chat", "active": False, "updated_at": None},
            {"href": "/app/prot000001", "title": "Protected chat", "active": False, "updated_at": None},
        ]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def send(self, method: str, params=None):
        return {}

    def evaluate(self, expr: str, await_promise: bool = True):
        if "has_account_badge" in expr:
            return {
                "url": self.url,
                "title": "Gemini",
                "ready": "complete",
                "has_prompt": True,
                "has_account_badge": True,
                "account_ok": self.account_ok,
                "wrong_account": self.wrong_account,
            }
        if "quota_numeric" in expr:
            return {"url": self.url, "quota": self.quota_hit, "quota_numeric": None}
        if "aria_label" in expr and "model_button" in expr:
            return {
                "url": self.url,
                "found": self.model_found,
                "aria_label": self.model_aria if self.model_found else None,
                "text": self.model_text if self.model_found else None,
                "disabled": False,
            }
        if "container_found" in expr:
            return {"container_found": self.sidebar_found, "items": self.sidebar_items}
        return {}


def _target(tid="T1", url="https://gemini.google.com/app"):
    return {"id": tid, "type": "page", "url": url, "title": "Gemini", "webSocketDebuggerUrl": f"ws://127.0.0.1:9322/{tid}"}


def test_account_guard_retry_wrong_account_stops_immediately() -> None:
    calls = []

    def fake_probe(*args, **kwargs):
        calls.append(1)
        return {"ready": "interactive", "has_prompt": False, "account_ok": False, "wrong_account": True}

    gate, reason = probe_account_gate_with_retry(
        None,  # type: ignore
        max_wait_ms=6000,
        interval_ms=100,
        sleep_fn=lambda _: None,
        probe_fn=fake_probe,
    )
    assert reason == "account_guard"
    assert len(calls) == 1  # zero retries on wrong_account!


def test_account_guard_retry_recovers_after_hydration() -> None:
    attempts = [0]
    t = [0.0]

    def fake_probe(*args, **kwargs):
        attempts[0] += 1
        if attempts[0] < 3:
            return {"ready": "interactive", "has_prompt": False, "account_ok": False, "wrong_account": False}
        return {"ready": "complete", "has_prompt": True, "account_ok": True, "wrong_account": False}

    def fake_sleep(s: float):
        t[0] += s

    events = []
    gate, reason = probe_account_gate_with_retry(
        None,  # type: ignore
        max_wait_ms=2000,
        interval_ms=200,
        progress_cb=lambda a, e, r: events.append((a, e, r)),
        sleep_fn=fake_sleep,
        monotonic_fn=lambda: t[0],
        probe_fn=fake_probe,
    )
    assert reason is None
    assert attempts[0] == 3
    assert len(events) == 2


def test_account_guard_retry_exhausted_not_ready() -> None:
    t = [0.0]

    def fake_probe(*args, **kwargs):
        return {"ready": "interactive", "has_prompt": False, "account_ok": False, "wrong_account": False}

    gate, reason = probe_account_gate_with_retry(
        None,  # type: ignore
        max_wait_ms=500,
        interval_ms=200,
        sleep_fn=lambda s: t.__setitem__(0, t[0] + s),
        monotonic_fn=lambda: t[0],
        probe_fn=fake_probe,
    )
    assert reason == "account_guard_not_ready"


def test_quota_three_tiers_and_no_estimation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    # 1. Unknown tier (honest, never 0, exit 0)
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target()])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(quota_hit=False))
    r = CliRunner().invoke(cli, ["quota", "--json"], env=env)
    assert r.exit_code == 0
    d = json.loads(r.stdout.strip())
    assert d["schema"] == "page-cli/quota/v1"
    assert d["state"] == "ok"
    assert d["quota"]["state"] == "unknown"
    assert d["quota"]["remaining"] is None
    assert d["quota"]["used"] is None
    assert d["quota"]["limit"] is None
    assert "未知" in d["quota"]["detail"]

    # 2. Limit reached tier
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(quota_hit=True))
    r2 = CliRunner().invoke(cli, ["quota", "--json"], env=env)
    assert r2.exit_code == 0
    d2 = json.loads(r2.stdout.strip())
    assert d2["quota"]["state"] == "limit_reached"
    assert d2["quota"]["last_limit_event_at"] is not None

    # 3. Numeric tier via build_quota_object
    q_num = build_quota_object(
        {"quota": False, "quota_numeric": {"source": "page_banner", "unit": "requests", "remaining": 10, "used": 2, "limit": 12}},
        lock_dir=str(tmp_path / "home"),
    )
    assert q_num["state"] == "numeric"
    assert q_num["remaining"] == 10

    # 4. Page unreachable -> exit 3 error (NOT unknown!)
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [])
    r3 = CliRunner().invoke(cli, ["quota", "--json"], env=env)
    assert r3.exit_code == 3
    d3 = json.loads(r3.stdout.strip())
    assert d3["state"] == "error"


def test_model_readonly_and_unmapped_label(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target()])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(model_aria="打开模式选择器，当前模式为“Hydrogen”", model_text="Hydrogen"))

    r = CliRunner().invoke(cli, ["model", "--json"], env=env)
    assert r.exit_code == 0
    d = json.loads(r.stdout.strip())
    assert d["schema"] == "page-cli/model/v1"
    assert d["current_key"] == "hydrogen"
    assert d["current_label"] == "Hydrogen"

    # Unmapped label still returns exit 0 with raw label and current_key=None
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(model_aria="打开模式选择器，当前模式为“Mystery”", model_text="Mystery"))
    r2 = CliRunner().invoke(cli, ["model", "keep", "--json"], env=env)
    assert r2.exit_code == 0
    d2 = json.loads(r2.stdout.strip())
    assert d2["current_key"] is None
    assert d2["current_label"] == "Mystery"

    # Missing model button -> exit 3 adapter_broken
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(model_found=False))
    r3 = CliRunner().invoke(cli, ["model", "--json"], env=env)
    assert r3.exit_code == 3
    assert json.loads(r3.stdout.strip())["reason"] == "model_selector_missing"


def test_sessions_excludes_protected_and_reports_sidebar_not_rendered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {"PAGE_CLI_HOME": str(tmp_path / "home"), "PAGE_CLI_PROTECTED_CONVERSATIONS": "prot000001"}
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target()])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(sidebar_found=True))

    r = CliRunner().invoke(cli, ["sessions", "--limit", "10", "--json"], env=env)
    assert r.exit_code == 0
    d = json.loads(r.stdout.strip())
    assert d["schema"] == "page-cli/sessions/v1"
    assert d["excluded_protected"] == 1
    assert len(d["conversations"]) == 1
    assert d["conversations"][0]["conversation_id"] == "conv000001"
    assert d["conversations"][0]["updated_at"] is None
    assert d["conversations"][0]["time_source"] == "none"

    # Collapsed sidebar -> sidebar_not_rendered, exit 3
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeSession(sidebar_found=False))
    r2 = CliRunner().invoke(cli, ["sessions", "--json"], env=env)
    assert r2.exit_code == 3
    assert json.loads(r2.stdout.strip())["reason"] == "sidebar_not_rendered"

    # Out-of-range limit -> exit 64
    r3 = CliRunner().invoke(cli, ["sessions", "--limit", "101", "--json"], env=env)
    assert r3.exit_code == 64


def test_logs_redaction_filtering_and_corrupt_skip(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    append_operator_audit(
        str(home),
        action="tool.call",
        task_id="t1",
        reason="ok",
        extra={"tool": "gateway_ping", "email": "alice@example.com", "note": "code A2B3-C4D5 gw_at_1234567890abcdef"},
    )
    # Append one corrupt line and one failed entry
    with open(home / "operator_audit.jsonl", "a", encoding="utf-8") as f:
        f.write("{corrupt json line\n")
        f.write(json.dumps({"ts": "2099-01-01T00:00:00Z", "event": "tool.receipt", "ok": False, "detail": {"tool": "fs_write", "prompt": "secret prompt"}}) + "\n")

    write_last_task(str(home), task_id="t1", state="done", target_id="T1", conversation_url="https://gemini.google.com/app/abc12345", mode="task", profile="default", telemetry_kind="none")

    r = CliRunner().invoke(cli, ["logs", "--tail", "10", "--json"], env={"PAGE_CLI_HOME": str(home)})
    assert r.exit_code == 0
    d = json.loads(r.stdout.strip())
    assert d["schema"] == "page-cli/logs/v1"
    assert d["skipped"] == 1
    assert d["redactions"] >= 3
    raw_out = r.stdout
    assert "alice@example.com" not in raw_out
    assert "A2B3-C4D5" not in raw_out
    assert "gw_at_1234567890abcdef" not in raw_out
    assert "secret prompt" not in raw_out

    r_fail = CliRunner().invoke(cli, ["logs", "--failed", "--tool", "fs_write", "--json"], env={"PAGE_CLI_HOME": str(home)})
    assert r_fail.exit_code == 0
    df = json.loads(r_fail.stdout.strip())
    assert len(df["lines"]) == 1
    assert df["lines"][0]["ok"] is False

    ok_red, _ = self_check_log_redaction()
    assert ok_red is True
    assert map_model_label_to_key("4 Neon") == "neon"
    assert map_model_label_to_key("Hydrogen") == "hydrogen"
    assert map_model_label_to_key("4 Carbon") == "carbon"
