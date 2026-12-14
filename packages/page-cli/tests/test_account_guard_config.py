"""Tests for B1 configurable account guard, forbidden markers, protected conversations, and zero email echo."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from click.testing import CliRunner
import pytest

from page_cli.adapter_gemini import (
    ADAPTER,
    EXPECTED_ACCOUNT,
    FORBIDDEN_ACCOUNT_MARKERS,
    PROTECTED_CONVERSATION_IDS,
    build_adapter,
)
from page_cli.cli import cli
import page_cli.cli as cli_mod
from page_cli.config import load_config
from page_cli.gateway_client import GatewayHTTPResponse


def _make_target(tid: str, url: str) -> Dict[str, Any]:
    return {
        "id": tid,
        "type": "page",
        "url": url,
        "title": "Gemini",
        "webSocketDebuggerUrl": f"ws://127.0.0.1:9322/devtools/page/{tid}",
    }


class _SimulatedDomPageSession:
    """Fake PageSession that simulates JS account/forbidden evaluation based on injected ADAPTER JSON."""

    def __init__(
        self,
        *,
        body_text: str = "Signed in as user@example.com",
        logged_in: bool = True,
        url: str = "https://gemini.google.com/app",
    ) -> None:
        self.body_text = body_text
        self.logged_in = logged_in
        self.url = url
        self.evaluated: List[str] = []

    def __enter__(self) -> "_SimulatedDomPageSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def send(self, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        return {}

    def _extract_adapter(self, expr: str) -> Dict[str, Any]:
        marker = "const a = "
        idx = expr.find(marker)
        assert idx >= 0, "Expected ADAPTER JSON embedded in probe expression"
        start = idx + len(marker)
        end = expr.find(";\n", start)
        return json.loads(expr[start:end])

    def evaluate(self, expr: str, await_promise: bool = True) -> Any:
        self.evaluated.append(expr)
        if "const a = " in expr and "wrong_account:" in expr:
            adapter = self._extract_adapter(expr)
            exp_markers = adapter.get("account_markers") or []
            wrong_markers = adapter.get("wrong_account_markers") or []
            acct_ok = self.logged_in and (
                all(m in self.body_text for m in exp_markers) if exp_markers else True
            )
            wrong = any(m in self.body_text for m in wrong_markers)
            return {
                "url": self.url,
                "title": "Gemini",
                "ready": "complete",
                "account_ok": acct_ok,
                "wrong_account": wrong,
            }
        if "const a = " in expr and "composer_empty:" in expr:
            return {
                "url": self.url,
                "title": "Gemini",
                "ready": "complete",
                "prompt": True,
                "composer_empty": True,
                "task_button": True,
                "chat_button": True,
                "task_pressed": "true",
                "chat_pressed": "false",
                "send_button": True,
                "stop_button": False,
                "mic_button": True,
                "model_button": True,
                "model_aria": "打开模式选择器，当前模式为“Neon”",
                "model_text": "Neon",
                "answers": 0,
                "captcha": False,
                "quota": False,
                "confirm_dialog": False,
            }
        if "const a = " in expr and "answers_count:" in expr:
            return {
                "url": self.url,
                "answers_count": 0,
                "panel_present": False,
                "panel_busy": None,
                "text_content_len": 0,
            }
        if "const a = " in expr and "wrong: " in expr:
            adapter = self._extract_adapter(expr)
            exp_markers = adapter.get("account_markers") or []
            wrong_markers = adapter.get("wrong_account_markers") or []
            acct_ok = self.logged_in and (
                all(m in self.body_text for m in exp_markers) if exp_markers else True
            )
            wrong = any(m in self.body_text for m in wrong_markers)
            return {
                "url": self.url,
                "title": "Gemini",
                "ready": "complete",
                "prompt": True,
                "task": True,
                "chat": True,
                "answers": 0,
                "placeholder": "",
                "account": acct_ok,
                "wrong": wrong,
                "captcha": False,
                "quota": False,
                "dialogs": False,
            }
        return {}


def test_b1_release_defaults_are_empty() -> None:
    assert EXPECTED_ACCOUNT == ""
    assert FORBIDDEN_ACCOUNT_MARKERS == ()
    assert PROTECTED_CONVERSATION_IDS == ()
    assert ADAPTER["account_markers"] == ()
    assert ADAPTER["wrong_account_markers"] == ()
    assert ADAPTER["protected_conversations"] == ()


def test_b1_config_precedence_env_over_profile(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "default_profile": "default",
                "profiles": {
                    "default": {
                        "account": {
                            "expected": "profile-bot@example.com",
                            "forbidden_markers": ["profile-main@example.com"],
                            "protected_conversations": ["conv-prof-1"],
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    cfg_profile = load_config(cli_config=str(cfg_file), env={"PAGE_CLI_HOME": str(tmp_path / "h1")})
    assert cfg_profile.expected_account == "profile-bot@example.com"
    assert cfg_profile.forbidden_account_markers == ("profile-main@example.com",)
    assert cfg_profile.protected_conversations == ("conv-prof-1",)

    cfg_env = load_config(
        cli_config=str(cfg_file),
        env={
            "PAGE_CLI_HOME": str(tmp_path / "h1"),
            "PAGE_CLI_EXPECTED_ACCOUNT": "env-bot@example.com",
            "PAGE_CLI_FORBIDDEN_MARKERS": "forb-a@example.com, forb-b@example.com",
            "PAGE_CLI_PROTECTED_CONVERSATIONS": "conv-env-1, conv-env-2",
        },
    )
    assert cfg_env.expected_account == "env-bot@example.com"
    assert cfg_env.forbidden_account_markers == ("forb-a@example.com", "forb-b@example.com")
    assert cfg_env.protected_conversations == ("conv-env-1", "conv-env-2")

    # Empty env explicitly clears profile values
    cfg_cleared = load_config(
        cli_config=str(cfg_file),
        env={
            "PAGE_CLI_HOME": str(tmp_path / "h1"),
            "PAGE_CLI_EXPECTED_ACCOUNT": "",
            "PAGE_CLI_FORBIDDEN_MARKERS": "",
            "PAGE_CLI_PROTECTED_CONVERSATIONS": "",
        },
    )
    assert cfg_cleared.expected_account is None
    assert cfg_cleared.forbidden_account_markers == ()
    assert cfg_cleared.protected_conversations == ()


def test_b1_default_empty_allows_any_logged_in_and_configured_blocks_mismatch_without_echoing_email(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    secret_email = "dedicated-bot-secret@example.com"
    forbidden_marker = "personal-main-secret@example.com"
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [_make_target("TAB_APP", "https://gemini.google.com/app")],
    )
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
    monkeypatch.setattr(
        cli_mod,
        "fetch_perms",
        lambda base_url=None, timeout=3.0: GatewayHTTPResponse(
            ok=False, status_code=None, payload=None, error="down"
        ),
    )

    # 1. Default empty config allows ANY logged-in account (e.g. random-user@example.com)
    sess_any = _SimulatedDomPageSession(body_text="Hello random-user@example.com", logged_in=True)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: sess_any)
    env_default = {"PAGE_CLI_HOME": str(tmp_path / "h_def")}
    r_doc_def = runner.invoke(cli, ["doctor", "--json"], env=env_default)
    assert r_doc_def.exit_code == 0
    d_doc_def = json.loads(r_doc_def.stdout.strip())
    by_id = {c["id"]: c for c in d_doc_def["checks"]}
    assert by_id["account.marker"]["status"] == "pass"
    assert by_id["account.wrong"]["status"] == "pass"
    assert by_id["protected"]["status"] == "pass"

    r_st_def = runner.invoke(cli, ["status", "--json"], env=env_default)
    assert r_st_def.exit_code == 0
    assert json.loads(r_st_def.stdout.strip())["account"]["configured"] is False

    # 2. Configured expected account blocks mismatched logged-in account AND never echoes email
    env_strict = {
        "PAGE_CLI_HOME": str(tmp_path / "h_strict"),
        "PAGE_CLI_EXPECTED_ACCOUNT": secret_email,
        "PAGE_CLI_FORBIDDEN_MARKERS": forbidden_marker,
    }
    sess_mismatch = _SimulatedDomPageSession(body_text="Hello other-user@example.com", logged_in=True)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: sess_mismatch)

    for args in (
        ["doctor", "--json"],
        ["doctor"],
        ["status", "--json"],
        ["status"],
        ["ask", "--json", "hello"],
        ["ask", "hello"],
    ):
        res = runner.invoke(cli, args, env=env_strict)
        assert res.exit_code == 3, f"Expected exit 3 for {args}, got {res.exit_code}: {res.output}"
        assert secret_email not in res.output
        assert forbidden_marker not in res.output

    # 3. Configured expected account passes when page matches, and STILL never echoes email in doctor/status/perms
    sess_match = _SimulatedDomPageSession(body_text=f"Signed in as {secret_email}", logged_in=True)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: sess_match)

    for args in (["doctor", "--json"], ["doctor"], ["status", "--json"], ["status"], ["perms", "--json"], ["perms"]):
        res = runner.invoke(cli, args, env=env_strict)
        assert res.exit_code == 0, f"Expected exit 0 for {args}, got {res.exit_code}: {res.output}"
        assert secret_email not in res.output
        assert forbidden_marker not in res.output

    st_data = json.loads(runner.invoke(cli, ["status", "--json"], env=env_strict).stdout.strip())
    assert st_data["account"]["configured"] is True
    assert st_data["account"]["marker_found"] is True
    assert "expected" not in st_data["account"]

    perms_data = json.loads(runner.invoke(cli, ["perms", "--json"], env=env_strict).stdout.strip())
    assert perms_data["policy"]["account_configured"] is True
    assert perms_data["policy"]["forbidden_account_markers_count"] == 1
    assert secret_email not in json.dumps(perms_data)
    assert forbidden_marker not in json.dumps(perms_data)

    # 4. Forbidden marker blocks even if expected account also appears
    sess_forb = _SimulatedDomPageSession(body_text=f"{secret_email} {forbidden_marker}", logged_in=True)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws_url, timeout=30: sess_forb)
    r_forb = runner.invoke(cli, ["doctor", "--json"], env=env_strict)
    assert r_forb.exit_code == 3
    by_id_forb = {c["id"]: c for c in json.loads(r_forb.stdout.strip())["checks"]}
    assert by_id_forb["account.wrong"]["status"] == "fail"
    assert forbidden_marker not in r_forb.output
    assert secret_email not in r_forb.output
