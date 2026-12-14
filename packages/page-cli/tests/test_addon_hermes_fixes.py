"""Hermes audit remediation tests for page-cli (M5, M7 integration, S5, S7-S11, S14, T4)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import socket
import threading
import time
from typing import Any, Dict, List, Tuple
import urllib.error

from click.testing import CliRunner
import pytest
import uvicorn

from gateway.config import GatewayConfig
from gateway.persistence import EntryConfig, ServiceConfig, save_entry_config, save_service_config
from gateway.server import create_gateway_runtime

from page_cli.addon_readonly import parse_quota_numeric_candidates, read_gateway_addon_snapshot
from page_cli.addon_writes import run_rollback
from page_cli.cli import cli
import page_cli.cli as cli_mod
from page_cli.config import load_config
from page_cli.exe_entry import run_exe_startup_init
from page_cli.repl import ReplSession
from page_cli.single_flight import SingleFlightGuard


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return int(port)


# ---------------------------------------------------------------------------
# M5: `ask --model <tier> --target-id <existing conv>` MUST return model_locked (3), 0 clicks, 0 sends
# ---------------------------------------------------------------------------

def test_m5_ask_model_on_existing_conversation_returns_model_locked_zero_clicks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    env = {"PAGE_CLI_HOME": str(home)}
    conv_url = "https://gemini.google.com/app/oldconv123456"
    clicks: list[str] = []

    class _FakeExistingConvSession:
        def __init__(self, ws, timeout=30):
            self.event_handlers = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None):
            return {}

        def evaluate(self, expr, await_promise=True):
            if ".click()" in expr:
                clicks.append(expr)
            if "has_account_badge" in expr:
                return {
                    "url": conv_url,
                    "title": "Gemini",
                    "ready": "complete",
                    "has_prompt": True,
                    "has_account_badge": True,
                    "account_ok": True,
                    "wrong_account": False,
                }
            # Existing conversation page: task=False, chat=False!
            return {
                "url": conv_url,
                "ready": "complete",
                "prompt": True,
                "task": False,
                "chat": False,
                "task_pressed": None,
                "chat_pressed": None,
                "answers": 2,
                "stop": False,
                "mic": True,
                "send": False,
                "account": True,
                "wrong": False,
                "account_ok": True,
                "wrong_account": False,
                "captcha": False,
                "quota": False,
                "confirm_dialog": False,
                "confirm_phrase": False,
            }

    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [{"id": "T_OLD", "type": "page", "url": conv_url, "title": "Old", "webSocketDebuggerUrl": "ws://127.0.0.1:9322/T_OLD"}],
    )
    monkeypatch.setattr(cli_mod, "PageSession", _FakeExistingConvSession)

    t0 = time.monotonic()
    r = CliRunner().invoke(
        cli,
        ["ask", "--model", "hydrogen", "--target-id", "T_OLD", "--gateway-telemetry", "none", "hi", "--json"],
        env=env,
    )
    elapsed = time.monotonic() - t0
    assert r.exit_code == 3
    assert elapsed < 5.0  # Immediate model_locked, NOT 45s adapter_broken wait!
    d = json.loads(r.stdout.strip())
    assert len(d) == 22
    assert d["classification"] == "model_locked"
    assert d["reason"] == "model_locked"
    assert clicks == []  # ZERO clicks!


# ---------------------------------------------------------------------------
# M7: `page-cli rollback` live isolated gateway integration (200 / 400 / 401 / 403 / lock)
# ---------------------------------------------------------------------------

def test_m7_rollback_live_isolated_gateway_integration_and_single_flight_lock(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw-home"
    cli_home = tmp_path / "cli-home"
    ws = tmp_path / "ws"
    gw_home.mkdir()
    cli_home.mkdir()
    ws.mkdir()

    target_file = ws / "notes.txt"
    target_file.write_text("original-before-task", encoding="utf-8")

    port = _free_port()
    gw_cfg = GatewayConfig(
        home_dir=gw_home,
        port=port,
        workspace_root=ws,
        read_only=False,
        enforce_owner_only_acl=False,
    )
    rt = create_gateway_runtime(gw_cfg)
    assert rt.toolset_v1 is not None
    snap = rt.toolset_v1.snapshot_store.create_snapshot("task-rb-1", ["notes.txt"])
    sid = snap["snapshot_id"]
    target_file.write_text("mutated-by-task", encoding="utf-8")

    server = uvicorn.Server(uvicorn.Config(rt.app, host="127.0.0.1", port=port, log_level="critical", access_log=False))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        # Wait until live loopback server is listening
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)

        cfg = load_config(
            cli_config=str(tmp_path / "missing.json"),
            env={
                "PAGE_CLI_HOME": str(cli_home),
                "PAGE_CLI_GATEWAY_BASE_URL": f"http://127.0.0.1:{port}",
            },
        )

        # 1. Missing --confirm -> exit 64 with exact expected_phrase `rollback <tid> <sid>`
        p_nc, rc_nc = run_rollback(cfg, task_id="task-rb-1", confirm_phrase=None, gw_home=str(gw_home))
        assert rc_nc == 64
        assert p_nc["expected_phrase"] == f"rollback task-rb-1 {sid}"

        # 2. Old wrong phrase `ROLLBACK task-rb-1` -> exit 64
        p_wrong, rc_wrong = run_rollback(cfg, task_id="task-rb-1", confirm_phrase="ROLLBACK task-rb-1", gw_home=str(gw_home))
        assert rc_wrong == 64

        # 3. Single-flight lock busy -> exit 4 (Spec 3.1)
        holder = SingleFlightGuard(lock_dir=cfg.lock_dir)
        holder.acquire("other-task", target_id="T1")
        try:
            p_busy, rc_busy = run_rollback(
                cfg,
                task_id="task-rb-1",
                confirm_phrase=f"rollback task-rb-1 {sid}",
                gw_home=str(gw_home),
            )
            assert rc_busy == 4
            assert p_busy["classification"] == "busy"
        finally:
            holder.release(release_queue=True)

        # 4. Wrong master token -> HTTP 401 mapped cleanly to exit 3
        bad_gw_home = tmp_path / "bad-gw-home"
        bad_gw_home.mkdir()
        (bad_gw_home / "master.token").write_text("wrong-master-token", encoding="utf-8")
        p_401, rc_401 = run_rollback(
            cfg,
            task_id="task-rb-1",
            confirm_phrase=f"rollback task-rb-1 {sid}",
            gw_home=str(bad_gw_home),
        )
        assert rc_401 == 3
        assert p_401["http_status"] == 401
        assert target_file.read_text(encoding="utf-8") == "mutated-by-task"  # untouched!

        # 5. Real 200 rollback via Bearer master token restores workspace file!
        p_ok, rc_ok = run_rollback(
            cfg,
            task_id="task-rb-1",
            confirm_phrase=f"rollback task-rb-1 {sid}",
            gw_home=str(gw_home),
        )
        assert rc_ok == 0
        assert p_ok["state"] == "ok"
        assert p_ok["snapshot_id"] == sid
        assert target_file.read_text(encoding="utf-8") == "original-before-task"

        # 6. HTTP 400 & 403 error mapping via stubbed opener
        class _ErrOpener:
            def __init__(self, code: int, body: dict):
                self.code = code
                self.body = json.dumps(body).encode("utf-8")

            def open(self, req, timeout=10.0):
                raise urllib.error.HTTPError(req.full_url, self.code, "err", {}, io.BytesIO(self.body))

        p_400, rc_400 = run_rollback(
            cfg,
            task_id="task-rb-1",
            snapshot_id=sid,
            confirm_phrase=f"rollback task-rb-1 {sid}",
            gw_home=str(gw_home),
            opener=_ErrOpener(400, {"reason": "invalid_request", "error": "bad params"}),
        )
        assert rc_400 == 3
        assert p_400["http_status"] == 400
        assert p_400["reason"] == "invalid_request"

        p_403, rc_403 = run_rollback(
            cfg,
            task_id="task-rb-1",
            snapshot_id=sid,
            confirm_phrase=f"rollback task-rb-1 {sid}",
            gw_home=str(gw_home),
            opener=_ErrOpener(403, {"reason": "protected_path", "error": "denied"}),
        )
        assert rc_403 == 3
        assert p_403["http_status"] == 403
        assert p_403["reason"] == "protected_path"
    finally:
        server.should_exit = True
        th.join(timeout=5.0)
        rt.close()


# ---------------------------------------------------------------------------
# S5 (page-cli gateway snapshot)
# ---------------------------------------------------------------------------

def test_s5_page_cli_gateway_snapshot_queries_real_entry_state(tmp_path: Path) -> None:
    gw_home = tmp_path / "gw-home"
    gw_home.mkdir()
    save_service_config(gw_home, ServiceConfig(port=18790), enforce_acl=False)
    save_entry_config(
        gw_home,
        EntryConfig(mode="tailscale", public_url="https://box.ts.net", tailscale_https_port=443, last_probe_ok=True),
        enforce_acl=False,
    )
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(tmp_path / "cli")})

    # Stale last_probe_ok=True, but actual funnel status is empty -> actual_active False!
    snap_off = read_gateway_addon_snapshot(
        cfg,
        gateway_home=str(gw_home),
        cmd_fn=lambda cmd, timeout=3.0: (0, "{}", ""),
    )
    assert snap_off["entry"]["actual_active"] is False
    assert snap_off["entry"]["connector_available"] is False

    # Command error -> actual_active None (unknown)
    snap_unk = read_gateway_addon_snapshot(
        cfg,
        gateway_home=str(gw_home),
        cmd_fn=lambda cmd, timeout=3.0: (127, "", "not found"),
    )
    assert snap_unk["entry"]["actual_active"] is None
    assert snap_unk["entry"]["connector_available"] is False

    # Actual funnel owned -> actual_active True
    snap_on = read_gateway_addon_snapshot(
        cfg,
        gateway_home=str(gw_home),
        cmd_fn=lambda cmd, timeout=3.0: (
            0,
            json.dumps({
                "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:18790"}}}},
                "AllowFunnel": {"box.ts.net:443": True},
            }),
            "",
        ),
    )
    assert snap_on["entry"]["actual_active"] is True
    assert snap_on["entry"]["connector_available"] is True


# ---------------------------------------------------------------------------
# S7 & S14: exe startup init step mapping, explicit gw_home, svc.port, bootstrap, and step 6 strictness
# ---------------------------------------------------------------------------

def test_s7_and_s14_exe_init_mapping_bootstrap_port_and_step6_errors(tmp_path: Path) -> None:
    cli_home = tmp_path / "cli-home"
    gw_home = tmp_path / "gw-home"
    gw_home.mkdir()
    ws = tmp_path / "ws"
    prof = tmp_path / "prof"
    ws.mkdir()
    prof.mkdir()
    cfg = load_config(cli_config=str(cli_home / "config.json"), env={"PAGE_CLI_HOME": str(cli_home)})

    # 1. workspace_not_configured MUST fail at [1/6], NOT [2/6] Chrome!
    lines1: List[str] = []
    errs1: List[str] = []
    ok1, _ = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines1.append,
        err_fn=errs1.append,
        start_gateway_fn=lambda h: ({"ok": False, "classification": "workspace_not_configured", "error": "no workspace", "steps": []}, 3),
    )
    assert ok1 is False
    assert any(l.startswith("[1/6]") and "FAIL" in l for l in lines1)
    assert not any(l.startswith("[2/6]") for l in lines1)

    # 2. First-run bootstrap writes service.json & config.json without touching permissions.json;
    #    and [3/6] uses actual svc.port (18795), NOT hardcoded 8790!
    answers = iter([str(ws), str(prof)])
    lines2: List[str] = []
    ok2, _ = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines2.append,
        err_fn=lambda _: None,
        bootstrap_prompt_fn=lambda _: next(answers),
        start_gateway_fn=lambda h: (
            {
                "ok": True,
                "port": 18795,
                "tool_count": 13,
                "steps": [
                    {"step": "chrome", "ok": True, "state": "reused"},
                    {"step": "gateway", "ok": True, "state": "started"},
                    {"step": "entry", "ok": True, "mode": "local"},
                ],
            },
            0,
        ),
        doctor_fn=lambda c: ({"ok": True, "checks": [{"id": "model.badge", "status": "pass", "detail": "Hydrogen"}]}, 0),
        ensure_task_fn=lambda c: ({"state": "ok", "reason": "existing_conversation_locked", "url": "https://gemini.google.com/app/abc"}, 0),
    )
    assert ok2 is True
    assert (gw_home / "service.json").is_file()
    assert (cli_home / "config.json").is_file()
    assert not (gw_home / "permissions.json").exists()  # NEVER auto-creates permissions.json!
    assert any("127.0.0.1:18795" in l for l in lines2)
    assert any("[6/6]" in l and "existing/locked" in l for l in lines2)

    # 3. S14: Step 6 account_guard or adapter_broken MUST abort at [6/6] (NOT print ready!)
    for bad_cls in ("account_guard", "adapter_broken"):
        lines3: List[str] = []
        errs3: List[str] = []
        ok3, _ = run_exe_startup_init(
            cfg,
            gw_home=gw_home,
            echo_fn=lines3.append,
            err_fn=errs3.append,
            start_gateway_fn=lambda h: (
                {
                    "ok": True,
                    "port": 18795,
                    "tool_count": 13,
                    "steps": [
                        {"step": "chrome", "ok": True, "state": "started"},
                        {"step": "gateway", "ok": True, "state": "started"},
                        {"step": "entry", "ok": True, "mode": "local"},
                    ],
                },
                0,
            ),
            doctor_fn=lambda c: ({"ok": True, "checks": []}, 0),
            ensure_task_fn=lambda c: ({"state": "error", "classification": bad_cls, "reason": bad_cls, "error": f"boom {bad_cls}"}, 3),
        )
        assert ok3 is False
        assert any(l.startswith("[6/6]") and "FAIL" in l for l in lines3)
        assert any("自动关闭" in e and "chrome-profile" in e for e in errs3)


# ---------------------------------------------------------------------------
# S8, S9, T4: REPL `--profile`, multiline continuation until blank line, `/exit --stop` hint
# ---------------------------------------------------------------------------

def test_s8_repl_accepts_profile_option(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps({"default_profile": "default", "profiles": {"custom": {"ask": {"timeout_seconds": 123}}}}),
        encoding="utf-8",
    )
    seen_profiles: list[str] = []
    import page_cli.repl as repl_mod

    def _fake_run_repl(cfg, **kw):
        seen_profiles.append(cfg.profile)
        return 0

    monkeypatch.setattr(repl_mod, "run_repl", _fake_run_repl)
    r = CliRunner().invoke(
        cli,
        ["--config", str(cfg_file), "repl", "--profile", "custom"],
        env={"PAGE_CLI_HOME": str(tmp_path)},
    )
    assert r.exit_code == 0
    assert seen_profiles == ["custom"]


def test_s9_and_t4_repl_multiline_waits_for_blank_line_and_exit_stop_hint(tmp_path: Path) -> None:
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(tmp_path / "home")})
    out = io.StringIO()
    err = io.StringIO()
    sent_prompts: list[str] = []

    def _fake_ask(args: List[str]) -> Tuple[int, str, str]:
        sent_prompts.append(args[-1])
        return 0, json.dumps({"state": "done", "answer": "ok"}), ""

    sess = ReplSession(cfg, invoke_ask_fn=_fake_ask, out_stream=out, err_stream=err)
    inputs = iter(["first line\\", "second line", "third line", "", "/exit --stop", "STOP"])
    rc = sess.run_loop(input_fn=lambda _prompt: next(inputs))
    assert rc == 0
    # S9: Must send ONE combined 3-line prompt only after the empty line!
    assert sent_prompts == ["first line\nsecond line\nthird line"]
    # T4: No stop callback -> explicit notice instead of silent no-op
    assert "无可停服务" in out.getvalue()


# ---------------------------------------------------------------------------
# S10 & S11: `quota` numeric reachable via fake page & `model` verified/tiers tri-state
# ---------------------------------------------------------------------------

def test_s10_quota_numeric_reachable_via_readonly_dom_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [{"id": "T1", "type": "page", "url": "https://gemini.google.com/app", "title": "Gemini", "webSocketDebuggerUrl": "ws://127.0.0.1:9322/T1"}],
    )

    class _NumericQuotaSession:
        def __init__(self, candidates):
            self.candidates = candidates

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None):
            return {}

        def evaluate(self, expr, await_promise=True):
            if "has_account_badge" in expr:
                return {"url": "https://gemini.google.com/app", "title": "Gemini", "ready": "complete", "has_prompt": True, "has_account_badge": True, "account_ok": True, "wrong_account": False}
            return {"url": "https://gemini.google.com/app", "quota": False, "quota_numeric": None, "quota_candidates": self.candidates}

    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _NumericQuotaSession([{"text": "剩余 8/20 次", "source": "page_banner"}]))
    r1 = CliRunner().invoke(cli, ["quota", "--json"], env=env)
    assert r1.exit_code == 0
    d1 = json.loads(r1.stdout.strip())
    assert d1["quota"]["state"] == "numeric"
    assert d1["quota"]["remaining"] == 8
    assert d1["quota"]["used"] == 12
    assert d1["quota"]["limit"] == 20
    assert d1["quota"]["unit"] == "requests"

    # Without unit -> unit MUST stay "unknown" (never fabricated as "requests")
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _NumericQuotaSession([{"text": "剩余 5", "source": "page_banner"}]))
    r2 = CliRunner().invoke(cli, ["quota", "--json"], env=env)
    assert r2.exit_code == 0
    d2 = json.loads(r2.stdout.strip())
    assert d2["quota"]["state"] == "numeric"
    assert d2["quota"]["remaining"] == 5
    assert d2["quota"]["unit"] == "unknown"


def test_s11_model_readonly_verified_false_when_unmapped_and_tristate_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [{"id": "T1", "type": "page", "url": "https://gemini.google.com/app", "title": "Gemini", "webSocketDebuggerUrl": "ws://127.0.0.1:9322/T1"}],
    )

    class _ModelSession:
        def __init__(self, label: str, menu_items=None):
            self.label = label
            self.menu_items = menu_items or []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None):
            return {}

        def evaluate(self, expr, await_promise=True):
            if "has_account_badge" in expr:
                return {"url": "https://gemini.google.com/app", "title": "Gemini", "ready": "complete", "has_prompt": True, "has_account_badge": True, "account_ok": True, "wrong_account": False}
            return {
                "url": "https://gemini.google.com/app",
                "found": True,
                "aria_label": f"打开模式选择器，当前模式为“{self.label}”",
                "text": self.label,
                "disabled": False,
                "menu_items": self.menu_items,
            }

    # 1. Unmapped label -> exit 0, verified=False, verification_reason="model_alias_unmapped"
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _ModelSession("UnknownTierX"))
    r1 = CliRunner().invoke(cli, ["model", "--json"], env=env)
    assert r1.exit_code == 0
    d1 = json.loads(r1.stdout.strip())
    assert d1["current_key"] is None
    assert d1["verified"] is False
    assert d1["verification_reason"] == "model_alias_unmapped"

    # 2. Mapped label with closed menu -> current tier available=True, other tiers available=None; verified=True
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _ModelSession("Hydrogen"))
    r2 = CliRunner().invoke(cli, ["model", "--json"], env=env)
    assert r2.exit_code == 0
    d2 = json.loads(r2.stdout.strip())
    assert d2["verified"] is True
    assert d2["verification_reason"] is None
    by_key = {t["key"]: t["available"] for t in d2["tiers"]}
    assert by_key["hydrogen"] is True
    assert by_key["neon"] is None
    assert by_key["carbon"] is None

    # 3. Open menu items present -> reflects observed True/False
    menu = [
        {"text": "4 Neon", "aria_label": "", "disabled": False},
        {"text": "4 Hydrogen", "aria_label": "", "disabled": False},
        {"text": "4 Carbon", "aria_label": "", "disabled": True},
    ]
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _ModelSession("Hydrogen", menu_items=menu))
    r3 = CliRunner().invoke(cli, ["model", "--json"], env=env)
    assert r3.exit_code == 0
    by_key3 = {t["key"]: t["available"] for t in json.loads(r3.stdout.strip())["tiers"]}
    assert by_key3 == {"neon": True, "hydrogen": True, "carbon": False}


# ---------------------------------------------------------------------------
# Hermes Recheck Fix R2: `quota` must NOT misclassify dates/fractions as numeric
# ---------------------------------------------------------------------------

def test_r2_quota_does_not_misclassify_dates_or_fractions_as_numeric(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Direct parser checks against Hermes recheck false-positive probes
    false_positives = [
        "把这段改一下 12/25 之前",
        "Expires 12/25/2025",
        "更新于 3/4",
        "1/2",
        "Step 2/5",
        "Limit resets on 12/25",
        "Quota expires 12/25/2025",
    ]
    for sample in false_positives:
        assert parse_quota_numeric_candidates([{"text": sample, "source": "page_banner"}]) is None, sample

    # 2. Valid explicit numeric quota strings still parse properly
    p1 = parse_quota_numeric_candidates([{"text": "剩余 8/20 次", "source": "page_banner"}])
    assert p1 is not None and p1["remaining"] == 8 and p1["used"] == 12 and p1["limit"] == 20 and p1["unit"] == "requests"

    p2 = parse_quota_numeric_candidates([{"text": "8/20 requests", "source": "page_banner"}])
    assert p2 is not None and p2["used"] == 8 and p2["remaining"] == 12 and p2["limit"] == 20 and p2["unit"] == "requests"

    p3 = parse_quota_numeric_candidates([{"text": "Quota: 8/20", "source": "page_banner"}])
    assert p3 is not None and p3["used"] == 8 and p3["remaining"] == 12 and p3["limit"] == 20 and p3["unit"] == "unknown"

    p4 = parse_quota_numeric_candidates([{"text": "10 prompts remaining", "source": "model_menu"}])
    assert p4 is not None and p4["remaining"] == 10 and p4["unit"] == "requests"

    # 3. End-to-end fake page `page-cli quota --json`: dates/fractions MUST stay state="unknown"
    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    monkeypatch.setattr(
        cli_mod,
        "list_targets",
        lambda port: [{"id": "T1", "type": "page", "url": "https://gemini.google.com/app", "title": "Gemini", "webSocketDebuggerUrl": "ws://127.0.0.1:9322/T1"}],
    )

    class _FakeDateQuotaSession:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None):
            return {}

        def evaluate(self, expr, await_promise=True):
            if "has_account_badge" in expr:
                return {
                    "url": "https://gemini.google.com/app",
                    "title": "Gemini",
                    "ready": "complete",
                    "has_prompt": True,
                    "has_account_badge": True,
                    "account_ok": True,
                    "wrong_account": False,
                }
            return {
                "url": "https://gemini.google.com/app",
                "quota": False,
                "quota_numeric": None,
                "quota_candidates": [
                    {"text": "把这段改一下 12/25 之前", "source": "page_banner"},
                    {"text": "Expires 12/25/2025", "source": "page_banner"},
                    {"text": "更新于 3/4", "source": "page_banner"},
                    {"text": "1/2", "source": "model_menu"},
                ],
            }

    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=5.0: _FakeDateQuotaSession())
    r = CliRunner().invoke(cli, ["quota", "--json"], env=env)
    assert r.exit_code == 0
    d = json.loads(r.stdout.strip())
    assert d["quota"]["state"] == "unknown"
    assert d["quota"]["remaining"] is None
    assert d["quota"]["limit"] is None
