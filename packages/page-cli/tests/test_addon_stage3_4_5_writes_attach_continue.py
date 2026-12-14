"""Stages 3-5 offline tests: model switch, --file, --attach precheck & CDP upload, --continue, new, queue --clear."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List
import zipfile

from click.testing import CliRunner
import pytest

from page_cli.attach import (
    AttachPrecheckError,
    AttachRuntimeError,
    PromptFileError,
    load_prompt_file,
    precheck_attachments,
    upload_attachments_cdp,
)
from page_cli.cli import cli
import page_cli.cli as cli_mod
from page_cli.config import load_config
from page_cli.single_flight import SingleFlightGuard
from page_cli.state_store import write_last_task
from page_cli.wait_done import WaitResult


class _FakeModelSession:
    def __init__(
        self,
        *,
        url: str = "https://gemini.google.com/app",
        initial_label: str = "Hydrogen",
        readback_label: str | None = None,
        carbon_upsell: bool = True,
    ) -> None:
        self.url = url
        self.current_label = initial_label
        self.readback_label = readback_label
        self.carbon_upsell = carbon_upsell
        self.menu_open = False
        self.clicked_mouse = 0
        self.keys_sent: List[str] = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def send(self, method: str, params=None):
        if method == "Input.dispatchMouseEvent" and (params or {}).get("type") == "mouseReleased":
            self.clicked_mouse += 1
            self.menu_open = True
        if method == "Input.dispatchKeyEvent" and (params or {}).get("type") == "keyDown":
            self.keys_sent.append(str((params or {}).get("key") or ""))
            if (params or {}).get("key") == "Escape":
                self.menu_open = False
        return {}

    def evaluate(self, expr: str, await_promise: bool = True):
        if "has_account_badge" in expr:
            return {
                "url": self.url,
                "title": "Gemini",
                "ready": "complete",
                "has_prompt": True,
                "has_account_badge": True,
                "account_ok": True,
                "wrong_account": False,
            }
        if "getBoundingClientRect" in expr:
            return {"x": 100, "y": 100, "w": 120, "h": 40}
        if "data_test_id" in expr:
            if not self.menu_open:
                return []
            return [
                {"idx": 0, "data_test_id": "bard-mode-option-56fdd", "aria_label": "", "aria_checked": "true", "disabled": False, "text": "日常帮助 4 Hydrogen"},
                {"idx": 1, "data_test_id": "bard-mode-option-e6fa6", "aria_label": "", "aria_checked": "false", "disabled": False, "text": "更深入的分析 4 Neon"},
                {
                    "idx": 2,
                    "data_test_id": "bard-mode-option-upsell_MODE_CATEGORY_ULTRA" if self.carbon_upsell else "bard-mode-option-carbon1",
                    "aria_label": "",
                    "aria_checked": "false",
                    "disabled": False,
                    "text": "代码和复杂工作 4 Carbon",
                },
            ]
        if "els[1]" in expr:
            self.current_label = self.readback_label if self.readback_label is not None else "Neon"
            self.menu_open = False
            return True
        if "els[2]" in expr:
            self.current_label = self.readback_label if self.readback_label is not None else "Carbon"
            self.menu_open = False
            return True
        if "aria_label" in expr and "model_button" in expr:
            return {
                "url": self.url,
                "found": True,
                "aria_label": f"打开模式选择器，当前模式为“{self.current_label}”",
                "text": self.current_label,
                "disabled": False,
            }
        return {}


def _target(tid="T1", url="https://gemini.google.com/app"):
    return {"id": tid, "type": "page", "url": url, "title": "Gemini", "webSocketDebuggerUrl": f"ws://127.0.0.1:9322/{tid}"}


def test_model_switch_success_upsell_locked_and_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {"PAGE_CLI_HOME": str(tmp_path / "home")}
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target()])

    # 1. Switch Hydrogen -> Neon succeeds with verified badge readback
    s1 = _FakeModelSession(initial_label="Hydrogen")
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=15.0: s1)
    r1 = CliRunner().invoke(cli, ["model", "neon", "--json"], env=env)
    assert r1.exit_code == 0
    d1 = json.loads(r1.stdout.strip())
    assert d1["schema"] == "page-cli/model/v1"
    assert d1["current_key"] == "neon"
    assert d1["verified"] is True

    # 2. Carbon upsell -> exit 3 model_unavailable / tier_unavailable, Escape sent
    s2 = _FakeModelSession(initial_label="Hydrogen", carbon_upsell=True)
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=15.0: s2)
    r2 = CliRunner().invoke(cli, ["model", "carbon", "--json"], env=env)
    assert r2.exit_code == 3
    d2 = json.loads(r2.stdout.strip())
    assert d2["classification"] == "model_unavailable"
    assert d2["reason"] == "tier_unavailable"
    assert "Escape" in s2.keys_sent

    # 3. Readback mismatch -> exit 3 adapter_broken / model_readback_mismatch
    s3 = _FakeModelSession(initial_label="Hydrogen", readback_label="Hydrogen")
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=15.0: s3)
    r3 = CliRunner().invoke(cli, ["model", "neon", "--timeout", "1", "--json"], env=env)
    assert r3.exit_code == 3
    d3 = json.loads(r3.stdout.strip())
    assert d3["classification"] == "adapter_broken"
    assert d3["reason"] == "model_readback_mismatch"

    # 4. Existing conversation (/app/<id>) -> exit 3 model_locked, ZERO clicks even if same tier!
    s4 = _FakeModelSession(url="https://gemini.google.com/app/existing1234", initial_label="Hydrogen")
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target("T_OLD", "https://gemini.google.com/app/existing1234")])
    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=15.0: s4)
    r4 = CliRunner().invoke(cli, ["model", "hydrogen", "--target-id", "T_OLD", "--json"], env=env)
    assert r4.exit_code == 3
    d4 = json.loads(r4.stdout.strip())
    assert d4["classification"] == "model_locked"
    assert s4.clicked_mouse == 0


def test_prompt_file_and_attach_prechecks(tmp_path: Path) -> None:
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(tmp_path)})

    # --file BOM + CRLF
    pf = tmp_path / "prompt.txt"
    pf.write_bytes(b"\xef\xbb\xbfhello\r\nworld\r\n")
    res = load_prompt_file(str(pf), max_bytes=1024)
    assert res.text == "hello\nworld\n"
    assert len(res.sha256) == 64

    # --file empty/BOM-only rejected
    pf_empty = tmp_path / "empty.txt"
    pf_empty.write_bytes(b"\xef\xbb\xbf   \r\n")
    with pytest.raises(PromptFileError):
        load_prompt_file(str(pf_empty))

    # --file non-UTF8 rejected
    pf_bin = tmp_path / "bin.txt"
    pf_bin.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(PromptFileError):
        load_prompt_file(str(pf_bin))

    # --attach UNC rejected
    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments([r"\\server\share\file.txt"], cfg)
    assert ei.value.reason == "unc_path_rejected"

    # --attach missing rejected
    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments([str(tmp_path / "nope.txt")], cfg)
    assert ei.value.reason == "missing_file"

    # --attach unsupported extension rejected
    exe_f = tmp_path / "bad.exe"
    exe_f.write_bytes(b"MZ")
    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments([str(exe_f)], cfg)
    assert ei.value.reason == "type_rejected"

    # --attach >10 files rejected; dedup keeps duplicate path as 1
    files = []
    for i in range(11):
        p = tmp_path / f"f{i}.txt"
        p.write_text(f"hi {i}", encoding="utf-8")
        files.append(str(p))
    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments(files, cfg)
    assert ei.value.reason == "count_exceeded"

    specs_dedup, _ = precheck_attachments([files[0], files[0]], cfg)
    assert len(specs_dedup) == 1

    # ZIP with audio entry rejected
    z_audio = tmp_path / "with_audio.zip"
    with zipfile.ZipFile(z_audio, "w") as zf:
        zf.writestr("track.mp3", b"fake")
    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments([str(z_audio)], cfg)
    assert ei.value.reason == "type_rejected"

    # ZIP with >10 entries rejected
    z_many = tmp_path / "many.zip"
    with zipfile.ZipFile(z_many, "w") as zf:
        for i in range(11):
            zf.writestr(f"a{i}.txt", b"x")
    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments([str(z_many)], cfg)
    assert ei.value.reason == "count_exceeded"

    # Video duration >300s warns; >3600s rejects; missing ffprobe warns without failing
    vid = tmp_path / "clip.mp4"
    vid.write_bytes(b"0000")
    specs_v, warns_v = precheck_attachments([str(vid)], cfg, probe_duration_fn=lambda _: (400.0, True))
    assert len(specs_v) == 1
    assert any("5 分钟" in w for w in warns_v)

    with pytest.raises(AttachPrecheckError) as ei:
        precheck_attachments([str(vid)], cfg, probe_duration_fn=lambda _: (4000.0, True))
    assert ei.value.reason == "too_large"

    specs_no_ff, warns_no_ff = precheck_attachments([str(vid)], cfg, probe_duration_fn=lambda _: (None, False))
    assert specs_no_ff[0].duration_unchecked is True
    assert any("attach_duration_unchecked" in w for w in warns_no_ff)


def test_attach_cdp_upload_ready_and_failure_cleanup(tmp_path: Path) -> None:
    cfg = load_config(
        cli_config=str(tmp_path / "cfg.json"),
        env={"PAGE_CLI_HOME": str(tmp_path)},
    )
    f1 = tmp_path / "notes.txt"
    f1.write_text("hello", encoding="utf-8")
    specs, _ = precheck_attachments([str(f1)], cfg)

    class _FakeUploadSession:
        def __init__(self, *, chip_name: str, upload_error: bool = False):
            self.chip_name = chip_name
            self.upload_error = upload_error
            self.set_files_calls: List[List[str]] = []
            self.cleaned = False

        def send(self, method: str, params=None):
            if method == "DOM.getDocument":
                return {"root": {"nodeId": 1}}
            if method == "DOM.querySelector":
                return {"nodeId": 42}
            if method == "DOM.setFileInputFiles":
                self.set_files_calls.append(list((params or {}).get("files") or []))
            return {}

        def evaluate(self, expr: str, await_promise: bool = True):
            if "pageUploadError" in expr:
                return {
                    "chips": [{"text": self.chip_name, "aria": "", "title": "", "busy": False, "hasError": self.upload_error, "processing": False}],
                    "pageUploadError": self.upload_error,
                    "sendPresent": True,
                    "sendDisabled": False,
                }
            if "remaining" in expr:
                self.cleaned = True
                return {"clicked": 1, "remaining": 0}
            return 0

    # Happy path
    s_ok = _FakeUploadSession(chip_name="notes.txt")
    res = upload_attachments_cdp(s_ok, specs, cfg, sleep_fn=lambda _: None)  # type: ignore
    assert res["uploaded"] == 1
    assert s_ok.set_files_calls == [[str(f1)]]

    # Upload error -> cleans up and raises AttachRuntimeError (never sends!)
    s_err = _FakeUploadSession(chip_name="notes.txt", upload_error=True)
    with pytest.raises(AttachRuntimeError) as ei:
        upload_attachments_cdp(s_err, specs, cfg, sleep_fn=lambda _: None)  # type: ignore
    assert ei.value.classification == "attach_failed"
    assert s_err.cleaned is True


def test_ask_mutual_exclusions_and_continue_gates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    env = {"PAGE_CLI_HOME": str(home), "PAGE_CLI_PROTECTED_CONVERSATIONS": "protconv99"}
    pf = tmp_path / "p.txt"
    pf.write_text("my prompt", encoding="utf-8")

    # Never allow CDP during precheck failures
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: (_ for _ in ()).throw(AssertionError("CDP must not be called")))

    r1 = CliRunner().invoke(cli, ["ask", "inline", "--file", str(pf), "--json"], env=env)
    assert r1.exit_code == 64

    r2 = CliRunner().invoke(cli, ["ask", "--attach", str(pf), "--json"], env=env)
    assert r2.exit_code == 64  # attachment without prompt rejected

    r3 = CliRunner().invoke(cli, ["ask", "--resume-task-id", "t1", "--continue", "last", "--json"], env=env)
    assert r3.exit_code == 64

    # --continue last with no previous task -> exit 3 no_previous_task
    r4 = CliRunner().invoke(cli, ["ask", "--continue", "last", "follow up", "--json"], env=env)
    assert r4.exit_code == 3
    d4 = json.loads(r4.stdout.strip())
    assert d4["classification"] == "no_previous_task"
    assert len(d4) == 22  # 22-field ask envelope frozen!

    # --continue protected -> exit 3 protected_conversation, zero CDP
    r5 = CliRunner().invoke(cli, ["ask", "--continue", "protconv99", "follow up", "--json"], env=env)
    assert r5.exit_code == 3
    d5 = json.loads(r5.stdout.strip())
    assert d5["classification"] == "protected_conversation"
    assert len(d5) == 22


def test_ask_continue_happy_path_and_envelope_22_fields(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    env = {"PAGE_CLI_HOME": str(home)}
    conv_url = "https://gemini.google.com/app/abcdef123456"
    write_last_task(str(home), task_id="prev1", state="done", target_id="T_CONV", conversation_url=conv_url, mode="task", profile="default", telemetry_kind="none")

    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target("T_CONV", conv_url)])

    class _FakeContinueSession:
        def __init__(self, ws, timeout=30):
            self.event_handlers = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, method, params=None):
            return {}

        def evaluate(self, expr, await_promise=True):
            return {}

    monkeypatch.setattr(cli_mod, "PageSession", _FakeContinueSession)
    monkeypatch.setattr(cli_mod, "open_task", lambda *a, **kw: {"url": conv_url, "ready": "complete", "prompt": True, "task": False, "chat": False, "answers": 1})
    monkeypatch.setattr(cli_mod, "send_task", lambda *a, **kw: (1, conv_url, conv_url, 1000.0))
    monkeypatch.setattr(cli_mod, "wait_done", lambda *a, **kw: WaitResult(state="done", answer="continued ok"))

    r = CliRunner().invoke(cli, ["ask", "--continue", "last", "next turn", "--json"], env=env)
    assert r.exit_code == 0
    d = json.loads(r.stdout.strip())
    assert len(d) == 22
    assert d["schema"] == "page-cli/ask/v1"
    assert d["state"] == "done"
    assert d["continued_from"] == conv_url
    assert d["answer"] == "continued ok"


def test_new_conversation_and_queue_clear(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    env = {"PAGE_CLI_HOME": str(home), "PAGE_CLI_PROTECTED_CONVERSATIONS": "prot01"}

    # Protected target without --new-tab -> exit 3
    monkeypatch.setattr(cli_mod, "list_targets", lambda port: [_target("T_P", "https://gemini.google.com/app/prot01")])
    r_prot = CliRunner().invoke(cli, ["new", "--target-id", "T_P", "--json"], env=env)
    assert r_prot.exit_code == 3
    assert json.loads(r_prot.stdout.strip())["classification"] == "protected_conversation"

    # --new-tab opens fresh background tab and sets mode
    monkeypatch.setattr(cli_mod, "new_target", lambda port, url: _target("T_NEW", url))

    class _FakeNewSession:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, m, p=None):
            return {}

        def evaluate(self, expr, await_promise=True):
            if "has_account_badge" in expr:
                return {"url": "https://gemini.google.com/app", "ready": "complete", "has_prompt": True, "account_ok": True, "wrong_account": False}
            if "aria-pressed" in expr:
                return "true"
            if "querySelectorAll" in expr:
                return 0
            if "location.href" in expr:
                return "https://gemini.google.com/app"
            return {}

    monkeypatch.setattr(cli_mod, "PageSession", lambda ws, timeout=30: _FakeNewSession())
    r_new = CliRunner().invoke(cli, ["new", "--new-tab", "--mode", "chat", "--json"], env=env)
    assert r_new.exit_code == 0
    dn = json.loads(r_new.stdout.strip())
    assert dn["schema"] == "page-cli/new/v1"
    assert dn["opened_new_tab"] is True
    assert dn["mode"] == "chat"
    assert dn["answers"] == 0

    # queue --clear requires exact confirm phrase
    g = SingleFlightGuard(lock_dir=str(home))
    g.acquire("task-held-99")
    g.mark_hold_queue("turn_timeout", target_id="T_NEW", submitted=True)
    g.release(release_queue=False)

    r_nc = CliRunner().invoke(cli, ["queue", "--clear", "--json"], env=env)
    assert r_nc.exit_code == 64

    r_cl = CliRunner().invoke(cli, ["queue", "--clear", "--confirm", "CLEAR task-held-99", "--json"], env=env)
    assert r_cl.exit_code == 0
    dc = json.loads(r_cl.stdout.strip())
    assert dc["cleared"] is True
    assert dc["queue_held"] is False
