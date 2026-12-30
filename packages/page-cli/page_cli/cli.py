"""Single-shot Gemini task/chat runner attached to an existing Chrome via CDP.

Implements Block 5 completion state machine + Block 6 P0 contract base (C01-C06):
- C01: Configuration & profiles (`config.py`, precedence, deep merge, `orca`=480s, port/lock conflict check)
- C02: Exit codes (0/2/3/4/64/130), Click usage->64, uncaught->3 (no traceback), SIGINT/SIGTERM discipline
- C03: Full 22-field `page-cli/ask/v1` JSON envelope, normalized classifications/reasons, `task_id` on all
       stderr JSONL events, zero prose on JSON stderr, `--trace-out` on done/unknown/error (no prompt/answer)
- C04: Local state storage (`last_task.json`, `held_marker.txt`, `operator_audit.jsonl`, crash recovery)
- C05: Target selection (exact `/app` or new tab, never arbitrary fallback) & protected conversation gate
- C06: Hardened read-only resume (anchor fallback, telemetry pre-check & veto, held queue preservation)
"""
from __future__ import annotations

import json
import os
import re
import signal
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

import click
from cli_anything.chrome.utils.cdp import CDPError, PageSession, list_targets
try:
    from cli_anything.chrome.utils.cdp import create_target_background as new_target
except ImportError:
    from cli_anything.chrome.utils.cdp import new_target

from . import __version__
from .adapter_gemini import ADAPTER, build_adapter
from .addon_readonly import (
    run_logs,
    run_model_readonly,
    run_quota,
    run_sessions,
)
from .addon_writes import (
    PageWriteError,
    run_model_switch,
    run_new_conversation,
    run_queue_clear,
    run_rollback,
    switch_model_on_session,
)
from .attach import (
    AttachmentSpec,
    AttachPrecheckError,
    AttachRuntimeError,
    PromptFileError,
    cleanup_attachments_cdp,
    load_prompt_file,
    precheck_attachments,
    upload_attachments_cdp,
)
from .config import ConfigError, ResolvedConfig, load_config
from .gateway_client import (
    fetch_catalog,
    fetch_health,
    fetch_perms,
    fetch_task_diff,
)
from .gateway_telemetry import (
    GatewaySubscription,
    GatewayTelemetry,
    GemBridgeAuditTelemetry,
    StructuredJsonlTelemetry,
)
from .readonly_ops import (
    run_diff,
    run_doctor,
    run_list,
    run_perms,
    run_queue_view,
    run_status,
    run_tools,
)
from .single_flight import SingleFlightBusyError, SingleFlightGuard
from .state_store import (
    StateStoreError,
    delete_held_marker,
    read_held_marker,
    read_last_task,
    resolve_continue_last,
    rfc3339_now,
    write_held_marker,
    write_last_task,
)
from .target_selector import (
    TargetSelectionError,
    assert_not_protected,
    extract_conversation_id,
    find_protected_conversation,
    parse_continue_target,
    select_target_for_ask,
    select_target_for_continue,
    select_target_for_resume,
)
from .wait_done import (
    AdapterBrokenError,
    DomProbeSnapshot,
    ReadbackResult,
    SafetyStopError,
    WaitConfig,
    WaitDoneStateMachine,
    WaitResult,
    WebChannelSessionTracker,
)

PORT = 9322

EXIT_DONE = 0
EXIT_UNKNOWN = 2
EXIT_ERROR = 3
EXIT_BUSY = 4
EXIT_USAGE = 64
EXIT_INTERRUPTED = 130


class DriverError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        classification: str = "error",
        reason: Optional[str] = None,
        hold_queue: bool = False,
    ) -> None:
        super().__init__(message)
        self.classification = classification
        self.reason = reason or classification
        self.hold_queue = hold_queue


class AskInterrupted(KeyboardInterrupt):
    """First SIGINT or SIGTERM during an ask command."""

    def __init__(self, signum: int, count: int) -> None:
        super().__init__(f"interrupted by signal {signum} (count={count})")
        self.signum = signum
        self.count = count


class ForceInterrupted(BaseException):
    """Second SIGINT forcing immediate exit 130 without releasing a held queue."""


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def emit_progress(event: str, *, task_id: Optional[str] = None, **fields: Any) -> None:
    payload: Dict[str, Any] = {"event": event}
    if task_id is not None:
        payload["task_id"] = task_id
    payload.update(fields)
    print(json.dumps(payload, ensure_ascii=False), file=sys.stderr, flush=True)


def _human_error(msg: str) -> str:
    text = (msg or "").strip()
    if text.startswith("page-cli: "):
        return text
    return f"page-cli: {text}"


def _format_unknown_human(reason: str) -> str:
    if reason == "interrupted":
        return "page-cli: 已中断；任务处于 UNKNOWN，队列保持。"
    if reason == "session_unbound":
        return "page-cli: 发送后 5 秒内无法绑定本轮会话，结果未知。请稍后 resume，不要重发。"
    if reason == "network_unavailable":
        return "page-cli: CDP 网络域失效超过 5 秒，结果未知。请人工核对或 resume，不要重发。"
    if reason == "readback_mismatch":
        return "page-cli: 读回长度与稳定样本不一致，结果未知。请使用 --resume-task-id 读回。"
    if reason == "gateway_telemetry_unavailable":
        return "page-cli: 网关遥测不可用，结果未知；队列保持，未发送、未导航。"
    return f"page-cli: 结果未知（{reason}）。没有重发，页面保持原样。"


def _normalize_wait_error(wait_state: str, wait_reason: Optional[str]) -> Tuple[str, str, str]:
    raw = (wait_reason or "").strip()
    if wait_state == "safety_stop":
        if raw.startswith("account_guard_not_ready"):
            return (
                "account_guard",
                "account_guard_not_ready",
                "page-cli: 页面尚未加载完成，已停；未发送。",
            )
        if raw.startswith("account_guard"):
            return (
                "account_guard",
                "account_guard",
                "page-cli: 账号守卫触发：当前页面未匹配指定专用账号（或命中禁用标记），已停。",
            )
        if raw.startswith("confirmation_blocked"):
            return (
                "safety_stop",
                "confirmation_blocked",
                "page-cli: 页面出现确认框，未点击。",
            )
        return (
            "safety_stop",
            "safety_stop",
            "page-cli: 安全闸触发：检测到人机验证或用量限额，已停，不重试。",
        )
    if wait_state == "adapter_broken":
        if "unexpected target navigation" in raw:
            reason_code = "target_navigation"
        elif "turn baseline regressed" in raw:
            reason_code = "turn_baseline_regressed"
        else:
            reason_code = "adapter_broken"
        detail = raw or "adapter_broken"
        return (
            "adapter_broken",
            reason_code,
            f"page-cli: 页面适配器失效：{detail}。没有重发，也没有关闭页面。",
        )
    return (
        wait_state or "internal",
        raw or wait_state or "internal",
        _human_error(raw or wait_state or "internal error"),
    )


def build_ask_envelope(
    *,
    task_id: str,
    state: str,
    answer: Optional[str] = None,
    classification: Optional[str] = None,
    reason: Optional[str] = None,
    error: Optional[str] = None,
    queue_released: bool = True,
    retry_after: Optional[int] = None,
    held_task_id: Optional[str] = None,
    held_target_id: Optional[str] = None,
    target_id: Optional[str] = None,
    conversation_url: Optional[str] = None,
    mode: str = "task",
    timeout_seconds: int = 600,
    resume: bool = False,
    continued_from: Optional[str] = None,
    milestones: Optional[Dict[str, Any]] = None,
    started_at: Optional[str] = None,
    finished_at: Optional[str] = None,
    elapsed_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """Construct the canonical 22-field `page-cli/ask/v1` JSON envelope (Spec 4.2)."""
    return {
        "schema": "page-cli/ask/v1",
        "task_id": task_id,
        "state": state,
        "answer": answer,
        "classification": classification,
        "reason": reason,
        "error": error,
        "queue_released": queue_released,
        "retry_after": retry_after,
        "held_task_id": held_task_id,
        "held_target_id": held_target_id,
        "target_id": target_id,
        "conversation_url": conversation_url,
        "mode": mode,
        "timeout_seconds": timeout_seconds,
        "resume": resume,
        "continued_from": continued_from,
        "milestones": milestones,
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_seconds": elapsed_seconds,
        "version": __version__,
    }


def _default_milestones() -> Dict[str, Any]:
    return {"terminate_rel_ms": None, "stable_samples": []}


def jsstr(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def evaluate(session: PageSession, expr: str) -> Any:
    return session.evaluate(expr, await_promise=True)


def key(session: PageSession, key_name: str, code: str, modifiers: int = 0) -> None:
    vk = ord(key_name.upper()) if len(key_name) == 1 else {"Backspace": 8, "Enter": 13, "Escape": 27}.get(key_name, 0)
    params = {"key": key_name, "code": code, "windowsVirtualKeyCode": vk, "modifiers": modifiers}
    session.send("Input.dispatchKeyEvent", {"type": "keyDown", **params})
    session.send("Input.dispatchKeyEvent", {"type": "keyUp", **params})


def query_contract(
    session: PageSession,
    *,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
) -> Dict[str, Any]:
    """Pre-send page contract check (uses textContent to avoid layout reflow)."""
    adapter = build_adapter(
        expected_account=expected_account,
        forbidden_markers=forbidden_markers,
    )
    return evaluate(
        session,
        """(() => {
      const a = %s;
      const q = s => document.querySelector(s);
      const prompt = q(a.prompt), task = q(a.task_button), chat = q(a.chat_button);
      const txt = document.body?.textContent || '';
      const lower = txt.toLowerCase();
      const isSignInUrl = /(?:^|\\.)accounts\\.google\\.com/i.test(location.hostname || '');
      const hasSignInCta = !!q("a[href*='ServiceLogin'], a[href*='accounts.google.com/signin']");
      const hasAccountBadge = !!q("[aria-label*='Google Account'], [aria-label*='Google 账号'], [aria-label*='Google 帳戶'], a[href*='SignOutOptions']");
      const loggedIn = !isSignInUrl && (hasAccountBadge || !!prompt || !hasSignInCta);
      const hasExpected = Array.isArray(a.account_markers) && a.account_markers.length > 0;
      const accountOk = hasExpected ? (loggedIn && a.account_markers.every(x => txt.includes(x))) : loggedIn;
      const wrong = Array.isArray(a.wrong_account_markers) && a.wrong_account_markers.some(x => txt.includes(x));
      return {
        url: location.href,
        title: document.title,
        ready: document.readyState,
        prompt: !!prompt,
        task: !!task,
        chat: !!chat,
        answers: document.querySelectorAll(a.answer).length,
        placeholder: prompt?.getAttribute('data-placeholder') || prompt?.getAttribute('aria-label') || '',
        account: accountOk,
        wrong: wrong,
        captcha: a.captcha_markers.some(x => lower.includes(x.toLowerCase())),
        quota: a.quota_markers.some(x => lower.includes(x.toLowerCase())),
        dialogs: !!q(a.confirm_dialog)
      };
    })()"""
        % jsstr(adapter),
    )


def ensure_page(
    port: int,
    target_id: Optional[str] = None,
    *,
    resume: bool = False,
    fallback_target_id: Optional[str] = None,
    protected_ids: Optional[Tuple[str, ...]] = None,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Select target tab using C05 rules (exact `/app` or new tab, protected gate enforced)."""
    try:
        if resume:
            return select_target_for_resume(
                port,
                target_id=target_id,
                fallback_target_id=fallback_target_id,
                protected_ids=protected_ids,
                list_targets_fn=list_targets,
                on_protected_refused=on_protected_refused,
            )
        return select_target_for_ask(
            port,
            target_id=target_id,
            protected_ids=protected_ids,
            list_targets_fn=list_targets,
            new_target_fn=new_target,
            on_protected_refused=on_protected_refused,
        )
    except TargetSelectionError as exc:
        raise DriverError(
            str(exc),
            classification=exc.classification,
            reason=exc.reason,
        ) from exc


def checked(
    session: PageSession,
    *,
    require_prompt: bool = True,
    check_dialogs: bool = True,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
    protected_ids: Optional[Tuple[str, ...]] = None,
    on_protected_refused: Optional[Callable[[str], None]] = None,
    guard_retry_ms: int = 0,
    guard_retry_interval_ms: int = 500,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Post-attach read-only gate (Spec 0.3, 2.3.4, and Section 9 account_guard retry)."""
    eff_max_ms = max(0, min(int(guard_retry_ms), 30000))
    eff_iv_ms = max(100, min(int(guard_retry_interval_ms), 2000))
    t0 = time.monotonic()
    attempt = 0

    while True:
        attempt += 1
        try:
            state = query_contract(
                session,
                expected_account=expected_account,
                forbidden_markers=forbidden_markers,
            )
        except CDPError as exc:
            raise DriverError(
                f"page-cli: 页面适配器失效：DOM 探测失败 ({exc})。没有重发，也没有关闭页面。",
                classification="adapter_broken",
                reason="adapter_broken",
            ) from exc
        if not isinstance(state, dict):
            raise DriverError(
                "page-cli: 页面适配器失效：DOM 契约探针返回非字典。没有重发，也没有关闭页面。",
                classification="adapter_broken",
                reason="adapter_broken",
            )
        # 1. Protected conversation gate first (Spec 0.3)
        try:
            assert_not_protected(
                str(state.get("url") or ""),
                protected_ids=protected_ids,
                on_refused=on_protected_refused,
            )
        except TargetSelectionError as exc:
            raise DriverError(
                str(exc),
                classification=exc.classification,
                reason=exc.reason,
            ) from exc
        # 2. Account gate (Section 9: wrong -> immediate stop; not account_ok -> bounded retry)
        if state.get("wrong"):
            raise DriverError(
                "page-cli: 账号守卫触发：当前页面命中禁用账号标记，已停。",
                classification="account_guard",
                reason="account_guard",
            )
        if not state.get("account"):
            elapsed_ms = int((time.monotonic() - t0) * 1000.0)
            if eff_max_ms > 0 and elapsed_ms < eff_max_ms:
                not_ready = str(state.get("ready") or "") != "complete" or not state.get("prompt")
                emit_progress(
                    "account_guard_retry",
                    task_id=task_id,
                    attempt=attempt,
                    elapsed_ms=elapsed_ms,
                    reason="page_not_ready" if not_ready else "account_marker_pending",
                )
                time.sleep(min(eff_iv_ms, eff_max_ms - elapsed_ms) / 1000.0)
                continue
            not_ready = str(state.get("ready") or "") != "complete" or not state.get("prompt")
            if eff_max_ms > 0 and not_ready:
                raise DriverError(
                    "page-cli: 页面尚未加载完成，已停；未发送。",
                    classification="account_guard",
                    reason="account_guard_not_ready",
                )
            raise DriverError(
                "page-cli: 账号守卫触发：当前页面未匹配指定专用账号（或命中禁用标记），已停。",
                classification="account_guard",
                reason="account_guard",
            )
        break
    # 3. Safety stop (captcha / quota)
    if state.get("captcha") or state.get("quota"):
        raise DriverError(
            "page-cli: 安全闸触发：检测到人机验证或用量限额，已停，不重试。",
            classification="safety_stop",
            reason="safety_stop",
        )
    # 4. Confirmation dialog gate (before any mode click or input)
    if check_dialogs and state.get("dialogs"):
        raise DriverError(
            "page-cli: 页面出现确认框，未点击。",
            classification="safety_stop",
            reason="confirmation_blocked",
        )
    # 5. Required prompt selector
    if require_prompt and not state.get("prompt"):
        raise DriverError(
            "page-cli: 页面适配器失效：编辑框选择器缺失。没有重发，也没有关闭页面。",
            classification="adapter_broken",
            reason="adapter_broken",
        )
    return state


def open_task(
    session: PageSession,
    timeout: float = 45,
    *,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
    protected_ids: Optional[Tuple[str, ...]] = None,
    on_protected_refused: Optional[Callable[[str], None]] = None,
    allow_existing_conversation: bool = False,
    requested_model: Optional[str] = None,
    guard_retry_ms: int = 0,
    guard_retry_interval_ms: int = 500,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        state = checked(
            session,
            require_prompt=False,
            expected_account=expected_account,
            forbidden_markers=forbidden_markers,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
            guard_retry_ms=guard_retry_ms,
            guard_retry_interval_ms=guard_retry_interval_ms,
            task_id=task_id,
        )
        url = str(state.get("url") or "")
        is_transient_blank = (not url) or url.lower().startswith("about:blank")
        if is_transient_blank:
            if time.monotonic() >= deadline:
                raise DriverError(
                    "page-cli: 页面适配器失效：当前页面不是 Gemini /app。没有重发，也没有关闭页面。",
                    classification="adapter_broken",
                    reason="adapter_broken",
                )
            time.sleep(0.2)
            continue
        if "/app/" not in url and url.rstrip("/") != ADAPTER["url"]:
            raise DriverError(
                "page-cli: 页面适配器失效：当前页面不是 Gemini /app。没有重发，也没有关闭页面。",
                classification="adapter_broken",
                reason="adapter_broken",
            )
        break
    # Spec 4.1.5 #3 / M5: Existing conversation locks model; reject non-'keep' --model BEFORE waiting on home mode buttons.
    if requested_model and requested_model.strip().lower() != "keep" and extract_conversation_id(url) is not None:
        raise DriverError(
            "page-cli: 当前标签页为已有对话，按设计锁定模型，不支持切换模型；已停止且未点击、未发送（如需沿用当前模型请传 --model keep）。",
            classification="model_locked",
            reason="model_locked",
        )
    while True:
        is_existing = extract_conversation_id(str(state.get("url") or "")) is not None
        modes_ready = (state.get("task") and state.get("chat")) or (allow_existing_conversation and is_existing)
        if state.get("ready") == "complete" and state.get("prompt") and modes_ready:
            return state
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)
        state = checked(
            session,
            require_prompt=False,
            expected_account=expected_account,
            forbidden_markers=forbidden_markers,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
            guard_retry_ms=guard_retry_ms,
            guard_retry_interval_ms=guard_retry_interval_ms,
            task_id=task_id,
        )
    raise DriverError(
        "page-cli: 页面适配器失效：Gemini 编辑框或模式按钮未在超时内就绪。没有重发，也没有关闭页面。",
        classification="adapter_broken",
        reason="adapter_broken",
    )


def _normalize_editor_text(text: str) -> str:
    """Normalize line breaks and contenteditable spacing for Quill innerText comparison.

    Quill wraps each line in <p>...</p> (and blank lines in <p><br></p>), so Chromium's
    innerText expands single \\n into \\n\\n (and blank lines into \\n\\n\\n\\n), may convert
    spaces to NBSP (\\u00a0), and may insert zero-width markers (\\u200b/\\ufeff). Compare
    non-empty trimmed lines in exact order.
    """
    cleaned = re.sub(r"[\u200b\ufeff]", "", text.replace("\r\n", "\n").replace("\r", "\n"))
    lines = [
        re.sub(r"[ \t\u00a0]+", " ", ln).strip()
        for ln in cleaned.split("\n")
    ]
    return "\n".join(ln for ln in lines if ln)


def compute_prompt_marker(prompt: str) -> str:
    text = prompt[len("@Gembridge") :].strip() if prompt.startswith("@Gembridge") else prompt.strip()
    if not text:
        return "Gembridge" if prompt.startswith("@Gembridge") else ""
    first_line = next(
        (ln.strip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if ln.strip()),
        "",
    )
    return first_line[:50]


_IDLE_CALLBACK_SHIM_JS = """(() => {
  const vis = document.visibilityState;
  let patched = false;
  if (typeof window.requestIdleCallback === 'function' && !window.__pageCliRicShim) {
    const hasOwn = Object.prototype.hasOwnProperty.call(window, 'requestIdleCallback');
    const origFn = window.requestIdleCallback;
    const wrapped = function(cb, opts) {
      if (opts && typeof opts.timeout === 'number' && isFinite(opts.timeout) && opts.timeout <= 200) {
        return origFn.call(window, cb, opts);
      }
      return origFn.call(window, cb, Object.assign({}, opts || {}, {timeout: 50}));
    };
    window.requestIdleCallback = wrapped;
    window.__pageCliRicShim = {origFn, hasOwn, wrapped};
    patched = true;
  }
  return {vis, patched, active: Boolean(window.__pageCliRicShim)};
})()"""

_RESTORE_IDLE_CALLBACK_SHIM_JS = """(() => {
  const state = window.__pageCliRicShim;
  if (!state) return {restored: false};
  let restored = false;
  if (window.requestIdleCallback === state.wrapped) {
    if (state.hasOwn) {
      window.requestIdleCallback = state.origFn;
    } else {
      delete window.requestIdleCallback;
    }
    restored = true;
  }
  delete window.__pageCliRicShim;
  return {restored};
})()"""


def _enable_focus_emulation(session: PageSession) -> bool:
    """Best-effort enable CDP focus emulation so minimized tabs keep visibilityState=visible and rAF active."""
    try:
        session.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
        return True
    except CDPError:
        return False


def _ensure_page_active_for_send(
    session: PageSession,
    *,
    focus_already_emulated: Optional[bool] = None,
) -> Dict[str, Any]:
    """Keep minimized/background tabs active for Gemini turn-0 submission without stealing OS focus.

    When Chrome is minimized or the target tab is inactive (document.visibilityState === 'hidden'),
    Chromium pauses compositor frames / requestAnimationFrame and can starve untimed
    requestIdleCallback calls. Enabling CDP focus emulation flips visibilityState to 'visible'
    and unfreezes rAF, while the bounded rIC shim guarantees untimed idle callbacks fire promptly.
    """
    if focus_already_emulated is None:
        focus_emulated = _enable_focus_emulation(session)
    else:
        focus_emulated = bool(focus_already_emulated)
    shim_res: Dict[str, Any] = {}
    try:
        raw = evaluate(session, _IDLE_CALLBACK_SHIM_JS)
        if isinstance(raw, dict):
            shim_res = raw
    except CDPError:
        pass
    ric_patched = bool(shim_res.get("patched"))
    return {
        "focus_emulated": focus_emulated,
        "visibility_state": shim_res.get("vis"),
        "ric_patched": ric_patched,
        "ric_active": bool(shim_res.get("active", ric_patched)),
    }


def _restore_page_after_send(session: PageSession) -> None:
    """Best-effort cleanup of requestIdleCallback shim and CDP focus emulation on session exit."""
    try:
        evaluate(session, _RESTORE_IDLE_CALLBACK_SHIM_JS)
    except CDPError:
        pass
    try:
        session.send("Emulation.setFocusEmulationEnabled", {"enabled": False})
    except CDPError:
        pass


def send_task(
    session: PageSession,
    prompt: str,
    *,
    task_id: str,
    mode: str = "task",
    opened_state: Optional[Dict[str, Any]] = None,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
    protected_ids: Optional[Tuple[str, ...]] = None,
    on_before_send_click: Optional[Callable[[float, str], None]] = None,
    on_protected_refused: Optional[Callable[[str], None]] = None,
    confirm_window_seconds: float = 60.0,
    pending_notice_seconds: float = 30.0,
    is_continue: bool = False,
    requested_model: Optional[str] = None,
    attachments: Tuple[AttachmentSpec, ...] = (),
    cfg: Optional[ResolvedConfig] = None,
    guard_retry_ms: int = 0,
    guard_retry_interval_ms: int = 500,
    focus_already_emulated: Optional[bool] = None,
) -> Tuple[int, str, str, float]:
    """Prepare model/attachments/mode/input, record pre-send baseline right before click, and confirm submission.

    Strict Spec 4.1.2 & 4.1.5 order:
    1-4. Gates + editor verified
    5. Model eligibility & switch (BEFORE attachments; failure stops with zero attachments uploaded)
    6-7. Attachment upload via CDP DOM.setFileInputFiles + chip readiness verification
    8. Mode confirm (skipped on existing conversation when home mode buttons absent), input text, final gates
    9. Click send; never resends once dispatched.
    """
    opened = opened_state or open_task(
        session,
        expected_account=expected_account,
        forbidden_markers=forbidden_markers,
        protected_ids=protected_ids,
        on_protected_refused=on_protected_refused,
        allow_existing_conversation=is_continue,
        requested_model=requested_model,
        guard_retry_ms=guard_retry_ms,
        guard_retry_interval_ms=guard_retry_interval_ms,
        task_id=task_id,
    )

    active_prep = _ensure_page_active_for_send(session, focus_already_emulated=focus_already_emulated)

    # Step 5: Model eligibility & switch BEFORE uploading attachments (Spec 4.1.5)
    if requested_model:
        try:
            mres = switch_model_on_session(session, requested_model)
            if mres.get("model_read_failed"):
                emit_progress("model_read_failed", task_id=task_id, requested=requested_model, model_label=None)
            else:
                emit_progress(
                    "model_switched" if mres.get("switched") else "model_checked",
                    task_id=task_id,
                    requested=requested_model,
                    current_key=mres.get("current_key"),
                    current_label=mres.get("current_label"),
                    verified=mres.get("verified"),
                )
        except PageWriteError as exc:
            raise DriverError(
                str(exc),
                classification=exc.classification,
                reason=exc.reason,
            ) from exc

    # Steps 6-7: Upload attachments & wait for chip readiness (Spec 4.1.2)
    uploaded_attachments = False
    if attachments:
        if cfg is None:
            raise DriverError(
                "page-cli: 内部错误：缺少配置对象，无法上传附件。",
                classification="internal",
                reason="internal",
            )
        try:
            upload_attachments_cdp(
                session,
                attachments,
                cfg,
                progress_cb=lambda ev, fields: emit_progress(ev, task_id=task_id, **fields),
            )
            uploaded_attachments = True
        except AttachRuntimeError as exc:
            raise DriverError(
                str(exc),
                classification=exc.classification,
                reason=exc.reason,
            ) from exc

    def _cleanup_if_uploaded() -> None:
        if not uploaded_attachments:
            return
        clean_ok, clean_detail = cleanup_attachments_cdp(session)
        emit_progress(
            "attach_cleanup",
            task_id=task_id,
            status="ok" if clean_ok else "attach_cleanup_failed",
            detail=clean_detail,
        )

    try:
        is_existing_conv = extract_conversation_id(str(opened.get("url") or "")) is not None
        btn_key = "task_button" if mode == "task" else "chat_button"
        btn_sel = jsstr(ADAPTER[btn_key])
        btn_state = evaluate(session, f"document.querySelector({btn_sel})?.getAttribute('aria-pressed')")
        if btn_state is None:
            if is_continue and is_existing_conv:
                # Spec 4.1.3: existing conversation pages omit home task/chat toggle buttons
                btn_state = "omitted_existing_conversation"
            else:
                raise DriverError(
                    f"page-cli: 页面适配器失效：找不到 {mode} 模式按钮。没有重发，也没有关闭页面。",
                    classification="adapter_broken",
                    reason="adapter_broken",
                )
        else:
            if btn_state != "true":
                evaluate(session, f"document.querySelector({btn_sel}).click()")
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    btn_state = evaluate(session, f"document.querySelector({btn_sel})?.getAttribute('aria-pressed')")
                    if btn_state == "true":
                        break
                    time.sleep(0.1)
            if btn_state != "true":
                raise DriverError(
                    f"page-cli: 页面适配器失效：{mode} 模式按钮 aria-pressed 未变为 true。没有重发，也没有关闭页面。",
                    classification="adapter_broken",
                    reason="adapter_broken",
                )
        state = checked(
            session,
            expected_account=expected_account,
            forbidden_markers=forbidden_markers,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
            guard_retry_ms=guard_retry_ms,
            guard_retry_interval_ms=guard_retry_interval_ms,
            task_id=task_id,
        )
        emit_progress(
            "mode_confirmed",
            task_id=task_id,
            mode=mode,
            aria_pressed=btn_state,
            actual_placeholder=state.get("placeholder"),
        )
        baseline = int(state["answers"])
        prompt_sel = jsstr(ADAPTER["prompt"])
        editor = evaluate(
            session,
            f"(() => {{const e=document.querySelector({prompt_sel}); return {{text:e?.innerText||'',html:e?.outerHTML||''}}}})()",
        )
        if editor["text"].strip():
            evaluate(session, f"document.querySelector({prompt_sel}).focus()")
            key(session, "a", "KeyA", modifiers=2)
            key(session, "Backspace", "Backspace")
            cleared = evaluate(session, f"document.querySelector({prompt_sel})?.innerText||''")
            if cleared.strip():
                raise DriverError(
                    "page-cli: 输入框有残留草稿，未发送。",
                    classification="draft_clear_failed",
                    reason="draft_clear_failed",
                )
            emit_progress("cleared_draft", task_id=task_id, previous_chars=len(editor["text"]))

        evaluate(session, f"document.querySelector({prompt_sel}).focus()")
        if prompt.startswith("@Gembridge"):
            session.send("Input.insertText", {"text": "@"})
            time.sleep(0.4)
            selected = evaluate(
                session,
                "(() => {const b=[...document.querySelectorAll('[role=menuitem]')].find(x=>x.getAttribute('aria-label')==='Gembridge'); if(!b)return false; b.click(); return true})()",
            )
            if not selected:
                raise DriverError(
                    "page-cli: 页面适配器失效：未找到 @Gembridge 菜单项，未发送。",
                    classification="adapter_broken",
                    reason="adapter_broken",
                )
            mention = evaluate(
                session,
                "!!document.querySelector('[data-chip-raw-text=\"@Gembridge\"] [data-mention-tool-name][data-doc-chip-title=\"Gembridge\"]')",
            )
            if not mention:
                raise DriverError(
                    "page-cli: 页面适配器失效：@Gembridge 芯片未插入，未发送。",
                    classification="adapter_broken",
                    reason="adapter_broken",
                )
            rest = prompt[len("@Gembridge") :].lstrip().replace("\r\n", "\n").replace("\r", "\n")
            if rest:
                session.send("Input.insertText", {"text": " " + rest})
            current = evaluate(session, f"document.querySelector({prompt_sel})?.innerText||''")
            if current.rstrip().endswith("@"):
                key(session, "Backspace", "Backspace")
        else:
            session.send("Input.insertText", {"text": prompt.replace("\r\n", "\n").replace("\r", "\n")})

        typed = evaluate(session, f"document.querySelector({prompt_sel})?.innerText||''")
        norm_typed = _normalize_editor_text(str(typed or ""))
        if prompt.startswith("@Gembridge"):
            norm_rest = _normalize_editor_text(prompt[len("@Gembridge") :])
            input_ok = "Gembridge" in str(typed or "") and (not norm_rest or norm_rest in norm_typed)
        else:
            input_ok = norm_typed == _normalize_editor_text(prompt)
        if not input_ok:
            raise DriverError(
                "page-cli: 文本没有进入输入框，未发送。",
                classification="input_failed",
                reason="input_failed",
            )

        # Re-check protected URL, account, captcha/quota, and confirmation dialogs right before submit.
        state = checked(
            session,
            expected_account=expected_account,
            forbidden_markers=forbidden_markers,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
            guard_retry_ms=guard_retry_ms,
            guard_retry_interval_ms=guard_retry_interval_ms,
            task_id=task_id,
        )

        button = jsstr(ADAPTER["send_button"])
        button_info = evaluate(
            session,
            f"(() => {{const b=document.querySelector({button}); if(!b) return null; const r=b.getBoundingClientRect(); return {{html:b.outerHTML,disabled:b.disabled||b.getAttribute('aria-disabled')==='true',x:r.x+r.width/2,y:r.y+r.height/2}}}})()",
        )
        if not button_info or button_info["disabled"]:
            raise DriverError(
                "page-cli: 页面适配器失效：发送按钮缺失或不可用，未发送。",
                classification="adapter_broken",
                reason="adapter_broken",
            )
    except Exception:
        _cleanup_if_uploaded()
        raise
    emit_progress(
        "send_target",
        task_id=task_id,
        outerHTML=button_info["html"],
        editor_before_chars=len(typed),
        method="CDP Input.dispatchMouseEvent",
        focus_emulated=active_prep["focus_emulated"],
        visibility_state=active_prep["visibility_state"],
        ric_patched=active_prep["ric_patched"],
        ric_active=active_prep["ric_active"],
    )

    # Establish pre-send baseline and persist submitted=True right before clicking send.
    t_send_ms = time.monotonic() * 1000.0
    if on_before_send_click is not None:
        on_before_send_click(t_send_ms, state["url"])

    try:
        x, y = button_info["x"], button_info["y"]
        session.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
        session.send("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
        session.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
    except Exception as exc:
        raise DriverError(
            "page-cli: 结果未知（send_unknown）。点击派发异常，可能已提交；未重发，页面保持原样。",
            classification="unknown",
            reason="send_unknown",
            hold_queue=True,
        ) from exc

    # Confirm submission (cleared composer, new answer node, or URL change + prompt echo).
    # Never submit a second time.
    marker = compute_prompt_marker(prompt)
    click_mono = time.monotonic()
    hard_deadline = click_mono + confirm_window_seconds
    reported_pending = False
    while time.monotonic() < hard_deadline:
        try:
            confirm_state = evaluate(
                session,
                f"(() => {{const e=document.querySelector({prompt_sel}); const n=document.querySelectorAll({jsstr(ADAPTER['answer'])}).length; const body=document.body?.textContent||''; return {{url:location.href,composer:e?.textContent||'', answers:n, promptEcho:body.includes({jsstr(marker)})}}}})()",
            )
        except CDPError as exc:
            err_s = str(exc)
            if "CDP connection lost" in err_s or "failed to send" in err_s:
                raise DriverError(
                    "page-cli: 结果未知（send_unconfirmed）。发送后 CDP 连接中断，未重发，页面保持原样。",
                    classification="unknown",
                    reason="send_unconfirmed",
                    hold_queue=True,
                ) from exc
            confirm_state = None
        if isinstance(confirm_state, dict):
            composer_val = str(confirm_state.get("composer") or "")
            if (
                not composer_val.strip()
                or int(confirm_state.get("answers") or 0) > baseline
                or (confirm_state.get("url") != opened["url"] and confirm_state.get("promptEcho"))
            ):
                # Never leak prompt text into progress events (Spec 4.5 invariant 5).
                sanitized_composer = "" if not composer_val.strip() else f"<non-empty:{len(composer_val)}>"
                url_after = str(confirm_state.get("url") or opened["url"])
                emit_progress(
                    "send_confirmed",
                    task_id=task_id,
                    composer_after=sanitized_composer,
                    answers_after=int(confirm_state.get("answers") or 0),
                    url_after=url_after,
                    confirmation_delay_seconds=round(time.monotonic() - click_mono, 3),
                )
                return baseline, str(opened["url"]), url_after, t_send_ms
        if not reported_pending and time.monotonic() - click_mono >= pending_notice_seconds:
            emit_progress(
                "send_confirmation_pending",
                task_id=task_id,
                elapsed_seconds=int(pending_notice_seconds),
                state="not_yet_confirmed_no_retry",
            )
            reported_pending = True
        try:
            session.poll_events(0.1)
        except CDPError:
            pass
        time.sleep(0.15)
    raise DriverError(
        f"page-cli: 结果未知（send_unconfirmed）。{int(round(confirm_window_seconds))} 秒内未确认提交；未重发，页面保持原样。",
        classification="unknown",
        reason="send_unconfirmed",
        hold_queue=True,
    )


class CDPPageDriver:
    """Real CDP implementation of PageDriverPort (zero-reflow probe + atomic readback)."""

    def __init__(
        self,
        session: PageSession,
        tracker: WebChannelSessionTracker,
        *,
        expected_account: Optional[str] = None,
        forbidden_markers: Tuple[str, ...] = (),
    ) -> None:
        self.session = session
        self.tracker = tracker
        self._adapter = build_adapter(
            expected_account=expected_account,
            forbidden_markers=forbidden_markers,
        )
        self._network_healthy = True
        self.last_url: Optional[str] = None

    def on_cdp_event(self, event: Dict[str, Any]) -> None:
        """Attached to PageSession.event_handlers to capture events in real time."""
        method = event.get("method") or ""
        if method.startswith("Network."):
            now_ms = time.monotonic() * 1000.0
            self.tracker.consume_cdp_event(event, observed_ms=now_ms)

    def pump_network_events(self, duration_ms: float) -> Tuple[List[Dict[str, Any]], bool]:
        if not self._network_healthy:
            time.sleep(max(0.0, duration_ms) / 1000.0)
            return [], False
        try:
            self.session.poll_events(max(0.005, duration_ms / 1000.0))
            return [], True
        except CDPError:
            self._network_healthy = False
            return [], False

    def probe_dom_fast(self, baseline_turns: int, marker: str) -> DomProbeSnapshot:
        """Zero-reflow DOM probe: reads textContent.length and aria-busy ONLY."""
        t0 = time.monotonic() * 1000.0
        js = f"""(() => {{
          const a = {jsstr(self._adapter)};
          const baseline = {int(baseline_turns)};
          const marker = {jsstr(marker or '')};
          const responses = [...document.querySelectorAll(a.answer)];
          const turns = [...document.querySelectorAll(a.user_query + ',' + a.answer)];
          let root = null;
          if (marker) {{
            const qi = turns.map((e, i) => e.tagName === 'USER-QUERY' && (e.textContent || '').includes(marker) ? i : -1).filter(i => i >= 0).at(-1);
            if (qi !== undefined) {{
              const cand = turns.slice(qi + 1).find(e => e.tagName === 'MODEL-RESPONSE');
              if (cand && responses.indexOf(cand) >= baseline) root = cand;
            }}
          }}
          if (!root && responses.length > baseline) {{
            root = responses[baseline];
          }}
          const panel = root ? root.querySelector(a.answer_text) : null;
          const bodyTxt = document.body?.textContent || '';
          const lower = bodyTxt.toLowerCase();
          const stopPresent = !!document.querySelector(a.stop_button);
          const copyPresent = !!(root ? root.querySelector(a.copy_button) : document.querySelector(a.copy_button));
          const spinner = !!(root && root.querySelector('[role="progressbar"], mat-progress-spinner, .loading-indicator'));
          const isSignInUrl = /(?:^|\\.)accounts\\.google\\.com/i.test(location.hostname || '');
          const hasSignInCta = !!document.querySelector("a[href*='ServiceLogin'], a[href*='accounts.google.com/signin']");
          const hasAccountBadge = !!document.querySelector("[aria-label*='Google Account'], [aria-label*='Google 账号'], [aria-label*='Google 帳戶'], a[href*='SignOutOptions']");
          const hasPrompt = !!document.querySelector(a.prompt);
          const loggedIn = !isSignInUrl && (hasAccountBadge || hasPrompt || !hasSignInCta);
          const hasExpected = Array.isArray(a.account_markers) && a.account_markers.length > 0;
          const accountOk = hasExpected ? (loggedIn && a.account_markers.every(x => bodyTxt.includes(x))) : loggedIn;
          const wrongAccount = Array.isArray(a.wrong_account_markers) && a.wrong_account_markers.some(x => bodyTxt.includes(x));
          return {{
            url: location.href,
            answers_count: responses.length,
            bound: !!root,
            panel_present: !!panel,
            panel_busy: panel ? panel.getAttribute('aria-busy') : null,
            text_content_len: panel ? (panel.textContent || '').length : 0,
            stop_present: stopPresent,
            copy_present: copyPresent,
            dialogs: !!document.querySelector(a.confirm_dialog),
            captcha: a.captcha_markers.some(x => lower.includes(x.toLowerCase())),
            quota: a.quota_markers.some(x => lower.includes(x.toLowerCase())),
            account_ok: accountOk,
            wrong_account: wrongAccount,
            unexplained_active_step: spinner
          }};
        }})()"""
        try:
            raw = evaluate(self.session, js)
        except CDPError as exc:
            raise AdapterBrokenError(f"adapter_broken: DOM evaluate failed ({exc})") from exc
        eval_ms = (time.monotonic() * 1000.0) - t0
        if not isinstance(raw, dict):
            raise AdapterBrokenError("adapter_broken: fast DOM probe returned non-dict")
        url = str(raw.get("url") or "")
        if url:
            self.last_url = url
        return DomProbeSnapshot(
            url=url,
            answers_count=int(raw.get("answers_count") or 0),
            bound=bool(raw.get("bound")),
            panel_present=bool(raw.get("panel_present")),
            panel_busy=raw.get("panel_busy"),
            text_content_len=int(raw.get("text_content_len") or 0),
            stop_present=bool(raw.get("stop_present")),
            copy_present=bool(raw.get("copy_present")),
            dialogs=bool(raw.get("dialogs")),
            captcha=bool(raw.get("captcha")),
            quota=bool(raw.get("quota")),
            account_ok=bool(raw.get("account_ok")),
            wrong_account=bool(raw.get("wrong_account")),
            unexplained_active_step=bool(raw.get("unexplained_active_step")),
            eval_ms=eval_ms,
        )

    def read_full_current_turn_once(self, baseline_turns: int, marker: str) -> ReadbackResult:
        """Atomic single-shot readback: returns rendered Markdown + textContent.length + innerText.length."""
        t0 = time.monotonic() * 1000.0
        js = f"""(() => {{
          const a = {jsstr(ADAPTER)};
          const baseline = {int(baseline_turns)};
          const marker = {jsstr(marker or '')};
          const responses = [...document.querySelectorAll(a.answer)];
          const turns = [...document.querySelectorAll(a.user_query + ',' + a.answer)];
          let root = null;
          if (marker) {{
            const qi = turns.map((e, i) => e.tagName === 'USER-QUERY' && (e.textContent || '').includes(marker) ? i : -1).filter(i => i >= 0).at(-1);
            if (qi !== undefined) {{
              const cand = turns.slice(qi + 1).find(e => e.tagName === 'MODEL-RESPONSE');
              if (cand && responses.indexOf(cand) >= baseline) root = cand;
            }}
          }}
          if (!root && responses.length > baseline) {{
            root = responses[baseline];
          }}
          const panel = root ? root.querySelector(a.answer_text) : null;
          if (!panel) {{
            return {{bound: !!root, panel_present: false, panel_busy: null, text_content_len: 0, inner_text_len: 0, markdown_text: ''}};
          }}
          const walk = n => {{
            if (n.nodeType === 3) return n.nodeValue;
            if (n.nodeType !== 1) return '';
            const tag = n.tagName.toLowerCase();
            if (tag === 'pre') return '\\n```\\n' + (n.innerText || n.textContent || '') + '\\n```\\n';
            const c = [...n.childNodes].map(walk).join('');
            if (tag === 'br') return '\\n';
            if (/^h[1-6]$/.test(tag)) return '\\n' + '#'.repeat(Number(tag[1])) + ' ' + c.trim() + '\\n\\n';
            if (tag === 'p') return c.trim() + '\\n\\n';
            if (tag === 'li') return '- ' + c.trim() + '\\n';
            if (tag === 'ul' || tag === 'ol') return c + '\\n';
            if (tag === 'code' && n.parentElement?.tagName !== 'PRE') return '`' + c + '`';
            if (tag === 'strong' || tag === 'b') return '**' + c + '**';
            if (tag === 'em' || tag === 'i') return '*' + c + '*';
            if (tag === 'a') return '[' + c + '](' + n.href + ')';
            return c;
          }};
          const tcLen = (panel.textContent || '').length;
          const itLen = (panel.innerText || '').length;
          const md = walk(panel).replace(/\\n{{3,}}/g, '\\n\\n').trim();
          return {{
            bound: true,
            panel_present: true,
            panel_busy: panel.getAttribute('aria-busy'),
            text_content_len: tcLen,
            inner_text_len: itLen,
            markdown_text: md
          }};
        }})()"""
        try:
            raw = evaluate(self.session, js)
        except CDPError as exc:
            raise AdapterBrokenError(f"adapter_broken: readback evaluate failed ({exc})") from exc
        eval_ms = (time.monotonic() * 1000.0) - t0
        if not isinstance(raw, dict):
            raise AdapterBrokenError("adapter_broken: readback evaluate returned non-dict")
        return ReadbackResult(
            bound=bool(raw.get("bound")),
            panel_present=bool(raw.get("panel_present")),
            panel_busy=raw.get("panel_busy"),
            text_content_len=int(raw.get("text_content_len") or 0),
            inner_text_len=int(raw.get("inner_text_len") or 0),
            markdown_text=str(raw.get("markdown_text") or ""),
            eval_ms=eval_ms,
        )


def wait_done(
    session: PageSession,
    *,
    task_id: str,
    target_id: str,
    baseline_turns: int,
    baseline_url: str,
    marker: str,
    tracker: WebChannelSessionTracker,
    driver: CDPPageDriver,
    telemetry_sub: Optional[GatewaySubscription] = None,
    timeout: int = 600,
    config: Optional[WaitConfig] = None,
) -> WaitResult:
    """Run the block5-stage2-design.md wait_done state machine."""
    cfg = config or WaitConfig(turn_timeout_ms=int(timeout * 1000))
    emit_progress("waiting", task_id=task_id, timeout_seconds=timeout)
    machine = WaitDoneStateMachine(
        task_id=task_id,
        target_id=target_id,
        baseline_turns=baseline_turns,
        baseline_url=baseline_url,
        marker=marker,
        driver=driver,
        tracker=tracker,
        telemetry_sub=telemetry_sub,
        config=cfg,
        progress_cb=lambda ev, fields: emit_progress(ev, task_id=task_id, **fields),
    )
    return machine.run()


def _resume_read_existing(
    session: PageSession,
    *,
    task_id: str,
    target_id: str,
    baseline_turns: int,
    marker: str,
    timeout: int,
    telemetry_sub: Optional[GatewaySubscription] = None,
    sample_interval_s: float = 0.2,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
    protected_ids: Optional[Tuple[str, ...]] = None,
) -> Tuple[WaitResult, Optional[str]]:
    """Read-only resume path for an already-submitted task (never sends, never navigates)."""
    tracker = WebChannelSessionTracker(target_id=target_id)
    driver = CDPPageDriver(
        session,
        tracker,
        expected_account=expected_account,
        forbidden_markers=forbidden_markers,
    )
    t0_ms = time.monotonic() * 1000.0
    deadline = t0_ms + timeout * 1000.0
    stable_lengths: List[int] = []
    stable_samples: List[Dict[str, Any]] = []
    in_flight_calls: set[str] = set()
    gateway_events: List[Dict[str, Any]] = []
    telemetry_gap = False
    telemetry_gap_reason: Optional[str] = None
    last_url: Optional[str] = None

    def _milestones() -> Dict[str, Any]:
        return {
            "terminate_rel_ms": None,
            "stable_samples": list(stable_samples),
            "telemetry_enabled": telemetry_sub is not None,
            "in_flight_tools": sorted(in_flight_calls),
        }

    def _poll_telemetry() -> Optional[WaitResult]:
        nonlocal telemetry_gap, telemetry_gap_reason
        if telemetry_sub is None:
            return None
        poll_res = telemetry_sub.poll()
        for ev in poll_res.events:
            rel_ms = round(time.monotonic() * 1000.0 - t0_ms, 1)
            gateway_events.append(
                {
                    "task_id": ev.task_id,
                    "call_id": ev.call_id,
                    "phase": ev.phase,
                    "rel_ms": rel_ms,
                    "tool_hint": ev.tool_hint,
                }
            )
            if ev.phase == "started":
                in_flight_calls.add(ev.call_id)
                stable_lengths.clear()
                stable_samples.clear()
                emit_progress(
                    "gateway_tool_started",
                    task_id=task_id,
                    call_id=ev.call_id,
                    tool_hint=ev.tool_hint,
                )
            else:
                in_flight_calls.discard(ev.call_id)
                emit_progress(
                    "gateway_tool_terminal",
                    task_id=task_id,
                    call_id=ev.call_id,
                    phase=ev.phase,
                )
        if poll_res.gap_detected or poll_res.health != "available":
            if not telemetry_gap:
                telemetry_gap = True
                telemetry_gap_reason = poll_res.gap_reason or "gateway_telemetry_unavailable"
                emit_progress("gateway_telemetry_gap", task_id=task_id, reason=telemetry_gap_reason)
            return WaitResult(
                state="unknown",
                reason="tool_still_in_flight" if in_flight_calls else "gateway_telemetry_unavailable",
                milestones=_milestones(),
                gateway_events=gateway_events,
            )
        return None

    emit_progress("waiting", task_id=task_id, timeout_seconds=timeout)
    while time.monotonic() * 1000.0 < deadline:
        veto = _poll_telemetry()
        if veto is not None:
            return veto, last_url

        try:
            snap = driver.probe_dom_fast(baseline_turns, marker)
        except AdapterBrokenError as exc:
            return (
                WaitResult(
                    state="adapter_broken",
                    reason=str(exc),
                    milestones=_milestones(),
                    gateway_events=gateway_events,
                ),
                last_url,
            )
        if snap.url:
            last_url = snap.url
            if find_protected_conversation(snap.url, protected_ids=protected_ids):
                return (
                    WaitResult(
                        state="protected_conversation",
                        reason="protected_conversation",
                        milestones=_milestones(),
                        gateway_events=gateway_events,
                    ),
                    last_url,
                )

        if snap.wrong_account or not snap.account_ok:
            return (
                WaitResult(
                    state="safety_stop",
                    reason="account_guard: unexpected or forbidden account",
                    milestones=_milestones(),
                    gateway_events=gateway_events,
                ),
                last_url,
            )
        if snap.captcha or snap.quota:
            return (
                WaitResult(
                    state="safety_stop",
                    reason="safety_stop: captcha or usage limit detected; stopped without retry",
                    milestones=_milestones(),
                    gateway_events=gateway_events,
                ),
                last_url,
            )
        if snap.dialogs:
            return (
                WaitResult(
                    state="safety_stop",
                    reason="confirmation_blocked: confirmation dialog detected; not clicked",
                    milestones=_milestones(),
                    gateway_events=gateway_events,
                ),
                last_url,
            )

        # In-flight tool veto: never declare DONE while tools are still running.
        if in_flight_calls:
            stable_lengths.clear()
            stable_samples.clear()
            time.sleep(sample_interval_s)
            continue

        if snap.bound and snap.panel_present:
            if snap.panel_busy not in ("true", "false"):
                return (
                    WaitResult(
                        state="adapter_broken",
                        reason=f"adapter_broken: unexpected aria-busy={snap.panel_busy!r}",
                        milestones=_milestones(),
                        gateway_events=gateway_events,
                    ),
                    last_url,
                )
            if snap.panel_busy == "false" and snap.text_content_len > 0:
                sample = {
                    "rel_ms": round(time.monotonic() * 1000.0 - t0_ms, 1),
                    "text_content_len": snap.text_content_len,
                    "eval_ms": round(snap.eval_ms, 2),
                }
                if not stable_lengths or snap.text_content_len == stable_lengths[-1]:
                    stable_lengths.append(snap.text_content_len)
                    stable_samples.append(sample)
                else:
                    stable_lengths = [snap.text_content_len]
                    stable_samples = [sample]
                if len(stable_lengths) >= 3:
                    # Final telemetry veto check immediately before atomic readback.
                    veto = _poll_telemetry()
                    if veto is not None:
                        return veto, last_url
                    if in_flight_calls:
                        stable_lengths.clear()
                        stable_samples.clear()
                        time.sleep(sample_interval_s)
                        continue
                    try:
                        rb = driver.read_full_current_turn_once(baseline_turns, marker)
                    except AdapterBrokenError as exc:
                        return (
                            WaitResult(
                                state="adapter_broken",
                                reason=str(exc),
                                milestones=_milestones(),
                                gateway_events=gateway_events,
                            ),
                            last_url,
                        )
                    if (
                        rb.bound
                        and rb.panel_present
                        and rb.panel_busy == "false"
                        and rb.text_content_len == stable_lengths[-1]
                        and rb.markdown_text.strip()
                    ):
                        return (
                            WaitResult(
                                state="done",
                                answer=rb.markdown_text,
                                milestones=_milestones(),
                                gateway_events=gateway_events,
                            ),
                            last_url,
                        )
                    return (
                        WaitResult(
                            state="unknown",
                            reason="readback_mismatch",
                            milestones=_milestones(),
                            gateway_events=gateway_events,
                        ),
                        last_url,
                    )
            else:
                stable_lengths.clear()
                stable_samples.clear()
        time.sleep(sample_interval_s)

    return (
        WaitResult(
            state="unknown",
            reason="tool_still_in_flight" if in_flight_calls else "resume_timeout",
            milestones=_milestones(),
            gateway_events=gateway_events,
        ),
        last_url,
    )


def _resolve_telemetry_kind(
    *,
    configured_mode: str,
    cli_mode: Optional[str],
    prompt: Optional[str],
    resume: bool,
    last_task_record: Optional[Dict[str, Any]],
    task_id: str,
    events_log_configured: bool = False,
) -> str:
    """Resolve effective telemetry kind ('gembridge' | 'native' | 'none')."""
    if resume:
        if cli_mode is not None:
            if cli_mode in ("none", "gembridge", "native"):
                return cli_mode
            # cli_mode == "auto"
            if events_log_configured:
                return "native"
            if prompt and prompt.startswith("@Gembridge"):
                return "gembridge"
            if (
                last_task_record
                and last_task_record.get("task_id") == task_id
                and last_task_record.get("telemetry_kind") in ("gembridge", "native")
            ):
                return str(last_task_record["telemetry_kind"])
            return "none"
        # No CLI override: prefer last_task.telemetry_kind if matching (Spec 2.3.6)
        if (
            last_task_record
            and last_task_record.get("task_id") == task_id
            and last_task_record.get("telemetry_kind") in ("gembridge", "native", "none")
        ):
            return str(last_task_record["telemetry_kind"])
        if configured_mode in ("none", "gembridge", "native"):
            return configured_mode
        if events_log_configured:
            return "native"
        if prompt and prompt.startswith("@Gembridge"):
            return "gembridge"
        return "none"

    # Normal new-ask path
    if configured_mode == "none":
        return "none"
    if configured_mode == "auto":
        if events_log_configured:
            return "native"
        return "gembridge" if (prompt or "").startswith("@Gembridge") else "none"
    return configured_mode


def _create_telemetry(kind: str, cfg: ResolvedConfig) -> Tuple[Optional[GatewayTelemetry], bool, Optional[str]]:
    """Instantiate telemetry adapter and perform fail-closed availability check."""
    if kind == "none":
        return None, True, None
    if kind == "gembridge":
        if not cfg.gateway_audit_log:
            return (
                None,
                False,
                "未配置 gateway.audit_log，遥测不可用（请配置 gateway.audit_log 或显式使用 --gateway-telemetry none 承担风险）。",
            )
        tel = GemBridgeAuditTelemetry(
            audit_log_path=cfg.gateway_audit_log,
            health_url=cfg.gateway_health_url,
        )
        if tel.health() != "available":
            return (
                tel,
                False,
                f"GemBridge 遥测不可用（audit_log={cfg.gateway_audit_log}；请检查网关配置或显式使用 --gateway-telemetry none 承担风险）。",
            )
        return tel, True, None
    if kind == "native":
        if not cfg.gateway_events_log:
            return (
                None,
                False,
                "未配置 gateway.events_log，遥测不可用（请配置 gateway.events_log 或显式使用 --gateway-telemetry none 承担风险）。",
            )
        tel = StructuredJsonlTelemetry(events_path=cfg.gateway_events_log)
        if tel.health() != "available":
            return (
                tel,
                False,
                f"Native 遥测不可用（events_log={cfg.gateway_events_log}；请检查事件流或显式使用 --gateway-telemetry none 承担风险）。",
            )
        return tel, True, None
    return None, False, f"不支持的遥测类型：{kind}"


def _write_trace_file(path: Optional[str], payload: Dict[str, Any], *, task_id: Optional[str] = None) -> None:
    """Write sanitized trace JSON (no prompt/answer). Write failures warn only (Spec 2.3.10 #6)."""
    if not path:
        return
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
    except OSError as exc:
        emit_progress("trace_write_failed", task_id=task_id, path=path, error=str(exc))


def _detect_subcommand_and_json(args: List[str]) -> Tuple[Optional[str], bool]:
    json_mode = "--json" in args
    value_opts = {"--profile", "--config", "--cdp-port", "--lock-dir"}
    subcmd: Optional[str] = None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in value_opts:
            i += 2
            continue
        if tok.startswith("--") or tok.startswith("-"):
            i += 1
            continue
        subcmd = tok
        break
    return subcmd, json_mode


def _emit_outer_error(
    *,
    subcmd: Optional[str],
    json_mode: bool,
    classification: str,
    reason: str,
    message: str,
    exit_code: int,
) -> int:
    err_text = _human_error(message)
    now_iso = rfc3339_now()
    if json_mode:
        if subcmd == "ask":
            tid = str(uuid.uuid4())
            emit_progress("error", task_id=tid, classification=classification, reason=reason, error=err_text)
            env = build_ask_envelope(
                task_id=tid,
                state="error",
                classification=classification,
                reason=reason,
                error=err_text,
                queue_released=True,
                started_at=now_iso,
                finished_at=now_iso,
                elapsed_seconds=0.0,
            )
            click.echo(json.dumps(env, ensure_ascii=False))
        else:
            schema_cmd = subcmd or "cli"
            click.echo(
                json.dumps(
                    {
                        "schema": f"page-cli/{schema_cmd}/v1",
                        "state": "error",
                        "classification": classification,
                        "reason": reason,
                        "error": err_text,
                    },
                    ensure_ascii=False,
                )
            )
    else:
        click.echo(err_text, err=True)
    return exit_code


class PageCliGroup(click.Group):
    """Custom Click Group enforcing C02 exit codes (64 usage/config, 3 uncaught, 130 abort)."""

    def main(
        self,
        args: Optional[List[str]] = None,
        prog_name: Optional[str] = None,
        complete_var: Optional[str] = None,
        standalone_mode: bool = True,
        **extra: Any,
    ) -> Any:
        _ensure_utf8_stdio()
        arg_list = list(args) if args is not None else list(sys.argv[1:])
        subcmd, json_mode = _detect_subcommand_and_json(arg_list)
        try:
            rv = super().main(
                args=arg_list,
                prog_name=prog_name,
                complete_var=complete_var,
                standalone_mode=False,
                **extra,
            )
            if standalone_mode:
                sys.exit(rv if isinstance(rv, int) and not isinstance(rv, bool) else 0)
            return rv
        except click.exceptions.Exit as exc:
            if standalone_mode:
                sys.exit(exc.exit_code)
            return exc.exit_code
        except click.UsageError as exc:
            code = _emit_outer_error(
                subcmd=subcmd,
                json_mode=json_mode,
                classification="usage",
                reason="usage",
                message=f"用法错误：{exc.format_message()}",
                exit_code=EXIT_USAGE,
            )
            if standalone_mode:
                sys.exit(code)
            return code
        except ConfigError as exc:
            code = _emit_outer_error(
                subcmd=subcmd,
                json_mode=json_mode,
                classification="config_error",
                reason="config_error",
                message=str(exc),
                exit_code=EXIT_USAGE,
            )
            if standalone_mode:
                sys.exit(code)
            return code
        except ForceInterrupted:
            if standalone_mode:
                sys.exit(EXIT_INTERRUPTED)
            return EXIT_INTERRUPTED
        except (KeyboardInterrupt, click.Abort):
            code = _emit_outer_error(
                subcmd=subcmd,
                json_mode=json_mode,
                classification="interrupted",
                reason="interrupted",
                message="已取消，未发送。",
                exit_code=EXIT_INTERRUPTED,
            )
            if standalone_mode:
                sys.exit(code)
            return code
        except Exception as exc:
            code = _emit_outer_error(
                subcmd=subcmd,
                json_mode=json_mode,
                classification="internal",
                reason="internal",
                message=f"内部错误：{type(exc).__name__}: {exc}",
                exit_code=EXIT_ERROR,
            )
            if standalone_mode:
                sys.exit(code)
            return code


def _print_version_callback(ctx: click.Context, _param: click.Parameter, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    click.echo(f"page-cli {__version__}")
    ctx.exit(0)


@click.group(
    cls=PageCliGroup,
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.option("--profile", "global_profile", default=None, help="Select config profile (env: PAGE_CLI_PROFILE)")
@click.option("--config", "global_config", default=None, help="Path to config.json (env: PAGE_CLI_CONFIG)")
@click.option("--cdp-port", "global_cdp_port", default=None, type=int, help="Override Chrome CDP port (env: PAGE_CLI_CDP_PORT)")
@click.option("--lock-dir", "global_lock_dir", default=None, help="Override single-flight lock dir (env: PAGE_CLI_LOCK_DIR)")
@click.option(
    "--version",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    callback=_print_version_callback,
    help="Print version and exit 0 (does not read config or connect Chrome).",
)
@click.pass_context
def cli(
    ctx: click.Context,
    global_profile: Optional[str],
    global_config: Optional[str],
    global_cdp_port: Optional[int],
    global_lock_dir: Optional[str],
) -> None:
    """Drive the existing dedicated Gemini Chrome session via CDP."""
    _ensure_utf8_stdio()
    ctx.ensure_object(dict)
    ctx.obj["global_profile"] = global_profile
    ctx.obj["global_config"] = global_config
    ctx.obj["global_cdp_port"] = global_cdp_port
    ctx.obj["global_lock_dir"] = global_lock_dir
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())
        ctx.exit(0)


@cli.command()
@click.argument("prompt", required=False, default=None)
@click.option("--json", "json_mode", is_flag=True, help="Output canonical page-cli/ask/v1 single-line JSON on stdout")
@click.option(
    "--file",
    "prompt_file",
    default=None,
    help="Read UTF-8 prompt body from PATH (or '-' for stdin). 注意：--file 只把文件内容当问题正文，不上传附件；上传附件请用 --attach。",
)
@click.option(
    "--attach",
    "attach_paths",
    multiple=True,
    help="Attach local file(s) to the Gemini prompt (repeatable; <=10 files, <=100MB/file, <=2GB/video, total <=2GB local protection cap — not a web quota). Precheck failure aborts with exit 64 and never sends.",
)
@click.option(
    "--model",
    "model_tier",
    type=click.Choice(["neon", "hydrogen", "carbon", "keep"], case_sensitive=False),
    default=None,
    help="Select Gemini model tier on a new conversation before uploading/sending; existing conversations reject non-keep with model_locked (exit 3).",
)
@click.option(
    "--continue",
    "continue_target",
    default=None,
    help="Continue an existing conversation (<conversation-id|url|last>); mutually exclusive with --resume-task-id.",
)
@click.option("--timeout", default=None, type=int, help="Turn timeout in seconds (1-3600; default from profile: 600, orca: 480)")
@click.option("--mode", type=click.Choice(["task", "chat"]), default=None, help="Gemini UI mode (default from profile: task)")
@click.option("--target-id", default=None, help="Use a specific already-open Gemini tab")
@click.option("--resume-task-id", default=None, help="Read-only resume of a submitted task without sending again")
@click.option("--marker", default=None, help="Explicit round anchor for --resume-task-id")
@click.option(
    "--gateway-telemetry",
    "gateway_mode",
    type=click.Choice(["auto", "gembridge", "native", "none"]),
    default=None,
    help="Gateway telemetry mode (default from profile: auto)",
)
@click.option(
    "--gateway-audit-log",
    default=None,
    help="Path to legacy gateway audit JSONL (default from profile/env; null when unset)",
)
@click.option(
    "--gateway-health-url",
    default=None,
    help="Local gateway health endpoint URL (empty string skips HTTP health check)",
)
@click.option(
    "--gateway-events",
    "gateway_events_log",
    default=None,
    help="Path to Block 7 native structured gateway events JSONL",
)
@click.option("--lock-dir", default=None, help="Override single-flight lock directory")
@click.option("--trace-out", default=None, help="Write redacted trace JSON on done/unknown/error (no prompt/answer)")
@click.pass_context
def ask(
    ctx: click.Context,
    prompt: Optional[str],
    json_mode: bool,
    prompt_file: Optional[str],
    attach_paths: Tuple[str, ...],
    model_tier: Optional[str],
    continue_target: Optional[str],
    timeout: Optional[int],
    mode: Optional[str],
    target_id: Optional[str],
    resume_task_id: Optional[str],
    marker: Optional[str],
    gateway_mode: Optional[str],
    gateway_audit_log: Optional[str],
    gateway_health_url: Optional[str],
    gateway_events_log: Optional[str],
    lock_dir: Optional[str],
    trace_out: Optional[str],
) -> None:
    """Send one prompt and return only the newly generated response.

    注意：--file 只把文件内容当问题正文，不上传附件；上传附件请使用 --attach。
    Redlines: dedicated Chrome profile only; refuses configured protected conversations;
    不会自动重试/重发; 不会点「始终允许」或任何确认框按钮。
    """
    _ensure_utf8_stdio()
    start_mono = time.monotonic()
    started_at = rfc3339_now()
    task_id = resume_task_id or str(uuid.uuid4())
    is_resume = bool(resume_task_id)

    global_opts = ctx.obj or {}
    eff_cli_lock_dir = lock_dir if lock_dir is not None else global_opts.get("global_lock_dir")

    # Validate CLI timeout range & mutual exclusions early -> usage 64 (zero lock, zero CDP)
    if timeout is not None and not (1 <= timeout <= 3600):
        raise click.UsageError(f"--timeout 必须在 1 到 3600 之间（当前：{timeout}）")
    if prompt is not None and prompt_file is not None:
        raise click.UsageError("位置参数 PROMPT 与 --file 互斥（注意：--file 只读提示词正文，不上传附件）")
    if is_resume:
        if prompt_file is not None:
            raise click.UsageError("--file 与 --resume-task-id 互斥")
        if attach_paths:
            raise click.UsageError("--attach 与 --resume-task-id 互斥")
        if model_tier is not None:
            raise click.UsageError("--model 与 --resume-task-id 互斥")
        if continue_target is not None:
            raise click.UsageError("--continue 与 --resume-task-id 互斥")

    # Load & validate configuration (enforce same-port lock_dir consistency on ask)
    cfg = load_config(
        cli_config=global_opts.get("global_config"),
        cli_profile=global_opts.get("global_profile"),
        cli_cdp_port=global_opts.get("global_cdp_port"),
        cli_lock_dir=eff_cli_lock_dir,
        cli_timeout=timeout,
        cli_mode=mode,
        cli_gateway_telemetry=gateway_mode,
        cli_gateway_audit_log=gateway_audit_log,
        cli_gateway_health_url=gateway_health_url,
        cli_gateway_events_log=gateway_events_log,
        enforce_port_lock_consistency=True,
    )

    eff_timeout = cfg.timeout_seconds
    eff_mode = cfg.mode
    eff_lock_dir = cfg.lock_dir
    eff_port = cfg.cdp_port

    # Load --file prompt body BEFORE lock/CDP (never logs file content!)
    prompt_file_meta: Optional[Dict[str, Any]] = None
    if prompt_file is not None:
        try:
            pf = load_prompt_file(prompt_file, max_bytes=cfg.limit_prompt_file_bytes)
        except PromptFileError as exc:
            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)
            err_text = _human_error(str(exc))
            emit_progress("error", task_id=task_id, classification=exc.classification, reason=exc.reason, error=err_text)
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="error",
                            classification=exc.classification,
                            reason=exc.reason,
                            error=err_text,
                            queue_released=True,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=False,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_USAGE)
        prompt = pf.text
        prompt_file_meta = {"byte_length": pf.byte_length, "sha256": pf.sha256}

    # Prompt is required on non-resume ask (attachments alone without text are refused -> 64)
    if not is_resume and (prompt is None or not prompt.strip()):
        raise click.UsageError("必须提供 PROMPT（或通过 --file 提供；仅附件无文本不发送）")

    # Local attachment precheck BEFORE lock/CDP (Spec 4.1.2)
    attachment_specs: Tuple[AttachmentSpec, ...] = ()
    attachment_warnings: List[str] = []
    if attach_paths:
        try:
            specs_list, attachment_warnings = precheck_attachments(attach_paths, cfg)
            attachment_specs = tuple(specs_list)
        except AttachPrecheckError as exc:
            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)
            err_text = _human_error(str(exc))
            emit_progress("error", task_id=task_id, classification=exc.classification, reason=exc.reason, error=err_text)
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="error",
                            classification=exc.classification,
                            reason=exc.reason,
                            error=err_text,
                            queue_released=True,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=False,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_USAGE)

    # Resolve --continue target BEFORE acquiring lock or touching CDP (Spec 4.1.3)
    continued_from_url: Optional[str] = None
    if continue_target is not None:
        raw_cont = continue_target.strip()
        if raw_cont.lower() == "last":
            try:
                prev_rec = resolve_continue_last(eff_lock_dir, current_profile=cfg.profile)
                continued_from_url = str(prev_rec["conversation_url"])
            except StateStoreError as exc:
                finished_at = rfc3339_now()
                elapsed = round(time.monotonic() - start_mono, 3)
                err_text = _human_error(str(exc))
                emit_progress("error", task_id=task_id, classification=exc.classification, reason=exc.reason, error=err_text)
                if json_mode:
                    click.echo(
                        json.dumps(
                            build_ask_envelope(
                                task_id=task_id,
                                state="error",
                                classification=exc.classification,
                                reason=exc.reason,
                                error=err_text,
                                queue_released=True,
                                mode=eff_mode,
                                timeout_seconds=eff_timeout,
                                resume=False,
                                started_at=started_at,
                                finished_at=finished_at,
                                elapsed_seconds=elapsed,
                            ),
                            ensure_ascii=False,
                        )
                    )
                else:
                    click.echo(err_text, err=True)
                raise click.exceptions.Exit(EXIT_ERROR)
        else:
            try:
                _cid, continued_from_url = parse_continue_target(raw_cont)
            except ValueError as exc:
                raise click.UsageError(f"--continue 参数无效：{exc}") from exc
        # Protected conversation gate BEFORE lock/nav/send
        try:
            assert_not_protected(continued_from_url, protected_ids=cfg.protected_conversations)
        except TargetSelectionError as exc:
            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)
            err_text = _human_error(str(exc))
            emit_progress("protected_conversation_refused", task_id=task_id, conversation_id=extract_conversation_id(continued_from_url or ""))
            emit_progress("error", task_id=task_id, classification=exc.classification, reason=exc.reason, error=err_text)
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="error",
                            classification=exc.classification,
                            reason=exc.reason,
                            error=err_text,
                            queue_released=True,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=False,
                            continued_from=continued_from_url,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_ERROR)

    emit_progress("started", task_id=task_id, version=__version__, profile=cfg.profile)
    if prompt_file_meta is not None:
        emit_progress("prompt_file_loaded", task_id=task_id, **prompt_file_meta)
    for aw in attachment_warnings:
        emit_progress("attach_warning", task_id=task_id, warning=aw)
    if attachment_specs:
        emit_progress(
            "attach_prechecked",
            task_id=task_id,
            count=len(attachment_specs),
            files=[s.to_log_summary() for s in attachment_specs],
        )
    emit_progress(
        "config_loaded",
        task_id=task_id,
        path=cfg.config_path,
        profile=cfg.profile,
        warnings=list(cfg.warnings),
    )
    for warn_msg in cfg.warnings:
        emit_progress("config_warning", task_id=task_id, warning=warn_msg)

    # Resolve resume anchor BEFORE touching the single-flight lock/queue (Spec 2.3.7 & C06).
    resolved_marker: Optional[str] = None
    if is_resume:
        if marker and marker.strip():
            resolved_marker = marker.strip()
        elif prompt and prompt.strip():
            resolved_marker = compute_prompt_marker(prompt)
        else:
            resolved_marker = read_held_marker(eff_lock_dir)
        if not resolved_marker:
            err_text = _human_error("用法错误：--resume-task-id 缺少轮次锚点（未提供 --marker / PROMPT 且无 held_marker）。")
            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)
            pre_state = SingleFlightGuard(lock_dir=eff_lock_dir).read_state()
            q_released_usage = not bool(pre_state.get("queue_held"))
            emit_progress("error", task_id=task_id, classification="usage", reason="marker_unknown", error=err_text)
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="error",
                            classification="usage",
                            reason="marker_unknown",
                            error=err_text,
                            queue_released=q_released_usage,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=True,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_USAGE)
    else:
        resolved_marker = compute_prompt_marker(prompt or "")

    guard = SingleFlightGuard(lock_dir=eff_lock_dir)
    submitted = False
    resolved_target_id: Optional[str] = target_id
    conversation_url: Optional[str] = None
    phase = "init"
    last_task_record = read_last_task(eff_lock_dir)
    telemetry_kind = _resolve_telemetry_kind(
        configured_mode=cfg.gateway_telemetry,
        cli_mode=gateway_mode,
        prompt=prompt,
        resume=is_resume,
        last_task_record=last_task_record,
        task_id=task_id,
        events_log_configured=bool(cfg.gateway_events_log),
    )

    def _finish_trace(
        *,
        state: str,
        classification: Optional[str],
        reason: Optional[str],
        queue_released: bool,
        milestones: Optional[Dict[str, Any]],
        session_summary: Optional[Dict[str, Any]] = None,
        gateway_events: Optional[List[Dict[str, Any]]] = None,
        trace_events: Optional[List[Dict[str, Any]]] = None,
        finished_at: str,
        elapsed: float,
    ) -> None:
        _write_trace_file(
            trace_out,
            {
                "schema": "page-cli/ask-trace/v1",
                "task_id": task_id,
                "target_id": resolved_target_id,
                "conversation_url": conversation_url,
                "mode": eff_mode,
                "resume": is_resume,
                "state": state,
                "classification": classification,
                "reason": reason,
                "queue_released": queue_released,
                "milestones": milestones,
                "session_summary": session_summary,
                "gateway_events": gateway_events or [],
                "trace_events": trace_events or [],
                "started_at": started_at,
                "finished_at": finished_at,
                "elapsed_seconds": elapsed,
            },
            task_id=task_id,
        )

    def _should_hold_on_failure() -> bool:
        return submitted or guard.entered_from_held

    def _persist_hold(reason: str) -> None:
        guard.mark_hold_queue(reason, target_id=resolved_target_id, submitted=True)
        if resolved_marker:
            write_held_marker(eff_lock_dir, resolved_marker)

    def _emit_protected_refused(cid: str) -> None:
        emit_progress("protected_conversation_refused", task_id=task_id, conversation_id=cid)

    # Install SIGINT / SIGTERM discipline (C02)
    interrupt_state = {"count": 0}
    prev_sigint = None
    prev_sigterm = None
    signals_installed = False

    def _signal_handler(signum: int, _frame: Any) -> None:
        interrupt_state["count"] += 1
        cnt = interrupt_state["count"]
        if signum == signal.SIGINT and cnt >= 2:
            if guard._acquired and _should_hold_on_failure() and not guard._queue_held_on_exit:
                try:
                    _persist_hold("interrupted")
                except Exception:
                    pass
            raise ForceInterrupted()
        raise AskInterrupted(signum, cnt)

    if threading.current_thread() is threading.main_thread():
        try:
            prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, _signal_handler)
            if hasattr(signal, "SIGTERM"):
                prev_sigterm = signal.getsignal(signal.SIGTERM)
                signal.signal(signal.SIGTERM, _signal_handler)
            signals_installed = True
        except Exception:
            signals_installed = False

    telemetry_sub: Optional[GatewaySubscription] = None
    wait_res: Optional[WaitResult] = None

    try:
        # Step 3: Cross-process single-flight lock before any CDP connection.
        try:
            guard.acquire(task_id, resume_task_id=resume_task_id, target_id=target_id)
        except SingleFlightBusyError as exc:
            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)
            err_text = _human_error(str(exc))
            emit_progress(
                "lock_rejected",
                task_id=task_id,
                reason=exc.reason,
                retry_after=exc.retry_after,
                held_task_id=exc.held_task_id,
                held_target_id=exc.held_target_id,
            )
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="busy",
                            reason=exc.reason,
                            error=err_text,
                            queue_released=False,
                            retry_after=exc.retry_after,
                            held_task_id=exc.held_task_id,
                            held_target_id=exc.held_target_id,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=is_resume,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_BUSY)

        if guard.recovered_stale is not None:
            emit_progress(
                "stale_state_recovered",
                task_id=task_id,
                stale_task_id=guard.recovered_stale.get("task_id"),
                pid=guard.recovered_stale.get("pid"),
                submitted=guard.recovered_stale.get("submitted"),
            )
        emit_progress("lock_acquired", task_id=task_id, pid=os.getpid())

        # Step 4: Target selection + protected conversation gate
        phase = "precheck"
        continue_needs_navigate = False
        if is_resume:
            fallback_tid: Optional[str] = None
            if last_task_record and last_task_record.get("task_id") == task_id:
                fallback_tid = last_task_record.get("target_id")
            if not fallback_tid:
                fallback_tid = guard.prior_hold_target_id
            target = ensure_page(
                eff_port,
                target_id,
                resume=True,
                fallback_target_id=fallback_tid,
                protected_ids=cfg.protected_conversations,
                on_protected_refused=_emit_protected_refused,
            )
        elif continued_from_url is not None:
            try:
                target, continue_needs_navigate = select_target_for_continue(
                    eff_port,
                    conversation_url=continued_from_url,
                    target_id=target_id,
                    protected_ids=cfg.protected_conversations,
                    list_targets_fn=list_targets,
                    new_target_fn=new_target,
                    on_protected_refused=_emit_protected_refused,
                )
            except TargetSelectionError as exc:
                raise DriverError(
                    str(exc),
                    classification=exc.classification,
                    reason=exc.reason,
                ) from exc
        else:
            target = ensure_page(
                eff_port,
                target_id,
                resume=False,
                protected_ids=cfg.protected_conversations,
                on_protected_refused=_emit_protected_refused,
            )
        resolved_target_id = str(target["id"])
        conversation_url = str(target.get("url") or "") or None
        guard.update_target(resolved_target_id)

        # ===================================================================
        # RESUME PATH (read-only; never sends, never clicks, never navigates)
        # ===================================================================
        if is_resume:
            phase = "resuming"
            # Resume telemetry check BEFORE/WITH readback (Spec 2.3.6 & C06):
            # Unavailable telemetry -> direct UNKNOWN (gateway_telemetry_unavailable),
            # queue held, no send, no navigation.
            tel_obj, tel_ok, _tel_err = _create_telemetry(telemetry_kind, cfg)
            if not tel_ok:
                emit_progress("gateway_telemetry_gap", task_id=task_id, reason="gateway_telemetry_unavailable")
                _persist_hold("gateway_telemetry_unavailable")
                guard.release(release_queue=False)
                emit_progress("lock_released", task_id=task_id, queue_released=False)
                err_text = _format_unknown_human("gateway_telemetry_unavailable")
                emit_progress("unknown", task_id=task_id, reason="gateway_telemetry_unavailable", error=err_text)
                finished_at = rfc3339_now()
                elapsed = round(time.monotonic() - start_mono, 3)
                ms = _default_milestones()
                _finish_trace(
                    state="unknown",
                    classification=None,
                    reason="gateway_telemetry_unavailable",
                    queue_released=False,
                    milestones=ms,
                    finished_at=finished_at,
                    elapsed=elapsed,
                )
                if json_mode:
                    click.echo(
                        json.dumps(
                            build_ask_envelope(
                                task_id=task_id,
                                state="unknown",
                                reason="gateway_telemetry_unavailable",
                                error=err_text,
                                queue_released=False,
                                target_id=resolved_target_id,
                                conversation_url=conversation_url,
                                mode=eff_mode,
                                timeout_seconds=eff_timeout,
                                resume=True,
                                milestones=ms,
                                started_at=started_at,
                                finished_at=finished_at,
                                elapsed_seconds=elapsed,
                            ),
                            ensure_ascii=False,
                        )
                    )
                else:
                    click.echo(err_text, err=True)
                raise click.exceptions.Exit(EXIT_UNKNOWN)

            if tel_obj is not None:
                telemetry_sub = tel_obj.subscribe(task_id, before_send=True, from_start=True)
                emit_progress("gateway_subscribed", task_id=task_id, health=tel_obj.health(), kind=telemetry_kind)
            else:
                emit_progress("telemetry_disabled", task_id=task_id, mode=telemetry_kind)

            with PageSession(target["webSocketDebuggerUrl"], timeout=30) as session:
                try:
                    session.send("Runtime.enable")
                except CDPError as exc:
                    raise DriverError(
                        f"page-cli: 页面适配器失效：Runtime.enable 失败 ({exc})。没有重发，也没有关闭页面。",
                        classification="adapter_broken",
                        reason="adapter_broken",
                    ) from exc
                _enable_focus_emulation(session)
                try:
                    state = checked(
                        session,
                        require_prompt=False,
                        check_dialogs=True,
                        expected_account=cfg.expected_account,
                        forbidden_markers=cfg.forbidden_account_markers,
                        protected_ids=cfg.protected_conversations,
                        on_protected_refused=_emit_protected_refused,
                    )
                    conversation_url = str(state.get("url") or conversation_url or "") or None
                    emit_progress(
                        "opened",
                        task_id=task_id,
                        url=conversation_url,
                        target_id=resolved_target_id,
                        mode=eff_mode,
                    )
                    echoed = evaluate(session, f"(document.body?.textContent||'').includes({jsstr(resolved_marker)})")
                    if not echoed:
                        raise DriverError(
                            "page-cli: 目标对话里找不到本轮问题锚点，未发送。",
                            classification="round_binding_failed",
                            reason="round_binding_failed",
                        )
                    baseline = max(0, int(state["answers"]) - 1)
                    wait_res, obs_url = _resume_read_existing(
                        session,
                        task_id=task_id,
                        target_id=resolved_target_id,
                        baseline_turns=baseline,
                        marker=resolved_marker,
                        timeout=eff_timeout,
                        telemetry_sub=telemetry_sub,
                        expected_account=cfg.expected_account,
                        forbidden_markers=cfg.forbidden_account_markers,
                        protected_ids=cfg.protected_conversations,
                    )
                    if obs_url:
                        conversation_url = obs_url
                finally:
                    _restore_page_after_send(session)

            emit_progress(
                "wait_done_summary",
                task_id=task_id,
                state=wait_res.state,
                reason=wait_res.reason,
                milestones=wait_res.milestones,
                session_summary=wait_res.session_summary,
            )

            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)

            if wait_res.state == "done":
                guard.release(release_queue=True)
                delete_held_marker(eff_lock_dir)
                write_last_task(
                    eff_lock_dir,
                    task_id=task_id,
                    state="done",
                    target_id=resolved_target_id,
                    conversation_url=conversation_url,
                    mode=eff_mode,
                    profile=cfg.profile,
                    telemetry_kind=telemetry_kind,
                )
                emit_progress("lock_released", task_id=task_id, queue_released=True)
                ans = wait_res.answer or ""
                emit_progress("done", task_id=task_id, answer_chars=len(ans))
                _finish_trace(
                    state="done",
                    classification=None,
                    reason=None,
                    queue_released=True,
                    milestones=wait_res.milestones,
                    session_summary=wait_res.session_summary,
                    gateway_events=wait_res.gateway_events,
                    trace_events=wait_res.trace_events,
                    finished_at=finished_at,
                    elapsed=elapsed,
                )
                if json_mode:
                    click.echo(
                        json.dumps(
                            build_ask_envelope(
                                task_id=task_id,
                                state="done",
                                answer=ans,
                                queue_released=True,
                                target_id=resolved_target_id,
                                conversation_url=conversation_url,
                                mode=eff_mode,
                                timeout_seconds=eff_timeout,
                                resume=True,
                                milestones=None,
                                started_at=started_at,
                                finished_at=finished_at,
                                elapsed_seconds=elapsed,
                            ),
                            ensure_ascii=False,
                        )
                    )
                else:
                    click.echo(ans)
                return

            if wait_res.state == "unknown":
                u_reason = wait_res.reason or "resume_unknown"
                _persist_hold(u_reason)
                guard.release(release_queue=False)
                write_last_task(
                    eff_lock_dir,
                    task_id=task_id,
                    state="unknown",
                    target_id=resolved_target_id,
                    conversation_url=conversation_url,
                    mode=eff_mode,
                    profile=cfg.profile,
                    telemetry_kind=telemetry_kind,
                )
                emit_progress("lock_released", task_id=task_id, queue_released=False)
                err_text = _format_unknown_human(u_reason)
                emit_progress("unknown", task_id=task_id, reason=u_reason, error=err_text)
                ms = wait_res.milestones or _default_milestones()
                _finish_trace(
                    state="unknown",
                    classification=None,
                    reason=u_reason,
                    queue_released=False,
                    milestones=ms,
                    session_summary=wait_res.session_summary,
                    gateway_events=wait_res.gateway_events,
                    trace_events=wait_res.trace_events,
                    finished_at=finished_at,
                    elapsed=elapsed,
                )
                if json_mode:
                    click.echo(
                        json.dumps(
                            build_ask_envelope(
                                task_id=task_id,
                                state="unknown",
                                reason=u_reason,
                                error=err_text,
                                queue_released=False,
                                target_id=resolved_target_id,
                                conversation_url=conversation_url,
                                mode=eff_mode,
                                timeout_seconds=eff_timeout,
                                resume=True,
                                milestones=ms,
                                started_at=started_at,
                                finished_at=finished_at,
                                elapsed_seconds=elapsed,
                            ),
                            ensure_ascii=False,
                        )
                    )
                else:
                    click.echo(err_text, err=True)
                raise click.exceptions.Exit(EXIT_UNKNOWN)

            # Resume error (account_guard / safety_stop / adapter_broken / protected_conversation)
            cls_code, rsn_code, err_text = _normalize_wait_error(wait_res.state, wait_res.reason)
            if guard.entered_from_held:
                _persist_hold(rsn_code)
                guard.release(release_queue=False)
                q_released = False
            else:
                guard.release(release_queue=True)
                q_released = True
            emit_progress("lock_released", task_id=task_id, queue_released=q_released)
            emit_progress("error", task_id=task_id, classification=cls_code, reason=rsn_code, error=err_text)
            ms = wait_res.milestones or _default_milestones()
            _finish_trace(
                state="error",
                classification=cls_code,
                reason=rsn_code,
                queue_released=q_released,
                milestones=ms,
                session_summary=wait_res.session_summary,
                gateway_events=wait_res.gateway_events,
                trace_events=wait_res.trace_events,
                finished_at=finished_at,
                elapsed=elapsed,
            )
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="error",
                            classification=cls_code,
                            reason=rsn_code,
                            error=err_text,
                            queue_released=q_released,
                            target_id=resolved_target_id,
                            conversation_url=conversation_url,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=True,
                            milestones=ms if not q_released else None,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_ERROR)

        # ===================================================================
        # NORMAL NEW-ASK / CONTINUE PATH
        # ===================================================================
        cfg_wait = WaitConfig(
            turn_timeout_ms=int(eff_timeout * 1000),
            account_guard_retry_ms=cfg.account_guard_retry_ms,
            account_guard_retry_interval_ms=cfg.account_guard_retry_interval_ms,
        )
        tracker = WebChannelSessionTracker(target_id=resolved_target_id, config=cfg_wait)

        with PageSession(target["webSocketDebuggerUrl"], timeout=30) as session:
            driver = CDPPageDriver(
                session,
                tracker,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
            )
            session.event_handlers.append(driver.on_cdp_event)

            try:
                session.send("Page.enable")
                session.send("Runtime.enable")
                session.send("Network.enable")
            except CDPError as exc:
                raise DriverError(
                    f"page-cli: 页面适配器失效：CDP 域初始化失败 ({exc})。没有重发，也没有关闭页面。",
                    classification="adapter_broken",
                    reason="adapter_broken",
                ) from exc

            focus_emulated = _enable_focus_emulation(session)
            try:
                if continued_from_url is not None and continue_needs_navigate:
                    emit_progress("continue_navigating", task_id=task_id, conversation_url=continued_from_url)
                    try:
                        session.send("Page.navigate", {"url": continued_from_url})
                    except CDPError as exc:
                        raise DriverError(
                            f"page-cli: 页面适配器失效：导航至续接对话失败 ({exc})。",
                            classification="adapter_broken",
                            reason="adapter_broken",
                        ) from exc
                    nav_deadline = time.monotonic() + 25.0
                    want_cid = extract_conversation_id(continued_from_url)
                    while time.monotonic() < nav_deadline:
                        try:
                            cur_u = evaluate(session, "location.href")
                        except CDPError:
                            cur_u = None
                        if extract_conversation_id(str(cur_u or "")) == want_cid:
                            break
                        time.sleep(0.25)

                opened = open_task(
                    session,
                    expected_account=cfg.expected_account,
                    forbidden_markers=cfg.forbidden_account_markers,
                    protected_ids=cfg.protected_conversations,
                    on_protected_refused=_emit_protected_refused,
                    allow_existing_conversation=(continued_from_url is not None),
                    requested_model=model_tier,
                    guard_retry_ms=cfg.account_guard_retry_ms,
                    guard_retry_interval_ms=cfg.account_guard_retry_interval_ms,
                    task_id=task_id,
                )
                conversation_url = str(opened.get("url") or conversation_url or "") or None
                if continued_from_url is not None:
                    want_cid = extract_conversation_id(continued_from_url)
                    got_cid = extract_conversation_id(conversation_url or "")
                    if want_cid and got_cid != want_cid:
                        raise DriverError(
                            "page-cli: 导航后目标对话与续接目标不一致，未发送。",
                            classification="conversation_mismatch",
                            reason="conversation_mismatch",
                        )
                emit_progress(
                    "opened",
                    task_id=task_id,
                    url=conversation_url,
                    target_id=resolved_target_id,
                    mode=eff_mode,
                )

                # Fail-closed telemetry pre-check & subscription BEFORE typing/clicking (Spec 2.3.6 & C06).
                tel_obj, tel_ok, tel_err = _create_telemetry(telemetry_kind, cfg)
                if not tel_ok:
                    emit_progress("gateway_telemetry_gap", task_id=task_id, reason="gateway_telemetry_unavailable")
                    raise DriverError(
                        _human_error(tel_err or "网关遥测不可用，已拒绝发送。"),
                        classification="adapter_broken",
                        reason="gateway_telemetry_unavailable",
                        hold_queue=False,
                    )
                if tel_obj is not None:
                    telemetry_sub = tel_obj.subscribe(task_id, before_send=True)
                    emit_progress("gateway_subscribed", task_id=task_id, health=tel_obj.health(), kind=telemetry_kind)
                else:
                    emit_progress("telemetry_disabled", task_id=task_id, mode=telemetry_kind)

                def _record_baseline(t_send_ms: float, url_before: str) -> None:
                    nonlocal submitted, phase
                    phase = "sending"
                    snap = tracker.mark_send_baseline(t_send_ms, url_before)
                    emit_progress("baseline_recorded", task_id=task_id, **snap)
                    # Persist submitted=True right at the send boundary (fail-closed against kill -9 / Ctrl-C)
                    submitted = True
                    guard.mark_submitted(target_id=resolved_target_id)

                eff_confirm_window = min(60.0, float(eff_timeout))
                baseline_turns, baseline_url, url_after, _ = send_task(
                    session,
                    prompt or "",
                    task_id=task_id,
                    mode=eff_mode,
                    opened_state=opened,
                    expected_account=cfg.expected_account,
                    forbidden_markers=cfg.forbidden_account_markers,
                    protected_ids=cfg.protected_conversations,
                    on_before_send_click=_record_baseline,
                    on_protected_refused=_emit_protected_refused,
                    confirm_window_seconds=eff_confirm_window,
                    is_continue=(continued_from_url is not None),
                    requested_model=model_tier,
                    attachments=attachment_specs,
                    cfg=cfg,
                    guard_retry_ms=cfg.account_guard_retry_ms,
                    guard_retry_interval_ms=cfg.account_guard_retry_interval_ms,
                    focus_already_emulated=focus_emulated,
                )
                submitted = True
                conversation_url = url_after or baseline_url
                write_last_task(
                    eff_lock_dir,
                    task_id=task_id,
                    state="submitted",
                    target_id=resolved_target_id,
                    conversation_url=conversation_url,
                    mode=eff_mode,
                    profile=cfg.profile,
                    telemetry_kind=telemetry_kind,
                )
                emit_progress("submitted", task_id=task_id, baseline_turns=baseline_turns, mode=eff_mode)

                phase = "waiting"
                wait_res = wait_done(
                    session,
                    task_id=task_id,
                    target_id=resolved_target_id,
                    baseline_turns=baseline_turns,
                    baseline_url=baseline_url,
                    marker=resolved_marker or "",
                    tracker=tracker,
                    driver=driver,
                    telemetry_sub=telemetry_sub,
                    timeout=eff_timeout,
                    config=cfg_wait,
                )
                if driver.last_url:
                    conversation_url = driver.last_url

                emit_progress(
                    "wait_done_summary",
                    task_id=task_id,
                    state=wait_res.state,
                    reason=wait_res.reason,
                    milestones=wait_res.milestones,
                    session_summary=wait_res.session_summary,
                )
            finally:
                _restore_page_after_send(session)

        finished_at = rfc3339_now()
        elapsed = round(time.monotonic() - start_mono, 3)

        if wait_res.state == "done":
            guard.release(release_queue=True)
            delete_held_marker(eff_lock_dir)
            write_last_task(
                eff_lock_dir,
                task_id=task_id,
                state="done",
                target_id=resolved_target_id,
                conversation_url=conversation_url,
                mode=eff_mode,
                profile=cfg.profile,
                telemetry_kind=telemetry_kind,
            )
            emit_progress("lock_released", task_id=task_id, queue_released=True)
            ans = wait_res.answer or ""
            emit_progress("done", task_id=task_id, answer_chars=len(ans))
            _finish_trace(
                state="done",
                classification=None,
                reason=None,
                queue_released=True,
                milestones=wait_res.milestones,
                session_summary=wait_res.session_summary,
                gateway_events=wait_res.gateway_events,
                trace_events=wait_res.trace_events,
                finished_at=finished_at,
                elapsed=elapsed,
            )
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="done",
                            answer=ans,
                            queue_released=True,
                            target_id=resolved_target_id,
                            conversation_url=conversation_url,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=False,
                            continued_from=continued_from_url,
                            milestones=None,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(ans)
            return

        if wait_res.state == "unknown":
            u_reason = wait_res.reason or "unknown"
            _persist_hold(u_reason)
            guard.release(release_queue=False)
            write_last_task(
                eff_lock_dir,
                task_id=task_id,
                state="unknown",
                target_id=resolved_target_id,
                conversation_url=conversation_url,
                mode=eff_mode,
                profile=cfg.profile,
                telemetry_kind=telemetry_kind,
            )
            emit_progress("lock_released", task_id=task_id, queue_released=False)
            err_text = _format_unknown_human(u_reason)
            emit_progress("unknown", task_id=task_id, reason=u_reason, error=err_text)
            ms = wait_res.milestones or _default_milestones()
            _finish_trace(
                state="unknown",
                classification=None,
                reason=u_reason,
                queue_released=False,
                milestones=ms,
                session_summary=wait_res.session_summary,
                gateway_events=wait_res.gateway_events,
                trace_events=wait_res.trace_events,
                finished_at=finished_at,
                elapsed=elapsed,
            )
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="unknown",
                            reason=u_reason,
                            error=err_text,
                            queue_released=False,
                            target_id=resolved_target_id,
                            conversation_url=conversation_url,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=False,
                            milestones=ms,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_UNKNOWN)

        # Post-send adapter_broken / safety_stop / account_guard
        cls_code, rsn_code, err_text = _normalize_wait_error(wait_res.state, wait_res.reason)
        if submitted:
            _persist_hold(rsn_code)
            guard.release(release_queue=False)
            write_last_task(
                eff_lock_dir,
                task_id=task_id,
                state="error",
                target_id=resolved_target_id,
                conversation_url=conversation_url,
                mode=eff_mode,
                profile=cfg.profile,
                telemetry_kind=telemetry_kind,
            )
            q_released = False
        else:
            guard.release(release_queue=True)
            q_released = True
        emit_progress("lock_released", task_id=task_id, queue_released=q_released)
        emit_progress("error", task_id=task_id, classification=cls_code, reason=rsn_code, error=err_text)
        ms = wait_res.milestones or _default_milestones()
        _finish_trace(
            state="error",
            classification=cls_code,
            reason=rsn_code,
            queue_released=q_released,
            milestones=ms,
            session_summary=wait_res.session_summary,
            gateway_events=wait_res.gateway_events,
            trace_events=wait_res.trace_events,
            finished_at=finished_at,
            elapsed=elapsed,
        )
        if json_mode:
            click.echo(
                json.dumps(
                    build_ask_envelope(
                        task_id=task_id,
                        state="error",
                        classification=cls_code,
                        reason=rsn_code,
                        error=err_text,
                        queue_released=q_released,
                        target_id=resolved_target_id,
                        conversation_url=conversation_url,
                        mode=eff_mode,
                        timeout_seconds=eff_timeout,
                        resume=False,
                        milestones=ms if not q_released else None,
                        started_at=started_at,
                        finished_at=finished_at,
                        elapsed_seconds=elapsed,
                    ),
                    ensure_ascii=False,
                )
            )
        else:
            click.echo(err_text, err=True)
        raise click.exceptions.Exit(EXIT_ERROR)

    except click.exceptions.Exit:
        raise

    except ForceInterrupted:
        if guard._acquired:
            if _should_hold_on_failure():
                if not guard._queue_held_on_exit:
                    _persist_hold("interrupted")
                guard.release(release_queue=False)
            else:
                guard.release(release_queue=True)
        raise click.exceptions.Exit(EXIT_INTERRUPTED)

    except KeyboardInterrupt:
        try:
            finished_at = rfc3339_now()
            elapsed = round(time.monotonic() - start_mono, 3)
            if _should_hold_on_failure():
                _persist_hold("interrupted")
                guard.release(release_queue=False)
                write_last_task(
                    eff_lock_dir,
                    task_id=task_id,
                    state="unknown",
                    target_id=resolved_target_id,
                    conversation_url=conversation_url,
                    mode=eff_mode,
                    profile=cfg.profile,
                    telemetry_kind=telemetry_kind,
                )
                emit_progress("interrupted", task_id=task_id, phase=phase, submitted=True)
                emit_progress("lock_released", task_id=task_id, queue_released=False)
                err_text = _format_unknown_human("interrupted")
                emit_progress("unknown", task_id=task_id, reason="interrupted", error=err_text)
                ms = _default_milestones()
                _finish_trace(
                    state="unknown",
                    classification=None,
                    reason="interrupted",
                    queue_released=False,
                    milestones=ms,
                    finished_at=finished_at,
                    elapsed=elapsed,
                )
                if json_mode:
                    click.echo(
                        json.dumps(
                            build_ask_envelope(
                                task_id=task_id,
                                state="unknown",
                                reason="interrupted",
                                error=err_text,
                                queue_released=False,
                                target_id=resolved_target_id,
                                conversation_url=conversation_url,
                                mode=eff_mode,
                                timeout_seconds=eff_timeout,
                                resume=is_resume,
                                milestones=ms,
                                started_at=started_at,
                                finished_at=finished_at,
                                elapsed_seconds=elapsed,
                            ),
                            ensure_ascii=False,
                        )
                    )
                else:
                    click.echo(err_text, err=True)
                raise click.exceptions.Exit(EXIT_UNKNOWN)
            else:
                guard.release(release_queue=True)
                emit_progress("interrupted", task_id=task_id, phase=phase, submitted=False)
                emit_progress("lock_released", task_id=task_id, queue_released=True)
                err_text = "page-cli: 已取消，未发送。"
                emit_progress("error", task_id=task_id, classification="interrupted", reason="interrupted", error=err_text)
                _finish_trace(
                    state="error",
                    classification="interrupted",
                    reason="interrupted",
                    queue_released=True,
                    milestones=None,
                    finished_at=finished_at,
                    elapsed=elapsed,
                )
                if json_mode:
                    click.echo(
                        json.dumps(
                            build_ask_envelope(
                                task_id=task_id,
                                state="error",
                                classification="interrupted",
                                reason="interrupted",
                                error=err_text,
                                queue_released=True,
                                target_id=resolved_target_id,
                                conversation_url=conversation_url,
                                mode=eff_mode,
                                timeout_seconds=eff_timeout,
                                resume=is_resume,
                                milestones=None,
                                started_at=started_at,
                                finished_at=finished_at,
                                elapsed_seconds=elapsed,
                            ),
                            ensure_ascii=False,
                        )
                    )
                else:
                    click.echo(err_text, err=True)
                raise click.exceptions.Exit(EXIT_INTERRUPTED)
        except (ForceInterrupted, KeyboardInterrupt):
            # Second Ctrl-C while handling first interrupt -> preserve queue hold, exit 130
            if guard._acquired:
                if _should_hold_on_failure():
                    if not guard._queue_held_on_exit:
                        _persist_hold("interrupted")
                    guard.release(release_queue=False)
                else:
                    guard.release(release_queue=True)
            raise click.exceptions.Exit(EXIT_INTERRUPTED)

    except DriverError as exc:
        finished_at = rfc3339_now()
        elapsed = round(time.monotonic() - start_mono, 3)
        err_text = _human_error(str(exc))
        is_unknown = exc.classification == "unknown"
        hold_now = is_unknown or exc.hold_queue or _should_hold_on_failure()

        if hold_now:
            _persist_hold(exc.reason or exc.classification)
            guard.release(release_queue=False)
            q_released = False
        else:
            guard.release(release_queue=True)
            q_released = True

        emit_progress("lock_released", task_id=task_id, queue_released=q_released)
        ms = _default_milestones() if (is_unknown or not q_released) else None

        if is_unknown:
            write_last_task(
                eff_lock_dir,
                task_id=task_id,
                state="unknown",
                target_id=resolved_target_id,
                conversation_url=conversation_url,
                mode=eff_mode,
                profile=cfg.profile,
                telemetry_kind=telemetry_kind,
            )
            emit_progress("unknown", task_id=task_id, reason=exc.reason, error=err_text)
            _finish_trace(
                state="unknown",
                classification=None,
                reason=exc.reason,
                queue_released=False,
                milestones=ms,
                finished_at=finished_at,
                elapsed=elapsed,
            )
            if json_mode:
                click.echo(
                    json.dumps(
                        build_ask_envelope(
                            task_id=task_id,
                            state="unknown",
                            reason=exc.reason,
                            error=err_text,
                            queue_released=False,
                            target_id=resolved_target_id,
                            conversation_url=conversation_url,
                            mode=eff_mode,
                            timeout_seconds=eff_timeout,
                            resume=is_resume,
                            milestones=ms,
                            started_at=started_at,
                            finished_at=finished_at,
                            elapsed_seconds=elapsed,
                        ),
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(err_text, err=True)
            raise click.exceptions.Exit(EXIT_UNKNOWN)

        emit_progress(
            "error",
            task_id=task_id,
            classification=exc.classification,
            reason=exc.reason,
            error=err_text,
        )
        _finish_trace(
            state="error",
            classification=exc.classification,
            reason=exc.reason,
            queue_released=q_released,
            milestones=ms,
            finished_at=finished_at,
            elapsed=elapsed,
        )
        if json_mode:
            click.echo(
                json.dumps(
                    build_ask_envelope(
                        task_id=task_id,
                        state="error",
                        classification=exc.classification,
                        reason=exc.reason,
                        error=err_text,
                        queue_released=q_released,
                        target_id=resolved_target_id,
                        conversation_url=conversation_url,
                        mode=eff_mode,
                        timeout_seconds=eff_timeout,
                        resume=is_resume,
                        milestones=ms,
                        started_at=started_at,
                        finished_at=finished_at,
                        elapsed_seconds=elapsed,
                    ),
                    ensure_ascii=False,
                )
            )
        else:
            click.echo(err_text, err=True)
        raise click.exceptions.Exit(EXIT_ERROR)

    except Exception as exc:
        # Uncaught exception converges to exit 3 (internal), zero traceback (Spec 4.6 & C02).
        finished_at = rfc3339_now()
        elapsed = round(time.monotonic() - start_mono, 3)
        err_text = f"page-cli: 内部错误：{type(exc).__name__}: {exc}"
        hold_now = _should_hold_on_failure()
        if guard._acquired:
            if hold_now:
                _persist_hold("internal")
                guard.release(release_queue=False)
                q_released = False
            else:
                guard.release(release_queue=True)
                q_released = True
        else:
            q_released = not hold_now
        emit_progress("lock_released", task_id=task_id, queue_released=q_released)
        emit_progress("error", task_id=task_id, classification="internal", reason="internal", error=err_text)
        ms = _default_milestones() if not q_released else None
        _finish_trace(
            state="error",
            classification="internal",
            reason="internal",
            queue_released=q_released,
            milestones=ms,
            finished_at=finished_at,
            elapsed=elapsed,
        )
        if json_mode:
            click.echo(
                json.dumps(
                    build_ask_envelope(
                        task_id=task_id,
                        state="error",
                        classification="internal",
                        reason="internal",
                        error=err_text,
                        queue_released=q_released,
                        target_id=resolved_target_id,
                        conversation_url=conversation_url,
                        mode=eff_mode,
                        timeout_seconds=eff_timeout,
                        resume=is_resume,
                        milestones=ms,
                        started_at=started_at,
                        finished_at=finished_at,
                        elapsed_seconds=elapsed,
                    ),
                    ensure_ascii=False,
                )
            )
        else:
            click.echo(err_text, err=True)
        raise click.exceptions.Exit(EXIT_ERROR)

    finally:
        if signals_installed:
            try:
                if prev_sigint is not None:
                    signal.signal(signal.SIGINT, prev_sigint)
                if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
                    signal.signal(signal.SIGTERM, prev_sigterm)
            except Exception:
                pass
        if telemetry_sub is not None:
            telemetry_sub.close()
        if guard._acquired:
            if _should_hold_on_failure():
                if not guard._queue_held_on_exit:
                    _persist_hold("unexpected_exception")
                guard.release(release_queue=False)
            else:
                guard.release(release_queue=True)


# ---------------------------------------------------------------------------
# Block 6 P1 Read-Only Commands (C11-C17)
# ---------------------------------------------------------------------------

def _load_readonly_config(ctx: click.Context, *, profile_override: Optional[str] = None) -> ResolvedConfig:
    global_opts = ctx.obj or {}
    return load_config(
        cli_config=global_opts.get("global_config"),
        cli_profile=profile_override or global_opts.get("global_profile"),
        cli_cdp_port=global_opts.get("global_cdp_port"),
        cli_lock_dir=global_opts.get("global_lock_dir"),
        enforce_port_lock_consistency=False,
    )


def _emit_config_warnings(cfg: ResolvedConfig, *, json_mode: bool) -> None:
    if not json_mode:
        for w in cfg.warnings:
            click.echo(f"page-cli: warning: {w}", err=True)


@cli.command("status")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/status/v1 single-line JSON on stdout")
@click.option("--target-id", default=None, help="Inspect a specific Gemini tab (read-only)")
@click.pass_context
def status_cmd(ctx: click.Context, json_mode: bool, target_id: Optional[str]) -> None:
    """Read-only snapshot of Chrome, Gemini page, account, mode, lock/queue, and gateway."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_status(
        cfg,
        target_id=target_id,
        list_targets_fn=list_targets,
        page_session_cls=PageSession,
        gateway_health_fn=fetch_health,
        gateway_catalog_fn=fetch_catalog,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        ch = payload["chrome"]
        pg = payload["page"]
        sel = payload["selected_target"]
        acct = payload["account"]
        md = payload["mode"]
        lk = payload["lock"]
        gw = payload["gateway"]
        click.echo(
            f"state={payload['state']} ok={payload['ok']} profile={payload['profile']} version={payload['version']}"
        )
        click.echo(
            f"chrome: port={ch['cdp_port']} reachable={ch['reachable']} targets={ch['targets']}"
        )
        click.echo(
            f"page: target_id={pg['target_id']} url={pg['url']} ready={pg['ready']} protected={pg['protected_conversation']}"
        )
        click.echo(
            f"selected_target: target_id={sel['target_id']} url={sel['url']} would_open_new_tab={sel['would_open_new_tab']}"
        )
        click.echo(
            f"account: configured={acct['configured']} marker_found={acct['marker_found']} wrong_marker_found={acct['wrong_marker_found']}"
        )
        click.echo(
            f"mode: current={md['current']} task_button={md['task_button']} chat_button={md['chat_button']} model={payload['model_label']}"
        )
        click.echo(
            f"lock: state={lk['state']} in_flight={lk['in_flight']} queue_held={lk['queue_held']} submitted={lk['submitted']} pid_alive={lk['pid_alive']} task_id={lk['task_id']}"
        )
        click.echo(
            f"gateway: telemetry={gw['telemetry_mode']} health={gw['health']} catalog={gw['catalog']}"
        )
        q_info = payload.get("quota") or {}
        e_info = payload.get("entry") or {}
        p_info = payload.get("permissions") or {}
        pr_info = payload.get("pair") or {}
        click.echo(f"quota: state={q_info.get('state')} detail={q_info.get('detail')}")
        click.echo(
            f"entry: mode={e_info.get('mode')} public_url={e_info.get('public_url')} active={e_info.get('actual_active')}"
        )
        click.echo(
            f"permissions: mode={p_info.get('mode')} source={p_info.get('source')} restart_required={p_info.get('restart_required')}"
        )
        click.echo(
            f"pair: paired={pr_info.get('paired')} access={pr_info.get('active_access_tokens')} refresh={pr_info.get('active_refresh_tokens')}"
        )
    raise click.exceptions.Exit(exit_code)


@cli.command("doctor")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/doctor/v1 single-line JSON on stdout")
@click.option("--timeout", default=5, type=int, help="Per-check probe timeout in seconds (1-3600, default 5)")
@click.pass_context
def doctor_cmd(ctx: click.Context, json_mode: bool, timeout: int) -> None:
    """Segmented read-only diagnostics (never clicks, types, navigates, or opens protected tabs)."""
    if timeout < 1 or timeout > 3600:
        raise click.UsageError(f"--timeout must be between 1 and 3600, got {timeout}")
    cfg = _load_readonly_config(ctx)
    payload, exit_code = run_doctor(
        cfg,
        timeout=float(timeout),
        list_targets_fn=list_targets,
        page_session_cls=PageSession,
        gateway_health_fn=fetch_health,
        gateway_catalog_fn=fetch_catalog,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        for item in payload["checks"]:
            tag = item["status"].upper()
            line = f"[{tag}] {item['id']}: {item['detail']}"
            if item.get("hint"):
                line += f" (hint: {item['hint']})"
            click.echo(line)
        s = payload["summary"]
        click.echo(
            f"summary: ok={payload['ok']} pass={s['pass']} warn={s['warn']} fail={s['fail']} skip={s['skip']}"
        )
    raise click.exceptions.Exit(exit_code)


@cli.command("queue")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/queue/v1 single-line JSON on stdout")
@click.option("--clear", "clear_queue", is_flag=True, help="Manually clear a held queue (requires exact --confirm phrase)")
@click.option("--confirm", "confirm_phrase", default=None, help="Exact confirmation phrase required for --clear ('CLEAR-QUEUE' or 'CLEAR <task_id>')")
@click.pass_context
def queue_cmd(ctx: click.Context, json_mode: bool, clear_queue: bool, confirm_phrase: Optional[str]) -> None:
    """View single-flight lock and queue hold state, or manually clear a held queue with confirmation."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    if clear_queue:
        payload, exit_code = run_queue_clear(cfg, confirm_phrase=confirm_phrase)
    else:
        if confirm_phrase is not None:
            raise click.UsageError("--confirm 仅能与 --clear 一起使用")
        payload, exit_code = run_queue_view(cfg)
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") == "error":
            click.echo(payload.get("error") or "page-cli: 队列操作失败。", err=True)
        elif payload.get("cleared"):
            click.echo(f"queue cleared (previous_task_id={payload.get('previous_task_id')})")
        else:
            click.echo(
                f"state={payload['state']} in_flight={payload['in_flight']} queue_held={payload['queue_held']} "
                f"submitted={payload['submitted']} pid_alive={payload['pid_alive']} "
                f"lock_held={payload['lock_held']} recoverable={payload['recoverable']}"
            )
            if payload.get("task_id") or payload.get("reason"):
                click.echo(
                    f"task_id={payload['task_id']} target_id={payload['target_id']} reason={payload['reason']}"
                )
    raise click.exceptions.Exit(exit_code)


@cli.command("list")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/list/v1 single-line JSON on stdout")
@click.option("--limit", default=None, type=int, help="Maximum visible conversations to list (1-100, default 20)")
@click.option("--target-id", default=None, help="Inspect sidebar on a specific non-protected Gemini tab")
@click.pass_context
def list_cmd(ctx: click.Context, json_mode: bool, limit: Optional[int], target_id: Optional[str]) -> None:
    """List currently rendered sidebar conversations (read-only; never clicks, scrolls, or navigates)."""
    if limit is not None and (limit < 1 or limit > 100):
        raise click.UsageError(f"--limit must be between 1 and 100, got {limit}")
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    eff_limit = cfg.limit_list_limit if limit is None else limit
    if eff_limit < 1 or eff_limit > 100:
        raise click.UsageError(f"--limit must be between 1 and 100, got {eff_limit}")
    payload, exit_code = run_list(
        cfg,
        limit=eff_limit,
        target_id=target_id,
        list_targets_fn=list_targets,
        page_session_cls=PageSession,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 读取侧栏失败。", err=True)
        else:
            convs = payload["conversations"]
            if not convs:
                click.echo("(no visible conversations)")
            else:
                for c in convs:
                    mark = "*" if c["active"] else " "
                    click.echo(f"{mark} {c['conversation_id']}  {c['title']}  ({c['url']})")
            click.echo(
                f"visible={len(convs)} truncated={payload['truncated']} excluded_protected={payload['excluded_protected']}"
            )
    raise click.exceptions.Exit(exit_code)


@cli.command("tools")
@click.argument("name", required=False, default=None)
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/tools/v1 single-line JSON on stdout")
@click.pass_context
def tools_cmd(ctx: click.Context, name: Optional[str], json_mode: bool) -> None:
    """Read-only view of the local gateway tool catalog (/v1/catalog). Does not implement an MCP client."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_tools(
        cfg,
        name=name,
        gateway_catalog_fn=fetch_catalog,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 网关工具目录不可用。", err=True)
        else:
            gw = payload["gateway"]
            click.echo(f"gateway: kind={gw['kind']} health={gw['health']} tools={len(payload['tools'])}")
            if not payload["tools"]:
                if name:
                    click.echo(f"(no tool matching {name!r})")
                else:
                    click.echo("(empty tool catalog)")
            else:
                for t in payload["tools"]:
                    click.echo(
                        f"- {t['name']} ({t['title']}) read_only={t['read_only']} "
                        f"destructive={t['destructive']} confirmation={t['confirmation']} source={t['source']}"
                    )
    raise click.exceptions.Exit(exit_code)


@cli.command("perms")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/perms/v1 single-line JSON on stdout")
@click.pass_context
def perms_cmd(ctx: click.Context, json_mode: bool) -> None:
    """Read-only view of local redlines, gateway policy, and per-tool confirmation posture."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_perms(
        cfg,
        gateway_perms_fn=fetch_perms,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        pol = payload["policy"]
        gw = payload["gateway"]
        conn = payload["connector"]
        click.echo(f"state={payload['state']}")
        click.echo("红线:")
        click.echo(
            f"  account_configured={pol['account_configured']} forbidden_markers_count={pol['forbidden_account_markers_count']}"
        )
        click.echo(f"  protected_conversations_count={pol['protected_conversations_count']}")
        click.echo(f"  always_allow_offered={pol['always_allow_offered']} auto_retry_allowed={pol['auto_retry_allowed']}")
        click.echo("  本壳不提供「始终允许」；谷歌侧确认必须人工处理。")
        click.echo(
            f"网关策略: available={gw['available']} kind={gw['kind']} mode={pol['mode']} "
            f"source={pol['source']} write_pause={pol['write_pause']}"
        )
        click.echo(
            f"连接器: available={conn['available']} ask_every_time={conn['ask_every_time']} last_sync_at={conn['last_sync_at']}"
        )
        if payload["tools"]:
            click.echo("工具权限:")
            for t in payload["tools"]:
                click.echo(
                    f"  - {t['name']} read_only={t['read_only']} destructive={t['destructive']} confirmation={t['confirmation']}"
                )
        if payload.get("error"):
            click.echo(payload["error"], err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("diff")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/diff/v1 single-line JSON on stdout")
@click.option("--task", "task_id", default=None, help="Task ID (defaults to last submitted task for current profile)")
@click.option("--path", "path_filter", default=None, help="Filter diff to a workspace-relative path (enforced by gateway)")
@click.option("--stat", "stat_only", is_flag=True, help="Show file summary stats only")
@click.option("--max-bytes", default=None, type=int, help="Max diff bytes before truncation (default 262144)")
@click.option("--cursor", default=None, help="Pagination cursor returned by gateway")
@click.pass_context
def diff_cmd(
    ctx: click.Context,
    json_mode: bool,
    task_id: Optional[str],
    path_filter: Optional[str],
    stat_only: bool,
    max_bytes: Optional[int],
    cursor: Optional[str],
) -> None:
    """Read-only workspace snapshot diff via local gateway (/v1/tasks/{task_id}/diff). Never reads local files or runs git."""
    if max_bytes is not None and max_bytes < 1:
        raise click.UsageError(f"--max-bytes must be >= 1, got {max_bytes}")
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_diff(
        cfg,
        task_id=task_id,
        path=path_filter,
        stat=stat_only,
        max_bytes=max_bytes,
        cursor=cursor,
        gateway_diff_fn=fetch_task_diff,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 无法取得任务差异。", err=True)
        else:
            click.echo(f"task_id={payload['task_id']} base_snapshot={payload['base_snapshot']}")
            for f in payload["files"]:
                click.echo(
                    f"  {f['status']:8s} {f['path']} (+{f['additions']}/-{f['deletions']})"
                    + (" [binary]" if f["binary"] else "")
                )
            if not stat_only and payload.get("diff"):
                click.echo(payload["diff"])
            if payload.get("truncated"):
                click.echo(f"(truncated; next_cursor={payload.get('next_cursor')})")
    raise click.exceptions.Exit(exit_code)


@cli.command("quota")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/quota/v1 single-line JSON on stdout")
@click.option("--target-id", default=None, help="Inspect a specific non-protected Gemini tab (read-only)")
@click.pass_context
def quota_cmd(ctx: click.Context, json_mode: bool, target_id: Optional[str]) -> None:
    """Honest 3-tier quota view (numeric / limit_reached / unknown; never estimates or navigates)."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_quota(
        cfg,
        target_id=target_id,
        list_targets_fn=list_targets,
        page_session_cls=PageSession,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 读取额度失败。", err=True)
        else:
            q = payload["quota"]
            if q["state"] == "numeric":
                click.echo(
                    f"quota={q['remaining']}/{q['limit']} (used={q['used']} {q['unit']}, source={q['source']}, observed_at={q['observed_at']})"
                )
            elif q["state"] == "limit_reached":
                click.echo(
                    f"已触发限额（最近限额事件：{q['last_limit_event_at']}；{q['detail']}）"
                )
            else:
                click.echo(q["detail"])
    raise click.exceptions.Exit(exit_code)


@cli.command("sessions")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/sessions/v1 single-line JSON on stdout")
@click.option("--limit", default=None, type=int, help="Maximum visible conversations to list (1-100, default 20)")
@click.option("--target-id", default=None, help="Inspect sidebar on a specific non-protected Gemini tab")
@click.pass_context
def sessions_cmd(ctx: click.Context, json_mode: bool, limit: Optional[int], target_id: Optional[str]) -> None:
    """List recent visible conversations from the Gemini sidebar (read-only; excludes protected)."""
    if limit is not None and (limit < 1 or limit > 100):
        raise click.UsageError(f"--limit must be between 1 and 100, got {limit}")
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    eff_limit = cfg.limit_list_limit if limit is None else limit
    if eff_limit < 1 or eff_limit > 100:
        raise click.UsageError(f"--limit must be between 1 and 100, got {eff_limit}")
    payload, exit_code = run_sessions(
        cfg,
        limit=eff_limit,
        target_id=target_id,
        list_targets_fn=list_targets,
        page_session_cls=PageSession,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 读取会话列表失败。", err=True)
        else:
            convs = payload["conversations"]
            if not convs:
                click.echo("(no visible sessions)")
            else:
                for c in convs:
                    mark = "*" if c["active"] else " "
                    ts_part = c["updated_at"] or "-"
                    click.echo(f"{mark} {c['conversation_id']}  {ts_part}  {c['title']}  ({c['url']})")
            click.echo(
                f"visible={len(convs)} truncated={payload['truncated']} excluded_protected={payload['excluded_protected']}"
            )
    raise click.exceptions.Exit(exit_code)


@cli.command("logs")
@click.option("--tail", default=50, type=int, show_default=True, help="Number of newest log entries to display (1-1000)")
@click.option("--tool", "tool_name", default=None, help="Filter entries by tool name")
@click.option("--failed", is_flag=True, help="Show only failed entries (ok=false)")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/logs/v1 single-line JSON on stdout")
@click.pass_context
def logs_cmd(ctx: click.Context, tail: int, tool_name: Optional[str], failed: bool, json_mode: bool) -> None:
    """Read-only redacted tail of local page-cli / gateway audit logs (use `gemini-gateway logs --export` to export)."""
    if tail < 1 or tail > 1000:
        raise click.UsageError(f"--tail must be between 1 and 1000, got {tail}")
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_logs(cfg, tail=tail, tool=tool_name, failed=failed)
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 读取日志失败。", err=True)
        elif not payload["lines"]:
            click.echo("(no matching log entries)")
        else:
            for line in payload["lines"]:
                status_tag = "OK" if line.get("ok") else "FAIL"
                click.echo(
                    f"[{line.get('ts') or '-'}] {status_tag:4s} {line.get('event')} {json.dumps(line.get('detail') or {}, ensure_ascii=False)}"
                )
            if payload.get("skipped"):
                click.echo(f"(skipped {payload['skipped']} malformed line(s))", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("model")
@click.argument("tier", required=False, default=None, type=click.Choice(["neon", "hydrogen", "carbon", "keep"], case_sensitive=False))
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/model/v1 single-line JSON on stdout")
@click.option("--target-id", default=None, help="Inspect/switch model on a specific Gemini tab")
@click.option("--timeout", default=15, type=int, help="Operation timeout in seconds (1-120, default 15)")
@click.pass_context
def model_cmd(
    ctx: click.Context,
    tier: Optional[str],
    json_mode: bool,
    target_id: Optional[str],
    timeout: int,
) -> None:
    """Show or switch the active Gemini model tier (read-only when omitted or 'keep'; switching requires a new /app tab)."""
    if timeout < 1 or timeout > 120:
        raise click.UsageError(f"--timeout must be between 1 and 120, got {timeout}")
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    req_tier = tier.lower() if isinstance(tier, str) else None
    if req_tier in (None, "keep"):
        payload, exit_code = run_model_readonly(
            cfg,
            requested=req_tier,
            target_id=target_id,
            list_targets_fn=list_targets,
            page_session_cls=PageSession,
            timeout=float(timeout),
        )
    else:
        payload, exit_code = run_model_switch(
            cfg,
            req_tier,
            target_id=target_id,
            timeout=float(timeout),
            list_targets_fn=list_targets,
            new_target_fn=new_target,
            page_session_cls=PageSession,
        )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 读取/切换模型失败。", err=True)
        else:
            click.echo(
                f"model={payload['current_label']} (key={payload['current_key']}, verified={payload['verified']}, url={payload['url']})"
            )
    raise click.exceptions.Exit(exit_code)


@cli.command("new")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/new/v1 single-line JSON on stdout")
@click.option("--new-tab", is_flag=True, help="Open a brand-new background /app tab without touching existing tabs")
@click.option("--mode", type=click.Choice(["task", "chat"]), default=None, help="Gemini UI mode (default from profile: task)")
@click.option("--target-id", default=None, help="Reset a specific non-protected Gemini tab to /app")
@click.pass_context
def new_cmd(
    ctx: click.Context,
    json_mode: bool,
    new_tab: bool,
    mode: Optional[str],
    target_id: Optional[str],
) -> None:
    """Open or reset a fresh Gemini /app conversation and set mode (acquires single-flight lock; never sends)."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    eff_mode = mode or cfg.mode
    payload, exit_code = run_new_conversation(
        cfg,
        new_tab=new_tab,
        mode=eff_mode,
        target_id=target_id,
        list_targets_fn=list_targets,
        new_target_fn=new_target,
        page_session_cls=PageSession,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 新建对话失败。", err=True)
        else:
            click.echo(
                f"ready target_id={payload['target_id']} url={payload['url']} mode={payload['mode']} answers={payload['answers']} new_tab={payload['opened_new_tab']}"
            )
    raise click.exceptions.Exit(exit_code)


@cli.command("rollback")
@click.option("--task", "task_id", default=None, help="Task ID to roll back (defaults to last task)")
@click.option("--snapshot", "snapshot_id", default=None, help="Target snapshot ID (defaults to task base snapshot from gateway)")
@click.option("--confirm", "confirm_phrase", default=None, help="Exact case-sensitive confirmation phrase ('rollback <task_id> <snapshot_id>')")
@click.option("--dry-run", is_flag=True, default=False, help="Preview rollback without modifying workspace files")
@click.option("--json", "json_mode", is_flag=True, help="Output page-cli/rollback/v1 single-line JSON on stdout")
@click.pass_context
def rollback_cmd(
    ctx: click.Context,
    task_id: Optional[str],
    snapshot_id: Optional[str],
    confirm_phrase: Optional[str],
    dry_run: bool,
    json_mode: bool,
) -> None:
    """Roll back workspace snapshot for a task via local gateway (acquires single-flight lock; requires exact --confirm phrase)."""
    cfg = _load_readonly_config(ctx)
    _emit_config_warnings(cfg, json_mode=json_mode)
    payload, exit_code = run_rollback(
        cfg,
        task_id=task_id,
        snapshot_id=snapshot_id,
        confirm_phrase=confirm_phrase,
        dry_run=dry_run,
    )
    if json_mode:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(payload.get("error") or "page-cli: 回滚失败。", err=True)
        else:
            click.echo(f"rolled back task_id={payload['task_id']} snapshot_id={payload.get('snapshot_id')}")
    raise click.exceptions.Exit(exit_code)


@cli.command("repl")
@click.option("--profile", "profile_name", default=None, help="Config profile name to load for this REPL session")
@click.option("--mode", type=click.Choice(["task", "chat"]), default=None, help="Initial Gemini UI mode (default from profile: task)")
@click.option("--timeout", default=None, type=int, help="Turn timeout in seconds (1-3600)")
@click.option("--target-id", default=None, help="Bind REPL to a specific non-protected Gemini tab")
@click.option("--status-line/--no-status-line", default=None, help="Show/hide read-only status prompt metadata")
@click.pass_context
def repl_cmd(
    ctx: click.Context,
    profile_name: Optional[str],
    mode: Optional[str],
    timeout: Optional[int],
    target_id: Optional[str],
    status_line: Optional[bool],
) -> None:
    """Enter the interactive REPL shell (requires TTY; bare `page-cli` prints help only)."""
    if timeout is not None and not (1 <= timeout <= 3600):
        raise click.UsageError(f"--timeout 必须在 1 到 3600 之间（当前：{timeout}）")
    from .repl import run_repl

    cfg = _load_readonly_config(ctx, profile_override=profile_name)
    rc = run_repl(
        cfg,
        mode=mode,
        timeout=timeout,
        target_id=target_id,
        status_line=status_line,
        require_tty=True,
    )
    raise click.exceptions.Exit(rc)


if __name__ == "__main__":
    cli()
