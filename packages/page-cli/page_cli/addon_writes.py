"""Page write operations for Addon CLI: model switching, `new`, `queue --clear`, `rollback` (Spec 4.1.5, 4.2, 4.5, 3.5)."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from cli_anything.chrome.utils.cdp import CDPError, PageSession, list_targets
try:
    from cli_anything.chrome.utils.cdp import create_target_background
except ImportError:
    from cli_anything.chrome.utils.cdp import new_target as create_target_background

from .adapter_gemini import ADAPTER
from .addon_readonly import (
    MODEL_TIER_KEYS,
    _probe_model_badge_readonly,
    map_model_label_to_key,
    parse_model_label,
    probe_account_gate_with_retry,
    resolve_gateway_home_dir,
)
from .config import ResolvedConfig
from .single_flight import SingleFlightBusyError, SingleFlightGuard
from .state_store import (
    append_operator_audit,
    delete_held_marker,
    inspect_queue_state,
    read_last_task,
    rfc3339_now,
)
from .target_selector import (
    TargetSelectionError,
    extract_conversation_id,
    find_protected_conversation,
    is_new_app_url,
    select_target_for_ask,
    select_target_for_new,
)

EXIT_OK = 0
EXIT_ERROR = 3
EXIT_BUSY = 4
EXIT_USAGE = 64

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _human_error(msg: str) -> str:
    text = (msg or "").strip()
    if text.startswith("page-cli: "):
        return text
    return f"page-cli: {text}"


def _jsstr(val: Any) -> str:
    return json.dumps(val, ensure_ascii=False)


class PageWriteError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        classification: str,
        reason: Optional[str] = None,
        exit_code: int = EXIT_ERROR,
    ) -> None:
        super().__init__(message)
        self.classification = classification
        self.reason = reason or classification
        self.exit_code = exit_code


def _press_escape(session: PageSession) -> None:
    try:
        session.send(
            "Input.dispatchKeyEvent",
            {"type": "keyDown", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27},
        )
        session.send(
            "Input.dispatchKeyEvent",
            {"type": "keyUp", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27},
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Section 4.1.5 & 4.2: Model switching with verified badge readback
# ---------------------------------------------------------------------------

def switch_model_on_session(
    session: PageSession,
    requested_tier: str,
    *,
    timeout: float = 15.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Enforce Spec 4.1.5 & 4.2 model eligibility & switch on an already-gated PageSession.

    - `keep`: read-only badge readback; never clicks; read failure returns verified=False without raising.
    - Existing conversation (`/app/<id>`): ANY non-`keep` request -> `model_locked` (exit 3), ZERO clicks!
    - New conversation (`/app`):
      - If current badge already matches target -> no click, verified=True.
      - Otherwise opens model menu, detects upsell/disabled (`model_unavailable` / `tier_unavailable`),
        clicks target item, reads back badge, and asserts exact alias match (`model_readback_mismatch` -> exit 3).
    """
    req = requested_tier.strip().lower()
    if req not in (*MODEL_TIER_KEYS, "keep"):
        raise PageWriteError(
            f"page-cli: 不支持的模型档位 {requested_tier!r}。",
            classification="usage",
            reason="invalid_model_tier",
            exit_code=EXIT_USAGE,
        )

    badge = _probe_model_badge_readonly(session)
    url_now = str(badge.get("url") or "")
    raw_label = parse_model_label(badge.get("aria_label"), badge.get("text"))
    cur_key = map_model_label_to_key(raw_label)

    if req == "keep":
        return {
            "requested": "keep",
            "current_key": cur_key,
            "current_label": raw_label,
            "tiers": [],
            "verified": bool(badge.get("found")),
            "switched": False,
            "url": url_now,
            "model_read_failed": not bool(badge.get("found")),
        }

    # Existing conversation (/app/<id>): ALWAYS locked per Spec 4.1.5 #3 & Section 14.3!
    if extract_conversation_id(url_now) is not None:
        raise PageWriteError(
            "page-cli: 已有对话锁定模型档位，不支持切换模型；请新开对话或使用 --model keep（未点击、未发送）。",
            classification="model_locked",
            reason="model_locked",
        )

    # New conversation (/app): missing model selector -> adapter_broken
    if not badge.get("found"):
        raise PageWriteError(
            "page-cli: 页面适配器失效：新对话页缺少模型选择器按钮，未发送。",
            classification="adapter_broken",
            reason="model_selector_missing",
        )
    if badge.get("disabled"):
        raise PageWriteError(
            "page-cli: 模型选择器处于禁用状态，无法切换。",
            classification="model_unavailable",
            reason="tier_unavailable",
        )

    # Already on requested tier -> no click needed
    if cur_key == req:
        return {
            "requested": req,
            "current_key": cur_key,
            "current_label": raw_label,
            "tiers": [
                {"key": k, "label": ADAPTER["model_tier_aliases"][k][0], "available": True if k == cur_key else None}
                for k in MODEL_TIER_KEYS
            ],
            "verified": True,
            "switched": False,
            "url": url_now,
        }

    # Open model selector menu (click ONLY the model button)
    btn_info = session.evaluate(
        """(() => {
      const a = %s;
      const b = document.querySelector(a.model_button);
      if (!b) return null;
      const r = b.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height };
    })()"""
        % _jsstr(ADAPTER),
        await_promise=True,
    )
    if not isinstance(btn_info, dict):
        raise PageWriteError(
            "page-cli: 页面适配器失效：无法定位模型选择器按钮坐标。",
            classification="adapter_broken",
            reason="model_selector_missing",
        )

    if btn_info.get("w", 0) > 0:
        x, y = btn_info["x"], btn_info["y"]
        session.send("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
        session.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
    else:
        session.evaluate(f"document.querySelector({_jsstr(ADAPTER['model_button'])})?.click()", await_promise=True)

    # Poll for menu items
    menu_items: List[Dict[str, Any]] = []
    menu_deadline = time.monotonic() + min(timeout, 5.0)
    while time.monotonic() < menu_deadline:
        raw_items = session.evaluate(
            """(() => {
          const a = %s;
          const els = Array.from(document.querySelectorAll(a.model_menu_item));
          return els.map((el, idx) => ({
            idx,
            data_test_id: el.getAttribute('data-test-id') || '',
            aria_label: el.getAttribute('aria-label') || '',
            aria_checked: el.getAttribute('aria-checked'),
            disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
            text: (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim()
          }));
        })()"""
            % _jsstr(ADAPTER),
            await_promise=True,
        )
        if isinstance(raw_items, list) and raw_items:
            menu_items = raw_items
            break
        sleep_fn(0.15)

    if not menu_items:
        _press_escape(session)
        raise PageWriteError(
            "page-cli: 页面适配器失效：模型选择器菜单未打开或无选项，未发送。",
            classification="adapter_broken",
            reason="model_selector_missing",
        )

    # Parse available tiers from menu items (detect upsell / disabled per Section 14.3)
    tiers_info: List[Dict[str, Any]] = []
    target_idx: Optional[int] = None
    target_available = False

    for tier_key in MODEL_TIER_KEYS:
        matched_item = None
        for item in menu_items:
            hay = f"{item.get('aria_label', '')} {item.get('text', '')}"
            if map_model_label_to_key(hay) == tier_key:
                matched_item = item
                break
        if matched_item is None:
            tiers_info.append({"key": tier_key, "label": ADAPTER["model_tier_aliases"][tier_key][0], "available": False})
            continue
        dtid = str(matched_item.get("data_test_id") or "").lower()
        is_upsell = "upsell" in dtid
        avail = (not bool(matched_item.get("disabled"))) and (not is_upsell)
        tiers_info.append({"key": tier_key, "label": str(matched_item.get("text") or tier_key), "available": avail})
        if tier_key == req:
            target_idx = int(matched_item["idx"])
            target_available = avail

    if target_idx is None:
        _press_escape(session)
        raise PageWriteError(
            f"page-cli: 页面适配器失效：模型菜单中未找到目标档位 {req!r}，未发送。",
            classification="adapter_broken",
            reason="model_selector_missing",
        )

    if not target_available:
        _press_escape(session)
        raise PageWriteError(
            f"page-cli: 目标模型档位 {req!r} 在当前账号/订阅下不可用（未切换、未发送）。",
            classification="model_unavailable",
            reason="tier_unavailable",
        )

    # Click target option ONLY
    clicked = session.evaluate(
        f"""(() => {{
      const els = Array.from(document.querySelectorAll({_jsstr(ADAPTER['model_menu_item'])}));
      const el = els[{target_idx}];
      if (!el) return false;
      el.click();
      return true;
    }})()""",
        await_promise=True,
    )
    if not clicked:
        _press_escape(session)
        raise PageWriteError(
            f"page-cli: 页面适配器失效：点击模型选项 {req!r} 失败。",
            classification="adapter_broken",
            reason="model_selector_missing",
        )

    # Read back badge and verify exact alias match
    verify_deadline = time.monotonic() + min(timeout, 5.0)
    final_label: Optional[str] = None
    final_key: Optional[str] = None
    while time.monotonic() < verify_deadline:
        sleep_fn(0.15)
        after_badge = _probe_model_badge_readonly(session)
        final_label = parse_model_label(after_badge.get("aria_label"), after_badge.get("text"))
        final_key = map_model_label_to_key(final_label)
        if final_key == req:
            return {
                "requested": req,
                "current_key": final_key,
                "current_label": final_label,
                "tiers": tiers_info,
                "verified": True,
                "switched": True,
                "url": str(after_badge.get("url") or url_now),
            }

    raise PageWriteError(
        f"page-cli: 页面适配器失效：切换模型后回读徽标不一致（期望 {req!r}，实际 {final_label!r}），未发送。",
        classification="adapter_broken",
        reason="model_readback_mismatch",
    )


def run_model_switch(
    cfg: ResolvedConfig,
    target_tier: str,
    *,
    target_id: Optional[str] = None,
    timeout: float = 15.0,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    new_target_fn: Callable[[int, str], Dict[str, Any]] = create_target_background,
    page_session_cls: Any = PageSession,
) -> Tuple[Dict[str, Any], int]:
    """Execute `page-cli model <neon|hydrogen|carbon>` (acquires single-flight lock)."""
    read_at = rfc3339_now()
    task_id = f"model-{uuid.uuid4().hex[:12]}"

    def _err(cls: str, reason: str, msg: str, exit_code: int = EXIT_ERROR, tid: Optional[str] = None, url: Optional[str] = None) -> Tuple[Dict[str, Any], int]:
        return (
            {
                "schema": "page-cli/model/v1",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "requested": target_tier,
                "current_key": None,
                "current_label": None,
                "tiers": [],
                "verified": False,
                "target_id": tid,
                "url": url,
                "read_at": read_at,
                "error": _human_error(msg),
            },
            exit_code,
        )

    guard = SingleFlightGuard(lock_dir=cfg.lock_dir)
    try:
        guard.acquire(task_id, target_id=target_id)
    except SingleFlightBusyError as exc:
        return _err("busy", exc.reason, str(exc), exit_code=EXIT_BUSY)

    try:
        try:
            target = select_target_for_ask(
                cfg.cdp_port,
                target_id=target_id,
                protected_ids=cfg.protected_conversations,
                list_targets_fn=list_targets_fn,
                new_target_fn=new_target_fn,
            )
        except TargetSelectionError as exc:
            return _err(exc.classification, exc.reason, str(exc))

        tid = target.get("id")
        ws_url = target.get("webSocketDebuggerUrl")
        if not ws_url:
            return _err("adapter_broken", "adapter_broken", "目标标签页缺少 webSocketDebuggerUrl。", tid=tid)

        with page_session_cls(ws_url, timeout=timeout) as session:
            session.send("Runtime.enable")
            gate, guard_fail = probe_account_gate_with_retry(
                session,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
                max_wait_ms=cfg.account_guard_retry_ms,
                interval_ms=cfg.account_guard_retry_interval_ms,
            )
            live_url = str(gate.get("url") or target.get("url") or "")
            matched_prot = find_protected_conversation(live_url, protected_ids=cfg.protected_conversations)
            if matched_prot:
                return _err("protected_conversation", "protected_conversation", f"拒绝使用受保护对话 {matched_prot}。", tid=tid, url=live_url)
            if guard_fail is not None:
                return _err("account_guard", guard_fail, "账号守卫触发，已停。", tid=tid, url=live_url)

            res = switch_model_on_session(session, target_tier, timeout=timeout)

        return (
            {
                "schema": "page-cli/model/v1",
                "state": "ok",
                "requested": res["requested"],
                "current_key": res["current_key"],
                "current_label": res["current_label"],
                "tiers": res["tiers"],
                "verified": res["verified"],
                "target_id": tid,
                "url": res["url"],
                "read_at": rfc3339_now(),
                "error": None,
            },
            EXIT_OK,
        )
    except PageWriteError as exc:
        return _err(exc.classification, exc.reason, str(exc), exit_code=exc.exit_code)
    except (CDPError, OSError) as exc:
        return _err("adapter_broken", "adapter_broken", f"页面适配器失效：{exc}")
    finally:
        guard.release(release_queue=True)


# ---------------------------------------------------------------------------
# Section 4.5: `page-cli new [--new-tab] [--mode task|chat]`
# ---------------------------------------------------------------------------

def run_new_conversation(
    cfg: ResolvedConfig,
    *,
    new_tab: bool = False,
    mode: str = "task",
    target_id: Optional[str] = None,
    timeout: float = 30.0,
    preserve_existing: bool = False,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    new_target_fn: Callable[[int, str], Dict[str, Any]] = create_target_background,
    page_session_cls: Any = PageSession,
) -> Tuple[Dict[str, Any], int]:
    """Open or reset a fresh Gemini `/app` conversation and set mode (never sends)."""
    task_id = f"new-{uuid.uuid4().hex[:12]}"

    def _err(cls: str, reason: str, msg: str, exit_code: int = EXIT_ERROR, tid: Optional[str] = None) -> Tuple[Dict[str, Any], int]:
        return (
            {
                "schema": "page-cli/new/v1",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "target_id": tid,
                "url": None,
                "mode": mode,
                "answers": None,
                "opened_new_tab": False,
                "error": _human_error(msg),
            },
            exit_code,
        )

    guard = SingleFlightGuard(lock_dir=cfg.lock_dir)
    try:
        guard.acquire(task_id, target_id=target_id)
    except SingleFlightBusyError as exc:
        return _err("busy", exc.reason, str(exc), exit_code=EXIT_BUSY)

    try:
        try:
            target, opened_new_tab = select_target_for_new(
                cfg.cdp_port,
                target_id=target_id,
                new_tab=new_tab,
                protected_ids=cfg.protected_conversations,
                list_targets_fn=list_targets_fn,
                new_target_fn=new_target_fn,
            )
        except TargetSelectionError as exc:
            return _err(exc.classification, exc.reason, str(exc))

        tid = target.get("id")
        ws_url = target.get("webSocketDebuggerUrl")
        if not ws_url:
            return _err("adapter_broken", "adapter_broken", "目标标签页缺少 webSocketDebuggerUrl。", tid=tid)

        with page_session_cls(ws_url, timeout=timeout) as session:
            session.send("Page.enable")
            session.send("Runtime.enable")
            gate, guard_fail = probe_account_gate_with_retry(
                session,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
                max_wait_ms=cfg.account_guard_retry_ms,
                interval_ms=cfg.account_guard_retry_interval_ms,
            )
            live_url = str(gate.get("url") or target.get("url") or "")
            if find_protected_conversation(live_url, protected_ids=cfg.protected_conversations):
                return _err("protected_conversation", "protected_conversation", "拒绝操作受保护对话，未导航。", tid=tid)
            if guard_fail is not None:
                return _err("account_guard", guard_fail, "账号守卫触发，已停。", tid=tid)

            # Spec 7.3 #6 / S14: In exe startup init (`preserve_existing=True`), do NOT force-navigate away
            # from an existing non-protected conversation; report it explicitly as existing/locked.
            if preserve_existing and not is_new_app_url(live_url) and extract_conversation_id(live_url) is not None:
                answers = int(
                    session.evaluate(f"document.querySelectorAll({_jsstr(ADAPTER['answer'])}).length", await_promise=True)
                    or 0
                )
                return (
                    {
                        "schema": "page-cli/new/v1",
                        "state": "ok",
                        "reason": "existing_conversation_locked",
                        "target_id": tid,
                        "url": live_url,
                        "mode": "locked",
                        "answers": answers,
                        "opened_new_tab": opened_new_tab,
                        "error": None,
                    },
                    EXIT_OK,
                )

            # Navigate to fresh /app if not already on /app
            if not is_new_app_url(live_url):
                session.send("Page.navigate", {"url": ADAPTER["url"]})
                nav_deadline = time.monotonic() + min(timeout, 20.0)
                while time.monotonic() < nav_deadline:
                    st = session.evaluate(
                        f"({{url: location.href, ready: document.readyState, prompt: !!document.querySelector({_jsstr(ADAPTER['prompt'])})}})",
                        await_promise=True,
                    )
                    if isinstance(st, dict) and is_new_app_url(str(st.get("url") or "")) and st.get("prompt"):
                        live_url = str(st["url"])
                        break
                    time.sleep(0.25)

            # Wait for mode button & set requested mode
            btn_key = "task_button" if mode == "task" else "chat_button"
            btn_sel = _jsstr(ADAPTER[btn_key])
            btn_state = session.evaluate(f"document.querySelector({btn_sel})?.getAttribute('aria-pressed')", await_promise=True)
            if btn_state is None:
                return _err("adapter_broken", "adapter_broken", f"页面适配器失效：找不到 {mode} 模式按钮。", tid=tid)
            if btn_state != "true":
                session.evaluate(f"document.querySelector({btn_sel}).click()", await_promise=True)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    btn_state = session.evaluate(f"document.querySelector({btn_sel})?.getAttribute('aria-pressed')", await_promise=True)
                    if btn_state == "true":
                        break
                    time.sleep(0.1)
            if btn_state != "true":
                return _err("adapter_broken", "adapter_broken", f"页面适配器失效：{mode} 模式按钮未激活。", tid=tid)

            answers = int(
                session.evaluate(f"document.querySelectorAll({_jsstr(ADAPTER['answer'])}).length", await_promise=True)
                or 0
            )
            final_url = str(session.evaluate("location.href", await_promise=True) or live_url)

        append_operator_audit(
            cfg.lock_dir,
            action="new_conversation",
            task_id=task_id,
            target_id=tid,
            reason=f"mode={mode},new_tab={opened_new_tab}",
            profile=cfg.profile,
        )
        return (
            {
                "schema": "page-cli/new/v1",
                "state": "ok",
                "target_id": tid,
                "url": final_url,
                "mode": mode,
                "answers": answers,
                "opened_new_tab": opened_new_tab,
                "error": None,
            },
            EXIT_OK,
        )
    except (CDPError, OSError) as exc:
        return _err("adapter_broken", "adapter_broken", f"页面适配器失效：{exc}")
    finally:
        guard.release(release_queue=True)


# ---------------------------------------------------------------------------
# Section 3.5: `page-cli queue --clear` (explicit human confirmation)
# ---------------------------------------------------------------------------

def run_queue_clear(
    cfg: ResolvedConfig,
    *,
    confirm_phrase: Optional[str] = None,
) -> Tuple[Dict[str, Any], int]:
    """Manually clear a held single-flight queue after exact confirmation phrase."""
    q = inspect_queue_state(cfg.lock_dir)
    held_tid = q.get("task_id")
    expected_phrases = {"CLEAR-QUEUE"}
    if held_tid:
        expected_phrases.add(f"CLEAR {held_tid}")

    if not confirm_phrase or confirm_phrase.strip() not in expected_phrases:
        hint = f"CLEAR {held_tid}" if held_tid else "CLEAR-QUEUE"
        return (
            {
                "schema": "page-cli/queue/v1",
                "state": "error",
                "classification": "usage",
                "reason": "confirmation_required",
                "expected_phrase": hint,
                "error": _human_error(f"人工清队必须提供精确确认短语：--confirm '{hint}'。"),
            },
            EXIT_USAGE,
        )

    guard = SingleFlightGuard(lock_dir=cfg.lock_dir)
    try:
        cleared_state = guard.force_clear(reason="operator_manual_clear")
    except SingleFlightBusyError as exc:
        return (
            {
                "schema": "page-cli/queue/v1",
                "state": "error",
                "classification": "busy",
                "reason": exc.reason,
                "error": _human_error(str(exc)),
            },
            EXIT_BUSY,
        )
    delete_held_marker(cfg.lock_dir)
    append_operator_audit(
        cfg.lock_dir,
        action="queue_clear",
        task_id=held_tid,
        target_id=q.get("target_id"),
        reason="operator_manual_clear",
        profile=cfg.profile,
    )
    return (
        {
            "schema": "page-cli/queue/v1",
            "state": "idle",
            "cleared": True,
            "previous_task_id": held_tid,
            "in_flight": False,
            "queue_held": False,
            "error": None,
            "details": cleared_state,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# `page-cli rollback` (calls local gateway /v1/control/rollback)
# ---------------------------------------------------------------------------

def resolve_rollback_snapshot_id(
    cfg: ResolvedConfig,
    task_id: str,
    *,
    timeout: float = 10.0,
    opener: Any = _NO_PROXY_OPENER,
) -> Tuple[Optional[str], Optional[str], Optional[int], Optional[str]]:
    """Read-only lookup of the base snapshot_id for `task_id` via local gateway.

    Returns (snapshot_id, reason, http_status, error_message).
    """
    base = (cfg.gateway_base_url or "http://127.0.0.1:8790").rstrip("/")
    quoted_tid = urllib.parse.quote(task_id, safe="")
    endpoints = (
        f"{base}/v1/tasks/{quoted_tid}/snapshots",
        f"{base}/v1/tasks/{quoted_tid}/diff?stat=true",
    )
    last_err: Tuple[Optional[str], Optional[str], Optional[int], Optional[str]] = (
        None,
        "task_not_found",
        404,
        f"任务 {task_id!r} 没有可用快照。",
    )
    for idx, ep in enumerate(endpoints):
        req = urllib.request.Request(ep, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                data = json.loads(raw) if raw else {}
            if isinstance(data, dict):
                sid = data.get("base_snapshot")
                if not sid and isinstance(data.get("snapshots"), list) and data["snapshots"]:
                    first = data["snapshots"][0]
                    if isinstance(first, dict):
                        sid = first.get("snapshot_id")
                if isinstance(sid, str) and sid.strip():
                    return sid.strip(), None, 200, None
            last_err = (None, "snapshot_not_found", 404, f"任务 {task_id!r} 未返回有效 base_snapshot。")
            break
        except urllib.error.HTTPError as exc:
            err_raw = exc.read().decode("utf-8", "replace")[:300]
            err_obj: Dict[str, Any] = {}
            try:
                parsed = json.loads(err_raw) if err_raw else {}
                if isinstance(parsed, dict):
                    err_obj = parsed
            except ValueError:
                pass
            # If /snapshots is not implemented on an older gateway (404 without reason), fall back to /diff?stat=true
            if idx == 0 and exc.code == 404 and not err_obj.get("reason"):
                continue
            reason = str(err_obj.get("reason") or err_obj.get("error") or f"http_{exc.code}")
            msg = str(err_obj.get("error") or err_raw or f"HTTP {exc.code}")
            return None, reason, int(exc.code), msg
        except Exception as exc:
            return None, "gateway_unavailable", None, f"无法连接本机网关查询任务快照 ({exc})。"
    return last_err


def run_rollback(
    cfg: ResolvedConfig,
    *,
    task_id: Optional[str] = None,
    snapshot_id: Optional[str] = None,
    confirm_phrase: Optional[str] = None,
    dry_run: bool = False,
    timeout: float = 10.0,
    gw_home: Optional[str] = None,
    opener: Any = _NO_PROXY_OPENER,
) -> Tuple[Dict[str, Any], int]:
    """Execute rollback via local gateway `POST /v1/control/rollback` (M7 & Spec 3.1).

    - Acquires SingleFlightGuard (busy -> exit 4).
    - Resolves `snapshot_id` read-only via `/v1/tasks/{task_id}/snapshots` (fallback `/diff?stat=true`).
    - Requires exact case-sensitive confirmation phrase `rollback <task_id> <snapshot_id>`.
    - Authenticates with `Authorization: Bearer <master_token>`.
    """
    eff_tid = (task_id or "").strip() or None
    if eff_tid is None:
        rec = read_last_task(cfg.lock_dir)
        if isinstance(rec, dict) and rec.get("profile") == cfg.profile and rec.get("task_id"):
            eff_tid = str(rec["task_id"])
    if not eff_tid:
        return (
            {
                "schema": "page-cli/rollback/v1",
                "state": "error",
                "classification": "no_task",
                "reason": "no_task",
                "error": _human_error("没有可回滚的任务记录（请指定 --task）。"),
            },
            EXIT_ERROR,
        )

    eff_sid = (snapshot_id or "").strip() or None
    if eff_sid is None:
        eff_sid, snap_reason, snap_status, snap_err = resolve_rollback_snapshot_id(
            cfg,
            eff_tid,
            timeout=timeout,
            opener=opener,
        )
        if not eff_sid:
            cls = "gateway_unavailable" if snap_reason == "gateway_unavailable" else "rollback_failed"
            return (
                {
                    "schema": "page-cli/rollback/v1",
                    "state": "error",
                    "classification": cls,
                    "reason": snap_reason or "snapshot_not_found",
                    "http_status": snap_status,
                    "task_id": eff_tid,
                    "error": _human_error(f"无法获取任务 {eff_tid!r} 的快照 ID：{snap_err}"),
                },
                EXIT_ERROR,
            )

    expected = f"rollback {eff_tid} {eff_sid}"
    if not confirm_phrase or confirm_phrase.strip() != expected:
        return (
            {
                "schema": "page-cli/rollback/v1",
                "state": "error",
                "classification": "usage",
                "reason": "confirmation_required",
                "task_id": eff_tid,
                "snapshot_id": eff_sid,
                "expected_phrase": expected,
                "error": _human_error(f"回滚必须提供精确确认短语（区分大小写）：--confirm '{expected}'。"),
            },
            EXIT_USAGE,
        )

    eff_gw_home = gw_home or resolve_gateway_home_dir()
    token_path = os.path.join(eff_gw_home, "master.token")
    if not os.path.isfile(token_path):
        return (
            {
                "schema": "page-cli/rollback/v1",
                "state": "error",
                "classification": "gateway_unavailable",
                "reason": "master_token_missing",
                "task_id": eff_tid,
                "snapshot_id": eff_sid,
                "error": _human_error("找不到网关主令牌文件，无法执行本机回滚。"),
            },
            EXIT_ERROR,
        )
    master_token = open(token_path, "r", encoding="utf-8").read().strip()

    # Spec 3.1 / M7: `rollback` acquires SingleFlightGuard (busy -> exit 4)
    guard = SingleFlightGuard(lock_dir=cfg.lock_dir)
    try:
        guard.acquire(f"rollback-{eff_tid}", target_id=None)
    except SingleFlightBusyError as exc:
        return (
            {
                "schema": "page-cli/rollback/v1",
                "state": "error",
                "classification": "busy",
                "reason": exc.reason,
                "retry_after": exc.retry_after,
                "task_id": eff_tid,
                "snapshot_id": eff_sid,
                "error": _human_error(str(exc)),
            },
            EXIT_BUSY,
        )

    try:
        base = (cfg.gateway_base_url or "http://127.0.0.1:8790").rstrip("/")
        url = f"{base}/v1/control/rollback"
        body = json.dumps(
            {
                "task_id": eff_tid,
                "snapshot_id": eff_sid,
                "confirm": expected,
                "dry_run": bool(dry_run),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {master_token}",
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                data = json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", "replace")[:400]
            err_obj: Dict[str, Any] = {}
            try:
                parsed = json.loads(err_body) if err_body else {}
                if isinstance(parsed, dict):
                    err_obj = parsed
            except ValueError:
                pass
            gw_reason = str(err_obj.get("reason") or err_obj.get("error") or f"http_{exc.code}")
            gw_msg = str(err_obj.get("error") or err_body or f"HTTP {exc.code}")
            if exc.code == 409:
                return (
                    {
                        "schema": "page-cli/rollback/v1",
                        "state": "error",
                        "classification": "busy",
                        "reason": gw_reason,
                        "http_status": 409,
                        "task_id": eff_tid,
                        "snapshot_id": eff_sid,
                        "error": _human_error(f"网关回滚忙 (HTTP 409): {gw_msg}"),
                    },
                    EXIT_BUSY,
                )
            return (
                {
                    "schema": "page-cli/rollback/v1",
                    "state": "error",
                    "classification": "rollback_failed",
                    "reason": gw_reason,
                    "http_status": int(exc.code),
                    "task_id": eff_tid,
                    "snapshot_id": eff_sid,
                    "error": _human_error(f"网关拒绝回滚 (HTTP {exc.code}, {gw_reason}): {gw_msg}"),
                },
                EXIT_ERROR,
            )
        except Exception as exc:
            return (
                {
                    "schema": "page-cli/rollback/v1",
                    "state": "error",
                    "classification": "gateway_unavailable",
                    "reason": "gateway_unavailable",
                    "task_id": eff_tid,
                    "snapshot_id": eff_sid,
                    "error": _human_error(f"无法连接本机网关执行回滚 ({exc})。"),
                },
                EXIT_ERROR,
            )

        append_operator_audit(
            cfg.lock_dir,
            action="rollback",
            task_id=eff_tid,
            reason=f"ok snapshot={eff_sid} dry_run={bool(dry_run)}",
            profile=cfg.profile,
        )
        return (
            {
                "schema": "page-cli/rollback/v1",
                "state": "ok",
                "task_id": eff_tid,
                "snapshot_id": eff_sid,
                "dry_run": bool(dry_run),
                "result": data,
                "error": None,
            },
            EXIT_OK,
        )
    finally:
        guard.release(release_queue=True)
