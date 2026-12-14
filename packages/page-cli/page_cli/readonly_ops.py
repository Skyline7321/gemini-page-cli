"""Read-only operations for Block 6 P1 commands: status, doctor, queue, list, tools, perms, diff (C11-C17).

Strict invariants:
- NEVER acquires the single-flight OS lock (`SingleFlightGuard`).
- NEVER clicks buttons, types into inputs, scrolls, navigates, opens new tabs, or sends prompts.
- NEVER opens or inspects the DOM of configured protected conversations.
- On any page attach, runs the account + protected-conversation gate FIRST; if the account
  check fails, if a configured forbidden marker appears, or if the tab is protected,
  stops immediately without reading conversation/sidebar DOM.
- `tools`, `perms`, and `diff` NEVER touch Chrome/CDP, NEVER read local workspace files,
  NEVER invoke `git`, and NEVER implement an MCP client.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.parse

from cli_anything.chrome.utils.cdp import CDPError, PageSession, list_targets

from . import __version__
from .adapter_gemini import (
    ADAPTER,
    build_adapter,
)
from .addon_readonly import (
    build_quota_object,
    map_model_label_to_key,
    probe_account_gate_with_retry,
    read_gateway_addon_snapshot,
    self_check_log_redaction,
)
from .config import ResolvedConfig
from .gateway_client import (
    GatewayHTTPResponse,
    fetch_catalog,
    fetch_health,
    fetch_perms,
    fetch_task_diff,
)
from .state_store import StateStoreError, inspect_queue_state, read_last_task
from .target_selector import (
    TargetSelectionError,
    extract_conversation_id,
    filter_list_conversations,
    find_protected_conversation,
    is_gemini_url,
    is_new_app_url,
    select_target_for_list,
)

EXIT_OK = 0
EXIT_ERROR = 3

VALID_DIFF_FILE_STATUSES = frozenset({"added", "modified", "deleted", "renamed", "unknown"})
_MODEL_QUOTED_RE = re.compile(r"[“\"]([^”\"]+)[”\"]")


def _jsstr(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _human_error(msg: str) -> str:
    text = (msg or "").strip()
    if text.startswith("page-cli: "):
        return text
    return f"page-cli: {text}"


def parse_model_label(aria_label: Optional[str], button_text: Optional[str] = None) -> Optional[str]:
    """Extract model label (e.g. 'Neon', 'Hydrogen') from model_button aria-label without clicking."""
    if isinstance(aria_label, str) and aria_label.strip():
        m = _MODEL_QUOTED_RE.search(aria_label)
        if m and m.group(1).strip():
            return m.group(1).strip()
    if isinstance(button_text, str) and button_text.strip():
        return button_text.strip()
    return None


def _probe_account_gate(
    session: PageSession,
    *,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
) -> Dict[str, Any]:
    """First-step read-only gate immediately after attach (Spec 0.3 & 2.7)."""
    adapter = build_adapter(
        expected_account=expected_account,
        forbidden_markers=forbidden_markers,
    )
    expr = (
        """(() => {
      const a = %s;
      const txt = document.body?.textContent || '';
      const isSignInUrl = /(?:^|\\.)accounts\\.google\\.com/i.test(location.hostname || '');
      const hasSignInCta = !!document.querySelector("a[href*='ServiceLogin'], a[href*='accounts.google.com/signin']");
      const hasAccountBadge = !!document.querySelector("[aria-label*='Google Account'], [aria-label*='Google 账号'], [aria-label*='Google 帳戶'], a[href*='SignOutOptions']");
      const hasPrompt = !!document.querySelector(a.prompt);
      const loggedIn = !isSignInUrl && (hasAccountBadge || hasPrompt || !hasSignInCta);
      const hasExpected = Array.isArray(a.account_markers) && a.account_markers.length > 0;
      const accountOk = hasExpected ? (loggedIn && a.account_markers.every(x => txt.includes(x))) : loggedIn;
      const wrongAccount = Array.isArray(a.wrong_account_markers) && a.wrong_account_markers.some(x => txt.includes(x));
      return {
        url: location.href,
        title: document.title || '',
        ready: document.readyState || '',
        account_ok: accountOk,
        wrong_account: wrongAccount
      };
    })()"""
        % _jsstr(adapter)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("account gate probe returned non-dict")
    return res


def _probe_page_readonly(session: PageSession) -> Dict[str, Any]:
    """Read-only DOM probe executed ONLY after account & protected gates pass."""
    expr = (
        """(() => {
      const a = %s;
      const q = s => document.querySelector(s);
      const prompt = q(a.prompt);
      const task = q(a.task_button);
      const chat = q(a.chat_button);
      const send = q(a.send_button);
      const stop = q(a.stop_button);
      const mic = q(a.mic_button);
      const model = q(a.model_button);
      const txt = document.body?.textContent || '';
      const lower = txt.toLowerCase();
      return {
        url: location.href,
        title: document.title || '',
        ready: document.readyState || '',
        prompt: !!prompt,
        composer_empty: !prompt || ((prompt.textContent || '').trim().length === 0),
        task_button: !!task,
        chat_button: !!chat,
        task_pressed: task ? task.getAttribute('aria-pressed') : null,
        chat_pressed: chat ? chat.getAttribute('aria-pressed') : null,
        send_button: !!send,
        stop_button: !!stop,
        mic_button: !!mic,
        model_button: !!model,
        model_aria: model ? model.getAttribute('aria-label') : null,
        model_text: model ? (model.textContent || '').trim() : null,
        answers: document.querySelectorAll(a.answer).length,
        captcha: a.captcha_markers.some(x => lower.includes(x.toLowerCase())),
        quota: a.quota_markers.some(x => lower.includes(x.toLowerCase())),
        confirm_dialog: !!q(a.confirm_dialog)
      };
    })()"""
        % _jsstr(ADAPTER)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("readonly page probe returned non-dict")
    return res


def _probe_dom_fast_readonly(session: PageSession) -> Any:
    """Zero-reflow DOM probe check for `doctor` `dom.probe`."""
    expr = (
        """(() => {
      const a = %s;
      const answers = document.querySelectorAll(a.answer);
      const last = answers.length ? answers[answers.length - 1] : null;
      const panel = last ? last.querySelector(a.answer_text) : null;
      return {
        url: location.href,
        answers_count: answers.length,
        panel_present: !!panel,
        panel_busy: panel ? panel.getAttribute('aria-busy') : null,
        text_content_len: panel ? (panel.textContent || '').length : 0
      };
    })()"""
        % _jsstr(ADAPTER)
    )
    return session.evaluate(expr, await_promise=True)


def _probe_sidebar_readonly(session: PageSession) -> Dict[str, Any]:
    """Read-only extraction of currently rendered sidebar conversations (no click/scroll/nav)."""
    expr = (
        """(() => {
      const a = %s;
      const container = document.querySelector(a.sidebar_list);
      if (!container) {
        return {container_found: false, items: []};
      }
      const nodes = Array.from(document.querySelectorAll(a.sidebar_item));
      const items = [];
      for (const node of nodes) {
        const link = node.querySelector(a.sidebar_link);
        if (!link) continue;
        const href = link.getAttribute('href') || '';
        const title = (link.textContent || '').trim();
        const ariaCurrent = link.getAttribute('aria-current');
        const isActive = ariaCurrent === 'page' || link.classList.contains('is-active');
        items.push({href, title, active: isActive});
      }
      return {container_found: true, items};
    })()"""
        % _jsstr(ADAPTER)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("sidebar probe returned non-dict")
    return res


def _check_dir_writable(path: str) -> Tuple[bool, str]:
    """Check whether directory exists or can be created and written to (without leaving files)."""
    try:
        os.makedirs(path, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path, prefix=".pcli-doc-", suffix=".tmp")
        os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return True, f"writable ({path})"
    except OSError as exc:
        return False, f"not writable ({path}): {exc}"


def _check_clipboard_backend() -> Tuple[bool, str]:
    """Check whether platform clipboard backend for `/copy` is available."""
    if os.name == "nt":
        for exe in ("powershell", "pwsh", "clip"):
            found = shutil.which(exe)
            if found:
                return True, f"available ({exe})"
        return False, "no Windows clipboard command found (powershell/clip)"
    if sys.platform == "darwin":
        found = shutil.which("pbcopy")
        return (True, "available (pbcopy)") if found else (False, "pbcopy not found")
    for exe in ("wl-copy", "xclip", "xsel"):
        found = shutil.which(exe)
        if found:
            return True, f"available ({exe})"
    return False, "no Linux clipboard tool found (wl-copy/xclip/xsel)"


def _normalize_tool_entry(raw: Dict[str, Any], *, include_catalog_fields: bool) -> Dict[str, Any]:
    """Normalize tool entry per Spec 2.8/2.9: missing hints default to destructive + confirmation='always'."""
    name = str(raw.get("name") or "")
    read_only = raw["read_only"] if isinstance(raw.get("read_only"), bool) else False
    destructive = raw["destructive"] if isinstance(raw.get("destructive"), bool) else True
    conf = raw.get("confirmation")
    confirmation = conf if isinstance(conf, str) and conf.strip() else "always"
    if include_catalog_fields:
        title = raw.get("title") if isinstance(raw.get("title"), str) and raw.get("title") else name
        source = raw.get("source") if isinstance(raw.get("source"), str) and raw.get("source") else "gateway"
        return {
            "name": name,
            "title": title,
            "read_only": read_only,
            "destructive": destructive,
            "confirmation": confirmation,
            "source": source,
        }
    return {
        "name": name,
        "read_only": read_only,
        "destructive": destructive,
        "confirmation": confirmation,
    }


def _safe_inspect_queue(lock_dir: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """Inspect queue state without taking the lock; returns (queue_dict, error_or_None)."""
    try:
        return inspect_queue_state(lock_dir), None
    except StateStoreError as exc:
        return (
            {
                "schema": "page-cli/queue/v1",
                "state": "corrupted",
                "in_flight": False,
                "queue_held": False,
                "submitted": False,
                "task_id": None,
                "target_id": None,
                "reason": "state_corrupted",
                "pid_alive": "unknown",
                "updated_at": None,
                "lock_held": False,
                "recoverable": False,
            },
            str(exc),
        )


def _select_readonly_targets(
    targets: List[Dict[str, Any]],
    *,
    explicit_target_id: Optional[str] = None,
    protected_ids: Optional[Tuple[str, ...]] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], Optional[str], List[Dict[str, Any]]]:
    """Select inspectable page target and compute `selected_target` matching `ask` rules.

    Returns (inspect_target, selected_target_dict, selection_problem, protected_targets).
    `inspect_target` is NEVER a protected conversation tab.
    """
    pages = [t for t in targets if isinstance(t, dict) and t.get("type", "page") == "page"]
    gemini_pages = [t for t in pages if is_gemini_url(str(t.get("url") or ""))]
    protected_pages = [
        t for t in gemini_pages if find_protected_conversation(str(t.get("url") or ""), protected_ids=protected_ids)
    ]
    non_protected_gemini = [
        t for t in gemini_pages if not find_protected_conversation(str(t.get("url") or ""), protected_ids=protected_ids)
    ]
    exact_app = next((t for t in non_protected_gemini if is_new_app_url(str(t.get("url") or ""))), None)

    if explicit_target_id:
        found = next((t for t in pages if t.get("id") == explicit_target_id), None)
        if found is None:
            return (
                None,
                {"target_id": None, "url": None, "would_open_new_tab": False},
                "target_not_found",
                protected_pages,
            )
        url = str(found.get("url") or "")
        if not is_gemini_url(url):
            return (
                None,
                {"target_id": None, "url": None, "would_open_new_tab": False},
                "target_not_gemini",
                protected_pages,
            )
        if find_protected_conversation(url, protected_ids=protected_ids):
            return (
                None,
                {"target_id": None, "url": None, "would_open_new_tab": True},
                "protected_conversation",
                protected_pages,
            )
        return (
            found,
            {"target_id": found.get("id"), "url": url, "would_open_new_tab": False},
            None,
            protected_pages,
        )

    # Consistent with `ask` (Spec 2.3.3 & 2.6 & C11):
    # `ask` picks exact `/app` or opens a new `/app` tab (never arbitrary conversation tab).
    if exact_app is not None:
        selected = {
            "target_id": exact_app.get("id"),
            "url": str(exact_app.get("url") or ""),
            "would_open_new_tab": False,
        }
        return exact_app, selected, None, protected_pages

    selected = {"target_id": None, "url": None, "would_open_new_tab": True}
    if non_protected_gemini:
        return non_protected_gemini[0], selected, None, protected_pages
    if protected_pages:
        return None, selected, "only_protected_conversations", protected_pages
    return None, selected, "no_gemini_targets", protected_pages


def _probe_gateway_summary(
    cfg: ResolvedConfig,
    *,
    gateway_health_fn: Callable[..., GatewayHTTPResponse] = fetch_health,
    gateway_catalog_fn: Callable[..., GatewayHTTPResponse] = fetch_catalog,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    if cfg.gateway_health_url:
        h_resp = gateway_health_fn(cfg.gateway_health_url, timeout=timeout)
        health_state = "available" if (h_resp.ok and isinstance(h_resp.payload, dict) and h_resp.payload.get("ok") is not False) else "unavailable"
    else:
        health_state = "skipped"

    c_resp = gateway_catalog_fn(cfg.gateway_base_url, timeout=timeout)
    catalog_state = "available" if (c_resp.ok and isinstance(c_resp.payload, dict) and isinstance(c_resp.payload.get("tools"), list)) else "unavailable"
    return {
        "telemetry_mode": cfg.gateway_telemetry,
        "health": health_state,
        "catalog": catalog_state,
    }


# ---------------------------------------------------------------------------
# C11: status
# ---------------------------------------------------------------------------

def run_status(
    cfg: ResolvedConfig,
    *,
    target_id: Optional[str] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    page_session_cls: Any = PageSession,
    gateway_health_fn: Callable[..., GatewayHTTPResponse] = fetch_health,
    gateway_catalog_fn: Callable[..., GatewayHTTPResponse] = fetch_catalog,
    timeout: float = 5.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute C11 `status` read-only snapshot (Spec 2.6)."""
    q_state, _q_err = _safe_inspect_queue(cfg.lock_dir)
    last_raw = read_last_task(cfg.lock_dir)
    last_task = {
        "task_id": last_raw.get("task_id") if isinstance(last_raw, dict) else None,
        "state": last_raw.get("state") if isinstance(last_raw, dict) else None,
        "conversation_url": last_raw.get("conversation_url") if isinstance(last_raw, dict) else None,
    }
    lock_info = {
        "state": q_state["state"],
        "in_flight": q_state["in_flight"],
        "queue_held": q_state["queue_held"],
        "submitted": q_state["submitted"],
        "task_id": q_state["task_id"],
        "target_id": q_state["target_id"],
        "reason": q_state["reason"],
        "pid_alive": q_state["pid_alive"],
        "updated_at": q_state["updated_at"],
    }
    gw_info = _probe_gateway_summary(
        cfg,
        gateway_health_fn=gateway_health_fn,
        gateway_catalog_fn=gateway_catalog_fn,
        timeout=min(timeout, 2.0),
    )

    chrome_info: Dict[str, Any] = {"cdp_port": cfg.cdp_port, "reachable": False, "targets": 0}
    page_info: Dict[str, Any] = {
        "target_id": None,
        "url": None,
        "title": None,
        "ready": None,
        "protected_conversation": False,
    }
    selected_target: Dict[str, Any] = {"target_id": None, "url": None, "would_open_new_tab": True}
    account_info: Dict[str, Any] = {
        "configured": bool(cfg.expected_account),
        "marker_found": False,
        "wrong_marker_found": False,
    }
    mode_info: Dict[str, Any] = {"current": None, "task_button": False, "chat_button": False}
    conv_info: Dict[str, Any] = {"id": None, "answers": 0}
    model_label: Optional[str] = None
    guards_info: Dict[str, Any] = {"captcha": False, "quota": False, "confirm_dialog": False}
    quota_obj: Dict[str, Any] = build_quota_object(None, lock_dir=cfg.lock_dir)
    addon_gw = read_gateway_addon_snapshot(cfg, timeout=min(timeout, 2.0))

    state = "adapter_broken"
    ok = False

    try:
        targets = list_targets_fn(cfg.cdp_port)
        pages = [t for t in targets if isinstance(t, dict) and t.get("type", "page") == "page"]
        chrome_info["reachable"] = True
        chrome_info["targets"] = len(pages)
    except (CDPError, OSError, Exception):
        targets = None

    if targets is not None:
        inspect_target, selected_target, problem, _protected_pages = _select_readonly_targets(
            targets,
            explicit_target_id=target_id,
            protected_ids=cfg.protected_conversations,
        )
        if problem in ("protected_conversation", "only_protected_conversations"):
            page_info["protected_conversation"] = True
            if target_id:
                explicit = next((t for t in targets if isinstance(t, dict) and t.get("id") == target_id), None)
                if explicit:
                    page_info["target_id"] = explicit.get("id")
                    page_info["url"] = explicit.get("url")
                    page_info["title"] = explicit.get("title")
            state = "adapter_broken"
            ok = False
        elif inspect_target is not None:
            ws_url = inspect_target.get("webSocketDebuggerUrl")
            page_info["target_id"] = inspect_target.get("id")
            page_info["url"] = inspect_target.get("url")
            page_info["title"] = inspect_target.get("title")
            if ws_url:
                try:
                    with page_session_cls(ws_url, timeout=timeout) as session:
                        session.send("Runtime.enable")
                        gate, _guard_fail = probe_account_gate_with_retry(
                            session,
                            expected_account=cfg.expected_account,
                            forbidden_markers=cfg.forbidden_account_markers,
                            max_wait_ms=min(cfg.account_guard_retry_ms, 2000),
                            interval_ms=cfg.account_guard_retry_interval_ms,
                            probe_fn=_probe_account_gate,
                        )
                        live_url = str(gate.get("url") or inspect_target.get("url") or "")
                        page_info["url"] = live_url
                        page_info["title"] = str(gate.get("title") or "")
                        page_info["ready"] = str(gate.get("ready") or "")
                        if find_protected_conversation(live_url, protected_ids=cfg.protected_conversations):
                            page_info["protected_conversation"] = True
                            state = "adapter_broken"
                            ok = False
                        else:
                            account_info["marker_found"] = bool(gate.get("account_ok"))
                            account_info["wrong_marker_found"] = bool(gate.get("wrong_account"))
                            if account_info["wrong_marker_found"]:
                                state = "wrong_account"
                                ok = False
                            elif not account_info["marker_found"]:
                                state = "not_logged_in"
                                ok = False
                            else:
                                # Account & protected gates passed: safe to read DOM
                                dom = _probe_page_readonly(session)
                                page_info["ready"] = str(dom.get("ready") or page_info["ready"] or "")
                                page_info["title"] = str(dom.get("title") or page_info["title"] or "")
                                task_btn = bool(dom.get("task_button"))
                                chat_btn = bool(dom.get("chat_button"))
                                cur_mode: Optional[str] = None
                                if dom.get("task_pressed") == "true":
                                    cur_mode = "task"
                                elif dom.get("chat_pressed") == "true":
                                    cur_mode = "chat"
                                mode_info = {
                                    "current": cur_mode,
                                    "task_button": task_btn,
                                    "chat_button": chat_btn,
                                }
                                conv_info = {
                                    "id": extract_conversation_id(live_url),
                                    "answers": int(dom.get("answers") or 0),
                                }
                                model_label = parse_model_label(dom.get("model_aria"), dom.get("model_text"))
                                guards_info = {
                                    "captcha": bool(dom.get("captcha")),
                                    "quota": bool(dom.get("quota")),
                                    "confirm_dialog": bool(dom.get("confirm_dialog")),
                                }
                                quota_obj = build_quota_object(dom, lock_dir=cfg.lock_dir)
                                if guards_info["captcha"] or guards_info["quota"]:
                                    state = "safety_stop"
                                    ok = False
                                elif page_info["ready"] != "complete" or not dom.get("prompt"):
                                    state = "adapter_broken"
                                    ok = False
                                else:
                                    state = "ready"
                                    ok = True
                except (CDPError, OSError, Exception):
                    state = "adapter_broken"
                    ok = False

    payload: Dict[str, Any] = {
        "schema": "page-cli/status/v1",
        "state": state,
        "ok": ok,
        "profile": cfg.profile,
        "version": __version__,
        "chrome": chrome_info,
        "page": page_info,
        "selected_target": selected_target,
        "account": account_info,
        "mode": mode_info,
        "conversation": conv_info,
        "model_label": model_label,
        "guards": guards_info,
        "lock": lock_info,
        "last_task": last_task,
        "gateway": gw_info,
        "config": {"path": cfg.config_path, "profile": cfg.profile},
        "quota": quota_obj,
        "entry": addon_gw["entry"],
        "permissions": addon_gw["permissions"],
        "pair": addon_gw["pair"],
    }
    return payload, (EXIT_OK if ok else EXIT_ERROR)


# ---------------------------------------------------------------------------
# C12: doctor
# ---------------------------------------------------------------------------

def _mk_check(cid: str, status: str, detail: str, hint: Optional[str] = None) -> Dict[str, Any]:
    return {"id": cid, "status": status, "detail": detail, "hint": hint}


def run_doctor(
    cfg: ResolvedConfig,
    *,
    timeout: float = 5.0,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    page_session_cls: Any = PageSession,
    gateway_health_fn: Callable[..., GatewayHTTPResponse] = fetch_health,
    gateway_catalog_fn: Callable[..., GatewayHTTPResponse] = fetch_catalog,
) -> Tuple[Dict[str, Any], int]:
    """Execute C12 `doctor` segmented read-only diagnostics (Spec 2.7)."""
    checks: List[Dict[str, Any]] = []

    # 1. config.parse
    if cfg.warnings:
        checks.append(
            _mk_check(
                "config.parse",
                "warn",
                f"loaded profile '{cfg.profile}' with warnings: {'; '.join(cfg.warnings)}",
                "Remove or fix unknown keys in config.json.",
            )
        )
    else:
        src = cfg.config_path if cfg.config_exists else "built-in defaults (no config file)"
        checks.append(_mk_check("config.parse", "pass", f"profile '{cfg.profile}' from {src}"))

    # 2. config.lock_dir
    if cfg.port_lock_conflicts:
        checks.append(
            _mk_check(
                "config.lock_dir",
                "fail",
                "; ".join(cfg.port_lock_conflicts),
                "Profiles sharing chrome.cdp_port must use the exact same paths.lock_dir.",
            )
        )
    else:
        w_ok, w_detail = _check_dir_writable(cfg.lock_dir)
        checks.append(
            _mk_check(
                "config.lock_dir",
                "pass" if w_ok else "fail",
                w_detail,
                None if w_ok else "Ensure paths.lock_dir is writable by the current user.",
            )
        )

    # 3. paths.home
    h_ok, h_detail = _check_dir_writable(cfg.home_dir)
    checks.append(
        _mk_check(
            "paths.home",
            "pass" if h_ok else "fail",
            h_detail,
            None if h_ok else "Ensure PAGE_CLI_HOME / data directory is writable.",
        )
    )

    # 4. chrome.reachable
    targets: Optional[List[Dict[str, Any]]] = None
    try:
        targets = list_targets_fn(cfg.cdp_port)
        pages = [t for t in targets if isinstance(t, dict) and t.get("type", "page") == "page"]
        checks.append(
            _mk_check(
                "chrome.reachable",
                "pass",
                f"CDP reachable on 127.0.0.1:{cfg.cdp_port} ({len(pages)} page targets)",
            )
        )
    except Exception as exc:
        pages = []
        checks.append(
            _mk_check(
                "chrome.reachable",
                "fail",
                f"cannot reach Chrome CDP port {cfg.cdp_port}: {exc}",
                f"Start dedicated Chrome with --remote-debugging-port={cfg.cdp_port}.",
            )
        )

    protected_tabs_open: List[str] = []
    inspect_target: Optional[Dict[str, Any]] = None

    # 5. chrome.targets
    if targets is None:
        checks.append(_mk_check("chrome.targets", "skip", "skipped because chrome.reachable failed"))
    else:
        gemini_pages = [t for t in pages if is_gemini_url(str(t.get("url") or ""))]
        protected_pages = [
            t
            for t in gemini_pages
            if find_protected_conversation(str(t.get("url") or ""), protected_ids=cfg.protected_conversations)
        ]
        non_protected = [
            t
            for t in gemini_pages
            if not find_protected_conversation(str(t.get("url") or ""), protected_ids=cfg.protected_conversations)
        ]
        protected_tabs_open = [str(t.get("id") or "") for t in protected_pages]
        exact_app = next((t for t in non_protected if is_new_app_url(str(t.get("url") or ""))), None)
        inspect_target = exact_app or (non_protected[0] if non_protected else None)

        prot_note = (
            f"; {len(protected_pages)} protected conversation tab(s) detected and left untouched"
            if protected_pages
            else ""
        )
        if inspect_target is not None:
            checks.append(
                _mk_check(
                    "chrome.targets",
                    "pass",
                    f"{len(non_protected)} non-protected Gemini tab(s) found{prot_note}",
                )
            )
        else:
            checks.append(
                _mk_check(
                    "chrome.targets",
                    "warn",
                    f"no non-protected Gemini tab open (ask can open a new /app tab){prot_note}",
                    "Open https://gemini.google.com/app in the dedicated Chrome profile for full page diagnostics.",
                )
            )

    # Page/CDP/DOM checks
    page_check_ids = (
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
    )
    page_results: Dict[str, Dict[str, Any]] = {}
    doctor_dom_snapshot: Optional[Dict[str, Any]] = None
    doctor_page_inspected = False

    if inspect_target is None or not inspect_target.get("webSocketDebuggerUrl"):
        skip_reason = (
            "skipped because chrome.reachable failed"
            if targets is None
            else "skipped because no non-protected Gemini tab is open"
        )
        for cid in page_check_ids:
            page_results[cid] = _mk_check(cid, "skip", skip_reason)
    else:
        ws_url = str(inspect_target["webSocketDebuggerUrl"])
        try:
            with page_session_cls(ws_url, timeout=timeout) as session:
                # CDP domain checks
                runtime_ok = False
                try:
                    session.send("Runtime.enable")
                    runtime_ok = True
                    page_results["cdp.runtime"] = _mk_check("cdp.runtime", "pass", "Runtime.enable succeeded")
                except Exception as exc:
                    page_results["cdp.runtime"] = _mk_check(
                        "cdp.runtime", "fail", f"Runtime.enable failed: {exc}", "Check CDP WebSocket health."
                    )

                try:
                    session.send("Network.enable")
                    page_results["cdp.network"] = _mk_check("cdp.network", "pass", "Network.enable succeeded")
                except Exception as exc:
                    page_results["cdp.network"] = _mk_check(
                        "cdp.network", "fail", f"Network.enable failed: {exc}", "Check CDP Network domain availability."
                    )

                if not runtime_ok:
                    for cid in page_check_ids:
                        if cid not in page_results:
                            page_results[cid] = _mk_check(cid, "skip", "skipped because cdp.runtime failed")
                else:
                    # Spec 2.7: account gate FIRST before reading remaining page DOM
                    gate, _guard_fail = probe_account_gate_with_retry(
                        session,
                        expected_account=cfg.expected_account,
                        forbidden_markers=cfg.forbidden_account_markers,
                        max_wait_ms=min(cfg.account_guard_retry_ms, 2000),
                        interval_ms=cfg.account_guard_retry_interval_ms,
                        probe_fn=_probe_account_gate,
                    )
                    live_url = str(gate.get("url") or inspect_target.get("url") or "")
                    if find_protected_conversation(live_url, protected_ids=cfg.protected_conversations):
                        page_results["page.url"] = _mk_check(
                            "page.url",
                            "fail",
                            "attached tab navigated to protected conversation; stopped immediately",
                            "Do not open protected conversation for CLI operations.",
                        )
                        for cid in page_check_ids:
                            if cid not in page_results:
                                page_results[cid] = _mk_check(
                                    cid, "skip", "skipped due to protected conversation gate"
                                )
                    else:
                        acct_ok = bool(gate.get("account_ok"))
                        wrong_acct = bool(gate.get("wrong_account"))
                        if cfg.expected_account:
                            acct_detail = (
                                "configured expected account marker found"
                                if acct_ok
                                else "configured expected account marker missing"
                            )
                        else:
                            acct_detail = (
                                "logged-in Gemini session detected (no expected account filter configured)"
                                if acct_ok
                                else "Gemini account not logged in"
                            )
                        page_results["account.marker"] = _mk_check(
                            "account.marker",
                            "pass" if acct_ok else "fail",
                            acct_detail,
                            None if acct_ok else "Switch to the dedicated Chrome profile and sign in manually.",
                        )
                        if wrong_acct:
                            wrong_detail = "forbidden account marker detected"
                        elif cfg.forbidden_account_markers:
                            wrong_detail = "no configured forbidden account markers detected"
                        else:
                            wrong_detail = "no forbidden account markers configured"
                        page_results["account.wrong"] = _mk_check(
                            "account.wrong",
                            "fail" if wrong_acct else "pass",
                            wrong_detail,
                            "Stop immediately and switch back to the dedicated Chrome profile." if wrong_acct else None,
                        )
                        if wrong_acct or not acct_ok:
                            # Spec 2.7: stop reading DOM immediately on account guard failure
                            for cid in page_check_ids:
                                if cid not in page_results:
                                    page_results[cid] = _mk_check(
                                        cid, "skip", "skipped because account guard failed"
                                    )
                        else:
                            dom = _probe_page_readonly(session)
                            doctor_dom_snapshot = dom
                            doctor_page_inspected = True
                            url_now = str(dom.get("url") or live_url)
                            page_results["page.url"] = _mk_check(
                                "page.url",
                                "pass"
                                if is_gemini_url(url_now)
                                and not find_protected_conversation(
                                    url_now, protected_ids=cfg.protected_conversations
                                )
                                else "fail",
                                f"url={url_now}",
                            )
                            ready_state = str(dom.get("ready") or "")
                            page_results["page.ready"] = _mk_check(
                                "page.ready",
                                "pass" if ready_state == "complete" else "fail",
                                f"document.readyState={ready_state!r}",
                                None if ready_state == "complete" else "Wait for Gemini page to finish loading.",
                            )
                            prompt_ok = bool(dom.get("prompt"))
                            page_results["selectors.prompt"] = _mk_check(
                                "selectors.prompt",
                                "pass" if prompt_ok else "fail",
                                "prompt composer selector matched" if prompt_ok else "prompt composer selector missing",
                                None if prompt_ok else "Gemini DOM may have changed; update adapter_gemini.py.",
                            )
                            send_ok = bool(dom.get("send_button"))
                            composer_empty = bool(dom.get("composer_empty", True))
                            mic_ok = bool(dom.get("mic_button"))
                            if send_ok:
                                page_results["selectors.send"] = _mk_check(
                                    "selectors.send", "pass", "send button selector matched"
                                )
                            elif prompt_ok and composer_empty and mic_ok:
                                page_results["selectors.send"] = _mk_check(
                                    "selectors.send",
                                    "warn",
                                    "composer is empty; Gemini hides send button and displays voice-input slot until text is entered (read-only doctor does not type)",
                                    "Send button mounts automatically when ask inserts prompt text.",
                                )
                            else:
                                page_results["selectors.send"] = _mk_check(
                                    "selectors.send",
                                    "fail",
                                    "send button selector missing (and idle voice-input slot absent)",
                                    "Verify Gemini composer DOM and adapter_gemini.py send_button selector.",
                                )

                            stop_present = bool(dom.get("stop_button"))
                            page_results["selectors.stop"] = _mk_check(
                                "selectors.stop",
                                "pass",
                                "stop button currently visible (generation active)"
                                if stop_present
                                else "stop button absent (idle page; selector determinable)",
                            )

                            task_btn = bool(dom.get("task_button"))
                            chat_btn = bool(dom.get("chat_button"))
                            if task_btn and chat_btn:
                                page_results["selectors.mode"] = _mk_check(
                                    "selectors.mode", "pass", "task and chat mode toggle buttons matched"
                                )
                            elif not is_new_app_url(url_now) and dom.get("model_button"):
                                page_results["selectors.mode"] = _mk_check(
                                    "selectors.mode",
                                    "warn",
                                    "inspected an existing conversation tab where Gemini omits home task/chat toggle buttons",
                                    "Open https://gemini.google.com/app to verify home mode toggle selectors.",
                                )
                            else:
                                page_results["selectors.mode"] = _mk_check(
                                    "selectors.mode",
                                    "fail",
                                    f"mode buttons missing (task={task_btn}, chat={chat_btn})",
                                    "Gemini mode toggle selectors may have changed; inspect /app DOM.",
                                )

                            captcha_hit = bool(dom.get("captcha"))
                            page_results["guards.captcha"] = _mk_check(
                                "guards.captcha",
                                "fail" if captcha_hit else "pass",
                                "captcha/human-verification marker detected" if captcha_hit else "no captcha marker",
                                "Resolve verification manually; do not retry automatically." if captcha_hit else None,
                            )
                            quota_hit = bool(dom.get("quota"))
                            page_results["guards.quota"] = _mk_check(
                                "guards.quota",
                                "fail" if quota_hit else "pass",
                                "usage quota limit marker detected" if quota_hit else "no quota limit marker",
                                "Stop using this account today until quota resets." if quota_hit else None,
                            )
                            dialog_hit = bool(dom.get("confirm_dialog"))
                            page_results["guards.dialog"] = _mk_check(
                                "guards.dialog",
                                "warn" if dialog_hit else "pass",
                                "confirmation dialog is open on page (not clicked; ask will refuse to send)"
                                if dialog_hit
                                else "no confirmation dialog",
                                "Handle the confirmation dialog manually in Chrome; never click Always Allow."
                                if dialog_hit
                                else None,
                            )

                            try:
                                fast_res = _probe_dom_fast_readonly(session)
                                if isinstance(fast_res, dict):
                                    page_results["dom.probe"] = _mk_check(
                                        "dom.probe",
                                        "pass",
                                        f"zero-reflow probe returned dict (answers={fast_res.get('answers_count')})",
                                    )
                                else:
                                    page_results["dom.probe"] = _mk_check(
                                        "dom.probe",
                                        "fail",
                                        f"zero-reflow probe returned {type(fast_res).__name__}",
                                    )
                            except Exception as exc:
                                page_results["dom.probe"] = _mk_check(
                                    "dom.probe", "fail", f"zero-reflow probe failed: {exc}"
                                )
        except Exception as exc:
            for cid in page_check_ids:
                if cid not in page_results:
                    page_results[cid] = _mk_check(
                        cid, "fail", f"CDP page session error: {exc}", "Check Chrome tab WebSocket connection."
                    )

    for cid in page_check_ids:
        checks.append(page_results[cid])

    # Non-page checks
    # gateway.audit_log
    if cfg.gateway_audit_log:
        if os.path.isfile(cfg.gateway_audit_log):
            checks.append(_mk_check("gateway.audit_log", "pass", f"exists ({cfg.gateway_audit_log})"))
        else:
            checks.append(
                _mk_check(
                    "gateway.audit_log",
                    "warn",
                    f"configured audit log not found ({cfg.gateway_audit_log})",
                    "Verify gateway.audit_log path or start the telemetry source.",
                )
            )
    else:
        checks.append(_mk_check("gateway.audit_log", "skip", "gateway.audit_log not configured"))

    # gateway.health
    if cfg.gateway_health_url:
        h_resp = gateway_health_fn(cfg.gateway_health_url, timeout=min(timeout, 2.0))
        if h_resp.ok and isinstance(h_resp.payload, dict) and h_resp.payload.get("ok") is not False:
            checks.append(_mk_check("gateway.health", "pass", f"reachable ({cfg.gateway_health_url})"))
        else:
            checks.append(
                _mk_check(
                    "gateway.health",
                    "warn",
                    f"health endpoint unreachable ({cfg.gateway_health_url}): {h_resp.error}",
                    "Start local gateway or set gateway.health_url='' to skip.",
                )
            )
    else:
        checks.append(_mk_check("gateway.health", "skip", "gateway.health_url skipped"))

    # gateway.catalog
    c_resp = gateway_catalog_fn(cfg.gateway_base_url, timeout=min(timeout, 2.0))
    if c_resp.ok and isinstance(c_resp.payload, dict) and isinstance(c_resp.payload.get("tools"), list):
        checks.append(
            _mk_check(
                "gateway.catalog",
                "pass",
                f"/v1/catalog available ({len(c_resp.payload['tools'])} tool(s))",
            )
        )
    else:
        checks.append(
            _mk_check(
                "gateway.catalog",
                "warn",
                f"/v1/catalog unavailable: {c_resp.error}",
                "Start the Block 7a native gateway (default 127.0.0.1:8790) to enable tools/perms/diff.",
            )
        )

    # lock.state
    q_state, q_err = _safe_inspect_queue(cfg.lock_dir)
    if q_err:
        checks.append(
            _mk_check(
                "lock.state",
                "warn",
                f"queue state file unreadable/corrupted: {q_err}",
                "Inspect single_flight_state.json in lock_dir.",
            )
        )
    elif q_state["state"] == "idle":
        checks.append(_mk_check("lock.state", "pass", "queue idle"))
    elif q_state["state"] == "stale":
        checks.append(
            _mk_check(
                "lock.state",
                "warn",
                f"stale lock state (task_id={q_state['task_id']}, pid_alive={q_state['pid_alive']}, recoverable={q_state['recoverable']})",
                "Use ask --resume-task-id or queue --clear after manual inspection."
                if not q_state["recoverable"]
                else "Next ask can automatically recover unsubmitted stale state.",
            )
        )
    else:
        checks.append(
            _mk_check(
                "lock.state",
                "warn",
                f"queue state={q_state['state']} (task_id={q_state['task_id']}, pid_alive={q_state['pid_alive']})",
            )
        )

    # clipboard
    clip_ok, clip_detail = _check_clipboard_backend()
    checks.append(
        _mk_check(
            "clipboard",
            "pass" if clip_ok else "warn",
            clip_detail,
            None if clip_ok else "REPL /copy can fall back to --out PATH.",
        )
    )

    # encoding
    out_enc = (getattr(sys.stdout, "encoding", None) or "").lower().replace("_", "-")
    err_enc = (getattr(sys.stderr, "encoding", None) or "").lower().replace("_", "-")
    enc_ok = ("utf-8" in out_enc or "utf8" in out_enc) and ("utf-8" in err_enc or "utf8" in err_enc)
    checks.append(
        _mk_check(
            "encoding",
            "pass" if enc_ok else "fail",
            f"stdout={out_enc or 'unknown'}, stderr={err_enc or 'unknown'}",
            None if enc_ok else "Set PYTHONUTF8=1 or configure terminal UTF-8 encoding.",
        )
    )

    # protected
    prot_count = len(cfg.protected_conversations)
    if prot_count:
        prot_detail = f"configured {prot_count} protected conversation(s)"
    else:
        prot_detail = "none configured"
    if protected_tabs_open:
        prot_detail += f" (detected open protected tab(s): {protected_tabs_open}; NOT opened or inspected)"
    checks.append(
        _mk_check(
            "protected",
            "pass",
            prot_detail,
            None,
        )
    )

    # Addon CLI Section 4.11 extended checks (additive, strictly read-only)
    addon_gw = read_gateway_addon_snapshot(cfg, timeout=min(timeout, 2.0))

    # 1. quota.readability
    if not doctor_page_inspected:
        checks.append(_mk_check("quota.readability", "skip", "skipped because page DOM was not inspected"))
    else:
        q_obj = build_quota_object(doctor_dom_snapshot, lock_dir=cfg.lock_dir)
        if q_obj["state"] == "numeric":
            checks.append(_mk_check("quota.readability", "pass", f"numeric quota readable ({q_obj['detail']})"))
        elif q_obj["state"] == "limit_reached":
            checks.append(
                _mk_check(
                    "quota.readability",
                    "fail",
                    f"quota limit reached ({q_obj['detail']})",
                    "Wait until Gemini web quota resets before sending new tasks.",
                )
            )
        else:
            checks.append(
                _mk_check(
                    "quota.readability",
                    "warn",
                    q_obj["detail"],
                    "Gemini web does not expose numeric quota on /app; no estimation is performed.",
                )
            )

    # 2. model.badge
    if not doctor_page_inspected:
        checks.append(_mk_check("model.badge", "skip", "skipped because page DOM was not inspected"))
    else:
        assert doctor_dom_snapshot is not None
        if not doctor_dom_snapshot.get("model_button"):
            checks.append(
                _mk_check(
                    "model.badge",
                    "fail",
                    "model selector button missing",
                    "Inspect Gemini model selector DOM and update adapter_gemini.py.",
                )
            )
        else:
            mlabel = parse_model_label(
                doctor_dom_snapshot.get("model_aria"),
                doctor_dom_snapshot.get("model_text"),
            )
            mkey = map_model_label_to_key(mlabel)
            if mkey is not None:
                checks.append(_mk_check("model.badge", "pass", f"model badge readable ({mlabel} -> {mkey})"))
            else:
                checks.append(
                    _mk_check(
                        "model.badge",
                        "warn",
                        f"model badge readable ({mlabel!r}) but no alias mapping matched",
                        "Verify model_tier_aliases in adapter_gemini.py before switching models.",
                    )
                )

    # 3. attach.limits
    if addon_gw["ffprobe_available"]:
        checks.append(
            _mk_check(
                "attach.limits",
                "pass",
                f"max_files={cfg.attach_max_files}, max_file_bytes={cfg.attach_max_file_bytes}, max_video_bytes={cfg.attach_max_video_bytes}, ffprobe=available",
            )
        )
    else:
        checks.append(
            _mk_check(
                "attach.limits",
                "warn",
                f"max_files={cfg.attach_max_files}, max_file_bytes={cfg.attach_max_file_bytes}, max_video_bytes={cfg.attach_max_video_bytes}, ffprobe=missing (video duration precheck skipped)",
                "Install ffprobe in PATH to enable local video duration precheck.",
            )
        )

    # 4. perms.persistence
    if addon_gw["perms_corrupt"]:
        checks.append(
            _mk_check(
                "perms.persistence",
                "fail",
                f"permissions.json corrupt: {addon_gw['perms_corrupt']}",
                "Run `gemini-gateway perms readonly --repair` or fix permissions.json manually.",
            )
        )
    else:
        pinfo = addon_gw["permissions"]
        if pinfo["restart_required"]:
            checks.append(
                _mk_check(
                    "perms.persistence",
                    "warn",
                    f"persisted={pinfo['persisted_mode']} differs from active={pinfo['mode']} (restart required)",
                    "Restart the gateway to apply persisted permission mode.",
                )
            )
        else:
            checks.append(
                _mk_check(
                    "perms.persistence",
                    "pass",
                    f"mode={pinfo['mode']} source={pinfo['source']} path={pinfo['persisted_path']}",
                )
            )

    # 5. entry.state
    if addon_gw["entry_corrupt"]:
        checks.append(
            _mk_check(
                "entry.state",
                "fail",
                f"entry.json corrupt: {addon_gw['entry_corrupt']}",
                "Run `gemini-gateway setup local` or fix entry.json manually.",
            )
        )
    else:
        einfo = addon_gw["entry"]
        if einfo["mode"] == "local":
            checks.append(_mk_check("entry.state", "pass", "mode=local (connector public entry disabled)"))
        elif einfo["actual_active"]:
            checks.append(
                _mk_check(
                    "entry.state",
                    "pass",
                    f"mode={einfo['mode']} public_url={einfo['public_url']} last_probe_ok=True",
                )
            )
        else:
            checks.append(
                _mk_check(
                    "entry.state",
                    "warn",
                    f"mode={einfo['mode']} public_url={einfo['public_url']} last_probe_ok={einfo['last_probe_ok']}",
                    "Run `gemini-gateway setup tailscale` (or `gemini-gateway start`) to verify public probes.",
                )
            )

    # 6. pair.status
    pair_info = addon_gw["pair"]
    if pair_info["paired"]:
        checks.append(
            _mk_check(
                "pair.status",
                "pass",
                f"paired (access={pair_info['active_access_tokens']}, refresh={pair_info['active_refresh_tokens']}, last_ping={pair_info['last_ping_receipt_at']})",
            )
        )
    else:
        checks.append(
            _mk_check(
                "pair.status",
                "warn",
                f"not paired (access={pair_info['active_access_tokens']}, refresh={pair_info['active_refresh_tokens']}, last_ping={pair_info['last_ping_receipt_at']})",
                "Pair via `gemini-gateway pair` after opening the Gemini connector authorization page, then verify with `gemini-gateway pair --check`.",
            )
        )

    # 7. logs.redaction
    red_ok, red_detail = self_check_log_redaction()
    checks.append(
        _mk_check(
            "logs.redaction",
            "pass" if red_ok else "fail",
            red_detail,
            None if red_ok else "Fix log redaction rules before exporting logs.",
        )
    )

    # 8. account.guard
    checks.append(
        _mk_check(
            "account.guard",
            "pass",
            f"guard_retry_ms={cfg.account_guard_retry_ms}, guard_retry_interval_ms={cfg.account_guard_retry_interval_ms}",
        )
    )

    summary = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for item in checks:
        st = item["status"]
        if st in summary:
            summary[st] += 1

    ok = summary["fail"] == 0
    payload: Dict[str, Any] = {
        "schema": "page-cli/doctor/v1",
        "ok": ok,
        "summary": summary,
        "checks": checks,
    }
    return payload, (EXIT_OK if ok else EXIT_ERROR)


# ---------------------------------------------------------------------------
# C13: queue (read-only view)
# ---------------------------------------------------------------------------

def run_queue_view(cfg: ResolvedConfig) -> Tuple[Dict[str, Any], int]:
    """Execute C13 read-only `queue` view without acquiring the OS lock (Spec 2.12)."""
    try:
        payload = inspect_queue_state(cfg.lock_dir)
        return payload, EXIT_OK
    except StateStoreError as exc:
        return (
            {
                "schema": "page-cli/queue/v1",
                "state": "error",
                "classification": exc.classification,
                "reason": exc.reason,
                "error": _human_error(str(exc)),
            },
            EXIT_ERROR,
        )


# ---------------------------------------------------------------------------
# C14: list
# ---------------------------------------------------------------------------

def _canonicalize_conv_url(href: str) -> Optional[Tuple[str, str]]:
    raw = (href or "").strip()
    if not raw:
        return None
    if raw.startswith("/"):
        full = urllib.parse.urljoin("https://gemini.google.com", raw)
    else:
        full = raw
    cid = extract_conversation_id(full)
    if not cid:
        return None
    return cid, f"{ADAPTER['url']}/{cid}"


def run_list(
    cfg: ResolvedConfig,
    *,
    limit: Optional[int] = None,
    target_id: Optional[str] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    page_session_cls: Any = PageSession,
    timeout: float = 10.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute C14 read-only `list` of currently rendered sidebar conversations (Spec 2.5)."""
    eff_limit = cfg.limit_list_limit if limit is None else int(limit)

    def _err(classification: str, reason: str, msg: str) -> Tuple[Dict[str, Any], int]:
        return (
            {
                "schema": "page-cli/list/v1",
                "state": "error",
                "classification": classification,
                "reason": reason,
                "error": _human_error(msg),
            },
            EXIT_ERROR,
        )

    try:
        target = select_target_for_list(
            cfg.cdp_port,
            target_id=target_id,
            protected_ids=cfg.protected_conversations,
            list_targets_fn=list_targets_fn,
        )
    except TargetSelectionError as exc:
        return _err(exc.classification, exc.reason, str(exc))

    ws_url = target.get("webSocketDebuggerUrl")
    if not ws_url:
        return _err("adapter_broken", "adapter_broken", "目标标签页缺少 webSocketDebuggerUrl。")

    try:
        with page_session_cls(ws_url, timeout=timeout) as session:
            session.send("Runtime.enable")
            # Spec 0.3 & 2.5: protected & account gate FIRST; do NOT read sidebar on failure
            gate = _probe_account_gate(
                session,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
            )
            live_url = str(gate.get("url") or target.get("url") or "")
            matched_prot = find_protected_conversation(live_url, protected_ids=cfg.protected_conversations)
            if matched_prot:
                return _err(
                    "protected_conversation",
                    "protected_conversation",
                    f"拒绝使用受保护对话 {matched_prot}。",
                )
            if gate.get("wrong_account") or not gate.get("account_ok"):
                return _err(
                    "account_guard",
                    "account_guard",
                    "账号守卫触发：当前页面未匹配指定专用账号（或命中禁用标记），已停。",
                )

            sidebar = _probe_sidebar_readonly(session)
    except (CDPError, OSError) as exc:
        return _err("adapter_broken", "adapter_broken", f"页面适配器失效：读取侧栏失败 ({exc})。")

    if not sidebar.get("container_found"):
        return _err(
            "adapter_broken",
            "adapter_broken",
            f"页面适配器失效：侧栏对话列表选择器缺失 ({ADAPTER['sidebar_list']})。",
        )

    current_cid = extract_conversation_id(live_url)
    seen: set[str] = set()
    parsed_items: List[Dict[str, Any]] = []
    for raw in sidebar.get("items") or []:
        if not isinstance(raw, dict):
            continue
        parsed = _canonicalize_conv_url(str(raw.get("href") or ""))
        if parsed is None:
            continue
        cid, canonical_url = parsed
        if cid in seen:
            continue
        seen.add(cid)
        active = bool(raw.get("active")) or (current_cid is not None and cid == current_cid)
        parsed_items.append(
            {
                "conversation_id": cid,
                "title": str(raw.get("title") or "").strip(),
                "url": canonical_url,
                "active": active,
                "kind": "unknown",
                "protected": False,
            }
        )

    kept, excluded_protected = filter_list_conversations(
        parsed_items,
        protected_ids=cfg.protected_conversations,
    )
    truncated = len(kept) > eff_limit
    visible = kept[:eff_limit]

    return (
        {
            "schema": "page-cli/list/v1",
            "state": "ok",
            "target_id": target.get("id"),
            "conversations": visible,
            "visible_only": True,
            "truncated": truncated,
            "excluded_protected": excluded_protected,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# C15: tools
# ---------------------------------------------------------------------------

def run_tools(
    cfg: ResolvedConfig,
    *,
    name: Optional[str] = None,
    gateway_catalog_fn: Callable[..., GatewayHTTPResponse] = fetch_catalog,
    timeout: float = 3.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute C15 read-only `tools` catalog lookup against local gateway `/v1/catalog` (Spec 2.8)."""
    resp = gateway_catalog_fn(cfg.gateway_base_url, timeout=timeout)
    if not resp.ok or not isinstance(resp.payload, dict) or not isinstance(resp.payload.get("tools"), list):
        if resp.status_code == 404:
            err_msg = _human_error("当前网关未提供工具目录端点（/v1/catalog 返回 404；GemBridge 脚手架不支持）。")
            gw_kind = "gembridge"
        elif resp.network_error:
            err_msg = _human_error(f"网关不可达，无法取得工具清单 ({resp.error})。")
            gw_kind = "unknown"
        else:
            err_msg = _human_error(f"网关目录端点不可用 ({resp.error})。")
            gw_kind = "unknown"
        return (
            {
                "schema": "page-cli/tools/v1",
                "state": "unavailable",
                "gateway": {"kind": gw_kind, "health": "unavailable"},
                "connector": {"last_sync_at": None, "permission_source": "gateway"},
                "tools": [],
                "error": err_msg,
            },
            EXIT_ERROR,
        )

    body = resp.payload
    raw_gw = body.get("gateway") if isinstance(body.get("gateway"), dict) else {}
    raw_conn = body.get("connector") if isinstance(body.get("connector"), dict) else {}
    tools_list = [
        _normalize_tool_entry(item, include_catalog_fields=True)
        for item in body.get("tools", [])
        if isinstance(item, dict) and item.get("name")
    ]
    if name:
        tools_list = [t for t in tools_list if t["name"] == name]

    return (
        {
            "schema": "page-cli/tools/v1",
            "state": "ok",
            "gateway": {
                "kind": str(raw_gw.get("kind") or "native"),
                "health": str(raw_gw.get("health") or "available"),
            },
            "connector": {
                "last_sync_at": raw_conn.get("last_sync_at"),
                "permission_source": str(raw_conn.get("permission_source") or "gateway"),
            },
            "tools": tools_list,
            "error": None,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# C16: perms
# ---------------------------------------------------------------------------

def run_perms(
    cfg: ResolvedConfig,
    *,
    gateway_perms_fn: Callable[..., GatewayHTTPResponse] = fetch_perms,
    timeout: float = 3.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute C16 read-only `perms` view (Spec 2.9). Always exits 0 for ok or partial."""
    local_redlines = {
        "always_allow_offered": False,
        "auto_retry_allowed": False,
        "protected_conversations_count": len(cfg.protected_conversations),
        "account_configured": bool(cfg.expected_account),
        "forbidden_account_markers_count": len(cfg.forbidden_account_markers),
    }

    resp = gateway_perms_fn(cfg.gateway_base_url, timeout=timeout)
    if not resp.ok or not isinstance(resp.payload, dict):
        err_msg = _human_error(f"网关不可用，仅展示本地红线 ({resp.error})。")
        return (
            {
                "schema": "page-cli/perms/v1",
                "state": "partial",
                "policy": {
                    "mode": "unknown",
                    "source": "local",
                    "write_pause": None,
                    **local_redlines,
                },
                "connector": {"available": False, "ask_every_time": True, "last_sync_at": None},
                "tools": [],
                "gateway": {"available": False, "kind": "unknown"},
                "error": err_msg,
            },
            EXIT_OK,
        )

    body = resp.payload
    raw_gw = body.get("gateway") if isinstance(body.get("gateway"), dict) else {}
    raw_pol = body.get("policy") if isinstance(body.get("policy"), dict) else {}
    raw_conn = body.get("connector") if isinstance(body.get("connector"), dict) else {}
    tools_list = [
        _normalize_tool_entry(item, include_catalog_fields=False)
        for item in (body.get("tools") or [])
        if isinstance(item, dict) and item.get("name")
    ]

    return (
        {
            "schema": "page-cli/perms/v1",
            "state": "ok",
            "policy": {
                "mode": str(raw_pol.get("mode") or "read_only"),
                "source": str(raw_pol.get("source") or "gateway"),
                "write_pause": bool(raw_pol.get("write_pause", False)),
                # Immutable local redlines ALWAYS enforced regardless of gateway payload
                **local_redlines,
            },
            "connector": {
                "available": bool(raw_conn.get("available", True)),
                "ask_every_time": True,
                "last_sync_at": raw_conn.get("last_sync_at"),
            },
            "tools": tools_list,
            "gateway": {
                "available": bool(raw_gw.get("available", True)),
                "kind": str(raw_gw.get("kind") or "native"),
            },
            "error": None,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# C17: diff
# ---------------------------------------------------------------------------

def _truncate_utf8(text: str, max_bytes: int) -> Tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    cut = raw[:max_bytes].decode("utf-8", errors="ignore")
    return cut, True


def run_diff(
    cfg: ResolvedConfig,
    *,
    task_id: Optional[str] = None,
    path: Optional[str] = None,
    stat: bool = False,
    max_bytes: Optional[int] = None,
    cursor: Optional[str] = None,
    gateway_diff_fn: Callable[..., GatewayHTTPResponse] = fetch_task_diff,
    timeout: float = 5.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute C17 read-only `diff` via local gateway `/v1/tasks/{task_id}/diff` (Spec 2.10).

    NEVER reads local workspace files and NEVER runs git.
    """
    eff_max_bytes = cfg.limit_diff_bytes if max_bytes is None else int(max_bytes)

    eff_task_id = (task_id or "").strip() or None
    if eff_task_id is None:
        rec = read_last_task(cfg.lock_dir)
        if isinstance(rec, dict) and rec.get("profile") == cfg.profile and rec.get("task_id"):
            eff_task_id = str(rec["task_id"])
        else:
            return (
                {
                    "schema": "page-cli/diff/v1",
                    "state": "no_task",
                    "task_id": None,
                    "base_snapshot": None,
                    "files": [],
                    "diff": None,
                    "truncated": False,
                    "next_cursor": None,
                    "classification": "no_task",
                    "reason": "no_task",
                    "error": _human_error("没有可比对的任务记录（last_task.json 缺失或 profile 不匹配）。"),
                },
                EXIT_ERROR,
            )

    resp = gateway_diff_fn(
        eff_task_id,
        base_url=cfg.gateway_base_url,
        path=path,
        stat=stat,
        max_bytes=eff_max_bytes,
        cursor=cursor,
        timeout=timeout,
    )

    if not resp.ok or not isinstance(resp.payload, dict):
        body = resp.payload if isinstance(resp.payload, dict) else {}
        gw_reason = body.get("reason") if isinstance(body.get("reason"), str) else None
        gw_error = body.get("error") if isinstance(body.get("error"), str) else resp.error

        if resp.status_code == 501 or gw_reason == "capability_unavailable":
            return (
                {
                    "schema": "page-cli/diff/v1",
                    "state": "unavailable",
                    "task_id": eff_task_id,
                    "base_snapshot": None,
                    "files": [],
                    "diff": None,
                    "truncated": False,
                    "next_cursor": None,
                    "classification": "capability_unavailable",
                    "reason": "capability_unavailable",
                    "error": _human_error(f"当前网关未提供 snapshot_diff：{gw_error or 'capability_unavailable'}"),
                },
                EXIT_ERROR,
            )
        if resp.status_code == 404:
            if gw_reason == "no_snapshot":
                return (
                    {
                        "schema": "page-cli/diff/v1",
                        "state": "error",
                        "task_id": eff_task_id,
                        "base_snapshot": None,
                        "files": [],
                        "diff": None,
                        "truncated": False,
                        "next_cursor": None,
                        "classification": "no_snapshot",
                        "reason": "no_snapshot",
                        "error": _human_error(gw_error or "任务快照不存在。"),
                    },
                    EXIT_ERROR,
                )
            return (
                {
                    "schema": "page-cli/diff/v1",
                    "state": "unavailable",
                    "task_id": eff_task_id,
                    "base_snapshot": None,
                    "files": [],
                    "diff": None,
                    "truncated": False,
                    "next_cursor": None,
                    "classification": "capability_unavailable",
                    "reason": "capability_unavailable",
                    "error": _human_error("当前网关未提供 diff 端点（404）。"),
                },
                EXIT_ERROR,
            )
        if resp.status_code == 403:
            reason_code = gw_reason or "protected_path"
            return (
                {
                    "schema": "page-cli/diff/v1",
                    "state": "error",
                    "task_id": eff_task_id,
                    "base_snapshot": None,
                    "files": [],
                    "diff": None,
                    "truncated": False,
                    "next_cursor": None,
                    "classification": reason_code,
                    "reason": reason_code,
                    "error": _human_error(gw_error or "网关拒绝访问受保护或越界路径。"),
                },
                EXIT_ERROR,
            )
        reason_code = gw_reason or ("gateway_unavailable" if resp.network_error else "internal")
        state_val = "unavailable" if reason_code == "gateway_unavailable" else "error"
        return (
            {
                "schema": "page-cli/diff/v1",
                "state": state_val,
                "task_id": eff_task_id,
                "base_snapshot": None,
                "files": [],
                "diff": None,
                "truncated": False,
                "next_cursor": None,
                "classification": reason_code,
                "reason": reason_code,
                "error": _human_error(f"网关不可达，无法取得差异 ({gw_error})。"),
            },
            EXIT_ERROR,
        )

    body = resp.payload
    raw_files = body.get("files") if isinstance(body.get("files"), list) else []
    files: List[Dict[str, Any]] = []
    for item in raw_files:
        if not isinstance(item, dict):
            continue
        st = str(item.get("status") or "unknown")
        if st not in VALID_DIFF_FILE_STATUSES:
            st = "unknown"
        files.append(
            {
                "path": str(item.get("path") or ""),
                "status": st,
                "additions": int(item.get("additions") or 0),
                "deletions": int(item.get("deletions") or 0),
                "binary": bool(item.get("binary", False)),
            }
        )

    diff_text = body.get("diff")
    truncated = bool(body.get("truncated", False))
    next_cursor = body.get("next_cursor")
    if stat:
        diff_text = None
    elif isinstance(diff_text, str):
        diff_text, client_cut = _truncate_utf8(diff_text, eff_max_bytes)
        if client_cut:
            truncated = True

    return (
        {
            "schema": "page-cli/diff/v1",
            "state": "ok",
            "task_id": str(body.get("task_id") or eff_task_id),
            "base_snapshot": body.get("base_snapshot"),
            "files": files,
            "diff": diff_text,
            "truncated": truncated,
            "next_cursor": next_cursor,
            "error": None,
        },
        EXIT_OK,
    )
