"""Addon CLI read-only operations for page-cli (Spec Sections 4.2-4.6, 4.11, 9).

Provides:
- Section 9 account guard waiting retry (`probe_account_gate_with_retry`)
- Section 4.2 read-only `model` / `model keep` (`run_model_readonly`, `map_model_label_to_key`)
- Section 4.3 honest 3-tier `quota` (`run_quota`, `build_quota_object`)
- Section 4.5 `sessions` (`run_sessions`)
- Section 4.6 `logs` (`run_logs`, `sanitize_log_record`, `self_check_log_redaction`)
- Read-only gateway state snapshot helpers for `status` & `doctor` extensions
  (NEVER modifies gateway files, NEVER prints tokens/codes/emails/content).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

from cli_anything.chrome.utils.cdp import CDPError, PageSession, list_targets

from .adapter_gemini import ADAPTER, build_adapter
from .config import ResolvedConfig, resolve_app_base_dir
from .gateway_client import GatewayHTTPResponse, fetch_perms
from .state_store import operator_audit_path, read_last_task, rfc3339_now
from .target_selector import (
    TargetSelectionError,
    extract_conversation_id,
    filter_list_conversations,
    find_protected_conversation,
    is_gemini_url,
    select_target_for_list,
)

EXIT_OK = 0
EXIT_ERROR = 3

MODEL_TIER_KEYS = ("neon", "hydrogen", "carbon")

_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "pairing_code",
    "code_verifier",
    "auth_code",
    "api_key",
    "apikey",
    "cookie",
    "private_key",
)

_NON_SECRET_KEY_ALLOWLIST = frozenset(
    {
        "token_id",
        "token_type",
        "token_type_hint",
        "token_fingerprint",
        "refresh_token_id",
        "master_token_created",
        "master_token_fingerprint",
        "active_access_tokens",
        "active_refresh_tokens",
        "revoked_access_tokens",
        "revoked_refresh_tokens",
        "code_challenge_method",
        "revoked_kind",
        "token_count",
    }
)

_CONTENT_KEY_NAMES = frozenset(
    {
        "prompt",
        "answer",
        "content",
        "body",
        "diff",
        "file_content",
        "text",
        "markdown_text",
    }
)

_BEARER_VALUE_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{16,}=*")
_RAW_GW_TOKEN_RE = re.compile(r"\bgw_(?:at|rt|ac|sec)_[A-Za-z0-9\-_]{12,}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PAIRING_CODE_VALUE_RE = re.compile(
    r"\b(?=[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}\b)"
    r"(?!XXXX-XXXX\b)[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}\b"
)
_MODEL_QUOTED_RE = re.compile(r"[“\"]([^”\"]+)[”\"]")


def _human_error(msg: str) -> str:
    text = (msg or "").strip()
    if text.startswith("page-cli: "):
        return text
    return f"page-cli: {text}"


def _jsstr(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def parse_model_label(aria_label: Optional[str], button_text: Optional[str] = None) -> Optional[str]:
    if isinstance(aria_label, str) and aria_label.strip():
        m = _MODEL_QUOTED_RE.search(aria_label)
        if m and m.group(1).strip():
            return m.group(1).strip()
    if isinstance(button_text, str) and button_text.strip():
        return button_text.strip()
    return None


def map_model_label_to_key(label: Optional[str]) -> Optional[str]:
    """Map raw page model badge text to stable alias (neon/hydrogen/carbon) or None."""
    if not label or not isinstance(label, str):
        return None
    low = label.strip().lower()
    if not low:
        return None
    aliases = ADAPTER.get("model_tier_aliases") or {}
    for key in MODEL_TIER_KEYS:
        candidates = aliases.get(key) or (key,)
        for cand in candidates:
            if low == str(cand).lower() or str(cand).lower() in low:
                return key
    return None


# ---------------------------------------------------------------------------
# Section 9: Account Guard Waiting Retry
# ---------------------------------------------------------------------------

def probe_account_gate_once(
    session: PageSession,
    *,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
) -> Dict[str, Any]:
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
        has_prompt: hasPrompt,
        has_account_badge: hasAccountBadge,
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


def probe_account_gate_with_retry(
    session: PageSession,
    *,
    expected_account: Optional[str] = None,
    forbidden_markers: Tuple[str, ...] = (),
    max_wait_ms: int = 6000,
    interval_ms: int = 500,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    probe_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], Optional[str]]:
    """Run read-only account gate with Section 9 bounded waiting retry.

    Returns (last_gate_dict, failure_reason_or_None).
    - wrong_account=True -> immediate failure ('account_guard'), 0 retries.
    - account_ok=False & wrong_account=False -> retries up to max_wait_ms.
      If exhausted while page still loading/no prompt -> 'account_guard_not_ready'.
      Else -> 'account_guard'.
    """
    eff_max_ms = max(0, min(int(max_wait_ms), 30000))
    eff_iv_ms = max(100, min(int(interval_ms), 2000))
    do_probe = probe_fn or probe_account_gate_once

    t0 = monotonic_fn()
    attempt = 0
    while True:
        attempt += 1
        gate = do_probe(
            session,
            expected_account=expected_account,
            forbidden_markers=forbidden_markers,
        )
        if gate.get("wrong_account"):
            return gate, "account_guard"
        if gate.get("account_ok"):
            return gate, None

        elapsed_ms = int((monotonic_fn() - t0) * 1000.0)
        if elapsed_ms >= eff_max_ms or eff_max_ms == 0:
            not_ready = (
                str(gate.get("ready") or "") != "complete"
                or not bool(gate.get("has_prompt", True))
            )
            return gate, ("account_guard_not_ready" if not_ready else "account_guard")

        if progress_cb is not None:
            reason_hint = (
                "page_not_ready"
                if str(gate.get("ready") or "") != "complete" or not gate.get("has_prompt")
                else "account_marker_pending"
            )
            progress_cb(attempt, elapsed_ms, reason_hint)

        remaining_ms = eff_max_ms - elapsed_ms
        sleep_fn(min(eff_iv_ms, remaining_ms) / 1000.0)


# ---------------------------------------------------------------------------
# Section 4.3: Quota (honest 3-tier, zero estimation)
# ---------------------------------------------------------------------------

def _find_last_limit_event_at(lock_dir: str) -> Optional[str]:
    """Read local operator_audit.jsonl (read-only) for the most recent quota/limit event timestamp."""
    path = operator_audit_path(lock_dir)
    if not os.path.isfile(path):
        return None
    last_ts: Optional[str] = None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                action = str(rec.get("action") or "").lower()
                reason = str(rec.get("reason") or "").lower()
                if "quota" in action or "quota" in reason or "limit" in reason:
                    ts = rec.get("ts")
                    if isinstance(ts, str) and ts.strip():
                        last_ts = ts.strip()
    except OSError:
        return None
    return last_ts


def build_quota_object(
    dom: Optional[Mapping[str, Any]],
    *,
    lock_dir: str,
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build Spec 4.3 `quota` object strictly from observed page DOM (NEVER estimates)."""
    obs = observed_at or rfc3339_now()
    if not isinstance(dom, Mapping):
        return {
            "state": "unknown",
            "source": "none",
            "unit": "unknown",
            "remaining": None,
            "used": None,
            "limit": None,
            "reset_at": None,
            "last_limit_event_at": _find_last_limit_event_at(lock_dir),
            "observed_at": obs,
            "detail": "额度未知（网页版未提供）",
        }

    # Tier 1: Explicit numeric quota only if page DOM explicitly exposed real numbers
    raw_num = dom.get("quota_numeric")
    if isinstance(raw_num, Mapping) and any(
        isinstance(raw_num.get(k), (int, float)) and not isinstance(raw_num.get(k), bool)
        for k in ("remaining", "used", "limit")
    ):
        src = str(raw_num.get("source") or "page_banner")
        if src not in ("page_banner", "model_menu", "account_page", "none"):
            src = "page_banner"
        unit = str(raw_num.get("unit") or "unknown").strip() or "unknown"
        return {
            "state": "numeric",
            "source": src,
            "unit": unit,
            "remaining": raw_num.get("remaining"),
            "used": raw_num.get("used"),
            "limit": raw_num.get("limit"),
            "reset_at": raw_num.get("reset_at"),
            "last_limit_event_at": _find_last_limit_event_at(lock_dir),
            "observed_at": obs,
            "detail": str(raw_num.get("detail") or f"来源 {src}"),
        }

    # Tier 2: Limit banner / quota markers hit
    if bool(dom.get("quota")):
        hist_ts = _find_last_limit_event_at(lock_dir)
        return {
            "state": "limit_reached",
            "source": "page_banner",
            "unit": "unknown",
            "remaining": None,
            "used": None,
            "limit": None,
            "reset_at": None,
            "last_limit_event_at": hist_ts or obs,
            "observed_at": obs,
            "detail": "已触发限额" if hist_ts else "本次检测到限额提示",
        }

    # Tier 3: Honest unknown (no numbers, never 0, never request-count estimation)
    return {
        "state": "unknown",
        "source": "none",
        "unit": "unknown",
        "remaining": None,
        "used": None,
        "limit": None,
        "reset_at": None,
        "last_limit_event_at": _find_last_limit_event_at(lock_dir),
        "observed_at": obs,
        "detail": "额度未知（网页版未提供）",
    }


_QUOTA_UNIT_MAP = {
    "request": "requests",
    "requests": "requests",
    "prompt": "requests",
    "prompts": "requests",
    "message": "requests",
    "messages": "requests",
    "query": "requests",
    "queries": "requests",
    "次": "requests",
    "条": "requests",
    "token": "tokens",
    "tokens": "tokens",
}

_QUOTA_PAIR_RE = re.compile(
    r"(?<![\d/.-])(?P<a>\d{1,9})\s*(?:/|of)\s*(?P<b>\d{1,9})(?![\d/.-])(?:\s*(?P<unit>requests?|prompts?|messages?|queries|tokens?|次|条))?",
    re.IGNORECASE,
)
_QUOTA_KEYWORDS_RE = re.compile(
    r"(?:剩余|已用|额度|配额|\b(?:left|remaining|limit|quota)\b)",
    re.IGNORECASE,
)
_QUOTA_DATE_PREFIX_RE = re.compile(
    r"(?:expires?|resets?|until|before|updated|on|更新于|到期|重置于|截止)\s*[:：]?\s*$",
    re.IGNORECASE,
)
_QUOTA_REMAINING_EN_RE = re.compile(
    r"(?<![\d/.-])(?P<rem>\d{1,9})(?![\d/.-])\s*(?P<unit>requests?|prompts?|messages?|queries|tokens?)?\s*(?:left|remaining)\b",
    re.IGNORECASE,
)
_QUOTA_REMAINING_ZH_RE = re.compile(
    r"剩余\s*(?P<rem>\d{1,9})(?:\s*/\s*(?P<lim>\d{1,9}))?(?![\d/.-])\s*(?P<unit>次|条|requests?|prompts?|tokens?)?",
    re.IGNORECASE,
)
_QUOTA_USED_ZH_RE = re.compile(
    r"已用\s*(?P<used>\d{1,9})(?:\s*/\s*(?P<lim>\d{1,9}))?(?![\d/.-])\s*(?P<unit>次|条|requests?|prompts?|tokens?)?",
    re.IGNORECASE,
)


def _normalize_quota_unit(raw_unit: Optional[str]) -> str:
    if not raw_unit or not isinstance(raw_unit, str):
        return "unknown"
    return _QUOTA_UNIT_MAP.get(raw_unit.strip().lower(), "unknown")


def parse_quota_numeric_candidates(
    candidates: Sequence[Mapping[str, Any]],
    *,
    page_url: str = "",
) -> Optional[Dict[str, Any]]:
    """Parse explicit numeric quota from read-only DOM banner/menu/account candidates (S10).

    Never estimates; returns None unless DOM explicitly contains parseable quota numbers.
    """
    url_low = (page_url or "").lower()
    is_account_page = ("myaccount.google.com" in url_low) or ("/account" in url_low) or ("/settings" in url_low)

    for item in candidates:
        if not isinstance(item, Mapping):
            continue
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        raw_src = str(item.get("source") or "page_banner")
        if is_account_page:
            src = "account_page"
        elif raw_src in ("page_banner", "model_menu", "account_page"):
            src = raw_src
        else:
            src = "page_banner"

        low = text.lower()
        m_zh_rem = _QUOTA_REMAINING_ZH_RE.search(text)
        if m_zh_rem:
            rem = int(m_zh_rem.group("rem"))
            lim = int(m_zh_rem.group("lim")) if m_zh_rem.group("lim") else None
            used = (lim - rem) if (lim is not None and lim >= rem) else None
            unit = _normalize_quota_unit(m_zh_rem.group("unit"))
            return {
                "source": src,
                "unit": unit,
                "remaining": rem,
                "used": used,
                "limit": lim,
                "reset_at": None,
                "detail": text[:120],
            }

        m_zh_used = _QUOTA_USED_ZH_RE.search(text)
        if m_zh_used:
            used = int(m_zh_used.group("used"))
            lim = int(m_zh_used.group("lim")) if m_zh_used.group("lim") else None
            rem = (lim - used) if (lim is not None and lim >= used) else None
            unit = _normalize_quota_unit(m_zh_used.group("unit"))
            return {
                "source": src,
                "unit": unit,
                "remaining": rem,
                "used": used,
                "limit": lim,
                "reset_at": None,
                "detail": text[:120],
            }

        has_quota_kw = bool(_QUOTA_KEYWORDS_RE.search(text))
        for m_pair in _QUOTA_PAIR_RE.finditer(text):
            a = int(m_pair.group("a"))
            b = int(m_pair.group("b"))
            if b <= 0 or a > b:
                continue
            unit = _normalize_quota_unit(m_pair.group("unit"))
            has_unit = unit != "unknown"
            # R2: Never treat bare dates/fractions (e.g. "12/25", "Expires 12/25/2025", "更新于 3/4", "1/2")
            # as numeric quota unless accompanied by an explicit unit token or quota keyword.
            if not has_unit and not has_quota_kw:
                continue
            if not has_unit and _QUOTA_DATE_PREFIX_RE.search(text[: m_pair.start()]):
                continue
            is_rem = any(k in low for k in ("remaining", "left", "剩余"))
            if is_rem:
                rem, used = a, b - a
            else:
                used, rem = a, b - a
            return {
                "source": src,
                "unit": unit,
                "remaining": rem,
                "used": used,
                "limit": b,
                "reset_at": None,
                "detail": text[:120],
            }

        m_en_rem = _QUOTA_REMAINING_EN_RE.search(text)
        if m_en_rem:
            rem = int(m_en_rem.group("rem"))
            unit = _normalize_quota_unit(m_en_rem.group("unit"))
            return {
                "source": src,
                "unit": unit,
                "remaining": rem,
                "used": None,
                "limit": None,
                "reset_at": None,
                "detail": text[:120],
            }

    return None


def _probe_quota_readonly(session: PageSession) -> Dict[str, Any]:
    """Read-only DOM probe for quota markers and explicit numeric quota banners (no click/scroll/nav, S10)."""
    expr = (
        """(() => {
      const a = %s;
      const txt = document.body?.textContent || '';
      const lower = txt.toLowerCase();
      const candSelectors = [
        "[role='alert']",
        "[role='status']",
        "[data-test-id*='quota']",
        "[data-test-id*='limit']",
        "[aria-label*='quota' i]",
        "[aria-label*='limit' i]",
        "[aria-label*='额度']",
        "[aria-label*='次数']",
        ".cdk-overlay-container [role='menuitemradio']",
        ".cdk-overlay-container [role='menu']"
      ];
      const seen = new Set();
      const quota_candidates = [];
      for (const sel of candSelectors) {
        let nodes = [];
        try { nodes = Array.from(document.querySelectorAll(sel)); } catch (e) { nodes = []; }
        for (const el of nodes) {
          if (el.closest && el.closest("model-response, user-query, [contenteditable='true']")) continue;
          const t = ((el.getAttribute && el.getAttribute('aria-label')) || el.textContent || '').trim();
          if (!t || t.length > 240 || seen.has(t)) continue;
          seen.add(t);
          const inMenu = !!(el.closest && el.closest('.cdk-overlay-container, [role="menu"]'));
          quota_candidates.push({ text: t, source: inMenu ? 'model_menu' : 'page_banner' });
          if (quota_candidates.length >= 20) break;
        }
        if (quota_candidates.length >= 20) break;
      }
      return {
        url: location.href,
        quota: a.quota_markers.some(x => lower.includes(x.toLowerCase())),
        quota_numeric: null,
        quota_candidates
      };
    })()"""
        % _jsstr(ADAPTER)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("quota probe returned non-dict")
    if res.get("quota_numeric") is None and isinstance(res.get("quota_candidates"), list):
        parsed = parse_quota_numeric_candidates(
            res["quota_candidates"],
            page_url=str(res.get("url") or ""),
        )
        if parsed is not None:
            res = dict(res)
            res["quota_numeric"] = parsed
    return res


def run_quota(
    cfg: ResolvedConfig,
    *,
    target_id: Optional[str] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    page_session_cls: Any = PageSession,
    timeout: float = 5.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute read-only `page-cli quota` (Spec 4.3)."""
    obs = rfc3339_now()

    def _err(classification: str, reason: str, msg: str, url: Optional[str] = None, tid: Optional[str] = None) -> Tuple[Dict[str, Any], int]:
        return (
            {
                "schema": "page-cli/quota/v1",
                "state": "error",
                "classification": classification,
                "reason": reason,
                "quota": None,
                "target_id": tid,
                "url": url,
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
    tid = target.get("id")
    if not ws_url:
        return _err("adapter_broken", "adapter_broken", "目标标签页缺少 webSocketDebuggerUrl。", tid=tid)

    try:
        with page_session_cls(ws_url, timeout=timeout) as session:
            session.send("Runtime.enable")
            gate, guard_fail = probe_account_gate_with_retry(
                session,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
                max_wait_ms=min(cfg.account_guard_retry_ms, 2000),
                interval_ms=cfg.account_guard_retry_interval_ms,
            )
            live_url = str(gate.get("url") or target.get("url") or "")
            matched_prot = find_protected_conversation(live_url, protected_ids=cfg.protected_conversations)
            if matched_prot:
                return _err("protected_conversation", "protected_conversation", f"拒绝使用受保护对话 {matched_prot}。", url=live_url, tid=tid)
            if guard_fail is not None:
                msg = (
                    "页面尚未加载完成，已停；未发送。"
                    if guard_fail == "account_guard_not_ready"
                    else "账号守卫触发：当前页面未匹配指定专用账号（或命中禁用标记），已停。"
                )
                return _err("account_guard", guard_fail, msg, url=live_url, tid=tid)
            dom = _probe_quota_readonly(session)
    except (CDPError, OSError) as exc:
        return _err("adapter_broken", "adapter_broken", f"页面适配器失效：读取额度失败 ({exc})。", tid=tid)

    quota_obj = build_quota_object(dom, lock_dir=cfg.lock_dir, observed_at=obs)
    return (
        {
            "schema": "page-cli/quota/v1",
            "state": "ok",
            "quota": quota_obj,
            "target_id": tid,
            "url": str(dom.get("url") or live_url),
            "error": None,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# Section 4.2: Read-only `page-cli model [keep]`
# ---------------------------------------------------------------------------

def _probe_model_badge_readonly(session: PageSession) -> Dict[str, Any]:
    expr = (
        """(() => {
      const a = %s;
      const btn = document.querySelector(a.model_button);
      const openItems = Array.from(document.querySelectorAll(a.model_menu_item || '')).map(el => ({
        text: (el.textContent || '').trim(),
        aria_label: el.getAttribute('aria-label') || '',
        disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true'
      }));
      return {
        url: location.href,
        found: !!btn,
        aria_label: btn ? (btn.getAttribute('aria-label') || '') : null,
        text: btn ? (btn.textContent || '').trim() : null,
        disabled: btn ? (!!btn.disabled || btn.getAttribute('aria-disabled') === 'true') : false,
        menu_items: openItems
      };
    })()"""
        % _jsstr(ADAPTER)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("model badge probe returned non-dict")
    return res


def run_model_readonly(
    cfg: ResolvedConfig,
    *,
    requested: Optional[str] = None,
    target_id: Optional[str] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    page_session_cls: Any = PageSession,
    timeout: float = 5.0,
) -> Tuple[Dict[str, Any], int]:
    """Read-only `page-cli model` / `page-cli model keep` (no click, no lock, no nav)."""
    read_at = rfc3339_now()

    def _err(classification: str, reason: str, msg: str, url: Optional[str] = None, tid: Optional[str] = None) -> Tuple[Dict[str, Any], int]:
        return (
            {
                "schema": "page-cli/model/v1",
                "state": "error",
                "classification": classification,
                "reason": reason,
                "requested": requested,
                "current_key": None,
                "current_label": None,
                "tiers": [],
                "verified": False,
                "target_id": tid,
                "url": url,
                "read_at": read_at,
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
    tid = target.get("id")
    if not ws_url:
        return _err("adapter_broken", "adapter_broken", "目标标签页缺少 webSocketDebuggerUrl。", tid=tid)

    try:
        with page_session_cls(ws_url, timeout=timeout) as session:
            session.send("Runtime.enable")
            gate, guard_fail = probe_account_gate_with_retry(
                session,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
                max_wait_ms=min(cfg.account_guard_retry_ms, 2000),
                interval_ms=cfg.account_guard_retry_interval_ms,
            )
            live_url = str(gate.get("url") or target.get("url") or "")
            matched_prot = find_protected_conversation(live_url, protected_ids=cfg.protected_conversations)
            if matched_prot:
                return _err("protected_conversation", "protected_conversation", f"拒绝使用受保护对话 {matched_prot}。", url=live_url, tid=tid)
            if guard_fail is not None:
                return _err("account_guard", guard_fail, "账号守卫触发，已停。", url=live_url, tid=tid)
            badge = _probe_model_badge_readonly(session)
    except (CDPError, OSError) as exc:
        return _err("adapter_broken", "adapter_broken", f"页面适配器失效：读取模型徽标失败 ({exc})。", tid=tid)

    url_now = str(badge.get("url") or live_url)
    if not badge.get("found"):
        return _err("adapter_broken", "model_selector_missing", "页面适配器失效：模型选择器按钮缺失。", url=url_now, tid=tid)

    raw_label = parse_model_label(badge.get("aria_label"), badge.get("text"))
    cur_key = map_model_label_to_key(raw_label)
    # S11: `verified` is True ONLY when alias mapping succeeded (current_key is not None).
    # `tiers[].available` is tri-state: True/False when observed in DOM (open menu or active badge),
    # None when unobserved without clicking (strictly read-only).
    menu_availability: Dict[str, Optional[bool]] = {}
    for item in (badge.get("menu_items") or []):
        if not isinstance(item, Mapping):
            continue
        item_label = parse_model_label(item.get("aria_label"), item.get("text"))
        item_key = map_model_label_to_key(item_label)
        if item_key is not None:
            menu_availability[item_key] = not bool(item.get("disabled"))

    tiers = []
    for k in MODEL_TIER_KEYS:
        if k in menu_availability:
            avail: Optional[bool] = menu_availability[k]
        elif k == cur_key:
            avail = not bool(badge.get("disabled"))
        else:
            avail = None
        tiers.append(
            {
                "key": k,
                "label": (ADAPTER["model_tier_aliases"][k][0] if k in ADAPTER.get("model_tier_aliases", {}) else k),
                "available": avail,
            }
        )
    verified = cur_key is not None
    return (
        {
            "schema": "page-cli/model/v1",
            "state": "ok",
            "requested": requested,
            "current_key": cur_key,
            "current_label": raw_label,
            "tiers": tiers,
            "verified": verified,
            "verification_reason": None if verified else "model_alias_unmapped",
            "target_id": tid,
            "url": url_now,
            "read_at": read_at,
            "error": None,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# Section 4.5: `page-cli sessions` (shared sidebar read-only logic)
# ---------------------------------------------------------------------------

def _probe_sidebar_with_time(session: PageSession) -> Dict[str, Any]:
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
        const timeEl = node.querySelector('time[datetime], [datetime]');
        const updatedAt = timeEl ? (timeEl.getAttribute('datetime') || (timeEl.textContent || '').trim() || null) : null;
        items.push({href, title, active: isActive, updated_at: updatedAt});
      }
      return {container_found: true, items};
    })()"""
        % _jsstr(ADAPTER)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("sidebar probe returned non-dict")
    return res


def _canonicalize_conv_url(href: str) -> Optional[Tuple[str, str]]:
    raw = (href or "").strip()
    if not raw:
        return None
    full = urllib.parse.urljoin("https://gemini.google.com", raw) if raw.startswith("/") else raw
    cid = extract_conversation_id(full)
    if not cid:
        return None
    return cid, f"{ADAPTER['url']}/{cid}"


def run_sessions(
    cfg: ResolvedConfig,
    *,
    limit: Optional[int] = None,
    target_id: Optional[str] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    page_session_cls: Any = PageSession,
    timeout: float = 10.0,
) -> Tuple[Dict[str, Any], int]:
    """Execute Spec 4.5 read-only `page-cli sessions`."""
    eff_limit = cfg.limit_list_limit if limit is None else int(limit)

    def _err(classification: str, reason: str, msg: str) -> Tuple[Dict[str, Any], int]:
        return (
            {
                "schema": "page-cli/sessions/v1",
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
            gate, guard_fail = probe_account_gate_with_retry(
                session,
                expected_account=cfg.expected_account,
                forbidden_markers=cfg.forbidden_account_markers,
                max_wait_ms=min(cfg.account_guard_retry_ms, 2000),
                interval_ms=cfg.account_guard_retry_interval_ms,
            )
            live_url = str(gate.get("url") or target.get("url") or "")
            matched_prot = find_protected_conversation(live_url, protected_ids=cfg.protected_conversations)
            if matched_prot:
                return _err("protected_conversation", "protected_conversation", f"拒绝使用受保护对话 {matched_prot}。")
            if guard_fail is not None:
                return _err("account_guard", guard_fail, "账号守卫触发：当前页面未匹配指定专用账号（或命中禁用标记），已停。")
            sidebar = _probe_sidebar_with_time(session)
    except (CDPError, OSError) as exc:
        return _err("adapter_broken", "adapter_broken", f"页面适配器失效：读取侧栏失败 ({exc})。")

    if not sidebar.get("container_found"):
        return _err(
            "adapter_broken",
            "sidebar_not_rendered",
            "侧栏对话列表未渲染或已折叠，请先在专用 Chrome 中手动展开侧栏（命令不自动点击展开）。",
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
        upd = raw.get("updated_at")
        has_time = isinstance(upd, str) and bool(upd.strip())
        parsed_items.append(
            {
                "conversation_id": cid,
                "title": str(raw.get("title") or "").strip(),
                "url": canonical_url,
                "active": active,
                "updated_at": upd.strip() if has_time else None,
                "time_source": "rendered" if has_time else "none",
                "protected": False,
            }
        )

    kept, excluded_protected = filter_list_conversations(
        parsed_items,
        protected_ids=cfg.protected_conversations,
    )
    truncated = len(kept) > eff_limit
    return (
        {
            "schema": "page-cli/sessions/v1",
            "state": "ok",
            "target_id": target.get("id"),
            "conversations": kept[:eff_limit],
            "visible_only": True,
            "truncated": truncated,
            "excluded_protected": excluded_protected,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# Section 4.6: Redaction & `page-cli logs`
# ---------------------------------------------------------------------------

def sanitize_log_value(
    value: Any,
    *,
    key_hint: str = "",
    counter: Optional[List[int]] = None,
) -> Any:
    low_key = key_hint.lower()
    if low_key in _CONTENT_KEY_NAMES:
        if counter is not None:
            counter[0] += 1
        return "[REDACTED_CONTENT]"
    if low_key and any(sub in low_key for sub in _SENSITIVE_KEY_SUBSTRINGS):
        if low_key not in _NON_SECRET_KEY_ALLOWLIST:
            if counter is not None:
                counter[0] += 1
            return "[REDACTED]"

    if isinstance(value, Mapping):
        return {str(k): sanitize_log_value(v, key_hint=str(k), counter=counter) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_log_value(item, counter=counter) for item in value]
    if isinstance(value, str):
        before = value
        out = _BEARER_VALUE_RE.sub(r"\1 [REDACTED]", value)
        out = _RAW_GW_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
        out = _EMAIL_RE.sub("[EMAIL]", out)
        out = _PAIRING_CODE_VALUE_RE.sub("[REDACTED_PAIRING_CODE]", out)
        if out != before and counter is not None:
            counter[0] += 1
        return out
    return value


def self_check_log_redaction() -> Tuple[bool, str]:
    """Fixture self-check for `doctor` `logs.redaction` (Spec 4.11)."""
    sample = {
        "ts": "2026-12-13T12:00:00Z",
        "event": "self_test",
        "detail": {
            "email": "user@example.com",
            "pairing_code": "A2B3-C4D5",
            "note": "Bearer abcdefghijklmnopqrstuvwxyz1234 and gw_at_1234567890abcdef and A2B3-C4D5",
            "prompt": "do not leak prompt",
            "access_token": "secret-val",
        },
    }
    counter = [0]
    out = sanitize_log_value(sample, counter=counter)
    dumped = json.dumps(out, ensure_ascii=False)
    for forbidden in ("user@example.com", "A2B3-C4D5", "gw_at_1234567890abcdef", "do not leak prompt", "secret-val"):
        if forbidden in dumped:
            return False, f"redaction self-check leaked pattern: {forbidden[:8]}..."
    if "[EMAIL]" not in dumped or "[REDACTED_CONTENT]" not in dumped or "[REDACTED]" not in dumped:
        return False, "redaction self-check missing expected replacement markers"
    return True, f"redaction fixture passed ({counter[0]} redaction(s))"


def _read_jsonl_records(path: str, source_name: str, *, skipped: List[int]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if not os.path.isfile(path):
        return records
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                skipped[0] += 1
                continue
            if not isinstance(obj, dict):
                skipped[0] += 1
                continue
            ts = str(obj.get("ts") or obj.get("updated_at") or "")
            event = str(obj.get("event") or obj.get("action") or source_name)
            ok_val = obj.get("ok")
            if ok_val is None:
                ok_val = obj.get("state") not in ("error", "unknown", "failed")
            detail = obj.get("detail") if isinstance(obj.get("detail"), dict) else {
                k: v for k, v in obj.items() if k not in ("ts", "event", "ok")
            }
            records.append(
                {
                    "ts": ts,
                    "event": event,
                    "ok": bool(ok_val),
                    "source": source_name,
                    "detail": detail,
                }
            )
    return records


def run_logs(
    cfg: ResolvedConfig,
    *,
    tail: int = 50,
    tool: Optional[str] = None,
    failed: bool = False,
) -> Tuple[Dict[str, Any], int]:
    """Execute Spec 4.6 read-only `page-cli logs`."""
    sources: List[str] = []
    all_records: List[Dict[str, Any]] = []
    skipped = [0]
    redactions = [0]

    # 1. operator_audit.jsonl
    op_path = operator_audit_path(cfg.lock_dir)
    try:
        if os.path.isfile(op_path):
            sources.append("operator_audit")
            all_records.extend(_read_jsonl_records(op_path, "operator_audit", skipped=skipped))
    except OSError as exc:
        return (
            {
                "schema": "page-cli/logs/v1",
                "state": "error",
                "classification": "internal",
                "reason": "log_unreadable",
                "source": sources,
                "lines": [],
                "skipped": skipped[0],
                "redactions": 0,
                "truncated": False,
                "export": {"path": None, "bytes": None, "sha256": None, "blocked_lines": []},
                "error": _human_error(f"无法读取操作审计日志 ({exc})。"),
            },
            EXIT_ERROR,
        )

    # 2. last_task.json summary
    lt = read_last_task(cfg.lock_dir)
    if isinstance(lt, dict) and lt.get("task_id"):
        sources.append("last_task")
        all_records.append(
            {
                "ts": str(lt.get("updated_at") or ""),
                "event": "last_task",
                "ok": lt.get("state") == "done",
                "source": "last_task",
                "detail": {
                    "task_id": lt.get("task_id"),
                    "state": lt.get("state"),
                    "mode": lt.get("mode"),
                    "profile": lt.get("profile"),
                    "conversation_url": lt.get("conversation_url"),
                },
            }
        )

    # 3. shell.log
    shell_log = os.path.join(cfg.home_dir, "logs", "shell.log")
    try:
        if os.path.isfile(shell_log):
            sources.append("shell_log")
            all_records.extend(_read_jsonl_records(shell_log, "shell_log", skipped=skipped))
    except OSError:
        pass

    # 4. optional gateway audit log
    if cfg.gateway_audit_log:
        try:
            if os.path.isfile(cfg.gateway_audit_log):
                sources.append("gateway_audit")
                all_records.extend(_read_jsonl_records(cfg.gateway_audit_log, "gateway_audit", skipped=skipped))
        except OSError as exc:
            return (
                {
                    "schema": "page-cli/logs/v1",
                    "state": "error",
                    "classification": "internal",
                    "reason": "log_unreadable",
                    "source": sources,
                    "lines": [],
                    "skipped": skipped[0],
                    "redactions": 0,
                    "truncated": False,
                    "export": {"path": None, "bytes": None, "sha256": None, "blocked_lines": []},
                    "error": _human_error(f"无法读取网关审计日志 ({exc})。"),
                },
                EXIT_ERROR,
            )

    # Filter (--tool / --failed)
    filtered: List[Dict[str, Any]] = []
    tool_needle = (tool or "").strip().lower()
    for rec in all_records:
        if failed and rec.get("ok") is True:
            continue
        if tool_needle:
            ev = str(rec.get("event") or "").lower()
            det = rec.get("detail") or {}
            det_tool = str(det.get("tool") or det.get("tool_name") or "").lower()
            if det_tool != tool_needle and tool_needle not in ev:
                continue
        filtered.append(rec)

    # Reverse chronological (newest first)
    filtered.sort(key=lambda r: str(r.get("ts") or ""), reverse=True)
    truncated = len(filtered) > tail
    sliced = filtered[:tail]

    sanitized_lines = [sanitize_log_value(r, counter=redactions) for r in sliced]
    return (
        {
            "schema": "page-cli/logs/v1",
            "state": "ok",
            "source": sources,
            "lines": sanitized_lines,
            "skipped": skipped[0],
            "redactions": redactions[0],
            "truncated": truncated,
            "export": {"path": None, "bytes": None, "sha256": None, "blocked_lines": []},
            "error": None,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# Read-only gateway home inspection for `status` & `doctor` extensions
# ---------------------------------------------------------------------------

def resolve_gateway_home_dir(env: Optional[Mapping[str, str]] = None) -> str:
    e = env if env is not None else os.environ
    if e.get("GATEWAY_HOME"):
        return os.path.abspath(e["GATEWAY_HOME"])
    app_dir = resolve_app_base_dir(e)
    if app_dir is not None:
        return os.path.abspath(os.path.join(app_dir, "data", "gateway"))
    if os.name == "nt":
        base = e.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.abspath(os.path.join(base, "gemini-page-gateway"))
    return os.path.abspath(os.path.join(os.path.expanduser("~"), ".gemini-page-gateway"))


def _run_readonly_cmd(cmd: Sequence[str], *, timeout: float = 3.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return int(proc.returncode), proc.stdout or "", proc.stderr or ""
    except (FileNotFoundError, OSError):
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def _is_pid_alive_readonly(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _query_entry_actual_active_readonly(
    gw_home: str,
    mode: str,
    *,
    https_port: int = 443,
    target_port: int = 8790,
    cmd_fn: Callable[..., Tuple[int, str, str]] = _run_readonly_cmd,
) -> Optional[bool]:
    """Read-only check of real entry state (Tailscale funnel / managed cloudflared tunnel, S5)."""
    if mode == "local":
        return False
    if mode == "tailscale":
        rc, out, _ = cmd_fn(["tailscale", "funnel", "status", "--json"], timeout=3.0)
        if rc != 0:
            return None
        raw = (out or "").strip()
        if not raw:
            return False
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(data, Mapping):
            return False
        web = data.get("Web")
        allow = data.get("AllowFunnel") or {}
        if not isinstance(web, Mapping):
            return False
        port_pat = re.compile(rf"(?:127\.0\.0\.1|localhost|\[::1\]):{int(target_port)}(?:/|$)")
        for host_port, hcfg in web.items():
            if not str(host_port).endswith(f":{https_port}") or not allow.get(host_port):
                continue
            handlers = (hcfg or {}).get("Handlers") if isinstance(hcfg, Mapping) else {}
            if not isinstance(handlers, Mapping):
                continue
            root = handlers.get("/") or {}
            proxy = str(root.get("Proxy") or "") if isinstance(root, Mapping) else ""
            if port_pat.search(proxy):
                return True
        return False
    if mode == "domain":
        mp_path = os.path.join(gw_home, "managed_pids.json")
        if os.path.isfile(mp_path):
            try:
                mp = json.loads(open(mp_path, "r", encoding="utf-8").read())
                t_rec = (mp.get("services") or {}).get("tunnel") if isinstance(mp, dict) else None
                if isinstance(t_rec, dict) and isinstance(t_rec.get("pid"), int) and _is_pid_alive_readonly(t_rec["pid"]):
                    return True
            except (OSError, ValueError):
                pass
        rc_cf, _, _ = cmd_fn(["cloudflared", "--version"], timeout=3.0)
        if rc_cf != 0:
            return None
        return False
    return None


def read_gateway_addon_snapshot(
    cfg: ResolvedConfig,
    *,
    gateway_perms_fn: Callable[..., GatewayHTTPResponse] = fetch_perms,
    timeout: float = 2.0,
    env: Optional[Mapping[str, str]] = None,
    gateway_home: Optional[str] = None,
    cmd_fn: Callable[..., Tuple[int, str, str]] = _run_readonly_cmd,
) -> Dict[str, Any]:
    """Strictly read-only snapshot of gateway entry, permissions persistence, service, and pair status."""
    gw_home = os.path.abspath(gateway_home) if gateway_home else resolve_gateway_home_dir(env)

    # 0. service.json (S7: expose port/workspace/corrupt to exe startup & status; allow null port for auto-allocation)
    svc_path = os.path.join(gw_home, "service.json")
    service_corrupt: Optional[str] = None
    service_port: Optional[int] = 8790
    workspace_root: Optional[str] = None
    if os.path.isfile(svc_path):
        try:
            raw_s = json.loads(open(svc_path, "r", encoding="utf-8").read())
            if not isinstance(raw_s, dict) or (raw_s.get("schema") is not None and raw_s.get("schema") != "gemini-gateway/service/v1"):
                service_corrupt = "service.json schema invalid"
            else:
                p_val = raw_s.get("port", 8790)
                if p_val is None:
                    service_port = None
                elif isinstance(p_val, int) and not isinstance(p_val, bool) and 1 <= p_val <= 65535:
                    service_port = p_val
                else:
                    service_corrupt = f"service.json invalid port {p_val!r}"
                ws_val = raw_s.get("workspace_root")
                if isinstance(ws_val, str) and ws_val.strip():
                    ws_s = ws_val.strip()
                    if os.path.isabs(os.path.expanduser(ws_s)):
                        workspace_root = os.path.abspath(os.path.expanduser(ws_s))
                    else:
                        app_dir = resolve_app_base_dir(env)
                        if app_dir is not None:
                            base_d = app_dir
                        elif os.path.basename(gw_home).lower() == "gateway" and os.path.basename(os.path.dirname(gw_home)).lower() == "data":
                            base_d = os.path.dirname(os.path.dirname(gw_home))
                        else:
                            base_d = gw_home
                        workspace_root = os.path.abspath(os.path.join(base_d, ws_s))
        except (OSError, ValueError) as exc:
            service_corrupt = str(exc)

    # 1. entry.json + S5 real read-only entry state query
    entry_path = os.path.join(gw_home, "entry.json")
    entry_corrupt: Optional[str] = None
    entry_info: Dict[str, Any] = {
        "mode": "local",
        "public_url": None,
        "desired_active": False,
        "actual_active": False,
        "last_probe_at": None,
        "last_probe_ok": None,
        "connector_available": False,
    }
    if os.path.isfile(entry_path):
        try:
            raw_e = json.loads(open(entry_path, "r", encoding="utf-8").read())
            if not isinstance(raw_e, dict) or raw_e.get("schema") != "gemini-gateway/entry/v1" or raw_e.get("mode") not in ("local", "tailscale", "domain"):
                entry_corrupt = "entry.json schema/mode invalid"
            else:
                mode = raw_e["mode"]
                pub = raw_e.get("public_url")
                lp = raw_e.get("last_probe") if isinstance(raw_e.get("last_probe"), dict) else {}
                ts_block = raw_e.get("tailscale") if isinstance(raw_e.get("tailscale"), dict) else {}
                ts_port = ts_block.get("https_port", 443)
                if not isinstance(ts_port, int) or isinstance(ts_port, bool):
                    ts_port = 443
                desired = mode in ("tailscale", "domain") and bool(pub)
                probe_ok = lp.get("ok") if isinstance(lp.get("ok"), bool) else None
                actual = _query_entry_actual_active_readonly(
                    gw_home,
                    mode,
                    https_port=ts_port,
                    target_port=(service_port or 8790),
                    cmd_fn=cmd_fn,
                )
                entry_info = {
                    "mode": mode,
                    "public_url": pub,
                    "desired_active": desired,
                    "actual_active": actual,
                    "last_probe_at": lp.get("at") if isinstance(lp.get("at"), str) else None,
                    "last_probe_ok": probe_ok,
                    "connector_available": bool(desired and actual is True),
                }
        except (OSError, ValueError) as exc:
            entry_corrupt = str(exc)

    # 2. permissions.json + live /v1/perms
    perms_path = os.path.join(gw_home, "permissions.json")
    perms_corrupt: Optional[str] = None
    persisted_mode = "readonly"
    perms_source = "default"
    if os.path.isfile(perms_path):
        try:
            raw_p = json.loads(open(perms_path, "r", encoding="utf-8").read())
            if not isinstance(raw_p, dict):
                perms_corrupt = "permissions.json root must be object"
            else:
                schema = raw_p.get("schema")
                pmode = raw_p.get("mode")
                if pmode == "read_only" and schema is None:
                    pmode = "readonly"
                if schema is not None and schema != "gemini-gateway/permissions/v1":
                    perms_corrupt = f"unsupported schema {schema!r}"
                elif pmode not in ("readonly", "standard", "advanced"):
                    perms_corrupt = f"invalid mode {pmode!r}"
                else:
                    ae = raw_p.get("allow_exec", False)
                    ab = raw_p.get("allow_browser_write", False)
                    ad = raw_p.get("allow_dispatch", False)
                    if not all(isinstance(v, bool) for v in (ae, ab, ad)):
                        perms_corrupt = "non-boolean permission flag"
                    elif pmode in ("readonly", "standard") and (ae or ab or ad):
                        perms_corrupt = f"{pmode} cannot have advanced flags"
                    elif pmode == "advanced" and not (ae or ab or ad):
                        perms_corrupt = "advanced requires at least one flag"
                    else:
                        persisted_mode = pmode
                        perms_source = "persisted"
        except (OSError, ValueError) as exc:
            perms_corrupt = str(exc)

    live_mode: Optional[str] = None
    try:
        p_resp = gateway_perms_fn(cfg.gateway_base_url, timeout=timeout)
        if p_resp.ok and isinstance(p_resp.payload, dict):
            pol = p_resp.payload.get("policy")
            if isinstance(pol, dict):
                lm = pol.get("mode")
                if lm == "read_only":
                    live_mode = "readonly"
                elif isinstance(lm, str):
                    live_mode = lm
                if isinstance(pol.get("perms_source"), str):
                    perms_source = pol["perms_source"]
    except Exception:
        pass

    restart_required = bool(live_mode is not None and live_mode != persisted_mode)
    perms_info = {
        "mode": live_mode or persisted_mode,
        "persisted_mode": persisted_mode,
        "source": perms_source,
        "persisted_path": perms_path,
        "restart_required": restart_required,
    }

    # 3. pair status (read-only DB counts + audit last gateway_ping receipt, NO secrets!)
    pair_info: Dict[str, Any] = {
        "paired": False,
        "active_access_tokens": 0,
        "active_refresh_tokens": 0,
        "last_ping_receipt_at": None,
    }
    db_path = os.path.join(gw_home, "gateway.db")
    if os.path.isfile(db_path):
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
            try:
                now_ts = time.time()
                at_n = conn.execute(
                    "SELECT COUNT(*) FROM access_tokens WHERE revoked_at IS NULL AND expires_at > ?",
                    (now_ts,),
                ).fetchone()[0]
                rt_n = conn.execute(
                    "SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL AND expires_at > ?",
                    (now_ts,),
                ).fetchone()[0]
                pair_info["active_access_tokens"] = int(at_n)
                pair_info["active_refresh_tokens"] = int(rt_n)
            finally:
                conn.close()
        except Exception:
            pass

    audit_path = cfg.gateway_audit_log or os.path.join(gw_home, "logs", "audit.jsonl")
    if os.path.isfile(audit_path):
        try:
            with open(audit_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if "gateway_ping" not in line or "tool.receipt" not in line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if (
                        isinstance(rec, dict)
                        and rec.get("event") == "tool.receipt"
                        and rec.get("ok") is True
                        and isinstance(rec.get("detail"), dict)
                        and rec["detail"].get("tool") == "gateway_ping"
                    ):
                        ts = rec.get("ts")
                        if isinstance(ts, str):
                            pair_info["last_ping_receipt_at"] = ts
        except OSError:
            pass

    pair_info["paired"] = bool(
        (pair_info["active_access_tokens"] > 0 or pair_info["active_refresh_tokens"] > 0)
        and pair_info["last_ping_receipt_at"] is not None
    )

    return {
        "entry": entry_info,
        "entry_corrupt": entry_corrupt,
        "service_corrupt": service_corrupt,
        "service_port": service_port,
        "workspace_root": workspace_root,
        "permissions": perms_info,
        "perms_corrupt": perms_corrupt,
        "pair": pair_info,
        "ffprobe_available": shutil.which("ffprobe") is not None,
    }
