"""Target selection and protected-conversation gate (Spec Sections 0.3, 2.3.3, 2.4, 2.5, C05).

Rules:
- Normal `ask`:
  1. Explicit `--target-id`: must exist and be gemini.google.com; else exit 3 (target_not_found / target_not_gemini).
  2. Otherwise pick exact `https://gemini.google.com/app` tab.
  3. If no `/app` tab exists, open a NEW tab to `/app` (NEVER fall back to an arbitrary Gemini conversation tab).
  4. Configured protected conversations (`PAGE_CLI_PROTECTED_CONVERSATIONS` / profile `account.protected_conversations`) are refused (exit 3 `protected_conversation`) before any input/click/nav.
- `--resume-task-id`:
  1. Explicit `--target-id`, else recorded target_id from `last_task.json` / queue state.
  2. Missing -> exit 3 `target_not_found` (never falls back to another tab).
  3. Non-Gemini -> exit 3 `target_not_gemini`; protected -> exit 3 `protected_conversation`.
- `--continue`, `new`, `list`: enforce protected conversation gate across all paths.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
import urllib.parse

from cli_anything.chrome.utils.cdp import CDPError, list_targets, new_target
try:
    from cli_anything.chrome.utils.cdp import create_target_background
except ImportError:
    create_target_background = new_target

from .adapter_gemini import ADAPTER, PROTECTED_CONVERSATION_IDS


_CONV_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,128}$")
_APP_PATH_RE = re.compile(r"^(?:/u/\d+)?/app(?:/([^/?#]+))?/?$")


class TargetSelectionError(RuntimeError):
    """Contract-classified target selection or protected-conversation error."""

    def __init__(self, message: str, *, classification: str, reason: Optional[str] = None) -> None:
        super().__init__(message)
        self.classification = classification
        self.reason = reason or classification


def is_gemini_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme in ("http", "https") and host == "gemini.google.com"


def extract_conversation_id(url: str) -> Optional[str]:
    if not is_gemini_url(url):
        return None
    parts = urllib.parse.urlsplit(url)
    m = _APP_PATH_RE.match(parts.path or "")
    if not m:
        return None
    return m.group(1) or None


def is_new_app_url(url: str) -> bool:
    """Return True iff URL is the fresh `/app` page (not a specific conversation)."""
    if not is_gemini_url(url):
        return False
    parts = urllib.parse.urlsplit(url)
    m = _APP_PATH_RE.match(parts.path or "")
    if not m:
        return False
    return m.group(1) is None


def find_protected_conversation(
    url_or_id: Optional[str],
    *,
    protected_ids: Optional[Iterable[str]] = None,
) -> Optional[str]:
    """Return the matched protected conversation ID if url_or_id targets a protected conversation."""
    if not url_or_id or not isinstance(url_or_id, str):
        return None
    raw = url_or_id.strip()
    if not raw:
        return None
    ids = tuple(
        str(p).strip()
        for p in (PROTECTED_CONVERSATION_IDS if protected_ids is None else protected_ids)
        if str(p).strip()
    )
    if not ids:
        return None
    lower_raw = raw.lower()
    for pid in ids:
        if lower_raw == pid.lower():
            return pid
    cid = extract_conversation_id(raw)
    if cid:
        for pid in ids:
            if cid.lower() == pid.lower():
                return pid
    # Defense-in-depth: check path segments even on unusual URL shapes
    parts = urllib.parse.urlsplit(raw)
    segments = [seg.lower() for seg in (parts.path or "").split("/") if seg]
    for pid in ids:
        if pid.lower() in segments:
            return pid
    return None


def assert_not_protected(
    url_or_id: Optional[str],
    *,
    protected_ids: Optional[Iterable[str]] = None,
    on_refused: Optional[Callable[[str], None]] = None,
) -> None:
    matched = find_protected_conversation(url_or_id, protected_ids=protected_ids)
    if matched:
        if on_refused is not None:
            on_refused(matched)
        raise TargetSelectionError(
            f"page-cli: 拒绝使用受保护对话 {matched}。",
            classification="protected_conversation",
            reason="protected_conversation",
        )


def parse_continue_target(value: str) -> Tuple[str, str]:
    """Parse a `--continue` argument (conversation id or Gemini conversation URL).

    Returns (conversation_id, canonical_url). Raises ValueError if invalid.
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("empty continue target")
    if "://" in raw:
        cid = extract_conversation_id(raw)
        if not cid:
            raise ValueError(f"not a Gemini conversation URL: {raw!r}")
        return cid, f"{ADAPTER['url']}/{cid}"
    if _CONV_ID_RE.match(raw):
        return raw, f"{ADAPTER['url']}/{raw}"
    raise ValueError(f"invalid conversation id or URL: {raw!r}")


def _fetch_targets(port: int, list_targets_fn: Callable[[int], List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    try:
        targets = list_targets_fn(port)
    except CDPError as exc:
        raise TargetSelectionError(
            f"page-cli: 页面适配器失效：无法连接 Chrome CDP 端口 {port} ({exc})。没有重发，也没有关闭页面。",
            classification="adapter_broken",
            reason="adapter_broken",
        ) from exc
    return [t for t in targets if isinstance(t, dict) and t.get("type", "page") == "page"]


def _open_new_app_tab(
    port: int,
    new_target_fn: Callable[[int, str], Dict[str, Any]],
) -> Dict[str, Any]:
    try:
        created = new_target_fn(port, ADAPTER["url"])
    except CDPError as exc:
        raise TargetSelectionError(
            f"page-cli: 页面适配器失效：无法在端口 {port} 新开 Gemini 标签页 ({exc})。没有重发，也没有关闭页面。",
            classification="adapter_broken",
            reason="adapter_broken",
        ) from exc
    if not isinstance(created, dict) or not created.get("id") or not created.get("webSocketDebuggerUrl"):
        raise TargetSelectionError(
            "page-cli: 页面适配器失效：新开标签页未返回有效的 CDP target。",
            classification="adapter_broken",
            reason="adapter_broken",
        )
    return created


def _lookup_explicit_target(
    targets: List[Dict[str, Any]],
    target_id: str,
    *,
    protected_ids: Optional[Iterable[str]] = None,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    target = next((t for t in targets if t.get("id") == target_id), None)
    if target is None:
        raise TargetSelectionError(
            f"page-cli: 页面适配器失效：找不到指定标签页 {target_id}。",
            classification="adapter_broken",
            reason="target_not_found",
        )
    url = str(target.get("url") or "")
    if not is_gemini_url(url):
        raise TargetSelectionError(
            f"page-cli: 页面适配器失效：指定标签页 {target_id} 不是 Gemini 页面 ({url})。",
            classification="adapter_broken",
            reason="target_not_gemini",
        )
    assert_not_protected(url, protected_ids=protected_ids, on_refused=on_protected_refused)
    return target


def select_target_for_ask(
    port: int,
    *,
    target_id: Optional[str] = None,
    protected_ids: Optional[Iterable[str]] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    new_target_fn: Callable[[int, str], Dict[str, Any]] = create_target_background,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Select target for a normal new `ask` (Spec 2.3.3)."""
    targets = _fetch_targets(port, list_targets_fn)
    if target_id:
        return _lookup_explicit_target(
            targets,
            target_id,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
        )

    # Exact `/app` tab match ONLY; never fall back to an arbitrary Gemini conversation tab.
    exact = next((t for t in targets if is_new_app_url(str(t.get("url") or ""))), None)
    if exact is not None:
        assert_not_protected(
            str(exact.get("url") or ""),
            protected_ids=protected_ids,
            on_refused=on_protected_refused,
        )
        return exact

    return _open_new_app_tab(port, new_target_fn)


def select_target_for_resume(
    port: int,
    *,
    target_id: Optional[str] = None,
    fallback_target_id: Optional[str] = None,
    protected_ids: Optional[Iterable[str]] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Select target for `ask --resume-task-id` (Spec 2.3.3). Never falls back to another tab."""
    effective_tid = target_id or fallback_target_id
    if not effective_tid:
        raise TargetSelectionError(
            "page-cli: 页面适配器失效：resume 未指定 --target-id 且本地无记录目标标签页。",
            classification="adapter_broken",
            reason="target_not_found",
        )
    targets = _fetch_targets(port, list_targets_fn)
    return _lookup_explicit_target(
        targets,
        effective_tid,
        protected_ids=protected_ids,
        on_protected_refused=on_protected_refused,
    )


def select_target_for_continue(
    port: int,
    *,
    conversation_url: str,
    target_id: Optional[str] = None,
    protected_ids: Optional[Iterable[str]] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    new_target_fn: Callable[[int, str], Dict[str, Any]] = create_target_background,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Tuple[Dict[str, Any], bool]:
    """Select target for `ask --continue` (Spec 2.3.3). Returns (target, needs_navigate)."""
    assert_not_protected(conversation_url, protected_ids=protected_ids, on_refused=on_protected_refused)
    want_cid = extract_conversation_id(conversation_url)
    if not want_cid:
        raise TargetSelectionError(
            f"page-cli: 无效的续接对话 URL：{conversation_url}",
            classification="conversation_mismatch",
            reason="conversation_mismatch",
        )

    targets = _fetch_targets(port, list_targets_fn)
    if target_id:
        target = _lookup_explicit_target(
            targets,
            target_id,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
        )
        actual_cid = extract_conversation_id(str(target.get("url") or ""))
        if actual_cid != want_cid:
            raise TargetSelectionError(
                "page-cli: --target-id 指向的对话与续接目标不一致，未发送。",
                classification="conversation_mismatch",
                reason="conversation_mismatch",
            )
        return target, False

    existing = next(
        (t for t in targets if extract_conversation_id(str(t.get("url") or "")) == want_cid),
        None,
    )
    if existing is not None:
        return existing, False

    app_tab = next((t for t in targets if is_new_app_url(str(t.get("url") or ""))), None)
    if app_tab is not None:
        return app_tab, True

    return _open_new_app_tab(port, new_target_fn), True


def select_target_for_new(
    port: int,
    *,
    target_id: Optional[str] = None,
    new_tab: bool = False,
    protected_ids: Optional[Iterable[str]] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    new_target_fn: Callable[[int, str], Dict[str, Any]] = create_target_background,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Tuple[Dict[str, Any], bool]:
    """Select target for `new` (Spec 2.4). Returns (target, opened_new_tab)."""
    if new_tab:
        return _open_new_app_tab(port, new_target_fn), True
    targets = _fetch_targets(port, list_targets_fn)
    if target_id:
        return (
            _lookup_explicit_target(
                targets,
                target_id,
                protected_ids=protected_ids,
                on_protected_refused=on_protected_refused,
            ),
            False,
        )
    exact = next((t for t in targets if is_new_app_url(str(t.get("url") or ""))), None)
    if exact is not None:
        return exact, False
    return _open_new_app_tab(port, new_target_fn), True


def select_target_for_list(
    port: int,
    *,
    target_id: Optional[str] = None,
    protected_ids: Optional[Iterable[str]] = None,
    list_targets_fn: Callable[[int], List[Dict[str, Any]]] = list_targets,
    on_protected_refused: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Select target for `list` (Spec 2.5). Excludes/refuses protected conversations."""
    targets = _fetch_targets(port, list_targets_fn)
    if target_id:
        return _lookup_explicit_target(
            targets,
            target_id,
            protected_ids=protected_ids,
            on_protected_refused=on_protected_refused,
        )
    exact = next((t for t in targets if is_new_app_url(str(t.get("url") or ""))), None)
    if exact is not None:
        return exact
    non_protected = [
        t
        for t in targets
        if is_gemini_url(str(t.get("url") or ""))
        and not find_protected_conversation(str(t.get("url") or ""), protected_ids=protected_ids)
    ]
    if non_protected:
        return non_protected[0]
    raise TargetSelectionError(
        "page-cli: 页面适配器失效：没有可用的非受保护 Gemini 标签页。",
        classification="adapter_broken",
        reason="adapter_broken",
    )


def filter_list_conversations(
    conversations: Iterable[Dict[str, Any]],
    *,
    protected_ids: Optional[Iterable[str]] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """Filter protected conversations out of `list` output and return (kept, excluded_count)."""
    kept: List[Dict[str, Any]] = []
    excluded = 0
    for item in conversations:
        cid = item.get("conversation_id")
        url = item.get("url")
        if find_protected_conversation(str(cid or ""), protected_ids=protected_ids) or find_protected_conversation(
            str(url or ""), protected_ids=protected_ids
        ):
            excluded += 1
            continue
        kept.append(item)
    return kept, excluded
