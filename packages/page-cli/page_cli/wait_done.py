"""Two-stage completion state machine for Gemini WebChannel + DOM verification.

Implements block5-stage2-design.md verbatim:
1. Pre-send baseline snapshot (target_id, URL, existing processSession requests,
   turn count) without binding to pre-existing sessions.
2. Post-send WebChannel session binding (SID/gsessionid + post-send body POST +
   active TYPE=xmlhttp downstream stream) with multi-generation rotation/reconnect
   handling and strict rejection of unbound/stale TYPE=terminate requests.
3. Optional provider-agnostic GatewayTelemetry veto (fail-closed on gaps,
   late subscriptions, or health unavailability).
4. Post-terminate DOM flush confirmation: .markdown-main-panel[aria-busy="false"]
   within 2,000ms, followed by 3 consecutive stable textContent.length samples
   spaced 200ms apart (zero innerText layout reflow during polling), within a
   10,000ms total flush window.
5. Atomic single-shot final readback verifying readback textContent.length ==
   last stable length and non-empty rendered Markdown.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, Set, Tuple
import urllib.parse

from .gateway_telemetry import GatewayEvent, GatewaySubscription, GatewayTelemetry


PROCESS_SESSION_HOST = "geminiweb-pa.clients6.google.com"
PROCESS_SESSION_PATH = "/v1/processSession"


@dataclass(frozen=True)
class WaitConfig:
    """Timeout and sampling parameters per block5-stage2-design.md Section 5 & 6."""

    bind_timeout_ms: int = 5000
    reconnect_grace_ms: int = 5000
    reconnect_storm_count: int = 3
    reconnect_storm_window_ms: int = 30000
    busy_false_timeout_ms: int = 2000
    flush_timeout_ms: int = 10000
    sample_interval_ms: int = 200
    stable_samples: int = 3
    turn_timeout_ms: int = 600000
    terminate_abort_corroboration_ms: int = 1000
    network_stream_lost_ms: int = 5000
    account_guard_retry_ms: int = 0
    account_guard_retry_interval_ms: int = 500


@dataclass(frozen=True)
class SessionKey:
    """Logical WebChannel session identifier (kept in-memory only; never logged raw)."""

    target_id: str
    sid: Optional[str] = None
    gsessionid: Optional[str] = None

    @property
    def has_identity(self) -> bool:
        return bool(self.sid or self.gsessionid)

    def matches(self, other: "SessionKey") -> bool:
        """Section 2.2: same target_id, >=1 shared present field, zero conflicts."""
        if self.target_id != other.target_id:
            return False
        if self.sid and other.sid and self.sid != other.sid:
            return False
        if self.gsessionid and other.gsessionid and self.gsessionid != other.gsessionid:
            return False
        shared_sid = bool(self.sid and other.sid and self.sid == other.sid)
        shared_gsid = bool(self.gsessionid and other.gsessionid and self.gsessionid == other.gsessionid)
        return shared_sid or shared_gsid

    def shares_gsessionid(self, other: "SessionKey") -> bool:
        return (
            self.target_id == other.target_id
            and bool(self.gsessionid and other.gsessionid and self.gsessionid == other.gsessionid)
        )

    def merge(self, other: "SessionKey") -> "SessionKey":
        return SessionKey(
            target_id=self.target_id,
            sid=self.sid or other.sid,
            gsessionid=self.gsessionid or other.gsessionid,
        )


class RedactedSessionRegistry:
    """Assigns per-run opaque equivalence tags (sid#1, gsid#1) without leaking raw tokens."""

    def __init__(self) -> None:
        self._sid_map: Dict[str, str] = {}
        self._gsid_map: Dict[str, str] = {}

    def tag_sid(self, raw: Optional[str]) -> Optional[str]:
        if not raw:
            return None
        tag = self._sid_map.get(raw)
        if tag is None:
            tag = f"sid#{len(self._sid_map) + 1}"
            self._sid_map[raw] = tag
        return tag

    def tag_gsid(self, raw: Optional[str]) -> Optional[str]:
        if not raw:
            return None
        tag = self._gsid_map.get(raw)
        if tag is None:
            tag = f"gsid#{len(self._gsid_map) + 1}"
            self._gsid_map[raw] = tag
        return tag

    def describe_key(self, key: Optional[SessionKey]) -> Dict[str, Any]:
        if key is None:
            return {
                "sid_tag": None,
                "gsid_tag": None,
                "sid_present": False,
                "gsid_present": False,
                "sid_len": 0,
                "gsid_len": 0,
            }
        return {
            "sid_tag": self.tag_sid(key.sid),
            "gsid_tag": self.tag_gsid(key.gsessionid),
            "sid_present": bool(key.sid),
            "gsid_present": bool(key.gsessionid),
            "sid_len": len(key.sid) if key.sid else 0,
            "gsid_len": len(key.gsessionid) if key.gsessionid else 0,
        }


@dataclass
class GenerationRecord:
    generation: int
    get_request_id: str
    session_key: SessionKey
    created_ms: float
    closed_ms: Optional[float] = None
    close_reason: Optional[str] = None
    post_send_data_bytes: int = 0
    post_send_data_chunks: int = 0
    response_status: Optional[int] = None


@dataclass
class CandidateSession:
    key: SessionKey
    has_post_send_body_post: bool = False
    first_body_post_ms: Optional[float] = None
    active_get_request_id: Optional[str] = None
    get_created_ms: Optional[float] = None
    has_post_send_get_activity: bool = False
    post_send_data_bytes: int = 0
    post_send_data_chunks: int = 0
    from_baseline: bool = False


def parse_process_session_url(url: str) -> Optional[Dict[str, Any]]:
    """Parse /v1/processSession URL; returns None for non-processSession URLs."""
    if not url:
        return None
    parts = urllib.parse.urlsplit(url)
    if parts.hostname != PROCESS_SESSION_HOST or parts.path != PROCESS_SESSION_PATH:
        return None
    qs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    return {
        "sid": (qs.get("SID") or [None])[0] or None,
        "gsessionid": (qs.get("gsessionid") or [None])[0] or None,
        "req_type": (qs.get("TYPE") or [None])[0] or None,
        "rid": (qs.get("RID") or [None])[0] or None,
        "aid": (qs.get("AID") or [None])[0] or None,
        "ver": (qs.get("VER") or [None])[0] or None,
        "query_keys": sorted(qs.keys()),
    }


def _extract_post_data_len(request: Dict[str, Any]) -> int:
    post_data = request.get("postData")
    if isinstance(post_data, str):
        return len(post_data.encode("utf-8"))
    entries = request.get("postDataEntries")
    if isinstance(entries, list) and entries:
        total = 0
        for entry in entries:
            b = entry.get("bytes")
            if isinstance(b, str):
                # CDP encodes postDataEntries[].bytes as base64; approximate raw len
                total += (len(b) * 3) // 4
        if total > 0:
            return total
    if request.get("hasPostData") is True:
        return -1
    return 0


class WebChannelSessionTracker:
    """Tracks Gemini WebChannel /v1/processSession lifecycle, generations, and terminates."""

    def __init__(
        self,
        target_id: str,
        config: WaitConfig = WaitConfig(),
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    ) -> None:
        self.target_id = target_id
        self.config = config
        self._monotonic_ms = monotonic_ms_fn
        self.redactor = RedactedSessionRegistry()

        # Baseline snapshot captured right before send click
        self.t_send_ms: Optional[float] = None
        self.baseline_url: Optional[str] = None
        self.baseline_request_ids: Set[str] = set()
        self.baseline_session_keys: List[SessionKey] = []

        # Per-requestId metadata (for correlating response/data/finished/failed)
        self._req_meta: Dict[str, Dict[str, Any]] = {}
        # Pre-warmed GET streams open prior to t_send
        self._prewarmed_gets: Dict[str, SessionKey] = {}
        # Post-send candidates before unique binding
        self._candidates: List[CandidateSession] = []

        # Bound session & generation state
        self.bound_session: Optional[SessionKey] = None
        self.bound_at_ms: Optional[float] = None
        self.bound_mode: Optional[str] = None  # "session_key" | "request_chain_fallback"
        self.ambiguous: bool = False
        self.generations: List[GenerationRecord] = []
        self.current_generation: Optional[GenerationRecord] = None
        self._superseded_keys: List[SessionKey] = []

        # Handshake / reconnect tracking
        self.last_post_send_handshake_ms: Optional[float] = None
        self.awaiting_reconnect: bool = False
        self.reconnect_grace_deadline_ms: Optional[float] = None
        self.reconnect_grace_expired: bool = False
        self.reconnect_timestamps_ms: List[float] = []
        self.reconnect_count: int = 0
        self.reconnect_storm: bool = False
        self._new_generation_since_terminate: bool = False

        # Terminate tracking
        self.terminate_accepted: bool = False
        self.terminate_at_ms: Optional[float] = None
        self.terminate_request_id: Optional[str] = None
        self.terminate_generation: Optional[int] = None
        self.terminate_abort_corroborated: bool = False
        self.terminate_abort_delta_ms: Optional[float] = None
        self.rejected_terminates: List[Dict[str, Any]] = []

        # Redacted diagnostic trace (zero raw SID/gsessionid values!)
        self.trace_events: List[Dict[str, Any]] = []

    def mark_send_baseline(self, t_send_ms: float, baseline_url: str) -> Dict[str, Any]:
        """Establish pre-send baseline without binding to any pre-existing session."""
        self.t_send_ms = t_send_ms
        self.baseline_url = baseline_url
        self.baseline_request_ids = set(self._req_meta.keys())
        self.baseline_session_keys = [
            meta["session_key"]
            for meta in self._req_meta.values()
            if meta.get("session_key") and meta["session_key"].has_identity
        ]
        # Seed prewarmed open GETs as non-bound baseline candidates so Chat mode
        # can later bind ONLY when a post-send body POST + post-send stream activity arrives.
        for req_id, skey in self._prewarmed_gets.items():
            cand = self._find_or_create_candidate(skey, from_baseline=True)
            cand.active_get_request_id = req_id
            cand.get_created_ms = self._req_meta.get(req_id, {}).get("event_time_ms")
        return {
            "t_send_ms": t_send_ms,
            "baseline_url": baseline_url,
            "baseline_request_count": len(self.baseline_request_ids),
            "prewarmed_get_count": len(self._prewarmed_gets),
        }

    def _find_candidate(self, key: SessionKey) -> Optional[CandidateSession]:
        if key.has_identity:
            for cand in self._candidates:
                if cand.key.has_identity and cand.key.matches(key):
                    cand.key = cand.key.merge(key)
                    return cand
            return None
        # Missing-field fallback: match single anonymous candidate if present
        anon = [c for c in self._candidates if not c.key.has_identity]
        return anon[0] if len(anon) == 1 else None

    def _find_or_create_candidate(self, key: SessionKey, *, from_baseline: bool = False) -> CandidateSession:
        existing = self._find_candidate(key)
        if existing is not None:
            return existing
        cand = CandidateSession(key=key, from_baseline=from_baseline)
        self._candidates.append(cand)
        return cand

    def _is_superseded(self, key: SessionKey) -> bool:
        if not key.has_identity:
            return False
        if self.bound_session and self.bound_session.has_identity and self.bound_session.matches(key):
            return False
        return any(old.has_identity and old.matches(key) for old in self._superseded_keys)

    def _record_trace(self, kind: str, now_ms: float, **fields: Any) -> None:
        rel_ms = round(now_ms - self.t_send_ms, 1) if self.t_send_ms is not None else None
        self.trace_events.append({"kind": kind, "rel_ms": rel_ms, "monotonic_ms": round(now_ms, 1), **fields})

    def consume_cdp_event(self, event: Dict[str, Any], observed_ms: Optional[float] = None) -> None:
        """Process one raw CDP Network.* event."""
        method = event.get("method") or ""
        if not method.startswith("Network."):
            return
        params = event.get("params") or {}
        req_id = params.get("requestId")
        if not req_id:
            return
        now_ms = observed_ms if observed_ms is not None else self._monotonic_ms()

        if method == "Network.requestWillBeSent":
            request = params.get("request") or {}
            url = request.get("url") or ""
            parsed = parse_process_session_url(url)
            if parsed is None:
                return
            http_method = (request.get("method") or "").upper()
            resource_type = params.get("type") or ""
            post_data_len = _extract_post_data_len(request)
            skey = SessionKey(
                target_id=self.target_id,
                sid=parsed["sid"],
                gsessionid=parsed["gsessionid"],
            )
            req_type = parsed["req_type"]
            is_terminate = (
                req_type == "terminate"
                or (
                    req_type is None
                    and http_method == "POST"
                    and resource_type == "Ping"
                    and post_data_len == 0
                    and "TYPE" in parsed["query_keys"]
                )
            )
            is_xmlhttp_get = (
                http_method == "GET"
                and (req_type == "xmlhttp" or (req_type is None and "TYPE" in parsed["query_keys"]))
            )
            is_handshake = (
                http_method == "POST"
                and not is_terminate
                and not skey.sid
                and 0 <= post_data_len <= 20
            )
            is_half_close = (
                http_method == "POST"
                and not is_terminate
                and post_data_len == 40
            )
            is_body_post = (
                http_method == "POST"
                and not is_terminate
                and not is_handshake
                and not is_half_close
                and (post_data_len > 20 or post_data_len == -1)
            )

            meta = {
                "request_id": req_id,
                "http_method": http_method,
                "resource_type": resource_type,
                "post_data_len": post_data_len,
                "req_type": req_type,
                "rid": parsed["rid"],
                "aid": parsed["aid"],
                "ver": parsed["ver"],
                "query_keys": parsed["query_keys"],
                "session_key": skey,
                "is_terminate": is_terminate,
                "is_xmlhttp_get": is_xmlhttp_get,
                "is_handshake": is_handshake,
                "is_half_close": is_half_close,
                "is_body_post": is_body_post,
                "event_time_ms": now_ms,
                "pre_send": self.t_send_ms is None or now_ms < self.t_send_ms,
            }
            self._req_meta[req_id] = meta

            self._record_trace(
                "request",
                now_ms,
                request_id=req_id,
                http_method=http_method,
                resource_type=resource_type,
                post_data_len=post_data_len,
                req_type=req_type,
                rid=parsed["rid"],
                aid=parsed["aid"],
                pre_send=meta["pre_send"],
                role=(
                    "terminate" if is_terminate else
                    "xmlhttp_get" if is_xmlhttp_get else
                    "handshake" if is_handshake else
                    "half_close" if is_half_close else
                    "body_post" if is_body_post else "other"
                ),
                **self.redactor.describe_key(skey),
            )

            # Before send click: only track pre-warmed open GETs; never bind!
            if meta["pre_send"]:
                if is_xmlhttp_get:
                    self._prewarmed_gets[req_id] = skey
                return

            # Post-send handling
            if is_handshake:
                self.last_post_send_handshake_ms = now_ms
                return

            if is_half_close:
                # Section 3: ignore post=40 half-close POST
                return

            if is_terminate:
                self._handle_terminate(req_id, skey, now_ms)
                return

            if is_body_post:
                self._handle_post_send_body_post(req_id, skey, now_ms)
                return

            if is_xmlhttp_get:
                self._handle_post_send_xmlhttp_get(req_id, skey, now_ms)
                return

        elif method == "Network.responseReceived":
            meta = self._req_meta.get(req_id)
            if not meta:
                return
            status = (params.get("response") or {}).get("status")
            meta["status"] = status
            if self.t_send_ms is None or now_ms < self.t_send_ms:
                return
            if meta["is_xmlhttp_get"]:
                self._handle_post_send_get_activity(req_id, meta["session_key"], now_ms, data_len=0, status=status)

        elif method == "Network.dataReceived":
            meta = self._req_meta.get(req_id)
            if not meta:
                return
            data_len = int(params.get("dataLength") or 0)
            if self.t_send_ms is None or now_ms < self.t_send_ms:
                return
            if meta["is_xmlhttp_get"]:
                self._handle_post_send_get_activity(req_id, meta["session_key"], now_ms, data_len=data_len)

        elif method in ("Network.loadingFinished", "Network.loadingFailed"):
            meta = self._req_meta.get(req_id)
            if not meta:
                return
            error_text = params.get("errorText") if method == "Network.loadingFailed" else None
            canceled = bool(params.get("canceled")) if method == "Network.loadingFailed" else False
            if meta["is_xmlhttp_get"]:
                self._prewarmed_gets.pop(req_id, None)
            if self.t_send_ms is None or now_ms < self.t_send_ms:
                return
            if meta["is_xmlhttp_get"]:
                self._handle_get_closed(
                    req_id,
                    meta["session_key"],
                    now_ms,
                    is_failed=(method == "Network.loadingFailed"),
                    error_text=error_text,
                    canceled=canceled,
                )

    def _handle_post_send_body_post(self, req_id: str, skey: SessionKey, now_ms: float) -> None:
        if self.bound_session is not None:
            # Already bound: check if this is a resume POST for current/reconnecting session
            # or a competing second active session (ambiguity).
            if skey.has_identity and self.bound_session.has_identity:
                if self.bound_session.matches(skey):
                    self.bound_session = self.bound_session.merge(skey)
                    return
                if self._is_superseded(skey):
                    return
                if self.awaiting_reconnect:
                    # Full reconnect resume POST (e.g. Run 2 +184176ms after POST post=7)
                    self._adopt_reconnected_session(skey, now_ms, get_request_id=None)
                    return
                # Second distinct active session sending body POST while bound & active
                self.ambiguous = True
                self._record_trace(
                    "session_ambiguous",
                    now_ms,
                    reason="second_body_post_while_bound",
                    request_id=req_id,
                    **self.redactor.describe_key(skey),
                )
            return

        cand = self._find_or_create_candidate(skey, from_baseline=False)
        cand.has_post_send_body_post = True
        if cand.first_body_post_ms is None:
            cand.first_body_post_ms = now_ms
        self._try_bind(now_ms)

    def _handle_post_send_xmlhttp_get(self, req_id: str, skey: SessionKey, now_ms: float) -> None:
        if self.bound_session is not None:
            # Check if this is a new generation rotation or reconnect for the bound session.
            if self._is_superseded(skey):
                return
            same_session = (
                (skey.has_identity and self.bound_session.has_identity and self.bound_session.matches(skey))
                or (not skey.has_identity and not self.bound_session.has_identity)
            )
            same_gsid_rotated_sid = (
                skey.has_identity
                and self.bound_session.has_identity
                and self.bound_session.shares_gsessionid(skey)
                and skey.sid != self.bound_session.sid
            )
            full_reconnect_after_handshake = (
                self.awaiting_reconnect
                and self.last_post_send_handshake_ms is not None
                and (
                    self.current_generation is None
                    or self.current_generation.closed_ms is None
                    or self.last_post_send_handshake_ms >= self.current_generation.closed_ms - 500.0
                )
            )
            if same_session or same_gsid_rotated_sid or full_reconnect_after_handshake:
                self._advance_generation(
                    req_id,
                    skey,
                    now_ms,
                    is_reconnect=(self.awaiting_reconnect or same_gsid_rotated_sid or full_reconnect_after_handshake),
                )
                return
            return

        cand = self._find_or_create_candidate(skey, from_baseline=False)
        cand.active_get_request_id = req_id
        cand.get_created_ms = now_ms
        cand.has_post_send_get_activity = True
        self._try_bind(now_ms)

    def _handle_post_send_get_activity(
        self,
        req_id: str,
        skey: SessionKey,
        now_ms: float,
        *,
        data_len: int = 0,
        status: Optional[int] = None,
    ) -> None:
        if self.bound_session is not None:
            if self.current_generation and self.current_generation.get_request_id == req_id:
                if status is not None:
                    self.current_generation.response_status = status
                if data_len > 0:
                    self.current_generation.post_send_data_bytes += data_len
                    self.current_generation.post_send_data_chunks += 1
            return

        # Pre-bind: update candidate matching this GET
        cand = None
        for c in self._candidates:
            if c.active_get_request_id == req_id:
                cand = c
                break
        if cand is None:
            cand = self._find_candidate(skey)
        if cand is None:
            return
        if cand.active_get_request_id is None:
            cand.active_get_request_id = req_id
        cand.has_post_send_get_activity = True
        if data_len > 0:
            cand.post_send_data_bytes += data_len
            cand.post_send_data_chunks += 1
        self._try_bind(now_ms)

    def _try_bind(self, now_ms: float) -> None:
        if self.bound_session is not None:
            return
        # Check for multiple distinct post-send body-POST candidates -> ambiguous!
        body_cands = [c for c in self._candidates if c.has_post_send_body_post]
        if len(body_cands) > 1:
            self.ambiguous = True
            self._record_trace("session_ambiguous", now_ms, candidate_count=len(body_cands))
            return

        ready = [
            c
            for c in body_cands
            if c.active_get_request_id is not None
        ]
        if len(ready) != 1:
            return

        chosen = ready[0]
        self.bound_session = chosen.key
        self.bound_at_ms = now_ms
        self.bound_mode = "session_key" if chosen.key.has_identity else "request_chain_fallback"
        gen0 = GenerationRecord(
            generation=0,
            get_request_id=chosen.active_get_request_id,
            session_key=chosen.key,
            created_ms=chosen.get_created_ms or now_ms,
            post_send_data_bytes=chosen.post_send_data_bytes,
            post_send_data_chunks=chosen.post_send_data_chunks,
        )
        self.generations.append(gen0)
        self.current_generation = gen0

        # Mark any other baseline sessions as superseded so their late terminates are rejected.
        for bkey in self.baseline_session_keys:
            if bkey.has_identity and not (chosen.key.has_identity and chosen.key.matches(bkey)):
                self._superseded_keys.append(bkey)

        self._record_trace(
            "session_bound",
            now_ms,
            generation=0,
            get_request_id=gen0.get_request_id,
            bound_mode=self.bound_mode,
            reused_prewarmed_get=chosen.from_baseline,
            **self.redactor.describe_key(chosen.key),
        )

    def _adopt_reconnected_session(
        self,
        new_key: SessionKey,
        now_ms: float,
        *,
        get_request_id: Optional[str],
    ) -> None:
        if self.bound_session and self.bound_session.has_identity:
            if not (new_key.has_identity and self.bound_session.matches(new_key)):
                self._superseded_keys.append(self.bound_session)
                self.bound_session = new_key
            else:
                self.bound_session = self.bound_session.merge(new_key)

    def _advance_generation(
        self,
        req_id: str,
        skey: SessionKey,
        now_ms: float,
        *,
        is_reconnect: bool,
    ) -> None:
        if self.bound_session is not None:
            if skey.has_identity and self.bound_session.has_identity:
                if not self.bound_session.matches(skey):
                    self._superseded_keys.append(self.bound_session)
                    self.bound_session = skey
                else:
                    self.bound_session = self.bound_session.merge(skey)
            elif skey.has_identity:
                self.bound_session = skey

        next_gen_num = (self.current_generation.generation + 1) if self.current_generation else 0
        if self.current_generation and self.current_generation.closed_ms is None:
            self.current_generation.closed_ms = now_ms
            self.current_generation.close_reason = "rotated_to_new_generation"

        new_gen = GenerationRecord(
            generation=next_gen_num,
            get_request_id=req_id,
            session_key=self.bound_session or skey,
            created_ms=now_ms,
        )
        self.generations.append(new_gen)
        self.current_generation = new_gen
        self.awaiting_reconnect = False
        self.reconnect_grace_deadline_ms = None
        self.reconnect_grace_expired = False

        if is_reconnect:
            self.reconnect_count += 1
            self.reconnect_timestamps_ms.append(now_ms)
            window_start = now_ms - self.config.reconnect_storm_window_ms
            recent = [t for t in self.reconnect_timestamps_ms if t >= window_start]
            self.reconnect_timestamps_ms = recent
            if len(recent) >= self.config.reconnect_storm_count:
                self.reconnect_storm = True

        # Per Section 6: new same-session generation invalidates any pending terminate
        if self.terminate_accepted:
            self.terminate_accepted = False
            self.terminate_at_ms = None
            self.terminate_request_id = None
            self.terminate_generation = None
            self._new_generation_since_terminate = True

        self._record_trace(
            "generation_advanced",
            now_ms,
            generation=next_gen_num,
            get_request_id=req_id,
            is_reconnect=is_reconnect,
            reconnect_count=self.reconnect_count,
            reconnect_storm=self.reconnect_storm,
            **self.redactor.describe_key(new_gen.session_key),
        )

    def _handle_get_closed(
        self,
        req_id: str,
        skey: SessionKey,
        now_ms: float,
        *,
        is_failed: bool,
        error_text: Optional[str],
        canceled: bool,
    ) -> None:
        # Check abort corroboration right after accepted terminate (Section 3: within 1000ms)
        if (
            self.terminate_accepted
            and is_failed
            and error_text == "net::ERR_ABORTED"
            and self.current_generation is not None
            and self.current_generation.get_request_id == req_id
            and self.terminate_at_ms is not None
        ):
            delta = now_ms - self.terminate_at_ms
            if 0 <= delta <= self.config.terminate_abort_corroboration_ms:
                self.terminate_abort_corroborated = True
                self.terminate_abort_delta_ms = round(delta, 1)
                self._record_trace(
                    "terminate_abort_corroborated",
                    now_ms,
                    request_id=req_id,
                    delta_ms=self.terminate_abort_delta_ms,
                    generation=self.current_generation.generation,
                )
            return

        if self.current_generation is None:
            return

        # Section 2.2: old generation late events never alter current generation state
        if self.current_generation.get_request_id != req_id:
            return

        if self.terminate_accepted:
            return

        self.current_generation.closed_ms = now_ms
        self.current_generation.close_reason = (
            f"loadingFailed:{error_text}" if is_failed else "loadingFinished"
        )
        self.awaiting_reconnect = True
        self.reconnect_grace_deadline_ms = now_ms + self.config.reconnect_grace_ms
        self._record_trace(
            "generation_closed",
            now_ms,
            generation=self.current_generation.generation,
            request_id=req_id,
            close_reason=self.current_generation.close_reason,
            canceled=canceled,
            awaiting_reconnect=True,
        )

    def _handle_terminate(self, req_id: str, skey: SessionKey, now_ms: float) -> None:
        reason: Optional[str] = None
        if self.t_send_ms is None or now_ms < self.t_send_ms:
            reason = "pre_send_terminate"
        elif self.bound_session is None or self.current_generation is None:
            reason = "unbound_termination"
        elif self._is_superseded(skey):
            reason = "superseded_session_terminate"
        elif skey.has_identity and self.bound_session.has_identity and not self.bound_session.matches(skey):
            reason = "session_key_mismatch"
        elif (
            self.last_post_send_handshake_ms is not None
            and self.last_post_send_handshake_ms > self.current_generation.created_ms
        ):
            reason = "later_generation_handshake_exists"
        elif not self._has_post_send_stream_evidence():
            reason = "missing_post_send_stream_data"

        if reason is not None:
            rec = {
                "request_id": req_id,
                "reason": reason,
                "rel_ms": round(now_ms - self.t_send_ms, 1) if self.t_send_ms is not None else None,
                **self.redactor.describe_key(skey),
            }
            self.rejected_terminates.append(rec)
            self._record_trace("terminate_rejected", now_ms, **rec)
            return

        # Accepted terminate for current bound session & generation!
        self.terminate_accepted = True
        self.terminate_at_ms = now_ms
        self.terminate_request_id = req_id
        self.terminate_generation = self.current_generation.generation
        self._new_generation_since_terminate = False
        self._record_trace(
            "terminate_accepted",
            now_ms,
            request_id=req_id,
            generation=self.current_generation.generation,
            bound_mode=self.bound_mode,
            **self.redactor.describe_key(skey),
        )

    def _has_post_send_stream_evidence(self) -> bool:
        """Require at least one post-send downstream data chunk across bound generations."""
        return any(g.post_send_data_chunks > 0 for g in self.generations)

    def check_reconnect_grace(self, now_ms: float) -> bool:
        """Return True if reconnect grace just expired (marks network degraded, not DONE)."""
        if (
            self.awaiting_reconnect
            and self.reconnect_grace_deadline_ms is not None
            and now_ms >= self.reconnect_grace_deadline_ms
            and not self.reconnect_grace_expired
        ):
            self.reconnect_grace_expired = True
            self._record_trace(
                "reconnect_grace_expired",
                now_ms,
                generation=self.current_generation.generation if self.current_generation else None,
            )
            return True
        return False

    def consume_new_generation_invalidation(self) -> bool:
        if self._new_generation_since_terminate:
            self._new_generation_since_terminate = False
            return True
        return False

    def summary(self) -> Dict[str, Any]:
        return {
            "bound": self.bound_session is not None,
            "bound_mode": self.bound_mode,
            "bound_session": self.redactor.describe_key(self.bound_session),
            "generation_count": len(self.generations),
            "current_generation": self.current_generation.generation if self.current_generation else None,
            "reconnect_count": self.reconnect_count,
            "reconnect_storm": self.reconnect_storm,
            "reconnect_grace_expired": self.reconnect_grace_expired,
            "terminate_accepted": self.terminate_accepted,
            "terminate_request_id": self.terminate_request_id,
            "terminate_generation": self.terminate_generation,
            "terminate_abort_corroborated": self.terminate_abort_corroborated,
            "terminate_abort_delta_ms": self.terminate_abort_delta_ms,
            "rejected_terminates": list(self.rejected_terminates),
        }


@dataclass
class DomProbeSnapshot:
    """Zero-reflow DOM probe result (textContent.length only, no innerText!)."""

    url: str
    answers_count: int
    bound: bool
    panel_present: bool
    panel_busy: Optional[str]  # expected "true" | "false" once panel exists
    text_content_len: int
    stop_present: bool = False  # diagnostic only
    copy_present: bool = False  # diagnostic only
    dialogs: bool = False
    captcha: bool = False
    quota: bool = False
    account_ok: bool = True
    wrong_account: bool = False
    unexplained_active_step: bool = False
    eval_ms: float = 0.0


@dataclass
class ReadbackResult:
    """Single-shot atomic full readback of current turn panel."""

    bound: bool
    panel_present: bool
    panel_busy: Optional[str]
    text_content_len: int
    inner_text_len: int
    markdown_text: str
    eval_ms: float = 0.0


class PageDriverPort(Protocol):
    """Abstract runtime port so WaitDoneStateMachine works with real CDP or test harnesses."""

    def pump_network_events(self, duration_ms: float) -> Tuple[List[Dict[str, Any]], bool]:
        """Drain CDP network events for up to duration_ms.

        Returns (events, network_stream_healthy).
        """

    def probe_dom_fast(self, baseline_turns: int, marker: str) -> DomProbeSnapshot:
        """Zero-reflow DOM probe reading textContent.length and aria-busy."""

    def read_full_current_turn_once(self, baseline_turns: int, marker: str) -> ReadbackResult:
        """Atomic single-shot readback returning rendered Markdown + textContent_len."""


class AdapterBrokenError(RuntimeError):
    """Structural adapter failure (must report explicitly, never silently downgrade)."""


class SafetyStopError(RuntimeError):
    """CAPTCHA, usage limit, account mismatch, or confirmation dialog detected."""


@dataclass
class WaitResult:
    """Structured outcome of wait_done state machine."""

    state: str  # "done" | "unknown" | "adapter_broken" | "safety_stop"
    reason: Optional[str] = None
    answer: Optional[str] = None
    milestones: Dict[str, Any] = field(default_factory=dict)
    session_summary: Dict[str, Any] = field(default_factory=dict)
    gateway_events: List[Dict[str, Any]] = field(default_factory=list)
    trace_events: List[Dict[str, Any]] = field(default_factory=list)


def _is_expected_gemini_url(initial_url: str, current_url: str, locked_conv_url: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Allow normal /app -> /app/<conv_id> transition; reject off-app or cross-conv navigation."""
    if not current_url:
        return False, locked_conv_url
    parsed = urllib.parse.urlsplit(current_url)
    if parsed.hostname != "gemini.google.com":
        return False, locked_conv_url
    path = parsed.path.rstrip("/")
    if path == "/app":
        if locked_conv_url is not None:
            # Navigated backwards from assigned conversation back to /app
            return False, locked_conv_url
        return True, None
    if path.startswith("/app/"):
        conv_url = f"https://gemini.google.com{path}"
        if locked_conv_url is None:
            return True, conv_url
        return conv_url == locked_conv_url, locked_conv_url
    return False, locked_conv_url


class WaitDoneStateMachine:
    """State machine implementing block5-stage2-design.md Section 6."""

    def __init__(
        self,
        *,
        task_id: str,
        target_id: str,
        baseline_turns: int,
        baseline_url: str,
        marker: str,
        driver: PageDriverPort,
        tracker: WebChannelSessionTracker,
        telemetry_sub: Optional[GatewaySubscription] = None,
        config: WaitConfig = WaitConfig(),
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
        sleep_ms_fn: Callable[[float], None] = lambda ms: time.sleep(max(0.0, ms) / 1000.0),
        progress_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    ) -> None:
        self.task_id = task_id
        self.target_id = target_id
        self.baseline_turns = baseline_turns
        self.baseline_url = baseline_url
        self.marker = marker
        self.driver = driver
        self.tracker = tracker
        self.telemetry_sub = telemetry_sub
        self.config = config
        self._monotonic_ms = monotonic_ms_fn
        self._sleep_ms = sleep_ms_fn
        self._progress_cb = progress_cb

        # Gateway tool call state
        self._in_flight: Set[str] = set()
        self._telemetry_gap: bool = False
        self._telemetry_gap_reason: Optional[str] = None
        self._gateway_log: List[Dict[str, Any]] = []

        # CDP network stream availability
        self._network_lost_since_ms: Optional[float] = None
        # Account guard post-send retry window (Section 9)
        self._account_not_ok_since_ms: Optional[float] = None
        self._account_retry_attempt: int = 0

        # Navigation lock
        self._locked_conv_url: Optional[str] = None
        _, self._locked_conv_url = _is_expected_gemini_url(baseline_url, baseline_url, None)

        # Milestone timestamps (all relative to t_send_ms in output)
        self._t_send_ms: float = tracker.t_send_ms if tracker.t_send_ms is not None else monotonic_ms_fn()
        self._milestones: Dict[str, Any] = {
            "t_send_monotonic_ms": round(self._t_send_ms, 1),
            "bound_rel_ms": None,
            "terminate_rel_ms": None,
            "busy_false_rel_ms": None,
            "stable_samples": [],
            "readback_rel_ms": None,
            "done_rel_ms": None,
            "max_probe_eval_ms": 0.0,
            "readback_eval_ms": None,
            "readback_text_content_len": None,
            "readback_inner_text_len": None,
            "readback_markdown_len": None,
            "stop_present_at_done": None,
            "copy_present_at_done": None,
            "telemetry_enabled": telemetry_sub is not None,
        }

    def _emit(self, event: str, **fields: Any) -> None:
        if self._progress_cb:
            self._progress_cb(event, fields)

    def _rel_ms(self, now_ms: float) -> float:
        return round(now_ms - self._t_send_ms, 1)

    def _poll_gateway(self) -> bool:
        """Drain gateway telemetry events. Returns True if a new tool started or gap occurred."""
        if self.telemetry_sub is None:
            return False
        res = self.telemetry_sub.poll()
        new_activity = False
        for ev in res.events:
            if ev.task_id != self.task_id:
                continue
            self._gateway_log.append(
                {
                    "task_id": ev.task_id,
                    "call_id": ev.call_id,
                    "phase": ev.phase,
                    "rel_ms": self._rel_ms(ev.observed_at_monotonic_ms),
                    "tool_hint": ev.tool_hint,
                }
            )
            if ev.phase == "started":
                self._in_flight.add(ev.call_id)
                new_activity = True
                self._emit("gateway_tool_started", call_id=ev.call_id, tool_hint=ev.tool_hint)
            elif ev.phase in ("finished", "failed"):
                # Unmatched terminal event does not underflow (Section 4)
                self._in_flight.discard(ev.call_id)
                self._emit("gateway_tool_terminal", call_id=ev.call_id, phase=ev.phase)
        if res.gap_detected or res.health != "available":
            if not self._telemetry_gap:
                new_activity = True
                self._emit("gateway_telemetry_gap", reason=res.gap_reason or "unavailable")
            self._telemetry_gap = True
            self._telemetry_gap_reason = res.gap_reason or "unavailable"
        else:
            if self._telemetry_gap:
                self._telemetry_gap = False
                self._telemetry_gap_reason = None
        return new_activity

    def _has_tool_veto(self) -> bool:
        if self.telemetry_sub is None:
            return False
        return self._telemetry_gap or bool(self._in_flight)

    def _pump_network(self, duration_ms: float) -> Optional[WaitResult]:
        events, healthy = self.driver.pump_network_events(duration_ms)
        now_ms = self._monotonic_ms()
        for ev in events:
            self.tracker.consume_cdp_event(ev, observed_ms=now_ms)
        if self.tracker.check_reconnect_grace(now_ms):
            self._emit("network_reconnect_grace_expired", rel_ms=self._rel_ms(now_ms))

        if not healthy:
            if self._network_lost_since_ms is None:
                self._network_lost_since_ms = now_ms
                self._emit("cdp_network_stream_lost", rel_ms=self._rel_ms(now_ms))
            elif now_ms - self._network_lost_since_ms > self.config.network_stream_lost_ms:
                return self._finish("unknown", "network_unavailable")
        else:
            self._network_lost_since_ms = None
        return None

    def _probe_dom_checked(self) -> Tuple[Optional[DomProbeSnapshot], Optional[WaitResult]]:
        try:
            snap = self.driver.probe_dom_fast(self.baseline_turns, self.marker)
        except AdapterBrokenError as exc:
            return None, self._finish("adapter_broken", str(exc))
        except Exception as exc:
            return None, self._finish("adapter_broken", f"dom_probe_exception:{exc}")

        if snap.eval_ms > self._milestones["max_probe_eval_ms"]:
            self._milestones["max_probe_eval_ms"] = round(snap.eval_ms, 2)

        if snap.dialogs:
            return None, self._finish("safety_stop", "confirmation_blocked: confirmation dialog detected; not clicked")
        if snap.captcha or snap.quota:
            return None, self._finish("safety_stop", "safety_stop: captcha or usage limit detected; stopped without retry")
        if snap.wrong_account:
            return None, self._finish("safety_stop", "account_guard: unexpected or forbidden account")
        if not snap.account_ok:
            now_ms = self._monotonic_ms()
            if self.config.account_guard_retry_ms <= 0:
                return None, self._finish("safety_stop", "account_guard: unexpected or forbidden account")
            if self._account_not_ok_since_ms is None:
                self._account_not_ok_since_ms = now_ms
            elapsed_acct = now_ms - self._account_not_ok_since_ms
            if elapsed_acct >= self.config.account_guard_retry_ms:
                return None, self._finish("safety_stop", "account_guard_not_ready: page account marker not ready")
            self._account_retry_attempt += 1
            self._emit("account_guard_retry", attempt=self._account_retry_attempt, elapsed_ms=int(elapsed_acct), reason="account_marker_pending")
            return snap, None
        self._account_not_ok_since_ms = None
        self._account_retry_attempt = 0

        ok_url, new_lock = _is_expected_gemini_url(self.baseline_url, snap.url, self._locked_conv_url)
        if not ok_url:
            return None, self._finish(
                "adapter_broken",
                f"adapter_broken: unexpected target navigation ({snap.url})",
            )
        self._locked_conv_url = new_lock

        if snap.answers_count < self.baseline_turns:
            return None, self._finish(
                "adapter_broken",
                f"adapter_broken: turn baseline regressed ({snap.answers_count} < {self.baseline_turns})",
            )
        return snap, None

    def _finish(self, state: str, reason: Optional[str] = None, answer: Optional[str] = None) -> WaitResult:
        now_ms = self._monotonic_ms()
        if state == "done":
            self._milestones["done_rel_ms"] = self._rel_ms(now_ms)
        return WaitResult(
            state=state,
            reason=reason,
            answer=answer,
            milestones=dict(self._milestones),
            session_summary=self.tracker.summary(),
            gateway_events=list(self._gateway_log),
            trace_events=list(self.tracker.trace_events),
        )

    def run(self) -> WaitResult:
        t0 = self._t_send_ms
        deadline = t0 + self.config.turn_timeout_ms
        bind_deadline = t0 + self.config.bind_timeout_ms

        state = "BINDING"
        bound_reported = False
        last_dom_check_ms = t0
        last_heartbeat_ms = t0
        busy_false_deadline: Optional[float] = None
        flush_deadline: Optional[float] = None
        stable_lengths: List[int] = []
        last_sample_ms: float = 0.0

        # Initial telemetry drain (catches immediate late-subscribe / unavailable health)
        self._poll_gateway()

        while True:
            now_ms = self._monotonic_ms()
            if now_ms >= deadline:
                if state == "WAITING_TOOL" or self._has_tool_veto():
                    return self._finish("unknown", "tool_still_in_flight")
                return self._finish("unknown", "turn_timeout")

            if now_ms - last_heartbeat_ms >= 30000.0:
                last_heartbeat_ms = now_ms
                self._emit(
                    "wait_heartbeat",
                    state=state,
                    elapsed_ms=self._rel_ms(now_ms),
                    bound=self.tracker.bound_session is not None,
                    generation=(
                        self.tracker.current_generation.generation
                        if self.tracker.current_generation
                        else None
                    ),
                    in_flight_tools=len(self._in_flight),
                )

            # 1. Drain gateway telemetry
            new_tool_event = self._poll_gateway()

            # 2. Drain CDP network events
            pump_slice = 50.0 if state in ("BINDING", "WAITING_GENERATION", "WAITING_TOOL") else 25.0
            net_err = self._pump_network(pump_slice)
            if net_err is not None:
                return net_err
            now_ms = self._monotonic_ms()

            # While CDP network stream is disconnected (waiting up to network_stream_lost_ms),
            # never silently fall back to DOM-only or misclassify transport drop as adapter_broken.
            if self._network_lost_since_ms is not None:
                continue

            if self.tracker.ambiguous:
                return self._finish("unknown", "session_ambiguous")

            if not bound_reported and self.tracker.bound_session is not None:
                bound_reported = True
                self._milestones["bound_rel_ms"] = self._rel_ms(self.tracker.bound_at_ms or now_ms)
                self._emit(
                    "session_bound",
                    rel_ms=self._milestones["bound_rel_ms"],
                    **self.tracker.summary()["bound_session"],
                )
                if state == "BINDING":
                    state = "WAITING_GENERATION"

            # 3. State dispatch
            if state == "BINDING":
                if now_ms >= bind_deadline and self.tracker.bound_session is None:
                    return self._finish("unknown", "session_unbound")
                if now_ms - last_dom_check_ms >= self.config.sample_interval_ms:
                    last_dom_check_ms = now_ms
                    _, dom_err = self._probe_dom_checked()
                    if dom_err is not None:
                        return dom_err
                continue

            if state == "WAITING_GENERATION":
                if self.tracker.terminate_accepted:
                    self._milestones["terminate_rel_ms"] = self._rel_ms(
                        self.tracker.terminate_at_ms or now_ms
                    )
                    self._emit(
                        "terminate_observed",
                        rel_ms=self._milestones["terminate_rel_ms"],
                        generation=self.tracker.terminate_generation,
                    )
                    state = "FLUSHING"
                    busy_false_deadline = now_ms + self.config.busy_false_timeout_ms
                    flush_deadline = now_ms + self.config.flush_timeout_ms
                    stable_lengths = []
                    continue
                if now_ms - last_dom_check_ms >= 500.0:
                    last_dom_check_ms = now_ms
                    _, dom_err = self._probe_dom_checked()
                    if dom_err is not None:
                        return dom_err
                continue

            if state == "FLUSHING":
                if self.tracker.consume_new_generation_invalidation():
                    state = "WAITING_GENERATION"
                    stable_lengths = []
                    continue
                if self._has_tool_veto():
                    state = "WAITING_TOOL"
                    stable_lengths = []
                    continue
                state = "WAITING_DOM"
                # Fall through directly into WAITING_DOM on same tick

            if state == "WAITING_TOOL":
                if self.tracker.consume_new_generation_invalidation():
                    state = "WAITING_GENERATION"
                    stable_lengths = []
                    continue
                if not self._has_tool_veto():
                    # All tool calls terminal and telemetry gap cleared; re-verify generation & DOM
                    if not self.tracker.terminate_accepted:
                        state = "WAITING_GENERATION"
                        continue
                    now_ms = self._monotonic_ms()
                    busy_false_deadline = min(deadline, now_ms + self.config.busy_false_timeout_ms)
                    flush_deadline = min(deadline, now_ms + self.config.flush_timeout_ms)
                    stable_lengths = []
                    state = "WAITING_DOM"
                    continue
                if now_ms - last_dom_check_ms >= 500.0:
                    last_dom_check_ms = now_ms
                    _, dom_err = self._probe_dom_checked()
                    if dom_err is not None:
                        return dom_err
                continue

            if state == "WAITING_DOM":
                if self.tracker.consume_new_generation_invalidation():
                    state = "WAITING_GENERATION"
                    stable_lengths = []
                    continue
                if new_tool_event or self._has_tool_veto():
                    state = "WAITING_TOOL"
                    stable_lengths = []
                    continue
                if flush_deadline is not None and now_ms >= flush_deadline:
                    return self._finish("unknown", "dom_unstable")

                snap, dom_err = self._probe_dom_checked()
                if dom_err is not None:
                    return dom_err
                assert snap is not None

                if not snap.bound or not snap.panel_present:
                    return self._finish("adapter_broken", "adapter_broken: current turn markdown panel missing after terminate")
                if snap.panel_busy not in ("true", "false"):
                    return self._finish(
                        "adapter_broken",
                        f"adapter_broken: unexpected panel aria-busy={snap.panel_busy!r} after terminate",
                    )

                if snap.panel_busy == "false" and snap.text_content_len > 0:
                    if self._milestones["busy_false_rel_ms"] is None:
                        self._milestones["busy_false_rel_ms"] = self._rel_ms(now_ms)
                        self._emit(
                            "dom_busy_false",
                            rel_ms=self._milestones["busy_false_rel_ms"],
                            text_content_len=snap.text_content_len,
                        )
                    stable_lengths = [snap.text_content_len]
                    self._milestones["stable_samples"] = [
                        {"rel_ms": self._rel_ms(now_ms), "text_content_len": snap.text_content_len, "eval_ms": round(snap.eval_ms, 2)}
                    ]
                    last_sample_ms = now_ms
                    state = "STABILIZING"
                    continue

                # Section 6 hint: 2s busy_false_timeout fails directly without waiting full 10s
                if busy_false_deadline is not None and now_ms >= busy_false_deadline:
                    return self._finish("unknown", "dom_not_settled_after_terminate")

                self._sleep_ms(min(self.config.sample_interval_ms, max(10.0, (busy_false_deadline or deadline) - self._monotonic_ms())))
                continue

            if state == "STABILIZING":
                if self.tracker.consume_new_generation_invalidation():
                    state = "WAITING_GENERATION"
                    stable_lengths = []
                    continue
                if new_tool_event or self._has_tool_veto():
                    state = "WAITING_TOOL"
                    stable_lengths = []
                    continue
                if flush_deadline is not None and now_ms >= flush_deadline:
                    return self._finish("unknown", "dom_unstable")

                # Enforce 200ms spacing between stability samples (3 samples => >=400ms window)
                elapsed_since_sample = now_ms - last_sample_ms
                if elapsed_since_sample < self.config.sample_interval_ms:
                    wait_ms = self.config.sample_interval_ms - elapsed_since_sample
                    net_err = self._pump_network(min(wait_ms, 50.0))
                    if net_err is not None:
                        return net_err
                    remaining = self.config.sample_interval_ms - (self._monotonic_ms() - last_sample_ms)
                    if remaining > 0:
                        self._sleep_ms(min(remaining, 50.0))
                    continue

                snap, dom_err = self._probe_dom_checked()
                if dom_err is not None:
                    return dom_err
                assert snap is not None
                sample_now = self._monotonic_ms()
                last_sample_ms = sample_now

                if not snap.bound or not snap.panel_present:
                    return self._finish("adapter_broken", "adapter_broken: markdown panel vanished during stabilizing")
                if snap.panel_busy not in ("true", "false"):
                    return self._finish(
                        "adapter_broken",
                        f"adapter_broken: unexpected panel aria-busy={snap.panel_busy!r} during stabilizing",
                    )
                if snap.panel_busy != "false":
                    # Busy reverted to true -> return to WAITING_DOM within FLUSH_TIMEOUT
                    stable_lengths = []
                    self._milestones["stable_samples"] = []
                    busy_false_deadline = min(flush_deadline or deadline, sample_now + self.config.busy_false_timeout_ms)
                    state = "WAITING_DOM"
                    continue
                if snap.text_content_len <= 0:
                    stable_lengths = []
                    self._milestones["stable_samples"] = []
                    continue

                if not stable_lengths or snap.text_content_len == stable_lengths[-1]:
                    stable_lengths.append(snap.text_content_len)
                    self._milestones["stable_samples"].append(
                        {"rel_ms": self._rel_ms(sample_now), "text_content_len": snap.text_content_len, "eval_ms": round(snap.eval_ms, 2)}
                    )
                else:
                    # Length changed -> reset stability count
                    stable_lengths = [snap.text_content_len]
                    self._milestones["stable_samples"] = [
                        {"rel_ms": self._rel_ms(sample_now), "text_content_len": snap.text_content_len, "eval_ms": round(snap.eval_ms, 2)}
                    ]

                if len(stable_lengths) < self.config.stable_samples:
                    continue

                # Re-check network & gateway telemetry right before single-shot readback
                if self._poll_gateway() or self._has_tool_veto():
                    state = "WAITING_TOOL"
                    stable_lengths = []
                    continue
                net_err = self._pump_network(10.0)
                if net_err is not None:
                    return net_err
                if self.tracker.consume_new_generation_invalidation():
                    state = "WAITING_GENERATION"
                    stable_lengths = []
                    continue

                # No-telemetry safety shape check (Section 4 paragraph 2)
                if self.telemetry_sub is None and (snap.stop_present or snap.unexplained_active_step):
                    return self._finish("unknown", "unexplained_task_state_without_telemetry")

                self._milestones["stop_present_at_done"] = snap.stop_present
                self._milestones["copy_present_at_done"] = snap.copy_present

                # Single-shot atomic full readback
                try:
                    readback = self.driver.read_full_current_turn_once(self.baseline_turns, self.marker)
                except AdapterBrokenError as exc:
                    return self._finish("adapter_broken", str(exc))
                except Exception as exc:
                    return self._finish("adapter_broken", f"readback_exception:{exc}")

                readback_now = self._monotonic_ms()
                self._milestones["readback_rel_ms"] = self._rel_ms(readback_now)
                self._milestones["readback_eval_ms"] = round(readback.eval_ms, 2)
                self._milestones["readback_text_content_len"] = readback.text_content_len
                self._milestones["readback_inner_text_len"] = readback.inner_text_len
                self._milestones["readback_markdown_len"] = len(readback.markdown_text or "")

                # Verify readback matches stabilized textContent.length (same metric, zero mutation)
                if (
                    not readback.bound
                    or not readback.panel_present
                    or readback.panel_busy != "false"
                    or not (readback.markdown_text or "").strip()
                    or readback.text_content_len != stable_lengths[-1]
                ):
                    return self._finish("unknown", "readback_mismatch")

                # Final veto check
                if self._poll_gateway() or self._has_tool_veto():
                    state = "WAITING_TOOL"
                    stable_lengths = []
                    continue

                return self._finish("done", reason=None, answer=readback.markdown_text)
