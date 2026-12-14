"""Provider-agnostic gateway telemetry interface and concrete adapters.

Per block5-stage2-design.md Section 4:
- GatewayTelemetry.subscribe(task_id) -> event stream / subscription cursor
- GatewayEvent(task_id, call_id, phase, observed_at_monotonic_ms)
- GatewayTelemetry.health() -> "available" | "unavailable"

Fail-closed discipline:
- Subscriptions must be established BEFORE sending the prompt.
- Late subscription, missing/unreadable source, truncation/rotation gap,
  malformed lines, or health() == "unavailable" produce a telemetry gap so
  the state machine treats tool execution as UNKNOWN (never DONE).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import json
import os
import time
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence
import urllib.error
import urllib.request

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

VALID_PHASES = ("started", "finished", "failed")
DEFAULT_HEALTH_URL = "http://127.0.0.1:8790/health"


def default_native_events_log(env: Optional[Mapping[str, str]] = None) -> str:
    """Default native telemetry events path for the self-hosted gateway.

    Mirrors ``gateway.config.default_home_dir()`` so page-cli points to the same
    home directory outside any git workspace (portable ``<exe_dir>/data/gateway``
    for frozen bundles; ``%LOCALAPPDATA%\\gemini-page-gateway`` on Windows otherwise).
    """
    from .config import resolve_app_base_dir

    e = env if env is not None else os.environ
    env_home = e.get("GATEWAY_HOME")
    if env_home:
        home = os.path.abspath(env_home)
    else:
        app_dir = resolve_app_base_dir(e)
        if app_dir is not None:
            home = os.path.abspath(os.path.join(app_dir, "data", "gateway"))
        elif os.name == "nt":
            base = e.get("LOCALAPPDATA") or os.path.expanduser("~")
            home = os.path.abspath(os.path.join(base, "gemini-page-gateway"))
        else:
            home = os.path.abspath(os.path.join(os.path.expanduser("~"), ".gemini-page-gateway"))
    return os.path.join(home, "logs", "telemetry_events.jsonl")


DEFAULT_NATIVE_EVENTS_LOG = default_native_events_log()


@dataclass(frozen=True)
class GatewayEvent:
    """Normalized provider-agnostic tool call lifecycle event."""

    task_id: str
    call_id: str
    phase: str  # "started" | "finished" | "failed"
    observed_at_monotonic_ms: float
    tool_hint: Optional[str] = None

    def __post_init__(self) -> None:
        if self.phase not in VALID_PHASES:
            raise ValueError(f"invalid GatewayEvent.phase: {self.phase!r}")


@dataclass
class TelemetryPollResult:
    """Result of draining new gateway telemetry events."""

    events: List[GatewayEvent] = field(default_factory=list)
    health: str = "available"  # "available" | "unavailable"
    gap_detected: bool = False
    gap_reason: Optional[str] = None


class GatewaySubscription(ABC):
    """Active per-task subscription handle."""

    def __init__(self, task_id: str, subscribed_before_send: bool = True) -> None:
        self.task_id = task_id
        self.subscribed_before_send = subscribed_before_send

    @abstractmethod
    def poll(self) -> TelemetryPollResult:
        """Drain newly observed normalized events and current health/gap state."""

    def close(self) -> None:
        """Release any open handles."""


class GatewayTelemetry(ABC):
    """Provider-agnostic optional telemetry interface."""

    @abstractmethod
    def subscribe(
        self, task_id: str, *, before_send: bool = True, from_start: bool = False
    ) -> GatewaySubscription:
        """Subscribe to tool lifecycle events for task_id."""

    @abstractmethod
    def health(self) -> str:
        """Return 'available' or 'unavailable'."""


class GemBridgeAuditSubscription(GatewaySubscription):
    """Tail GemBridge task_gateway_audit.jsonl from pre-send byte offset.

    GemBridge v0.8.0 audit lines look like:
      {"ts": "...", "ip": "...", "method": "POST", "path": "/jobs", "status": 202,
       "detail": {"job_id": "...", "tool": "pytest", ...}}
      {"ts": "...", "ip": "...", "method": "GET", "path": "/v1/files/list", "status": 200,
       "detail": {"path": ".", "count": 10}}
      {"ts": "...", "ip": "...", "method": "POST", "path": "/mcp", "status": 200,
       "detail": {"method": "tools/call", "elapsed_ms": 358}}

    Notes on GemBridge v0.8.0 format:
    - Audit entries do not include task_id; single-flight lock scopes new lines
      appended after the pre-send cursor to the active task_id.
    - Synchronous /v1/* entries and their corresponding POST /mcp tools/call
      are emitted at completion; async /jobs returns 202 at start and later
      completes with POST /mcp tools/call.
    - Any missing file, unreadable error, file truncation (size < cursor),
      malformed JSON line, or unhealthy gateway endpoint triggers gap_detected
      (fail-closed).
    """

    def __init__(
        self,
        telemetry: "GemBridgeAuditTelemetry",
        task_id: str,
        *,
        before_send: bool = True,
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    ) -> None:
        super().__init__(task_id=task_id, subscribed_before_send=before_send)
        self._telemetry = telemetry
        self._monotonic_ms = monotonic_ms_fn
        self._cursor: Optional[int] = None
        self._partial_buf: bytes = b""
        self._seq: int = 0
        self._open_calls: List[str] = []
        self._gap: bool = not before_send
        self._gap_reason: Optional[str] = (
            None if before_send else "late_subscription_after_send"
        )
        self._last_health_check_ms: float = 0.0
        self._cached_health: str = "unavailable"

        # Establish initial cursor snapshot immediately upon subscribe.
        self._init_cursor()

    def _init_cursor(self) -> None:
        if self._gap:
            return
        if self._telemetry.health() != "available":
            self._gap = True
            self._gap_reason = "gateway_health_unavailable_at_subscribe"
            self._cached_health = "unavailable"
            return
        self._cached_health = "available"
        self._last_health_check_ms = self._monotonic_ms()
        try:
            st = os.stat(self._telemetry.audit_log_path)
            self._cursor = st.st_size
        except OSError as exc:
            self._gap = True
            self._gap_reason = f"audit_log_stat_failed:{type(exc).__name__}"
            self._cached_health = "unavailable"

    def _check_health_throttled(self) -> str:
        now = self._monotonic_ms()
        if now - self._last_health_check_ms >= self._telemetry.health_interval_ms:
            self._cached_health = self._telemetry.health()
            self._last_health_check_ms = now
        return self._cached_health

    def poll(self) -> TelemetryPollResult:
        if self._gap:
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason or "telemetry_gap",
            )

        health = self._check_health_throttled()
        if health != "available":
            self._gap = True
            self._gap_reason = "gateway_health_unavailable"
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason,
            )

        assert self._cursor is not None
        path = self._telemetry.audit_log_path
        try:
            st = os.stat(path)
            if st.st_size < self._cursor:
                # File rotated or truncated -> possible missed events -> fail-closed.
                self._gap = True
                self._gap_reason = "audit_log_truncated_or_rotated"
                return TelemetryPollResult(
                    events=[],
                    health="unavailable",
                    gap_detected=True,
                    gap_reason=self._gap_reason,
                )
            if st.st_size == self._cursor:
                return TelemetryPollResult(events=[], health="available", gap_detected=False)

            with open(path, "rb") as f:
                f.seek(self._cursor)
                chunk = f.read()
                self._cursor += len(chunk)
        except OSError as exc:
            self._gap = True
            self._gap_reason = f"audit_log_read_failed:{type(exc).__name__}"
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason,
            )

        data = self._partial_buf + chunk
        lines = data.splitlines(keepends=True)
        complete_lines: List[bytes] = []
        self._partial_buf = b""
        for raw in lines:
            if raw.endswith((b"\n", b"\r")):
                complete_lines.append(raw)
            else:
                self._partial_buf = raw

        events: List[GatewayEvent] = []
        now_ms = self._monotonic_ms()
        for raw in complete_lines:
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                record = json.loads(text)
                if not isinstance(record, dict):
                    raise ValueError("audit record is not a JSON object")
            except ValueError:
                self._gap = True
                self._gap_reason = "audit_log_malformed_json"
                return TelemetryPollResult(
                    events=events,
                    health="unavailable",
                    gap_detected=True,
                    gap_reason=self._gap_reason,
                )
            events.extend(self._normalize_record(record, now_ms))

        return TelemetryPollResult(events=events, health="available", gap_detected=False)

    def _next_call_id(self, prefix: str = "gb") -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _normalize_record(self, record: Dict, now_ms: float) -> List[GatewayEvent]:
        path = str(record.get("path") or "")
        method = str(record.get("method") or "").upper()
        status = record.get("status")
        detail = record.get("detail") if isinstance(record.get("detail"), dict) else {}
        out: List[GatewayEvent] = []

        # Async job submission: POST /jobs status 202 -> explicit started event
        if path == "/jobs" and method == "POST" and status in (200, 201, 202):
            job_id = str(detail.get("job_id") or self._next_call_id("gb-job"))
            self._open_calls.append(job_id)
            out.append(
                GatewayEvent(
                    task_id=self.task_id,
                    call_id=job_id,
                    phase="started",
                    observed_at_monotonic_ms=now_ms,
                    tool_hint=str(detail.get("tool") or path),
                )
            )
            return out

        # Concrete workspace tool endpoints (/v1/files/*, /v1/git/*, etc.)
        if path.startswith("/v1/"):
            # Skip sub-step verify_tool audit records emitted under the same patch call
            if "verify_tool" in detail and self._open_calls:
                return out
            call_id = self._next_call_id("gb-call")
            self._open_calls.append(call_id)
            out.append(
                GatewayEvent(
                    task_id=self.task_id,
                    call_id=call_id,
                    phase="started",
                    observed_at_monotonic_ms=now_ms,
                    tool_hint=path,
                )
            )
            return out

        # MCP tools/call completion line
        if path == "/mcp" and method == "POST" and detail.get("method") == "tools/call":
            phase = "finished" if (isinstance(status, int) and 200 <= status < 400) else "failed"
            if self._open_calls:
                call_id = self._open_calls.pop(0)
            else:
                # Tool call finished without a prior /v1/* or /jobs line (e.g. status check)
                call_id = self._next_call_id("gb-mcp")
                out.append(
                    GatewayEvent(
                        task_id=self.task_id,
                        call_id=call_id,
                        phase="started",
                        observed_at_monotonic_ms=now_ms,
                        tool_hint="mcp:tools/call",
                    )
                )
            out.append(
                GatewayEvent(
                    task_id=self.task_id,
                    call_id=call_id,
                    phase=phase,
                    observed_at_monotonic_ms=now_ms,
                    tool_hint="mcp:tools/call",
                )
            )
            return out

        # Ignore initialize, notifications/initialized, sse, tools/list, unauth_discovery
        return out


class GemBridgeAuditTelemetry(GatewayTelemetry):
    """Legacy GatewayTelemetry adapter for GemBridge's JSONL audit log.

    NOTE: Self-hosted Block 7+/9 ``gemini-page-gateway`` emits native structured
    events to ``<gateway_home>/logs/telemetry_events.jsonl`` (consumed by
    ``StructuredJsonlTelemetry`` / ``--gateway-telemetry native``).
    ``DEFAULT_AUDIT_LOG`` is aligned to that home path to eliminate the stale
    ``lab/gb-home`` default; legacy GemBridge rollback deployments should pass
    ``audit_log_path`` explicitly.
    """

    DEFAULT_AUDIT_LOG = DEFAULT_NATIVE_EVENTS_LOG
    DEFAULT_HEALTH_URL = DEFAULT_HEALTH_URL

    def __init__(
        self,
        audit_log_path: str = DEFAULT_AUDIT_LOG,
        health_url: Optional[str] = DEFAULT_HEALTH_URL,
        health_timeout_s: float = 2.0,
        health_interval_ms: float = 1000.0,
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    ) -> None:
        self.audit_log_path = audit_log_path
        self.health_url = health_url
        self.health_timeout_s = health_timeout_s
        self.health_interval_ms = health_interval_ms
        self._monotonic_ms = monotonic_ms_fn

    def health(self) -> str:
        if not os.path.isfile(self.audit_log_path):
            return "unavailable"
        if not self.health_url:
            return "available"
        try:
            req = urllib.request.Request(self.health_url, method="GET")
            with _NO_PROXY_OPENER.open(req, timeout=self.health_timeout_s) as resp:
                if resp.status != 200:
                    return "unavailable"
                payload = json.loads(resp.read().decode("utf-8", "replace"))
                if isinstance(payload, dict) and payload.get("ok") is True:
                    return "available"
                return "unavailable"
        except (urllib.error.URLError, OSError, ValueError):
            return "unavailable"

    def subscribe(
        self, task_id: str, *, before_send: bool = True, from_start: bool = False
    ) -> GemBridgeAuditSubscription:
        return GemBridgeAuditSubscription(
            self,
            task_id,
            before_send=before_send,
            monotonic_ms_fn=self._monotonic_ms,
        )


class StructuredJsonlSubscription(GatewaySubscription):
    """Subscription for native structured gateway telemetry JSONL (e.g. Block 7 gateway).

    Expected JSONL record format (provider-agnostic native schema):
      {"seq": 1, "task_id": "...", "call_id": "...", "phase": "started"|"finished"|"failed",
       "observed_at_monotonic_ms": 12345.0}

    Enforces strict sequence continuity (`seq`) and pre-send cursoring:
    - Missing sequence numbers (`seq > expected_seq`) trigger gap_detected (fail-closed).
    - Truncation/unreadable/malformed JSON triggers gap_detected (fail-closed).
    - Events for other task_ids are ignored.
    """

    def __init__(
        self,
        telemetry: "StructuredJsonlTelemetry",
        task_id: str,
        *,
        before_send: bool = True,
        from_start: bool = False,
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    ) -> None:
        super().__init__(task_id=task_id, subscribed_before_send=before_send)
        self._telemetry = telemetry
        self._monotonic_ms = monotonic_ms_fn
        self._cursor: Optional[int] = None
        self._partial_buf: bytes = b""
        self._last_seq: Optional[int] = None
        self._gap: bool = not before_send
        self._gap_reason: Optional[str] = (
            None if before_send else "late_subscription_after_send"
        )
        if not self._gap:
            if self._telemetry.health() != "available":
                self._gap = True
                self._gap_reason = "telemetry_unavailable_at_subscribe"
            else:
                try:
                    self._cursor = 0 if from_start else os.stat(self._telemetry.events_path).st_size
                except OSError as exc:
                    self._gap = True
                    self._gap_reason = f"events_stat_failed:{type(exc).__name__}"

    def poll(self) -> TelemetryPollResult:
        if self._gap:
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason or "telemetry_gap",
            )
        if self._telemetry.health() != "available":
            self._gap = True
            self._gap_reason = "telemetry_health_unavailable"
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason,
            )

        assert self._cursor is not None
        try:
            st = os.stat(self._telemetry.events_path)
            if st.st_size < self._cursor:
                self._gap = True
                self._gap_reason = "events_log_truncated"
                return TelemetryPollResult(
                    events=[],
                    health="unavailable",
                    gap_detected=True,
                    gap_reason=self._gap_reason,
                )
            if st.st_size == self._cursor:
                return TelemetryPollResult(events=[], health="available", gap_detected=False)
            with open(self._telemetry.events_path, "rb") as f:
                f.seek(self._cursor)
                chunk = f.read()
                self._cursor += len(chunk)
        except OSError as exc:
            self._gap = True
            self._gap_reason = f"events_read_failed:{type(exc).__name__}"
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason,
            )

        data = self._partial_buf + chunk
        lines = data.splitlines(keepends=True)
        complete: List[bytes] = []
        self._partial_buf = b""
        for raw in lines:
            if raw.endswith((b"\n", b"\r")):
                complete.append(raw)
            else:
                self._partial_buf = raw

        events: List[GatewayEvent] = []
        for raw in complete:
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                rec = json.loads(text)
                if not isinstance(rec, dict):
                    raise ValueError("not an object")
                seq = rec.get("seq")
                if seq is not None:
                    if not isinstance(seq, int):
                        raise ValueError("invalid seq")
                    if self._last_seq is not None and seq != self._last_seq + 1:
                        self._gap = True
                        self._gap_reason = f"sequence_gap:{self._last_seq}->{seq}"
                        return TelemetryPollResult(
                            events=events,
                            health="unavailable",
                            gap_detected=True,
                            gap_reason=self._gap_reason,
                        )
                    self._last_seq = seq
                if rec.get("task_id") != self.task_id:
                    continue
                ev = GatewayEvent(
                    task_id=str(rec["task_id"]),
                    call_id=str(rec["call_id"]),
                    phase=str(rec["phase"]),
                    observed_at_monotonic_ms=float(
                        rec.get("observed_at_monotonic_ms", self._monotonic_ms())
                    ),
                    tool_hint=rec.get("tool_hint"),
                )
                events.append(ev)
            except (ValueError, KeyError, TypeError) as exc:
                self._gap = True
                self._gap_reason = f"malformed_event:{exc}"
                return TelemetryPollResult(
                    events=events,
                    health="unavailable",
                    gap_detected=True,
                    gap_reason=self._gap_reason,
                )

        return TelemetryPollResult(events=events, health="available", gap_detected=False)


class StructuredJsonlTelemetry(GatewayTelemetry):
    """Primary native GatewayTelemetry implementation for self-hosted gateway.

    Consumes native structured GatewayEvent JSONL streams
    (``<gateway_home>/logs/telemetry_events.jsonl``) with sequence-gap detection.
    """

    DEFAULT_EVENTS_LOG = DEFAULT_NATIVE_EVENTS_LOG
    DEFAULT_HEALTH_URL = DEFAULT_HEALTH_URL

    def __init__(
        self,
        events_path: str = DEFAULT_EVENTS_LOG,
        *,
        health_probe: Optional[Callable[[], bool]] = None,
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    ) -> None:
        self.events_path = events_path
        self._health_probe = health_probe
        self._monotonic_ms = monotonic_ms_fn

    def health(self) -> str:
        if not os.path.isfile(self.events_path):
            return "unavailable"
        if self._health_probe is not None:
            try:
                return "available" if self._health_probe() else "unavailable"
            except Exception:
                return "unavailable"
        return "available"

    def subscribe(
        self, task_id: str, *, before_send: bool = True, from_start: bool = False
    ) -> StructuredJsonlSubscription:
        return StructuredJsonlSubscription(
            self,
            task_id,
            before_send=before_send,
            from_start=from_start,
            monotonic_ms_fn=self._monotonic_ms,
        )


class InMemoryGatewaySubscription(GatewaySubscription):
    """Deterministic in-memory subscription for unit & simulation testing."""

    def __init__(
        self,
        telemetry: "InMemoryGatewayTelemetry",
        task_id: str,
        *,
        before_send: bool = True,
        from_start: bool = False,
    ) -> None:
        super().__init__(task_id=task_id, subscribed_before_send=before_send)
        self._telemetry = telemetry
        self._cursor = 0 if from_start else len(telemetry._events)
        self._gap = not before_send
        self._gap_reason = None if before_send else "late_subscription_after_send"

    def poll(self) -> TelemetryPollResult:
        if self._gap:
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._gap_reason,
            )
        if self._telemetry.health() != "available":
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._telemetry.gap_reason or "health_unavailable",
            )
        if self._telemetry.gap_flag:
            return TelemetryPollResult(
                events=[],
                health="unavailable",
                gap_detected=True,
                gap_reason=self._telemetry.gap_reason or "injected_gap",
            )
        new_events = [
            ev
            for ev in self._telemetry._events[self._cursor :]
            if ev.task_id == self.task_id
        ]
        self._cursor = len(self._telemetry._events)
        return TelemetryPollResult(events=new_events, health="available", gap_detected=False)


class InMemoryGatewayTelemetry(GatewayTelemetry):
    """In-memory GatewayTelemetry implementation for fault-injection & testing."""

    def __init__(self, healthy: bool = True) -> None:
        self._healthy = healthy
        self._events: List[GatewayEvent] = []
        self.gap_flag: bool = False
        self.gap_reason: Optional[str] = None

    def set_healthy(self, healthy: bool, reason: Optional[str] = None) -> None:
        self._healthy = healthy
        self.gap_reason = reason

    def inject_gap(self, reason: str = "injected_gap") -> None:
        self.gap_flag = True
        self.gap_reason = reason

    def clear_gap(self) -> None:
        self.gap_flag = False
        self.gap_reason = None

    def push(self, event: GatewayEvent) -> None:
        self._events.append(event)

    def health(self) -> str:
        return "available" if self._healthy else "unavailable"

    def subscribe(
        self, task_id: str, *, before_send: bool = True, from_start: bool = False
    ) -> InMemoryGatewaySubscription:
        return InMemoryGatewaySubscription(
            self, task_id, before_send=before_send, from_start=from_start
        )
