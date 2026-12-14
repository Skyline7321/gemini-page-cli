"""Structured JSONL telemetry emitter directly consumable by page-cli's StructuredJsonlTelemetry.

Record format (Block 5 Stage 2 / page_cli.gateway_telemetry.StructuredJsonlSubscription):
  {"seq": 1, "task_id": "...", "call_id": "...", "phase": "started"|"finished"|"failed",
   "observed_at_monotonic_ms": 12345.6, "tool_hint": "gateway_ping", "ts": "...Z"}

Guarantees:
- Creates the events file on startup so StructuredJsonlTelemetry.health() == "available".
- Monotonically increasing, strictly contiguous integer `seq` across calls and restarts.
- Tracks active in-flight calls and last call timestamp for read-only status channel.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import threading
import time
from typing import Callable, Dict, Optional

from .audit import utc_now_iso
from .security import sanitize_actor

VALID_PHASES = ("started", "finished", "failed")


@dataclass(frozen=True)
class TelemetryStatusSnapshot:
    tools_in_flight: bool
    in_flight_count: int
    last_call_at: Optional[str]
    last_seq: int


class TelemetryEmitter:
    """Thread-safe structured JSONL event emitter with strict monotonic seq."""

    def __init__(
        self,
        events_path: Path,
        *,
        monotonic_ms_fn: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    ) -> None:
        self.events_path = Path(events_path)
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self._monotonic_ms = monotonic_ms_fn
        self._lock = threading.Lock()
        self._in_flight: Dict[str, dict[str, str]] = {}
        self._last_call_at: Optional[str] = None
        self._seq: int = self._recover_last_seq()

    def _recover_last_seq(self) -> int:
        if not self.events_path.exists():
            self.events_path.touch()
            return 0
        last_seq = 0
        try:
            with self.events_path.open("r", encoding="utf-8") as f:
                for line in f:
                    text = line.strip()
                    if not text:
                        continue
                    try:
                        rec = json.loads(text)
                    except ValueError:
                        continue
                    if isinstance(rec, dict) and isinstance(rec.get("seq"), int):
                        last_seq = max(last_seq, rec["seq"])
        except OSError:
            pass
        return last_seq

    def emit(
        self,
        *,
        task_id: str,
        call_id: str,
        phase: str,
        tool_hint: Optional[str] = None,
        session_id: Optional[str] = None,
        client_id: Optional[str] = None,
    ) -> dict[str, object]:
        if phase not in VALID_PHASES:
            raise ValueError(f"invalid telemetry phase: {phase!r}")
        if not task_id or not call_id:
            raise ValueError("task_id and call_id must be non-empty strings")

        with self._lock:
            self._seq += 1
            now_iso = utc_now_iso()
            record: dict[str, object] = {
                "seq": self._seq,
                "task_id": str(task_id),
                "call_id": str(call_id),
                "phase": phase,
                "observed_at_monotonic_ms": round(float(self._monotonic_ms()), 3),
                "tool_hint": tool_hint,
                "ts": now_iso,
            }
            if session_id is not None:
                record["session_id"] = sanitize_actor(session_id, max_len=64)
            if client_id is not None:
                record["client_id"] = sanitize_actor(client_id, max_len=128)
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            with self.events_path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()

            self._last_call_at = now_iso
            if phase == "started":
                self._in_flight[call_id] = {
                    "task_id": str(task_id),
                    "tool_hint": str(tool_hint or ""),
                    "started_at": now_iso,
                }
            else:
                self._in_flight.pop(call_id, None)
            return record

    def status_snapshot(self) -> TelemetryStatusSnapshot:
        with self._lock:
            count = len(self._in_flight)
            return TelemetryStatusSnapshot(
                tools_in_flight=count > 0,
                in_flight_count=count,
                last_call_at=self._last_call_at,
                last_seq=self._seq,
            )
