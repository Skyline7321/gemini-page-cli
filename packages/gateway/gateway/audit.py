"""Append-only structured JSONL audit log for auth events and tool execution receipts.

Guarantees:
- Lives outside workspace (in gateway home logs_dir).
- All payloads pass through sanitize_for_log() so no plaintext tokens, codes,
  verifiers, or secrets are ever written to disk.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Mapping, Optional

from .security import SecretRedactor, redact_text, sanitize_actor, sanitize_for_log


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AuditLogger:
    """Thread-safe size-bounded rotating JSONL audit writer."""

    def __init__(
        self,
        path: Path,
        *,
        max_bytes: int = 5 * 1024 * 1024,
        max_backups: int = 3,
        redactor: Optional[SecretRedactor] = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max(1024, int(max_bytes))
        self.max_backups = max(0, int(max_backups))
        self._redactor = redactor
        self._lock = threading.Lock()
        if not self.path.exists():
            self.path.touch()

    def _backup_path(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def _rotate_if_needed_locked(self, incoming_len: int) -> None:
        try:
            current_size = self.path.stat().st_size if self.path.exists() else 0
        except OSError:
            current_size = 0
        if current_size == 0 or current_size + incoming_len <= self.max_bytes:
            return
        if self.max_backups == 0:
            self.path.write_text("", encoding="utf-8")
            return
        oldest = self._backup_path(self.max_backups)
        if oldest.exists():
            try:
                oldest.unlink()
            except OSError:
                pass
        for idx in range(self.max_backups - 1, 0, -1):
            src = self._backup_path(idx)
            dst = self._backup_path(idx + 1)
            if src.exists():
                os.replace(src, dst)
        if self.path.exists():
            os.replace(self.path, self._backup_path(1))

    def log(
        self,
        event: str,
        *,
        ok: bool,
        actor: str = "anonymous",
        ip: Optional[str] = None,
        detail: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": utc_now_iso(),
            "event": sanitize_actor(event, max_len=128, redactor=self._redactor),
            "ok": bool(ok),
            "actor": sanitize_actor(actor, max_len=128, redactor=self._redactor),
        }
        if ip is not None:
            record["ip"] = sanitize_actor(ip, max_len=64, redactor=self._redactor)
        if detail is not None:
            record["detail"] = sanitize_for_log(dict(detail), redactor=self._redactor)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        line_bytes = line.encode("utf-8")
        with self._lock:
            self._rotate_if_needed_locked(len(line_bytes))
            with self.path.open("ab") as f:
                f.write(line_bytes)
                f.flush()
        return record

    def log_tool_receipt(
        self,
        *,
        task_id: str,
        call_id: str,
        tool_name: str,
        actor: str,
        ok: bool,
        started_at: str,
        finished_at: str,
        duration_ms: float,
        args_summary: Mapping[str, Any],
        error: Optional[str] = None,
        changed_files: Optional[list[str]] = None,
        snapshot_id: Optional[str] = None,
        result_digest: Optional[str] = None,
        result_summary: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        detail: dict[str, Any] = {
            "task_id": task_id,
            "call_id": call_id,
            "tool": tool_name,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_ms": round(duration_ms, 2),
            "args_summary": dict(args_summary),
            "changed_files": list(changed_files or []),
            "snapshot_id": snapshot_id,
        }
        if result_digest is not None:
            detail["result_digest"] = result_digest
        if result_summary is not None:
            detail["result_summary"] = dict(result_summary)
        if error is not None:
            # Redact BEFORE truncating so secrets split at the cap boundary cannot leak.
            detail["error"] = redact_text(str(error), redactor=self._redactor)[:512]
        return self.log(
            "tool.receipt",
            ok=ok,
            actor=actor,
            detail=detail,
        )

    def read_events(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        event_type: Optional[str] = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Read recent sanitized audit records in reverse chronological order (newest first)."""
        eff_limit = max(1, min(int(limit), 500))
        eff_offset = max(0, int(offset))
        type_filter = (event_type or "").strip() or None

        candidate_files: list[Path] = [self.path]
        for idx in range(1, self.max_backups + 1):
            bp = self._backup_path(idx)
            if bp.exists():
                candidate_files.append(bp)

        matched: list[dict[str, Any]] = []
        with self._lock:
            for fpath in candidate_files:
                if not fpath.exists():
                    continue
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for raw_line in reversed(lines):
                    if not raw_line.strip():
                        continue
                    try:
                        rec = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    ev_name = str(rec.get("event") or "")
                    if type_filter is not None:
                        if ev_name != type_filter and not ev_name.startswith(type_filter + "."):
                            continue
                    # Defense-in-depth read-side sanitization (CON-R8).
                    matched.append(sanitize_for_log(rec, redactor=self._redactor))

        total = len(matched)
        page = matched[eff_offset : eff_offset + eff_limit]
        return page, total
