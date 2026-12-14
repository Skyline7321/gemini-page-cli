"""Local state storage for page-cli (Spec Sections 2.12, 5.1, C04).

Manages files under <lock_dir>:
- last_task.json: metadata of last submitted task (NEVER stores prompt or answer)
- held_marker.txt: round anchor present ONLY while queue is held (deleted on DONE/clear)
- operator_audit.jsonl: append-only log of operator actions (NEVER stores prompt/answer/file contents)
- inspect_queue_state(): read-only inspection of single_flight_state.json with PID liveness check
"""
from __future__ import annotations

import ctypes
from datetime import datetime
import json
import os
import tempfile
import time
from typing import Any, Dict, Optional

from .adapter_gemini import ADAPTER


FORBIDDEN_AUDIT_KEYS = frozenset(
    {"prompt", "answer", "content", "body", "diff", "file_content", "text", "markdown_text"}
)


class StateStoreError(RuntimeError):
    """Raised when local state lookup fails with a contract classification."""

    def __init__(self, message: str, *, classification: str, reason: Optional[str] = None) -> None:
        super().__init__(message)
        self.classification = classification
        self.reason = reason or classification


def rfc3339_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".st-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if os.name != "nt" or attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_json(path: str, payload: Dict[str, Any]) -> None:
    atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def is_pid_alive(pid: Optional[int]) -> str:
    """Return 'alive', 'dead', or 'unknown' for a process ID."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return "unknown"
    if pid == os.getpid():
        return "alive"
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                err = ctypes.get_last_error()
                return "alive" if err == ERROR_ACCESS_DENIED else "dead"
            try:
                exit_code = ctypes.c_ulong(0)
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                if not ok:
                    return "unknown"
                return "alive" if exit_code.value == STILL_ACTIVE else "dead"
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return "unknown"
    try:
        os.kill(pid, 0)
        return "alive"
    except ProcessLookupError:
        return "dead"
    except PermissionError:
        return "alive"
    except OSError:
        return "unknown"


# ---------------------------------------------------------------------------
# last_task.json
# ---------------------------------------------------------------------------

def last_task_path(lock_dir: str) -> str:
    return os.path.join(os.path.abspath(lock_dir), "last_task.json")


def write_last_task(
    lock_dir: str,
    *,
    task_id: str,
    state: str,
    target_id: Optional[str],
    conversation_url: Optional[str],
    mode: str,
    profile: str,
    telemetry_kind: str,
) -> Dict[str, Any]:
    """Persist metadata for the last submitted task (zero prompt/answer content)."""
    record: Dict[str, Any] = {
        "task_id": str(task_id),
        "state": str(state),
        "target_id": str(target_id) if target_id else None,
        "conversation_url": str(conversation_url) if conversation_url else None,
        "mode": str(mode),
        "profile": str(profile),
        "telemetry_kind": str(telemetry_kind),
        "updated_at": rfc3339_now(),
    }
    atomic_write_json(last_task_path(lock_dir), record)
    return record


def read_last_task(lock_dir: str) -> Optional[Dict[str, Any]]:
    path = last_task_path(lock_dir)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def resolve_continue_last(lock_dir: str, *, current_profile: str) -> Dict[str, Any]:
    """Resolve `--continue last` against last_task.json with profile match enforcement."""
    rec = read_last_task(lock_dir)
    if not rec or rec.get("profile") != current_profile:
        raise StateStoreError(
            "page-cli: 没有可续接的任务记录。",
            classification="no_previous_task",
            reason="no_previous_task",
        )
    conv_url = rec.get("conversation_url")
    if not isinstance(conv_url, str) or not conv_url.strip() or conv_url.rstrip("/") == ADAPTER["url"]:
        raise StateStoreError(
            "page-cli: 上一次任务记录不含具体对话 URL，无法续接。",
            classification="no_previous_task",
            reason="no_previous_conversation",
        )
    return rec


# ---------------------------------------------------------------------------
# held_marker.txt
# ---------------------------------------------------------------------------

def held_marker_path(lock_dir: str) -> str:
    return os.path.join(os.path.abspath(lock_dir), "held_marker.txt")


def write_held_marker(lock_dir: str, marker: str) -> None:
    """Persist short round anchor ONLY while queue is held."""
    clean = (marker or "").strip()[:50]
    if not clean:
        return
    atomic_write_text(held_marker_path(lock_dir), clean + "\n")


def read_held_marker(lock_dir: str) -> Optional[str]:
    path = held_marker_path(lock_dir)
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read().strip()
        return text or None
    except OSError:
        return None


def delete_held_marker(lock_dir: str) -> None:
    path = held_marker_path(lock_dir)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        pass


# ---------------------------------------------------------------------------
# operator_audit.jsonl
# ---------------------------------------------------------------------------

def operator_audit_path(lock_dir: str) -> str:
    return os.path.join(os.path.abspath(lock_dir), "operator_audit.jsonl")


def append_operator_audit(
    lock_dir: str,
    *,
    action: str,
    task_id: Optional[str] = None,
    target_id: Optional[str] = None,
    reason: Optional[str] = None,
    profile: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Append one operator audit entry (sanitized; never writes prompt/answer/file content)."""
    entry: Dict[str, Any] = {
        "ts": rfc3339_now(),
        "action": str(action),
        "task_id": str(task_id) if task_id else None,
        "target_id": str(target_id) if target_id else None,
        "reason": str(reason) if reason else None,
        "profile": str(profile) if profile else None,
        "pid": os.getpid(),
    }
    if extra:
        for k, v in extra.items():
            if k.lower() in FORBIDDEN_AUDIT_KEYS:
                continue
            entry[k] = v
    path = operator_audit_path(lock_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(line)
    return entry


# ---------------------------------------------------------------------------
# Read-only queue state inspection (does NOT acquire OS lock)
# ---------------------------------------------------------------------------

def inspect_queue_state(lock_dir: str) -> Dict[str, Any]:
    """Inspect single_flight_state.json without taking the OS lock."""
    state_path = os.path.join(os.path.abspath(lock_dir), "single_flight_state.json")
    raw: Dict[str, Any] = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if not isinstance(loaded, dict):
                raise ValueError("state root must be a JSON object")
            raw = loaded
        except (OSError, ValueError) as exc:
            raise StateStoreError(
                f"page-cli: 队列状态文件损坏或不可读 ({exc})。",
                classification="internal",
                reason="internal",
            ) from exc

    in_flight = bool(raw.get("in_flight", False))
    queue_held = bool(raw.get("queue_held", False))
    submitted = bool(raw.get("submitted", False))
    pid = raw.get("pid")
    pid_alive = is_pid_alive(pid) if pid is not None else "unknown"

    if queue_held:
        state = "held"
        recoverable = False
    elif in_flight:
        if pid_alive == "dead":
            state = "stale"
            recoverable = not submitted
        else:
            state = "in_flight"
            recoverable = False
    else:
        state = "idle"
        recoverable = False

    return {
        "schema": "page-cli/queue/v1",
        "state": state,
        "in_flight": in_flight,
        "queue_held": queue_held,
        "submitted": submitted,
        "task_id": raw.get("task_id"),
        "target_id": raw.get("target_id"),
        "reason": raw.get("reason"),
        "pid_alive": pid_alive,
        "updated_at": raw.get("updated_at"),
        "lock_held": bool(in_flight and pid_alive == "alive"),
        "recoverable": recoverable,
    }
