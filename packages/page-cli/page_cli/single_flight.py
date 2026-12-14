"""Cross-process single-flight lock & UNKNOWN queue-hold guard for page-cli.

Contract (Spec Sections 0.2, 2.3.7, 2.12, 5.1, C04, C06):
- Cross-process single-flight: if another process holds the lock, fail fast
  and return retry_after (never blindly queue inside CLI).
- UNKNOWN discipline: when a submitted task ends in UNKNOWN, the queue is NOT
  released (queue_held=True with task_id/target_id/submitted=True persisted).
  New ask calls fail fast until the held task is explicitly resumed
  (`--resume-task-id`) and resolved, or explicitly cleared by an operator.
- Crash recovery (kill -9):
  - in_flight=True with dead PID and submitted=False -> auto-recoverable;
    records `recovered_stale` so CLI emits `stale_state_recovered`.
  - in_flight=True with dead PID and submitted=True -> treated as stale hold;
    new ask fails fast with queue_held (exit 4) and `queue` reports `stale`.
- Resume hardening:
  - Entering resume while queue is held (or stale-submitted) records
    `entered_from_held=True` and persists `submitted=True`.
  - Any resume failure preserves the hold; ONLY DONE releases the queue.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, Optional

if os.name == "nt":
    import msvcrt
else:
    import fcntl

from .state_store import atomic_write_json, is_pid_alive


DEFAULT_RETRY_AFTER_SECONDS = 5


class SingleFlightBusyError(RuntimeError):
    """Raised when the single-flight lock or held UNKNOWN queue rejects a new ask."""

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        retry_after: int = DEFAULT_RETRY_AFTER_SECONDS,
        held_task_id: Optional[str] = None,
        held_target_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.retry_after = retry_after
        self.held_task_id = held_task_id
        self.held_target_id = held_target_id


def default_lock_dir() -> str:
    env_dir = os.environ.get("PAGE_CLI_LOCK_DIR")
    if env_dir:
        return env_dir
    from .config import resolve_home_dir

    return resolve_home_dir()


class SingleFlightGuard:
    """Non-blocking cross-process single-flight lock with persistent queue-hold & crash recovery."""

    def __init__(self, lock_dir: Optional[str] = None, retry_after: int = DEFAULT_RETRY_AFTER_SECONDS) -> None:
        self.lock_dir = os.path.abspath(lock_dir or default_lock_dir())
        self.lock_path = os.path.join(self.lock_dir, "single_flight.lock")
        self.state_path = os.path.join(self.lock_dir, "single_flight_state.json")
        self.retry_after = retry_after
        self._fp = None
        self._acquired = False
        self._queue_held_on_exit = False
        self._active_task_id: Optional[str] = None
        self._active_target_id: Optional[str] = None
        self._hold_reason: Optional[str] = None
        self._submitted: bool = False
        self.entered_from_held: bool = False
        self.prior_hold_reason: Optional[str] = None
        self.prior_hold_target_id: Optional[str] = None
        self.recovered_stale: Optional[Dict[str, Any]] = None

    def read_state(self) -> Dict[str, Any]:
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def acquire(
        self,
        task_id: str,
        *,
        resume_task_id: Optional[str] = None,
        target_id: Optional[str] = None,
        skip_queue_held: bool = False,
    ) -> None:
        os.makedirs(self.lock_dir, exist_ok=True)
        fp = open(self.lock_path, "a+b")
        try:
            if os.name == "nt":
                fp.seek(0, os.SEEK_END)
                if fp.tell() == 0:
                    fp.write(b"0")
                    fp.flush()
                fp.seek(0)
                try:
                    msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    fp.close()
                    state = self.read_state()
                    raise SingleFlightBusyError(
                        f"另一个发送任务正在运行；{self.retry_after} 秒后可重试。",
                        reason="lock_busy",
                        retry_after=self.retry_after,
                        held_task_id=state.get("task_id"),
                        held_target_id=state.get("target_id"),
                    ) from exc
            else:
                try:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    fp.close()
                    state = self.read_state()
                    raise SingleFlightBusyError(
                        f"另一个发送任务正在运行；{self.retry_after} 秒后可重试。",
                        reason="lock_busy",
                        retry_after=self.retry_after,
                        held_task_id=state.get("task_id"),
                        held_target_id=state.get("target_id"),
                    ) from exc
        except SingleFlightBusyError:
            raise

        self._fp = fp
        self._acquired = True
        self.entered_from_held = False
        self.prior_hold_reason = None
        self.prior_hold_target_id = None
        self.recovered_stale = None

        state = self.read_state()
        if not skip_queue_held:
            if state.get("queue_held"):
                held_tid = state.get("task_id")
                held_target = state.get("target_id")
                if not resume_task_id or resume_task_id != held_tid:
                    self._release_os_lock()
                    raise SingleFlightBusyError(
                        f"上一任务 {held_tid} 处于 UNKNOWN（{state.get('reason')}），队列未释放，新发送被拒绝。",
                        reason="queue_held",
                        retry_after=self.retry_after,
                        held_task_id=held_tid,
                        held_target_id=held_target,
                    )
                self.entered_from_held = True
                self.prior_hold_reason = state.get("reason") or "queue_held"
                self.prior_hold_target_id = held_target

            elif state.get("in_flight"):
                # OS lock was just acquired, so previous holder is gone (crash / kill -9).
                stale_pid = state.get("pid")
                stale_submitted = bool(state.get("submitted", False))
                stale_tid = state.get("task_id")
                stale_target = state.get("target_id")
                pid_status = is_pid_alive(stale_pid)
                if stale_submitted:
                    if not resume_task_id or resume_task_id != stale_tid:
                        # Preserve stale state on disk so `queue` reports `stale` (recoverable=False).
                        self._release_os_lock()
                        raise SingleFlightBusyError(
                            f"上一任务 {stale_tid} 在提交后异常中断（stale, pid={stale_pid}），队列未释放，新发送被拒绝。",
                            reason="queue_held",
                            retry_after=self.retry_after,
                            held_task_id=stale_tid,
                            held_target_id=stale_target,
                        )
                    self.entered_from_held = True
                    self.prior_hold_reason = state.get("reason") or "stale_submitted"
                    self.prior_hold_target_id = stale_target
                    self.recovered_stale = {
                        "task_id": stale_tid,
                        "pid": stale_pid,
                        "submitted": True,
                        "pid_alive": pid_status,
                    }
                else:
                    # Pre-submit crash (submitted=False): safe to auto-recover.
                    self.recovered_stale = {
                        "task_id": stale_tid,
                        "pid": stale_pid,
                        "submitted": False,
                        "pid_alive": pid_status,
                    }

        self._active_task_id = task_id
        self._active_target_id = target_id or self.prior_hold_target_id
        self._queue_held_on_exit = False
        self._hold_reason = None
        self._submitted = bool(resume_task_id)

        atomic_write_json(
            self.state_path,
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": self._submitted,
                "task_id": task_id,
                "target_id": self._active_target_id,
                "reason": None,
                "pid": os.getpid(),
                "updated_at": time.time(),
            },
        )

    def update_target(self, target_id: Optional[str]) -> None:
        if not self._acquired or not target_id:
            return
        self._active_target_id = target_id
        atomic_write_json(
            self.state_path,
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": self._submitted,
                "task_id": self._active_task_id,
                "target_id": self._active_target_id,
                "reason": None,
                "pid": os.getpid(),
                "updated_at": time.time(),
            },
        )

    def mark_submitted(self, target_id: Optional[str] = None) -> None:
        """Persist submitted=True right at the send boundary so kill -9 is fail-closed."""
        if not self._acquired:
            return
        self._submitted = True
        if target_id is not None:
            self._active_target_id = target_id
        atomic_write_json(
            self.state_path,
            {
                "in_flight": True,
                "queue_held": False,
                "submitted": True,
                "task_id": self._active_task_id,
                "target_id": self._active_target_id,
                "reason": None,
                "pid": os.getpid(),
                "updated_at": time.time(),
            },
        )

    def mark_hold_queue(
        self,
        reason: str,
        target_id: Optional[str] = None,
        *,
        submitted: bool = True,
    ) -> None:
        """Persist UNKNOWN/post-send queue-hold so subsequent asks cannot overwrite the turn."""
        self._queue_held_on_exit = True
        self._hold_reason = reason
        self._submitted = bool(submitted)
        if target_id is not None:
            self._active_target_id = target_id
        atomic_write_json(
            self.state_path,
            {
                "in_flight": False,
                "queue_held": True,
                "submitted": self._submitted,
                "task_id": self._active_task_id,
                "target_id": self._active_target_id or self.prior_hold_target_id,
                "reason": reason,
                "pid": os.getpid(),
                "updated_at": time.time(),
            },
        )

    def release(self, *, release_queue: bool = True) -> None:
        if not self._acquired:
            return
        if release_queue and not self._queue_held_on_exit:
            atomic_write_json(
                self.state_path,
                {
                    "in_flight": False,
                    "queue_held": False,
                    "submitted": False,
                    "task_id": None,
                    "target_id": None,
                    "reason": None,
                    "pid": None,
                    "updated_at": time.time(),
                },
            )
        self._release_os_lock()

    def force_clear(self, *, reason: str = "operator_manual_clear") -> Dict[str, Any]:
        """Acquire OS lock (bypassing queue_held) and reset persistent queue state to idle."""
        self.acquire(f"clear-{os.getpid()}", skip_queue_held=True)
        try:
            self._queue_held_on_exit = False
            self.release(release_queue=True)
            return self.read_state()
        finally:
            if self._acquired:
                self._release_os_lock()

    def _release_os_lock(self) -> None:
        if not self._acquired or self._fp is None:
            return
        try:
            if os.name == "nt":
                self._fp.seek(0)
                msvcrt.locking(self._fp.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
            self._acquired = False
