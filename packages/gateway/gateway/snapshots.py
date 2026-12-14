"""Block 7-7d workspace snapshot storage, unified diff (C17), and rollback control plane (C25).

Storage layout (S1-R1..S1-R6):
  {gateway_home}/snapshots/{task_id}/{snapshot_id}/
    _meta.json                      # task_id, snapshot_id, created_at, seq, trigger, file_list
    {workspace_relative_path}       # full pre-write file bytes (when existed=True)

Guarantees:
- Lives strictly outside workspace (inside gateway home_dir) with owner-only NTFS/POSIX ACL.
- `fs_write` captures pre-write bytes in memory before atomic write, then persists snapshots
  asynchronously on a dedicated worker thread so file writes are never blocked by snapshot I/O.
- `flush()` provides read-after-write consistency for `/v1/tasks/{task_id}/diff` and
  `/v1/control/rollback`.
- All workspace paths are re-validated through `PathJail` on capture, diff, and rollback.
- Per-`task_id` non-blocking single-flight lock prevents concurrent rollbacks (409 busy).
"""
from __future__ import annotations

import base64
import concurrent.futures
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
from typing import Any, Callable, Optional
import uuid

from .audit import AuditLogger, utc_now_iso
from .path_jail import (
    PathJail,
    PathJailError,
    _is_link_or_reparse,
    is_sensitive_relpath,
    redact_tool_output,
)
from .security import SecretRedactor, apply_owner_only_acl

DEFAULT_DIFF_MAX_BYTES = 262_144  # 256 KB
MAX_DIFF_MAX_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_FILE_BYTES = 2 * 1024 * 1024  # Bound single-file snapshot capture
_META_FILENAME = "_meta.json"
_META_COLLISION_DIR = "_meta_collision_files"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_WIN_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


class SnapshotError(Exception):
    """Base error for snapshot storage, diff, and rollback."""


class SnapshotBadRequestError(SnapshotError):
    """Invalid task_id, snapshot_id, confirm phrase, or query parameter (HTTP 400)."""

    def __init__(self, message: str, *, reason: str = "invalid_request") -> None:
        super().__init__(message)
        self.reason = reason


class SnapshotPathError(SnapshotError):
    """Path violated PathJail or sensitive-file policy (HTTP 403)."""

    def __init__(self, message: str, *, reason: str = "protected_path") -> None:
        super().__init__(message)
        self.reason = reason


class TaskSnapshotNotFoundError(SnapshotError):
    """No snapshots exist for the requested task_id (HTTP 404)."""

    def __init__(self, message: str, *, reason: str = "task_not_found") -> None:
        super().__init__(message)
        self.reason = reason


class SnapshotMissingError(SnapshotError):
    """Requested snapshot_id does not exist under task_id (HTTP 501 per C25-R9)."""

    def __init__(self, message: str, *, reason: str = "snapshot_not_found") -> None:
        super().__init__(message)
        self.reason = reason


class SnapshotBusyError(SnapshotError):
    """Another rollback is already in progress for the same task_id (HTTP 409)."""

    def __init__(self, message: str, *, reason: str = "busy") -> None:
        super().__init__(message)
        self.reason = reason


def validate_snapshot_segment(value: str, *, label: str) -> str:
    """Validate task_id / snapshot_id as a single safe filesystem path segment."""
    if not isinstance(value, str):
        raise SnapshotBadRequestError(f"Invalid {label}: expected string")
    cleaned = value.strip()
    if not cleaned or not _SAFE_ID_RE.match(cleaned):
        raise SnapshotBadRequestError(f"Invalid {label} format: {value!r}")
    if ".." in cleaned or cleaned.startswith(".") or cleaned.endswith("."):
        raise SnapshotBadRequestError(f"Unsafe {label}: {value!r}")
    stem = cleaned.split(".", 1)[0].lower()
    if stem in _WIN_RESERVED_NAMES:
        raise SnapshotBadRequestError(f"Reserved {label}: {value!r}")
    return cleaned


def _is_binary_bytes(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    try:
        data.decode("utf-8", errors="strict")
        return False
    except UnicodeDecodeError:
        return True


def _sha256_16(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def _encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(token: str) -> dict[str, Any]:
    if not isinstance(token, str) or not token.strip() or len(token) > 512:
        raise SnapshotBadRequestError("Invalid pagination cursor", reason="invalid_cursor")
    cleaned = token.strip()
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(cleaned + pad)
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SnapshotBadRequestError(f"Malformed pagination cursor: {exc}", reason="invalid_cursor") from exc
    if not isinstance(obj, dict):
        raise SnapshotBadRequestError("Malformed pagination cursor", reason="invalid_cursor")
    return obj


def _atomic_write_bytes(target_path: Path, data: bytes) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".gw_snap_", dir=str(target_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _slice_utf8_safe(data: bytes, start: int, max_bytes: int) -> tuple[str, int]:
    """Slice UTF-8 bytes from `start` up to `max_bytes` without splitting a multi-byte char."""
    total = len(data)
    if start >= total:
        return "", total
    end = min(total, start + max_bytes)
    if end < total:
        # Step back past UTF-8 continuation bytes (10xxxxxx) so we cut on a codepoint boundary.
        cut = end
        while cut > start and (data[cut] & 0xC0) == 0x80:
            cut -= 1
        if cut > start:
            end = cut
    chunk = data[start:end].decode("utf-8", errors="replace")
    return chunk, end


class SnapshotStore:
    """Manages per-task workspace snapshots, unified diffs (C17), and rollbacks (C25)."""

    def __init__(
        self,
        snapshots_dir: Path,
        path_jail: PathJail,
        audit: AuditLogger,
        *,
        enforce_acl: bool = True,
        redactor: Optional[SecretRedactor] = None,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.snapshots_dir = Path(snapshots_dir).resolve()
        self._jail = path_jail
        self._audit = audit
        self._enforce_acl = bool(enforce_acl)
        self._redactor = redactor
        self._wall_clock = wall_clock

        self._meta_lock = threading.Lock()
        self._seq_counter = 0
        self._tracked_paths: dict[str, set[str]] = {}
        self._pending_futures: dict[str, list[concurrent.futures.Future[Any]]] = {}
        self._rollback_locks: dict[str, threading.Lock] = {}
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="gw-snapshot",
        )
        self._closed = False
        # Optional test-only delay inside rollback critical section to deterministically test 409 busy.
        self._rollback_test_delay_s: float = 0.0

        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        if self._enforce_acl:
            apply_owner_only_acl(self.snapshots_dir, is_dir=True)

    def close(self) -> None:
        self.flush()
        with self._meta_lock:
            self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=False)

    def _task_dir(self, task_id: str) -> Path:
        clean_tid = validate_snapshot_segment(task_id, label="task_id")
        candidate = (self.snapshots_dir / clean_tid).resolve()
        if candidate.parent != self.snapshots_dir:
            raise SnapshotBadRequestError(f"Unsafe task_id path: {task_id!r}")
        return candidate

    def _snapshot_dir(self, task_id: str, snapshot_id: str) -> Path:
        tdir = self._task_dir(task_id)
        clean_sid = validate_snapshot_segment(snapshot_id, label="snapshot_id")
        candidate = (tdir / clean_sid).resolve()
        if candidate.parent != tdir:
            raise SnapshotBadRequestError(f"Unsafe snapshot_id path: {snapshot_id!r}")
        return candidate

    @staticmethod
    def _stored_file_path(snap_dir: Path, rel_posix: str) -> Path:
        if rel_posix == _META_FILENAME:
            target = (snap_dir / _META_COLLISION_DIR / rel_posix).resolve()
        else:
            target = (snap_dir / rel_posix).resolve()
        try:
            target.relative_to(snap_dir.resolve())
        except ValueError as exc:
            raise SnapshotPathError(
                f"Snapshot file path escapes snapshot directory: {rel_posix!r}",
                reason="path_out_of_bounds",
            ) from exc
        return target

    def _next_snapshot_id_locked(self) -> tuple[int, str]:
        self._seq_counter += 1
        seq = self._seq_counter
        ts_ms = int(self._wall_clock() * 1000)
        return seq, f"snap_{seq:06d}_{ts_ms}_{secrets.token_hex(3)}"

    def _get_rollback_lock(self, task_id: str) -> threading.Lock:
        with self._meta_lock:
            lk = self._rollback_locks.get(task_id)
            if lk is None:
                lk = threading.Lock()
                self._rollback_locks[task_id] = lk
            return lk

    def _read_workspace_file_entry(self, rel_posix: str) -> tuple[dict[str, Any], Optional[bytes]]:
        """Capture current workspace file metadata & bytes safely via PathJail."""
        resolved, norm_rel = self._jail.resolve(rel_posix, allow_root=False, must_exist=False)
        if not resolved.exists():
            return (
                {
                    "path": norm_rel,
                    "existed": False,
                    "mtime": None,
                    "size": 0,
                    "sha256_16": None,
                    "binary": False,
                },
                None,
            )
        if resolved.is_dir():
            raise SnapshotPathError(f"Cannot snapshot directory as file: {norm_rel!r}")
        safe_fh, _, norm_rel = self._jail.open_file_safe(norm_rel)
        with safe_fh as fh:
            st = os.fstat(fh.fileno())
            if st.st_size > MAX_SNAPSHOT_FILE_BYTES:
                raise SnapshotError(
                    f"File exceeds snapshot size cap ({st.st_size} > {MAX_SNAPSHOT_FILE_BYTES}): {norm_rel!r}"
                )
            data = fh.read()
        return (
            {
                "path": norm_rel,
                "existed": True,
                "mtime": float(st.st_mtime),
                "size": len(data),
                "sha256_16": _sha256_16(data),
                "binary": _is_binary_bytes(data),
            },
            data,
        )

    def _discover_tracked_paths_locked(self, task_id: str) -> set[str]:
        known = self._tracked_paths.get(task_id)
        if known is not None:
            return set(known)
        # Hydrate from existing on-disk snapshots for restart continuity.
        found: set[str] = set()
        tdir = self.snapshots_dir / task_id
        if tdir.is_dir():
            for child in tdir.iterdir():
                meta_path = child / _META_FILENAME
                if meta_path.is_file():
                    try:
                        meta = json.loads(meta_path.read_text(encoding="utf-8"))
                        for item in meta.get("file_list", []):
                            if isinstance(item, dict) and isinstance(item.get("path"), str):
                                found.add(item["path"])
                    except Exception:
                        pass
        self._tracked_paths[task_id] = set(found)
        return found

    def _persist_snapshot(
        self,
        task_id: str,
        snapshot_id: str,
        seq: int,
        created_at: str,
        trigger: str,
        captured: list[tuple[dict[str, Any], Optional[bytes]]],
    ) -> dict[str, Any]:
        tdir = self._task_dir(task_id)
        sdir = self._snapshot_dir(task_id, snapshot_id)
        tdir.mkdir(parents=True, exist_ok=True)
        sdir.mkdir(parents=True, exist_ok=True)
        if self._enforce_acl:
            apply_owner_only_acl(tdir, is_dir=True)
            apply_owner_only_acl(sdir, is_dir=True)

        file_list: list[dict[str, Any]] = []
        for entry, data in captured:
            rel_posix = entry["path"]
            file_list.append(entry)
            if entry.get("existed") and data is not None:
                dest = self._stored_file_path(sdir, rel_posix)
                _atomic_write_bytes(dest, data)
                if self._enforce_acl:
                    apply_owner_only_acl(dest, is_dir=False)

        meta = {
            "task_id": task_id,
            "snapshot_id": snapshot_id,
            "created_at": created_at,
            "seq": seq,
            "trigger": trigger,
            "file_list": file_list,
        }
        meta_path = sdir / _META_FILENAME
        _atomic_write_bytes(meta_path, (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if self._enforce_acl:
            apply_owner_only_acl(meta_path, is_dir=False)
        return meta

    def capture_pre_write_async(
        self,
        task_id: str,
        rel_posix: str,
        *,
        pre_write_bytes: Optional[bytes] = None,
        pre_write_existed: Optional[bool] = None,
        pre_write_mtime: Optional[float] = None,
        trigger: str = "fs_write",
    ) -> Optional[str]:
        """Capture pre-write file state in memory and persist snapshot asynchronously (S1-R5).

        Returns the allocated `snapshot_id` immediately without blocking the caller on disk I/O.
        """
        try:
            clean_tid = validate_snapshot_segment(task_id, label="task_id")
        except SnapshotBadRequestError:
            clean_tid = "default"

        try:
            _, norm_target = self._jail.resolve(rel_posix, allow_root=False, must_exist=False)
        except PathJailError:
            return None
        if is_sensitive_relpath(norm_target):
            return None

        with self._meta_lock:
            if self._closed:
                return None
            tracked = self._discover_tracked_paths_locked(clean_tid)
            tracked.add(norm_target)
            self._tracked_paths[clean_tid] = set(tracked)
            seq, snap_id = self._next_snapshot_id_locked()

        created_at = utc_now_iso()
        captured: list[tuple[dict[str, Any], Optional[bytes]]] = []

        for path_rel in sorted(tracked):
            if path_rel == norm_target and pre_write_existed is not None:
                if pre_write_existed and pre_write_bytes is not None:
                    entry = {
                        "path": norm_target,
                        "existed": True,
                        "mtime": pre_write_mtime,
                        "size": len(pre_write_bytes),
                        "sha256_16": _sha256_16(pre_write_bytes),
                        "binary": _is_binary_bytes(pre_write_bytes),
                    }
                    captured.append((entry, pre_write_bytes))
                else:
                    entry = {
                        "path": norm_target,
                        "existed": False,
                        "mtime": None,
                        "size": 0,
                        "sha256_16": None,
                        "binary": False,
                    }
                    captured.append((entry, None))
                continue
            try:
                captured.append(self._read_workspace_file_entry(path_rel))
            except Exception:
                # Never break fs_write if an unrelated previously tracked file vanished or is unreadable.
                continue

        fut = self._executor.submit(
            self._persist_snapshot,
            clean_tid,
            snap_id,
            seq,
            created_at,
            trigger,
            captured,
        )
        with self._meta_lock:
            bucket = self._pending_futures.setdefault(clean_tid, [])
            # Prune already-completed futures to keep memory bounded
            bucket[:] = [f for f in bucket if not f.done()]
            bucket.append(fut)
        return snap_id

    def create_snapshot(
        self,
        task_id: str,
        paths: list[str],
        *,
        snapshot_id: Optional[str] = None,
        trigger: str = "manual",
    ) -> dict[str, Any]:
        """Synchronously create a snapshot for explicit workspace relative paths."""
        clean_tid = validate_snapshot_segment(task_id, label="task_id")
        self.flush(clean_tid)
        with self._meta_lock:
            seq, auto_sid = self._next_snapshot_id_locked()
            clean_sid = validate_snapshot_segment(snapshot_id, label="snapshot_id") if snapshot_id else auto_sid
            tracked = self._discover_tracked_paths_locked(clean_tid)

        captured: list[tuple[dict[str, Any], Optional[bytes]]] = []
        seen: set[str] = set()
        for raw_p in paths:
            try:
                _, norm_rel = self._jail.resolve(raw_p, allow_root=False, must_exist=False)
            except PathJailError as exc:
                raise SnapshotPathError(str(exc)) from exc
            if norm_rel in seen:
                continue
            seen.add(norm_rel)
            tracked.add(norm_rel)
            captured.append(self._read_workspace_file_entry(norm_rel))

        with self._meta_lock:
            self._tracked_paths[clean_tid] = set(tracked)

        return self._persist_snapshot(clean_tid, clean_sid, seq, utc_now_iso(), trigger, captured)

    def flush(self, task_id: Optional[str] = None, *, timeout: float = 10.0) -> None:
        """Wait for pending asynchronous snapshot writes to hit disk."""
        with self._meta_lock:
            if task_id is not None:
                futs = list(self._pending_futures.get(task_id, ()))
            else:
                futs = [f for bucket in self._pending_futures.values() for f in bucket]
        if not futs:
            return
        concurrent.futures.wait(futs, timeout=timeout)
        with self._meta_lock:
            if task_id is not None:
                if task_id in self._pending_futures:
                    self._pending_futures[task_id] = [f for f in self._pending_futures[task_id] if not f.done()]
            else:
                for tid in list(self._pending_futures.keys()):
                    self._pending_futures[tid] = [f for f in self._pending_futures[tid] if not f.done()]

    def list_snapshots(self, task_id: str) -> list[dict[str, Any]]:
        """Return ordered snapshot metadata dicts (oldest first) for `task_id`."""
        clean_tid = validate_snapshot_segment(task_id, label="task_id")
        self.flush(clean_tid)
        tdir = self._task_dir(clean_tid)
        if not tdir.is_dir():
            return []
        metas: list[dict[str, Any]] = []
        for child in tdir.iterdir():
            if not child.is_dir() or _is_link_or_reparse(child):
                continue
            meta_path = child / _META_FILENAME
            if not meta_path.is_file() or _is_link_or_reparse(meta_path):
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
                meta.setdefault("task_id", clean_tid)
                meta.setdefault("snapshot_id", child.name)
                meta.setdefault("created_at", "")
                meta.setdefault("seq", 0)
                if not isinstance(meta.get("file_list"), list):
                    meta["file_list"] = []
                metas.append(meta)
            except Exception:
                continue
        metas.sort(key=lambda m: (str(m.get("created_at") or ""), int(m.get("seq") or 0), str(m.get("snapshot_id") or "")))
        return metas

    def _read_snapshot_file_bytes(self, task_id: str, snapshot_id: str, entry: dict[str, Any]) -> Optional[bytes]:
        if not entry.get("existed", True):
            return None
        rel_posix = str(entry.get("path") or "")
        sdir = self._snapshot_dir(task_id, snapshot_id)
        stored = self._stored_file_path(sdir, rel_posix)
        if _is_link_or_reparse(stored) or not stored.is_file():
            return None
        return stored.read_bytes()

    def _read_current_workspace_bytes(self, rel_posix: str) -> Optional[bytes]:
        try:
            resolved, norm_rel = self._jail.resolve(rel_posix, allow_root=False, must_exist=False)
        except PathJailError:
            return None
        if not resolved.exists() or not resolved.is_file():
            return None
        try:
            safe_fh, _, _ = self._jail.open_file_safe(norm_rel)
            with safe_fh as fh:
                return fh.read(MAX_SNAPSHOT_FILE_BYTES + 1)
        except (PathJailError, OSError):
            return None

    def compute_diff(
        self,
        task_id: str,
        *,
        path_filter: Optional[str] = None,
        stat: bool = False,
        max_bytes: int = DEFAULT_DIFF_MAX_BYTES,
        cursor: Optional[str] = None,
    ) -> dict[str, Any]:
        """Compute unified diff & file stats for `task_id` (C17-R1..C17-R9)."""
        clean_tid = validate_snapshot_segment(task_id, label="task_id")

        norm_filter: Optional[str] = None
        if path_filter is not None and str(path_filter).strip():
            try:
                _, norm_filter = self._jail.resolve(str(path_filter).strip(), allow_root=True, must_exist=False)
            except PathJailError as exc:
                raise SnapshotPathError(str(exc), reason="protected_path") from exc

        eff_max_bytes = max(1, min(int(max_bytes), MAX_DIFF_MAX_BYTES))
        cursor_obj = _decode_cursor(cursor) if cursor is not None and str(cursor).strip() else {}

        ordered = self.list_snapshots(clean_tid)
        if not ordered:
            raise TaskSnapshotNotFoundError(
                f"No snapshots found for task_id={clean_tid!r}",
                reason="no_snapshot",
            )

        base_snapshot_id = str(ordered[0]["snapshot_id"])

        # Reconstruct baseline state: first pre-write snapshot entry recorded for each file in this task.
        baseline_map: dict[str, tuple[str, dict[str, Any]]] = {}
        for snap in ordered:
            sid = str(snap["snapshot_id"])
            for item in snap.get("file_list", []):
                if not isinstance(item, dict):
                    continue
                rel = str(item.get("path") or "").strip()
                if not rel or is_sensitive_relpath(rel):
                    continue
                if rel not in baseline_map:
                    baseline_map[rel] = (sid, item)

        # Apply optional PathJail-validated path filter.
        matched_paths: list[str] = []
        for rel in sorted(baseline_map.keys()):
            if norm_filter is None or norm_filter == ".":
                matched_paths.append(rel)
            elif rel == norm_filter or rel.startswith(norm_filter + "/"):
                matched_paths.append(rel)

        files_summary: list[dict[str, Any]] = []
        diff_blocks: list[str] = []

        for rel in matched_paths:
            base_sid, base_entry = baseline_map[rel]
            base_bytes = self._read_snapshot_file_bytes(clean_tid, base_sid, base_entry)
            curr_bytes = self._read_current_workspace_bytes(rel)

            if base_bytes == curr_bytes:
                continue

            if base_bytes is None and curr_bytes is not None:
                status = "added"
            elif base_bytes is not None and curr_bytes is None:
                status = "deleted"
            else:
                status = "modified"

            is_bin = (
                bool(base_entry.get("binary", False))
                or (base_bytes is not None and _is_binary_bytes(base_bytes))
                or (curr_bytes is not None and _is_binary_bytes(curr_bytes))
            )
            if is_bin:
                files_summary.append(
                    {
                        "status": status,
                        "path": rel,
                        "additions": 0,
                        "deletions": 0,
                        "binary": True,
                    }
                )
                continue

            base_text = base_bytes.decode("utf-8", errors="replace") if base_bytes is not None else ""
            curr_text = curr_bytes.decode("utf-8", errors="replace") if curr_bytes is not None else ""
            base_lines = base_text.splitlines()
            curr_lines = curr_text.splitlines()

            from_label = "/dev/null" if status == "added" else f"a/{rel}"
            to_label = "/dev/null" if status == "deleted" else f"b/{rel}"
            udiff_lines = list(
                difflib.unified_diff(
                    base_lines,
                    curr_lines,
                    fromfile=from_label,
                    tofile=to_label,
                    lineterm="",
                )
            )
            additions = sum(1 for ln in udiff_lines if ln.startswith("+") and not ln.startswith("+++"))
            deletions = sum(1 for ln in udiff_lines if ln.startswith("-") and not ln.startswith("---"))

            files_summary.append(
                {
                    "status": status,
                    "path": rel,
                    "additions": additions,
                    "deletions": deletions,
                    "binary": False,
                }
            )
            if not stat and udiff_lines:
                block = f"diff --git a/{rel} b/{rel}\n" + "\n".join(udiff_lines) + "\n"
                diff_blocks.append(redact_tool_output(block, redactor=self._redactor))

        if stat:
            file_offset = cursor_obj.get("file_offset", 0)
            if not isinstance(file_offset, int) or isinstance(file_offset, bool) or file_offset < 0:
                raise SnapshotBadRequestError("Invalid file_offset in cursor", reason="invalid_cursor")
            return {
                "state": "ok",
                "task_id": clean_tid,
                "base_snapshot": base_snapshot_id,
                "files": files_summary[file_offset:],
                "diff": None,
                "truncated": False,
                "next_cursor": None,
            }

        full_diff = "".join(diff_blocks)
        full_bytes = full_diff.encode("utf-8")
        byte_offset = cursor_obj.get("offset", 0)
        if not isinstance(byte_offset, int) or isinstance(byte_offset, bool) or byte_offset < 0:
            raise SnapshotBadRequestError("Invalid byte offset in cursor", reason="invalid_cursor")
        if byte_offset > len(full_bytes):
            raise SnapshotBadRequestError("Cursor offset out of range", reason="invalid_cursor")

        page_text, next_off = _slice_utf8_safe(full_bytes, byte_offset, eff_max_bytes)
        truncated = next_off < len(full_bytes)
        next_cursor = _encode_cursor({"offset": next_off}) if truncated else None

        return {
            "state": "ok",
            "task_id": clean_tid,
            "base_snapshot": base_snapshot_id,
            "files": files_summary,
            "diff": page_text,
            "truncated": truncated,
            "next_cursor": next_cursor,
        }

    def rollback(
        self,
        *,
        task_id: str,
        snapshot_id: str,
        confirm: str,
        dry_run: bool = False,
        actor: str = "master",
        ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Execute or preview rollback to `{task_id}/{snapshot_id}` (C25-R1..C25-R10)."""
        clean_tid = validate_snapshot_segment(task_id, label="task_id")
        clean_sid = validate_snapshot_segment(snapshot_id, label="snapshot_id")

        expected_confirm = f"rollback {clean_tid} {clean_sid}"
        if not isinstance(confirm, str) or confirm != expected_confirm:
            raise SnapshotBadRequestError(
                f"Confirmation phrase mismatch; expected exact {expected_confirm!r} (case-sensitive)",
                reason="confirm_mismatch",
            )

        ordered = self.list_snapshots(clean_tid)
        if not ordered:
            raise TaskSnapshotNotFoundError(
                f"Task {clean_tid!r} has no snapshots",
                reason="task_not_found",
            )

        target_idx: Optional[int] = None
        for idx, snap in enumerate(ordered):
            if str(snap.get("snapshot_id")) == clean_sid:
                target_idx = idx
                break
        if target_idx is None:
            raise SnapshotMissingError(
                f"Snapshot {clean_sid!r} does not exist for task {clean_tid!r}",
                reason="snapshot_not_found",
            )

        # C25-R7: Per-task_id non-blocking single-flight lock -> 409 busy.
        task_lock = self._get_rollback_lock(clean_tid)
        if not task_lock.acquire(blocking=False):
            raise SnapshotBusyError(
                f"Rollback already in progress for task_id={clean_tid!r}",
                reason="busy",
            )

        audit_id = f"rb_{uuid.uuid4().hex[:12]}"
        try:
            self._audit.log(
                "control.rollback_initiated",
                ok=True,
                actor=actor,
                ip=ip,
                detail={
                    "audit_id": audit_id,
                    "task_id": clean_tid,
                    "snapshot_id": clean_sid,
                    "dry_run": bool(dry_run),
                },
            )
            if self._rollback_test_delay_s > 0:
                time.sleep(self._rollback_test_delay_s)

            # Build restore plan: all files at target snapshot + any files first touched after target.
            restore_plan: dict[str, tuple[str, dict[str, Any]]] = {}
            target_snap = ordered[target_idx]
            for item in target_snap.get("file_list", []):
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    restore_plan[item["path"]] = (clean_sid, item)
            for later_snap in ordered[target_idx + 1 :]:
                later_sid = str(later_snap["snapshot_id"])
                for item in later_snap.get("file_list", []):
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        rel = item["path"]
                        if rel not in restore_plan:
                            restore_plan[rel] = (later_sid, item)

            files_restored: list[str] = []
            files_skipped: list[str] = []

            for rel in sorted(restore_plan.keys()):
                source_sid, entry = restore_plan[rel]
                try:
                    resolved, norm_rel = self._jail.resolve(rel, allow_root=False, must_exist=False)
                except PathJailError as exc:
                    raise SnapshotPathError(
                        f"Refusing to rollback unsafe path {rel!r}: {exc}",
                        reason="path_out_of_bounds",
                    ) from exc

                existed = bool(entry.get("existed", True))
                if existed:
                    snap_bytes = self._read_snapshot_file_bytes(clean_tid, source_sid, entry)
                    if snap_bytes is None:
                        files_skipped.append(norm_rel)
                        continue
                    curr_bytes = self._read_current_workspace_bytes(norm_rel)
                    if curr_bytes == snap_bytes:
                        files_skipped.append(norm_rel)
                        continue
                    if not dry_run:
                        _atomic_write_bytes(resolved, snap_bytes)
                    files_restored.append(norm_rel)
                else:
                    if not resolved.exists():
                        files_skipped.append(norm_rel)
                        continue
                    if resolved.is_dir():
                        files_skipped.append(norm_rel)
                        continue
                    if not dry_run:
                        resolved.unlink(missing_ok=True)
                    files_restored.append(norm_rel)

            state = "dry_run" if dry_run else "ok"
            self._audit.log(
                "control.rollback_completed",
                ok=True,
                actor=actor,
                ip=ip,
                detail={
                    "audit_id": audit_id,
                    "task_id": clean_tid,
                    "snapshot_id": clean_sid,
                    "dry_run": bool(dry_run),
                    "state": state,
                    "files_restored": files_restored,
                    "files_skipped": files_skipped,
                },
            )
            return {
                "state": state,
                "task_id": clean_tid,
                "snapshot_id": clean_sid,
                "files_restored": files_restored,
                "files_skipped": files_skipped,
                "audit_id": audit_id,
            }
        except Exception as exc:
            self._audit.log(
                "control.rollback_completed",
                ok=False,
                actor=actor,
                ip=ip,
                detail={
                    "audit_id": audit_id,
                    "task_id": clean_tid,
                    "snapshot_id": clean_sid,
                    "dry_run": bool(dry_run),
                    "state": "refused",
                    "error": str(exc)[:256],
                },
            )
            raise
        finally:
            task_lock.release()
