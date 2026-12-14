"""Block 8 structured task board tool (`task_board`) backed by workspace `TASKS.md`.

Design invariants (Block 8 spec §1):
- Single source of truth: `TASKS.md` at workspace root with one managed JSON block
  (`<!-- gw-task-board:begin v1 -->` ... `<!-- gw-task-board:end -->`).
- Content outside the managed block (human plans, notes, history) is preserved
  byte-for-byte on every write; BOM and dominant line-ending style (CRLF/LF) are preserved.
- Fixed path (`TASKS.md`): NO `path` parameter is exposed to the model; every read/write
  goes through `PathJail` (rejecting symlinks/junctions/escapes) and checks `is_sensitive_relpath`.
- Strict state machine (`pending`, `in_progress`, `blocked`, `done`, `cancelled`),
  optimistic concurrency (`expected_revision`, `expected_version`), in-process lock,
  external modification detection + retry (max 3), atomic `mkstemp + fsync + os.replace`,
  and pre-write snapshot capture via `SnapshotStore`.
- Fail-closed on corrupt/duplicate/unsupported blocks, invalid UTF-8, or oversized files.
- Audit logs record structural metadata only (never `title`/`description`/`note`/`blocked_reason`).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any, Optional

from mcp.server.mcpserver.exceptions import ToolError

from .audit import AuditLogger, utc_now_iso
from .path_jail import PathJail, PathJailError, is_sensitive_relpath, redact_tool_output
from .security import SecretRedactor
from .snapshots import SnapshotStore
from .tool_human_and_stubs import ALLOWED_PRIORITIES
from .tools import effective_task_id_var

TASK_BOARD_RELPATH = "TASKS.md"
BEGIN_MARKER = "<!-- gw-task-board:begin v1 -->"
END_MARKER = "<!-- gw-task-board:end -->"
FENCE_OPEN = "```gw-task-board-json"
FENCE_CLOSE = "```"
BOARD_SCHEMA_VERSION = 1

MAX_BOARD_FILE_BYTES = 1024 * 1024  # 1 MiB
MAX_BOARD_BLOCK_BYTES = 768 * 1024  # 768 KiB
MAX_BOARD_TASKS = 1000
MAX_SINGLE_TASK_BYTES = 16 * 1024  # 16 KiB
MAX_LIST_PAYLOAD_BYTES = 64 * 1024  # 64 KiB
MAX_CONCURRENT_RETRIES = 3

MAX_TITLE_LEN = 200
MAX_DESCRIPTION_LEN = 4000
MAX_ASSIGNEE_LEN = 64
MAX_TAGS_COUNT = 8
MAX_TAG_LEN = 32
MAX_BLOCKED_REASON_LEN = 500
MAX_NOTE_LEN = 2000
MAX_QUERY_LEN = 200
DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200

ALLOWED_STATUSES: tuple[str, ...] = (
    "pending",
    "in_progress",
    "blocked",
    "done",
    "cancelled",
)
ALLOWED_STATUS_SET = frozenset(ALLOWED_STATUSES)

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({"pending", "in_progress", "blocked", "done", "cancelled"}),
    "in_progress": frozenset({"pending", "in_progress", "blocked", "done", "cancelled"}),
    "blocked": frozenset({"pending", "in_progress", "blocked", "cancelled"}),
    "done": frozenset({"in_progress", "done", "cancelled"}),
    "cancelled": frozenset({"cancelled"}),
}

_TASK_ID_RE = re.compile(r"^task_(\d{4,})$")
_ANY_BEGIN_RE = re.compile(r"<!--\s*gw-task-board:begin(?:\s+v(\d+))?\s*-->")
_ANY_END_RE = re.compile(r"<!--\s*gw-task-board:end\s*-->")


def _parse_int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, str) and value.strip().lstrip("-").isdigit():
            return int(value.strip())
        raise ToolError(f"invalid_argument: {name!r} must be an integer; got {value!r}")
    return value


def _compute_board_revision(version: int, seq: int, tasks: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        {"version": version, "seq": seq, "tasks": tasks},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _detect_newline(text: str) -> str:
    crlf = text.count("\r\n")
    lf_only = text.count("\n") - crlf
    return "\r\n" if crlf > lf_only else "\n"


def _parent_identity(parent: Path) -> tuple[int, int, str]:
    st = os.stat(parent)
    return (st.st_dev, st.st_ino, str(parent.resolve()))


def _task_id_sort_key(task: dict[str, Any]) -> tuple[int, str]:
    tid = str(task.get("id") or "")
    m = _TASK_ID_RE.match(tid)
    if m:
        return (int(m.group(1)), tid)
    return (0, tid)


@dataclass(frozen=True)
class _WriteResult:
    """Outcome of `_atomic_write_board_locked` distinguishing pre-write conflict from committed writes."""

    status: str  # "committed" | "pre_write_conflict" | "committed_post_write_drift"
    snapshot_id: Optional[str] = None
    observed_revision: Optional[str] = None
    post_write_error: Optional[str] = None


@dataclass
class _BoardSnapshot:
    target_path: Path
    parent_id: tuple[int, int, str]
    existed: bool
    pre_stat: Optional[tuple[int, int, str]]  # (size, mtime_ns, sha256_hex)
    old_mtime: Optional[float]
    old_bytes: bytes
    has_bom: bool
    newline: str
    initialized: bool
    prefix: str
    suffix: str
    full_text: str
    version: int
    seq: int
    updated_at: Optional[str]
    tasks: list[dict[str, Any]]
    board_revision: str


class TaskBoardService:
    """Backing service for the `task_board` MCP tool."""

    def __init__(
        self,
        path_jail: PathJail,
        audit: AuditLogger,
        *,
        snapshot_store: Optional[SnapshotStore] = None,
        redactor: Optional[SecretRedactor] = None,
    ) -> None:
        self._jail = path_jail
        self._audit = audit
        self._snapshot_store = snapshot_store
        self._redactor = redactor
        self._lock = threading.Lock()

    def _redact(self, text: str) -> str:
        if not text:
            return text
        return redact_tool_output(text, redactor=self._redactor)

    def _resolve_board_target(self) -> Path:
        if is_sensitive_relpath(TASK_BOARD_RELPATH):
            raise ToolError(f"path_denied: {TASK_BOARD_RELPATH!r} is a sensitive path")
        try:
            resolved, _rel = self._jail.resolve(TASK_BOARD_RELPATH, allow_root=False, must_exist=False)
        except PathJailError as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        if resolved.exists() and resolved.is_dir():
            raise ToolError(f"invalid_argument: {TASK_BOARD_RELPATH} is a directory")
        return resolved

    def _audit_corrupt(self, reason: str, raw_bytes: bytes) -> None:
        self._audit.log(
            "task_board.corrupt",
            ok=False,
            actor="mcp",
            detail={
                "reason": reason[:200],
                "file_sha256_16": _sha256_hex(raw_bytes)[:16],
            },
        )

    def _validate_persisted_task(self, idx: int, item: dict[str, Any], raw_bytes: bytes) -> None:
        """B8-3: Validate persisted per-task field types and enums on read (fail-closed -> board_corrupt)."""
        title = item.get("title")
        if "title" not in item or not isinstance(title, str):
            self._audit_corrupt(f"task_{idx}_invalid_title", raw_bytes)
            raise ToolError(f"board_corrupt: task entry {idx} missing or invalid string 'title'")

        ver = item.get("version")
        if "version" not in item or not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            self._audit_corrupt(f"task_{idx}_invalid_version", raw_bytes)
            raise ToolError(f"board_corrupt: task entry {idx} has invalid 'version' (must be int >= 1)")

        status = item.get("status")
        if "status" not in item or not isinstance(status, str) or status not in ALLOWED_STATUS_SET:
            self._audit_corrupt(f"task_{idx}_invalid_status", raw_bytes)
            raise ToolError(f"board_corrupt: task entry {idx} has invalid 'status'")

        if "priority" in item:
            priority = item.get("priority")
            if not isinstance(priority, str) or priority not in ALLOWED_PRIORITIES:
                self._audit_corrupt(f"task_{idx}_invalid_priority", raw_bytes)
                raise ToolError(f"board_corrupt: task entry {idx} has invalid 'priority'")

        if "tags" in item:
            tags = item.get("tags")
            if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
                self._audit_corrupt(f"task_{idx}_invalid_tags", raw_bytes)
                raise ToolError(f"board_corrupt: task entry {idx} has invalid 'tags' (must be list of strings)")

        if "description" in item and not isinstance(item.get("description"), str):
            self._audit_corrupt(f"task_{idx}_invalid_description", raw_bytes)
            raise ToolError(f"board_corrupt: task entry {idx} has invalid 'description' (must be string)")

        for opt_str_field in ("assignee", "blocked_reason", "note", "completed_at"):
            if opt_str_field in item:
                val = item.get(opt_str_field)
                if val is not None and not isinstance(val, str):
                    self._audit_corrupt(f"task_{idx}_invalid_{opt_str_field}", raw_bytes)
                    raise ToolError(
                        f"board_corrupt: task entry {idx} has invalid {opt_str_field!r} (must be string or null)"
                    )

        for str_field in ("created_at", "updated_at", "updated_by"):
            if str_field in item and not isinstance(item.get(str_field), str):
                self._audit_corrupt(f"task_{idx}_invalid_{str_field}", raw_bytes)
                raise ToolError(f"board_corrupt: task entry {idx} has invalid {str_field!r} (must be string)")

    def _read_board_locked(self) -> _BoardSnapshot:
        target = self._resolve_board_target()
        parent = target.parent
        if not parent.exists() or not parent.is_dir():
            raise ToolError("write_failed: workspace root directory does not exist")
        try:
            parent_id = _parent_identity(parent)
        except OSError as exc:
            raise ToolError(f"write_failed: cannot stat workspace root: {exc}") from exc

        if not target.exists():
            rev = _compute_board_revision(BOARD_SCHEMA_VERSION, 1, [])
            return _BoardSnapshot(
                target_path=target,
                parent_id=parent_id,
                existed=False,
                pre_stat=None,
                old_mtime=None,
                old_bytes=b"",
                has_bom=False,
                newline="\n",
                initialized=False,
                prefix="",
                suffix="",
                full_text="",
                version=BOARD_SCHEMA_VERSION,
                seq=1,
                updated_at=None,
                tasks=[],
                board_revision=rev,
            )

        try:
            safe_fh, _, _ = self._jail.open_file_safe(TASK_BOARD_RELPATH)
        except PathJailError as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        except FileNotFoundError:
            rev = _compute_board_revision(BOARD_SCHEMA_VERSION, 1, [])
            return _BoardSnapshot(
                target_path=target,
                parent_id=parent_id,
                existed=False,
                pre_stat=None,
                old_mtime=None,
                old_bytes=b"",
                has_bom=False,
                newline="\n",
                initialized=False,
                prefix="",
                suffix="",
                full_text="",
                version=BOARD_SCHEMA_VERSION,
                seq=1,
                updated_at=None,
                tasks=[],
                board_revision=rev,
            )
        except OSError as exc:
            raise ToolError(f"write_failed: failed to open {TASK_BOARD_RELPATH}: {exc}") from exc

        with safe_fh as fh:
            st = os.fstat(fh.fileno())
            if st.st_size > MAX_BOARD_FILE_BYTES:
                raise ToolError(
                    f"board_too_large: {TASK_BOARD_RELPATH} exceeds 1 MiB limit ({st.st_size} bytes)"
                )
            raw_bytes = fh.read()

        if len(raw_bytes) > MAX_BOARD_FILE_BYTES:
            raise ToolError(
                f"board_too_large: {TASK_BOARD_RELPATH} exceeds 1 MiB limit ({len(raw_bytes)} bytes)"
            )

        pre_stat = (len(raw_bytes), st.st_mtime_ns, _sha256_hex(raw_bytes))
        old_mtime = float(st.st_mtime)
        has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
        body_bytes = raw_bytes[3:] if has_bom else raw_bytes
        try:
            text = body_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ToolError(f"board_encoding_error: {TASK_BOARD_RELPATH} is not valid UTF-8: {exc}") from exc

        newline = _detect_newline(text)
        begins = list(_ANY_BEGIN_RE.finditer(text))
        ends = list(_ANY_END_RE.finditer(text))

        if len(begins) == 0 and len(ends) == 0:
            rev = _compute_board_revision(BOARD_SCHEMA_VERSION, 1, [])
            return _BoardSnapshot(
                target_path=target,
                parent_id=parent_id,
                existed=True,
                pre_stat=pre_stat,
                old_mtime=old_mtime,
                old_bytes=raw_bytes,
                has_bom=has_bom,
                newline=newline,
                initialized=False,
                prefix=text,
                suffix="",
                full_text=text,
                version=BOARD_SCHEMA_VERSION,
                seq=1,
                updated_at=None,
                tasks=[],
                board_revision=rev,
            )

        if len(begins) != 1 or len(ends) != 1:
            self._audit_corrupt("duplicate_or_missing_markers", raw_bytes)
            raise ToolError(
                f"board_corrupt: expected exactly 1 begin and 1 end marker (found begin={len(begins)}, end={len(ends)})"
            )

        bm = begins[0]
        em = ends[0]
        ver_group = bm.group(1)
        if ver_group is not None and int(ver_group) > BOARD_SCHEMA_VERSION:
            raise ToolError(
                f"board_version_unsupported: task board marker version v{ver_group} is unsupported"
            )
        if bm.group(0) != BEGIN_MARKER or em.group(0) != END_MARKER:
            self._audit_corrupt("malformed_markers", raw_bytes)
            raise ToolError("board_corrupt: malformed task board begin/end markers")
        if bm.end() > em.start():
            self._audit_corrupt("reversed_markers", raw_bytes)
            raise ToolError("board_corrupt: end marker appears before begin marker")

        inner = text[bm.end() : em.start()]
        inner_lines = inner.splitlines()
        start_idx = 0
        while start_idx < len(inner_lines) and not inner_lines[start_idx].strip():
            start_idx += 1
        end_idx = len(inner_lines) - 1
        while end_idx >= start_idx and not inner_lines[end_idx].strip():
            end_idx -= 1

        if end_idx - start_idx < 1:
            self._audit_corrupt("missing_json_fence", raw_bytes)
            raise ToolError("board_corrupt: missing gw-task-board-json fenced code block")

        if inner_lines[start_idx].strip() != FENCE_OPEN or inner_lines[end_idx].strip() != FENCE_CLOSE:
            self._audit_corrupt("invalid_fence_or_extra_content", raw_bytes)
            raise ToolError(
                "board_corrupt: managed block must contain only a single ```gw-task-board-json ... ``` fence"
            )

        middle_lines = inner_lines[start_idx + 1 : end_idx]
        for ln in middle_lines:
            s = ln.strip()
            if s == FENCE_CLOSE or s.startswith(FENCE_OPEN):
                self._audit_corrupt("nested_or_multiple_fences", raw_bytes)
                raise ToolError("board_corrupt: multiple or nested fenced blocks inside managed block")

        json_text = "\n".join(middle_lines)
        if len(json_text.encode("utf-8")) > MAX_BOARD_BLOCK_BYTES:
            raise ToolError(
                f"board_too_large: managed JSON block exceeds 768 KiB limit"
            )

        try:
            payload = json.loads(json_text)
        except json.JSONDecodeError as exc:
            self._audit_corrupt(f"invalid_json:{exc.msg}", raw_bytes)
            raise ToolError(f"board_corrupt: invalid JSON in managed block: {exc}") from exc

        if not isinstance(payload, dict):
            self._audit_corrupt("root_not_object", raw_bytes)
            raise ToolError("board_corrupt: managed block JSON root must be an object")

        version = payload.get("version")
        if not isinstance(version, int) or isinstance(version, bool):
            self._audit_corrupt("invalid_version_type", raw_bytes)
            raise ToolError("board_corrupt: board 'version' must be an integer")
        if version > BOARD_SCHEMA_VERSION:
            raise ToolError(
                f"board_version_unsupported: board schema version {version} is not supported (max {BOARD_SCHEMA_VERSION})"
            )
        if version != BOARD_SCHEMA_VERSION:
            self._audit_corrupt(f"invalid_version_{version}", raw_bytes)
            raise ToolError(f"board_corrupt: invalid board schema version {version!r}")

        raw_tasks = payload.get("tasks")
        if not isinstance(raw_tasks, list):
            self._audit_corrupt("tasks_not_list", raw_bytes)
            raise ToolError("board_corrupt: board 'tasks' must be a JSON array")

        seen_ids: set[str] = set()
        tasks: list[dict[str, Any]] = []
        max_id_num = 0
        for idx, item in enumerate(raw_tasks):
            if not isinstance(item, dict):
                self._audit_corrupt(f"task_{idx}_not_object", raw_bytes)
                raise ToolError(f"board_corrupt: task entry {idx} is not a JSON object")
            tid = item.get("id")
            if not isinstance(tid, str):
                self._audit_corrupt(f"task_{idx}_missing_id", raw_bytes)
                raise ToolError(f"board_corrupt: task entry {idx} missing string 'id'")
            m = _TASK_ID_RE.match(tid)
            if not m:
                self._audit_corrupt(f"task_{idx}_invalid_id", raw_bytes)
                raise ToolError(f"board_corrupt: task entry {idx} has invalid id {tid!r}")
            if tid in seen_ids:
                self._audit_corrupt(f"duplicate_task_id_{tid}", raw_bytes)
                raise ToolError(f"board_corrupt: duplicate task id {tid!r}")
            seen_ids.add(tid)
            self._validate_persisted_task(idx, item, raw_bytes)
            num = int(m.group(1))
            if num > max_id_num:
                max_id_num = num
            tasks.append(dict(item))

        tasks.sort(key=_task_id_sort_key)

        if "seq" not in payload:
            seq = max_id_num + 1
        else:
            raw_seq = payload.get("seq")
            if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq >= 1:
                seq = max(raw_seq, max_id_num + 1)
            else:
                self._audit_corrupt("invalid_seq_type", raw_bytes)
                raise ToolError("board_corrupt: board 'seq' must be a positive integer")

        rev = _compute_board_revision(version, seq, tasks)
        return _BoardSnapshot(
            target_path=target,
            parent_id=parent_id,
            existed=True,
            pre_stat=pre_stat,
            old_mtime=old_mtime,
            old_bytes=raw_bytes,
            has_bom=has_bom,
            newline=newline,
            initialized=True,
            prefix=text[: bm.start()],
            suffix=text[em.end() :],
            full_text=text,
            version=version,
            seq=seq,
            updated_at=payload.get("updated_at") if isinstance(payload.get("updated_at"), str) else None,
            tasks=tasks,
            board_revision=rev,
        )

    def _current_file_stat(self, target: Path) -> Optional[tuple[int, int, str]]:
        if not target.exists():
            return None
        try:
            safe_fh, _, _ = self._jail.open_file_safe(TASK_BOARD_RELPATH)
        except PathJailError as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ToolError(f"write_failed: failed to stat {TASK_BOARD_RELPATH}: {exc}") from exc
        with safe_fh as fh:
            st = os.fstat(fh.fileno())
            raw = fh.read()
        return (len(raw), st.st_mtime_ns, _sha256_hex(raw))

    def _render_file_bytes(
        self,
        snap: _BoardSnapshot,
        *,
        version: int,
        seq: int,
        updated_at: str,
        tasks: list[dict[str, Any]],
    ) -> bytes:
        nl = snap.newline
        board_payload = {
            "version": version,
            "seq": seq,
            "updated_at": updated_at,
            "tasks": tasks,
        }
        json_body = json.dumps(board_payload, ensure_ascii=False, indent=2)
        if len(json_body.encode("utf-8")) > MAX_BOARD_BLOCK_BYTES:
            raise ToolError("board_too_large: managed JSON block exceeds 768 KiB limit")
        if nl != "\n":
            json_body = json_body.replace("\n", nl)
        block = f"{BEGIN_MARKER}{nl}{FENCE_OPEN}{nl}{json_body}{nl}{FENCE_CLOSE}{nl}{END_MARKER}"

        if snap.initialized:
            new_text = f"{snap.prefix}{block}{snap.suffix}"
        else:
            existing = snap.full_text
            if not existing:
                new_text = f"{block}{nl}"
            elif existing.endswith("\r\n\r\n") or existing.endswith("\n\n"):
                new_text = f"{existing}{block}{nl}"
            elif existing.endswith("\n"):
                new_text = f"{existing}{nl}{block}{nl}"
            else:
                new_text = f"{existing}{nl}{nl}{block}{nl}"

        encoded = new_text.encode("utf-8")
        if snap.has_bom:
            encoded = b"\xef\xbb\xbf" + encoded
        if len(encoded) > MAX_BOARD_FILE_BYTES:
            raise ToolError(f"board_too_large: {TASK_BOARD_RELPATH} exceeds 1 MiB limit")
        return encoded

    def _atomic_write_board_locked(
        self,
        snap: _BoardSnapshot,
        new_bytes: bytes,
        *,
        expected_new_revision: str,
        trigger: str,
    ) -> _WriteResult:
        """Atomically persist `TASKS.md`.

        Distinguishes pre-write conflicts (safe to retry, no mutation committed and no
        snapshot captured) from post-write external modifications detected after
        `os.replace` has already committed (MUST NOT replay the mutation).
        """
        target = self._resolve_board_target()
        if not target.parent.exists() or not target.parent.is_dir():
            self._audit.log(
                "task_board.write_failed",
                ok=False,
                actor="mcp",
                detail={"reason": "parent_missing"},
            )
            raise ToolError("write_failed: workspace root directory does not exist")

        try:
            cur_parent_id = _parent_identity(target.parent)
        except OSError as exc:
            self._audit.log(
                "task_board.write_failed",
                ok=False,
                actor="mcp",
                detail={"reason": f"parent_stat:{type(exc).__name__}"},
            )
            raise ToolError(f"write_failed: {exc}") from exc
        if cur_parent_id != snap.parent_id:
            return _WriteResult(status="pre_write_conflict")

        cur_stat = self._current_file_stat(target)
        if cur_stat != snap.pre_stat:
            return _WriteResult(status="pre_write_conflict")

        snapshot_id: Optional[str] = None
        tmp_path: Optional[Path] = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".gw_task_board_", dir=str(target.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(new_bytes)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:
                    pass

            # Re-verify PathJail & parent identity immediately prior to atomic replace
            self._resolve_board_target()
            if _parent_identity(target.parent) != snap.parent_id:
                tmp_path.unlink(missing_ok=True)
                return _WriteResult(status="pre_write_conflict")

            # Capture pre-write snapshot only once we are committing os.replace (avoids orphan snapshots)
            if snap.existed and self._snapshot_store is not None:
                snapshot_id = self._snapshot_store.capture_pre_write_async(
                    effective_task_id_var.get(),
                    TASK_BOARD_RELPATH,
                    pre_write_bytes=snap.old_bytes,
                    pre_write_existed=True,
                    pre_write_mtime=snap.old_mtime,
                    trigger=trigger,
                )

            os.replace(tmp_path, target)
            tmp_path = None
        except ToolError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        except OSError as exc:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            self._audit.log(
                "task_board.write_failed",
                ok=False,
                actor="mcp",
                detail={"reason": f"{type(exc).__name__}:{str(exc)[:120]}"},
            )
            raise ToolError(f"write_failed: failed to replace {TASK_BOARD_RELPATH}: {exc}") from exc

        # Post-write verification (B8-2): os.replace has ALREADY committed our write.
        # If an external writer modified TASKS.md between os.replace and this re-read,
        # record the drift and return committed status WITHOUT replaying the mutation.
        try:
            verify_snap = self._read_board_locked()
        except ToolError as exc:
            self._audit.log(
                "task_board.post_write_concurrent_modification",
                ok=False,
                actor="mcp",
                detail={
                    "expected_revision": expected_new_revision,
                    "observed_revision": None,
                    "error": str(exc)[:160],
                    "snapshot_id": snapshot_id,
                },
            )
            return _WriteResult(
                status="committed_post_write_drift",
                snapshot_id=snapshot_id,
                observed_revision=None,
                post_write_error=str(exc)[:200],
            )
        if verify_snap.board_revision != expected_new_revision:
            self._audit.log(
                "task_board.post_write_concurrent_modification",
                ok=True,
                actor="mcp",
                detail={
                    "expected_revision": expected_new_revision,
                    "observed_revision": verify_snap.board_revision,
                    "snapshot_id": snapshot_id,
                },
            )
            return _WriteResult(
                status="committed_post_write_drift",
                snapshot_id=snapshot_id,
                observed_revision=verify_snap.board_revision,
            )
        return _WriteResult(
            status="committed",
            snapshot_id=snapshot_id,
            observed_revision=expected_new_revision,
        )

    @staticmethod
    def _validate_title(value: Any) -> str:
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'title' must be a string")
        cleaned = value.strip()
        if not cleaned:
            raise ToolError("invalid_argument: 'title' must be a non-empty string")
        if len(cleaned) > MAX_TITLE_LEN:
            raise ToolError(f"invalid_argument: 'title' exceeds maximum length ({MAX_TITLE_LEN})")
        return cleaned

    @staticmethod
    def _validate_description(value: Any) -> str:
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'description' must be a string")
        if len(value) > MAX_DESCRIPTION_LEN:
            raise ToolError(f"invalid_argument: 'description' exceeds maximum length ({MAX_DESCRIPTION_LEN})")
        return value

    @staticmethod
    def _validate_status(value: Any) -> str:
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'status' must be a string")
        cleaned = value.strip().lower()
        if cleaned not in ALLOWED_STATUS_SET:
            raise ToolError(
                f"invalid_argument: 'status' must be one of {list(ALLOWED_STATUSES)}; got {value!r}"
            )
        return cleaned

    @staticmethod
    def _validate_priority(value: Any) -> str:
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'priority' must be a string")
        cleaned = value.strip().lower()
        if cleaned not in ALLOWED_PRIORITIES:
            raise ToolError(
                f"invalid_argument: 'priority' must be one of {sorted(ALLOWED_PRIORITIES)}; got {value!r}"
            )
        return cleaned

    @staticmethod
    def _validate_assignee(value: Any) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'assignee' must be a string or null")
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > MAX_ASSIGNEE_LEN:
            raise ToolError(f"invalid_argument: 'assignee' exceeds maximum length ({MAX_ASSIGNEE_LEN})")
        return cleaned

    @staticmethod
    def _validate_tags(value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ToolError("invalid_argument: 'tags' must be a list of strings")
        out: list[str] = []
        seen: set[str] = set()
        for item in value:
            if not isinstance(item, str):
                raise ToolError("invalid_argument: each tag must be a string")
            cleaned = item.strip()
            if not cleaned:
                raise ToolError("invalid_argument: tag must be non-empty")
            if len(cleaned) > MAX_TAG_LEN:
                raise ToolError(f"invalid_argument: tag exceeds maximum length ({MAX_TAG_LEN})")
            if cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
        if len(out) > MAX_TAGS_COUNT:
            raise ToolError(f"invalid_argument: at most {MAX_TAGS_COUNT} tags are allowed")
        return out

    @staticmethod
    def _validate_blocked_reason(value: Any) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'blocked_reason' must be a string or null")
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > MAX_BLOCKED_REASON_LEN:
            raise ToolError(
                f"invalid_argument: 'blocked_reason' exceeds maximum length ({MAX_BLOCKED_REASON_LEN})"
            )
        return cleaned

    @staticmethod
    def _validate_note(value: Any) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ToolError("invalid_argument: 'note' must be a string or null")
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > MAX_NOTE_LEN:
            raise ToolError(f"invalid_argument: 'note' exceeds maximum length ({MAX_NOTE_LEN})")
        return cleaned

    @staticmethod
    def _check_single_task_size(task: dict[str, Any]) -> None:
        encoded = json.dumps(task, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_SINGLE_TASK_BYTES:
            raise ToolError(f"invalid_argument: single task exceeds {MAX_SINGLE_TASK_BYTES} bytes limit")

    def _sanitize_task_for_get(self, task: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        out = dict(task)
        truncated_fields: list[str] = []

        def _cap_str(field: str, max_len: int, *, allow_none: bool) -> None:
            val = out.get(field)
            if val is None and allow_none:
                return
            s = self._redact(str(val or ""))
            if len(s) > max_len:
                out[field] = s[:max_len]
                truncated_fields.append(field)
            else:
                out[field] = s

        _cap_str("title", MAX_TITLE_LEN, allow_none=False)
        _cap_str("description", MAX_DESCRIPTION_LEN, allow_none=False)
        _cap_str("assignee", MAX_ASSIGNEE_LEN, allow_none=True)
        _cap_str("blocked_reason", MAX_BLOCKED_REASON_LEN, allow_none=True)
        _cap_str("note", MAX_NOTE_LEN, allow_none=True)

        raw_tags = out.get("tags")
        if isinstance(raw_tags, list):
            clean_tags: list[str] = []
            tags_trunc = len(raw_tags) > MAX_TAGS_COUNT
            for t in raw_tags[:MAX_TAGS_COUNT]:
                ts = self._redact(str(t))
                if len(ts) > MAX_TAG_LEN:
                    ts = ts[:MAX_TAG_LEN]
                    tags_trunc = True
                clean_tags.append(ts)
            out["tags"] = clean_tags
            if tags_trunc:
                truncated_fields.append("tags")

        return out, truncated_fields

    def _task_summary(self, task: dict[str, Any]) -> dict[str, Any]:
        raw_tags = task.get("tags") if isinstance(task.get("tags"), list) else []
        tags = [self._redact(str(t))[:MAX_TAG_LEN] for t in raw_tags[:MAX_TAGS_COUNT]]
        assignee_raw = task.get("assignee")
        assignee = self._redact(str(assignee_raw))[:MAX_ASSIGNEE_LEN] if assignee_raw is not None else None
        return {
            "id": str(task.get("id") or ""),
            "title": self._redact(str(task.get("title") or ""))[:MAX_TITLE_LEN],
            "status": str(task.get("status") or "pending"),
            "priority": str(task.get("priority") or "normal"),
            "assignee": assignee,
            "tags": tags,
            "updated_at": task.get("updated_at"),
            "version": int(task.get("version") or 1),
        }

    def _handle_list(
        self,
        *,
        status_filter: Optional[str],
        assignee_filter: Optional[str],
        query: Optional[str],
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        eff_status: Optional[str] = None
        if status_filter is not None and str(status_filter).strip():
            eff_status = self._validate_status(status_filter)

        eff_assignee: Optional[str] = None
        if assignee_filter is not None and str(assignee_filter).strip():
            if not isinstance(assignee_filter, str):
                raise ToolError("invalid_argument: 'assignee_filter' must be a string")
            eff_assignee = assignee_filter.strip()

        eff_query: Optional[str] = None
        if query is not None and str(query) != "":
            if not isinstance(query, str):
                raise ToolError("invalid_argument: 'query' must be a string")
            if len(query) > MAX_QUERY_LEN:
                raise ToolError(f"invalid_argument: 'query' exceeds maximum length ({MAX_QUERY_LEN})")
            eff_query = query.lower()

        lim = _parse_int_arg(limit, "limit")
        if lim < 1:
            raise ToolError("invalid_argument: 'limit' must be >= 1")
        lim = min(lim, MAX_LIST_LIMIT)

        off = _parse_int_arg(offset, "offset")
        if off < 0:
            raise ToolError("invalid_argument: 'offset' must be >= 0")

        with self._lock:
            snap = self._read_board_locked()

        counts: dict[str, int] = {st: 0 for st in ALLOWED_STATUSES}
        for t in snap.tasks:
            st = str(t.get("status") or "pending")
            if st in counts:
                counts[st] += 1
            else:
                counts[st] = counts.get(st, 0) + 1

        filtered: list[dict[str, Any]] = []
        for t in snap.tasks:
            if eff_status is not None and str(t.get("status") or "") != eff_status:
                continue
            if eff_assignee is not None and str(t.get("assignee") or "") != eff_assignee:
                continue
            if eff_query is not None and eff_query not in str(t.get("title") or "").lower():
                continue
            filtered.append(t)

        total = len(filtered)
        page = [self._task_summary(t) for t in filtered[off : off + lim]]

        resp: dict[str, Any] = {
            "ok": True,
            "action": "list",
            "initialized": snap.initialized,
            "board_revision": snap.board_revision,
            "total": total,
            "returned": len(page),
            "offset": off,
            "next_offset": off + len(page),
            "truncated": (off + len(page)) < total,
            "counts_by_status": counts,
            "tasks": page,
        }
        if not snap.initialized:
            resp["note"] = (
                "TASKS.md does not contain a managed task board block yet; "
                "call task_board(action='add', ...) to initialize."
            )

        # Enforce 64 KiB total payload cap by trimming from tail
        while page:
            raw_size = len(json.dumps(resp, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            if raw_size <= MAX_LIST_PAYLOAD_BYTES:
                break
            page.pop()
            resp["returned"] = len(page)
            resp["next_offset"] = off + len(page)
            resp["truncated"] = True

        return resp

    def _handle_get(self, *, task_id: Optional[str]) -> dict[str, Any]:
        if not task_id or not isinstance(task_id, str) or not task_id.strip():
            raise ToolError("invalid_argument: task_board(action='get') requires 'task_id'")
        tid = task_id.strip()
        with self._lock:
            snap = self._read_board_locked()
        for t in snap.tasks:
            if t.get("id") == tid:
                safe_task, trunc_fields = self._sanitize_task_for_get(t)
                resp: dict[str, Any] = {
                    "ok": True,
                    "action": "get",
                    "board_revision": snap.board_revision,
                    "task": safe_task,
                }
                if trunc_fields:
                    resp["truncated_fields"] = trunc_fields
                return resp
        raise ToolError(f"task_not_found: {tid!r}")

    def _handle_add(
        self,
        *,
        title: Optional[str],
        description: Optional[str],
        status: Optional[str],
        priority: Optional[str],
        assignee: Optional[str],
        tags: Optional[list[str]],
        blocked_reason: Optional[str],
        note: Optional[str],
        expected_revision: Optional[str],
    ) -> dict[str, Any]:
        if title is None:
            raise ToolError("invalid_argument: task_board(action='add') requires 'title'")
        clean_title = self._redact(self._validate_title(title))
        clean_desc = self._redact(self._validate_description(description if description is not None else ""))
        clean_status = self._validate_status(status) if status is not None else "pending"
        clean_priority = self._validate_priority(priority) if priority is not None else "normal"
        clean_assignee = self._validate_assignee(assignee)
        if clean_assignee is not None:
            clean_assignee = self._redact(clean_assignee)[:MAX_ASSIGNEE_LEN]
        clean_tags = [self._redact(t)[:MAX_TAG_LEN] for t in self._validate_tags(tags)]
        clean_blocked = self._validate_blocked_reason(blocked_reason)
        if clean_blocked is not None:
            clean_blocked = self._redact(clean_blocked)[:MAX_BLOCKED_REASON_LEN]
        clean_note = self._validate_note(note)
        if clean_note is not None:
            clean_note = self._redact(clean_note)[:MAX_NOTE_LEN]

        if clean_status == "blocked" and not clean_blocked:
            raise ToolError("invalid_argument: 'blocked_reason' is required when status is 'blocked'")
        if clean_status != "blocked":
            clean_blocked = None

        with self._lock:
            for attempt in range(1, MAX_CONCURRENT_RETRIES + 1):
                snap = self._read_board_locked()
                if expected_revision is not None and snap.board_revision != expected_revision:
                    self._audit.log(
                        "task_board.stale_revision",
                        ok=False,
                        actor="mcp",
                        detail={"expected": str(expected_revision)[:32], "actual": snap.board_revision},
                    )
                    raise ToolError(
                        f"stale_board: expected revision {expected_revision!r}, actual {snap.board_revision!r}"
                    )
                if len(snap.tasks) >= MAX_BOARD_TASKS:
                    raise ToolError(f"board_full: task board has reached maximum capacity ({MAX_BOARD_TASKS})")

                now_iso = utc_now_iso()
                new_id = f"task_{snap.seq:04d}"
                new_seq = snap.seq + 1
                new_task: dict[str, Any] = {
                    "id": new_id,
                    "title": clean_title,
                    "description": clean_desc,
                    "status": clean_status,
                    "priority": clean_priority,
                    "assignee": clean_assignee,
                    "tags": clean_tags,
                    "blocked_reason": clean_blocked,
                    "note": clean_note,
                    "created_at": now_iso,
                    "updated_at": now_iso,
                    "updated_by": "mcp",
                    "version": 1,
                    "completed_at": now_iso if clean_status == "done" else None,
                }
                self._check_single_task_size(new_task)

                new_tasks = list(snap.tasks)
                new_tasks.append(new_task)
                new_tasks.sort(key=_task_id_sort_key)

                new_rev = _compute_board_revision(BOARD_SCHEMA_VERSION, new_seq, new_tasks)
                new_bytes = self._render_file_bytes(
                    snap,
                    version=BOARD_SCHEMA_VERSION,
                    seq=new_seq,
                    updated_at=now_iso,
                    tasks=new_tasks,
                )

                write_res = self._atomic_write_board_locked(
                    snap,
                    new_bytes,
                    expected_new_revision=new_rev,
                    trigger="task_board:add",
                )
                if write_res.status == "pre_write_conflict":
                    self._audit.log(
                        "task_board.concurrent_retry",
                        ok=False,
                        actor="mcp",
                        detail={"attempt": attempt},
                    )
                    continue

                snapshot_id = write_res.snapshot_id
                effective_rev = write_res.observed_revision or new_rev
                post_write_drift = write_res.status == "committed_post_write_drift"

                if not snap.initialized:
                    self._audit.log(
                        "task_board.board_initialized",
                        ok=True,
                        actor="mcp",
                        detail={
                            "board_revision": effective_rev,
                            "task_count": len(new_tasks),
                            "snapshot_id": snapshot_id,
                        },
                    )
                add_detail: dict[str, Any] = {
                    "task_id": new_id,
                    "status": clean_status,
                    "priority": clean_priority,
                    "title_len": len(clean_title),
                    "board_revision": effective_rev,
                    "snapshot_id": snapshot_id,
                }
                if post_write_drift:
                    add_detail["post_write_concurrent_modification"] = True
                    add_detail["committed_revision"] = new_rev
                self._audit.log(
                    "task_board.task_added",
                    ok=True,
                    actor="mcp",
                    detail=add_detail,
                )
                resp: dict[str, Any] = {
                    "ok": True,
                    "action": "add",
                    "board_revision": effective_rev,
                    "snapshot_id": snapshot_id,
                    "changed_files": [TASK_BOARD_RELPATH],
                    "task": new_task,
                }
                if post_write_drift:
                    resp["post_write_concurrent_modification"] = True
                    resp["committed_revision"] = new_rev
                    resp["warning"] = (
                        "TASKS.md was modified externally after commit; mutation was not replayed."
                    )
                    if write_res.post_write_error:
                        resp["post_write_verify_error"] = write_res.post_write_error
                return resp

        raise ToolError(
            f"board_concurrent_modification: TASKS.md was modified concurrently after {MAX_CONCURRENT_RETRIES} retries"
        )

    def _handle_update(
        self,
        *,
        task_id: Optional[str],
        title: Optional[str],
        description: Optional[str],
        status: Optional[str],
        priority: Optional[str],
        assignee: Optional[str],
        tags: Optional[list[str]],
        blocked_reason: Optional[str],
        note: Optional[str],
        expected_revision: Optional[str],
        expected_version: Optional[int],
    ) -> dict[str, Any]:
        if not task_id or not isinstance(task_id, str) or not task_id.strip():
            raise ToolError("invalid_argument: task_board(action='update') requires 'task_id'")
        tid = task_id.strip()

        mutable_args = (title, description, status, priority, assignee, tags, blocked_reason, note)
        if all(v is None for v in mutable_args):
            raise ToolError("invalid_argument: task_board(action='update') requires at least one mutable field")

        exp_ver: Optional[int] = None
        if expected_version is not None:
            exp_ver = _parse_int_arg(expected_version, "expected_version")
            if exp_ver < 1:
                raise ToolError("invalid_argument: 'expected_version' must be >= 1")

        # Validate provided field values up-front
        new_title = self._redact(self._validate_title(title)) if title is not None else None
        new_desc = self._redact(self._validate_description(description)) if description is not None else None
        new_status = self._validate_status(status) if status is not None else None
        new_priority = self._validate_priority(priority) if priority is not None else None
        has_assignee = assignee is not None
        new_assignee = self._validate_assignee(assignee) if has_assignee else None
        if new_assignee is not None:
            new_assignee = self._redact(new_assignee)[:MAX_ASSIGNEE_LEN]
        has_tags = tags is not None
        new_tags = [self._redact(t)[:MAX_TAG_LEN] for t in self._validate_tags(tags)] if has_tags else None
        has_blocked = blocked_reason is not None
        new_blocked = self._validate_blocked_reason(blocked_reason) if has_blocked else None
        if new_blocked is not None:
            new_blocked = self._redact(new_blocked)[:MAX_BLOCKED_REASON_LEN]
        has_note = note is not None
        new_note = self._validate_note(note) if has_note else None
        if new_note is not None:
            new_note = self._redact(new_note)[:MAX_NOTE_LEN]

        with self._lock:
            for attempt in range(1, MAX_CONCURRENT_RETRIES + 1):
                snap = self._read_board_locked()
                if expected_revision is not None and snap.board_revision != expected_revision:
                    self._audit.log(
                        "task_board.stale_revision",
                        ok=False,
                        actor="mcp",
                        detail={"expected": str(expected_revision)[:32], "actual": snap.board_revision},
                    )
                    raise ToolError(
                        f"stale_board: expected revision {expected_revision!r}, actual {snap.board_revision!r}"
                    )

                idx = -1
                for i, t in enumerate(snap.tasks):
                    if t.get("id") == tid:
                        idx = i
                        break
                if idx < 0:
                    raise ToolError(f"task_not_found: {tid!r}")

                orig = snap.tasks[idx]
                cur_ver = int(orig.get("version") or 1)
                if exp_ver is not None and cur_ver != exp_ver:
                    self._audit.log(
                        "task_board.stale_task",
                        ok=False,
                        actor="mcp",
                        detail={"task_id": tid, "expected": exp_ver, "actual": cur_ver},
                    )
                    raise ToolError(f"stale_task: task {tid!r} expected version {exp_ver}, actual {cur_ver}")

                from_status = str(orig.get("status") or "pending")
                to_status = new_status if new_status is not None else from_status
                allowed = ALLOWED_TRANSITIONS.get(from_status, frozenset())
                if to_status not in allowed:
                    self._audit.log(
                        "task_board.invalid_transition",
                        ok=False,
                        actor="mcp",
                        detail={"task_id": tid, "from": from_status, "to": to_status},
                    )
                    raise ToolError(
                        f"invalid_transition: {from_status} -> {to_status} "
                        f"(allowed: {', '.join(sorted(allowed))})"
                    )

                updated = dict(orig)
                fields_changed: list[str] = []

                if new_title is not None:
                    updated["title"] = new_title
                    fields_changed.append("title")
                if new_desc is not None:
                    updated["description"] = new_desc
                    fields_changed.append("description")
                if new_status is not None:
                    updated["status"] = to_status
                    fields_changed.append("status")
                if new_priority is not None:
                    updated["priority"] = new_priority
                    fields_changed.append("priority")
                if has_assignee:
                    updated["assignee"] = new_assignee
                    fields_changed.append("assignee")
                if has_tags:
                    updated["tags"] = new_tags
                    fields_changed.append("tags")
                if has_note:
                    updated["note"] = new_note
                    fields_changed.append("note")

                # blocked_reason state-machine rules
                if to_status == "blocked":
                    eff_blocked = new_blocked if has_blocked else updated.get("blocked_reason")
                    if not eff_blocked or not str(eff_blocked).strip():
                        raise ToolError(
                            "invalid_argument: 'blocked_reason' is required when status is 'blocked'"
                        )
                    updated["blocked_reason"] = str(eff_blocked).strip()
                    if has_blocked:
                        fields_changed.append("blocked_reason")
                else:
                    if has_blocked:
                        updated["blocked_reason"] = new_blocked
                        fields_changed.append("blocked_reason")
                    elif from_status == "blocked":
                        updated["blocked_reason"] = None
                        fields_changed.append("blocked_reason")

                now_iso = utc_now_iso()
                # completed_at state-machine rules
                if to_status == "done":
                    if from_status != "done" or not updated.get("completed_at"):
                        updated["completed_at"] = now_iso
                else:
                    if updated.get("completed_at") is not None:
                        updated["completed_at"] = None

                updated["updated_at"] = now_iso
                updated["updated_by"] = "mcp"
                updated["version"] = cur_ver + 1
                self._check_single_task_size(updated)

                new_tasks = list(snap.tasks)
                new_tasks[idx] = updated
                new_tasks.sort(key=_task_id_sort_key)

                new_rev = _compute_board_revision(BOARD_SCHEMA_VERSION, snap.seq, new_tasks)
                new_bytes = self._render_file_bytes(
                    snap,
                    version=BOARD_SCHEMA_VERSION,
                    seq=snap.seq,
                    updated_at=now_iso,
                    tasks=new_tasks,
                )

                write_res = self._atomic_write_board_locked(
                    snap,
                    new_bytes,
                    expected_new_revision=new_rev,
                    trigger="task_board:update",
                )
                if write_res.status == "pre_write_conflict":
                    self._audit.log(
                        "task_board.concurrent_retry",
                        ok=False,
                        actor="mcp",
                        detail={"attempt": attempt},
                    )
                    continue

                snapshot_id = write_res.snapshot_id
                effective_rev = write_res.observed_revision or new_rev
                post_write_drift = write_res.status == "committed_post_write_drift"

                upd_detail: dict[str, Any] = {
                    "task_id": tid,
                    "from_status": from_status,
                    "to_status": to_status,
                    "fields_changed": fields_changed,
                    "version": updated["version"],
                    "board_revision": effective_rev,
                    "snapshot_id": snapshot_id,
                }
                if post_write_drift:
                    upd_detail["post_write_concurrent_modification"] = True
                    upd_detail["committed_revision"] = new_rev
                self._audit.log(
                    "task_board.task_updated",
                    ok=True,
                    actor="mcp",
                    detail=upd_detail,
                )
                resp: dict[str, Any] = {
                    "ok": True,
                    "action": "update",
                    "board_revision": effective_rev,
                    "snapshot_id": snapshot_id,
                    "from_status": from_status,
                    "to_status": to_status,
                    "fields_changed": fields_changed,
                    "changed_files": [TASK_BOARD_RELPATH],
                    "task": updated,
                }
                if post_write_drift:
                    resp["post_write_concurrent_modification"] = True
                    resp["committed_revision"] = new_rev
                    resp["warning"] = (
                        "TASKS.md was modified externally after commit; mutation was not replayed."
                    )
                    if write_res.post_write_error:
                        resp["post_write_verify_error"] = write_res.post_write_error
                return resp

        raise ToolError(
            f"board_concurrent_modification: TASKS.md was modified concurrently after {MAX_CONCURRENT_RETRIES} retries"
        )

    def task_board(
        self,
        action: str,
        task_id: Optional[str] = None,
        title: Optional[str] = None,
        description: Optional[str] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        assignee: Optional[str] = None,
        tags: Optional[list[str]] = None,
        blocked_reason: Optional[str] = None,
        note: Optional[str] = None,
        status_filter: Optional[str] = None,
        assignee_filter: Optional[str] = None,
        query: Optional[str] = None,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
        expected_revision: Optional[str] = None,
        expected_version: Optional[int] = None,
    ) -> dict[str, Any]:
        """Manage structured progress tasks in workspace TASKS.md (list/get/add/update)."""
        act = str(action or "").strip().lower()
        if act == "list":
            return self._handle_list(
                status_filter=status_filter,
                assignee_filter=assignee_filter,
                query=query,
                limit=limit,
                offset=offset,
            )
        if act == "get":
            return self._handle_get(task_id=task_id)
        if act == "add":
            return self._handle_add(
                title=title,
                description=description,
                status=status,
                priority=priority,
                assignee=assignee,
                tags=tags,
                blocked_reason=blocked_reason,
                note=note,
                expected_revision=expected_revision,
            )
        if act == "update":
            return self._handle_update(
                task_id=task_id,
                title=title,
                description=description,
                status=status,
                priority=priority,
                assignee=assignee,
                tags=tags,
                blocked_reason=blocked_reason,
                note=note,
                expected_revision=expected_revision,
                expected_version=expected_version,
            )
        raise ToolError(
            f"invalid_argument: unsupported task_board action {action!r}; expected 'list', 'get', 'add', or 'update'"
        )
