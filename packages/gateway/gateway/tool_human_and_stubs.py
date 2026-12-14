"""Block 7b `ask_human` non-blocking ticket queue and v1 interface stubs (`generate_image`, `dispatch_task`).

Design alignment with 2026-12-10/11 decisions:
- `ask_human`: Non-blocking human ticket queue stored outside the workspace (`home_dir/human_queue.jsonl`,
  owner-only ACL, redacted). Supports `ask` / `status` / `list`. Does NOT mutate workspace files
  (`mutating=False`), so the agent can ask for human guidance even when `read_only=True` or `write_paused=True`.
- `generate_image`: v1 interface shape & validated stub only (image backend line undecided; zero
  external network requests, zero disk writes; validates prompt/aspect_ratio/PathJail paths).
- `dispatch_task`: Block 10 Orca worker-start bridge (disabled by default: returns validated
  `stub_deferred_block10` until explicitly enabled via `allow_dispatch=True` / `--allow-dispatch` /
  `GATEWAY_ALLOW_DISPATCH=1`; enforces target agent allowlist + host agent mapping, PathJail
  context paths, mandatory `require_approval=True`, argv-only `shell=False` subprocess execution,
  timeout cap, and privacy-preserving audit logs with length/SHA-256 only).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from typing import Any, Callable, Mapping, Optional
import uuid

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError

from .audit import AuditLogger, utc_now_iso
from .config import DEFAULT_ORCA_DISPATCH_TIMEOUT_S, MAX_ORCA_DISPATCH_TIMEOUT_S
from .path_jail import PathJail, PathJailError, redact_tool_output
from .security import SecretRedactor, SlidingWindowRateLimiter, apply_owner_only_acl, token_fingerprint
from .tool_runner import build_sanitized_env
from .tools import current_session_id_var, effective_task_id_var

ALLOWED_IMAGE_ASPECT_RATIOS = frozenset({"1:1", "16:9", "9:16", "4:3", "3:4", "3:2", "2:3"})
ALLOWED_IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
ALLOWED_DISPATCH_AGENTS = frozenset({"codex", "claude", "hermes", "local", "antigravity"})
SUPPORTED_HOST_ORCA_AGENTS: Mapping[str, str] = {
    "antigravity": "antigravity",
    "codex": "codex",
    "hermes": "hermes",
}
UNSUPPORTED_HOST_ORCA_AGENTS = frozenset({"claude", "local"})
ALLOWED_PRIORITIES = frozenset({"low", "normal", "high"})
MAX_HUMAN_TICKETS = 500
MAX_ACTIVE_ANSWERED_HISTORY = 100
DEFAULT_ASK_RATE_LIMIT_PER_MIN = 10
_MAX_ORCA_ERROR_CHARS = 512
_REASON_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def _parse_int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}") from exc


class HumanTicketQueue:
    """Thread-safe JSONL ticket queue persisted outside the workspace (home_dir/human_queue.jsonl)."""

    def __init__(
        self,
        path: Path,
        audit: AuditLogger,
        *,
        enforce_acl: bool = True,
        redactor: Optional[SecretRedactor] = None,
        max_pending_tickets: int = MAX_HUMAN_TICKETS,
        max_asks_per_min: int = DEFAULT_ASK_RATE_LIMIT_PER_MIN,
        max_active_answered: int = MAX_ACTIVE_ANSWERED_HISTORY,
    ) -> None:
        self.path = Path(path)
        self.archive_path = self.path.with_name(self.path.stem + ".archive.jsonl")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._audit = audit
        self._enforce_acl = enforce_acl
        self._redactor = redactor
        self._max_pending = max(1, int(max_pending_tickets))
        self._max_active_answered = max(1, int(max_active_answered))
        self._rate_limiter = SlidingWindowRateLimiter(max_requests=max(1, int(max_asks_per_min)), window_s=60.0)
        self._lock = threading.Lock()
        if not self.path.exists():
            self.path.touch()
        if self._enforce_acl:
            apply_owner_only_acl(self.path, is_dir=False)

    def _current_session_fp(self) -> Optional[str]:
        raw = current_session_id_var.get()
        return token_fingerprint(raw) if raw else None

    def _current_client_fp(self) -> Optional[str]:
        tok = get_access_token()
        if tok is not None and getattr(tok, "client_id", None):
            return token_fingerprint(str(tok.client_id))
        return None

    def _current_task_id(self) -> str:
        return effective_task_id_var.get() or "default"

    @staticmethod
    def _can_see_ticket_status(
        rec: dict[str, Any],
        *,
        session_id: Optional[str],
        client_fp: Optional[str],
        task_id: Optional[str],
    ) -> bool:
        """G-A1 visibility for `status(ticket_id)`: allows same OAuth client, same session, or same bound task."""
        rec_client_fp = rec.get("client_fp")
        rec_session_id = rec.get("session_id")
        rec_task_id = rec.get("task_id")

        if client_fp is not None and rec_client_fp and rec_client_fp == client_fp:
            return True
        if session_id is not None and rec_session_id and rec_session_id == session_id:
            if not rec_client_fp or not client_fp or rec_client_fp == client_fp:
                return True
        if task_id is not None and task_id != "default" and rec_task_id == task_id:
            # B8-5: Legacy records without `client_fp` remain strictly session-scoped;
            # task_id matching only applies when both record and caller share a non-empty `client_fp`.
            if rec_client_fp and client_fp and rec_client_fp == client_fp:
                return True
        if session_id is None and client_fp is None and (task_id is None or task_id == "default"):
            return rec_session_id is None and rec_client_fp is None
        return False

    @staticmethod
    def _can_see_ticket_list(
        rec: dict[str, Any],
        *,
        session_id: Optional[str],
        client_fp: Optional[str],
        task_id: Optional[str],
    ) -> bool:
        """Visibility for `list`: preserves O1 session isolation on unbound sessions while allowing same bound task."""
        rec_client_fp = rec.get("client_fp")
        rec_session_id = rec.get("session_id")
        rec_task_id = rec.get("task_id")

        if session_id is not None and rec_session_id == session_id:
            if not rec_client_fp or not client_fp or rec_client_fp == client_fp:
                return True
        if task_id is not None and task_id != "default" and rec_task_id == task_id:
            # B8-5: Legacy records without `client_fp` remain strictly session-scoped;
            # task_id matching only applies when both record and caller share a non-empty `client_fp`.
            if rec_client_fp and client_fp and rec_client_fp == client_fp:
                return True
        if session_id is None and client_fp is None and (task_id is None or task_id == "default"):
            return rec_session_id is None and rec_client_fp is None
        return False

    def _compact_locked(self, tickets: dict[str, dict[str, Any]]) -> None:
        """S13: Archive answered tickets beyond active history so answered tickets never lock out the queue."""
        answered = [
            rec for rec in tickets.values() if str(rec.get("status", "")).lower() == "answered"
        ]
        if len(answered) <= self._max_active_answered:
            return
        answered.sort(key=lambda r: str(r.get("answered_at") or r.get("created_at") or ""))
        to_archive = answered[: len(answered) - self._max_active_answered]
        archive_ids = {r["ticket_id"] for r in to_archive}

        with self.archive_path.open("ab") as af:
            for rec in to_archive:
                line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
                af.write(line.encode("utf-8"))
            af.flush()
        if self._enforce_acl:
            apply_owner_only_acl(self.archive_path, is_dir=False)

        remaining = [rec for tid, rec in tickets.items() if tid not in archive_ids]
        tmp_path = self.path.with_suffix(".jsonl.tmp")
        with tmp_path.open("wb") as tf:
            for rec in remaining:
                line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
                tf.write(line.encode("utf-8"))
            tf.flush()
        tmp_path.replace(self.path)
        if self._enforce_acl:
            apply_owner_only_acl(self.path, is_dir=False)

    def _load_all_locked(self) -> dict[str, dict[str, Any]]:
        tickets: dict[str, dict[str, Any]] = {}
        if not self.path.exists():
            return tickets
        for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            tid = rec.get("ticket_id")
            if isinstance(tid, str) and tid:
                tickets[tid] = rec
        return tickets

    def _append_locked(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.path.open("ab") as f:
            f.write(line.encode("utf-8"))
            f.flush()

    def create_ticket(
        self,
        *,
        question: str,
        context: str = "",
        options: Optional[list[str]] = None,
        urgency: str = "normal",
        actor: str = "mcp",
    ) -> dict[str, Any]:
        q_clean = redact_tool_output(str(question).strip(), redactor=self._redactor)
        if not q_clean:
            raise ToolError("ask_human(action='ask') requires a non-empty 'question'")
        if len(q_clean) > 2000:
            raise ToolError("question exceeds maximum length (2000 chars)")
        urg = str(urgency).strip().lower()
        if urg not in ALLOWED_PRIORITIES:
            raise ToolError(f"urgency must be one of {sorted(ALLOWED_PRIORITIES)}; got {urgency!r}")

        safe_opts: list[str] = []
        if options is not None:
            if not isinstance(options, list) or len(options) > 8:
                raise ToolError("options must be a list of at most 8 short choices")
            for opt in options:
                txt = redact_tool_output(str(opt).strip()[:200], redactor=self._redactor)
                if txt:
                    safe_opts.append(txt)

        ctx_clean = redact_tool_output(str(context or "").strip()[:2000], redactor=self._redactor)
        session_fp = self._current_session_fp()
        client_fp = self._current_client_fp()
        task_id = self._current_task_id()
        rate_key = session_fp or actor or "anonymous"
        # S13: Per-session rate limit prevents flooding the human operator queue.
        if not self._rate_limiter.allow(rate_key):
            self._audit.log(
                "human.ticket_rate_limited",
                ok=False,
                actor=actor,
                detail={"session_id": session_fp},
            )
            raise ToolError("rate_limited: ask_human ticket creation rate limit exceeded; wait before asking again")

        ticket_id = f"hum_{uuid.uuid4().hex[:12]}"
        record = {
            "ticket_id": ticket_id,
            "status": "pending",
            "blocking": False,
            "question": q_clean,
            "context": ctx_clean,
            "options": safe_opts,
            "urgency": urg,
            "session_id": session_fp,
            "client_fp": client_fp,
            "task_id": task_id,
            "created_at": utc_now_iso(),
            "answered_at": None,
            "answer": None,
            "answered_by": None,
        }
        with self._lock:
            existing = self._load_all_locked()
            self._compact_locked(existing)
            # S13: Capacity applies to PENDING tickets only; answered tickets are archived/compacted.
            pending_count = sum(
                1 for t in existing.values() if str(t.get("status", "")).lower() == "pending"
            )
            if pending_count >= self._max_pending:
                raise ToolError(f"human ticket queue pending capacity ({self._max_pending}) reached")
            self._append_locked(record)

        self._audit.log(
            "human.ticket_created",
            ok=True,
            actor=actor,
            detail={
                "ticket_id": ticket_id,
                "urgency": urg,
                "options_count": len(safe_opts),
                "question_len": len(q_clean),
                "client_fp": client_fp,
                "task_id": task_id,
            },
        )
        return record

    def get_ticket(
        self,
        ticket_id: str,
        *,
        session_id: Optional[str] = None,
        client_fp: Optional[str] = None,
        task_id: Optional[str] = None,
        enforce_scope: bool = False,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            rec = self._load_all_locked().get(ticket_id)
            if rec is None and self.archive_path.exists():
                for line in self.archive_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        arch = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if arch.get("ticket_id") == ticket_id:
                        rec = arch
        if rec is None:
            return None
        scoped = enforce_scope or session_id is not None or client_fp is not None or (
            task_id is not None and task_id != "default"
        )
        if scoped and not self._can_see_ticket_status(
            rec,
            session_id=session_id,
            client_fp=client_fp,
            task_id=task_id,
        ):
            return None
        return rec

    def list_tickets(
        self,
        *,
        status: Optional[str] = None,
        limit: int = 20,
        session_id: Optional[str] = None,
        client_fp: Optional[str] = None,
        task_id: Optional[str] = None,
        enforce_scope: bool = False,
    ) -> list[dict[str, Any]]:
        cap = max(1, min(_parse_int_arg(limit, "limit"), 100))
        with self._lock:
            items = list(self._load_all_locked().values())
        scoped = enforce_scope or session_id is not None or client_fp is not None or (
            task_id is not None and task_id != "default"
        )
        if scoped:
            items = [
                t
                for t in items
                if self._can_see_ticket_list(
                    t,
                    session_id=session_id,
                    client_fp=client_fp,
                    task_id=task_id,
                )
            ]
        if status:
            want = status.strip().lower()
            items = [t for t in items if str(t.get("status", "")).lower() == want]
        items.sort(key=lambda t: str(t.get("created_at", "")), reverse=True)
        return items[:cap]

    def reply_ticket(self, ticket_id: str, *, answer: str, answered_by: str = "human") -> dict[str, Any]:
        ans_clean = redact_tool_output(str(answer).strip(), redactor=self._redactor)
        if not ans_clean:
            raise ValueError("answer must be non-empty")
        with self._lock:
            tickets = self._load_all_locked()
            rec = tickets.get(ticket_id)
            if rec is None:
                raise KeyError(f"Unknown ticket_id: {ticket_id!r}")
            updated = dict(rec)
            updated["status"] = "answered"
            updated["answer"] = ans_clean[:4000]
            updated["answered_at"] = utc_now_iso()
            updated["answered_by"] = str(answered_by)[:64]
            self._append_locked(updated)
            tickets[ticket_id] = updated
            self._compact_locked(tickets)

        self._audit.log(
            "human.ticket_answered",
            ok=True,
            actor=answered_by,
            detail={"ticket_id": ticket_id, "answer_len": len(updated["answer"])},
        )
        return updated

    def ask_human(
        self,
        action: str = "ask",
        question: Optional[str] = None,
        context: str = "",
        options: Optional[list[str]] = None,
        urgency: str = "normal",
        ticket_id: Optional[str] = None,
        status_filter: Optional[str] = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Non-blocking human Q&A ticket tool (`ask`, `status`, `list`)."""
        act = str(action).strip().lower()
        if act not in ("ask", "status", "list"):
            raise ToolError(f"Unsupported ask_human action {action!r}; expected 'ask', 'status', or 'list'")
        if act == "ask":
            rec = self.create_ticket(
                question=question or "",
                context=context,
                options=options,
                urgency=urgency,
                actor="mcp",
            )
            return {"ok": True, "action": "ask", "ticket": rec}
        if act == "status":
            if not ticket_id or not str(ticket_id).strip():
                raise ToolError("ask_human(action='status') requires 'ticket_id'")
            # O1 + G-A1: Same OAuth client / same session / same bound task can read ticket status.
            rec = self.get_ticket(
                str(ticket_id).strip(),
                session_id=self._current_session_fp(),
                client_fp=self._current_client_fp(),
                task_id=self._current_task_id(),
                enforce_scope=True,
            )
            if rec is None:
                raise ToolError(f"Unknown ticket_id: {ticket_id!r}")
            return {"ok": True, "action": "status", "ticket": rec}
        # O1 + G-A1: Scope MCP list_tickets to caller's session or same bound non-default task.
        items = self.list_tickets(
            status=status_filter,
            limit=limit,
            session_id=self._current_session_fp(),
            client_fp=self._current_client_fp(),
            task_id=self._current_task_id(),
            enforce_scope=True,
        )
        return {"ok": True, "action": "list", "count": len(items), "tickets": items}


def _resolve_orca_cli_binary(configured_path: Optional[str]) -> str:
    if configured_path:
        return configured_path
    if os.name == "nt":
        found = shutil.which("orca.exe") or shutil.which("orca")
        if found:
            return found
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            candidate = Path(local_app_data) / "Programs" / "orca" / "resources" / "bin" / "orca.exe"
            if candidate.exists():
                return str(candidate)
        return "orca.exe"
    return shutil.which("orca") or "orca"


def _build_orca_env(
    orca_appdata: Optional[str],
    *,
    inherit_terminal_handle: bool = True,
) -> dict[str, str]:
    env = build_sanitized_env()
    appdata = orca_appdata if orca_appdata else os.environ.get("APPDATA", "").strip()
    if appdata:
        env["APPDATA"] = appdata
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        env["LOCALAPPDATA"] = local_appdata
    if inherit_terminal_handle:
        term_handle = os.environ.get("ORCA_TERMINAL_HANDLE", "").strip()
        if term_handle:
            env["ORCA_TERMINAL_HANDLE"] = term_handle
    return env


def _build_dispatch_spec(instruction: str, *, priority: str, context_paths: list[str]) -> str:
    body = f"Task:\n{instruction}" if instruction.startswith("-") else instruction
    lines = [body]
    meta_lines: list[str] = []
    if priority and priority != "normal":
        meta_lines.append(f"Priority: {priority}")
    if context_paths:
        meta_lines.append("Context paths (workspace-relative):")
        for cp in context_paths:
            meta_lines.append(f"- {cp}")
    if meta_lines:
        lines.append("")
        lines.extend(meta_lines)
    return "\n".join(lines)


def _parse_json_object(raw_stdout: str) -> Optional[dict[str, Any]]:
    text = (raw_stdout or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        cand = line.strip()
        if cand.startswith("{") and cand.endswith("}"):
            try:
                parsed = json.loads(cand)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None


def _extract_receipt_str(
    payloads: list[dict[str, Any]],
    keys: tuple[str, ...],
    *,
    nested_key: Optional[str] = None,
    redactor: Optional[SecretRedactor] = None,
) -> Optional[str]:
    for obj in payloads:
        for k in keys:
            val = obj.get(k)
            if isinstance(val, str) and val.strip():
                return redact_tool_output(val.strip(), redactor=redactor)[:256]
        if nested_key:
            nested = obj.get(nested_key)
            if isinstance(nested, dict):
                val = nested.get("id")
                if isinstance(val, str) and val.strip():
                    return redact_tool_output(val.strip(), redactor=redactor)[:256]
    return None


def _extract_orca_error(
    parsed: Optional[dict[str, Any]],
    stderr: str,
    stdout: str,
    *,
    redactor: Optional[SecretRedactor] = None,
) -> tuple[str, str]:
    reason = "orca_dispatch_failed"
    message_parts: list[str] = []
    if isinstance(parsed, dict):
        sources: list[dict[str, Any]] = []
        if isinstance(parsed.get("error"), dict):
            sources.append(parsed["error"])
        if isinstance(parsed.get("result"), dict):
            sources.append(parsed["result"])
        sources.append(parsed)
        for src in sources:
            for code_key in ("code", "reason"):
                raw_code = src.get(code_key)
                if isinstance(raw_code, str) and raw_code.strip():
                    slug = raw_code.strip().lower().replace(" ", "_")
                    if _REASON_SLUG_RE.match(slug):
                        reason = slug
                        break
            if reason != "orca_dispatch_failed":
                break
        for src in sources:
            for msg_key in ("message", "error", "detail"):
                raw_msg = src.get(msg_key)
                if isinstance(raw_msg, str) and raw_msg.strip():
                    message_parts.append(raw_msg.strip())
                    break
            failed_stage = src.get("failedStage") or src.get("failed_stage")
            if isinstance(failed_stage, str) and failed_stage.strip():
                message_parts.append(f"failedStage={failed_stage.strip()}")
            if message_parts:
                break
    if not message_parts:
        raw_err = (stderr or "").strip() or (stdout or "").strip()
        if raw_err:
            message_parts.append(raw_err)
    combined = "; ".join(message_parts) if message_parts else "Orca worker-start failed without error details"
    safe_msg = redact_tool_output(combined, redactor=redactor)[:_MAX_ORCA_ERROR_CHARS]
    return reason, safe_msg


class V1StubTools:
    """Validated v1 tools for `generate_image` (stub) and `dispatch_task` (Block 10 Orca bridge, default stub)."""

    def __init__(
        self,
        jail: PathJail,
        audit: AuditLogger,
        *,
        redactor: Optional[SecretRedactor] = None,
        allow_dispatch: bool = False,
        orca_cli_path: Optional[str] = None,
        orca_appdata: Optional[str] = None,
        orca_worktree: Optional[str] = None,
        orca_from_handle: Optional[str] = None,
        orca_dispatch_timeout_s: int = DEFAULT_ORCA_DISPATCH_TIMEOUT_S,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    ) -> None:
        self._jail = jail
        self._audit = audit
        self._redactor = redactor
        self._allow_dispatch = bool(allow_dispatch)
        self._orca_cli_path = orca_cli_path
        self._orca_appdata = orca_appdata
        self._orca_worktree = orca_worktree
        self._orca_from_handle = orca_from_handle
        self._orca_dispatch_timeout_s = max(1, min(int(orca_dispatch_timeout_s), MAX_ORCA_DISPATCH_TIMEOUT_S))
        self._subprocess_runner = subprocess_runner

    def generate_image(
        self,
        prompt: str,
        output_path: str,
        aspect_ratio: str = "1:1",
        style: str = "default",
        negative_prompt: str = "",
        reference_paths: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Interface shape & stub for image generation (backend line undecided; zero network/disk writes)."""
        p_clean = redact_tool_output(str(prompt or "").strip(), redactor=self._redactor)
        if not p_clean:
            raise ToolError("generate_image requires a non-empty 'prompt'")
        if len(p_clean) > 2000:
            raise ToolError("prompt exceeds maximum length (2000 chars)")

        ratio = str(aspect_ratio or "1:1").strip()
        if ratio not in ALLOWED_IMAGE_ASPECT_RATIOS:
            raise ToolError(
                f"Unsupported aspect_ratio {ratio!r}; allowed: {sorted(ALLOWED_IMAGE_ASPECT_RATIOS)}"
            )

        try:
            resolved_out, rel_out = self._jail.resolve(output_path, allow_root=False, must_exist=False)
        except PathJailError as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        if resolved_out.suffix.lower() not in ALLOWED_IMAGE_EXTENSIONS:
            raise ToolError(
                f"output_path must use an image extension ({sorted(ALLOWED_IMAGE_EXTENSIONS)}); got {rel_out!r}"
            )

        safe_refs: list[str] = []
        if reference_paths:
            if not isinstance(reference_paths, list) or len(reference_paths) > 4:
                raise ToolError("reference_paths must be a list of at most 4 workspace paths")
            for rp in reference_paths:
                try:
                    _, rel_ref = self._jail.resolve(str(rp), allow_root=False, must_exist=True)
                except (PathJailError, FileNotFoundError) as exc:
                    raise ToolError(f"reference_path_denied: {exc}") from exc
                safe_refs.append(rel_ref)

        self._audit.log(
            "stub.generate_image_invoked",
            ok=False,
            actor="mcp",
            detail={
                "status": "stub_unwired",
                "output_path": rel_out,
                "aspect_ratio": ratio,
                "reference_count": len(safe_refs),
            },
        )
        return {
            "ok": False,
            "implemented": False,
            "status": "stub_unwired",
            "reason": "image_backend_not_configured",
            "validated_request": {
                "prompt_chars": len(p_clean),
                "output_path": rel_out,
                "aspect_ratio": ratio,
                "style": str(style or "default")[:64],
                "has_negative_prompt": bool((negative_prompt or "").strip()),
                "reference_paths": safe_refs,
            },
            "note": (
                "generate_image is reserved in the v1 tool contract as an interface stub; "
                "no external image pipeline is wired in Block 7b."
            ),
        }

    def dispatch_task(
        self,
        target_agent: str,
        instruction: str,
        priority: str = "normal",
        context_paths: Optional[list[str]] = None,
        require_approval: bool = True,
    ) -> dict[str, Any]:
        """Interface shape & stub for delegating work to another Orca agent (wired in Block 10)."""
        agent = str(target_agent or "").strip().lower()
        if agent not in ALLOWED_DISPATCH_AGENTS:
            raise ToolError(
                f"target_agent {target_agent!r} is not in allowlist ({sorted(ALLOWED_DISPATCH_AGENTS)})"
            )
        instr = redact_tool_output(str(instruction or "").strip(), redactor=self._redactor)
        if not instr:
            raise ToolError("dispatch_task requires a non-empty 'instruction'")
        if len(instr) > 4000:
            raise ToolError("instruction exceeds maximum length (4000 chars)")

        prio = str(priority or "normal").strip().lower()
        if prio not in ALLOWED_PRIORITIES:
            raise ToolError(f"priority must be one of {sorted(ALLOWED_PRIORITIES)}; got {priority!r}")

        if require_approval is not True:
            raise ToolError(
                "dispatch_policy_denied: require_approval=True is mandatory in v1 (silent delegation is forbidden)"
            )

        safe_ctx: list[str] = []
        if context_paths:
            if not isinstance(context_paths, list) or len(context_paths) > 16:
                raise ToolError("context_paths must be a list of at most 16 workspace paths")
            for cp in context_paths:
                try:
                    _, rel_cp = self._jail.resolve(str(cp), allow_root=False, must_exist=True)
                except (PathJailError, FileNotFoundError) as exc:
                    raise ToolError(f"context_path_denied: {exc}") from exc
                safe_ctx.append(rel_cp)

        instr_chars = len(instr)
        instr_sha256 = hashlib.sha256(instr.encode("utf-8")).hexdigest()
        validated_request = {
            "target_agent": agent,
            "priority": prio,
            "instruction_chars": instr_chars,
            "instruction_sha256": instr_sha256,
            "context_paths": safe_ctx,
            "require_approval": True,
        }

        if not self._allow_dispatch:
            self._audit.log(
                "stub.dispatch_task_invoked",
                ok=False,
                actor="mcp",
                detail={
                    "status": "stub_deferred_block10",
                    "target_agent": agent,
                    "priority": prio,
                    "instruction_chars": instr_chars,
                    "instruction_sha256": instr_sha256,
                    "context_count": len(safe_ctx),
                    "require_approval": True,
                },
            )
            return {
                "ok": False,
                "implemented": False,
                "status": "stub_deferred_block10",
                "reason": "orca_bridge_scheduled_block10",
                "validated_request": validated_request,
                "note": (
                    "dispatch_task is disabled by default (safe stub mode); "
                    "enable via --allow-dispatch / GATEWAY_ALLOW_DISPATCH=1 to dispatch via Orca CLI."
                ),
            }

        def _fail(
            reason: str,
            error: str,
            *,
            orca_agent: Optional[str] = None,
            worktree_val: Optional[str] = None,
            returncode: Optional[int] = None,
            extra_audit: Optional[dict[str, Any]] = None,
            extra_resp: Optional[dict[str, Any]] = None,
        ) -> dict[str, Any]:
            detail: dict[str, Any] = {
                "status": "failed",
                "reason": reason,
                "target_agent": agent,
                "priority": prio,
                "instruction_chars": instr_chars,
                "instruction_sha256": instr_sha256,
                "context_count": len(safe_ctx),
                "require_approval": True,
            }
            if orca_agent is not None:
                detail["orca_agent"] = orca_agent
            if worktree_val is not None:
                detail["worktree"] = worktree_val
            if returncode is not None:
                detail["returncode"] = returncode
            if extra_audit:
                detail.update(extra_audit)
            self._audit.log("dispatch.task_failed", ok=False, actor="mcp", detail=detail)

            resp: dict[str, Any] = {
                "ok": False,
                "implemented": True,
                "status": "failed",
                "reason": reason,
                "error": error,
                "target_agent": agent,
                "validated_request": validated_request,
            }
            if orca_agent is not None:
                resp["orca_agent"] = orca_agent
            if worktree_val is not None:
                resp["worktree"] = worktree_val
            if returncode is not None:
                resp["returncode"] = returncode
            if extra_resp:
                resp.update(extra_resp)
            return resp

        mapped_agent = SUPPORTED_HOST_ORCA_AGENTS.get(agent)
        if mapped_agent is None:
            return _fail(
                "unsupported_agent_on_host",
                (
                    f"unsupported_agent_on_host: target_agent {agent!r} is not installed on this Orca host "
                    f"(supported: {sorted(SUPPORTED_HOST_ORCA_AGENTS)})"
                ),
                extra_resp={"supported_host_agents": sorted(SUPPORTED_HOST_ORCA_AGENTS)},
            )

        worktree = self._orca_worktree
        if not worktree:
            return _fail(
                "orca_worktree_not_configured",
                "orca_worktree must be configured (--orca-worktree / GATEWAY_ORCA_WORKTREE) before dispatching",
                orca_agent=mapped_agent,
            )

        orca_bin = _resolve_orca_cli_binary(self._orca_cli_path)
        spec_text = _build_dispatch_spec(instr, priority=prio, context_paths=safe_ctx)
        argv = [
            orca_bin,
            "orchestration",
            "worker-start",
            "--spec",
            spec_text,
            "--agent",
            mapped_agent,
            "--worktree",
            worktree,
        ]
        if self._orca_from_handle:
            argv.extend(["--from", self._orca_from_handle])
        argv.append("--json")
        env = _build_orca_env(
            self._orca_appdata,
            inherit_terminal_handle=not bool(self._orca_from_handle),
        )
        timeout_s = self._orca_dispatch_timeout_s
        runner = self._subprocess_runner if self._subprocess_runner is not None else subprocess.run

        try:
            proc = runner(
                argv,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                timeout=timeout_s,
                env=env,
                cwd=str(self._jail.root),
            )
        except subprocess.TimeoutExpired:
            return _fail(
                "orca_timeout",
                f"Orca worker-start timed out after {timeout_s}s",
                orca_agent=mapped_agent,
                worktree_val=worktree,
                extra_audit={"timeout_s": timeout_s},
                extra_resp={"timeout_s": timeout_s},
            )
        except FileNotFoundError as exc:
            err_msg = redact_tool_output(str(exc), redactor=self._redactor)[:_MAX_ORCA_ERROR_CHARS]
            return _fail(
                "orca_cli_not_found",
                f"Orca CLI executable not found: {err_msg}",
                orca_agent=mapped_agent,
                worktree_val=worktree,
            )
        except OSError as exc:
            err_msg = redact_tool_output(str(exc), redactor=self._redactor)[:_MAX_ORCA_ERROR_CHARS]
            return _fail(
                "orca_exec_error",
                f"Failed to execute Orca CLI: {err_msg}",
                orca_agent=mapped_agent,
                worktree_val=worktree,
            )
        except Exception as exc:
            err_msg = redact_tool_output(f"{type(exc).__name__}: {exc}", redactor=self._redactor)[
                :_MAX_ORCA_ERROR_CHARS
            ]
            return _fail(
                "orca_internal_error",
                err_msg,
                orca_agent=mapped_agent,
                worktree_val=worktree,
            )

        raw_stdout = proc.stdout or ""
        raw_stderr = proc.stderr or ""
        parsed = _parse_json_object(raw_stdout)

        if proc.returncode != 0 or (isinstance(parsed, dict) and parsed.get("ok") is False):
            reason_code, err_msg = _extract_orca_error(
                parsed, raw_stderr, raw_stdout, redactor=self._redactor
            )
            return _fail(
                reason_code,
                err_msg,
                orca_agent=mapped_agent,
                worktree_val=worktree,
                returncode=proc.returncode,
            )

        if parsed is None:
            err_msg = redact_tool_output(
                (raw_stdout.strip() or raw_stderr.strip() or "empty stdout"),
                redactor=self._redactor,
            )[:_MAX_ORCA_ERROR_CHARS]
            return _fail(
                "orca_invalid_json_response",
                f"Orca CLI returned non-JSON output: {err_msg}",
                orca_agent=mapped_agent,
                worktree_val=worktree,
                returncode=proc.returncode,
            )

        result_obj = parsed.get("result") if isinstance(parsed.get("result"), dict) else {}
        payloads = [result_obj, parsed] if result_obj else [parsed]
        task_id = _extract_receipt_str(payloads, ("taskId", "task_id"), nested_key="task", redactor=self._redactor)
        dispatch_id = _extract_receipt_str(
            payloads, ("dispatchId", "dispatch_id"), nested_key="dispatch", redactor=self._redactor
        )
        run_id = _extract_receipt_str(payloads, ("runId", "run_id"), nested_key="run", redactor=self._redactor)
        worker_handle = _extract_receipt_str(
            payloads, ("workerHandle", "worker_handle", "handle"), nested_key="worker", redactor=self._redactor
        )
        terminal = _extract_receipt_str(
            payloads, ("terminal", "terminalHandle", "terminal_handle"), redactor=self._redactor
        )
        state = _extract_receipt_str(payloads, ("state", "status"), redactor=self._redactor)
        stage = _extract_receipt_str(payloads, ("stage",), redactor=self._redactor)
        workspace = _extract_receipt_str(payloads, ("workspace", "worktree"), redactor=self._redactor)

        receipt: dict[str, Any] = {}
        for rk, rv in (
            ("task_id", task_id),
            ("dispatch_id", dispatch_id),
            ("run_id", run_id),
            ("worker_handle", worker_handle),
            ("terminal", terminal),
            ("state", state),
            ("stage", stage),
            ("workspace", workspace),
        ):
            if rv is not None:
                receipt[rk] = rv

        self._audit.log(
            "dispatch.task_dispatched",
            ok=True,
            actor="mcp",
            detail={
                "status": "dispatched",
                "target_agent": agent,
                "orca_agent": mapped_agent,
                "worktree": worktree,
                "priority": prio,
                "instruction_chars": instr_chars,
                "instruction_sha256": instr_sha256,
                "context_count": len(safe_ctx),
                "require_approval": True,
                "task_id": task_id,
                "dispatch_id": dispatch_id,
                "run_id": run_id,
            },
        )
        return {
            "ok": True,
            "implemented": True,
            "status": "dispatched",
            "target_agent": agent,
            "orca_agent": mapped_agent,
            "worktree": worktree,
            "task_id": task_id,
            "dispatch_id": dispatch_id,
            "run_id": run_id,
            "receipt": receipt,
            "validated_request": validated_request,
        }
