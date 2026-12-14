"""Fixed toolset registry (<= 13 tools), mandatory annotations, policy gate, and 7a probe tool.

Design v0.2 & Block 7a/8 invariants:
- Tool count is strictly capped at <= 13 and frozen before serving (no dynamic toolset switching).
- Every tool MUST declare explicit ToolAnnotations (readOnlyHint, destructiveHint,
  idempotentHint, openWorldHint all explicit bools); unannotated tools are rejected at registration.
- Read-only / write-pause policy is enforced on the server at invocation time, not by mutating the
  advertised tool list.
- Every tool call emits contiguous started -> finished/failed telemetry events and writes a
  sanitized execution receipt to the audit log.
"""
from __future__ import annotations

import asyncio
from collections import OrderedDict
import concurrent.futures
from contextvars import ContextVar
from dataclasses import dataclass
import functools
import inspect
import json
import re
import threading
import time
from typing import Any, Callable, Optional
import uuid

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations

from . import __version__
from .audit import AuditLogger, utc_now_iso
from .config import GatewayConfig, MAX_TOOL_COUNT
from .security import apply_owner_only_acl, hash_secret, redact_text, token_fingerprint
from .telemetry import TelemetryEmitter

current_task_id_var: ContextVar[Optional[str]] = ContextVar("gateway_current_task_id", default=None)
effective_task_id_var: ContextVar[str] = ContextVar("gateway_effective_task_id", default="default")
current_session_id_var: ContextVar[Optional[str]] = ContextVar("gateway_current_session_id", default=None)
current_is_direct_loopback_var: ContextVar[bool] = ContextVar("gateway_current_is_direct_loopback", default=False)

_VALID_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def validate_task_id_format(task_id: str) -> bool:
    if not isinstance(task_id, str):
        return False
    if not task_id or task_id == "default":
        return False
    return bool(_VALID_TASK_ID_RE.match(task_id))


@dataclass(frozen=True)
class TaskBinding:
    task_id: str
    client_id: Optional[str]
    session_id: Optional[str]
    expires_at: float


class TaskBindingRegistry:
    """Anti-spoofing task_id ownership registry compatible with Block 9 single-flight correlation (H-8).

    Rules:
    - OAuth clients cannot self-assert arbitrary X-Task-Id values unless that task_id was
      explicitly bound to that principal/session via local control plane (/v1/tasks/{id}/bind)
      or runtime.task_bindings.bind_task().
    - Direct-loopback master operator requests may pass validated X-Task-Id (unless bound to
      another client).
    - Proxied / remote requests without matching binding always fall back to task_id="default"
      with session_id fingerprint attached (ready for Block 9 single-flight window claiming).
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        max_entries: int = 512,
    ) -> None:
        self._clock = clock
        self._max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()
        self._by_task: OrderedDict[str, TaskBinding] = OrderedDict()
        self._by_session: OrderedDict[str, tuple[str, str, float]] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired_tasks = [k for k, b in self._by_task.items() if b.expires_at <= now]
        for k in expired_tasks:
            del self._by_task[k]
        expired_sessions = [k for k, (_, _, exp) in self._by_session.items() if exp <= now]
        for k in expired_sessions:
            del self._by_session[k]

    def bind_task(
        self,
        task_id: str,
        *,
        client_id: Optional[str] = None,
        session_id: Optional[str] = None,
        ttl_s: float = 3600.0,
    ) -> TaskBinding:
        if not validate_task_id_format(task_id):
            raise ValueError(f"Invalid task_id format: {task_id!r}")
        now = float(self._clock())
        expires_at = now + max(1.0, float(ttl_s))
        binding = TaskBinding(
            task_id=task_id,
            client_id=client_id,
            session_id=session_id,
            expires_at=expires_at,
        )
        with self._lock:
            self._prune_locked(now)
            self._by_task[task_id] = binding
            self._by_task.move_to_end(task_id)
            while len(self._by_task) > self._max_entries:
                self._by_task.popitem(last=False)
            if session_id and client_id:
                self._by_session[session_id] = (client_id, task_id, expires_at)
                self._by_session.move_to_end(session_id)
                while len(self._by_session) > self._max_entries:
                    self._by_session.popitem(last=False)
        return binding

    def unbind_task(self, task_id: str) -> bool:
        with self._lock:
            removed = self._by_task.pop(task_id, None) is not None
            stale_s = [s for s, (_, tid, _) in self._by_session.items() if tid == task_id]
            for s in stale_s:
                del self._by_session[s]
            return removed

    def resolve_task_id(
        self,
        requested_task_id: Optional[str],
        *,
        client_id: str,
        session_id: Optional[str],
        is_direct_loopback: bool,
    ) -> tuple[str, Optional[str]]:
        """Return (effective_task_id, spoof_or_rejection_reason)."""
        now = float(self._clock())
        with self._lock:
            self._prune_locked(now)

            if requested_task_id is None:
                if session_id and session_id in self._by_session:
                    s_client, s_task, _ = self._by_session[session_id]
                    if s_client == client_id:
                        return s_task, None
                return "default", None

            if not validate_task_id_format(requested_task_id):
                return "default", "invalid_task_id_format"

            binding = self._by_task.get(requested_task_id)
            if binding is not None:
                if binding.client_id is not None and binding.client_id != client_id:
                    return "default", "task_id_owned_by_another_client"
                if binding.session_id is not None and binding.session_id != session_id:
                    return "default", "task_id_owned_by_another_session"
                if not is_direct_loopback and binding.client_id is None:
                    return "default", "untrusted_remote_task_id_header"
                return requested_task_id, None

            # Unbound task_id: only trusted direct-loopback master operator can self-assert
            if client_id == "master" and is_direct_loopback:
                return requested_task_id, None

            return "default", "unclaimed_task_id_rejected"


@dataclass(frozen=True)
class RegisteredTool:
    name: str
    title: str
    description: str
    annotations: ToolAnnotations
    mutating: bool = True
    confirmation: str = "always"
    permission_level: str = "L2_WORKSPACE_WRITE"
    args_summarizer: Optional[Callable[[dict[str, Any]], dict[str, Any]]] = None
    mutating_predicate: Optional[Callable[[dict[str, Any]], bool]] = None
    policy_note: Optional[str] = None

    @property
    def read_only(self) -> bool:
        """Authoritative policy property decoupled from model-facing ToolAnnotations (H-7)."""
        return not self.mutating

    @property
    def destructive(self) -> bool:
        return bool(self.annotations.destructive_hint)

    def to_catalog_dict(self) -> dict[str, Any]:
        """Gateway half-package tool entry for /v1/catalog and /v1/perms."""
        entry: dict[str, Any] = {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "read_only": not self.mutating,
            "mutating": self.mutating,
            "destructive": bool(self.annotations.destructive_hint),
            "idempotent": bool(self.annotations.idempotent_hint),
            "open_world": bool(self.annotations.open_world_hint),
            "confirmation": self.confirmation,
            "permission_level": self.permission_level,
            "source": "gateway",
        }
        if self.policy_note:
            entry["policy_note"] = self.policy_note
        return entry


def _validate_annotations(
    name: str,
    annotations: Optional[ToolAnnotations],
    *,
    mutating: bool,
) -> ToolAnnotations:
    if not isinstance(mutating, bool):
        raise ValueError(f"Tool {name!r} policy field 'mutating' must be an explicit bool; got {mutating!r}")
    if annotations is None:
        raise ValueError(f"Tool {name!r} must declare explicit ToolAnnotations")
    for field_name in ("read_only_hint", "destructive_hint", "idempotent_hint", "open_world_hint"):
        val = getattr(annotations, field_name, None)
        if not isinstance(val, bool):
            raise ValueError(
                f"Tool {name!r} annotation {field_name!r} must be an explicit bool; got {val!r}"
            )
    if annotations.read_only_hint and annotations.destructive_hint:
        raise ValueError(f"Tool {name!r} cannot be both read_only_hint=True and destructive_hint=True")
    # H-7 consistency checks between authoritative policy (`mutating`) and model-facing annotations
    if mutating and annotations.read_only_hint:
        raise ValueError(
            f"Tool {name!r} policy mismatch: mutating=True cannot be combined with read_only_hint=True"
        )
    if (not mutating) and annotations.destructive_hint:
        raise ValueError(
            f"Tool {name!r} policy mismatch: mutating=False cannot be combined with destructive_hint=True"
        )
    return annotations


class ToolRegistry:
    """Fixed-cap MCP tool registry with independent policy gate, telemetry, and audit."""

    def __init__(
        self,
        *,
        mcp_server: MCPServer,
        config: GatewayConfig,
        telemetry: TelemetryEmitter,
        audit: AuditLogger,
        task_bindings: Optional[TaskBindingRegistry] = None,
        emergency_executor: Optional[concurrent.futures.Executor] = None,
    ) -> None:
        self._mcp_server = mcp_server
        self._config = config
        self._telemetry = telemetry
        self._audit = audit
        self._task_bindings = task_bindings or TaskBindingRegistry()
        self._emergency_executor = emergency_executor
        self._tools: dict[str, RegisteredTool] = {}
        self._frozen = False
        self._write_paused_flag_path = config.write_paused_flag_path
        # O2: Restore persisted write_paused emergency-stop flag across gateway restarts.
        self._write_paused = bool(config.write_paused) or self._write_paused_flag_path.exists()

    @property
    def count(self) -> int:
        return len(self._tools)

    @property
    def frozen(self) -> bool:
        return self._frozen

    @property
    def write_paused(self) -> bool:
        return self._write_paused

    def set_write_paused(self, paused: bool) -> None:
        flag = bool(paused)
        self._write_paused = flag
        # O2: Persist write-paused state on disk inside home_dir so emergency-stop survives restart.
        try:
            if flag:
                self._write_paused_flag_path.parent.mkdir(parents=True, exist_ok=True)
                self._write_paused_flag_path.write_text(f"paused_at={utc_now_iso()}\n", encoding="utf-8")
                if self._config.enforce_owner_only_acl:
                    apply_owner_only_acl(self._write_paused_flag_path, is_dir=False)
            else:
                self._write_paused_flag_path.unlink(missing_ok=True)
        except OSError:
            pass

    def freeze(self) -> None:
        self._frozen = True

        # H-7: Block direct bypasses via mcp_server.add_tool() after startup freeze
        def _blocked_add_tool(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError(
                "Direct mcp_server.add_tool() is disallowed; register tools through ToolRegistry before freeze"
            )

        self._mcp_server.add_tool = _blocked_add_tool  # type: ignore[method-assign]

    def list_registered(self) -> list[RegisteredTool]:
        return list(self._tools.values())

    def catalog_entries(self) -> list[dict[str, Any]]:
        return [t.to_catalog_dict() for t in self._tools.values()]

    def register(
        self,
        fn: Callable[..., Any],
        *,
        name: str,
        title: str,
        description: str,
        annotations: ToolAnnotations,
        mutating: bool = True,
        confirmation: str = "always",
        permission_level: Optional[str] = None,
        args_summarizer: Optional[Callable[[dict[str, Any]], dict[str, Any]]] = None,
        mutating_predicate: Optional[Callable[[dict[str, Any]], bool]] = None,
        policy_note: Optional[str] = None,
    ) -> RegisteredTool:
        if self._frozen:
            raise RuntimeError("ToolRegistry is frozen; dynamic tool registration is disallowed")
        if not name or not name.strip():
            raise ValueError("Tool name must be non-empty")
        if name in self._tools:
            raise ValueError(f"Duplicate tool name: {name!r}")
        cap = min(self._config.max_tools, MAX_TOOL_COUNT)
        if len(self._tools) >= cap:
            raise ValueError(
                f"Tool registry capacity exceeded (max {cap} tools); cannot register {name!r}"
            )

        validated = _validate_annotations(name, annotations, mutating=mutating)
        if validated.title is None:
            validated = validated.model_copy(update={"title": title})
        eff_level = (
            permission_level
            if permission_level is not None
            else ("L0_WORKSPACE_READ" if not mutating else "L2_WORKSPACE_WRITE")
        )

        entry = RegisteredTool(
            name=name,
            title=title,
            description=description,
            annotations=validated,
            mutating=mutating,
            confirmation=confirmation,
            permission_level=eff_level,
            args_summarizer=args_summarizer,
            mutating_predicate=mutating_predicate,
            policy_note=policy_note,
        )

        wrapped = self._wrap_handler(fn, entry)
        self._mcp_server.add_tool(
            wrapped,
            name=name,
            title=title,
            description=description,
            annotations=validated,
        )
        self._tools[name] = entry
        return entry

    def _wrap_handler(self, fn: Callable[..., Any], entry: RegisteredTool) -> Callable[..., Any]:
        is_coro = inspect.iscoroutinefunction(fn)
        try:
            sig = inspect.signature(fn, eval_str=True)
        except Exception:
            sig = inspect.signature(fn)

        @functools.wraps(fn)
        async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
            call_id = f"call_{uuid.uuid4().hex[:12]}"
            access_token = get_access_token()
            actor = access_token.client_id if access_token is not None else "unknown"
            raw_session_id = current_session_id_var.get()
            session_fp = token_fingerprint(raw_session_id) if raw_session_id else None
            raw_task_id = current_task_id_var.get()
            is_loopback = current_is_direct_loopback_var.get()

            task_id, spoof_reason = self._task_bindings.resolve_task_id(
                raw_task_id,
                client_id=actor,
                session_id=session_fp,
                is_direct_loopback=is_loopback,
            )
            if spoof_reason is not None:
                self._audit.log(
                    "telemetry.task_id_spoof_blocked",
                    ok=False,
                    actor=actor,
                    detail={
                        "reason": spoof_reason,
                        "tool": entry.name,
                        "session_id": session_fp,
                    },
                )

            started_at = utc_now_iso()
            t0 = time.monotonic()
            args_summary = self._summarize_args(sig, args, kwargs, entry)

            self._telemetry.emit(
                task_id=task_id,
                call_id=call_id,
                phase="started",
                tool_hint=entry.name,
                session_id=session_fp,
                client_id=actor,
            )
            self._audit.log(
                "tool.call_started",
                ok=True,
                actor=actor,
                detail={
                    "task_id": task_id,
                    "call_id": call_id,
                    "tool": entry.name,
                    "session_id": session_fp,
                    "args_summary": args_summary,
                },
            )

            # H-7 & B10/S6: Server-side read-only / write-pause policy checks authoritative
            # per-action `mutating_predicate` (if provided) or tool-level `entry.mutating`.
            is_mutating_call = entry.mutating
            if entry.mutating_predicate is not None:
                try:
                    bound = sig.bind_partial(*args, **kwargs)
                    bound.apply_defaults()
                    is_mutating_call = bool(entry.mutating_predicate(dict(bound.arguments)))
                except Exception:
                    # Fail-closed on predicate evaluation error
                    is_mutating_call = True

            if is_mutating_call:
                deny_reason: Optional[str] = None
                if self._config.read_only:
                    deny_reason = "policy_denied: gateway is in read_only mode"
                elif self._write_paused:
                    deny_reason = "policy_denied: gateway writes are paused"
                if deny_reason is not None:
                    duration_ms = (time.monotonic() - t0) * 1000.0
                    finished_at = utc_now_iso()
                    self._telemetry.emit(
                        task_id=task_id,
                        call_id=call_id,
                        phase="failed",
                        tool_hint=entry.name,
                        session_id=session_fp,
                        client_id=actor,
                    )
                    self._audit.log_tool_receipt(
                        task_id=task_id,
                        call_id=call_id,
                        tool_name=entry.name,
                        actor=actor,
                        ok=False,
                        started_at=started_at,
                        finished_at=finished_at,
                        duration_ms=duration_ms,
                        args_summary=args_summary,
                        error=deny_reason,
                    )
                    raise ToolError(deny_reason)

            tok_eff_tid = effective_task_id_var.set(task_id)
            try:
                if is_coro:
                    result = await fn(*args, **kwargs)
                else:
                    # B9/N2: Offload synchronous tool calls to worker thread so /health and
                    # /v1/control/emergency-stop remain immediately responsive. Emergency
                    # process control actions (`kill_all`/`stop`) use the dedicated emergency
                    # executor so tool-pool saturation can never serialize emergency stop.
                    use_emergency = False
                    if self._emergency_executor is not None and entry.name == "process_manage":
                        try:
                            b_em = sig.bind_partial(*args, **kwargs)
                            b_em.apply_defaults()
                            use_emergency = str(b_em.arguments.get("action", "")).strip().lower() in (
                                "kill_all",
                                "stop",
                            )
                        except Exception:
                            use_emergency = False
                    if use_emergency and self._emergency_executor is not None:
                        loop = asyncio.get_running_loop()
                        result = await loop.run_in_executor(
                            self._emergency_executor,
                            functools.partial(fn, *args, **kwargs),
                        )
                    else:
                        result = await asyncio.to_thread(fn, *args, **kwargs)
            except Exception as exc:
                duration_ms = (time.monotonic() - t0) * 1000.0
                finished_at = utc_now_iso()
                self._telemetry.emit(
                    task_id=task_id,
                    call_id=call_id,
                    phase="failed",
                    tool_hint=entry.name,
                    session_id=session_fp,
                    client_id=actor,
                )
                safe_error = redact_text(f"{type(exc).__name__}: {exc}")[:512]
                self._audit.log_tool_receipt(
                    task_id=task_id,
                    call_id=call_id,
                    tool_name=entry.name,
                    actor=actor,
                    ok=False,
                    started_at=started_at,
                    finished_at=finished_at,
                    duration_ms=duration_ms,
                    args_summary=args_summary,
                    error=safe_error,
                )
                raise
            finally:
                effective_task_id_var.reset(tok_eff_tid)

            duration_ms = (time.monotonic() - t0) * 1000.0
            finished_at = utc_now_iso()
            result_digest, result_summary = self._summarize_result(result)
            changed_files: Optional[list[str]] = None
            snapshot_id: Optional[str] = None
            if isinstance(result, dict):
                if isinstance(result.get("changed_files"), list):
                    changed_files = [str(x) for x in result["changed_files"]][:100]
                if isinstance(result.get("snapshot_id"), str) and result["snapshot_id"].strip():
                    snapshot_id = result["snapshot_id"].strip()
            self._telemetry.emit(
                task_id=task_id,
                call_id=call_id,
                phase="finished",
                tool_hint=entry.name,
                session_id=session_fp,
                client_id=actor,
            )
            self._audit.log_tool_receipt(
                task_id=task_id,
                call_id=call_id,
                tool_name=entry.name,
                actor=actor,
                ok=True,
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=duration_ms,
                args_summary=args_summary,
                changed_files=changed_files,
                snapshot_id=snapshot_id,
                result_digest=result_digest,
                result_summary=result_summary,
            )
            return result

        _async_wrapper.__signature__ = sig  # type: ignore[attr-defined]
        return _async_wrapper

    @staticmethod
    def _summarize_args(
        sig: inspect.Signature,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        entry: RegisteredTool,
    ) -> dict[str, Any]:
        """H-3: Default args summary records only key names, types, lengths, and short hashes (never raw values)."""
        try:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            if entry.args_summarizer is not None:
                return dict(entry.args_summarizer(dict(bound.arguments)))
            summary: dict[str, Any] = {}
            for k, v in bound.arguments.items():
                desc: dict[str, Any] = {"type": type(v).__name__}
                if isinstance(v, (str, bytes, list, tuple, dict, set)):
                    desc["len"] = len(v)
                try:
                    encoded = json.dumps(v, sort_keys=True, ensure_ascii=False, default=str)
                except Exception:
                    encoded = repr(v)
                desc["sha256_8"] = hash_secret(encoded)[:8]
                summary[k] = desc
            return summary
        except Exception:
            return {"arg_count": len(args) + len(kwargs)}

    @staticmethod
    def _summarize_result(result: Any) -> tuple[str, dict[str, Any]]:
        """H-14: Compute non-secret result digest & structural summary for execution receipts."""
        try:
            serialized = json.dumps(result, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:
            serialized = repr(result)
        digest = f"sha256:{hash_secret(serialized)[:16]}"
        summary: dict[str, Any] = {
            "type": type(result).__name__,
            "bytes": len(serialized.encode("utf-8")),
        }
        if isinstance(result, dict):
            summary["keys"] = sorted(str(k) for k in result.keys())[:20]
            if isinstance(result.get("ok"), bool):
                summary["ok"] = result["ok"]
        elif isinstance(result, (list, tuple)):
            summary["len"] = len(result)
        return digest, summary


def register_builtin_probe_tool(registry: ToolRegistry, config: GatewayConfig) -> RegisteredTool:
    """Register the Block 7a side-effect-free liveness probe tool."""

    def gateway_ping(echo: str = "ping") -> dict[str, Any]:
        """Side-effect-free health probe verifying MCP transport, OAuth auth, telemetry, and audit."""
        clean_echo = str(echo)[:256]
        return {
            "ok": True,
            "echo": clean_echo,
            "service": "gemini-page-gateway",
            "version": __version__,
            "read_only": config.read_only,
            "write_paused": registry.write_paused,
            "tool_count": registry.count,
            "ts": utc_now_iso(),
        }

    return registry.register(
        gateway_ping,
        name="gateway_ping",
        title="Gateway Health Ping",
        description=(
            "Side-effect-free liveness probe that echoes a short string and reports "
            "gateway readiness. Safe to call at any time."
        ),
        annotations=ToolAnnotations(
            title="Gateway Health Ping",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
        mutating=False,
        confirmation="always",
        permission_level="L0_PROBE",
    )
