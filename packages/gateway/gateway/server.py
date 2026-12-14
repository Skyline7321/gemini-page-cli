"""ASGI application assembly using official MCP SDK (MCPServer + StreamableHTTPSessionManager).

Endpoints:
- Remote MCP (Streamable HTTP, Bearer auth required):
  * POST / GET / DELETE /mcp
- OAuth 2.1 & Metadata (domain root):
  * GET /.well-known/oauth-authorization-server
  * GET /.well-known/oauth-protected-resource
  * GET /.well-known/oauth-protected-resource/mcp
  * POST /oauth/register
  * GET / POST /oauth/authorize
  * POST /oauth/token
  * POST /oauth/revoke
- Liveness probe:
  * GET /health (public/proxied callers receive slim `{"ok": true}`; direct loopback receives local status)
- Direct loopback-only local status / Block 6 CLI & Block 7d console channels (404 if proxied / non-loopback):
  * POST /local/pair (requires master token; mints single in-flight 2-minute one-time pairing code)
  * GET /v1/status (read-only status channel: booleans, version/port, & timestamps)
  * GET /v1/catalog (gateway half-package for Block 6 `page-cli tools`; CLI assembles schema/state/error envelope)
  * GET /v1/perms (gateway half-package for Block 6 `page-cli perms`; CLI assembles envelope & immutable local redlines)
  * GET /v1/audit (recent sanitized audit events with limit/offset/type query parameters)
  * GET /ui/console (embedded local-only read-only HTML console, configurable via console_path_prefix)
  * POST /v1/tasks/{task_id}/bind (requires master token; binds task_id to an OAuth client/session for H-8 anti-spoofing)
  * GET /v1/tasks/{task_id}/diff (Block 6 `page-cli diff` snapshot unified diff; 501 if workspace unconfigured)
  * POST /v1/control/rollback (Block 6 `page-cli rollback` master-authenticated control plane; 501 if workspace/snapshot missing)
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
from dataclasses import dataclass
import secrets
from typing import Any, AsyncIterator, Callable, Optional
import time
import urllib.parse

from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.mcpserver import MCPServer
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import HTTPConnection, Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from . import __version__
from .audit import AuditLogger
from .config import GatewayConfig, verify_runtime_dependencies
from .console_ui import CONSOLE_CSP_HEADER, render_console_html
from .oauth import (
    AuditedBearerAuthBackend,
    GatewayOAuthService,
    GatewayRequireAuthMiddleware,
    GatewayTokenVerifier,
    SUPPORTED_SCOPES,
)
from .security import (
    AuthFailureLockout,
    LOOPBACK_HOST_NAMES,
    SecretRedactor,
    SlidingWindowRateLimiter,
    apply_owner_only_acl,
    client_ip_from_request,
    constant_time_equals,
    ensure_master_token,
    is_direct_loopback_request,
    register_secret,
    token_fingerprint,
)
from .snapshots import (
    DEFAULT_DIFF_MAX_BYTES,
    SnapshotBadRequestError,
    SnapshotBusyError,
    SnapshotMissingError,
    SnapshotPathError,
    SnapshotStore,
    TaskSnapshotNotFoundError,
)
from .storage import GatewayStorage
from .telemetry import TelemetryEmitter
from .tools import (
    TaskBindingRegistry,
    ToolRegistry,
    current_is_direct_loopback_var,
    current_session_id_var,
    current_task_id_var,
    register_builtin_probe_tool,
    validate_task_id_format,
)
from .tool_browser import ChromeCliBackendProtocol
from .tool_web import default_dns_resolver
from .toolset_v1 import ToolsetV1Handles, register_v1_toolset


class TaskContextMiddleware:
    """Propagate optional X-Task-Id, mcp-session-id, and loopback status into ContextVars."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        task_id: Optional[str] = None
        session_id: Optional[str] = None
        for k, v in scope.get("headers", ()):
            kl = k.lower()
            if kl == b"x-task-id":
                raw = v.decode("latin-1").strip()
                if raw:
                    task_id = raw[:128]
            elif kl == b"mcp-session-id":
                raw_sid = v.decode("latin-1").strip()
                if raw_sid:
                    session_id = raw_sid[:256]
        is_loopback = is_direct_loopback_request(HTTPConnection(scope))
        tok_tid = current_task_id_var.set(task_id)
        tok_sid = current_session_id_var.set(session_id)
        tok_lb = current_is_direct_loopback_var.set(is_loopback)
        try:
            await self.app(scope, receive, send)
        finally:
            current_task_id_var.reset(tok_tid)
            current_session_id_var.reset(tok_sid)
            current_is_direct_loopback_var.reset(tok_lb)


class StreamableHTTPASGIApp:
    """Thin ASGI adapter calling MCP SDK's StreamableHTTPSessionManager.handle_request."""

    def __init__(self, session_manager: StreamableHTTPSessionManager) -> None:
        self.session_manager = session_manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.session_manager.handle_request(scope, receive, send)


def _build_transport_security(config: GatewayConfig) -> TransportSecuritySettings:
    allowed_hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    allowed_origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    if config.public_base_url:
        parsed = urllib.parse.urlsplit(config.public_base_url)
        if parsed.netloc and parsed.netloc not in allowed_hosts:
            allowed_hosts.append(parsed.netloc)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in allowed_origins:
            allowed_origins.append(origin)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


@dataclass
class GatewayRuntime:
    config: GatewayConfig
    storage: GatewayStorage
    master_token: str
    redactor: SecretRedactor
    audit: AuditLogger
    telemetry: TelemetryEmitter
    dcr_limiter: SlidingWindowRateLimiter
    lockout: AuthFailureLockout
    oauth: GatewayOAuthService
    mcp_server: MCPServer
    session_manager: StreamableHTTPSessionManager
    task_bindings: TaskBindingRegistry
    tool_registry: ToolRegistry
    app: Starlette
    toolset_v1: Optional[ToolsetV1Handles] = None
    emergency_executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
    console_emergency_token: str = ""

    @property
    def snapshot_store(self) -> Optional[SnapshotStore]:
        return self.toolset_v1.snapshot_store if self.toolset_v1 is not None else None

    def close(self) -> None:
        if self.toolset_v1 is not None:
            self.toolset_v1.process_manager.close()
            self.toolset_v1.snapshot_store.close()
        if self.emergency_executor is not None:
            self.emergency_executor.shutdown(wait=False, cancel_futures=True)
        self.storage.close()


def create_gateway_runtime(
    config: GatewayConfig,
    *,
    register_extra_tools: Optional[Callable[[ToolRegistry], None]] = None,
    wall_clock: Callable[[], float] = time.time,
    mono_clock: Callable[[], float] = time.monotonic,
    monotonic_ms_fn: Optional[Callable[[], float]] = None,
    browser_backend: Optional[ChromeCliBackendProtocol] = None,
    web_http_client_factory: Optional[Callable[[], Any]] = None,
    web_dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
) -> GatewayRuntime:
    """Build a complete GatewayRuntime (Starlette app + MCP SDK + OAuth 2.1 + Telemetry + Audit)."""
    if config.enforce_pinned_sdk_version:
        verify_runtime_dependencies()

    config.home_dir.mkdir(parents=True, exist_ok=True)
    config.logs_dir.mkdir(parents=True, exist_ok=True)
    config.snapshots_dir.mkdir(parents=True, exist_ok=True)
    if config.enforce_owner_only_acl:
        apply_owner_only_acl(config.home_dir, is_dir=True)
        apply_owner_only_acl(config.logs_dir, is_dir=True)
        apply_owner_only_acl(config.snapshots_dir, is_dir=True)

    started_mono = mono_clock()
    redactor = SecretRedactor()
    master_token, created_master = ensure_master_token(
        config.master_token_path,
        enforce_acl=config.enforce_owner_only_acl,
        redactor=redactor,
    )
    console_emergency_token = secrets.token_urlsafe(24)
    register_secret(console_emergency_token, pinned=True, redactor=redactor)
    storage = GatewayStorage(
        config.db_path,
        clock=wall_clock,
        expired_token_retention_s=float(config.expired_token_retention_s),
        purge_interval_s=float(config.db_purge_interval_s),
        max_pending_auth_requests=config.max_pending_auth_requests,
    )
    audit = AuditLogger(
        config.audit_log_path,
        max_bytes=config.audit_max_bytes,
        max_backups=config.audit_max_backups,
        redactor=redactor,
    )
    telemetry = TelemetryEmitter(
        config.telemetry_events_path,
        monotonic_ms_fn=monotonic_ms_fn or (lambda: mono_clock() * 1000.0),
    )
    if config.enforce_owner_only_acl:
        for state_file in (config.db_path, config.audit_log_path, config.telemetry_events_path):
            if state_file.exists():
                apply_owner_only_acl(state_file, is_dir=False)

    dcr_limiter = SlidingWindowRateLimiter(
        max_requests=config.dcr_rate_limit_per_min,
        window_s=60.0,
        clock=mono_clock,
    )
    lockout = AuthFailureLockout(
        max_failures=config.auth_fail_max,
        window_s=float(config.auth_fail_window_s),
        lockout_s=float(config.auth_lockout_s),
        clock=mono_clock,
    )
    oauth = GatewayOAuthService(
        config=config,
        storage=storage,
        master_token=master_token,
        audit=audit,
        dcr_limiter=dcr_limiter,
        lockout=lockout,
        redactor=redactor,
    )

    mcp_server = MCPServer(
        name=config.server_name,
        version=__version__,
        instructions=(
            "Self-hosted local workspace gateway for Gemini Web. "
            "Fixed toolset (<=13 tools). Respect read-only mode and explicit confirmations."
        ),
    )
    # B9/N2: Dedicated small executor for emergency stop so saturation of the default
    # asyncio.to_thread tool pool can never queue or delay emergency termination.
    emergency_executor = concurrent.futures.ThreadPoolExecutor(
        max_workers=2,
        thread_name_prefix="gw-emergency-stop",
    )
    task_bindings = TaskBindingRegistry(clock=wall_clock)
    tool_registry = ToolRegistry(
        mcp_server=mcp_server,
        config=config,
        telemetry=telemetry,
        audit=audit,
        task_bindings=task_bindings,
        emergency_executor=emergency_executor,
    )
    register_builtin_probe_tool(tool_registry, config)
    toolset_v1: Optional[ToolsetV1Handles] = None
    if config.workspace_root is not None:
        toolset_v1 = register_v1_toolset(
            tool_registry,
            config=config,
            audit=audit,
            redactor=redactor,
            mono_clock=mono_clock,
            wall_clock=wall_clock,
            browser_backend=browser_backend,
            web_http_client_factory=web_http_client_factory,
            web_dns_resolver=web_dns_resolver,
        )
    if register_extra_tools is not None:
        register_extra_tools(tool_registry)
    tool_registry.freeze()

    # CONF-R6: Record sanitized runtime configuration snapshot in audit log.
    searxng_origin_str: Optional[str] = None
    if config.searxng_url is not None:
        from .tool_web import validate_and_normalize_searxng_url

        _, _sx_orig = validate_and_normalize_searxng_url(config.searxng_url)
        searxng_origin_str = _sx_orig.origin_str
    audit.log(
        "gateway.configured",
        ok=True,
        actor="system",
        detail={
            "bind": config.host,
            "port": config.port,
            "workspace_configured": config.workspace_root is not None,
            "workspace_id": config.workspace_id,
            "read_only": config.read_only,
            "allow_exec": config.allow_exec,
            "allow_browser_write": config.allow_browser_write,
            "allow_dispatch": config.allow_dispatch,
            "orca_cli_configured": config.orca_cli_path is not None,
            "orca_appdata_configured": config.orca_appdata is not None,
            "orca_worktree_configured": config.orca_worktree is not None,
            "orca_from_handle_configured": config.orca_from_handle is not None,
            "orca_dispatch_timeout_s": config.orca_dispatch_timeout_s,
            "browser_allowed_domains": list(config.browser_allowed_domains),
            "browser_cdp_port": config.browser_cdp_port,
            "browser_expected_profile_bound": config.browser_expected_profile is not None,
            "searxng_configured": config.searxng_url is not None,
            "searxng_origin": searxng_origin_str,
            "searxng_allow_private": config.searxng_url is not None,
            "web_fetch_allowed_domains": list(config.web_fetch_allowed_domains),
            "console_path_prefix": config.console_path_prefix,
            "tool_count": tool_registry.count,
        },
    )

    transport_security = _build_transport_security(config)
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server._lowlevel_server,
        json_response=config.json_response,
        stateless=config.stateless_http,
        security_settings=transport_security,
    )
    mcp_asgi = StreamableHTTPASGIApp(session_manager)

    token_verifier = GatewayTokenVerifier(
        config=config,
        storage=storage,
        master_token=master_token,
    )
    auth_backend = AuditedBearerAuthBackend(
        verifier=token_verifier,
        audit=audit,
        lockout=lockout,
        mcp_path=config.mcp_path,
    )
    protected_mcp = GatewayRequireAuthMiddleware(
        mcp_asgi,
        required_scopes=list(SUPPORTED_SCOPES),
        resource_metadata_url=oauth.resource_metadata_url,
        audit=audit,
        lockout=lockout,
    )

    # -- Health & Local-Only Read-Only Status / Block 6 Control Skeleton --

    async def handle_health(request: Request) -> Response:
        # H-14: Slim public/proxied health response to {"ok": true}; detailed diagnostics stay loopback-only
        if not is_direct_loopback_request(request):
            return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
        snap = telemetry.status_snapshot()
        return JSONResponse(
            {
                "ok": True,
                "service": "gemini-page-gateway",
                "version": __version__,
                "bind": config.host,
                "port": config.port,
                "instance_id": config.instance_id,
                "uptime_s": round(max(0.0, mono_clock() - started_mono), 2),
                "tools_in_flight": snap.tools_in_flight,
                "in_flight_count": snap.in_flight_count,
                "last_call_at": snap.last_call_at,
                "read_only": config.read_only,
                "write_paused": tool_registry.write_paused,
                "tool_count": tool_registry.count,
            },
            headers={"Cache-Control": "no-store"},
        )

    def _reject_if_not_direct_loopback(request: Request) -> Optional[Response]:
        if not is_direct_loopback_request(request):
            return JSONResponse({"error": "not_found"}, status_code=404)
        return None

    def _require_master_header(request: Request) -> bool:
        auth_header = request.headers.get("authorization") or ""
        provided = (
            auth_header[7:].strip()
            if auth_header.lower().startswith("bearer ")
            else (request.headers.get("x-master-token") or "").strip()
        )
        return bool(provided) and constant_time_equals(provided, master_token)

    async def handle_local_pair(request: Request) -> Response:
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        ip = client_ip_from_request(request)
        if not _require_master_header(request):
            lockout.record_failure(ip, bucket="local_pair")
            audit.log("auth.local_pair_rejected", ok=False, actor="local_http", ip=ip)
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        result = oauth.mint_pairing_code(created_by="local_http")
        return JSONResponse(result, status_code=201, headers={"Cache-Control": "no-store"})

    async def handle_v1_status(request: Request) -> Response:
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        snap = telemetry.status_snapshot()
        return JSONResponse(
            {
                "ok": True,
                "kind": "native",
                "version": __version__,
                "bind": config.host,
                "port": config.port,
                "tool_count": tool_registry.count,
                "tools_in_flight": snap.tools_in_flight,
                "in_flight_count": snap.in_flight_count,
                "last_call_at": snap.last_call_at,
                "telemetry_seq": snap.last_seq,
                "workspace_id": config.workspace_id,
                "read_only": config.read_only,
                "write_paused": tool_registry.write_paused,
            },
            headers={"Cache-Control": "no-store"},
        )

    async def handle_v1_catalog(request: Request) -> Response:
        """Gateway half-package for Block 6 `page-cli tools`; CLI assembles schema/state/error envelope."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        return JSONResponse(
            {
                "gateway": {"kind": "native", "health": "available", "version": __version__},
                "connector": {"last_sync_at": None, "permission_source": "gateway"},
                "max_tools": config.max_tools,
                "tool_count": tool_registry.count,
                "tools": tool_registry.catalog_entries(),
            },
            headers={"Cache-Control": "no-store"},
        )

    async def handle_v1_perms(request: Request) -> Response:
        """Gateway half-package for Block 6 `page-cli perms`; CLI assembles envelope & immutable local redlines."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        exec_warning = (
            "HIGH_RISK: --allow-exec is enabled; allowing workspace code/plugin execution "
            "(pytest/unittest/mypy/flake8/npm/go/cargo) is equivalent to handing a shell to the model. "
            "Windows Fallback1 isolation (CreateRestrictedToken + Low Integrity S-1-16-4096 + hardened Job Object) "
            "blocks privilege escalation and writes above Low IL, but same-user read/outbound network isolation "
            "still requires a dedicated OS account + firewall rule."
            if config.allow_exec
            else "disabled (workspace code/plugin execution denied; pure analysis and allowlisted VCS commands only)"
        )
        browser_write_warning = (
            "HIGH_RISK: --allow-browser-write is enabled; L3_BROWSER_WRITE actions "
            "(click/fill/press/goto/tab_new/tab_close) are permitted within browser_allowed_domains."
            if config.allow_browser_write
            else "disabled (L3_BROWSER_WRITE actions denied; read-only current-page inspection only)"
        )
        dispatch_warning = (
            "HIGH_RISK: --allow-dispatch is enabled; dispatch_task delegates to Orca CLI worker-start "
            "for supported host agents (antigravity, codex, hermes)."
            if config.allow_dispatch
            else "disabled (dispatch_task stays in safe stub_deferred_block10 mode)"
        )
        effective_policy_mode = (
            "read_only"
            if config.read_only
            else (
                "advanced"
                if (config.allow_exec or config.allow_browser_write or config.allow_dispatch)
                else "standard"
            )
        )
        return JSONResponse(
            {
                "gateway": {"available": True, "kind": "native", "version": __version__},
                "connector": {"available": True, "ask_every_time": True, "last_sync_at": None},
                "policy": {
                    "mode": effective_policy_mode,
                    "read_only": config.read_only,
                    "source": "gateway",
                    "persisted_mode": config.persisted_mode,
                    "perms_source": config.perms_source,
                    "perms_path": config.perms_path or str(config.home_dir / "permissions.json"),
                    "instance_id": config.instance_id,
                    "write_pause": tool_registry.write_paused,
                    "always_allow_offered": False,
                    "allow_exec": config.allow_exec,
                    "allow_exec_warning": exec_warning,
                    "allow_browser_write": config.allow_browser_write,
                    "allow_browser_write_warning": browser_write_warning,
                    "allow_dispatch": config.allow_dispatch,
                    "allow_dispatch_warning": dispatch_warning,
                    "orca_cli_configured": config.orca_cli_path is not None,
                    "orca_appdata_configured": config.orca_appdata is not None,
                    "orca_worktree": config.orca_worktree,
                    "orca_from_handle_configured": config.orca_from_handle is not None,
                    "orca_dispatch_timeout_s": config.orca_dispatch_timeout_s,
                    "browser_allowed_domains": list(config.browser_allowed_domains),
                    "browser_cdp_port": config.browser_cdp_port,
                    "browser_expected_profile_bound": config.browser_expected_profile is not None,
                    "searxng_configured": config.searxng_url is not None,
                    "web_fetch_allowed_domains": list(config.web_fetch_allowed_domains),
                    "workspace_configured": config.workspace_root is not None,
                    "console_path_prefix": config.console_path_prefix,
                    "public_base_url": config.public_base_url,
                },
                "tools": tool_registry.catalog_entries(),
            },
            headers={"Cache-Control": "no-store"},
        )

    async def handle_v1_task_bind(request: Request) -> Response:
        """Bind a task_id to an authorized OAuth client/session (direct loopback + master token, H-8)."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        if not _require_master_header(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        task_id = request.path_params.get("task_id", "").strip()
        if not validate_task_id_format(task_id):
            return JSONResponse({"error": "invalid_task_id"}, status_code=400)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        client_id = str(body.get("client_id") or "").strip() or None
        raw_sid = str(body.get("session_id") or "").strip() or None
        session_fp = (
            raw_sid
            if (raw_sid and raw_sid.startswith("sha256:"))
            else (token_fingerprint(raw_sid) if raw_sid else None)
        )
        ttl_s = float(body.get("ttl_s") or 3600.0)
        binding = task_bindings.bind_task(
            task_id,
            client_id=client_id,
            session_id=session_fp,
            ttl_s=ttl_s,
        )
        audit.log(
            "telemetry.task_bound",
            ok=True,
            actor="master",
            ip=client_ip_from_request(request),
            detail={
                "task_id": binding.task_id,
                "client_id": binding.client_id,
                "session_id": binding.session_id,
            },
        )
        return JSONResponse(
            {
                "ok": True,
                "task_id": binding.task_id,
                "client_id": binding.client_id,
                "session_id": binding.session_id,
                "expires_at": int(binding.expires_at),
            },
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    def _is_loopback_origin_if_present(request: Request) -> bool:
        origin = (request.headers.get("origin") or "").strip()
        if not origin:
            return True
        parsed = urllib.parse.urlsplit(origin)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            return False
        host_low = parsed.hostname.lower()
        return host_low in LOOPBACK_HOST_NAMES or f"[{host_low}]" in LOOPBACK_HOST_NAMES

    async def handle_v1_audit(request: Request) -> Response:
        """Direct loopback-only sanitized audit log reader (query: limit, offset, type)."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        raw_limit = request.query_params.get("limit", "100").strip()
        raw_offset = request.query_params.get("offset", "0").strip()
        type_filter = (request.query_params.get("type") or "").strip() or None
        try:
            limit = int(raw_limit)
            offset = int(raw_offset)
        except ValueError:
            return JSONResponse({"error": "invalid_pagination_params"}, status_code=400)
        if limit < 1 or offset < 0:
            return JSONResponse({"error": "invalid_pagination_params"}, status_code=400)
        limit = min(limit, 500)
        events, total = await asyncio.to_thread(
            audit.read_events,
            limit=limit,
            offset=offset,
            event_type=type_filter,
        )
        return JSONResponse(
            {
                "ok": True,
                "total": total,
                "limit": limit,
                "offset": offset,
                "type": type_filter,
                "events": events,
            },
            headers={"Cache-Control": "no-store"},
        )

    async def handle_ui_console(request: Request) -> Response:
        """Embedded local-only Web Console HTML page (CON-R1..CON-R10)."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        html_doc = render_console_html(
            emergency_action_token=console_emergency_token,
            console_path_prefix=config.console_path_prefix,
        )
        return HTMLResponse(
            content=html_doc,
            status_code=200,
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": CONSOLE_CSP_HEADER,
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        )

    async def handle_v1_diff(request: Request) -> Response:
        """Block 7-7d snapshot unified diff (C17-R1..C17-R9)."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        task_id = request.path_params.get("task_id", "").strip()
        if toolset_v1 is None:
            return JSONResponse(
                {
                    "state": "unavailable",
                    "reason": "capability_unavailable",
                    "task_id": task_id,
                    "error": "Snapshot diff requires --workspace to be configured.",
                },
                status_code=501,
                headers={"Cache-Control": "no-store"},
            )
        path_param = request.query_params.get("path")
        raw_stat = (request.query_params.get("stat") or "").strip().lower()
        stat_only = raw_stat in ("true", "1", "yes")
        raw_max_bytes = request.query_params.get("max_bytes")
        max_bytes = DEFAULT_DIFF_MAX_BYTES
        if raw_max_bytes is not None and raw_max_bytes.strip():
            try:
                max_bytes = int(raw_max_bytes.strip())
            except ValueError:
                return JSONResponse(
                    {
                        "state": "error",
                        "reason": "invalid_request",
                        "task_id": task_id,
                        "error": "max_bytes must be a positive integer",
                    },
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            if max_bytes < 1:
                return JSONResponse(
                    {
                        "state": "error",
                        "reason": "invalid_request",
                        "task_id": task_id,
                        "error": "max_bytes must be >= 1",
                    },
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
        cursor_param = request.query_params.get("cursor")
        try:
            payload = await asyncio.to_thread(
                toolset_v1.snapshot_store.compute_diff,
                task_id,
                path_filter=path_param,
                stat=stat_only,
                max_bytes=max_bytes,
                cursor=cursor_param,
            )
        except SnapshotBadRequestError as exc:
            return JSONResponse(
                {
                    "state": "error",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "error": str(exc),
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        except SnapshotPathError as exc:
            return JSONResponse(
                {
                    "state": "error",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "error": str(exc),
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        except TaskSnapshotNotFoundError as exc:
            return JSONResponse(
                {
                    "state": "error",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "error": str(exc),
                },
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(payload, status_code=200, headers={"Cache-Control": "no-store"})

    async def handle_v1_task_snapshots(request: Request) -> Response:
        """Direct loopback-only read-only list of snapshots for a task (supports `page-cli rollback`)."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        task_id = request.path_params.get("task_id", "").strip()
        if toolset_v1 is None:
            return JSONResponse(
                {
                    "state": "unavailable",
                    "reason": "capability_unavailable",
                    "task_id": task_id,
                    "snapshots": [],
                    "base_snapshot": None,
                    "latest_snapshot": None,
                    "error": "Snapshots require --workspace to be configured.",
                },
                status_code=501,
                headers={"Cache-Control": "no-store"},
            )
        try:
            ordered = await asyncio.to_thread(toolset_v1.snapshot_store.list_snapshots, task_id)
        except SnapshotBadRequestError as exc:
            return JSONResponse(
                {
                    "state": "error",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "snapshots": [],
                    "base_snapshot": None,
                    "latest_snapshot": None,
                    "error": str(exc),
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        if not ordered:
            return JSONResponse(
                {
                    "state": "error",
                    "reason": "task_not_found",
                    "task_id": task_id,
                    "snapshots": [],
                    "base_snapshot": None,
                    "latest_snapshot": None,
                    "error": f"No snapshots found for task_id={task_id!r}",
                },
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        safe_snaps = [
            {
                "snapshot_id": str(s.get("snapshot_id") or ""),
                "created_at": s.get("created_at"),
                "seq": s.get("seq"),
                "file_count": len(s.get("file_list") or []),
            }
            for s in ordered
        ]
        return JSONResponse(
            {
                "state": "ok",
                "task_id": task_id,
                "base_snapshot": safe_snaps[0]["snapshot_id"],
                "latest_snapshot": safe_snaps[-1]["snapshot_id"],
                "snapshots": safe_snaps,
            },
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def handle_v1_control_rollback(request: Request) -> Response:
        """Block 7-7d rollback control plane (C25-R1..C25-R10)."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        if not _require_master_header(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if toolset_v1 is None:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": "capability_unavailable",
                    "error": "Rollback control plane requires --workspace to be configured.",
                },
                status_code=501,
                headers={"Cache-Control": "no-store"},
            )
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": "invalid_request",
                    "error": "Invalid JSON body",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        if not isinstance(body, dict):
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": "invalid_request",
                    "error": "Request body must be a JSON object",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        task_id = body.get("task_id")
        snapshot_id = body.get("snapshot_id")
        confirm = body.get("confirm")
        dry_run = bool(body.get("dry_run", False))
        if not isinstance(task_id, str) or not isinstance(snapshot_id, str) or not isinstance(confirm, str):
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": "invalid_request",
                    "task_id": task_id if isinstance(task_id, str) else None,
                    "snapshot_id": snapshot_id if isinstance(snapshot_id, str) else None,
                    "files_restored": [],
                    "files_skipped": [],
                    "audit_id": None,
                    "error": "task_id, snapshot_id, and confirm are required strings",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        ip = client_ip_from_request(request)
        try:
            result = await asyncio.to_thread(
                toolset_v1.snapshot_store.rollback,
                task_id=task_id,
                snapshot_id=snapshot_id,
                confirm=confirm,
                dry_run=dry_run,
                actor="master",
                ip=ip,
            )
        except SnapshotBadRequestError as exc:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "snapshot_id": snapshot_id,
                    "files_restored": [],
                    "files_skipped": [],
                    "audit_id": None,
                    "error": str(exc),
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        except SnapshotPathError as exc:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "snapshot_id": snapshot_id,
                    "files_restored": [],
                    "files_skipped": [],
                    "audit_id": None,
                    "error": str(exc),
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        except TaskSnapshotNotFoundError as exc:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "snapshot_id": snapshot_id,
                    "files_restored": [],
                    "files_skipped": [],
                    "audit_id": None,
                    "error": str(exc),
                },
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        except SnapshotBusyError as exc:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "snapshot_id": snapshot_id,
                    "files_restored": [],
                    "files_skipped": [],
                    "audit_id": None,
                    "error": str(exc),
                },
                status_code=409,
                headers={"Cache-Control": "no-store"},
            )
        except SnapshotMissingError as exc:
            return JSONResponse(
                {
                    "state": "refused",
                    "reason": exc.reason,
                    "task_id": task_id,
                    "snapshot_id": snapshot_id,
                    "files_restored": [],
                    "files_skipped": [],
                    "audit_id": None,
                    "error": str(exc),
                },
                status_code=501,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(result, status_code=200, headers={"Cache-Control": "no-store"})

    async def handle_v1_control_emergency_stop(request: Request) -> Response:
        """Emergency stop (direct loopback + master token or confirmed console token): pause all writes and kill all managed processes."""
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        actor = "master"
        if not _require_master_header(request):
            provided_console_tok = (request.headers.get("x-console-emergency-token") or "").strip()
            if (
                not provided_console_tok
                or not constant_time_equals(provided_console_tok, console_emergency_token)
                or not _is_loopback_origin_if_present(request)
            ):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            try:
                body = await request.json()
            except Exception:
                body = {}
            if not isinstance(body, dict) or body.get("confirm") != "EMERGENCY_STOP":
                return JSONResponse({"error": "confirmation_required"}, status_code=400)
            actor = "console_ui"
        tool_registry.set_write_paused(True)
        # B9/N2: Run kill_all on the dedicated emergency_executor so tool threadpool
        # saturation (e.g. 40 concurrent blocking tool calls) never delays emergency stop.
        loop = asyncio.get_running_loop()
        killed = (
            await loop.run_in_executor(
                emergency_executor,
                lambda: toolset_v1.process_manager.kill_all(reason="emergency_stop", actor=actor),
            )
            if toolset_v1 is not None
            else {"killed_count": 0, "killed_process_ids": []}
        )
        audit.log(
            "control.emergency_stop",
            ok=True,
            actor=actor,
            ip=client_ip_from_request(request),
            detail={
                "write_paused": True,
                "killed_count": killed["killed_count"],
                "killed_process_ids": killed["killed_process_ids"],
            },
        )
        return JSONResponse(
            {
                "ok": True,
                "write_paused": True,
                "killed_count": killed["killed_count"],
                "killed_process_ids": killed["killed_process_ids"],
            },
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def handle_v1_control_pause_writes(request: Request) -> Response:
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        if not _require_master_header(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
        except Exception:
            body = {}
        paused = bool(body.get("paused", True)) if isinstance(body, dict) else True
        tool_registry.set_write_paused(paused)
        audit.log(
            "control.write_pause_changed",
            ok=True,
            actor="master",
            ip=client_ip_from_request(request),
            detail={"write_paused": paused},
        )
        return JSONResponse({"ok": True, "write_paused": paused}, headers={"Cache-Control": "no-store"})

    async def handle_v1_processes(request: Request) -> Response:
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        if toolset_v1 is None:
            return JSONResponse(
                {"ok": True, "running_count": 0, "total_count": 0, "processes": []},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(toolset_v1.process_manager.status(), headers={"Cache-Control": "no-store"})

    async def handle_v1_human_tickets(request: Request) -> Response:
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        # O1: Require master token on local operator ticket listing so arbitrary local processes
        # cannot inspect human Q&A tickets and replies.
        if not _require_master_header(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if toolset_v1 is None:
            return JSONResponse({"ok": True, "count": 0, "tickets": []}, headers={"Cache-Control": "no-store"})
        status_filter = request.query_params.get("status") or None
        items = toolset_v1.human_queue.list_tickets(status=status_filter)
        return JSONResponse({"ok": True, "count": len(items), "tickets": items}, headers={"Cache-Control": "no-store"})

    async def handle_v1_human_reply(request: Request) -> Response:
        blocked = _reject_if_not_direct_loopback(request)
        if blocked is not None:
            return blocked
        if not _require_master_header(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if toolset_v1 is None:
            return JSONResponse({"error": "workspace_not_configured"}, status_code=404)
        ticket_id = request.path_params.get("ticket_id", "").strip()
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_json"}, status_code=400)
        if not isinstance(body, dict) or not str(body.get("answer") or "").strip():
            return JSONResponse({"error": "answer_required"}, status_code=400)
        try:
            updated = toolset_v1.human_queue.reply_ticket(
                ticket_id,
                answer=str(body["answer"]),
                answered_by=str(body.get("answered_by") or "human"),
            )
        except KeyError:
            return JSONResponse({"error": "ticket_not_found"}, status_code=404)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, "ticket": updated}, headers={"Cache-Control": "no-store"})

    routes: list[Route] = [
        Route("/health", endpoint=handle_health, methods=["GET"]),
        *oauth.routes(),
        Route(config.mcp_path, endpoint=protected_mcp),
        # Direct loopback-only local operator, console & Block 6/7b/7d CLI channels
        Route("/local/pair", endpoint=handle_local_pair, methods=["POST"]),
        Route("/v1/status", endpoint=handle_v1_status, methods=["GET"]),
        Route("/v1/catalog", endpoint=handle_v1_catalog, methods=["GET"]),
        Route("/v1/perms", endpoint=handle_v1_perms, methods=["GET"]),
        Route("/v1/audit", endpoint=handle_v1_audit, methods=["GET"]),
        Route("/v1/processes", endpoint=handle_v1_processes, methods=["GET"]),
        Route("/v1/human/tickets", endpoint=handle_v1_human_tickets, methods=["GET"]),
        Route("/v1/human/tickets/{ticket_id}/reply", endpoint=handle_v1_human_reply, methods=["POST"]),
        Route("/v1/tasks/{task_id}/bind", endpoint=handle_v1_task_bind, methods=["POST"]),
        Route("/v1/tasks/{task_id}/diff", endpoint=handle_v1_diff, methods=["GET"]),
        Route("/v1/tasks/{task_id}/snapshots", endpoint=handle_v1_task_snapshots, methods=["GET"]),
        Route("/v1/control/emergency-stop", endpoint=handle_v1_control_emergency_stop, methods=["POST"]),
        Route("/v1/control/pause-writes", endpoint=handle_v1_control_pause_writes, methods=["POST"]),
        Route("/v1/control/rollback", endpoint=handle_v1_control_rollback, methods=["POST"]),
        Route(f"{config.console_path_prefix}/console", endpoint=handle_ui_console, methods=["GET"]),
    ]

    middleware = [
        Middleware(TaskContextMiddleware),
        Middleware(AuthenticationMiddleware, backend=auth_backend),
        Middleware(AuthContextMiddleware),
    ]

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        audit.log(
            "gateway.started",
            ok=True,
            actor="system",
            detail={
                "bind": config.host,
                "port": config.port,
                "resource": config.resource_url,
                "public_url_configured": config.public_base_url is not None,
                "tool_count": tool_registry.count,
                "read_only": config.read_only,
                "master_token_created": created_master,
            },
        )
        if config.public_base_url is None:
            audit.log(
                "gateway.public_url_unset_warning",
                ok=True,
                actor="system",
                detail={"note": "public_base_url not set; non-loopback metadata requests will return 503"},
            )
        async with session_manager.run():
            yield
        if toolset_v1 is not None:
            toolset_v1.process_manager.close()
            toolset_v1.snapshot_store.flush()
        audit.log("gateway.stopped", ok=True, actor="system")

    app = Starlette(
        debug=False,
        routes=routes,
        middleware=middleware,
        lifespan=lifespan,
    )

    return GatewayRuntime(
        config=config,
        storage=storage,
        master_token=master_token,
        redactor=redactor,
        audit=audit,
        telemetry=telemetry,
        dcr_limiter=dcr_limiter,
        lockout=lockout,
        oauth=oauth,
        mcp_server=mcp_server,
        session_manager=session_manager,
        task_bindings=task_bindings,
        tool_registry=tool_registry,
        app=app,
        toolset_v1=toolset_v1,
        emergency_executor=emergency_executor,
        console_emergency_token=console_emergency_token,
    )
