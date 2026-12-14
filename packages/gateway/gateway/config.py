"""Configuration for the self-built Remote MCP Gateway.

Redlines enforced in code:
- Bind host is strictly 127.0.0.1 (non-loopback bind is rejected).
- Default port 8790 avoids conflicting with running GemBridge (8787).
- Control/state home lives outside any workspace.
- Zero external telemetry upload, zero auto-update.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.metadata
import os
from pathlib import Path
import sys
import time
from typing import Mapping, Optional
import urllib.parse

STRICT_BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 8790
FORBIDDEN_PORTS = frozenset({8787})
RESERVED_AUTO_ALLOC_PORTS = frozenset({8787, 8790, 9322})
MAX_TOOL_COUNT = 13
DEFAULT_ORCA_DISPATCH_TIMEOUT_S = 60
MAX_ORCA_DISPATCH_TIMEOUT_S = 300
DEFAULT_FORBIDDEN_PROFILE_MARKERS: tuple[str, ...] = (
    "google\\chrome\\user data",
    "google/chrome/user data",
)

PINNED_SDK_VERSIONS: Mapping[str, str] = {
    "mcp": "2.3.0",
    "mcp-types": "2.3.0",
    "starlette": "1.10.0",
    "uvicorn": "0.56.0",
    "httpx": "0.29.0",
    "httpcore": "1.0.9",
}


def verify_runtime_dependencies(
    expected: Mapping[str, str] = PINNED_SDK_VERSIONS,
) -> dict[str, str]:
    """Verify critical SDK/runtime dependency versions match pinned validated versions."""
    actual: dict[str, str] = {}
    mismatches: list[str] = []
    for pkg, want in expected.items():
        try:
            got = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            mismatches.append(f"{pkg}: missing (expected {want})")
            continue
        actual[pkg] = got
        if got != want:
            mismatches.append(f"{pkg}: got {got}, expected {want}")
    if mismatches:
        raise RuntimeError(
            "Gateway dependency version mismatch (re-pin and audit before upgrading): "
            + "; ".join(mismatches)
        )
    return actual


def find_git_ancestor(target_dir: Path) -> Optional[Path]:
    """Return the nearest ancestor directory containing `.git`, or None."""
    resolved = Path(target_dir).resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _validate_home_dir_outside_workspace(home_dir: Path) -> None:
    """Reject home_dir placed inside a git repository/workspace (Design v0.2 §6)."""
    resolved = home_dir.resolve()
    git_parent = find_git_ancestor(resolved)
    if git_parent is not None:
        raise ValueError(
            f"home_dir must reside outside any git workspace (found .git in {git_parent}): {resolved}"
        )


def resolve_app_base_dir(env: Optional[Mapping[str, str]] = None) -> Optional[Path]:
    """Return the executable directory for frozen portable bundles (or GEMINI_PAGE_CLI_APP_DIR override)."""
    e = env if env is not None else os.environ
    override = (e.get("GEMINI_PAGE_CLI_APP_DIR") or "").strip()
    if override:
        return Path(override).resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return None


def compute_instance_id(home_dir: Path) -> str:
    """Deterministic per-instance identity derived from canonical gateway home path."""
    norm = os.path.normcase(str(Path(home_dir).resolve()))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def check_directory_writable(target_dir: Path) -> tuple[bool, Optional[str]]:
    """Verify target_dir can be created and written via a single direct O_CREAT|O_EXCL probe (avoids Windows mkstemp spin)."""
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        probe_path = target_dir / f".write-probe-{os.getpid()}-{time.time_ns()}.tmp"
        fd = os.open(str(probe_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(probe_path)
            except OSError:
                pass
        return True, None
    except OSError as exc:
        return False, str(exc)


def default_home_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    e = env if env is not None else os.environ
    env_home = e.get("GATEWAY_HOME")
    if env_home:
        return Path(env_home).resolve()
    app_dir = resolve_app_base_dir(e)
    if app_dir is not None:
        return (app_dir / "data" / "gateway").resolve()
    if os.name == "nt":
        base = e.get("LOCALAPPDATA") or os.path.expanduser("~")
        return (Path(base) / "gemini-page-gateway").resolve()
    return (Path.home() / ".gemini-page-gateway").resolve()


def _normalize_public_base_url(raw: str) -> str:
    cleaned = raw.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"public_base_url must be a valid http(s) origin URL: {raw!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(
            "public_base_url must be a domain root (scheme://host[:port]) without path/query/fragment: "
            f"{raw!r}"
        )
    if parsed.scheme == "http" and (parsed.hostname or "").lower() not in (
        "127.0.0.1",
        "localhost",
        "::1",
    ):
        raise ValueError(f"non-loopback public_base_url must use https: {raw!r}")
    return f"{parsed.scheme}://{parsed.netloc}"


@dataclass(frozen=True)
class GatewayConfig:
    """Immutable runtime configuration for the gateway."""

    home_dir: Path
    host: str = STRICT_BIND_HOST
    port: int = DEFAULT_PORT
    public_base_url: Optional[str] = None
    server_name: str = "Gemini Page Gateway"
    mcp_path: str = "/mcp"
    workspace_id: str = "unconfigured"
    read_only: bool = True
    write_paused: bool = False
    max_tools: int = MAX_TOOL_COUNT
    # OAuth 2.1 lifetimes (seconds)
    access_token_ttl_s: int = 3600
    refresh_token_ttl_s: int = 30 * 86400
    refresh_token_absolute_ttl_s: int = 90 * 86400
    max_active_refresh_tokens_per_client: int = 2
    auth_code_ttl_s: int = 60
    pairing_code_ttl_s: int = 120
    auth_request_ttl_s: int = 300
    # Rate limiting & failure lockout
    dcr_rate_limit_per_min: int = 10
    authorize_rate_limit_per_min: int = 6
    max_pending_auth_requests: int = 64
    auth_fail_max: int = 5
    auth_fail_window_s: int = 300
    auth_lockout_s: int = 300
    # Storage TTL & audit size bounds
    expired_token_retention_s: int = 86400
    db_purge_interval_s: int = 60
    audit_max_bytes: int = 5 * 1024 * 1024
    audit_max_backups: int = 3
    # Security & runtime options
    enforce_owner_only_acl: bool = True
    enforce_pinned_sdk_version: bool = True
    allow_master_token_bearer: bool = False
    allow_public_clients: bool = False
    stateless_http: bool = False
    json_response: bool = False
    # Block 7b toolset & policy options (workspace_root=None preserves 7a probe-only mode)
    workspace_root: Optional[Path] = None
    allow_exec: bool = False
    allow_browser_write: bool = False
    browser_allowed_domains: tuple[str, ...] = ()
    browser_cdp_port: Optional[int] = None
    browser_expected_profile: Optional[str] = None
    browser_profile_marker_sha256: Optional[str] = None
    browser_forbidden_profile_markers: tuple[str, ...] = ()
    browser_cli_python: Optional[str] = None
    searxng_url: Optional[str] = None
    web_fetch_allowed_domains: tuple[str, ...] = ()
    protected_branches: tuple[str, ...] = ("main", "master")
    max_background_processes: int = 4
    max_process_ttl_s: int = 600
    orphan_scan_interval_s: float = 60.0
    exec_untrusted_user: Optional[str] = None
    exec_untrusted_domain: str = "."
    # Block 10 Orca dispatch options (disabled by default: safe stub fallback)
    allow_dispatch: bool = False
    orca_cli_path: Optional[str] = None
    orca_appdata: Optional[str] = None
    orca_worktree: Optional[str] = None
    orca_from_handle: Optional[str] = None
    orca_dispatch_timeout_s: int = DEFAULT_ORCA_DISPATCH_TIMEOUT_S
    # Block 7-7d local console path prefix (loopback-only, e.g. '/ui' -> '/ui/console')
    console_path_prefix: str = "/ui"
    # Addon CLI permissions persistence metadata (read-only snapshot for /v1/perms)
    persisted_mode: str = "readonly"
    perms_source: str = "default"
    perms_path: Optional[str] = None

    def __post_init__(self) -> None:
        if self.host != STRICT_BIND_HOST:
            raise ValueError(
                f"Gateway bind host is restricted to {STRICT_BIND_HOST!r}; got {self.host!r}"
            )
        if not isinstance(self.port, int) or isinstance(self.port, bool) or not (1 <= self.port <= 65535):
            raise ValueError(f"port must be an integer in 1..65535; got {self.port!r}")
        if self.port in FORBIDDEN_PORTS:
            raise ValueError(
                f"port {self.port} is forbidden (reserved for GemBridge; choose another loopback port)"
            )
        if not self.mcp_path.startswith("/") or self.mcp_path == "/":
            raise ValueError(f"mcp_path must be a non-root absolute path like '/mcp'; got {self.mcp_path!r}")
        if not (1 <= self.max_tools <= MAX_TOOL_COUNT):
            raise ValueError(f"max_tools must be in 1..{MAX_TOOL_COUNT}; got {self.max_tools!r}")
        if self.refresh_token_absolute_ttl_s < self.refresh_token_ttl_s:
            raise ValueError("refresh_token_absolute_ttl_s must be >= refresh_token_ttl_s")
        if self.max_active_refresh_tokens_per_client < 1:
            raise ValueError("max_active_refresh_tokens_per_client must be >= 1")
        if self.authorize_rate_limit_per_min < 1:
            raise ValueError("authorize_rate_limit_per_min must be >= 1")
        if self.max_pending_auth_requests < 1:
            raise ValueError("max_pending_auth_requests must be >= 1")
        if self.audit_max_bytes < 1024:
            raise ValueError("audit_max_bytes must be >= 1024")
        if self.audit_max_backups < 0:
            raise ValueError("audit_max_backups must be >= 0")
        if self.public_base_url is not None:
            normalized = _normalize_public_base_url(self.public_base_url)
            object.__setattr__(self, "public_base_url", normalized)
        resolved_home = Path(self.home_dir).resolve()
        _validate_home_dir_outside_workspace(resolved_home)
        object.__setattr__(self, "home_dir", resolved_home)
        if self.workspace_root is not None:
            resolved_ws = Path(self.workspace_root).resolve()
            if not resolved_ws.exists() or not resolved_ws.is_dir():
                raise ValueError(f"workspace_root must be an existing directory: {resolved_ws}")
            if resolved_home == resolved_ws or resolved_ws in resolved_home.parents:
                raise ValueError(
                    f"home_dir must reside outside workspace_root ({resolved_ws}): {resolved_home}"
                )
            if resolved_home in resolved_ws.parents:
                raise ValueError(
                    f"workspace_root must not reside inside home_dir ({resolved_home}): {resolved_ws}"
                )
            object.__setattr__(self, "workspace_root", resolved_ws)
            if self.workspace_id == "unconfigured":
                object.__setattr__(self, "workspace_id", resolved_ws.name or "workspace")
        if self.browser_cdp_port is not None:
            if (
                not isinstance(self.browser_cdp_port, int)
                or isinstance(self.browser_cdp_port, bool)
                or not (1 <= self.browser_cdp_port <= 65535)
            ):
                raise ValueError(f"browser_cdp_port must be an integer in 1..65535; got {self.browser_cdp_port!r}")
            if self.browser_cdp_port in FORBIDDEN_PORTS or self.browser_cdp_port == self.port:
                raise ValueError(
                    f"browser_cdp_port {self.browser_cdp_port} conflicts with reserved/gateway port"
                )
        object.__setattr__(
            self,
            "browser_forbidden_profile_markers",
            tuple(str(m).strip().lower() for m in self.browser_forbidden_profile_markers if str(m).strip()),
        )
        if self.browser_expected_profile is not None:
            clean_prof = str(self.browser_expected_profile).strip()
            if not clean_prof:
                object.__setattr__(self, "browser_expected_profile", None)
            else:
                low_prof = clean_prof.lower()
                for marker in (*DEFAULT_FORBIDDEN_PROFILE_MARKERS, *self.browser_forbidden_profile_markers):
                    if marker in low_prof:
                        raise ValueError(
                            f"browser_expected_profile must not reference forbidden/default Chrome profile ({marker!r})"
                        )
                object.__setattr__(self, "browser_expected_profile", clean_prof)
        if self.browser_profile_marker_sha256 is not None:
            clean_hash = str(self.browser_profile_marker_sha256).strip().lower()
            if not clean_hash:
                object.__setattr__(self, "browser_profile_marker_sha256", None)
            elif len(clean_hash) != 64 or any(c not in "0123456789abcdef" for c in clean_hash):
                raise ValueError("browser_profile_marker_sha256 must be a 64-character lowercase SHA-256 hex digest")
            else:
                object.__setattr__(self, "browser_profile_marker_sha256", clean_hash)
        if self.searxng_url is not None:
            from .tool_web import validate_and_normalize_searxng_url

            normalized_sx, _sx_origin = validate_and_normalize_searxng_url(self.searxng_url)
            object.__setattr__(self, "searxng_url", normalized_sx)
        if self.max_background_processes < 1:
            raise ValueError("max_background_processes must be >= 1")
        if not (1 <= self.max_process_ttl_s <= 3600):
            raise ValueError("max_process_ttl_s must be in 1..3600")
        if self.orphan_scan_interval_s < 0:
            raise ValueError("orphan_scan_interval_s must be >= 0")
        object.__setattr__(self, "allow_dispatch", bool(self.allow_dispatch))
        for field_name in ("orca_cli_path", "orca_appdata", "orca_worktree", "orca_from_handle"):
            raw_val = getattr(self, field_name)
            if raw_val is not None:
                cleaned = str(raw_val).strip()
                if not cleaned:
                    object.__setattr__(self, field_name, None)
                else:
                    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
                        raise ValueError(f"{field_name} must not contain control characters")
                    if field_name in ("orca_worktree", "orca_from_handle") and cleaned.startswith("-"):
                        raise ValueError(f"{field_name} must not start with '-': {cleaned!r}")
                    object.__setattr__(self, field_name, cleaned)
        if (
            not isinstance(self.orca_dispatch_timeout_s, int)
            or isinstance(self.orca_dispatch_timeout_s, bool)
            or not (1 <= self.orca_dispatch_timeout_s <= MAX_ORCA_DISPATCH_TIMEOUT_S)
        ):
            raise ValueError(
                f"orca_dispatch_timeout_s must be an integer in 1..{MAX_ORCA_DISPATCH_TIMEOUT_S}; "
                f"got {self.orca_dispatch_timeout_s!r}"
            )
        raw_console = str(self.console_path_prefix or "").strip()
        if not raw_console.startswith("/") or raw_console == "/":
            raise ValueError(
                f"console_path_prefix must be a non-root absolute path like '/ui'; got {self.console_path_prefix!r}"
            )
        norm_console = raw_console.rstrip("/")
        if not norm_console or ".." in norm_console or "//" in norm_console:
            raise ValueError(f"Unsafe console_path_prefix: {self.console_path_prefix!r}")
        for reserved in ("/mcp", "/v1", "/oauth", "/.well-known", "/local", "/health"):
            if norm_console == reserved or norm_console.startswith(reserved + "/"):
                raise ValueError(
                    f"console_path_prefix {norm_console!r} collides with reserved gateway prefix {reserved!r}"
                )
        if norm_console == self.mcp_path.rstrip("/"):
            raise ValueError(f"console_path_prefix {norm_console!r} must not equal mcp_path")
        object.__setattr__(self, "console_path_prefix", norm_console)
        object.__setattr__(
            self,
            "browser_allowed_domains",
            tuple(str(d).strip().lower() for d in self.browser_allowed_domains if str(d).strip()),
        )
        object.__setattr__(
            self,
            "web_fetch_allowed_domains",
            tuple(str(d).strip().lower() for d in self.web_fetch_allowed_domains if str(d).strip()),
        )
        object.__setattr__(
            self,
            "protected_branches",
            tuple(str(b).strip() for b in self.protected_branches if str(b).strip()),
        )

    @property
    def instance_id(self) -> str:
        return compute_instance_id(self.home_dir)

    @property
    def effective_base_url(self) -> str:
        if self.public_base_url:
            return self.public_base_url
        return f"http://{self.host}:{self.port}"

    @property
    def resource_url(self) -> str:
        """Exact RFC 8707 / RFC 9728 resource identifier equal to the /mcp URL."""
        return f"{self.effective_base_url}{self.mcp_path}"

    @property
    def db_path(self) -> Path:
        return self.home_dir / "gateway.db"

    @property
    def master_token_path(self) -> Path:
        return self.home_dir / "master.token"

    @property
    def logs_dir(self) -> Path:
        return self.home_dir / "logs"

    @property
    def audit_log_path(self) -> Path:
        return self.logs_dir / "audit.jsonl"

    @property
    def telemetry_events_path(self) -> Path:
        return self.logs_dir / "telemetry_events.jsonl"

    @property
    def human_queue_path(self) -> Path:
        return self.home_dir / "human_queue.jsonl"

    @property
    def write_paused_flag_path(self) -> Path:
        return self.home_dir / "write_paused.flag"

    @property
    def managed_pids_path(self) -> Path:
        return self.home_dir / "managed_pids.json"

    @property
    def snapshots_dir(self) -> Path:
        return self.home_dir / "snapshots"

    @classmethod
    def from_env(
        cls,
        *,
        home_dir: Optional[str | Path] = None,
        port: Optional[int] = None,
        public_base_url: Optional[str] = None,
        read_only: Optional[bool] = None,
        workspace_root: Optional[str | Path] = None,
        allow_master_token_bearer: Optional[bool] = None,
        allow_exec: Optional[bool] = None,
        allow_browser_write: Optional[bool] = None,
        browser_allowed_domains: Optional[tuple[str, ...]] = None,
        browser_cdp_port: Optional[int] = None,
        browser_expected_profile: Optional[str] = None,
        browser_profile_marker_sha256: Optional[str] = None,
        browser_forbidden_profile_markers: Optional[tuple[str, ...]] = None,
        searxng_url: Optional[str] = None,
        web_fetch_allowed_domains: Optional[tuple[str, ...]] = None,
        allow_dispatch: Optional[bool] = None,
        orca_cli_path: Optional[str] = None,
        orca_appdata: Optional[str] = None,
        orca_worktree: Optional[str] = None,
        orca_from_handle: Optional[str] = None,
        orca_dispatch_timeout_s: Optional[int] = None,
        console_path_prefix: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> "GatewayConfig":
        e = env if env is not None else os.environ
        resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir(e)
        if port is None:
            raw_port = e.get("GATEWAY_PORT", "").strip()
            resolved_port = int(raw_port) if raw_port else DEFAULT_PORT
        else:
            resolved_port = port
        resolved_public = (
            public_base_url
            if public_base_url is not None
            else (e.get("GATEWAY_PUBLIC_URL", "").strip() or None)
        )
        if read_only is None:
            raw_ro = e.get("GATEWAY_READ_ONLY", "1").strip().lower()
            resolved_ro = raw_ro not in ("0", "false", "no")
        else:
            resolved_ro = read_only
        raw_ws = workspace_root if workspace_root is not None else (e.get("GATEWAY_WORKSPACE", "").strip() or None)
        resolved_ws = Path(raw_ws).resolve() if raw_ws else None
        if allow_master_token_bearer is None:
            raw_mb = e.get("GATEWAY_ALLOW_MASTER_TOKEN_BEARER", "0").strip().lower()
            resolved_allow_master_bearer = raw_mb in ("1", "true", "yes")
        else:
            resolved_allow_master_bearer = bool(allow_master_token_bearer)
        if allow_exec is None:
            raw_ex = e.get("GATEWAY_ALLOW_EXEC", "0").strip().lower()
            resolved_ex = raw_ex in ("1", "true", "yes")
        else:
            resolved_ex = bool(allow_exec)
        if allow_browser_write is None:
            raw_bw = e.get("GATEWAY_ALLOW_BROWSER_WRITE", "0").strip().lower()
            resolved_bw = raw_bw in ("1", "true", "yes")
        else:
            resolved_bw = bool(allow_browser_write)
        if browser_allowed_domains is None:
            raw_doms = e.get("GATEWAY_BROWSER_ALLOWED_DOMAINS", "").strip()
            resolved_doms = tuple(d.strip() for d in raw_doms.split(",") if d.strip()) if raw_doms else ()
        else:
            resolved_doms = tuple(browser_allowed_domains)
        if browser_cdp_port is None:
            raw_cdp = e.get("GATEWAY_BROWSER_CDP_PORT", "").strip()
            resolved_cdp = int(raw_cdp) if raw_cdp else None
        else:
            resolved_cdp = browser_cdp_port
        resolved_exp_prof = (
            browser_expected_profile
            if browser_expected_profile is not None
            else (e.get("GATEWAY_BROWSER_EXPECTED_PROFILE", "").strip() or None)
        )
        resolved_marker = (
            browser_profile_marker_sha256
            if browser_profile_marker_sha256 is not None
            else (e.get("GATEWAY_BROWSER_PROFILE_MARKER_SHA256", "").strip() or None)
        )
        if browser_forbidden_profile_markers is None:
            raw_fm = e.get("GATEWAY_BROWSER_FORBIDDEN_PROFILE_MARKERS", "").strip()
            resolved_forb_markers = tuple(m.strip() for m in raw_fm.split(",") if m.strip()) if raw_fm else ()
        else:
            resolved_forb_markers = tuple(browser_forbidden_profile_markers)
        resolved_searx = (
            searxng_url
            if searxng_url is not None
            else (e.get("GATEWAY_SEARXNG_URL", "").strip() or None)
        )
        if web_fetch_allowed_domains is None:
            raw_wdoms = e.get("GATEWAY_WEB_FETCH_ALLOWED_DOMAINS", "").strip()
            resolved_wdoms = tuple(d.strip() for d in raw_wdoms.split(",") if d.strip()) if raw_wdoms else ()
        else:
            resolved_wdoms = tuple(web_fetch_allowed_domains)
        raw_orphan_iv = e.get("GATEWAY_ORPHAN_SCAN_INTERVAL_S", "").strip()
        resolved_orphan_iv = float(raw_orphan_iv) if raw_orphan_iv else 60.0
        resolved_untrusted_user = e.get("GATEWAY_EXEC_UNTRUSTED_USER", "").strip() or None
        resolved_untrusted_domain = e.get("GATEWAY_EXEC_UNTRUSTED_DOMAIN", ".").strip() or "."
        if allow_dispatch is None:
            raw_disp = e.get("GATEWAY_ALLOW_DISPATCH", "0").strip().lower()
            resolved_allow_dispatch = raw_disp in ("1", "true", "yes")
        else:
            resolved_allow_dispatch = bool(allow_dispatch)
        resolved_orca_cli = (
            orca_cli_path
            if orca_cli_path is not None
            else (
                e.get("GATEWAY_ORCA_CLI_PATH", "").strip()
                or e.get("GATEWAY_ORCA_PATH", "").strip()
                or e.get("ORCA_CLI_COMMAND", "").strip()
                or None
            )
        )
        resolved_orca_appdata = (
            orca_appdata
            if orca_appdata is not None
            else (e.get("GATEWAY_ORCA_APPDATA", "").strip() or None)
        )
        resolved_orca_worktree = (
            orca_worktree
            if orca_worktree is not None
            else (e.get("GATEWAY_ORCA_WORKTREE", "").strip() or None)
        )
        resolved_orca_from_handle = (
            orca_from_handle
            if orca_from_handle is not None
            else (e.get("GATEWAY_ORCA_FROM_HANDLE", "").strip() or None)
        )
        if orca_dispatch_timeout_s is None:
            raw_dt = e.get("GATEWAY_ORCA_DISPATCH_TIMEOUT_S", "").strip()
            resolved_orca_timeout = int(raw_dt) if raw_dt else DEFAULT_ORCA_DISPATCH_TIMEOUT_S
        else:
            resolved_orca_timeout = orca_dispatch_timeout_s
        resolved_console_prefix = (
            console_path_prefix
            if console_path_prefix is not None
            else (
                e.get("GATEWAY_CONSOLE_PATH_PREFIX", "").strip()
                or e.get("GATEWAY_CONSOLE_PATH", "").strip()
                or "/ui"
            )
        )
        return cls(
            home_dir=resolved_home,
            host=STRICT_BIND_HOST,
            port=resolved_port,
            public_base_url=resolved_public,
            read_only=resolved_ro,
            allow_master_token_bearer=resolved_allow_master_bearer,
            workspace_root=resolved_ws,
            allow_exec=resolved_ex,
            allow_browser_write=resolved_bw,
            browser_allowed_domains=resolved_doms,
            browser_cdp_port=resolved_cdp,
            browser_expected_profile=resolved_exp_prof,
            browser_profile_marker_sha256=resolved_marker,
            browser_forbidden_profile_markers=resolved_forb_markers,
            searxng_url=resolved_searx,
            web_fetch_allowed_domains=resolved_wdoms,
            orphan_scan_interval_s=resolved_orphan_iv,
            exec_untrusted_user=resolved_untrusted_user,
            exec_untrusted_domain=resolved_untrusted_domain,
            allow_dispatch=resolved_allow_dispatch,
            orca_cli_path=resolved_orca_cli,
            orca_appdata=resolved_orca_appdata,
            orca_worktree=resolved_orca_worktree,
            orca_from_handle=resolved_orca_from_handle,
            orca_dispatch_timeout_s=resolved_orca_timeout,
            console_path_prefix=resolved_console_prefix,
        )
