"""Gateway persistence layer for addon CLI (Spec Sections 3.1, 4.7.2, 5.2-5.6).

Manages non-secret operational state files under `<gateway home>` (outside workspace):
- `permissions.json` (and `.bak` / `.corrupt-<ts>`): ONLY written by `gemini-gateway perms`.
- `service.json`: non-secret runtime parameters (`workspace_root`, `port`, CDP, Orca, etc.).
- `entry.json`: public entry configuration (`local|tailscale|domain`, `public_url`, `last_probe`).
- `managed_pids.json`: PIDs started and owned by this tool (`start`/`shell`).
- `service.lock`: serializes `setup`/`start`/`stop`/`perms` changes.

All persisted files use atomic writes (temp file + fsync + os.replace) and owner-only ACLs.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import time
from typing import Any, Mapping, Optional

from .config import (
    DEFAULT_PORT,
    RESERVED_AUTO_ALLOC_PORTS,
    STRICT_BIND_HOST,
    check_directory_writable,
    compute_instance_id,
    find_git_ancestor,
    resolve_app_base_dir,
)
from .security import apply_owner_only_acl

PERMISSIONS_SCHEMA = "gemini-gateway/permissions/v1"
SERVICE_SCHEMA = "gemini-gateway/service/v1"
ENTRY_SCHEMA = "gemini-gateway/entry/v1"
MANAGED_PIDS_SCHEMA = "gemini-gateway/managed-pids/v1"

VALID_PERMS_MODES = ("readonly", "standard", "advanced")
VALID_ENTRY_MODES = ("local", "tailscale", "domain")

# Release build default is strictly `readonly` (Spec 4.7.1, 5.6).
DEFAULT_BUILD_PERMS_MODE = "readonly"


def rfc3339_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _timestamp_compact() -> str:
    return datetime.now().astimezone().strftime("%Y%m%dT%H%M%S")


class PersistenceError(RuntimeError):
    """Base error carrying Spec 3.4 classification and reason."""

    def __init__(self, message: str, *, classification: str, reason: Optional[str] = None) -> None:
        super().__init__(message)
        self.classification = classification
        self.reason = reason or classification


class PermissionsCorruptError(PersistenceError):
    def __init__(self, message: str, *, reason: str = "schema_invalid") -> None:
        super().__init__(message, classification="perms_config_corrupt", reason=reason)


class EntryCorruptError(PersistenceError):
    def __init__(self, message: str, *, reason: str = "schema_invalid") -> None:
        super().__init__(message, classification="entry_config_corrupt", reason=reason)


class ServiceConfigCorruptError(PersistenceError):
    def __init__(self, message: str, *, reason: str = "schema_invalid") -> None:
        super().__init__(message, classification="service_config_corrupt", reason=reason)


class ServiceLockBusyError(PersistenceError):
    def __init__(self, message: str, *, holder: Optional[dict[str, Any]] = None) -> None:
        super().__init__(message, classification="busy", reason="service_lock_held")
        self.holder = holder or {}


def is_pid_alive(pid: Optional[int]) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return ctypes.get_last_error() == ERROR_ACCESS_DENIED
            try:
                exit_code = ctypes.c_ulong(0)
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                if not ok:
                    return True
                return exit_code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def atomic_write_json_owner_only(
    path: Path,
    payload: Mapping[str, Any],
    *,
    enforce_acl: bool = True,
    keep_backup: bool = False,
) -> None:
    """Atomically write JSON with fsync + os.replace + optional .bak + owner-only ACL."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if enforce_acl:
        apply_owner_only_acl(target.parent, is_dir=True)

    if keep_backup and target.exists():
        bak = target.with_name(target.name + ".bak")
        try:
            raw_old = target.read_bytes()
            fd_b, tmp_b = tempfile.mkstemp(dir=str(target.parent), prefix=".bak-", suffix=".tmp")
            try:
                with os.fdopen(fd_b, "wb") as fb:
                    fb.write(raw_old)
                    fb.flush()
                    os.fsync(fb.fileno())
                if enforce_acl:
                    apply_owner_only_acl(Path(tmp_b), is_dir=False)
                os.replace(tmp_b, bak)
                if enforce_acl:
                    apply_owner_only_acl(bak, is_dir=False)
            except BaseException:
                try:
                    os.unlink(tmp_b)
                except OSError:
                    pass
                raise
        except OSError:
            pass

    data = (json.dumps(dict(payload), indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".gw-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if enforce_acl:
            apply_owner_only_acl(Path(tmp_name), is_dir=False)
        for attempt in range(5):
            try:
                os.replace(tmp_name, target)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
        if enforce_acl:
            apply_owner_only_acl(target, is_dir=False)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Service Lock (<gateway home>/service.lock)
# ---------------------------------------------------------------------------

class ServiceLock:
    """File-based service lock serializing setup/start/stop/perms (Spec 3.1)."""

    def __init__(self, home_dir: Path, *, action: str = "service") -> None:
        self.home_dir = Path(home_dir)
        self.lock_path = self.home_dir / "service.lock"
        self.action = str(action)
        self._acquired = False

    def _read_holder(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.lock_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def acquire(self) -> None:
        self.home_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "pid": os.getpid(),
                "action": self.action,
                "acquired_at": rfc3339_now(),
            },
            ensure_ascii=False,
        )
        for _ in range(2):
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(payload + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                self._acquired = True
                return
            except FileExistsError:
                holder = self._read_holder()
                holder_pid = holder.get("pid")
                if isinstance(holder_pid, int) and is_pid_alive(holder_pid):
                    raise ServiceLockBusyError(
                        f"Service lock is held by pid {holder_pid} (action={holder.get('action')}).",
                        holder=holder,
                    )
                # Stale lock from dead process: clean and retry once
                try:
                    self.lock_path.unlink()
                except OSError as exc:
                    raise ServiceLockBusyError(
                        f"Service lock exists and could not be cleared: {exc}",
                        holder=holder,
                    ) from exc
        holder = self._read_holder()
        raise ServiceLockBusyError(
            f"Service lock is held (action={holder.get('action')}).",
            holder=holder,
        )

    def release(self) -> None:
        if not self._acquired:
            return
        self._acquired = False
        try:
            holder = self._read_holder()
            if holder.get("pid") in (None, os.getpid()):
                self.lock_path.unlink(missing_ok=True)
        except OSError:
            pass

    def __enter__(self) -> "ServiceLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.release()
        return False


# ---------------------------------------------------------------------------
# permissions.json (Spec 4.7.2 & 5.3)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PermissionsConfig:
    mode: str  # readonly | standard | advanced
    allow_exec: bool = False
    allow_browser_write: bool = False
    allow_dispatch: bool = False
    updated_at: Optional[str] = None
    updated_by: str = "default"
    note: Optional[str] = None
    source: str = "default"  # default | persisted | cli_override
    path: Optional[str] = None
    legacy_schema: bool = False

    @property
    def read_only(self) -> bool:
        return self.mode == "readonly"

    @property
    def policy_mode_label(self) -> str:
        """Runtime `/v1/perms` `policy.mode` label (Spec 4.7.3)."""
        if self.read_only:
            return "read_only"
        if self.allow_exec or self.allow_browser_write or self.allow_dispatch:
            return "advanced"
        return "standard"

    def to_file_dict(self) -> dict[str, Any]:
        return {
            "schema": PERMISSIONS_SCHEMA,
            "mode": self.mode,
            "allow_exec": bool(self.allow_exec),
            "allow_browser_write": bool(self.allow_browser_write),
            "allow_dispatch": bool(self.allow_dispatch),
            "updated_at": self.updated_at or rfc3339_now(),
            "updated_by": self.updated_by or "cli",
            "note": self.note,
        }


def permissions_path(home_dir: Path) -> Path:
    return Path(home_dir) / "permissions.json"


def default_permissions(
    home_dir: Path,
    *,
    build_default_mode: str = DEFAULT_BUILD_PERMS_MODE,
) -> PermissionsConfig:
    mode = build_default_mode if build_default_mode in ("readonly", "standard") else "readonly"
    return PermissionsConfig(
        mode=mode,
        allow_exec=False,
        allow_browser_write=False,
        allow_dispatch=False,
        updated_at=None,
        updated_by="default",
        source="default",
        path=str(permissions_path(home_dir)),
    )


def validate_permissions_tuple(
    mode: str,
    allow_exec: bool,
    allow_browser_write: bool,
    allow_dispatch: bool,
) -> None:
    if mode not in VALID_PERMS_MODES:
        raise PermissionsCorruptError(
            f"permissions.json has invalid mode {mode!r}; expected one of {VALID_PERMS_MODES}",
            reason="value_invalid",
        )
    if not all(isinstance(v, bool) for v in (allow_exec, allow_browser_write, allow_dispatch)):
        raise PermissionsCorruptError(
            "permissions.json boolean flags must be true/false",
            reason="value_invalid",
        )
    if mode in ("readonly", "standard"):
        if allow_exec or allow_browser_write or allow_dispatch:
            raise PermissionsCorruptError(
                f"permissions.json mode {mode!r} cannot have advanced flags enabled",
                reason="value_invalid",
            )
    elif mode == "advanced":
        if not (allow_exec or allow_browser_write or allow_dispatch):
            raise PermissionsCorruptError(
                "permissions.json mode 'advanced' requires at least one of allow_exec/allow_browser_write/allow_dispatch",
                reason="value_invalid",
            )


def load_permissions(
    home_dir: Path,
    *,
    build_default_mode: str = DEFAULT_BUILD_PERMS_MODE,
) -> PermissionsConfig:
    """Load `permissions.json` strictly read-only. Never creates or modifies files."""
    p = permissions_path(home_dir)
    if not p.exists():
        return default_permissions(home_dir, build_default_mode=build_default_mode)
    if p.is_dir():
        raise PermissionsCorruptError(f"{p} is a directory", reason="schema_invalid")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PermissionsCorruptError(
            f"permissions.json could not be parsed: {exc}",
            reason="schema_invalid",
        ) from exc
    if not isinstance(raw, dict):
        raise PermissionsCorruptError(
            "permissions.json root must be a JSON object",
            reason="schema_invalid",
        )

    schema = raw.get("schema")
    legacy_schema = False
    if schema is None:
        legacy_schema = True
    elif schema != PERMISSIONS_SCHEMA:
        raise PermissionsCorruptError(
            f"permissions.json unsupported schema {schema!r}",
            reason="schema_invalid",
        )

    mode = raw.get("mode")
    if mode == "read_only" and legacy_schema:
        mode = "readonly"
    if not isinstance(mode, str):
        raise PermissionsCorruptError("permissions.json missing string 'mode'", reason="value_invalid")

    allow_exec = raw.get("allow_exec", False)
    allow_browser_write = raw.get("allow_browser_write", False)
    allow_dispatch = raw.get("allow_dispatch", False)
    validate_permissions_tuple(mode, allow_exec, allow_browser_write, allow_dispatch)

    return PermissionsConfig(
        mode=mode,
        allow_exec=bool(allow_exec),
        allow_browser_write=bool(allow_browser_write),
        allow_dispatch=bool(allow_dispatch),
        updated_at=raw.get("updated_at") if isinstance(raw.get("updated_at"), str) else None,
        updated_by=str(raw.get("updated_by") or "cli"),
        note=raw.get("note") if isinstance(raw.get("note"), str) else None,
        source="persisted",
        path=str(p),
        legacy_schema=legacy_schema,
    )


def save_permissions(
    home_dir: Path,
    *,
    mode: str,
    allow_exec: bool = False,
    allow_browser_write: bool = False,
    allow_dispatch: bool = False,
    updated_by: str = "cli",
    note: Optional[str] = None,
    enforce_acl: bool = True,
) -> PermissionsConfig:
    """Atomically persist permissions.json. MUST only be called by `gemini-gateway perms`."""
    validate_permissions_tuple(mode, allow_exec, allow_browser_write, allow_dispatch)
    p = permissions_path(home_dir)
    cfg = PermissionsConfig(
        mode=mode,
        allow_exec=bool(allow_exec),
        allow_browser_write=bool(allow_browser_write),
        allow_dispatch=bool(allow_dispatch),
        updated_at=rfc3339_now(),
        updated_by=updated_by,
        note=note,
        source="persisted",
        path=str(p),
        legacy_schema=False,
    )
    atomic_write_json_owner_only(p, cfg.to_file_dict(), enforce_acl=enforce_acl, keep_backup=True)
    # Read-back verification
    return load_permissions(home_dir)


def backup_corrupt_permissions(home_dir: Path, *, enforce_acl: bool = True) -> Optional[Path]:
    """Back up corrupt permissions.json to permissions.json.corrupt-<timestamp> before --repair."""
    p = permissions_path(home_dir)
    if not p.exists() or p.is_dir():
        return None
    dst = p.with_name(f"permissions.json.corrupt-{_timestamp_compact()}")
    raw = p.read_bytes()
    dst.write_bytes(raw)
    if enforce_acl:
        apply_owner_only_acl(dst, is_dir=False)
    return dst


# ---------------------------------------------------------------------------
# Portable path resolution & per-instance free port allocation
# ---------------------------------------------------------------------------

AUTO_GATEWAY_PORT_START = 18800
AUTO_GATEWAY_PORT_SPAN = 8000
AUTO_CDP_PORT_START = 29323
AUTO_CDP_PORT_SPAN = 8000


def detect_portable_root_from_home(home_dir: Path) -> Optional[Path]:
    """Return `<bundle_root>` when home_dir uses `<bundle_root>/data/gateway` layout."""
    resolved = Path(home_dir).resolve()
    if resolved.name.lower() == "gateway" and resolved.parent.name.lower() == "data":
        return resolved.parent.parent
    return None


def resolve_config_base_dir(home_dir: Path, env: Optional[Mapping[str, str]] = None) -> Path:
    """Base directory for resolving relative paths in service.json (exe dir in bundles, NEVER cwd)."""
    app_dir = resolve_app_base_dir(env)
    if app_dir is not None:
        return app_dir
    portable_root = detect_portable_root_from_home(home_dir)
    if portable_root is not None:
        return portable_root
    return Path(home_dir).resolve()


def resolve_configured_path(raw_path: Optional[str], *, base_dir: Path) -> Optional[str]:
    """Resolve a configured path against `base_dir` (never cwd) when relative; keep absolute paths."""
    if not raw_path or not isinstance(raw_path, str):
        return None
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    expanded = Path(os.path.expanduser(cleaned))
    if expanded.is_absolute():
        return str(expanded.resolve())
    return str((Path(base_dir).resolve() / expanded).resolve())


def default_workspace_dir(home_dir: Path, env: Optional[Mapping[str, str]] = None) -> Path:
    """Default workspace directory for an instance (always outside gateway home)."""
    app_dir = resolve_app_base_dir(env)
    if app_dir is not None:
        return (app_dir / "workspace").resolve()
    portable_root = detect_portable_root_from_home(home_dir)
    if portable_root is not None:
        return (portable_root / "workspace").resolve()
    h = Path(home_dir).resolve()
    ws_name = "gemini-page-workspace" if h.name.lower() == "workspace" else "workspace"
    return (h.parent / ws_name).resolve()


def default_chrome_profile_dir(home_dir: Path, env: Optional[Mapping[str, str]] = None) -> Path:
    """Default dedicated Chrome profile directory for an instance."""
    app_dir = resolve_app_base_dir(env)
    if app_dir is not None:
        return (app_dir / "chrome-profile").resolve()
    portable_root = detect_portable_root_from_home(home_dir)
    if portable_root is not None:
        return (portable_root / "chrome-profile").resolve()
    return (Path(home_dir).resolve().parent / "chrome-profile").resolve()


def is_port_free_for_bind(port: int, host: str = STRICT_BIND_HOST) -> bool:
    """Return True iff loopback `host:port` is neither listening nor bound."""
    if not isinstance(port, int) or isinstance(port, bool) or not (1024 <= port <= 65535):
        return False
    probe_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_conn.settimeout(0.15)
    try:
        if probe_conn.connect_ex((host, port)) == 0:
            return False
    finally:
        probe_conn.close()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def allocate_free_port(
    seed_key: str,
    *,
    start: int,
    span: int,
    exclude: Optional[set[int]] = None,
) -> int:
    """Deterministically probe from a hash-seeded offset for a free loopback port, avoiding reserved ports."""
    blocked = set(RESERVED_AUTO_ALLOC_PORTS)
    if exclude:
        blocked.update(exclude)
    digest = hashlib.sha256(seed_key.encode("utf-8")).hexdigest()
    offset = int(digest[:8], 16) % max(1, span)
    for i in range(span):
        cand = start + ((offset + i) % span)
        if cand in blocked:
            continue
        if is_port_free_for_bind(cand):
            return cand
    for _ in range(32):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((STRICT_BIND_HOST, 0))
            cand = int(sock.getsockname()[1])
        finally:
            sock.close()
        if cand not in blocked and is_port_free_for_bind(cand):
            return cand
    raise RuntimeError("Unable to allocate a free loopback TCP port")


def sync_portable_page_cli_config(
    cli_home: Path,
    *,
    cdp_port: int,
    gateway_port: int,
    profile_rel: str = "./chrome-profile",
) -> Path:
    """Sync portable `data/page-cli/config.json` with allocated instance ports without overwriting explicit values."""
    cfg_path = Path(cli_home) / "config.json"
    cli_home.mkdir(parents=True, exist_ok=True)
    doc: dict[str, Any] = {}
    if cfg_path.is_file():
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
            else:
                return cfg_path  # Corrupt file left untouched for ConfigError detection
        except (OSError, ValueError):
            return cfg_path  # Corrupt file left untouched
    if "default_profile" not in doc:
        doc["default_profile"] = "default"
    profiles = doc.get("profiles")
    if not isinstance(profiles, dict):
        profiles = {}
        doc["profiles"] = profiles
    default_prof = profiles.get("default")
    if not isinstance(default_prof, dict):
        default_prof = {}
        profiles["default"] = default_prof

    chrome = default_prof.get("chrome")
    if not isinstance(chrome, dict):
        chrome = {}
        default_prof["chrome"] = chrome
    if chrome.get("cdp_port") is None:
        chrome["cdp_port"] = int(cdp_port)
    if not chrome.get("user_data_dir"):
        chrome["user_data_dir"] = profile_rel
    if not chrome.get("window_mode"):
        chrome["window_mode"] = "hidden"

    gw = default_prof.get("gateway")
    if not isinstance(gw, dict):
        gw = {}
        default_prof["gateway"] = gw
    if gw.get("health_url") is None:
        gw["health_url"] = f"http://{STRICT_BIND_HOST}:{int(gateway_port)}/health"
    if gw.get("base_url") is None:
        gw["base_url"] = f"http://{STRICT_BIND_HOST}:{int(gateway_port)}"

    tmp = cfg_path.with_name(f".{cfg_path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, cfg_path)
    return cfg_path


# ---------------------------------------------------------------------------
# service.json (Spec 5.2)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ServiceConfig:
    workspace_root: Optional[str] = None
    port: int = DEFAULT_PORT
    browser_cdp_port: int = 9322
    browser_expected_profile: Optional[str] = None
    searxng_url: Optional[str] = None
    browser_allowed_domains: tuple[str, ...] = ()
    web_fetch_allowed_domains: tuple[str, ...] = ()
    orca_cli_path: Optional[str] = None
    orca_appdata: Optional[str] = None
    orca_worktree: Optional[str] = None
    orca_from_handle: Optional[str] = None
    orca_dispatch_timeout_s: int = 60
    updated_at: Optional[str] = None
    exists: bool = False
    path: Optional[str] = None
    port_configured: bool = True
    cdp_port_configured: bool = True
    raw_workspace_root: Optional[str] = None
    raw_browser_expected_profile: Optional[str] = None

    def to_file_dict(self) -> dict[str, Any]:
        ws_out = self.raw_workspace_root if self.raw_workspace_root is not None else self.workspace_root
        prof_out = (
            self.raw_browser_expected_profile
            if self.raw_browser_expected_profile is not None
            else self.browser_expected_profile
        )
        return {
            "schema": SERVICE_SCHEMA,
            "workspace_root": ws_out,
            "port": (int(self.port) if self.port_configured else None),
            "browser_cdp_port": (int(self.browser_cdp_port) if self.cdp_port_configured else None),
            "browser_expected_profile": prof_out,
            "searxng_url": self.searxng_url,
            "browser_allowed_domains": list(self.browser_allowed_domains),
            "web_fetch_allowed_domains": list(self.web_fetch_allowed_domains),
            "orca": {
                "cli_path": self.orca_cli_path,
                "appdata": self.orca_appdata,
                "worktree": self.orca_worktree,
                "from_handle": self.orca_from_handle,
                "dispatch_timeout_s": int(self.orca_dispatch_timeout_s),
            },
            "updated_at": self.updated_at or rfc3339_now(),
        }


def service_config_path(home_dir: Path) -> Path:
    return Path(home_dir) / "service.json"


def load_service_config(
    home_dir: Path,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> ServiceConfig:
    p = service_config_path(home_dir)
    if not p.exists():
        return ServiceConfig(
            exists=False,
            path=str(p),
            port_configured=False,
            cdp_port_configured=False,
        )
    if p.is_dir():
        raise ServiceConfigCorruptError(f"{p} is a directory", reason="schema_invalid")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ServiceConfigCorruptError(f"service.json parse error: {exc}", reason="schema_invalid") from exc
    if not isinstance(raw, dict):
        raise ServiceConfigCorruptError("service.json root must be object", reason="schema_invalid")
    schema = raw.get("schema")
    if schema is not None and schema != SERVICE_SCHEMA:
        raise ServiceConfigCorruptError(f"service.json unsupported schema {schema!r}", reason="schema_invalid")

    raw_port = raw.get("port", DEFAULT_PORT)
    if raw_port is None:
        port = DEFAULT_PORT
        port_configured = False
    else:
        if not isinstance(raw_port, int) or isinstance(raw_port, bool) or not (1 <= raw_port <= 65535):
            raise ServiceConfigCorruptError(f"service.json invalid port {raw_port!r}", reason="value_invalid")
        port = raw_port
        port_configured = True

    raw_cdp = raw.get("browser_cdp_port", 9322)
    if raw_cdp is None:
        cdp_port = 9322
        cdp_port_configured = False
    else:
        if not isinstance(raw_cdp, int) or isinstance(raw_cdp, bool) or not (1 <= raw_cdp <= 65535):
            raise ServiceConfigCorruptError(f"service.json invalid browser_cdp_port {raw_cdp!r}", reason="value_invalid")
        cdp_port = raw_cdp
        cdp_port_configured = True

    orca = raw.get("orca") or {}
    if not isinstance(orca, dict):
        raise ServiceConfigCorruptError("service.json orca must be object", reason="schema_invalid")
    dt = orca.get("dispatch_timeout_s", 60)
    if not isinstance(dt, int) or isinstance(dt, bool) or not (1 <= dt <= 300):
        raise ServiceConfigCorruptError("service.json invalid orca.dispatch_timeout_s", reason="value_invalid")

    def _str_list(val: Any, name: str) -> tuple[str, ...]:
        if val is None:
            return ()
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ServiceConfigCorruptError(f"service.json {name} must be list of strings", reason="value_invalid")
        return tuple(x.strip() for x in val if x.strip())

    def _opt_str(val: Any, name: str) -> Optional[str]:
        if val is None:
            return None
        if not isinstance(val, str):
            raise ServiceConfigCorruptError(f"service.json {name} must be string or null", reason="value_invalid")
        s = val.strip()
        return s or None

    base_dir = resolve_config_base_dir(home_dir, env=env)
    raw_ws = _opt_str(raw.get("workspace_root"), "workspace_root")
    raw_prof = _opt_str(raw.get("browser_expected_profile"), "browser_expected_profile")
    resolved_ws = resolve_configured_path(raw_ws, base_dir=base_dir)
    resolved_prof = resolve_configured_path(raw_prof, base_dir=base_dir)

    return ServiceConfig(
        workspace_root=resolved_ws,
        port=port,
        browser_cdp_port=cdp_port,
        browser_expected_profile=resolved_prof,
        searxng_url=_opt_str(raw.get("searxng_url"), "searxng_url"),
        browser_allowed_domains=_str_list(raw.get("browser_allowed_domains"), "browser_allowed_domains"),
        web_fetch_allowed_domains=_str_list(raw.get("web_fetch_allowed_domains"), "web_fetch_allowed_domains"),
        orca_cli_path=_opt_str(orca.get("cli_path"), "orca.cli_path"),
        orca_appdata=_opt_str(orca.get("appdata"), "orca.appdata"),
        orca_worktree=_opt_str(orca.get("worktree"), "orca.worktree"),
        orca_from_handle=_opt_str(orca.get("from_handle"), "orca.from_handle"),
        orca_dispatch_timeout_s=dt,
        updated_at=_opt_str(raw.get("updated_at"), "updated_at"),
        exists=True,
        path=str(p),
        port_configured=port_configured,
        cdp_port_configured=cdp_port_configured,
        raw_workspace_root=raw_ws,
        raw_browser_expected_profile=raw_prof,
    )


def save_service_config(
    home_dir: Path,
    cfg: ServiceConfig,
    *,
    enforce_acl: bool = True,
    env: Optional[Mapping[str, str]] = None,
) -> ServiceConfig:
    p = service_config_path(home_dir)
    payload = cfg.to_file_dict()
    payload["updated_at"] = rfc3339_now()
    atomic_write_json_owner_only(p, payload, enforce_acl=enforce_acl, keep_backup=False)
    return load_service_config(home_dir, env=env)


def ensure_instance_service_ready(
    home_dir: Path,
    *,
    cli_home: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
    enforce_acl: bool = True,
) -> ServiceConfig:
    """Allocate & persist independent free gateway/CDP ports on first run while preserving relative paths."""
    svc = load_service_config(home_dir, env=env)
    app_dir = resolve_app_base_dir(env)
    portable_root = app_dir or detect_portable_root_from_home(home_dir)
    is_portable = portable_root is not None

    need_alloc = (not svc.port_configured) or (not svc.cdp_port_configured)
    if not need_alloc:
        return svc

    iid = compute_instance_id(home_dir)
    eff_port = svc.port
    if not svc.port_configured:
        eff_port = allocate_free_port(
            f"{iid}:gateway",
            start=AUTO_GATEWAY_PORT_START,
            span=AUTO_GATEWAY_PORT_SPAN,
        )
    eff_cdp = svc.browser_cdp_port
    if not svc.cdp_port_configured:
        eff_cdp = allocate_free_port(
            f"{iid}:cdp",
            start=AUTO_CDP_PORT_START,
            span=AUTO_CDP_PORT_SPAN,
            exclude={eff_port},
        )

    raw_ws = svc.raw_workspace_root
    raw_prof = svc.raw_browser_expected_profile
    if is_portable:
        if raw_ws is None:
            raw_ws = "./workspace"
        if raw_prof is None:
            raw_prof = "./chrome-profile"
        default_workspace_dir(home_dir, env=env).mkdir(parents=True, exist_ok=True)
        default_chrome_profile_dir(home_dir, env=env).mkdir(parents=True, exist_ok=True)
    else:
        if raw_ws is None and not svc.exists:
            ws_def = default_workspace_dir(home_dir, env=env)
            ws_def.mkdir(parents=True, exist_ok=True)
            raw_ws = str(ws_def)
        if raw_prof is None and not svc.exists:
            prof_def = default_chrome_profile_dir(home_dir, env=env)
            prof_def.mkdir(parents=True, exist_ok=True)
            raw_prof = str(prof_def)

    updated = ServiceConfig(
        workspace_root=svc.workspace_root,
        port=eff_port,
        browser_cdp_port=eff_cdp,
        browser_expected_profile=svc.browser_expected_profile,
        searxng_url=svc.searxng_url,
        browser_allowed_domains=svc.browser_allowed_domains,
        web_fetch_allowed_domains=svc.web_fetch_allowed_domains,
        orca_cli_path=svc.orca_cli_path,
        orca_appdata=svc.orca_appdata,
        orca_worktree=svc.orca_worktree,
        orca_from_handle=svc.orca_from_handle,
        orca_dispatch_timeout_s=svc.orca_dispatch_timeout_s,
        port_configured=True,
        cdp_port_configured=True,
        raw_workspace_root=raw_ws,
        raw_browser_expected_profile=raw_prof,
    )
    saved = save_service_config(home_dir, updated, enforce_acl=enforce_acl, env=env)

    eff_cli_home = cli_home
    if eff_cli_home is None and portable_root is not None:
        eff_cli_home = portable_root / "data" / "page-cli"
    if eff_cli_home is not None:
        sync_portable_page_cli_config(
            eff_cli_home,
            cdp_port=saved.browser_cdp_port,
            gateway_port=saved.port,
            profile_rel="./chrome-profile" if is_portable else (saved.browser_expected_profile or "./chrome-profile"),
        )
    return saved


# ---------------------------------------------------------------------------
# entry.json (Spec 5.4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EntryConfig:
    mode: str = "local"  # local | tailscale | domain
    public_url: Optional[str] = None
    tailscale_https_port: int = 443
    tailscale_hostname: Optional[str] = None
    domain_tunnel_name: Optional[str] = None
    domain_hostname: Optional[str] = None
    last_probe_at: Optional[str] = None
    last_probe_ok: Optional[bool] = None
    last_probe_failed: tuple[str, ...] = ()
    updated_at: Optional[str] = None
    exists: bool = False
    path: Optional[str] = None

    def to_file_dict(self) -> dict[str, Any]:
        return {
            "schema": ENTRY_SCHEMA,
            "mode": self.mode,
            "public_url": self.public_url,
            "tailscale": {
                "https_port": int(self.tailscale_https_port),
                "hostname": self.tailscale_hostname,
            },
            "domain": {
                "tunnel_name": self.domain_tunnel_name,
                "hostname": self.domain_hostname,
            },
            "last_probe": {
                "at": self.last_probe_at,
                "ok": self.last_probe_ok,
                "failed": list(self.last_probe_failed),
            },
            "updated_at": self.updated_at or rfc3339_now(),
        }


def entry_config_path(home_dir: Path) -> Path:
    return Path(home_dir) / "entry.json"


def load_entry_config(home_dir: Path) -> EntryConfig:
    """Load `entry.json` strictly read-only. Missing defaults to local; corrupt raises EntryCorruptError."""
    p = entry_config_path(home_dir)
    if not p.exists():
        return EntryConfig(mode="local", exists=False, path=str(p))
    if p.is_dir():
        raise EntryCorruptError(f"{p} is a directory", reason="schema_invalid")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EntryCorruptError(f"entry.json parse error: {exc}", reason="schema_invalid") from exc
    if not isinstance(raw, dict):
        raise EntryCorruptError("entry.json root must be object", reason="schema_invalid")
    schema = raw.get("schema")
    if schema != ENTRY_SCHEMA:
        raise EntryCorruptError(f"entry.json unsupported schema {schema!r}", reason="schema_invalid")
    mode = raw.get("mode")
    if mode not in VALID_ENTRY_MODES:
        raise EntryCorruptError(f"entry.json invalid mode {mode!r}", reason="value_invalid")
    public_url = raw.get("public_url")
    if public_url is not None and not isinstance(public_url, str):
        raise EntryCorruptError("entry.json public_url must be string or null", reason="value_invalid")
    if mode == "local" and public_url is not None:
        raise EntryCorruptError("entry.json local mode must have public_url=null", reason="value_invalid")
    if mode in ("tailscale", "domain") and (not public_url or not public_url.startswith("https://")):
        raise EntryCorruptError(
            f"entry.json mode {mode!r} requires https:// public_url",
            reason="value_invalid",
        )
    ts = raw.get("tailscale") or {}
    dom = raw.get("domain") or {}
    lp = raw.get("last_probe") or {}
    if not isinstance(ts, dict) or not isinstance(dom, dict) or not isinstance(lp, dict):
        raise EntryCorruptError("entry.json sections must be objects", reason="schema_invalid")
    ts_port = ts.get("https_port", 443)
    if ts_port not in (443, 8443, 10000):
        raise EntryCorruptError(f"entry.json tailscale.https_port must be 443|8443|10000", reason="value_invalid")
    lp_failed = lp.get("failed") or []
    if not isinstance(lp_failed, list) or not all(isinstance(x, str) for x in lp_failed):
        raise EntryCorruptError("entry.json last_probe.failed must be list of strings", reason="value_invalid")

    return EntryConfig(
        mode=mode,
        public_url=public_url.rstrip("/") if isinstance(public_url, str) else None,
        tailscale_https_port=int(ts_port),
        tailscale_hostname=ts.get("hostname") if isinstance(ts.get("hostname"), str) else None,
        domain_tunnel_name=dom.get("tunnel_name") if isinstance(dom.get("tunnel_name"), str) else None,
        domain_hostname=dom.get("hostname") if isinstance(dom.get("hostname"), str) else None,
        last_probe_at=lp.get("at") if isinstance(lp.get("at"), str) else None,
        last_probe_ok=lp.get("ok") if isinstance(lp.get("ok"), bool) else None,
        last_probe_failed=tuple(lp_failed),
        updated_at=raw.get("updated_at") if isinstance(raw.get("updated_at"), str) else None,
        exists=True,
        path=str(p),
    )


def save_entry_config(
    home_dir: Path,
    cfg: EntryConfig,
    *,
    enforce_acl: bool = True,
) -> EntryConfig:
    p = entry_config_path(home_dir)
    payload = cfg.to_file_dict()
    payload["updated_at"] = rfc3339_now()
    atomic_write_json_owner_only(p, payload, enforce_acl=enforce_acl, keep_backup=True)
    return load_entry_config(home_dir)


def update_entry_last_probe(
    home_dir: Path,
    *,
    ok: bool,
    failed: list[str],
    enforce_acl: bool = True,
) -> Optional[EntryConfig]:
    """Update only last_probe fields on an existing valid entry.json (used by `start`)."""
    p = entry_config_path(home_dir)
    if not p.exists():
        return None
    cur = load_entry_config(home_dir)
    updated = EntryConfig(
        mode=cur.mode,
        public_url=cur.public_url,
        tailscale_https_port=cur.tailscale_https_port,
        tailscale_hostname=cur.tailscale_hostname,
        domain_tunnel_name=cur.domain_tunnel_name,
        domain_hostname=cur.domain_hostname,
        last_probe_at=rfc3339_now(),
        last_probe_ok=bool(ok),
        last_probe_failed=tuple(failed),
        updated_at=cur.updated_at,
        exists=True,
        path=cur.path,
    )
    atomic_write_json_owner_only(p, updated.to_file_dict(), enforce_acl=enforce_acl, keep_backup=False)
    return load_entry_config(home_dir)


# ---------------------------------------------------------------------------
# managed_pids.json (Spec 5.5)
# ---------------------------------------------------------------------------

def managed_pids_path(home_dir: Path) -> Path:
    return Path(home_dir) / "managed_pids.json"


def load_managed_pids(home_dir: Path) -> dict[str, Any]:
    p = managed_pids_path(home_dir)
    if not p.exists():
        return {"schema": MANAGED_PIDS_SCHEMA, "services": {}}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            services = raw.get("services")
            if isinstance(services, dict):
                return {"schema": MANAGED_PIDS_SCHEMA, "services": services}
    except (OSError, ValueError):
        pass
    return {"schema": MANAGED_PIDS_SCHEMA, "services": {}}


def record_managed_pid(
    home_dir: Path,
    service_name: str,
    *,
    pid: int,
    owner: str = "start",
    cmd_summary: str = "",
    extra: Optional[Mapping[str, Any]] = None,
    enforce_acl: bool = True,
) -> dict[str, Any]:
    data = load_managed_pids(home_dir)
    entry: dict[str, Any] = {
        "pid": int(pid),
        "started_at": rfc3339_now(),
        "owner": str(owner),
        "cmd_summary": str(cmd_summary)[:240],
    }
    if extra:
        entry.update(dict(extra))
    data["services"][str(service_name)] = entry
    atomic_write_json_owner_only(managed_pids_path(home_dir), data, enforce_acl=enforce_acl)
    return entry


def remove_managed_pid(
    home_dir: Path,
    service_name: str,
    *,
    enforce_acl: bool = True,
) -> None:
    data = load_managed_pids(home_dir)
    if str(service_name) in data["services"]:
        del data["services"][str(service_name)]
        atomic_write_json_owner_only(managed_pids_path(home_dir), data, enforce_acl=enforce_acl)
