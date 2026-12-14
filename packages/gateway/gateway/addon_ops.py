"""Addon CLI gateway operations: perms, pair --check, logs --export, setup, start/stop/status (Spec 4.6-4.10)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .audit import AuditLogger
from .config import (
    DEFAULT_PORT,
    GatewayConfig,
    STRICT_BIND_HOST,
    check_directory_writable,
    compute_instance_id,
    find_git_ancestor,
    resolve_app_base_dir,
)
from .oauth import GatewayOAuthService
from .persistence import (
    DEFAULT_BUILD_PERMS_MODE,
    EntryConfig,
    EntryCorruptError,
    PermissionsConfig,
    PermissionsCorruptError,
    ServiceConfig,
    ServiceConfigCorruptError,
    ServiceLock,
    ServiceLockBusyError,
    backup_corrupt_permissions,
    default_chrome_profile_dir,
    default_permissions,
    default_workspace_dir,
    detect_portable_root_from_home,
    ensure_instance_service_ready,
    is_pid_alive,
    load_entry_config,
    load_managed_pids,
    load_permissions,
    load_service_config,
    permissions_path,
    record_managed_pid,
    remove_managed_pid,
    rfc3339_now,
    save_entry_config,
    save_permissions,
    update_entry_last_probe,
    validate_permissions_tuple,
)
from .security import (
    AuthFailureLockout,
    SlidingWindowRateLimiter,
    apply_owner_only_acl,
    ensure_master_token,
    sanitize_log_record_for_display,
    scan_record_for_export_blockers,
)
from .storage import GatewayStorage
from .telemetry import TelemetryEmitter
from .tool_browser import BrowserDomainPolicy, BrowserPolicyError

EXIT_OK = 0
EXIT_UNKNOWN = 2
EXIT_ERROR = 3
EXIT_BUSY = 4
EXIT_USAGE = 64

TAILSCALE_MIN_VERSION = (1, 38, 3)
TAILSCALE_FUNNEL_DOC = "https://tailscale.com/kb/1223/funnel"
TAILSCALE_INSTALL_DOC = "https://tailscale.com/download"
CLOUDFLARED_DOC = "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/"

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _epoch_to_iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).astimezone().isoformat(timespec="seconds")


def _parse_iso_to_epoch(raw: Optional[str]) -> Optional[float]:
    if not raw or not isinstance(raw, str):
        return None
    try:
        s = raw.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _http_local_json(url: str, *, timeout: float = 2.0) -> tuple[bool, int, Any, Optional[str]]:
    req = urllib.request.Request(url, method="GET")
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return True, int(resp.status), json.loads(raw) if raw else {}, None
    except urllib.error.HTTPError as exc:
        return False, int(exc.code), None, str(exc)
    except Exception as exc:
        return False, 0, None, str(exc)


def _http_public_request(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 10.0,
) -> tuple[int, str, float, Optional[str]]:
    """Direct public HTTPS request (TLS verified, respects system proxy if needed)."""
    t0 = time.monotonic()
    req = urllib.request.Request(url, method=method)
    if method == "POST":
        req.add_header("Content-Type", "application/json")
        data = b"{}"
    else:
        data = None
    try:
        with urllib.request.urlopen(req, data=data, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return int(resp.status), body, round(time.monotonic() - t0, 3), None
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:500]
        except Exception:
            pass
        return int(exc.code), body, round(time.monotonic() - t0, 3), None
    except Exception as exc:
        return 0, "", round(time.monotonic() - t0, 3), f"{type(exc).__name__}: {exc}"


def _is_tcp_port_open(port: int, host: str = STRICT_BIND_HOST) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return s.connect_ex((host, int(port))) == 0
    finally:
        s.close()


def _terminate_pid(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        res = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            check=False,
        )
        return res.returncode == 0 or not is_pid_alive(pid)
    try:
        os.kill(pid, 15)
        time.sleep(0.3)
        return not is_pid_alive(pid)
    except OSError:
        return not is_pid_alive(pid)


def _run_cmd(
    cmd: Sequence[str],
    *,
    timeout: float = 15.0,
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return int(proc.returncode), proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"


def _default_gateway_executable() -> list[str]:
    """Return command prefix to launch `gemini-gateway serve` (exe-aware, no PATH dependency)."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        cand = exe_dir / "gemini-gateway.exe"
        if cand.is_file():
            return [str(cand)]
    return [sys.executable, "-m", "gateway"]


def _build_gateway_serve_cmd(
    home_dir: Path,
    svc: ServiceConfig,
    perms: PermissionsConfig,
    entry: EntryConfig,
    *,
    local_only: bool = False,
) -> list[str]:
    cmd = [
        *_default_gateway_executable(),
        "serve",
        "--home",
        str(home_dir),
        "--port",
        str(svc.port),
    ]
    if svc.workspace_root:
        cmd.extend(["--workspace", svc.workspace_root])
    if not local_only and entry.mode in ("tailscale", "domain") and entry.public_url:
        cmd.extend(["--public-url", entry.public_url])
    # Spec 5.6 #4 / S12: Do NOT pass CLI permission override flags from `start`/`setup`/`perms`;
    # child `serve` reads persisted `permissions.json` directly so `/v1/perms` reports `perms_source="persisted"`.
    if svc.browser_cdp_port:
        cmd.extend(["--browser-cdp-port", str(svc.browser_cdp_port)])
    if svc.browser_expected_profile:
        cmd.extend(["--browser-expected-profile", svc.browser_expected_profile])
    if svc.searxng_url:
        cmd.extend(["--searxng-url", svc.searxng_url])
    for d in svc.browser_allowed_domains:
        cmd.extend(["--browser-allow-domain", d])
    for d in svc.web_fetch_allowed_domains:
        cmd.extend(["--web-allow-domain", d])
    if svc.orca_cli_path:
        cmd.extend(["--orca-cli-path", svc.orca_cli_path])
    if svc.orca_appdata:
        cmd.extend(["--orca-appdata", svc.orca_appdata])
    if svc.orca_worktree:
        cmd.extend(["--orca-worktree", svc.orca_worktree])
    if svc.orca_from_handle:
        cmd.extend(["--orca-from-handle", svc.orca_from_handle])
    if svc.orca_dispatch_timeout_s:
        cmd.extend(["--orca-dispatch-timeout", str(svc.orca_dispatch_timeout_s)])
    return cmd


def _spawn_detached_process(
    cmd: Sequence[str],
    *,
    breakaway_from_job: bool = True,
) -> subprocess.Popen:
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE for headless gateway/tunnel child
        kwargs["startupinfo"] = si
        base_flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        breakaway = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0) if breakaway_from_job else 0
        if breakaway:
            try:
                return subprocess.Popen(list(cmd), creationflags=base_flags | breakaway, **kwargs)
            except PermissionError:
                pass
        kwargs["creationflags"] = base_flags
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(list(cmd), **kwargs)


def _fetch_live_gateway(port: int, *, timeout: float = 2.0) -> tuple[bool, Optional[dict], Optional[dict]]:
    ok_h, _, health, _ = _http_local_json(f"http://{STRICT_BIND_HOST}:{port}/health", timeout=timeout)
    if not ok_h or not isinstance(health, dict) or not health.get("ok"):
        return False, None, None
    ok_p, _, perms, _ = _http_local_json(f"http://{STRICT_BIND_HOST}:{port}/v1/perms", timeout=timeout)
    return True, health, perms if ok_p and isinstance(perms, dict) else None


def _restart_managed_gateway(
    home_dir: Path,
    svc: ServiceConfig,
    perms: PermissionsConfig,
    entry: EntryConfig,
    *,
    owner: str = "start",
    local_only: bool = False,
    enforce_acl: bool = True,
    timeout: float = 15.0,
    breakaway_from_job: bool = True,
    on_spawn_pid: Optional[Callable[[int], None]] = None,
    extra_managed: Optional[Mapping[str, Any]] = None,
) -> tuple[bool, Optional[str], Optional[int]]:
    """Restart ONLY a managed gateway (refuses to kill unmanaged process on port)."""
    managed = load_managed_pids(home_dir)["services"].get("gateway")
    live, _, _ = _fetch_live_gateway(svc.port, timeout=1.5)
    if live:
        if not managed or not isinstance(managed.get("pid"), int) or not is_pid_alive(managed["pid"]):
            return False, "gateway_unmanaged", None
        _terminate_pid(int(managed["pid"]))
        remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
        for _ in range(20):
            if not _is_tcp_port_open(svc.port):
                break
            time.sleep(0.15)
    elif _is_tcp_port_open(svc.port):
        return False, "port_in_use_unmanaged", None

    cmd = _build_gateway_serve_cmd(home_dir, svc, perms, entry, local_only=local_only)
    proc = _spawn_detached_process(cmd, breakaway_from_job=breakaway_from_job)
    if on_spawn_pid is not None:
        try:
            on_spawn_pid(int(proc.pid))
        except Exception:
            pass
    record_managed_pid(
        home_dir,
        "gateway",
        pid=proc.pid,
        owner=owner,
        cmd_summary=f"gemini-gateway serve --port {svc.port}",
        extra=extra_managed,
        enforce_acl=enforce_acl,
    )

    deadline = time.time() + timeout
    while time.time() < deadline:
        live2, health, _ = _fetch_live_gateway(svc.port, timeout=1.5)
        if live2 and health:
            return True, None, proc.pid
        if proc.poll() is not None:
            remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
            return False, f"gateway_exited_{proc.returncode}", None
        time.sleep(0.25)

    _terminate_pid(proc.pid)
    remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
    return False, "gateway_start_timeout", None


# ---------------------------------------------------------------------------
# Section 4.7: `gemini-gateway perms`
# ---------------------------------------------------------------------------

def _atomic_restore_bytes_owner_only(path: Path, raw: bytes, *, enforce_acl: bool = True) -> None:
    """Atomically restore raw file bytes (binary mode, byte-exact) with fsync, os.replace, and owner-only ACL."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.restore-{os.getpid()}-{time.time_ns()}.tmp")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(str(tmp), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        if enforce_acl:
            apply_owner_only_acl(tmp, is_dir=False)
        os.replace(tmp, path)
        if enforce_acl:
            apply_owner_only_acl(path, is_dir=False)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def run_gateway_perms(
    home_dir: Path,
    *,
    mode: Optional[str] = None,
    allow_exec: bool = False,
    allow_browser_write: bool = False,
    allow_dispatch: bool = False,
    restart: bool = False,
    yes: bool = False,
    repair: bool = False,
    is_tty: bool = False,
    prompt_fn: Optional[Callable[[str], str]] = None,
    err_fn: Optional[Callable[[str], None]] = None,
    enforce_acl: bool = True,
    fetch_live_fn: Callable[..., tuple[bool, Optional[dict], Optional[dict]]] = _fetch_live_gateway,
    restart_fn: Callable[..., tuple[bool, Optional[str], Optional[int]]] = _restart_managed_gateway,
) -> tuple[dict[str, Any], int]:
    """Execute `gemini-gateway perms` (readonly view or explicit mode update with persistence)."""
    p_path = str(permissions_path(home_dir))

    def _err(cls: str, reason: str, msg: str, exit_code: int = EXIT_ERROR) -> tuple[dict[str, Any], int]:
        return (
            {
                "schema": "gemini-gateway/perms/v1",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "requested": mode,
                "path": p_path,
                "error": msg,
            },
            exit_code,
        )

    # Read service port for live /v1/perms readback (only probe if port configured & instance identity matches)
    port = DEFAULT_PORT
    port_configured = True
    try:
        svc = load_service_config(home_dir)
        port = svc.port
        port_configured = svc.port_configured
    except ServiceConfigCorruptError:
        svc = ServiceConfig()

    live = False
    _health = None
    live_perms = None
    if port_configured:
        raw_live, raw_h, raw_p = fetch_live_fn(port, timeout=1.5)
        if raw_live:
            exp_iid = compute_instance_id(home_dir)
            exp_pp = os.path.normcase(str(permissions_path(home_dir).resolve()))
            pol_chk = (raw_p or {}).get("policy") if isinstance(raw_p, dict) else {}
            live_iid = (raw_h or {}).get("instance_id") if isinstance(raw_h, dict) else None
            if not live_iid and isinstance(pol_chk, dict):
                live_iid = pol_chk.get("instance_id")
            live_pp = pol_chk.get("perms_path") if isinstance(pol_chk, dict) else None
            id_mismatch = (
                (isinstance(live_iid, str) and live_iid.strip() and live_iid.strip() != exp_iid)
                or (
                    isinstance(live_pp, str)
                    and live_pp.strip()
                    and os.path.normcase(str(Path(live_pp).resolve())) != exp_pp
                )
            )
            if not id_mismatch:
                live, _health, live_perms = raw_live, raw_h, raw_p
    active_mode: Optional[str] = None
    if live and isinstance(live_perms, dict):
        pol = live_perms.get("policy")
        if isinstance(pol, dict):
            lm = pol.get("mode")
            active_mode = "readonly" if lm == "read_only" else (str(lm) if isinstance(lm, str) else None)

    # Read-only view when no target mode specified
    if mode is None:
        try:
            cur = load_permissions(home_dir)
        except PermissionsCorruptError as exc:
            return _err(exc.classification, exc.reason, str(exc), EXIT_ERROR)
        restart_req = bool(live and active_mode is not None and active_mode != cur.mode)
        return (
            {
                "schema": "gemini-gateway/perms/v1",
                "state": "ok",
                "requested": None,
                "effective_before": cur.mode,
                "effective_after": cur.mode,
                "allow_exec": cur.allow_exec,
                "allow_browser_write": cur.allow_browser_write,
                "allow_dispatch": cur.allow_dispatch,
                "persisted": cur.source == "persisted",
                "source": cur.source,
                "path": p_path,
                "restart_required": restart_req,
                "gateway_active": live,
                "active_mode": active_mode,
                "verified": True,
                "warnings": (["perms_schema_legacy"] if cur.legacy_schema else []),
                "error": None,
            },
            EXIT_OK,
        )

    req_mode = mode.strip().lower()
    if req_mode not in ("readonly", "standard", "advanced"):
        return _err("usage", "invalid_mode", f"Invalid permission mode: {mode!r}", EXIT_USAGE)

    if req_mode in ("readonly", "standard") and (allow_exec or allow_browser_write or allow_dispatch):
        return _err(
            "usage",
            "flags_require_advanced",
            f"Mode {req_mode!r} cannot be combined with --allow-exec/--allow-browser-write/--allow-dispatch; use 'advanced'.",
            EXIT_USAGE,
        )
    if req_mode == "advanced" and not (allow_exec or allow_browser_write or allow_dispatch):
        return _err(
            "usage",
            "advanced_requires_explicit_item",
            "Mode 'advanced' requires at least one of --allow-exec, --allow-browser-write, or --allow-dispatch.",
            EXIT_USAGE,
        )

    # Interactive per-item confirmation for advanced mode (Spec 4.7.1)
    required_items: list[tuple[str, str]] = []
    if allow_exec:
        required_items.append(("EXEC", "允许在工作区执行命令/测试，等价于将当前 OS 用户 shell 交给模型"))
    if allow_browser_write:
        required_items.append(("BROWSER-WRITE", "允许在白名单域名执行点击/填表/导航等浏览器写操作"))
    if allow_dispatch:
        required_items.append(("DISPATCH", "允许通过 Orca CLI 派发本地 worker 子任务"))

    risk_notices = [f"[高风险] {phrase}: {risk_desc}" for phrase, risk_desc in required_items]

    if required_items and not yes:
        if not is_tty or prompt_fn is None:
            return _err(
                "usage",
                "confirmation_required",
                "高级档改档需要交互确认（非 TTY 场景请核对风险后显式传 --yes）。",
                EXIT_USAGE,
            )
        for phrase, risk_desc in required_items:
            ans = (prompt_fn(f"[高风险] {risk_desc}\n请输入 {phrase} 确认开启：") or "").strip()
            if ans != phrase:
                return _err(
                    "usage",
                    "confirmation_mismatch",
                    f"确认短语不匹配（需要 {phrase!r}），已取消，未修改权限文件。",
                    EXIT_USAGE,
                )
    elif required_items and yes and err_fn is not None:
        # Spec 4.7.1 / S1: `--yes` only skips interactive input; still prints risk descriptions to stderr.
        for notice in risk_notices:
            err_fn(notice)

    lock = ServiceLock(home_dir, action="perms")
    try:
        lock.acquire()
    except ServiceLockBusyError as exc:
        return _err("busy", "service_lock_held", str(exc), EXIT_BUSY)

    try:
        prior_cfg: Optional[PermissionsConfig] = None
        prior_raw: Optional[bytes] = None
        p_file = permissions_path(home_dir)
        bak_file = p_file.with_name(p_file.name + ".bak")
        had_prior_bak = bak_file.exists()
        prior_bak_raw: Optional[bytes] = None
        if had_prior_bak:
            try:
                prior_bak_raw = bak_file.read_bytes()
            except OSError:
                prior_bak_raw = None
        if p_file.exists():
            try:
                prior_raw = p_file.read_bytes()
            except OSError:
                prior_raw = None

        def _rollback_perms_file() -> str:
            """M6: Atomically restore prior permissions.json or remove newly created file if none existed."""
            if prior_raw is not None:
                _atomic_restore_bytes_owner_only(p_file, prior_raw, enforce_acl=enforce_acl)
                if prior_bak_raw is not None:
                    _atomic_restore_bytes_owner_only(bak_file, prior_bak_raw, enforce_acl=enforce_acl)
                return "已恢复旧权限文件"
            try:
                p_file.unlink(missing_ok=True)
            except OSError:
                pass
            if not had_prior_bak:
                try:
                    bak_file.unlink(missing_ok=True)
                except OSError:
                    pass
            return "已删除新建权限文件"

        try:
            prior_cfg = load_permissions(home_dir)
        except PermissionsCorruptError as exc:
            if not repair:
                return _err(
                    exc.classification,
                    exc.reason,
                    f"权限文件损坏（{exc}）；拒绝静默覆盖。修复请用：gemini-gateway perms {req_mode} --repair",
                    EXIT_ERROR,
                )
            backup_corrupt_permissions(home_dir, enforce_acl=enforce_acl)
            prior_cfg = None

        saved = save_permissions(
            home_dir,
            mode=req_mode,
            allow_exec=allow_exec,
            allow_browser_write=allow_browser_write,
            allow_dispatch=allow_dispatch,
            updated_by="cli",
            enforce_acl=enforce_acl,
        )

        # Write audit event (no secrets)
        audit = AuditLogger(home_dir / "logs" / "audit.jsonl")
        audit.log(
            "perms.updated",
            ok=True,
            actor="cli",
            detail={
                "before": prior_cfg.mode if prior_cfg else "corrupt_repaired",
                "after": saved.mode,
                "allow_exec": saved.allow_exec,
                "allow_browser_write": saved.allow_browser_write,
                "allow_dispatch": saved.allow_dispatch,
                "repair": bool(repair),
                "restart_requested": bool(restart),
            },
        )

        warnings: list[str] = []
        if saved.allow_browser_write and not svc.browser_allowed_domains:
            warnings.append("browser allowlist empty: browser_act remains denied")

        restart_req = bool(live and active_mode != saved.mode)
        verified = True

        if restart:
            try:
                entry = load_entry_config(home_dir)
            except EntryCorruptError:
                entry = EntryConfig(mode="local")
            ok_r, r_err, _new_pid = restart_fn(
                home_dir,
                svc,
                saved,
                entry,
                owner="perms",
                enforce_acl=enforce_acl,
            )
            if not ok_r:
                # M6: Rollback permissions.json (restore prior atomically or delete newly created file)
                # and restart prior config if the old managed gateway was stopped.
                file_rb_note = _rollback_perms_file()
                if r_err in ("gateway_unmanaged", "port_in_use_unmanaged"):
                    return _err(
                        r_err,
                        r_err,
                        f"重启受管网关失败 ({r_err})，{file_rb_note}（未触碰未受管进程）。",
                        EXIT_ERROR,
                    )
                rollback_cfg = prior_cfg or default_permissions(home_dir)
                rb_ok, rb_err, _ = restart_fn(
                    home_dir,
                    svc,
                    rollback_cfg,
                    entry,
                    owner="perms_rollback",
                    enforce_acl=enforce_acl,
                )
                if not rb_ok:
                    return _err(
                        "gateway_down",
                        "rollback_restart_failed",
                        f"重启受管网关失败 ({r_err})，{file_rb_note}，但重启旧档网关亦失败 ({rb_err})，当前网关处于停止状态；请排查后运行 `gemini-gateway start`。",
                        EXIT_ERROR,
                    )
                return _err(
                    r_err or "restart_failed",
                    r_err or "restart_failed",
                    f"重启受管网关失败 ({r_err})，{file_rb_note}并已重启恢复旧档网关。",
                    EXIT_ERROR,
                )
            live2, _, lp2 = fetch_live_fn(port, timeout=2.0)
            new_active = None
            if live2 and isinstance(lp2, dict) and isinstance(lp2.get("policy"), dict):
                lm2 = lp2["policy"].get("mode")
                new_active = "readonly" if lm2 == "read_only" else str(lm2)
            if new_active != saved.mode:
                file_rb_note = _rollback_perms_file()
                rollback_cfg = prior_cfg or default_permissions(home_dir)
                rb_ok, rb_err, _ = restart_fn(
                    home_dir,
                    svc,
                    rollback_cfg,
                    entry,
                    owner="perms_rollback",
                    enforce_acl=enforce_acl,
                )
                if not rb_ok:
                    return _err(
                        "gateway_down",
                        "perms_mismatch_rollback_failed",
                        f"重启后 /v1/perms 回读不一致（期望 {saved.mode}，实际 {new_active}），{file_rb_note}，但恢复旧档重启失败 ({rb_err})，当前网关处于停止状态。",
                        EXIT_ERROR,
                    )
                return _err(
                    "perms_mismatch",
                    "perms_mismatch",
                    f"重启后 /v1/perms 回读不一致（期望 {saved.mode}，实际 {new_active}），{file_rb_note}并已重启恢复旧档网关。",
                    EXIT_ERROR,
                )
            live = live2
            active_mode = new_active
            restart_req = False

        return (
            {
                "schema": "gemini-gateway/perms/v1",
                "state": "ok",
                "requested": req_mode,
                "effective_before": prior_cfg.mode if prior_cfg else None,
                "effective_after": saved.mode,
                "allow_exec": saved.allow_exec,
                "allow_browser_write": saved.allow_browser_write,
                "allow_dispatch": saved.allow_dispatch,
                "persisted": True,
                "source": "persisted",
                "path": p_path,
                "restart_required": restart_req,
                "gateway_active": live,
                "active_mode": active_mode,
                "verified": verified,
                "warnings": warnings,
                "risk_notices": risk_notices,
                "error": None,
            },
            EXIT_OK,
        )
    finally:
        lock.release()


# ---------------------------------------------------------------------------
# Section 4.8: `gemini-gateway pair` & `pair --check`
# ---------------------------------------------------------------------------

def run_gateway_pair(
    cfg: GatewayConfig,
    *,
    force: bool = False,
) -> tuple[dict[str, Any], int]:
    """Mint a 120s single-use pairing code with Section 4.8.1 timing guard."""
    token, _ = ensure_master_token(cfg.master_token_path, enforce_acl=cfg.enforce_owner_only_acl)
    storage = GatewayStorage(cfg.db_path)
    try:
        pending = storage.count_pending_auth_requests()
        if pending <= 0 and not force:
            return (
                {
                    "schema": "gemini-gateway/pair/v1",
                    "state": "error",
                    "classification": "no_pending_auth_request",
                    "reason": "no_pending_auth_request",
                    "code": None,
                    "expires_in": None,
                    "expires_at": None,
                    "pending_auth_requests": 0,
                    "created_by": "cli",
                    "error": "当前无授权请求在途。请先在 Gemini 网页版进入自定义连接器授权页，再运行 `gemini-gateway pair`（或加 --force 强制生成，码 120 秒后失效可能白耗）。",
                },
                EXIT_ERROR,
            )

        audit = AuditLogger(cfg.audit_log_path)
        oauth = GatewayOAuthService(
            config=cfg,
            storage=storage,
            master_token=token,
            audit=audit,
            dcr_limiter=SlidingWindowRateLimiter(cfg.dcr_rate_limit_per_min),
            lockout=AuthFailureLockout(),
        )
        res = oauth.mint_pairing_code(created_by="cli")
        audit.log(
            "auth.pairing_created",
            ok=True,
            actor="cli",
            detail={
                "expires_in": res["expires_in"],
                "created_by": "cli",
                "pending_auth_requests": pending,
                "forced": bool(force and pending <= 0),
            },
        )
    finally:
        storage.close()

    return (
        {
            "schema": "gemini-gateway/pair/v1",
            "state": "ok",
            "code": res["code"],
            "expires_in": int(res["expires_in"]),
            "expires_at": _epoch_to_iso(res["expires_at"]),
            "pending_auth_requests": pending,
            "created_by": "cli",
            "error": None,
        },
        EXIT_OK,
    )


def _find_latest_audit_timestamp(
    audit_path: Path,
    *,
    event_name: str,
    tool_name: Optional[str] = None,
    require_ok: bool = True,
    since_epoch: float = 0.0,
    raise_on_unreadable: bool = False,
) -> Optional[float]:
    if not audit_path.exists():
        return None
    if audit_path.is_dir():
        if raise_on_unreadable:
            raise IsADirectoryError(f"audit log path is a directory: {audit_path}")
        return None
    best: Optional[float] = None
    try:
        for raw in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw.strip() or event_name not in raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(rec, dict) or rec.get("event") != event_name:
                continue
            if require_ok and rec.get("ok") is not True:
                continue
            if tool_name is not None:
                det = rec.get("detail")
                if not isinstance(det, dict) or det.get("tool") != tool_name:
                    continue
            ep = _parse_iso_to_epoch(rec.get("ts"))
            if ep is not None and ep >= since_epoch:
                if best is None or ep > best:
                    best = ep
    except OSError:
        if raise_on_unreadable:
            raise
        return None
    return best


def run_gateway_pair_check(
    cfg: GatewayConfig,
    *,
    timeout: float = 120.0,
    interval: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    fetch_live_fn: Callable[..., tuple[bool, Optional[dict], Optional[dict]]] = _fetch_live_gateway,
) -> tuple[dict[str, Any], int]:
    """Verify pairing via real token exchange DB record + real gateway_ping tool.receipt (Spec 4.8.2)."""
    # Spec 4.8.2 #4 / S2: Gateway not running / DB unreadable / audit unreadable -> exit 3 (NOT 2/UNKNOWN)
    check_port = cfg.port
    try:
        svc = load_service_config(cfg.home_dir)
        check_port = svc.port
    except ServiceConfigCorruptError:
        pass
    live, _health, _lp = fetch_live_fn(check_port, timeout=1.5)
    if not live:
        return (
            {
                "schema": "gemini-gateway/pair-check/v1",
                "state": "error",
                "classification": "gateway_unavailable",
                "reason": "gateway_not_running",
                "error": f"本机网关未在 127.0.0.1:{check_port} 运行，无法校验配对状态（请先启动网关）。",
            },
            EXIT_ERROR,
        )

    if not cfg.db_path.is_file():
        return (
            {
                "schema": "gemini-gateway/pair-check/v1",
                "state": "error",
                "classification": "gateway_unavailable",
                "reason": "db_missing",
                "error": f"网关数据库不存在：{cfg.db_path}（请先初始化并启动网关）。",
            },
            EXIT_ERROR,
        )

    if cfg.audit_log_path.exists():
        if cfg.audit_log_path.is_dir():
            return (
                {
                    "schema": "gemini-gateway/pair-check/v1",
                    "state": "error",
                    "classification": "gateway_unavailable",
                    "reason": "audit_unreadable",
                    "error": f"无法读取审计日志（路径是目录）：{cfg.audit_log_path}",
                },
                EXIT_ERROR,
            )
        try:
            with open(cfg.audit_log_path, "rb"):
                pass
        except OSError as exc:
            return (
                {
                    "schema": "gemini-gateway/pair-check/v1",
                    "state": "error",
                    "classification": "gateway_unavailable",
                    "reason": "audit_unreadable",
                    "error": f"无法读取审计日志 {cfg.audit_log_path} ({exc})。",
                },
                EXIT_ERROR,
            )

    t0 = monotonic_fn()
    deadline = t0 + max(0.0, float(timeout))
    eff_interval = max(0.2, float(interval))

    pairing_created_ep: Optional[float] = None
    token_issued_ep: Optional[float] = None
    ping_receipt_ep: Optional[float] = None
    pending_count = 0

    while True:
        try:
            storage = GatewayStorage(cfg.db_path)
            try:
                pending_count = storage.count_pending_auth_requests()
                db_pair_ts = storage.latest_pairing_code_created_at()
                audit_pair_ts = _find_latest_audit_timestamp(
                    cfg.audit_log_path,
                    event_name="auth.pairing_created",
                    raise_on_unreadable=True,
                )
                cands = [x for x in (db_pair_ts, audit_pair_ts) if x is not None]
                pairing_created_ep = max(cands) if cands else None
                since_ts = pairing_created_ep or 0.0
                token_issued_ep = storage.latest_active_token_created_at(since_ts=since_ts)
            finally:
                storage.close()
        except OSError as exc:
            return (
                {
                    "schema": "gemini-gateway/pair-check/v1",
                    "state": "error",
                    "classification": "gateway_unavailable",
                    "reason": "audit_unreadable",
                    "error": f"无法读取审计日志 ({exc})。",
                },
                EXIT_ERROR,
            )
        except Exception as exc:
            return (
                {
                    "schema": "gemini-gateway/pair-check/v1",
                    "state": "error",
                    "classification": "gateway_unavailable",
                    "reason": "db_unreadable",
                    "error": f"无法读取网关数据库 ({exc})。",
                },
                EXIT_ERROR,
            )

        if token_issued_ep is not None:
            # Allow tiny clock skew (-1s) between SQLite time.time() and RFC3339 audit timestamp
            try:
                ping_receipt_ep = _find_latest_audit_timestamp(
                    cfg.audit_log_path,
                    event_name="tool.receipt",
                    tool_name="gateway_ping",
                    require_ok=True,
                    since_epoch=token_issued_ep - 1.0,
                    raise_on_unreadable=True,
                )
            except OSError as exc:
                return (
                    {
                        "schema": "gemini-gateway/pair-check/v1",
                        "state": "error",
                        "classification": "gateway_unavailable",
                        "reason": "audit_unreadable",
                        "error": f"无法读取审计日志 ({exc})。",
                    },
                    EXIT_ERROR,
                )
            if ping_receipt_ep is not None:
                return (
                    {
                        "schema": "gemini-gateway/pair-check/v1",
                        "state": "ok",
                        "pairing_created_at": _epoch_to_iso(pairing_created_ep),
                        "token_issued_at": _epoch_to_iso(token_issued_ep),
                        "gateway_ping_receipt_at": _epoch_to_iso(ping_receipt_ep),
                        "pending_auth_requests": pending_count,
                        "waited_seconds": round(monotonic_fn() - t0, 2),
                        "error": None,
                    },
                    EXIT_OK,
                )

        if monotonic_fn() >= deadline:
            reason = "waiting_ping" if token_issued_ep is not None else "waiting_token"
            hint = (
                "已检测到 token 交换，但尚未收到 gateway_ping 完成凭证；请在 Gemini 网页版发送调用 gateway_ping 的最小问句。"
                if reason == "waiting_ping"
                else "尚未检测到 token 交换记录；请检查 Gemini 网页版授权页与连接器配置。"
            )
            return (
                {
                    "schema": "gemini-gateway/pair-check/v1",
                    "state": "unknown",
                    "classification": "pair_check_timeout",
                    "reason": reason,
                    "pairing_created_at": _epoch_to_iso(pairing_created_ep),
                    "token_issued_at": _epoch_to_iso(token_issued_ep),
                    "gateway_ping_receipt_at": None,
                    "pending_auth_requests": pending_count,
                    "waited_seconds": round(monotonic_fn() - t0, 2),
                    "error": hint,
                },
                EXIT_UNKNOWN,
            )

        sleep_fn(min(eff_interval, max(0.05, deadline - monotonic_fn())))


# ---------------------------------------------------------------------------
# Section 4.6: `gemini-gateway logs [--audit|--telemetry] [--export PATH]`
# ---------------------------------------------------------------------------

def run_gateway_logs(
    cfg: GatewayConfig,
    *,
    use_telemetry: bool = False,
    tail: int = 50,
    tool: Optional[str] = None,
    failed: bool = False,
    export_path: Optional[Path] = None,
    force: bool = False,
) -> tuple[dict[str, Any], int]:
    """Read-only redacted gateway logs tail, filter, and guarded export (Spec 4.6)."""
    src_path = cfg.telemetry_events_path if use_telemetry else cfg.audit_log_path
    src_name = "telemetry_events" if use_telemetry else "gateway_audit"

    def _err(cls: str, reason: str, msg: str, exit_code: int = EXIT_ERROR, blocked: Optional[list] = None) -> tuple[dict[str, Any], int]:
        return (
            {
                "schema": "gemini-gateway/logs/v1",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "source": [src_name],
                "lines": [],
                "skipped": 0,
                "redactions": 0,
                "truncated": False,
                "export": {"path": None, "bytes": None, "sha256": None, "blocked_lines": blocked or []},
                "error": msg,
            },
            exit_code,
        )

    if export_path is not None:
        exp = Path(export_path)
        if exp.exists() and not force:
            return _err(
                "usage",
                "export_exists",
                f"导出文件已存在：{exp}（如需覆盖请显式加 --force）。",
                EXIT_USAGE,
            )

    raw_records: list[tuple[int, dict[str, Any]]] = []
    skipped = 0
    if src_path.exists():
        try:
            text_lines = src_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return _err("internal", "log_unreadable", f"无法读取日志文件 {src_path}: {exc}", EXIT_ERROR)
        for lineno, raw in enumerate(text_lines, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except ValueError:
                skipped += 1
                continue
            if not isinstance(obj, dict):
                skipped += 1
                continue
            raw_records.append((lineno, obj))

    # Filter
    tool_needle = (tool or "").strip().lower()
    filtered: list[tuple[int, dict[str, Any]]] = []
    for lineno, rec in raw_records:
        ok_val = rec.get("ok")
        if ok_val is None:
            ok_val = rec.get("phase") != "failed"
        if failed and ok_val is True:
            continue
        if tool_needle:
            det = rec.get("detail") if isinstance(rec.get("detail"), dict) else {}
            tname = str(det.get("tool") or rec.get("tool_hint") or "").lower()
            ev = str(rec.get("event") or "").lower()
            if tname != tool_needle and tool_needle not in ev:
                continue
        filtered.append((lineno, rec))

    # Reverse chronological
    filtered.reverse()
    truncated = len(filtered) > tail
    sliced = filtered[:tail]

    # Guarded export BEFORE writing anything (Spec 4.6)
    export_meta: dict[str, Any] = {"path": None, "bytes": None, "sha256": None, "blocked_lines": []}
    if export_path is not None:
        blocked_lines: list[dict[str, Any]] = []
        for lineno, rec in sliced:
            blockers = scan_record_for_export_blockers(rec)
            if blockers:
                blocked_lines.append({"line": lineno, "categories": blockers})
        if blocked_lines:
            return _err(
                "export_blocked",
                "sensitive_content_detected",
                f"导出前脱敏扫描拦截：{len(blocked_lines)} 行包含不可导出敏感项，未写入文件。",
                EXIT_ERROR,
                blocked=blocked_lines,
            )
        exp = Path(export_path)
        exp.parent.mkdir(parents=True, exist_ok=True)
        out_lines = []
        exp_redactions = [0]
        for _lineno, rec in sliced:
            clean = sanitize_log_record_for_display(rec, counter=exp_redactions)
            out_lines.append(json.dumps(clean, ensure_ascii=False, separators=(",", ":")))
        out_bytes = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode("utf-8")
        exp.write_bytes(out_bytes)
        if cfg.enforce_owner_only_acl:
            apply_owner_only_acl(exp, is_dir=False)
        export_meta = {
            "path": str(exp.resolve()),
            "bytes": len(out_bytes),
            "sha256": hashlib.sha256(out_bytes).hexdigest(),
            "blocked_lines": [],
        }

    redactions = [0]
    display_lines = [sanitize_log_record_for_display(rec, counter=redactions) for _ln, rec in sliced]
    return (
        {
            "schema": "gemini-gateway/logs/v1",
            "state": "ok",
            "source": [src_name],
            "lines": display_lines,
            "skipped": skipped,
            "redactions": redactions[0],
            "truncated": truncated,
            "export": export_meta,
            "error": None,
        },
        EXIT_OK,
    )


# ---------------------------------------------------------------------------
# Section 4.9.4: Public Four Probes
# ---------------------------------------------------------------------------

def run_four_probes(
    public_url: str,
    *,
    http_fn: Callable[..., tuple[int, str, float, Optional[str]]] = _http_public_request,
    max_attempts: int = 3,
    retry_delay_s: float = 2.0,
    total_timeout_s: float = 60.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[bool, list[dict[str, Any]], list[str]]:
    """Run Spec 4.9.4 four public probes against public_url. Never skips TLS verification."""
    base = public_url.strip().rstrip("/")
    t_start = time.monotonic()
    probe_results: list[dict[str, Any]] = []
    failed_names: list[str] = []

    def _run_with_retries(name: str, check_fn: Callable[[], tuple[bool, int, float, str]]) -> None:
        last_status = 0
        last_elapsed = 0.0
        last_detail = ""
        for attempt in range(1, max_attempts + 1):
            if time.monotonic() - t_start > total_timeout_s:
                last_detail = "probe total timeout exceeded"
                break
            ok, status, elapsed, detail = check_fn()
            last_status, last_elapsed, last_detail = status, elapsed, detail
            if ok:
                probe_results.append({"probe": name, "ok": True, "status": status, "elapsed_s": elapsed, "attempts": attempt, "detail": detail})
                return
            if attempt < max_attempts:
                sleep_fn(retry_delay_s)
        failed_names.append(name)
        probe_results.append({"probe": name, "ok": False, "status": last_status, "elapsed_s": last_elapsed, "attempts": max_attempts, "detail": last_detail})

    # Probe 1: GET {PUBLIC}/health -> 200 and EXACTLY {"ok": true}
    def _p1() -> tuple[bool, int, float, str]:
        st, body, el, err = http_fn(f"{base}/health", method="GET")
        if err or st != 200:
            return False, st, el, err or f"HTTP {st}"
        try:
            obj = json.loads(body)
        except ValueError:
            return False, st, el, "non-JSON health body"
        if obj == {"ok": True}:
            return True, st, el, "ok"
        return False, st, el, f"health leaked extra keys: {sorted(obj.keys()) if isinstance(obj, dict) else type(obj).__name__}"

    # Probe 2: OAuth metadata issuer == PUBLIC & resource == PUBLIC/mcp
    def _p2() -> tuple[bool, int, float, str]:
        st1, b1, el1, e1 = http_fn(f"{base}/.well-known/oauth-authorization-server", method="GET")
        if e1 or st1 != 200:
            return False, st1, el1, e1 or f"as metadata HTTP {st1}"
        st2, b2, el2, e2 = http_fn(f"{base}/.well-known/oauth-protected-resource/mcp", method="GET")
        if e2 or st2 != 200:
            return False, st2, el1 + el2, e2 or f"pr metadata HTTP {st2}"
        try:
            d1 = json.loads(b1)
            d2 = json.loads(b2)
        except ValueError:
            return False, st2, el1 + el2, "invalid oauth metadata JSON"
        issuer = str(d1.get("issuer") or "").rstrip("/")
        resource = str(d2.get("resource") or "").rstrip("/")
        if issuer != base or resource != f"{base}/mcp":
            return False, st2, el1 + el2, f"issuer/resource mismatch (issuer={issuer!r}, resource={resource!r})"
        return True, 200, round(el1 + el2, 3), "ok"

    # Probe 3: Unauthenticated POST {PUBLIC}/mcp -> 401
    def _p3() -> tuple[bool, int, float, str]:
        st, _body, el, err = http_fn(f"{base}/mcp", method="POST")
        if err:
            return False, st, el, err
        if st == 401:
            return True, st, el, "401 unauthorized as required"
        return False, st, el, f"expected 401, got HTTP {st}"

    # Probe 4: Control plane paths ALL 404
    def _p4() -> tuple[bool, int, float, str]:
        tot_el = 0.0
        for cp in ("/ui/console", "/v1/status", "/v1/catalog", "/local/pair"):
            st, _body, el, err = http_fn(f"{base}{cp}", method="GET")
            tot_el += el
            if err:
                return False, st, round(tot_el, 3), f"{cp}: {err}"
            if st != 404:
                return False, st, round(tot_el, 3), f"{cp} returned HTTP {st} (expected 404)"
        return True, 404, round(tot_el, 3), "all 4 control-plane paths returned 404"

    _run_with_retries("health", _p1)
    _run_with_retries("oauth", _p2)
    _run_with_retries("mcp_401", _p3)
    _run_with_retries("control_plane", _p4)
    return len(failed_names) == 0, probe_results, failed_names


# ---------------------------------------------------------------------------
# Section 4.9: Tailscale & Entry Setup with Rollback
# ---------------------------------------------------------------------------

def _parse_version_tuple(raw: str) -> Optional[tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _proxy_matches_port(proxy: str, target_port: int) -> bool:
    """Return True iff proxy string targets loopback/localhost on the exact target_port."""
    if not proxy:
        return False
    return bool(re.search(rf"(?:127\.0\.0\.1|localhost|\[::1\]):{int(target_port)}(?:/|$)", str(proxy).strip()))


def parse_tailscale_funnel_url(funnel_json: Mapping[str, Any], *, https_port: int = 443, target_port: int = DEFAULT_PORT) -> Optional[str]:
    """Read back actual https://<host>.ts.net[:port] from `tailscale funnel status --json` (NEVER fabricates URL)."""
    web = funnel_json.get("Web")
    allow = funnel_json.get("AllowFunnel") or {}
    if not isinstance(web, Mapping):
        return None
    for host_port, cfg in web.items():
        if not isinstance(cfg, Mapping):
            continue
        if not allow.get(host_port):
            continue
        handlers = cfg.get("Handlers") or {}
        if not isinstance(handlers, Mapping):
            continue
        root = handlers.get("/") or {}
        proxy = str(root.get("Proxy") or "")
        if not _proxy_matches_port(proxy, target_port):
            continue
        host, _, port_str = str(host_port).rpartition(":")
        if not host:
            host = str(host_port)
            port_str = str(https_port)
        if str(https_port) != port_str:
            continue
        return f"https://{host}" if int(https_port) == 443 else f"https://{host}:{https_port}"
    return None


def _check_tailscale_port_conflict(funnel_json: Mapping[str, Any], *, https_port: int, target_port: int) -> Optional[str]:
    """Return conflicting proxy target if https_port is already bound to another local port."""
    web = funnel_json.get("Web")
    if not isinstance(web, Mapping):
        return None
    for host_port, cfg in web.items():
        if not str(host_port).endswith(f":{https_port}"):
            continue
        handlers = (cfg or {}).get("Handlers") if isinstance(cfg, Mapping) else {}
        if not isinstance(handlers, Mapping):
            continue
        for _path, h in handlers.items():
            proxy = str((h or {}).get("Proxy") or "") if isinstance(h, Mapping) else ""
            if proxy and not _proxy_matches_port(proxy, target_port):
                return proxy
    return None


def _inspect_tailscale_funnel_ownership(
    cmd_fn: Callable[..., tuple[int, str, str]],
    *,
    https_port: int,
    target_port: int,
) -> tuple[str, Optional[str], str]:
    """Read-only check whether Tailscale Funnel on `https_port` belongs to `127.0.0.1:<target_port>`.

    Returns (status, info, detail):
    - "owned": active Funnel on `https_port` points to `target_port` (info = public URL)
    - "other_owner": `https_port` is mapped to a different proxy target (info = conflicting proxy)
    - "inactive": no active mapping on `https_port`
    - "error": `tailscale funnel status --json` failed or unreadable
    """
    rc, out, err = cmd_fn(["tailscale", "funnel", "status", "--json"], timeout=10.0)
    if rc != 0:
        return "error", None, err.strip() or out.strip() or f"exit {rc}"
    raw = (out or "").strip()
    if not raw:
        return "inactive", None, f"port {https_port} inactive"
    try:
        data = json.loads(raw)
    except ValueError as exc:
        return "error", None, f"invalid funnel status JSON: {exc}"
    if not isinstance(data, Mapping):
        return "inactive", None, f"port {https_port} inactive"

    owned_url = parse_tailscale_funnel_url(data, https_port=https_port, target_port=target_port)
    if owned_url:
        return "owned", owned_url, f"https={https_port} -> 127.0.0.1:{target_port} ({owned_url})"
    conflict = _check_tailscale_port_conflict(data, https_port=https_port, target_port=target_port)
    if conflict:
        return "other_owner", conflict, f"port {https_port} is mapped to {conflict} (not 127.0.0.1:{target_port})"
    return "inactive", None, f"port {https_port} has no active funnel mapping"


def _disable_owned_tailscale_funnel(
    cmd_fn: Callable[..., tuple[int, str, str]],
    *,
    https_port: int,
    target_port: int,
) -> tuple[bool, str, str]:
    """Safely disable Tailscale Funnel ONLY if ownership check confirms it points to `127.0.0.1:<target_port>` (M2/M3)."""
    st, _info, detail = _inspect_tailscale_funnel_ownership(cmd_fn, https_port=https_port, target_port=target_port)
    if st == "other_owner":
        return True, "skipped_unmanaged", f"skipped_unmanaged: {detail}"
    if st == "inactive":
        return True, "already_inactive", detail
    if st == "error":
        return False, "funnel_status_failed", detail
    rc_off, out_off, err_off = cmd_fn(["tailscale", "funnel", f"--https={https_port}", "off"], timeout=15.0)
    if rc_off != 0:
        return False, "funnel_off_failed", err_off.strip() or out_off.strip() or f"exit {rc_off}"
    return True, "funnel_off", f"port={https_port}"


def _spawn_managed_cloudflared_tunnel(
    home_dir: Path,
    svc: ServiceConfig,
    tunnel_name: str,
    *,
    owner: str = "setup",
    enforce_acl: bool = True,
    spawn_fn: Callable[[Sequence[str]], subprocess.Popen] = _spawn_detached_process,
    wait_s: float = 1.0,
) -> tuple[bool, Optional[int], str]:
    """Launch managed `cloudflared tunnel run --url http://127.0.0.1:<port> <tunnel>` and record PID (M4)."""
    cmd = [
        "cloudflared",
        "tunnel",
        "run",
        "--url",
        f"http://{STRICT_BIND_HOST}:{svc.port}",
        tunnel_name,
    ]
    try:
        proc = spawn_fn(cmd)
    except FileNotFoundError:
        return False, None, "cloudflared executable not found"
    except OSError as exc:
        return False, None, f"failed to launch cloudflared: {exc}"

    deadline = time.time() + max(0.0, float(wait_s))
    while time.time() < deadline:
        rc = proc.poll()
        if rc is not None:
            return False, None, f"cloudflared tunnel exited early with code {rc}"
        time.sleep(0.1)
    rc = proc.poll()
    if rc is not None:
        return False, None, f"cloudflared tunnel exited early with code {rc}"

    record_managed_pid(
        home_dir,
        "tunnel",
        pid=proc.pid,
        owner=owner,
        cmd_summary=f"cloudflared tunnel run --url http://127.0.0.1:{svc.port} {tunnel_name}",
        enforce_acl=enforce_acl,
    )
    return True, int(proc.pid), f"pid={proc.pid} tunnel={tunnel_name}"


def query_actual_entry_active(
    home_dir: Path,
    entry: EntryConfig,
    svc: ServiceConfig,
    *,
    cmd_fn: Callable[..., tuple[int, str, str]] = _run_cmd,
) -> tuple[Optional[bool], str]:
    """Strictly read-only query of whether the configured public entry is actually active (S5).

    Returns (active_or_none, detail): True=confirmed active, False=confirmed inactive, None=unknown.
    """
    if entry.mode == "local":
        return False, "local"
    if entry.mode == "tailscale":
        st, _info, detail = _inspect_tailscale_funnel_ownership(
            cmd_fn,
            https_port=entry.tailscale_https_port,
            target_port=svc.port,
        )
        if st == "owned":
            return True, detail
        if st in ("inactive", "other_owner"):
            return False, detail
        return None, f"unknown: {detail}"
    if entry.mode == "domain":
        managed = load_managed_pids(home_dir)["services"].get("tunnel")
        if managed and isinstance(managed.get("pid"), int) and is_pid_alive(managed["pid"]):
            return True, f"managed cloudflared pid={managed['pid']} alive"
        rc_v, _out_v, err_v = cmd_fn(["cloudflared", "--version"], timeout=5.0)
        if rc_v != 0:
            return None, f"unknown: cloudflared unavailable ({err_v.strip() or f'exit {rc_v}'})"
        return False, "managed cloudflared tunnel not running"
    return None, f"unknown mode {entry.mode!r}"


def _detect_custom_derp(derp_json: Optional[Mapping[str, Any]], health_lines: Sequence[str]) -> bool:
    if isinstance(derp_json, Mapping):
        if derp_json.get("OmitDefaultRegions") is True:
            return True
        regions = derp_json.get("Regions")
        if isinstance(regions, Mapping) and regions:
            region_ids = []
            for k, v in regions.items():
                rid = v.get("RegionID") if isinstance(v, Mapping) else None
                if isinstance(rid, int):
                    region_ids.append(rid)
                elif str(k).isdigit():
                    region_ids.append(int(str(k)))
            # Tailscale official DERP regions have IDs < 900; custom regions use >= 900.
            if region_ids and all(rid >= 900 for rid in region_ids):
                return True
    for line in health_lines:
        if "derp" in str(line).lower():
            return True
    return False


def run_gateway_setup(
    home_dir: Path,
    mode: str,
    *,
    https_port: int = 443,
    hostname: Optional[str] = None,
    tunnel_name: Optional[str] = None,
    force: bool = False,
    enforce_acl: bool = True,
    cmd_fn: Callable[..., tuple[int, str, str]] = _run_cmd,
    http_probe_fn: Callable[..., tuple[int, str, float, Optional[str]]] = _http_public_request,
    fetch_live_fn: Callable[..., tuple[bool, Optional[dict], Optional[dict]]] = _fetch_live_gateway,
    restart_fn: Callable[..., tuple[bool, Optional[str], Optional[int]]] = _restart_managed_gateway,
    spawn_tunnel_fn: Callable[..., tuple[bool, Optional[int], str]] = _spawn_managed_cloudflared_tunnel,
    terminate_fn: Callable[[int], bool] = _terminate_pid,
    probe_retry_delay_s: float = 2.0,
) -> tuple[dict[str, Any], int]:
    """Execute `gemini-gateway setup <tailscale|domain|local>` with 4 probes & automatic rollback (Spec 4.9)."""
    steps: list[dict[str, Any]] = []
    req_mode = mode.strip().lower()
    if req_mode not in ("tailscale", "domain", "local"):
        return (
            {
                "schema": "gemini-gateway/setup/v1",
                "state": "error",
                "classification": "usage",
                "reason": "invalid_mode",
                "steps": steps,
                "error": f"Unsupported setup mode: {mode!r}",
            },
            EXIT_USAGE,
        )
    if https_port not in (443, 8443, 10000):
        return (
            {
                "schema": "gemini-gateway/setup/v1",
                "state": "error",
                "classification": "usage",
                "reason": "invalid_https_port",
                "steps": steps,
                "error": "--https-port must be 443, 8443, or 10000",
            },
            EXIT_USAGE,
        )

    lock = ServiceLock(home_dir, action=f"setup:{req_mode}")
    try:
        lock.acquire()
    except ServiceLockBusyError as exc:
        return (
            {
                "schema": "gemini-gateway/setup/v1",
                "state": "error",
                "classification": "busy",
                "reason": "service_lock_held",
                "steps": steps,
                "error": str(exc),
            },
            EXIT_BUSY,
        )

    def _fail(cls: str, reason: str, msg: str, *, doc_url: Optional[str] = None) -> tuple[dict[str, Any], int]:
        steps.append({"step": reason, "ok": False, "detail": msg, "doc_url": doc_url})
        audit = AuditLogger(home_dir / "logs" / "audit.jsonl")
        audit.log("entry.setup_failed", ok=False, actor="cli", detail={"mode": req_mode, "classification": cls, "reason": reason})
        return (
            {
                "schema": "gemini-gateway/setup/v1",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "mode": req_mode,
                "steps": steps,
                "doc_url": doc_url,
                "error": msg,
            },
            EXIT_ERROR,
        )

    try:
        try:
            perms = load_permissions(home_dir)
        except PermissionsCorruptError as exc:
            return _fail(exc.classification, exc.reason, str(exc))
        try:
            svc = load_service_config(home_dir)
        except ServiceConfigCorruptError as exc:
            return _fail(exc.classification, exc.reason, str(exc))

        try:
            old_entry = load_entry_config(home_dir)
        except EntryCorruptError:
            if req_mode != "local":
                return _fail("entry_config_corrupt", "schema_invalid", "entry.json 损坏；请先执行 `gemini-gateway setup local` 或手工修复。")
            old_entry = EntryConfig(mode="local")

        # Check unmanaged running gateway BEFORE changing any public entry
        live, _, _ = fetch_live_fn(svc.port, timeout=1.5)
        managed_gw = load_managed_pids(home_dir)["services"].get("gateway")
        if live and (not managed_gw or not isinstance(managed_gw.get("pid"), int) or not is_pid_alive(managed_gw["pid"])):
            return _fail(
                "gateway_unmanaged",
                "gateway_unmanaged",
                f"端口 {svc.port} 上的网关不是本工具启动，拒绝强制重启。请先手动停止该网关后重试。",
            )

        # ---- setup local (M2: verify ownership & capture rc; never fake ok) ----
        if req_mode == "local":
            if old_entry.mode == "tailscale":
                ok_off, act_off, det_off = _disable_owned_tailscale_funnel(
                    cmd_fn,
                    https_port=old_entry.tailscale_https_port,
                    target_port=svc.port,
                )
                if not ok_off:
                    return _fail(
                        "tailscale_funnel_disable_failed",
                        act_off,
                        f"关闭 Tailscale Funnel (端口 {old_entry.tailscale_https_port}) 失败：{det_off}；未修改 entry.json。",
                        doc_url=TAILSCALE_FUNNEL_DOC,
                    )
                steps.append({"step": "disable_tailscale_funnel", "ok": True, "action": act_off, "detail": det_off})
            elif old_entry.mode == "domain":
                t_rec = load_managed_pids(home_dir)["services"].get("tunnel")
                if t_rec and isinstance(t_rec.get("pid"), int) and is_pid_alive(t_rec["pid"]):
                    ok_k = terminate_fn(int(t_rec["pid"]))
                    if not ok_k:
                        return _fail(
                            "tunnel_stop_failed",
                            "tunnel_stop_failed",
                            f"停止受管 cloudflared 隧道进程 (pid={t_rec['pid']}) 失败；未修改 entry.json。",
                            doc_url=CLOUDFLARED_DOC,
                        )
                    remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
                    steps.append({"step": "stop_managed_tunnel", "ok": True, "detail": f"pid={t_rec['pid']}"})
                else:
                    if t_rec:
                        remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
                    steps.append({"step": "stop_managed_tunnel", "ok": True, "action": "skipped_unmanaged", "detail": "skipped_unmanaged"})

            new_entry = save_entry_config(home_dir, EntryConfig(mode="local", public_url=None), enforce_acl=enforce_acl)
            steps.append({"step": "save_entry", "ok": True, "detail": "mode=local"})
            if live:
                ok_r, r_err, _ = restart_fn(home_dir, svc, perms, new_entry, owner="setup", local_only=True, enforce_acl=enforce_acl)
                if not ok_r:
                    return _fail(r_err or "restart_failed", r_err or "restart_failed", f"重启受管网关失败 ({r_err})。")
                steps.append({"step": "restart_gateway", "ok": True, "detail": f"127.0.0.1:{svc.port}"})
            AuditLogger(home_dir / "logs" / "audit.jsonl").log("entry.setup_ok", ok=True, actor="cli", detail={"mode": "local"})
            return (
                {
                    "schema": "gemini-gateway/setup/v1",
                    "state": "ok",
                    "mode": "local",
                    "public_url": None,
                    "connector_available": False,
                    "notice": "连接器公网不可用；本机 CLI 与工具仍可用。",
                    "steps": steps,
                    "error": None,
                },
                EXIT_OK,
            )

        # ---- setup domain (M4 & S6: verify & launch managed cloudflared tunnel, probe, rollback, close old entry) ----
        if req_mode == "domain":
            rc, out, err = cmd_fn(["cloudflared", "--version"], timeout=10.0)
            if rc != 0:
                return _fail(
                    "cloudflared_not_installed",
                    "not_installed",
                    f"未检测到 cloudflared（请先安装 cloudflared 并完成登录与隧道创建后再运行 `gemini-gateway setup domain`）：{err.strip() or out.strip()}",
                    doc_url=CLOUDFLARED_DOC,
                )
            steps.append({"step": "cloudflared_version", "ok": True, "detail": out.strip().splitlines()[0] if out.strip() else "ok"})
            eff_host = (hostname or old_entry.domain_hostname or "").strip()
            if not eff_host:
                return _fail("usage", "hostname_required", "setup domain 需要 --hostname <公网域名>（不自动拼接域名）。", doc_url=CLOUDFLARED_DOC)
            eff_tunnel = (tunnel_name or old_entry.domain_tunnel_name or "").strip()
            if not eff_tunnel:
                return _fail(
                    "cloudflared_tunnel_missing",
                    "tunnel_name_required",
                    "setup domain 需要 --tunnel-name <隧道名>（请先运行 `cloudflared tunnel list` 查看已有隧道）。",
                    doc_url=CLOUDFLARED_DOC,
                )
            rc_ti, out_ti, err_ti = cmd_fn(["cloudflared", "tunnel", "info", eff_tunnel], timeout=10.0)
            if rc_ti != 0:
                low_msg = (err_ti + " " + out_ti).lower()
                is_login = "cert.pem" in low_msg or "login" in low_msg or "origin cert" in low_msg
                return _fail(
                    "cloudflared_not_logged_in" if is_login else "cloudflared_tunnel_not_found",
                    "not_logged_in" if is_login else "tunnel_not_found",
                    f"无法验证 cloudflared 隧道 {eff_tunnel!r}（请先运行 `cloudflared tunnel login` 并确认隧道存在）：{err_ti.strip() or out_ti.strip()}",
                    doc_url=CLOUDFLARED_DOC,
                )
            steps.append({"step": "cloudflared_tunnel_check", "ok": True, "detail": eff_tunnel})

            pub_url = eff_host if eff_host.startswith("https://") else f"https://{eff_host}"
            pub_url = pub_url.rstrip("/")

            prev_tunnel_rec = load_managed_pids(home_dir)["services"].get("tunnel")
            prev_tunnel_pid = prev_tunnel_rec.get("pid") if isinstance(prev_tunnel_rec, dict) and isinstance(prev_tunnel_rec.get("pid"), int) else None

            ok_t, new_tunnel_pid, t_detail = spawn_tunnel_fn(
                home_dir,
                svc,
                eff_tunnel,
                owner="setup",
                enforce_acl=enforce_acl,
            )
            if not ok_t or not new_tunnel_pid:
                return _fail(
                    "cloudflared_tunnel_start_failed",
                    "tunnel_start_failed",
                    f"启动受管 cloudflared 隧道失败：{t_detail}",
                    doc_url=CLOUDFLARED_DOC,
                )
            steps.append({"step": "tunnel_start", "ok": True, "pid": new_tunnel_pid, "detail": t_detail})

            def _cleanup_new_tunnel() -> None:
                terminate_fn(int(new_tunnel_pid))
                remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
                if prev_tunnel_pid and prev_tunnel_pid != new_tunnel_pid and is_pid_alive(prev_tunnel_pid):
                    record_managed_pid(
                        home_dir,
                        "tunnel",
                        pid=prev_tunnel_pid,
                        owner=str(prev_tunnel_rec.get("owner") or "setup"),
                        cmd_summary=str(prev_tunnel_rec.get("cmd_summary") or "cloudflared"),
                        enforce_acl=enforce_acl,
                    )

            new_entry = EntryConfig(
                mode="domain",
                public_url=pub_url,
                domain_tunnel_name=eff_tunnel,
                domain_hostname=urllib.parse.urlsplit(pub_url).hostname,
            )
            save_entry_config(home_dir, new_entry, enforce_acl=enforce_acl)
            ok_r, r_err, _ = restart_fn(home_dir, svc, perms, new_entry, owner="setup", enforce_acl=enforce_acl)
            if not ok_r:
                _cleanup_new_tunnel()
                save_entry_config(home_dir, old_entry, enforce_acl=enforce_acl)
                if live and r_err not in ("gateway_unmanaged", "port_in_use_unmanaged"):
                    rb_ok, rb_err, _ = restart_fn(
                        home_dir,
                        svc,
                        perms,
                        old_entry,
                        owner="setup_rollback",
                        local_only=(old_entry.mode == "local"),
                        enforce_acl=enforce_acl,
                    )
                    if not rb_ok:
                        return _fail("gateway_down", "rollback_restart_failed", f"重启受管网关失败 ({r_err})，已停止新隧道并恢复旧配置，但旧档网关重启失败 ({rb_err})。")
                return _fail(r_err or "restart_failed", r_err or "restart_failed", f"重启受管网关失败 ({r_err})，已停止新隧道并恢复旧配置。")
            steps.append({"step": "restart_gateway", "ok": True, "detail": f"public_url={pub_url}"})

            ok_p, probes, failed = run_four_probes(pub_url, http_fn=http_probe_fn, retry_delay_s=probe_retry_delay_s)
            steps.append({"step": "four_probes", "ok": ok_p, "probes": probes})
            if not ok_p:
                _cleanup_new_tunnel()
                save_entry_config(home_dir, old_entry, enforce_acl=enforce_acl)
                rb_r_ok, _, _ = restart_fn(
                    home_dir,
                    svc,
                    perms,
                    old_entry,
                    owner="setup_rollback",
                    local_only=(old_entry.mode == "local"),
                    enforce_acl=enforce_acl,
                )
                if old_entry.mode in ("tailscale", "domain") and old_entry.public_url:
                    rb_ok, _, _ = run_four_probes(old_entry.public_url, http_fn=http_probe_fn, retry_delay_s=probe_retry_delay_s)
                    if not rb_r_ok or not rb_ok:
                        mg = load_managed_pids(home_dir)["services"].get("gateway")
                        if mg and isinstance(mg.get("pid"), int):
                            terminate_fn(int(mg["pid"]))
                            remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
                        return _fail("rollback_failed", "rollback_failed", f"新入口探针失败 ({', '.join(failed)}) 且回滚旧入口探针亦失败，已停止受管网关。")
                return _fail("probe_failed", failed[0] if failed else "probe_failed", f"公网四探针失败 ({', '.join(failed)})，已停止新隧道并回滚到切换前入口。")

            # S6 & N1: Close old entry after new domain entry passes all 4 probes; never silently succeed on close failure
            close_old_failed_msg: Optional[str] = None
            close_old_warnings: list[str] = []
            if old_entry.mode == "tailscale":
                ok_old, act_old, det_old = _disable_owned_tailscale_funnel(
                    cmd_fn,
                    https_port=old_entry.tailscale_https_port,
                    target_port=svc.port,
                )
                old_ident = f"tailscale:{old_entry.tailscale_https_port}" + (
                    f" ({old_entry.public_url})" if old_entry.public_url else ""
                )
                if not ok_old:
                    steps.append({"step": "close_old_entry", "ok": False, "action": act_old, "detail": det_old})
                    close_old_failed_msg = (
                        f"新入口已生效 ({pub_url})，但旧入口 {old_ident} 未能关闭 ({act_old}: {det_old})，"
                        "请人工核查 `tailscale funnel status` / 旧 tunnel pid。"
                    )
                elif act_old == "skipped_unmanaged":
                    steps.append(
                        {"step": "close_old_entry", "ok": False, "warning": True, "action": act_old, "detail": det_old}
                    )
                    close_old_warnings.append(
                        f"旧入口 {old_ident} 无法确认归属本服务（{det_old}），已跳过自动关闭，请人工核查 `tailscale funnel status`。"
                    )
                else:
                    steps.append({"step": "close_old_entry", "ok": True, "action": act_old, "detail": det_old})
            elif prev_tunnel_pid and prev_tunnel_pid != new_tunnel_pid and is_pid_alive(prev_tunnel_pid):
                ok_old = terminate_fn(int(prev_tunnel_pid))
                steps.append({"step": "close_old_entry", "ok": ok_old, "action": "stop_old_tunnel", "detail": f"pid={prev_tunnel_pid}"})
                if not ok_old:
                    old_ident = f"domain/{old_entry.public_url or old_entry.domain_hostname or 'tunnel'} (pid={prev_tunnel_pid})"
                    close_old_failed_msg = (
                        f"新入口已生效 ({pub_url})，但旧入口 {old_ident} 未能关闭 (pid={prev_tunnel_pid})，"
                        "请人工核查 `tailscale funnel status` / 旧 tunnel pid。"
                    )

            update_entry_last_probe(home_dir, ok=True, failed=[], enforce_acl=enforce_acl)
            if close_old_failed_msg:
                AuditLogger(home_dir / "logs" / "audit.jsonl").log(
                    "entry.setup_failed",
                    ok=False,
                    actor="cli",
                    detail={
                        "mode": "domain",
                        "classification": "close_old_entry_failed",
                        "reason": "close_old_entry_failed",
                        "public_url": pub_url,
                        "tunnel_name": eff_tunnel,
                        "tunnel_pid": new_tunnel_pid,
                    },
                )
                return (
                    {
                        "schema": "gemini-gateway/setup/v1",
                        "state": "partial",
                        "classification": "close_old_entry_failed",
                        "reason": "close_old_entry_failed",
                        "mode": "domain",
                        "public_url": pub_url,
                        "tunnel_name": eff_tunnel,
                        "tunnel_pid": new_tunnel_pid,
                        "steps": steps,
                        "warnings": close_old_warnings,
                        "error": close_old_failed_msg,
                    },
                    EXIT_ERROR,
                )

            AuditLogger(home_dir / "logs" / "audit.jsonl").log(
                "entry.setup_ok",
                ok=True,
                actor="cli",
                detail={"mode": "domain", "public_url": pub_url, "tunnel_name": eff_tunnel, "tunnel_pid": new_tunnel_pid},
            )
            payload_dom: dict[str, Any] = {
                "schema": "gemini-gateway/setup/v1",
                "state": "ok",
                "mode": "domain",
                "public_url": pub_url,
                "tunnel_name": eff_tunnel,
                "tunnel_pid": new_tunnel_pid,
                "steps": steps,
                "error": None,
            }
            if close_old_warnings:
                payload_dom["warnings"] = close_old_warnings
            return (payload_dom, EXIT_OK)

        # ---- setup tailscale (Release Default, Spec 4.9.1) ----
        # Step 1: tailscale version >= 1.38.3
        rc, out, err = cmd_fn(["tailscale", "version"], timeout=10.0)
        ver = _parse_version_tuple(out)
        if rc != 0 or ver is None or ver < TAILSCALE_MIN_VERSION:
            return _fail(
                "tailscale_not_installed",
                "not_installed",
                f"需要 Tailscale >= 1.38.3（当前：{out.strip() or err.strip() or '未安装'}）。",
                doc_url=TAILSCALE_INSTALL_DOC,
            )
        steps.append({"step": "tailscale_version", "ok": True, "detail": ".".join(map(str, ver))})

        # Step 2: tailscale status --json (logged in & Running)
        rc, out, err = cmd_fn(["tailscale", "status", "--json"], timeout=10.0)
        try:
            st_json = json.loads(out) if rc == 0 else {}
        except ValueError:
            st_json = {}
        if rc != 0 or st_json.get("BackendState") != "Running":
            return _fail(
                "tailscale_not_logged_in",
                "not_logged_in",
                f"Tailscale 未登录或后台未运行 (BackendState={st_json.get('BackendState')!r})；请先运行 `tailscale up` 登录。",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "tailscale_login", "ok": True, "detail": "BackendState=Running"})

        # Step 3: MagicDNS
        cur_tn = st_json.get("CurrentTailnet") if isinstance(st_json.get("CurrentTailnet"), dict) else {}
        magic_dns_ok = bool(cur_tn.get("MagicDNSEnabled") or cur_tn.get("MagicDNSSuffix") or st_json.get("MagicDNSSuffix"))
        if not magic_dns_ok:
            return _fail(
                "tailscale_magicdns_disabled",
                "magicdns_disabled",
                "Tailnet 未开启 MagicDNS；请在 Tailscale 管理台 DNS 页面开启 MagicDNS 后重试。",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "magicdns", "ok": True, "detail": "enabled"})

        # Step 4: HTTPS CertDomains
        cert_domains = st_json.get("CertDomains") or []
        if not isinstance(cert_domains, list) or not cert_domains:
            return _fail(
                "tailscale_https_certs_disabled",
                "https_certs_disabled",
                "Tailnet 未开启 HTTPS Certificates；请在 Tailscale 管理台开启 HTTPS 证书后重试。",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "https_certs", "ok": True, "detail": f"domains={len(cert_domains)}"})

        # Step 5: funnel attribute / capability
        self_node = st_json.get("Self") if isinstance(st_json.get("Self"), dict) else {}
        caps = [str(c).lower() for c in (self_node.get("Capabilities") or [])]
        rc_fs, out_fs, err_fs = cmd_fn(["tailscale", "funnel", "status", "--json"], timeout=10.0)
        if "funnel" not in " ".join(caps) and ("funnel is not enabled" in (out_fs + err_fs).lower() or rc_fs != 0):
            return _fail(
                "tailscale_funnel_attr_missing",
                "funnel_attr_missing",
                "Tailnet ACL 策略未启用 funnel 属性；请在管理台开启 nodeAttrs funnel 后重试。",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        try:
            funnel_before = json.loads(out_fs) if rc_fs == 0 and out_fs.strip().startswith("{") else {}
        except ValueError:
            funnel_before = {}
        steps.append({"step": "funnel_attr", "ok": True, "detail": "available"})

        # Step 6: Check https_port not already occupied by another serve/funnel target
        conflict_proxy = _check_tailscale_port_conflict(funnel_before, https_port=https_port, target_port=svc.port)
        if conflict_proxy:
            return _fail(
                "tailscale_https_port_in_use",
                "https_port_in_use",
                f"Tailscale 端口 {https_port} 已被其他映射占用 ({conflict_proxy})；请改用 --https-port 8443 或先手动移除旧映射，绝不覆盖现有配置。",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "https_port_check", "ok": True, "detail": f"port {https_port} available"})

        # Step 7: Custom DERP / OmitDefaultRegions detection (Section 14.4 verified!)
        rc_dm, out_dm, _ = cmd_fn(["tailscale", "debug", "derp-map"], timeout=10.0)
        try:
            derp_json = json.loads(out_dm) if rc_dm == 0 and out_dm.strip().startswith("{") else None
        except ValueError:
            derp_json = None
        health_lines = st_json.get("Health") if isinstance(st_json.get("Health"), list) else []
        if _detect_custom_derp(derp_json, health_lines) and not force:
            return _fail(
                "tailscale_custom_derp_detected",
                "custom_derp_detected",
                "检测到自建 DERP / OmitDefaultRegions 配置，此组网下 Funnel 公网可能不通；如确认风险请加 --force 继续。",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "derp_check", "ok": True, "detail": "ok" if not force else "forced"})

        # Step 8: Enable Funnel (--bg with 30s timeout)
        rc_en, out_en, err_en = cmd_fn(
            ["tailscale", "funnel", "--bg", f"--https={https_port}", "--yes", str(svc.port)],
            timeout=30.0,
        )
        if rc_en != 0:
            return _fail(
                "tailscale_funnel_enable_failed",
                "funnel_enable_failed",
                f"开启 Tailscale Funnel 失败 (exit {rc_en}): {err_en.strip() or out_en.strip()}",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "funnel_enable", "ok": True, "detail": f"https={https_port} -> 127.0.0.1:{svc.port}"})

        # Step 9: Read back public URL (NEVER fabricate!)
        rc_rb, out_rb, err_rb = cmd_fn(["tailscale", "funnel", "status", "--json"], timeout=10.0)
        try:
            funnel_after = json.loads(out_rb) if rc_rb == 0 and out_rb.strip().startswith("{") else {}
        except ValueError:
            funnel_after = {}
        public_url = parse_tailscale_funnel_url(funnel_after, https_port=https_port, target_port=svc.port)
        if not public_url:
            cmd_fn(["tailscale", "funnel", f"--https={https_port}", "off"], timeout=15.0)
            return _fail(
                "tailscale_public_url_unreadable",
                "public_url_unreadable",
                f"无法从 `tailscale funnel status --json` 回读公网 URL：{err_rb or out_rb[:200]}",
                doc_url=TAILSCALE_FUNNEL_DOC,
            )
        steps.append({"step": "readback_url", "ok": True, "detail": public_url})

        # Step 10: Save entry.json & restart managed gateway with --public-url
        new_entry = EntryConfig(
            mode="tailscale",
            public_url=public_url,
            tailscale_https_port=https_port,
            tailscale_hostname=urllib.parse.urlsplit(public_url).hostname,
        )
        save_entry_config(home_dir, new_entry, enforce_acl=enforce_acl)
        ok_r, r_err, _ = restart_fn(home_dir, svc, perms, new_entry, owner="setup", enforce_acl=enforce_acl)
        if not ok_r:
            cmd_fn(["tailscale", "funnel", f"--https={https_port}", "off"], timeout=15.0)
            save_entry_config(home_dir, old_entry, enforce_acl=enforce_acl)
            if live and r_err not in ("gateway_unmanaged", "port_in_use_unmanaged"):
                rb_ok, rb_err, _ = restart_fn(
                    home_dir,
                    svc,
                    perms,
                    old_entry,
                    owner="setup_rollback",
                    local_only=(old_entry.mode == "local"),
                    enforce_acl=enforce_acl,
                )
                if not rb_ok:
                    return _fail("gateway_down", "rollback_restart_failed", f"重启受管网关失败 ({r_err})，已关闭新 Funnel 并恢复旧配置，但旧档网关重启亦失败 ({rb_err})。")
            return _fail(r_err or "restart_failed", r_err or "restart_failed", f"重启受管网关失败 ({r_err})，已关闭新 Funnel 并恢复旧配置。")
        steps.append({"step": "restart_gateway", "ok": True, "detail": f"public_url={public_url}"})

        # Step 11: Four public probes; rollback on ANY failure!
        ok_p, probes, failed = run_four_probes(public_url, http_fn=http_probe_fn, retry_delay_s=probe_retry_delay_s)
        steps.append({"step": "four_probes", "ok": ok_p, "probes": probes})
        if not ok_p:
            # Rollback: disable new funnel, restore old entry.json, restart old gateway, re-probe old entry
            cmd_fn(["tailscale", "funnel", f"--https={https_port}", "off"], timeout=15.0)
            save_entry_config(home_dir, old_entry, enforce_acl=enforce_acl)
            rb_r_ok, _, _ = restart_fn(
                home_dir,
                svc,
                perms,
                old_entry,
                owner="setup_rollback",
                local_only=(old_entry.mode == "local"),
                enforce_acl=enforce_acl,
            )
            if old_entry.mode in ("tailscale", "domain") and old_entry.public_url:
                rb_p_ok, _, _ = run_four_probes(old_entry.public_url, http_fn=http_probe_fn, retry_delay_s=probe_retry_delay_s)
                if not rb_r_ok or not rb_p_ok:
                    # Stop managed gateway on rollback failure per Spec 4.9.4
                    mg = load_managed_pids(home_dir)["services"].get("gateway")
                    if mg and isinstance(mg.get("pid"), int):
                        terminate_fn(int(mg["pid"]))
                        remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
                    return _fail(
                        "rollback_failed",
                        "rollback_failed",
                        f"新入口探针失败 ({', '.join(failed)}) 且回滚旧入口探针亦失败，已停止受管网关。",
                    )
            return _fail(
                "probe_failed",
                failed[0] if failed else "probe_failed",
                f"公网四探针失败 ({', '.join(failed)})，已关闭新 Funnel 并回滚到旧入口。",
            )

        # S6 & N1: Close old entry when switching from domain (or another Tailscale port) to Tailscale
        close_old_failed_msg: Optional[str] = None
        close_old_warnings: list[str] = []
        t_rec = load_managed_pids(home_dir)["services"].get("tunnel")
        if t_rec and isinstance(t_rec.get("pid"), int) and is_pid_alive(t_rec["pid"]):
            ok_tstop = terminate_fn(int(t_rec["pid"]))
            if ok_tstop:
                remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
            steps.append({"step": "close_old_entry", "ok": ok_tstop, "action": "stop_managed_tunnel", "detail": f"pid={t_rec['pid']}"})
            if not ok_tstop:
                old_ident = f"domain/{old_entry.public_url or old_entry.domain_hostname or 'tunnel'} (pid={t_rec['pid']})"
                close_old_failed_msg = (
                    f"新入口已生效 ({public_url})，但旧入口 {old_ident} 未能关闭 (pid={t_rec['pid']})，"
                    "请人工核查 `tailscale funnel status` / 旧 tunnel pid。"
                )
        elif old_entry.mode == "tailscale" and old_entry.tailscale_https_port != https_port:
            ok_old, act_old, det_old = _disable_owned_tailscale_funnel(
                cmd_fn,
                https_port=old_entry.tailscale_https_port,
                target_port=svc.port,
            )
            old_ident = f"tailscale:{old_entry.tailscale_https_port}" + (
                f" ({old_entry.public_url})" if old_entry.public_url else ""
            )
            if not ok_old:
                steps.append({"step": "close_old_entry", "ok": False, "action": act_old, "detail": det_old})
                close_old_failed_msg = (
                    f"新入口已生效 ({public_url})，但旧入口 {old_ident} 未能关闭 ({act_old}: {det_old})，"
                    "请人工核查 `tailscale funnel status` / 旧 tunnel pid。"
                )
            elif act_old == "skipped_unmanaged":
                steps.append(
                    {"step": "close_old_entry", "ok": False, "warning": True, "action": act_old, "detail": det_old}
                )
                close_old_warnings.append(
                    f"旧入口 {old_ident} 无法确认归属本服务（{det_old}），已跳过自动关闭，请人工核查 `tailscale funnel status`。"
                )
            else:
                steps.append({"step": "close_old_entry", "ok": True, "action": act_old, "detail": det_old})

        update_entry_last_probe(home_dir, ok=True, failed=[], enforce_acl=enforce_acl)
        if close_old_failed_msg:
            AuditLogger(home_dir / "logs" / "audit.jsonl").log(
                "entry.setup_failed",
                ok=False,
                actor="cli",
                detail={
                    "mode": "tailscale",
                    "classification": "close_old_entry_failed",
                    "reason": "close_old_entry_failed",
                    "public_url": public_url,
                    "https_port": https_port,
                },
            )
            return (
                {
                    "schema": "gemini-gateway/setup/v1",
                    "state": "partial",
                    "classification": "close_old_entry_failed",
                    "reason": "close_old_entry_failed",
                    "mode": "tailscale",
                    "public_url": public_url,
                    "https_port": https_port,
                    "steps": steps,
                    "warnings": close_old_warnings,
                    "error": close_old_failed_msg,
                },
                EXIT_ERROR,
            )

        AuditLogger(home_dir / "logs" / "audit.jsonl").log(
            "entry.setup_ok",
            ok=True,
            actor="cli",
            detail={"mode": "tailscale", "public_url": public_url, "https_port": https_port},
        )
        payload_ts: dict[str, Any] = {
            "schema": "gemini-gateway/setup/v1",
            "state": "ok",
            "mode": "tailscale",
            "public_url": public_url,
            "https_port": https_port,
            "steps": steps,
            "error": None,
        }
        if close_old_warnings:
            payload_ts["warnings"] = close_old_warnings
        return (payload_ts, EXIT_OK)
    finally:
        lock.release()


# ---------------------------------------------------------------------------
# Section 4.10: `gemini-gateway start | stop | status`
# ---------------------------------------------------------------------------

CHROME_NOT_FOUND_MESSAGE = (
    "未检测到本机安装的 Google Chrome（本发布包不附带 Chrome 本体）。"
    "请先安装 Google Chrome（https://www.google.com/chrome/），或设置环境变量 CHROME_PATH 指向 chrome.exe 后重试。"
)


def _is_chrome_not_found_error(msg: str) -> bool:
    low = (msg or "").lower()
    return ("chrome binary not found" in low) or ("未检测到本机安装的 google chrome" in low)


def _default_launch_chrome(
    svc: ServiceConfig,
    *,
    show_chrome: bool = False,
    window_mode: str = "hidden",
    breakaway_from_job: bool = True,
    on_spawn_pid: Optional[Callable[[int], None]] = None,
) -> tuple[bool, Optional[int], str]:
    try:
        from cli_anything.chrome.chrome_cli import find_chrome_binary, launch_dedicated_chrome
    except ImportError as exc:
        return False, None, f"cli_anything.chrome not available: {exc}"
    binary = find_chrome_binary()
    if not binary:
        return False, None, CHROME_NOT_FOUND_MESSAGE
    if not svc.browser_expected_profile:
        return False, None, "browser_expected_profile not configured in service.json"
    try:
        info = launch_dedicated_chrome(
            binary,
            svc.browser_cdp_port,
            svc.browser_expected_profile,
            url="https://gemini.google.com/app",
            window_mode=window_mode,
            show_chrome=show_chrome,
            breakaway_from_job=breakaway_from_job,
            on_spawn_pid=on_spawn_pid,
        )
        bypass_hosts = info.get("proxy_bypass_hosts") or []
        bypass_note = f", font_bypass={','.join(bypass_hosts)}" if bypass_hosts else ""
        return True, int(info["pid"]), f"started ({info['window_mode']}{bypass_note})"
    except Exception as exc:
        return False, None, str(exc)


def _collect_validated_chrome_pids(
    *,
    profile_dir: Optional[str] = None,
    pid: Optional[int] = None,
) -> list[int]:
    """Collect running Chrome PIDs strictly belonging to the validated dedicated profile."""
    pids: list[int] = []
    if profile_dir:
        pids.extend(_find_chrome_pids_for_dedicated_profile(profile_dir))
    if isinstance(pid, int) and pid > 0 and is_pid_alive(pid) and pid not in pids:
        pids.append(pid)
    return pids


def _default_show_chrome_window(
    cdp_port: int,
    *,
    profile_dir: Optional[str] = None,
    pid: Optional[int] = None,
) -> tuple[bool, str]:
    """Unhide and bring an already-running dedicated Chrome window to the foreground in-place."""
    try:
        from cli_anything.chrome.chrome_cli import set_chrome_windows_visibility
        from cli_anything.chrome.utils import cdp

        ver = cdp.get_version(int(cdp_port))
        if "headlesschrome" in str((ver or {}).get("User-Agent") or "").lower():
            return False, "headless_cannot_show_in_place"

        unhidden_count = 0
        if os.name == "nt":
            pids = _collect_validated_chrome_pids(profile_dir=profile_dir, pid=pid)
            if pids:
                shown_wins = set_chrome_windows_visibility(pids, visible=True)
                unhidden_count = sum(1 for w in shown_wins if w.get("visible"))

        info = cdp.show_browser_window(int(cdp_port), timeout=4)
        if os.name == "nt":
            pids = _collect_validated_chrome_pids(profile_dir=profile_dir, pid=pid)
            if pids:
                shown_wins = set_chrome_windows_visibility(pids, visible=True)
                unhidden_count = sum(1 for w in shown_wins if w.get("visible"))
        bounds = info.get("bounds") or {}
        extra = f", visible_windows={unhidden_count}" if os.name == "nt" else ""
        return True, f"shown (window={info.get('window_id')}, state={bounds.get('windowState', 'normal')}{extra})"
    except Exception as exc:
        return False, str(exc)


def _default_hide_chrome_window(
    cdp_port: int,
    *,
    profile_dir: Optional[str] = None,
    pid: Optional[int] = None,
) -> tuple[bool, str]:
    """Hide an already-running dedicated Chrome window silently (SW_HIDE on Windows) without stopping Chrome."""
    _ = cdp_port
    if os.name != "nt":
        return False, "hide-chrome in-place is only supported on Windows"
    try:
        from cli_anything.chrome.chrome_cli import set_chrome_windows_visibility

        if profile_dir:
            resolved = str(Path(profile_dir).resolve())
            BrowserDomainPolicy.validate_profile_hint(resolved, expected_profile=resolved)
        pids = _collect_validated_chrome_pids(profile_dir=profile_dir, pid=pid)
        if not pids:
            return False, "no_matching_dedicated_chrome_process"
        updated = set_chrome_windows_visibility(pids, visible=False)
        still_visible = sum(1 for w in updated if w.get("visible"))
        if still_visible > 0:
            return False, f"chrome_window_still_visible ({still_visible})"
        return True, f"hidden (windows={len(updated)}, visible=0)"
    except Exception as exc:
        return False, str(exc)


def _find_chrome_pids_for_dedicated_profile(profile_dir: str) -> list[int]:
    """Return running chrome.exe PIDs whose --user-data-dir exactly matches a validated dedicated profile."""
    if os.name != "nt" or not profile_dir or not str(profile_dir).strip():
        return []
    try:
        resolved = str(Path(profile_dir).resolve())
        BrowserDomainPolicy.validate_profile_hint(resolved, expected_profile=resolved)
    except Exception:
        return []
    norm_expected = os.path.normcase(os.path.abspath(resolved)).rstrip("\\/")
    rc, out, _ = _run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | ForEach-Object { \"$($_.ProcessId)`t$($_.CommandLine)\" }",
        ],
        timeout=5.0,
    )
    if rc != 0 or not out:
        return []
    matched: list[int] = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        pid_s, cmdline = line.split("\t", 1)
        try:
            pid = int(pid_s.strip())
        except ValueError:
            continue
        udd = _extract_user_data_dir_from_cmdline(cmdline)
        if not udd:
            continue
        try:
            norm_actual = os.path.normcase(os.path.abspath(udd)).rstrip("\\/")
        except Exception:
            continue
        if norm_actual == norm_expected:
            matched.append(pid)
    return matched


def _stop_managed_chrome(
    pid: Optional[int],
    *,
    cdp_port: Optional[int] = None,
    profile_dir: Optional[str] = None,
    terminate_fn: Callable[[int], bool] = _terminate_pid,
    graceful_timeout: float = 2.5,
) -> tuple[bool, str]:
    """Gracefully stop managed dedicated Chrome so profile data flushes cleanly, then force-clean residuals.

    NEVER deletes profile files and NEVER touches personal Chrome or other instances' profiles.
    """
    use_real_os = terminate_fn is _terminate_pid
    graceful_sent = False

    # 1. Try graceful CDP Browser.close so cookies/login session flush cleanly to chrome-profile/
    if use_real_os and isinstance(cdp_port, int) and cdp_port > 0 and _is_tcp_port_open(cdp_port):
        try:
            from cli_anything.chrome.utils import cdp

            cdp.close_browser(cdp_port, timeout=min(2.5, max(0.5, graceful_timeout)))
            graceful_sent = True
        except Exception:
            pass
        if graceful_sent:
            deadline = time.time() + max(0.5, graceful_timeout)
            while time.time() < deadline:
                pid_gone = (not isinstance(pid, int)) or (not is_pid_alive(pid))
                port_gone = not _is_tcp_port_open(cdp_port)
                if pid_gone and port_gone:
                    break
                time.sleep(0.1)

    # 2. Force-terminate recorded Chrome PID tree if still alive (or when mocked in tests)
    ok_term = True
    if isinstance(pid, int) and pid > 0:
        if (not use_real_os) or is_pid_alive(pid):
            ok_term = bool(terminate_fn(pid))
            if use_real_os and ok_term:
                deadline = time.time() + 1.5
                while time.time() < deadline and is_pid_alive(pid):
                    time.sleep(0.1)

    # 3. Safety sweep for any detached chrome.exe belonging strictly to THIS validated dedicated profile
    if use_real_os and profile_dir:
        leftover_pids = _find_chrome_pids_for_dedicated_profile(profile_dir)
        for lp in leftover_pids:
            terminate_fn(lp)
        if leftover_pids:
            deadline = time.time() + 1.5
            while time.time() < deadline and any(is_pid_alive(lp) for lp in leftover_pids):
                time.sleep(0.1)

    if use_real_os and isinstance(cdp_port, int) and cdp_port > 0 and _is_tcp_port_open(cdp_port):
        return False, "cdp_port_still_open"
    if use_real_os and isinstance(pid, int) and pid > 0 and is_pid_alive(pid):
        return False, "chrome_pid_still_alive"
    return ok_term, ("graceful_cdp" if graceful_sent else "terminated")


def _check_cdp_chrome(cdp_port: int) -> tuple[bool, bool, str]:
    """Return (cdp_reachable, has_gemini_target, detail)."""
    ok_v, _, ver, err = _http_local_json(f"http://{STRICT_BIND_HOST}:{cdp_port}/json/version", timeout=1.5)
    if not ok_v:
        return False, False, err or "unreachable"
    ok_l, _, targets, _ = _http_local_json(f"http://{STRICT_BIND_HOST}:{cdp_port}/json/list", timeout=1.5)
    has_gemini = False
    if ok_l and isinstance(targets, list):
        has_gemini = any(
            isinstance(t, dict) and "gemini.google.com" in str(t.get("url") or "")
            for t in targets
        )
    return True, has_gemini, str((ver or {}).get("Browser") or "chrome")


def _extract_user_data_dir_from_cmdline(cmdline: str) -> Optional[str]:
    """Extract `--user-data-dir=...` value from a Chrome process command line (including quoted paths with spaces)."""
    if not cmdline:
        return None
    m = re.search(
        r'"--user-data-dir=([^"]+)"|\'--user-data-dir=([^\']+)\'|--user-data-dir=(?:"([^"]+)"|\'([^\']+)\'|([^\s"]+))',
        cmdline,
    )
    if m:
        for grp in m.groups():
            if grp and grp.strip():
                return grp.strip()
    return None


def _get_cdp_running_profile(cdp_port: int, version_json: Optional[Mapping[str, Any]] = None) -> Optional[str]:
    """Best-effort read-only discovery of the running Chrome profile bound to `cdp_port`."""
    if isinstance(version_json, Mapping):
        for key in ("User-Data-Dir", "user_data_dir", "profile", "Profile"):
            val = version_json.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    if os.name == "nt":
        # Find PID listening on 127.0.0.1:<cdp_port> via fast netstat, then inspect its CommandLine
        rc_n, out_n, _ = _run_cmd(["netstat", "-ano", "-p", "tcp"], timeout=5.0)
        if rc_n == 0 and out_n:
            pids: list[int] = []
            pat = re.compile(rf"^\s*TCP\s+(?:127\.0\.0\.1|0\.0\.0\.0|\[::1\]):{int(cdp_port)}\s+\S+\s+LISTENING\s+(\d+)\s*$")
            for line in out_n.splitlines():
                m = pat.match(line)
                if m:
                    pids.append(int(m.group(1)))
            for pid in pids:
                rc_p, out_p, _ = _run_cmd(
                    [
                        "powershell",
                        "-NoProfile",
                        "-Command",
                        f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine",
                    ],
                    timeout=5.0,
                )
                if rc_p == 0 and out_p.strip():
                    prof = _extract_user_data_dir_from_cmdline(out_p.strip())
                    if prof:
                        return prof
    return None


def _default_probe_gemini_account_readonly(ws_url: str, *, timeout: float = 3.0) -> tuple[bool, str]:
    """Read-only CDP account guard probe against a Gemini target (Spec 4.10.1 #3 / M1)."""
    try:
        from cli_anything.chrome.utils.cdp import PageSession
        from page_cli.addon_readonly import probe_account_gate_with_retry
        from page_cli.config import load_config
    except ImportError as exc:
        return False, f"account guard modules unavailable ({exc})"

    expected_acc: Optional[str] = None
    forbidden_markers: tuple[str, ...] = ()
    try:
        p_cfg = load_config()
        expected_acc = p_cfg.expected_account
        forbidden_markers = p_cfg.forbidden_account_markers
    except Exception:
        pass

    try:
        with PageSession(ws_url, timeout=timeout) as session:
            session.send("Runtime.enable")
            gate, guard_fail = probe_account_gate_with_retry(
                session,
                expected_account=expected_acc,
                forbidden_markers=forbidden_markers,
                max_wait_ms=2000,
                interval_ms=400,
            )
        if guard_fail is not None or gate.get("wrong_account") or not gate.get("account_ok"):
            return False, f"account_guard_failed ({guard_fail or 'account_not_ok'})"
        return True, "account_guard=ok"
    except Exception as exc:
        return False, f"cdp_account_probe_failed ({exc})"


def _verify_cdp_chrome_for_reuse(
    svc: ServiceConfig,
    *,
    http_local_fn: Callable[..., tuple[bool, int, Any, Optional[str]]] = _http_local_json,
    get_profile_fn: Callable[[int, Optional[Mapping[str, Any]]], Optional[str]] = _get_cdp_running_profile,
    probe_account_fn: Callable[[str], tuple[bool, str]] = _default_probe_gemini_account_readonly,
) -> tuple[bool, str]:
    """Verify an already-running CDP Chrome is the trusted dedicated profile with a valid Gemini account (M1).

    Fail-closed: never kills unmanaged Chrome; returns (False, detail) on any mismatch.
    """
    if not svc.browser_expected_profile or not svc.browser_expected_profile.strip():
        return False, "service.json 未配置 browser_expected_profile，无法校验可复用专用 Chrome"

    ok_v, _, ver, err_v = http_local_fn(f"http://{STRICT_BIND_HOST}:{svc.browser_cdp_port}/json/version", timeout=1.5)
    if not ok_v or not isinstance(ver, dict):
        return False, f"CDP /json/version 不可达 ({err_v})"

    actual_profile = get_profile_fn(svc.browser_cdp_port, ver)
    expected_marker_sha = (os.environ.get("GATEWAY_BROWSER_PROFILE_MARKER_SHA256") or "").strip() or None
    try:
        BrowserDomainPolicy.validate_profile_hint(
            actual_profile,
            expected_profile=svc.browser_expected_profile,
            expected_marker_sha256=expected_marker_sha,
        )
    except BrowserPolicyError as exc:
        return False, str(exc)

    ok_l, _, targets, err_l = http_local_fn(f"http://{STRICT_BIND_HOST}:{svc.browser_cdp_port}/json/list", timeout=1.5)
    if not ok_l or not isinstance(targets, list):
        return False, f"CDP /json/list 不可读 ({err_l})"

    gemini_targets = [
        t
        for t in targets
        if isinstance(t, dict)
        and t.get("type", "page") == "page"
        and "gemini.google.com" in str(t.get("url") or "")
        and t.get("webSocketDebuggerUrl")
    ]
    if not gemini_targets:
        return False, "未发现可附着的 gemini.google.com 页面目标"

    last_err = "account_guard_failed"
    for tgt in gemini_targets:
        ok_a, det_a = probe_account_fn(str(tgt["webSocketDebuggerUrl"]))
        if ok_a:
            return True, f"profile_verified, {det_a}"
        last_err = det_a
    return False, last_err


def run_gateway_start(
    home_dir: Path,
    *,
    show_chrome: bool = False,
    local_only: bool = False,
    background: bool = False,
    timeout: float = 30.0,
    owner: str = "start",
    enforce_acl: bool = True,
    breakaway_from_job: Optional[bool] = None,
    bind_child_pid_fn: Optional[Callable[[int], None]] = None,
    check_cdp_fn: Callable[[int], tuple[bool, bool, str]] = _check_cdp_chrome,
    verify_chrome_fn: Callable[[ServiceConfig], tuple[bool, str]] = _verify_cdp_chrome_for_reuse,
    launch_chrome_fn: Callable[..., tuple[bool, Optional[int], str]] = _default_launch_chrome,
    show_chrome_in_place_fn: Callable[[int], tuple[bool, str]] = _default_show_chrome_window,
    fetch_live_fn: Callable[..., tuple[bool, Optional[dict], Optional[dict]]] = _fetch_live_gateway,
    restart_fn: Callable[..., tuple[bool, Optional[str], Optional[int]]] = _restart_managed_gateway,
    spawn_tunnel_fn: Callable[..., tuple[bool, Optional[int], str]] = _spawn_managed_cloudflared_tunnel,
    terminate_fn: Callable[[int], bool] = _terminate_pid,
    http_probe_fn: Callable[..., tuple[int, str, float, Optional[str]]] = _http_public_request,
    cmd_fn: Callable[..., tuple[int, str, str]] = _run_cmd,
) -> tuple[dict[str, Any], int]:
    """Orchestrate start: writability -> config -> workspace -> Chrome -> gateway -> entry -> pair (Spec 4.10.1)."""
    steps: list[dict[str, Any]] = []
    if background and owner == "start":
        owner = "background"
    lifecycle = "foreground" if (owner == "shell" and not background) else "background"
    eff_breakaway = (lifecycle == "background") if breakaway_from_job is None else bool(breakaway_from_job)
    reused_background = False

    def _fail(cls: str, reason: str, msg: str) -> tuple[dict[str, Any], int]:
        steps.append({"step": reason, "ok": False, "detail": msg})
        return (
            {
                "schema": "gemini-gateway/start/v1",
                "ok": False,
                "state": "error",
                "classification": cls,
                "reason": reason,
                "steps": steps,
                "error": msg,
            },
            EXIT_ERROR,
        )

    # Pre-flight: reject git-repo home and unwritable directories with human-readable guidance (never write elsewhere!)
    git_parent = find_git_ancestor(home_dir)
    if git_parent is not None:
        return _fail(
            "home_in_git_repo",
            "home_in_git_repo",
            f"程序/网关状态目录位于 Git 仓库内（检测到 {git_parent / '.git'}），为防止令牌与数据库被误提交已拒绝启动。"
            "请将整个文件夹移动到 Git 仓库之外的可写目录（例如 D:\\Tools\\gemini-page-cli）后重试。",
        )

    portable_root = resolve_app_base_dir() or detect_portable_root_from_home(home_dir)
    dirs_to_check = [portable_root, home_dir] if portable_root is not None else [home_dir]
    for check_dir in dirs_to_check:
        ok_w, err_w = check_directory_writable(check_dir)
        if not ok_w:
            return _fail(
                "dir_not_writable",
                "dir_not_writable",
                f"目录不可写：{check_dir}（{err_w}）。请将整个文件夹复制或解压到当前用户可写目录（如桌面、文档或 D:\\Tools\\gemini-page-cli），"
                "不要放在 Program Files、只读目录或压缩包预览路径内。",
            )

    lock = ServiceLock(home_dir, action="start")
    try:
        lock.acquire()
    except ServiceLockBusyError as exc:
        return (
            {
                "schema": "gemini-gateway/start/v1",
                "ok": False,
                "state": "busy",
                "classification": "busy",
                "reason": "service_lock_held",
                "steps": steps,
                "error": str(exc),
            },
            EXIT_BUSY,
        )
    except OSError as exc:
        return _fail(
            "dir_not_writable",
            "dir_not_writable",
            f"目录不可写，无法创建服务锁：{home_dir}（{exc}）。请换到可写目录后重试。",
        )

    try:
        # 1. Load configs (strictly read-only; NEVER resets corrupt files!)
        try:
            perms = load_permissions(home_dir)
        except PermissionsCorruptError as exc:
            return _fail(exc.classification, exc.reason, str(exc))
        try:
            entry = load_entry_config(home_dir)
        except EntryCorruptError as exc:
            return _fail(exc.classification, exc.reason, str(exc))
        try:
            svc = load_service_config(home_dir)
        except ServiceConfigCorruptError as exc:
            return _fail(exc.classification, exc.reason, str(exc))

        # Auto-allocate & persist independent free ports when service.json has port/cdp_port unset (null or missing)
        if not svc.port_configured or not svc.cdp_port_configured:
            try:
                svc = ensure_instance_service_ready(home_dir, enforce_acl=enforce_acl)
            except OSError as exc:
                return _fail(
                    "dir_not_writable",
                    "dir_not_writable",
                    f"无法写入实例默认配置：{home_dir}（{exc}）。请将整个文件夹移动到可写目录后重试。",
                )

        steps.append(
            {
                "step": "config",
                "ok": True,
                "detail": f"perms={perms.mode} ({perms.source}), entry={entry.mode}, port={svc.port}, cdp={svc.browser_cdp_port}",
            }
        )

        # 2. Workspace check (missing workspace_root falls back to default relative workspace; explicit invalid path fails!)
        home_resolved = Path(home_dir).resolve()
        ws_is_default = False
        if not svc.workspace_root:
            ws_path = default_workspace_dir(home_dir)
            ws_is_default = True
        else:
            ws_path = Path(svc.workspace_root).resolve()
            if svc.raw_workspace_root in ("./workspace", "workspace", ".\\workspace"):
                ws_is_default = True
        if ws_is_default and not ws_path.exists():
            try:
                ws_path.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                return _fail(
                    "dir_not_writable",
                    "dir_not_writable",
                    f"无法创建默认工作区目录 {ws_path}（{exc}）。请将整个文件夹移动到可写目录后重试。",
                )
        if not ws_path.is_dir() or ws_path == home_resolved or home_resolved in ws_path.parents or ws_path in home_resolved.parents:
            return _fail("workspace_not_configured", "workspace_not_configured", f"workspace_root 无效或位于网关 home 内：{ws_path}")

        # Ensure effective dedicated Chrome profile directory (default relative fallback when omitted)
        prof_path_str = svc.browser_expected_profile
        if not prof_path_str:
            prof_path = default_chrome_profile_dir(home_dir)
            prof_path_str = str(prof_path)
            try:
                prof_path.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                return _fail(
                    "dir_not_writable",
                    "dir_not_writable",
                    f"无法创建默认 Chrome profile 目录 {prof_path}（{exc}）。请将整个文件夹移动到可写目录后重试。",
                )
        elif svc.raw_browser_expected_profile in ("./chrome-profile", "chrome-profile", ".\\chrome-profile"):
            p_cand = Path(prof_path_str)
            if not p_cand.exists():
                try:
                    p_cand.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    return _fail(
                        "dir_not_writable",
                        "dir_not_writable",
                        f"无法创建默认 Chrome profile 目录 {p_cand}（{exc}）。请将整个文件夹移动到可写目录后重试。",
                    )

        # Build effective ServiceConfig with resolved workspace & profile for downstream Chrome/gateway launch
        svc = ServiceConfig(
            **{
                **svc.__dict__,
                "workspace_root": str(ws_path),
                "browser_expected_profile": prof_path_str,
            }
        )
        steps.append({"step": "workspace", "ok": True, "detail": str(ws_path)})

        # Mode isolation guard: refuse starting `--background` while a foreground REPL owns this instance
        # (prevents foreground terminal Job Object from unexpectedly terminating background services).
        managed_snapshot = load_managed_pids(home_dir)["services"]
        if lifecycle == "background":
            for svc_key in ("chrome", "gateway"):
                mrec = managed_snapshot.get(svc_key)
                if not isinstance(mrec, dict):
                    continue
                is_fg_owner = (mrec.get("owner") == "shell") or (mrec.get("lifecycle") == "foreground")
                if not is_fg_owner:
                    continue
                fg_shell_pid = mrec.get("shell_pid")
                fg_svc_pid = mrec.get("pid")
                fg_alive = (
                    (isinstance(fg_shell_pid, int) and fg_shell_pid != os.getpid() and is_pid_alive(fg_shell_pid))
                    or (isinstance(fg_svc_pid, int) and is_pid_alive(fg_svc_pid))
                )
                if fg_alive:
                    return _fail(
                        "foreground_session_active",
                        "foreground_session_active",
                        "当前实例正在前台双击 REPL 模式运行，不能同时切换为后台常驻模式；"
                        "请先关闭前台终端窗口，再使用 `--background` 启动后台常驻模式。",
                    )

        # 3. Dedicated Chrome (M1: reuse MUST pass profile + Gemini target + read-only account guard)
        ch_rec = managed_snapshot.get("chrome")
        ch_rec_alive = bool(isinstance(ch_rec, dict) and isinstance(ch_rec.get("pid"), int) and is_pid_alive(ch_rec["pid"]))
        ch_rec_is_bg = bool(
            ch_rec_alive
            and isinstance(ch_rec, dict)
            and (ch_rec.get("owner") in ("background", "start") or ch_rec.get("lifecycle") == "background")
        )

        cdp_up, has_gem, cdp_detail = check_cdp_fn(svc.browser_cdp_port)
        shown_in_place = False
        if cdp_up and show_chrome and ch_rec_alive and isinstance(ch_rec, dict):
            # Prefer unhiding/restoring our already-running dedicated Chrome window onto the visible screen
            # without killing open tabs; fall back to relaunching visibly only if restore fails (e.g. headless).
            if show_chrome_in_place_fn is _default_show_chrome_window:
                ok_show, show_det = show_chrome_in_place_fn(
                    svc.browser_cdp_port,
                    profile_dir=svc.browser_expected_profile,
                    pid=int(ch_rec["pid"]),
                )
            else:
                ok_show, show_det = show_chrome_in_place_fn(svc.browser_cdp_port)
            if ok_show:
                shown_in_place = True
                cdp_detail = f"{cdp_detail}; {show_det}"
            else:
                _stop_managed_chrome(
                    int(ch_rec["pid"]),
                    cdp_port=svc.browser_cdp_port,
                    profile_dir=svc.browser_expected_profile,
                    terminate_fn=terminate_fn,
                )
                remove_managed_pid(home_dir, "chrome", enforce_acl=enforce_acl)
                for _ in range(15):
                    if not _is_tcp_port_open(svc.browser_cdp_port):
                        break
                    time.sleep(0.15)
                cdp_up, has_gem, cdp_detail = check_cdp_fn(svc.browser_cdp_port)
                ch_rec_alive = False
                ch_rec_is_bg = False

        if cdp_up:
            if shown_in_place and ch_rec_alive:
                if ch_rec_is_bg:
                    reused_background = True
                steps.append(
                    {
                        "step": "chrome",
                        "ok": True,
                        "state": "reused",
                        "detail": f"shown existing dedicated Chrome on CDP {svc.browser_cdp_port} ({cdp_detail})",
                    }
                )
            elif not has_gem:
                if ch_rec_is_bg and isinstance(ch_rec, dict):
                    # Our own managed background Chrome is running on this instance's port (e.g. awaiting
                    # manual Gemini sign-in on accounts.google.com). Verify profile matches; reuse cleanly
                    # so step [5/6] reports login guidance and closing foreground shell won't kill it.
                    rec_prof = ch_rec.get("profile_dir") or svc.browser_expected_profile
                    try:
                        BrowserDomainPolicy.validate_profile_hint(
                            str(rec_prof),
                            expected_profile=svc.browser_expected_profile,
                        )
                    except BrowserPolicyError as exc:
                        return _fail(
                            "chrome_unmanaged_mismatch",
                            "chrome_unmanaged_mismatch",
                            f"CDP 端口 {svc.browser_cdp_port} 专用 profile 校验失败：{exc}（拒绝复用且不杀进程）。",
                        )
                    reused_background = True
                    steps.append(
                        {
                            "step": "chrome",
                            "ok": True,
                            "state": "reused",
                            "detail": f"reused background Chrome CDP {svc.browser_cdp_port} ({cdp_detail}; awaiting sign-in)",
                        }
                    )
                else:
                    return _fail(
                        "chrome_unmanaged_mismatch",
                        "chrome_unmanaged_mismatch",
                        f"CDP 端口 {svc.browser_cdp_port} 可达但未发现 Gemini 目标（拒绝复用且不杀进程）。",
                    )
            else:
                ok_v, v_detail = verify_chrome_fn(svc)
                if not ok_v:
                    # Allow reusing our OWN managed background Chrome only when it's simply not logged in yet
                    # (never on wrong_account or profile mismatch!).
                    is_own_not_logged_in = (
                        ch_rec_is_bg
                        and ("wrong_account" not in v_detail.lower())
                        and ("forbidden" not in v_detail.lower())
                        and ("profile" not in v_detail.lower())
                        and ("account_not_ok" in v_detail.lower() or "not logged in" in v_detail.lower())
                    )
                    if is_own_not_logged_in:
                        reused_background = True
                        steps.append(
                            {
                                "step": "chrome",
                                "ok": True,
                                "state": "reused",
                                "detail": f"reused background Chrome CDP {svc.browser_cdp_port} ({cdp_detail}; awaiting sign-in)",
                            }
                        )
                    else:
                        return _fail(
                            "chrome_unmanaged_mismatch",
                            "chrome_unmanaged_mismatch",
                            f"CDP 端口 {svc.browser_cdp_port} 未通过专用 profile/账号守卫校验：{v_detail}（拒绝复用且不杀进程）。",
                        )
                else:
                    if ch_rec_is_bg:
                        reused_background = True
                    steps.append({"step": "chrome", "ok": True, "state": "reused", "detail": f"reused CDP {svc.browser_cdp_port} ({cdp_detail}; {v_detail})"})
        else:
            if launch_chrome_fn is _default_launch_chrome:
                ok_c, c_pid, c_msg = launch_chrome_fn(
                    svc,
                    show_chrome=show_chrome,
                    window_mode="hidden",
                    breakaway_from_job=eff_breakaway,
                    on_spawn_pid=(bind_child_pid_fn if lifecycle == "foreground" else None),
                )
            else:
                ok_c, c_pid, c_msg = launch_chrome_fn(svc, show_chrome=show_chrome)
            if not ok_c or not c_pid:
                if _is_chrome_not_found_error(c_msg):
                    return _fail("chrome_not_found", "chrome_not_found", c_msg)
                return _fail("chrome_start_failed", "chrome_start_failed", f"启动专用 Chrome 失败：{c_msg}")
            chrome_extra: dict[str, Any] = {
                "lifecycle": lifecycle,
                "cdp_port": int(svc.browser_cdp_port),
                "profile_dir": str(Path(svc.browser_expected_profile).resolve()),
            }
            if lifecycle == "foreground":
                chrome_extra["shell_pid"] = os.getpid()
            record_managed_pid(
                home_dir,
                "chrome",
                pid=c_pid,
                owner=owner,
                cmd_summary=f"chrome --remote-debugging-port={svc.browser_cdp_port}",
                extra=chrome_extra,
                enforce_acl=enforce_acl,
            )
            steps.append({"step": "chrome", "ok": True, "state": "started", "pid": c_pid, "detail": c_msg})

        # 4. Gateway (ensure init if missing; reuse ONLY if tool_count=13, /v1/perms & entry match; else start managed)
        home_dir.mkdir(parents=True, exist_ok=True)
        (home_dir / "logs").mkdir(parents=True, exist_ok=True)
        (home_dir / "snapshots").mkdir(parents=True, exist_ok=True)
        ensure_master_token(home_dir / "master.token", enforce_acl=enforce_acl)

        expected_pub = None if (local_only or entry.mode == "local") else (entry.public_url.rstrip("/") if entry.public_url else None)
        expected_iid = compute_instance_id(home_dir)
        expected_ppath = os.path.normcase(str(permissions_path(home_dir).resolve()))
        live, health, live_perms = fetch_live_fn(svc.port, timeout=1.5)
        if live and isinstance(health, dict):
            if int(health.get("tool_count") or 0) != 13:
                return _fail("perms_mismatch", "tool_count_mismatch", f"复用网关工具数为 {health.get('tool_count')}（期望 13），拒绝杀进程。")
            # S4 + Multi-instance isolation: Require valid /v1/perms AND verified instance identity (instance_id / perms_path)!
            if not isinstance(live_perms, dict) or not isinstance(live_perms.get("policy"), dict):
                return _fail("perms_mismatch", "perms_endpoint_unavailable", "复用网关未能返回有效的 /v1/perms 策略快照，拒绝复用且不杀进程。")
            pol = live_perms["policy"]
            live_iid = health.get("instance_id") or pol.get("instance_id")
            live_ppath = pol.get("perms_path")
            has_identity = False
            if isinstance(live_iid, str) and live_iid.strip():
                has_identity = True
                if live_iid.strip() != expected_iid:
                    return _fail(
                        "gateway_instance_mismatch",
                        "gateway_instance_mismatch",
                        f"端口 {svc.port} 上的运行中网关属于其他实例 (instance_id={live_iid.strip()} != {expected_iid})，拒绝复用且不杀进程。",
                    )
            if isinstance(live_ppath, str) and live_ppath.strip():
                has_identity = True
                if os.path.normcase(str(Path(live_ppath).resolve())) != expected_ppath:
                    return _fail(
                        "gateway_instance_mismatch",
                        "perms_path_mismatch",
                        f"端口 {svc.port} 上的运行中网关权限文件路径 ({live_ppath}) 与当前实例 home 不一致，拒绝复用且不杀进程。",
                    )
            if not has_identity:
                return _fail(
                    "gateway_instance_mismatch",
                    "gateway_identity_missing",
                    f"端口 {svc.port} 上的运行中网关未提供实例身份标识，拒绝仅凭 /health 复用（且不杀进程）。",
                )
            live_mode = "readonly" if pol.get("mode") == "read_only" else pol.get("mode")
            if not live_mode or live_mode != perms.mode:
                return _fail("perms_mismatch", "perms_mismatch", f"运行中网关权限档 ({live_mode}) 与持久化档 ({perms.mode}) 不一致，拒绝杀进程。")
            live_persisted = pol.get("persisted_mode")
            if isinstance(live_persisted, str) and live_persisted != perms.mode:
                return _fail("perms_mismatch", "perms_mismatch", f"运行中网关 persisted_mode ({live_persisted}) 与持久化档 ({perms.mode}) 不一致，拒绝杀进程。")
            for flag_name, exp_val in (
                ("allow_exec", perms.allow_exec),
                ("allow_browser_write", perms.allow_browser_write),
                ("allow_dispatch", perms.allow_dispatch),
            ):
                if flag_name in pol and bool(pol.get(flag_name)) != bool(exp_val):
                    return _fail("perms_mismatch", "perms_mismatch", f"运行中网关 {flag_name}={pol.get(flag_name)} 与持久化档 ({exp_val}) 不一致，拒绝杀进程。")
            live_pub_raw = pol.get("public_base_url")
            live_pub = live_pub_raw.rstrip("/") if isinstance(live_pub_raw, str) and live_pub_raw.strip() else None
            # R1: `--local-only` skips public entry activation and must not fail reuse solely because
            # the already-running gateway carries a public_base_url (still verifies mode/persisted_mode/perms_path/allow_*).
            if not local_only:
                if (expected_pub is not None and live_pub != expected_pub) or ("public_base_url" in pol and live_pub != expected_pub):
                    return _fail(
                        "entry_mismatch",
                        "entry_mismatch",
                        f"运行中网关公网入口 ({live_pub!r}) 与期望入口 ({expected_pub!r}) 不一致，拒绝杀进程。",
                    )
            gw_rec_existing = managed_snapshot.get("gateway")
            if (
                isinstance(gw_rec_existing, dict)
                and isinstance(gw_rec_existing.get("pid"), int)
                and is_pid_alive(gw_rec_existing["pid"])
                and (gw_rec_existing.get("owner") in ("background", "start") or gw_rec_existing.get("lifecycle") == "background")
            ):
                reused_background = True
            gw_detail = f"127.0.0.1:{svc.port}, tools=13, mode={perms.mode}"
            if local_only and live_pub:
                gw_detail += f" (local-only reuse; live public_base_url={live_pub})"
            steps.append({"step": "gateway", "ok": True, "state": "reused", "detail": gw_detail})
        else:
            if _is_tcp_port_open(svc.port):
                return _fail("port_in_use_unmanaged", "port_in_use_unmanaged", f"端口 {svc.port} 已被非本工具进程占用，拒绝杀进程。")
            if restart_fn is _restart_managed_gateway:
                gw_extra: dict[str, Any] = {"lifecycle": lifecycle, "port": int(svc.port)}
                if lifecycle == "foreground":
                    gw_extra["shell_pid"] = os.getpid()
                ok_g, g_err, g_pid = restart_fn(
                    home_dir,
                    svc,
                    perms,
                    entry,
                    owner=owner,
                    local_only=local_only,
                    enforce_acl=enforce_acl,
                    timeout=timeout,
                    breakaway_from_job=eff_breakaway,
                    on_spawn_pid=(bind_child_pid_fn if lifecycle == "foreground" else None),
                    extra_managed=gw_extra,
                )
            else:
                ok_g, g_err, g_pid = restart_fn(home_dir, svc, perms, entry, owner=owner, local_only=local_only, enforce_acl=enforce_acl, timeout=timeout)
            if not ok_g:
                return _fail("gateway_start_failed", g_err or "gateway_start_failed", f"启动网关失败：{g_err}")
            live2, h2, lp2 = fetch_live_fn(svc.port, timeout=2.0)
            pol2 = (lp2 or {}).get("policy") if isinstance(lp2, dict) else {}
            live_m2 = "readonly" if pol2.get("mode") == "read_only" else pol2.get("mode")
            if not live2 or int((h2 or {}).get("tool_count") or 0) != 13 or (live_m2 and live_m2 != perms.mode):
                if g_pid:
                    terminate_fn(g_pid)
                    remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
                return _fail("perms_mismatch", "perms_mismatch", "新启动网关工具数或权限档校验不一致，已停止本次启动进程。")
            steps.append({"step": "gateway", "ok": True, "state": "started", "pid": g_pid, "detail": f"127.0.0.1:{svc.port}, tools=13, mode={perms.mode}"})

        # 5. Entry (strict multi-instance conflict protection: never silently share or overwrite another instance's tunnel!)
        if local_only or entry.mode == "local":
            steps.append({"step": "entry", "ok": True, "mode": "local", "detail": "local (connector unavailable)"})
        elif entry.mode == "tailscale" and entry.public_url:
            enabled_here = False
            rc_fs, out_fs, _ = cmd_fn(["tailscale", "funnel", "status", "--json"], timeout=10.0)
            cur_f = json.loads(out_fs) if rc_fs == 0 and out_fs.strip().startswith("{") else {}
            conflict_proxy = _check_tailscale_port_conflict(cur_f, https_port=entry.tailscale_https_port, target_port=svc.port)
            if conflict_proxy:
                return _fail(
                    "tailscale_https_port_in_use",
                    "https_port_in_use",
                    f"Tailscale Funnel 端口 {entry.tailscale_https_port} 已被其他实例或服务占用 ({conflict_proxy})，拒绝覆盖或静默共用；"
                    "多实例并行请为其他实例配置不同 --https-port（如 8443/10000，单机最多 3 个并发 Funnel 端口）或保持 local 模式。",
                )
            if not parse_tailscale_funnel_url(cur_f, https_port=entry.tailscale_https_port, target_port=svc.port):
                rc_en, _, err_en = cmd_fn(["tailscale", "funnel", "--bg", f"--https={entry.tailscale_https_port}", "--yes", str(svc.port)], timeout=30.0)
                if rc_en != 0:
                    return _fail("tailscale_funnel_enable_failed", "funnel_enable_failed", f"开启 Funnel 失败：{err_en}")
                enabled_here = True
            ok_p, probes, failed = run_four_probes(entry.public_url, http_fn=http_probe_fn)
            if not ok_p:
                if enabled_here:
                    cmd_fn(["tailscale", "funnel", f"--https={entry.tailscale_https_port}", "off"], timeout=15.0)
                return _fail("probe_failed", failed[0] if failed else "probe_failed", f"公网四探针失败 ({', '.join(failed)})。")
            update_entry_last_probe(home_dir, ok=True, failed=[], enforce_acl=enforce_acl)
            steps.append({"step": "entry", "ok": True, "mode": "tailscale", "public_url": entry.public_url, "probes": probes})
        elif entry.mode == "domain" and entry.public_url:
            if not entry.domain_tunnel_name:
                return _fail(
                    "entry_conflict",
                    "tunnel_name_required",
                    f"自有域名入口 ({entry.public_url}) 缺少独立 tunnel_name，拒绝静默共用外部或其他实例隧道；请运行 `gemini-gateway setup domain --hostname <独立域名> --tunnel-name <独立隧道名>` 或改用 `setup local`。",
                )
            started_tunnel_pid: Optional[int] = None
            t_rec = load_managed_pids(home_dir)["services"].get("tunnel")
            tunnel_alive = bool(t_rec and isinstance(t_rec.get("pid"), int) and is_pid_alive(t_rec["pid"]))
            if not tunnel_alive:
                # If this instance has no running tunnel yet, yet public_url/health already returns 200 ok,
                # another instance or external tunnel is actively occupying this hostname -> refuse to share!
                pre_st, pre_body, _, _ = http_probe_fn(f"{entry.public_url.rstrip('/')}/health", method="GET", timeout=5.0)
                if pre_st == 200:
                    try:
                        pre_j = json.loads(pre_body) if pre_body else {}
                    except ValueError:
                        pre_j = {}
                    if isinstance(pre_j, dict) and pre_j.get("ok") is True:
                        return _fail(
                            "entry_conflict",
                            "domain_entry_in_use",
                            f"公网域名入口 {entry.public_url} 当前已被其他实例或外部隧道占用，拒绝静默共用；"
                            "多实例并行须为每份实例配置独立域名与独立隧道，或仅一份启用公网入口、其余保持 local 模式。",
                        )
                rc_cf, _out_cf, err_cf = cmd_fn(["cloudflared", "--version"], timeout=10.0)
                if rc_cf != 0:
                    return _fail("cloudflared_not_installed", "not_installed", f"未检测到 cloudflared：{err_cf}")
                ok_t, t_pid, t_det = spawn_tunnel_fn(
                    home_dir,
                    svc,
                    entry.domain_tunnel_name,
                    owner=owner,
                    enforce_acl=enforce_acl,
                )
                if not ok_t or not t_pid:
                    return _fail("cloudflared_tunnel_start_failed", "tunnel_start_failed", f"启动受管 cloudflared 隧道失败：{t_det}")
                started_tunnel_pid = t_pid
            ok_p, probes, failed = run_four_probes(entry.public_url, http_fn=http_probe_fn)
            if not ok_p:
                if started_tunnel_pid is not None:
                    terminate_fn(started_tunnel_pid)
                    remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
                return _fail("probe_failed", failed[0] if failed else "probe_failed", f"自有域名入口四探针失败 ({', '.join(failed)})。")
            update_entry_last_probe(home_dir, ok=True, failed=[], enforce_acl=enforce_acl)
            steps.append({"step": "entry", "ok": True, "mode": "domain", "public_url": entry.public_url, "probes": probes})

        # 6. Pair status (warn only, never blocks start)
        pair_ok = False
        if (home_dir / "gateway.db").is_file():
            try:
                st = GatewayStorage(home_dir / "gateway.db")
                try:
                    stats = st.stats()
                finally:
                    st.close()
                ping_ts = _find_latest_audit_timestamp(home_dir / "logs" / "audit.jsonl", event_name="tool.receipt", tool_name="gateway_ping")
                pair_ok = (stats["active_access_tokens"] > 0 or stats["active_refresh_tokens"] > 0) and ping_ts is not None
            except Exception:
                pass
        steps.append({"step": "pair", "ok": True, "paired": pair_ok, "detail": "paired" if pair_ok else "warn: not paired yet"})

        return (
            {
                "schema": "gemini-gateway/start/v1",
                "ok": True,
                "state": "ok",
                "instance_id": expected_iid,
                "lifecycle": lifecycle,
                "reused_background": reused_background,
                "workspace": str(ws_path),
                "browser_expected_profile": svc.browser_expected_profile,
                "port": svc.port,
                "cdp_port": svc.browser_cdp_port,
                "permissions": {"mode": perms.mode, "source": perms.source},
                "entry": {"mode": "local" if local_only else entry.mode, "public_url": None if local_only else entry.public_url},
                "paired": pair_ok,
                "tool_count": 13,
                "steps": steps,
                "error": None,
            },
            EXIT_OK,
        )
    finally:
        lock.release()


def run_gateway_stop(
    home_dir: Path,
    *,
    yes: bool = False,
    keep_chrome: bool = False,
    keep_gateway: bool = False,
    only_owner: Optional[str] = None,
    is_tty: bool = False,
    prompt_fn: Optional[Callable[[str], str]] = None,
    enforce_acl: bool = True,
    cmd_fn: Callable[..., tuple[int, str, str]] = _run_cmd,
    terminate_fn: Callable[[int], bool] = _terminate_pid,
) -> tuple[dict[str, Any], int]:
    """Stop managed services in reverse order: entry -> gateway -> chrome (Spec 4.10.2).

    NEVER kills unmanaged processes; idempotent (exit 0 when nothing managed is running).
    """
    if not yes:
        if not is_tty or prompt_fn is None:
            return (
                {
                    "schema": "gemini-gateway/stop/v1",
                    "state": "error",
                    "classification": "usage",
                    "reason": "confirmation_required",
                    "error": "停止服务需要交互确认（脚本模式请传 --yes）。",
                },
                EXIT_USAGE,
            )
        ans = (prompt_fn("确认停止本工具管理的入口/网关/Chrome 服务？输入 YES 确认：") or "").strip()
        if ans != "YES":
            return (
                {
                    "schema": "gemini-gateway/stop/v1",
                    "state": "error",
                    "classification": "usage",
                    "reason": "cancelled",
                    "error": "已取消停止。",
                },
                EXIT_USAGE,
            )

    lock = ServiceLock(home_dir, action="stop")
    try:
        lock.acquire()
    except ServiceLockBusyError as exc:
        return (
            {
                "schema": "gemini-gateway/stop/v1",
                "state": "error",
                "classification": "busy",
                "reason": "service_lock_held",
                "error": str(exc),
            },
            EXIT_BUSY,
        )

    steps: list[dict[str, Any]] = []
    any_failed = False
    failed_services: list[str] = []
    try:
        managed = load_managed_pids(home_dir)["services"]
        try:
            svc = load_service_config(home_dir)
        except ServiceConfigCorruptError:
            svc = ServiceConfig()

        # 1. Public entry (M3: verify ownership & propagate entry failure into any_failed / exit 3!)
        try:
            entry = load_entry_config(home_dir)
        except EntryCorruptError:
            entry = EntryConfig(mode="local")
        entry_handled = False
        if entry.mode == "tailscale" and only_owner is None:
            entry_handled = True
            ok_off, act_off, det_off = _disable_owned_tailscale_funnel(
                cmd_fn,
                https_port=entry.tailscale_https_port,
                target_port=svc.port,
            )
            if not ok_off:
                any_failed = True
                failed_services.append(f"entry(tailscale:{entry.tailscale_https_port}: {det_off})")
            steps.append({"service": "entry", "action": act_off, "ok": ok_off, "detail": det_off})
        if "tunnel" in managed:
            entry_handled = True
            rec = managed["tunnel"]
            if only_owner and rec.get("owner") != only_owner:
                steps.append({"service": "tunnel", "action": "skipped_other_owner", "ok": True})
            elif isinstance(rec.get("pid"), int) and is_pid_alive(rec["pid"]):
                ok_k = terminate_fn(int(rec["pid"]))
                if ok_k:
                    remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
                else:
                    any_failed = True
                    failed_services.append(f"tunnel(pid={rec['pid']})")
                steps.append({"service": "tunnel", "action": "stopped" if ok_k else "stop_failed", "pid": rec["pid"], "ok": ok_k})
            else:
                remove_managed_pid(home_dir, "tunnel", enforce_acl=enforce_acl)
                steps.append({"service": "tunnel", "action": "already_stopped", "ok": True})
        if not entry_handled:
            steps.append({"service": "entry", "action": "skipped_unmanaged", "ok": True})

        # 2. Gateway
        if keep_gateway:
            steps.append({"service": "gateway", "action": "kept", "ok": True})
        elif "gateway" in managed:
            rec = managed["gateway"]
            if only_owner and rec.get("owner") != only_owner:
                steps.append({"service": "gateway", "action": "skipped_other_owner", "ok": True})
            elif isinstance(rec.get("pid"), int) and is_pid_alive(rec["pid"]):
                ok_k = terminate_fn(int(rec["pid"]))
                if ok_k:
                    remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
                else:
                    any_failed = True
                    failed_services.append(f"gateway(pid={rec['pid']})")
                steps.append({"service": "gateway", "action": "stopped" if ok_k else "stop_failed", "pid": rec["pid"], "ok": ok_k})
            else:
                remove_managed_pid(home_dir, "gateway", enforce_acl=enforce_acl)
                steps.append({"service": "gateway", "action": "already_stopped", "ok": True})
        else:
            steps.append({"service": "gateway", "action": "skipped_unmanaged", "ok": True})

        # 3. Chrome (graceful CDP Browser.close first so profile/cookies persist cleanly, then tree/profile sweep)
        if keep_chrome:
            steps.append({"service": "chrome", "action": "kept", "ok": True})
        elif "chrome" in managed:
            rec = managed["chrome"]
            rec_cdp = rec.get("cdp_port") if isinstance(rec.get("cdp_port"), int) else (svc.browser_cdp_port if svc.cdp_port_configured else None)
            rec_prof = rec.get("profile_dir") or svc.browser_expected_profile
            if only_owner and rec.get("owner") != only_owner:
                steps.append({"service": "chrome", "action": "skipped_other_owner", "ok": True})
            elif isinstance(rec.get("pid"), int) and (
                is_pid_alive(rec["pid"])
                or (terminate_fn is _terminate_pid and isinstance(rec_cdp, int) and _is_tcp_port_open(rec_cdp))
            ):
                ok_k, method_k = _stop_managed_chrome(
                    int(rec["pid"]),
                    cdp_port=rec_cdp,
                    profile_dir=str(rec_prof) if rec_prof else None,
                    terminate_fn=terminate_fn,
                )
                if ok_k:
                    remove_managed_pid(home_dir, "chrome", enforce_acl=enforce_acl)
                else:
                    any_failed = True
                    failed_services.append(f"chrome(pid={rec['pid']})")
                steps.append(
                    {
                        "service": "chrome",
                        "action": "stopped" if ok_k else "stop_failed",
                        "pid": rec["pid"],
                        "detail": method_k,
                        "ok": ok_k,
                    }
                )
            else:
                remove_managed_pid(home_dir, "chrome", enforce_acl=enforce_acl)
                steps.append({"service": "chrome", "action": "already_stopped", "ok": True})
        else:
            steps.append({"service": "chrome", "action": "skipped_unmanaged", "ok": True})

        return (
            {
                "schema": "gemini-gateway/stop/v1",
                "state": "error" if any_failed else "ok",
                "steps": steps,
                "error": (f"部分受管服务/入口停止失败：{', '.join(failed_services)}。" if any_failed else None),
            },
            EXIT_ERROR if any_failed else EXIT_OK,
        )
    finally:
        lock.release()


def _verify_running_chrome_profile_match(
    svc: ServiceConfig,
    ch_rec: Optional[Mapping[str, Any]],
    *,
    get_profile_fn: Callable[[int, Optional[Mapping[str, Any]]], Optional[str]] = _get_cdp_running_profile,
) -> tuple[bool, str]:
    """Verify the Chrome on `svc.browser_cdp_port` belongs strictly to `svc.browser_expected_profile`."""
    expected = svc.browser_expected_profile
    if not expected or not expected.strip():
        return False, "service.json 未配置 browser_expected_profile，无法校验专用 Chrome"
    expected_marker_sha = (os.environ.get("GATEWAY_BROWSER_PROFILE_MARKER_SHA256") or "").strip() or None
    actual_prof = get_profile_fn(svc.browser_cdp_port, None)
    if not actual_prof and isinstance(ch_rec, Mapping) and ch_rec.get("profile_dir"):
        actual_prof = str(ch_rec["profile_dir"])
    try:
        BrowserDomainPolicy.validate_profile_hint(
            actual_prof,
            expected_profile=expected,
            expected_marker_sha256=expected_marker_sha,
        )
        return True, str(actual_prof)
    except BrowserPolicyError as exc:
        return False, str(exc)


def run_gateway_show_chrome(
    home_dir: Path,
    *,
    timeout: float = 30.0,
    enforce_acl: bool = True,
    check_cdp_fn: Callable[[int], tuple[bool, bool, str]] = _check_cdp_chrome,
    get_profile_fn: Callable[[int, Optional[Mapping[str, Any]]], Optional[str]] = _get_cdp_running_profile,
    launch_chrome_fn: Callable[..., tuple[bool, Optional[int], str]] = _default_launch_chrome,
    show_chrome_in_place_fn: Callable[..., tuple[bool, str]] = _default_show_chrome_window,
    terminate_fn: Callable[[int], bool] = _terminate_pid,
) -> tuple[dict[str, Any], int]:
    """Bring this instance's dedicated Chrome window to the foreground for manual login or troubleshooting.

    - If dedicated Chrome is already running (even silently hidden via SW_HIDE), verifies its profile
      belongs strictly to this instance and unhides/focuses it in-place without losing tabs.
    - If dedicated Chrome is not running yet, launches it visibly with the dedicated profile so the user
      can sign in manually (software NEVER logs in automatically).
    """
    _ = timeout

    def _err(cls: str, reason: str, msg: str) -> tuple[dict[str, Any], int]:
        return (
            {
                "schema": "gemini-gateway/chrome/v1",
                "ok": False,
                "action": "show",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "error": msg,
            },
            EXIT_ERROR,
        )

    git_parent = find_git_ancestor(home_dir)
    if git_parent is not None:
        return _err(
            "home_in_git_repo",
            "home_in_git_repo",
            f"程序/网关状态目录位于 Git 仓库内（检测到 {git_parent / '.git'}），拒绝在 Git 仓库内启动专用 Chrome。",
        )

    portable_root = resolve_app_base_dir() or detect_portable_root_from_home(home_dir)
    for check_dir in ([portable_root, home_dir] if portable_root is not None else [home_dir]):
        ok_w, err_w = check_directory_writable(check_dir)
        if not ok_w:
            return _err("dir_not_writable", "dir_not_writable", f"目录不可写：{check_dir}（{err_w}）。")

    try:
        svc = load_service_config(home_dir)
    except ServiceConfigCorruptError as exc:
        return _err(exc.classification, exc.reason, str(exc))

    if not svc.port_configured or not svc.cdp_port_configured:
        try:
            svc = ensure_instance_service_ready(home_dir, enforce_acl=enforce_acl)
        except OSError as exc:
            return _err("dir_not_writable", "dir_not_writable", f"无法写入实例默认配置：{home_dir}（{exc}）。")

    prof_path_str = svc.browser_expected_profile
    if not prof_path_str:
        prof_path = default_chrome_profile_dir(home_dir)
        prof_path.mkdir(parents=True, exist_ok=True)
        prof_path_str = str(prof_path)
    elif svc.raw_browser_expected_profile in ("./chrome-profile", "chrome-profile", ".\\chrome-profile"):
        Path(prof_path_str).mkdir(parents=True, exist_ok=True)

    svc = ServiceConfig(**{**svc.__dict__, "browser_expected_profile": prof_path_str})

    managed = load_managed_pids(home_dir)["services"]
    ch_rec = managed.get("chrome")
    ch_rec_alive = bool(isinstance(ch_rec, dict) and isinstance(ch_rec.get("pid"), int) and is_pid_alive(ch_rec["pid"]))
    cdp_up, _has_gem, cdp_detail = check_cdp_fn(svc.browser_cdp_port)

    if cdp_up:
        ok_prof, prof_detail = _verify_running_chrome_profile_match(svc, ch_rec, get_profile_fn=get_profile_fn)
        if not ok_prof:
            return _err(
                "chrome_unmanaged_mismatch",
                "chrome_unmanaged_mismatch",
                f"CDP 端口 {svc.browser_cdp_port} 上的 Chrome 未通过本实例专用 profile 校验：{prof_detail}（拒绝操作且不杀进程）。",
            )
        rec_pid = int(ch_rec["pid"]) if ch_rec_alive and isinstance(ch_rec, dict) else None
        if show_chrome_in_place_fn is _default_show_chrome_window:
            ok_show, show_det = show_chrome_in_place_fn(
                svc.browser_cdp_port,
                profile_dir=svc.browser_expected_profile,
                pid=rec_pid,
            )
        else:
            ok_show, show_det = show_chrome_in_place_fn(svc.browser_cdp_port)
        if ok_show:
            return (
                {
                    "schema": "gemini-gateway/chrome/v1",
                    "ok": True,
                    "action": "show",
                    "state": "shown",
                    "cdp_port": svc.browser_cdp_port,
                    "pid": rec_pid,
                    "profile_dir": str(Path(svc.browser_expected_profile).resolve()),
                    "detail": f"{cdp_detail}; {show_det}",
                    "error": None,
                },
                EXIT_OK,
            )
        # Headless or non-restorable managed Chrome: restart visibly only if it is our managed instance
        if not ch_rec_alive or not isinstance(ch_rec, dict):
            return _err("chrome_show_failed", "chrome_show_failed", f"无法就地唤出专用 Chrome 窗口：{show_det}")
        prev_owner = str(ch_rec.get("owner") or "show-chrome")
        prev_lifecycle = str(ch_rec.get("lifecycle") or "background")
        _stop_managed_chrome(
            int(ch_rec["pid"]),
            cdp_port=svc.browser_cdp_port,
            profile_dir=svc.browser_expected_profile,
            terminate_fn=terminate_fn,
        )
        remove_managed_pid(home_dir, "chrome", enforce_acl=enforce_acl)
        for _ in range(15):
            if not _is_tcp_port_open(svc.browser_cdp_port):
                break
            time.sleep(0.15)
        if launch_chrome_fn is _default_launch_chrome:
            ok_c, c_pid, c_msg = launch_chrome_fn(svc, show_chrome=True, window_mode="visible", breakaway_from_job=True)
        else:
            ok_c, c_pid, c_msg = launch_chrome_fn(svc, show_chrome=True)
        if not ok_c or not c_pid:
            if _is_chrome_not_found_error(c_msg):
                return _err("chrome_not_found", "chrome_not_found", c_msg)
            return _err("chrome_start_failed", "chrome_start_failed", f"重新以可见窗口启动专用 Chrome 失败：{c_msg}")
        record_managed_pid(
            home_dir,
            "chrome",
            pid=c_pid,
            owner=prev_owner,
            cmd_summary=f"chrome --remote-debugging-port={svc.browser_cdp_port}",
            extra={
                "lifecycle": prev_lifecycle,
                "cdp_port": int(svc.browser_cdp_port),
                "profile_dir": str(Path(svc.browser_expected_profile).resolve()),
            },
            enforce_acl=enforce_acl,
        )
        return (
            {
                "schema": "gemini-gateway/chrome/v1",
                "ok": True,
                "action": "show",
                "state": "restarted_visible",
                "cdp_port": svc.browser_cdp_port,
                "pid": c_pid,
                "profile_dir": str(Path(svc.browser_expected_profile).resolve()),
                "detail": c_msg,
                "error": None,
            },
            EXIT_OK,
        )

    # Not running yet -> launch visibly for manual sign-in / troubleshooting
    if launch_chrome_fn is _default_launch_chrome:
        ok_c, c_pid, c_msg = launch_chrome_fn(
            svc,
            show_chrome=True,
            window_mode="visible",
            breakaway_from_job=True,
        )
    else:
        ok_c, c_pid, c_msg = launch_chrome_fn(svc, show_chrome=True)
    if not ok_c or not c_pid:
        if _is_chrome_not_found_error(c_msg):
            return _err("chrome_not_found", "chrome_not_found", c_msg)
        return _err("chrome_start_failed", "chrome_start_failed", f"启动专用 Chrome 失败：{c_msg}")

    record_managed_pid(
        home_dir,
        "chrome",
        pid=c_pid,
        owner="show-chrome",
        cmd_summary=f"chrome --remote-debugging-port={svc.browser_cdp_port}",
        extra={
            "lifecycle": "background",
            "cdp_port": int(svc.browser_cdp_port),
            "profile_dir": str(Path(svc.browser_expected_profile).resolve()),
        },
        enforce_acl=enforce_acl,
    )
    return (
        {
            "schema": "gemini-gateway/chrome/v1",
            "ok": True,
            "action": "show",
            "state": "started_visible",
            "cdp_port": svc.browser_cdp_port,
            "pid": c_pid,
            "profile_dir": str(Path(svc.browser_expected_profile).resolve()),
            "detail": c_msg,
            "error": None,
        },
        EXIT_OK,
    )


def run_gateway_hide_chrome(
    home_dir: Path,
    *,
    check_cdp_fn: Callable[[int], tuple[bool, bool, str]] = _check_cdp_chrome,
    get_profile_fn: Callable[[int, Optional[Mapping[str, Any]]], Optional[str]] = _get_cdp_running_profile,
    hide_chrome_fn: Callable[..., tuple[bool, str]] = _default_hide_chrome_window,
) -> tuple[dict[str, Any], int]:
    """Hide this instance's running dedicated Chrome window back to silent background (keeps Chrome & session alive)."""

    def _err(cls: str, reason: str, msg: str) -> tuple[dict[str, Any], int]:
        return (
            {
                "schema": "gemini-gateway/chrome/v1",
                "ok": False,
                "action": "hide",
                "state": "error",
                "classification": cls,
                "reason": reason,
                "error": msg,
            },
            EXIT_ERROR,
        )

    try:
        svc = load_service_config(home_dir)
    except ServiceConfigCorruptError as exc:
        return _err(exc.classification, exc.reason, str(exc))

    managed = load_managed_pids(home_dir)["services"]
    ch_rec = managed.get("chrome")
    ch_rec_alive = bool(isinstance(ch_rec, dict) and isinstance(ch_rec.get("pid"), int) and is_pid_alive(ch_rec["pid"]))
    eff_cdp = (
        int(ch_rec["cdp_port"])
        if isinstance(ch_rec, dict) and isinstance(ch_rec.get("cdp_port"), int)
        else (svc.browser_cdp_port if svc.cdp_port_configured else None)
    )
    prof_path_str = (
        svc.browser_expected_profile
        or (str(ch_rec["profile_dir"]) if isinstance(ch_rec, dict) and ch_rec.get("profile_dir") else None)
        or str(default_chrome_profile_dir(home_dir))
    )
    svc_eff = ServiceConfig(
        **{
            **svc.__dict__,
            "browser_cdp_port": eff_cdp if eff_cdp is not None else svc.browser_cdp_port,
            "browser_expected_profile": prof_path_str,
        }
    )

    cdp_up = False
    if eff_cdp is not None:
        cdp_up, _has_gem, _det = check_cdp_fn(eff_cdp)
    if not cdp_up and not ch_rec_alive:
        return (
            {
                "schema": "gemini-gateway/chrome/v1",
                "ok": True,
                "action": "hide",
                "state": "not_running",
                "cdp_port": eff_cdp,
                "pid": None,
                "detail": "dedicated Chrome is not running",
                "error": None,
            },
            EXIT_OK,
        )

    ok_prof, prof_detail = _verify_running_chrome_profile_match(svc_eff, ch_rec, get_profile_fn=get_profile_fn)
    if not ok_prof:
        return _err(
            "chrome_unmanaged_mismatch",
            "chrome_unmanaged_mismatch",
            f"运行中的 Chrome 未通过本实例专用 profile 校验：{prof_detail}（拒绝操作）。",
        )

    rec_pid = int(ch_rec["pid"]) if ch_rec_alive and isinstance(ch_rec, dict) else None
    if hide_chrome_fn is _default_hide_chrome_window:
        ok_hide, hide_det = hide_chrome_fn(
            svc_eff.browser_cdp_port,
            profile_dir=svc_eff.browser_expected_profile,
            pid=rec_pid,
        )
    else:
        ok_hide, hide_det = hide_chrome_fn(svc_eff.browser_cdp_port)
    if not ok_hide:
        return _err("chrome_hide_failed", "chrome_hide_failed", f"收起专用 Chrome 窗口失败：{hide_det}")

    return (
        {
            "schema": "gemini-gateway/chrome/v1",
            "ok": True,
            "action": "hide",
            "state": "hidden",
            "cdp_port": svc_eff.browser_cdp_port,
            "pid": rec_pid,
            "profile_dir": str(Path(svc_eff.browser_expected_profile).resolve()),
            "detail": hide_det,
            "error": None,
        },
        EXIT_OK,
    )


def run_gateway_status(
    cfg: GatewayConfig,
    *,
    local_only: bool = False,
    run_probes: bool = False,
    check_cdp_fn: Callable[[int], tuple[bool, bool, str]] = _check_cdp_chrome,
    fetch_live_fn: Callable[..., tuple[bool, Optional[dict], Optional[dict]]] = _fetch_live_gateway,
    http_probe_fn: Callable[..., tuple[int, str, float, Optional[str]]] = _http_public_request,
    cmd_fn: Callable[..., tuple[int, str, str]] = _run_cmd,
) -> tuple[dict[str, Any], int]:
    """Extended `gemini-gateway status` preserving original top-level fields (Spec 4.10.3)."""
    storage = GatewayStorage(cfg.db_path)
    try:
        db_stats = storage.stats()
    finally:
        storage.close()
    tel = TelemetryEmitter(cfg.telemetry_events_path)
    snap = tel.status_snapshot()

    base_payload: dict[str, Any] = {
        "ok": True,
        "version": __version__,
        "instance_id": cfg.instance_id,
        "home_dir": str(cfg.home_dir),
        "master_token_exists": cfg.master_token_path.exists(),
        "telemetry_last_seq": snap.last_seq,
        **db_stats,
    }
    if local_only:
        return base_payload, EXIT_OK

    managed = load_managed_pids(cfg.home_dir)["services"]
    try:
        svc = load_service_config(cfg.home_dir)
    except ServiceConfigCorruptError:
        svc = ServiceConfig()
    perms_corrupt: Optional[str] = None
    try:
        perms = load_permissions(cfg.home_dir)
    except PermissionsCorruptError as exc:
        perms = PermissionsConfig(mode="readonly", source="corrupt")
        perms_corrupt = str(exc)
    entry_corrupt: Optional[str] = None
    try:
        entry = load_entry_config(cfg.home_dir)
    except EntryCorruptError as exc:
        entry = EntryConfig(mode="local")
        entry_corrupt = str(exc)

    if svc.cdp_port_configured:
        cdp_up, has_gem, _ = check_cdp_fn(svc.browser_cdp_port)
    else:
        cdp_up, has_gem = False, False

    live, health, live_perms = False, None, None
    if svc.port_configured:
        raw_live, raw_h, raw_p = fetch_live_fn(svc.port, timeout=1.5)
        if raw_live:
            exp_iid = cfg.instance_id
            exp_pp = os.path.normcase(str(permissions_path(cfg.home_dir).resolve()))
            pol_chk = (raw_p or {}).get("policy") if isinstance(raw_p, dict) else {}
            live_iid = (raw_h or {}).get("instance_id") if isinstance(raw_h, dict) else None
            if not live_iid and isinstance(pol_chk, dict):
                live_iid = pol_chk.get("instance_id")
            live_pp = pol_chk.get("perms_path") if isinstance(pol_chk, dict) else None
            id_mismatch = (
                (isinstance(live_iid, str) and live_iid.strip() and live_iid.strip() != exp_iid)
                or (
                    isinstance(live_pp, str)
                    and live_pp.strip()
                    and os.path.normcase(str(Path(live_pp).resolve())) != exp_pp
                )
            )
            if not id_mismatch:
                live, health, live_perms = raw_live, raw_h, raw_p

    pol = (live_perms or {}).get("policy") if isinstance(live_perms, dict) else {}
    active_mode = "readonly" if pol.get("mode") == "read_only" else pol.get("mode")
    restart_req = bool(live and active_mode and active_mode != perms.mode)

    probes_out: Optional[list[dict[str, Any]]] = None
    # S5: Query actual entry state read-only (never infer from stale last_probe!)
    entry_active, entry_active_detail = query_actual_entry_active(cfg.home_dir, entry, svc, cmd_fn=cmd_fn)
    if run_probes and entry.mode in ("tailscale", "domain") and entry.public_url:
        ok_p, probes_out, _ = run_four_probes(entry.public_url, http_fn=http_probe_fn)
        entry_active = ok_p
        entry_active_detail = "four_probes_ok" if ok_p else "four_probes_failed"

    ping_ts = _find_latest_audit_timestamp(cfg.audit_log_path, event_name="tool.receipt", tool_name="gateway_ping")
    paired = (db_stats["active_access_tokens"] > 0 or db_stats["active_refresh_tokens"] > 0) and ping_ts is not None

    gw_rec = managed.get("gateway") or {}
    ch_rec = managed.get("chrome") or {}
    eff_ws_path = svc.workspace_root or str(default_workspace_dir(cfg.home_dir))
    ws_exists = bool(eff_ws_path and Path(eff_ws_path).is_dir())

    service_block = {
        "chrome": {
            "cdp_port": (svc.browser_cdp_port if svc.cdp_port_configured else None),
            "expected_profile": svc.browser_expected_profile or str(default_chrome_profile_dir(cfg.home_dir)),
            "reachable": cdp_up,
            "has_gemini_target": has_gem,
            "pid": ch_rec.get("pid"),
            "owner": ch_rec.get("owner"),
            "lifecycle": ch_rec.get("lifecycle"),
            "managed": bool(isinstance(ch_rec.get("pid"), int) and is_pid_alive(ch_rec["pid"])),
        },
        "gateway": {
            "port": (svc.port if svc.port_configured else None),
            "running": live,
            "pid": gw_rec.get("pid"),
            "owner": gw_rec.get("owner"),
            "lifecycle": gw_rec.get("lifecycle"),
            "managed": bool(isinstance(gw_rec.get("pid"), int) and is_pid_alive(gw_rec["pid"])),
            "health": health,
            "tool_count": (health or {}).get("tool_count") if isinstance(health, dict) else None,
            "active_mode": active_mode,
        },
        "entry": {
            "mode": entry.mode,
            "public_url": entry.public_url,
            "actual_active": entry_active,
            "actual_detail": entry_active_detail,
            "last_probe": {"at": entry.last_probe_at, "ok": entry.last_probe_ok, "failed": list(entry.last_probe_failed)},
            "probes": probes_out,
            "corrupt": entry_corrupt,
        },
        "pair": {
            "paired": paired,
            "active_access_tokens": db_stats["active_access_tokens"],
            "active_refresh_tokens": db_stats["active_refresh_tokens"],
            "last_ping_receipt_at": _epoch_to_iso(ping_ts),
        },
        "workspace": {
            "configured": bool(svc.workspace_root),
            "path": svc.workspace_root,
            "path_exists": ws_exists,
        },
        "permissions": {
            "mode": active_mode or perms.mode,
            "persisted_mode": perms.mode,
            "source": perms.source,
            "restart_required": restart_req,
            "corrupt": perms_corrupt,
        },
    }

    entry_expected_ok = (entry.mode == "local") or (entry_active is True)
    healthy = bool(cdp_up and live and entry_expected_ok and not perms_corrupt and not entry_corrupt)
    base_payload["service"] = service_block
    base_payload["service_healthy"] = healthy
    return base_payload, (EXIT_OK if healthy else EXIT_ERROR)
