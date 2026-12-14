"""Block 7-7c B3 execution isolation for `--allow-exec` child processes.

Isolation ladder (Block 7c execution isolation):
  Tier 0 (`primary_untrusted_user`):
    Optional `LogonUser` + `CreateProcessAsUser` using an explicitly pre-provisioned
    local untrusted account (`exec_untrusted_user`), plus hardened Windows Job Object.
  Tier 1 (`fallback1_restricted_token_low_il`, Windows MAINLINE):
    `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)` +
    `SetTokenInformation(TokenIntegrityLevel, S-1-16-4096 [LOW_MANDATORY_LEVEL])` +
    `CreateProcessAsUser` (created SUSPENDED -> attached to hardened Job Object -> resumed) +
    dedicated Low-IL sandbox TEMP/TMP directory + hardened Job Object
    (`KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS`, `JOB_MEMORY`, `PROCESS_TIME`, `UI_RESTRICTIONS`).
    When running elevated on an Admin-only DACL directory (e.g., elevated `mkdtemp`),
    verifies directory readability via `AccessCheck` and falls back to `DISABLE_MAX_PRIVILEGE`
    + `LOW_MANDATORY_LEVEL` (still Low IL + all 22 non-ChangeNotify privileges stripped).
  Tier 2 (`fallback2_job_object_cpu_limit`):
    Standard `subprocess.Popen` attached to a hardened Job Object with
    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `JOB_OBJECT_LIMIT_PROCESS_TIME` (CPU limit) +
    memory/process/UI limits. Emits audit event `b3.exec_isolation_degraded`.
  Tier 3 (`fallback3_unisolated`):
    Standard `subprocess.Popen` (with POSIX `PR_SET_PDEATHSIG` on Linux) + warning log.
    Emits audit event `b3.exec_isolation_degraded`.

Honest security boundary note:
  Windows Low Integrity (`S-1-16-4096`) enforces Mandatory Integrity Control (`NO_WRITE_UP`),
  blocks privilege escalation (all admin/debug/backup/impersonation privileges stripped),
  blocks modifying `~/.ssh`, `~/.aws`, `~/.gitconfig`, `HKCU`/`HKLM` registry, and blocks
  `OpenProcess(PROCESS_ALL_ACCESS / PROCESS_VM_WRITE / PROCESS_CREATE_THREAD)` on higher-IL
  parent processes. For workspace usability (B3-F1), Fallback 1 applies a Low-IL writable
  Mandatory Label (`S:(ML;OICI;NW;;;LW)`) strictly to the workspace directory subtree while
  retaining Medium-IL (`S:(ML;OICI;NW;;;ME)`) protection on sensitive VCS/secret paths
  (`.git`, `.env`, etc.), and redirects `TEMP`/`TMP`/`USERPROFILE`/`HOME`/toolchain caches
  into the Low-IL sandbox temp directory.
  Because Fallback 1 shares the current user's SID, it does NOT block reading same-user
  Medium-IL files lacking a `NO_READ_UP` SACL, `OpenProcess(PROCESS_TERMINATE)` on same-user
  processes, nor outbound sockets without a separate OS user + firewall rule. Therefore
  `--allow-exec` MUST remain default OFF with `HIGH_RISK` warnings.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from typing import Any, Callable, Mapping, Optional
import uuid

from .audit import AuditLogger
from .path_jail import SENSITIVE_DIR_NAMES, is_sensitive_relpath

logger = logging.getLogger(__name__)

LOW_MANDATORY_LEVEL_SID = "S-1-16-4096"
DISABLE_MAX_PRIVILEGE = 0x1
LUA_TOKEN = 0x4
_TOKEN_INTEGRITY_LEVEL = 25
_SE_GROUP_INTEGRITY = 0x00000020
_TOKEN_ADJUST_SESSIONID = 0x0100

DEFAULT_JOB_ACTIVE_PROCESS_LIMIT = 32
DEFAULT_JOB_MEMORY_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
DEFAULT_CPU_TIME_LIMIT_S = 120


class ExecIsolationUnavailableError(RuntimeError):
    """Raised when all B3 isolation ladder tiers (including Tier 3 fallback) fail to spawn."""

    def __init__(
        self,
        message: str,
        *,
        tier: str = "fallback3_unisolated",
        reason: str = "",
        winerror: Optional[int] = None,
        attempts: tuple[dict[str, Any], ...] = (),
    ) -> None:
        super().__init__(message)
        self.tier = tier
        self.reason = reason or message
        self.winerror = winerror
        self.attempts = attempts


class _PreflightAccessError(PermissionError):
    """Structured Tier-1 preflight ACL failure carrying reason code and WinError."""

    def __init__(self, reason_code: str, message: str, *, winerror: int = 5) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.winerror = winerror


def _extract_winerror(exc: BaseException) -> Optional[int]:
    we = getattr(exc, "winerror", None)
    if isinstance(we, int):
        return we
    # pywintypes.error stores Win32 error code in args[0]
    if exc.args and isinstance(exc.args[0], int):
        return int(exc.args[0])
    return None


@dataclass(frozen=True)
class ExecIsolationInfo:
    """Observable isolation metadata returned with command/process receipts and audit events."""

    tier: str
    active: bool
    degraded: bool
    integrity_level: Optional[str] = None
    lua_token: bool = False
    privileges_stripped: bool = False
    job_object_assigned: bool = False
    job_limits: tuple[str, ...] = ()
    reason: Optional[str] = None
    workspace_writable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "active": self.active,
            "degraded": self.degraded,
            "integrity_level": self.integrity_level,
            "lua_token": self.lua_token,
            "privileges_stripped": self.privileges_stripped,
            "job_object_assigned": self.job_object_assigned,
            "job_limits": list(self.job_limits),
            "reason": self.reason,
            "workspace_writable": self.workspace_writable,
        }


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


class _GENERIC_MAPPING(ctypes.Structure):
    _fields_ = [
        ("GenericRead", wt.DWORD),
        ("GenericWrite", wt.DWORD),
        ("GenericExecute", wt.DWORD),
        ("GenericAll", wt.DWORD),
    ]


def _win32_advapi32() -> Any:
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.CreateRestrictedToken.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wt.HANDLE),
    ]
    adv.CreateRestrictedToken.restype = wt.BOOL
    adv.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertStringSidToSidW.restype = wt.BOOL
    adv.SetTokenInformation.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    adv.SetTokenInformation.restype = wt.BOOL
    adv.GetFileSecurityW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
    ]
    adv.GetFileSecurityW.restype = wt.BOOL
    adv.AccessCheck.argtypes = [
        ctypes.c_void_p,
        wt.HANDLE,
        wt.DWORD,
        ctypes.POINTER(_GENERIC_MAPPING),
        ctypes.c_void_p,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.BOOL),
    ]
    adv.AccessCheck.restype = wt.BOOL
    return adv


def _win32_local_free(ptr: Any) -> None:
    if not ptr:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p
        k32.LocalFree(ptr)
    except Exception:
        pass


def _token_has_file_access(
    adv: Any,
    primary_token_int: int,
    path: Path,
    desired_access: int,
) -> bool:
    """Return True if the given primary token has `desired_access` on `path`."""
    import win32api  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    imp_tok = win32security.DuplicateToken(primary_token_int, win32security.SecurityImpersonation)
    try:
        sec_info = 0x1 | 0x2 | 0x4  # OWNER | GROUP | DACL
        needed = wt.DWORD(0)
        adv.GetFileSecurityW(str(path), sec_info, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return False
        sd_buf = ctypes.create_string_buffer(needed.value)
        if not adv.GetFileSecurityW(str(path), sec_info, sd_buf, needed.value, ctypes.byref(needed)):
            return False
        gm = _GENERIC_MAPPING(0x00120089, 0x00120116, 0x001200A0, 0x001F01FF)
        priv_buf = ctypes.create_string_buffer(256)
        priv_len = wt.DWORD(256)
        granted = wt.DWORD(0)
        status = wt.BOOL(0)
        ok = adv.AccessCheck(
            sd_buf,
            int(imp_tok),
            desired_access,
            ctypes.byref(gm),
            priv_buf,
            ctypes.byref(priv_len),
            ctypes.byref(granted),
            ctypes.byref(status),
        )
        return bool(ok and status.value)
    finally:
        win32api.CloseHandle(imp_tok)


def _token_can_read_dir(adv: Any, primary_token_int: int, path: Path) -> bool:
    """Return True if the given primary token has FILE_GENERIC_READ access to `path`."""
    return _token_has_file_access(adv, primary_token_int, path, 0x00120089)


def _resolve_venv_trampoline_target(exe_path: Path) -> Optional[Path]:
    """If `exe_path` is a Windows Python venv trampoline, return its underlying base executable."""
    try:
        cfg_path = exe_path.parent.parent / "pyvenv.cfg"
        if not cfg_path.is_file():
            return None
        for raw_line in cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" not in raw_line:
                continue
            k, v = raw_line.split("=", 1)
            if k.strip().lower() == "home":
                home_dir = Path(v.strip())
                candidate = home_dir / exe_path.name
                if candidate.is_file() and candidate.resolve() != exe_path.resolve():
                    return candidate
                py_candidate = home_dir / "python.exe"
                if py_candidate.is_file() and py_candidate.resolve() != exe_path.resolve():
                    return py_candidate
    except Exception:
        return None
    return None


def _token_can_execute_file(
    adv: Any,
    primary_token_int: int,
    exe_path: Path,
) -> tuple[bool, Optional[Path]]:
    """Return `(True, None)` if token has FILE_GENERIC_READ|FILE_GENERIC_EXECUTE on `exe_path`
    (and its venv base interpreter if `exe_path` is a venv trampoline); else `(False, denied_path)`.
    """
    desired = 0x001200A9  # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
    if not _token_has_file_access(adv, primary_token_int, exe_path, desired):
        return False, exe_path
    trampoline_target = _resolve_venv_trampoline_target(exe_path)
    if trampoline_target is not None:
        if not _token_has_file_access(adv, primary_token_int, trampoline_target, desired):
            return False, trampoline_target
    return True, None


def _is_reparse_point_nt(path: Path) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400) or os.path.islink(path)
    except OSError:
        return False


def _get_label_sddl(path: Path) -> str:
    import win32security  # type: ignore[import-untyped]

    try:
        sd = win32security.GetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.LABEL_SECURITY_INFORMATION,
        )
        return str(
            win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                sd,
                win32security.SDDL_REVISION_1,
                win32security.LABEL_SECURITY_INFORMATION,
            )
            or ""
        )
    except Exception:
        return ""


def _ensure_workspace_low_il_writable(workspace_dir: Path) -> bool:
    """B3-F1: Apply Low Mandatory Label (`S:(ML;OICI;NW;;;LW)`) strictly to the workspace subtree
    so Fallback 1 Low-IL child processes can read & write workspace files/artifacts, while
    explicitly preserving Medium-IL (`S:(ML;OICI;NW;;;ME)`) protection on sensitive VCS/secret
    entries (`.git`, `.env`, etc.) inside the workspace.

    Note: `SetNamedSecurityInfo` does NOT follow Windows junctions, and we additionally refuse
    to label any reparse point directly.
    """
    if os.name != "nt":
        return True
    if not workspace_dir.exists() or not workspace_dir.is_dir() or _is_reparse_point_nt(workspace_dir):
        return False
    try:
        import win32security  # type: ignore[import-untyped]

        current_sddl = _get_label_sddl(workspace_dir)
        has_low_oici = (
            ("OICI" in current_sddl)
            and (";;;LW)" in current_sddl or f";;;{LOW_MANDATORY_LEVEL_SID})" in current_sddl)
        )
        if not has_low_oici:
            sd_low = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                "S:(ML;OICI;NW;;;LW)",
                win32security.SDDL_REVISION_1,
            )
            sacl_low = sd_low.GetSecurityDescriptorSacl()
            win32security.SetNamedSecurityInfo(
                str(workspace_dir),
                win32security.SE_FILE_OBJECT,
                win32security.LABEL_SECURITY_INFORMATION,
                None,
                None,
                None,
                sacl_low,
            )

        # Keep sensitive VCS/secret dirs (.git, .svn, .ssh, ...) and top-level secret files (.env, ...)
        # at Medium IL so Low-IL workspace code CANNOT tamper with `.git/config`, `.git/hooks`, or `.env`.
        sd_med_dir = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "S:(ML;OICI;NW;;;ME)",
            win32security.SDDL_REVISION_1,
        )
        sacl_med_dir = sd_med_dir.GetSecurityDescriptorSacl()
        sd_med_file = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "S:(ML;;NW;;;ME)",
            win32security.SDDL_REVISION_1,
        )
        sacl_med_file = sd_med_file.GetSecurityDescriptorSacl()

        try:
            entries = list(workspace_dir.iterdir())
        except OSError:
            entries = []
        for entry in entries:
            if _is_reparse_point_nt(entry):
                continue
            name_lower = entry.name.lower()
            if entry.is_dir() and name_lower in SENSITIVE_DIR_NAMES:
                ent_sddl = _get_label_sddl(entry)
                if ";;;ME)" not in ent_sddl and ";;;S-1-16-8192)" not in ent_sddl:
                    try:
                        win32security.SetNamedSecurityInfo(
                            str(entry),
                            win32security.SE_FILE_OBJECT,
                            win32security.LABEL_SECURITY_INFORMATION,
                            None,
                            None,
                            None,
                            sacl_med_dir,
                        )
                    except Exception:
                        pass
            elif entry.is_file() and is_sensitive_relpath(entry.name):
                ent_sddl = _get_label_sddl(entry)
                if ";;;ME)" not in ent_sddl and ";;;S-1-16-8192)" not in ent_sddl:
                    try:
                        win32security.SetNamedSecurityInfo(
                            str(entry),
                            win32security.SE_FILE_OBJECT,
                            win32security.LABEL_SECURITY_INFORMATION,
                            None,
                            None,
                            None,
                            sacl_med_file,
                        )
                    except Exception:
                        pass
        return True
    except Exception as exc:
        logger.warning("B3-F1: failed to apply Low-IL writable label on workspace %s: %s", workspace_dir, exc)
        return False


def _create_low_il_sandbox_temp_dir() -> Path:
    """Create a dedicated temp directory writable by a Low-IL restricted token (S-1-16-4096)."""
    import win32api  # type: ignore[import-untyped]
    import win32con  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    base_tmp = Path(tempfile.gettempdir())
    sandbox_dir = base_tmp / f"gw_b3_low_{uuid.uuid4().hex[:12]}"
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    # Grant the current user's own SID Full Control (so LUA_TOKEN works even when parent is elevated)
    # alongside SYSTEM and Administrators, then stamp Low Mandatory Integrity Label on SACL.
    h_tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        user_sid, _ = win32security.GetTokenInformation(h_tok, win32security.TokenUser)
    finally:
        win32api.CloseHandle(h_tok)

    dacl = win32security.ACL()
    inherit_flags = win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
    file_all_access = 0x001F01FF  # ntsecuritycon.FILE_ALL_ACCESS
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, inherit_flags, file_all_access, user_sid
    )
    sys_sid = win32security.ConvertStringSidToSid("S-1-5-18")
    admin_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, inherit_flags, file_all_access, sys_sid
    )
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, inherit_flags, file_all_access, admin_sid
    )
    win32security.SetNamedSecurityInfo(
        str(sandbox_dir),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )

    sd_label = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        "S:(ML;OICI;NW;;;LW)",
        win32security.SDDL_REVISION_1,
    )
    sacl = sd_label.GetSecurityDescriptorSacl()
    win32security.SetNamedSecurityInfo(
        str(sandbox_dir),
        win32security.SE_FILE_OBJECT,
        win32security.LABEL_SECURITY_INFORMATION,
        None,
        None,
        None,
        sacl,
    )
    return sandbox_dir


def _build_restricted_low_il_token(
    cwd: Path,
    executable: Optional[Path] = None,
) -> tuple[int, bool, Optional[str]]:
    """Create a Low-IL restricted primary token with preflight AccessCheck on `cwd` and `executable`.

    Returns `(token_handle_int, lua_token_enabled, note_or_none)`.
    Caller must close `token_handle_int` via `win32api.CloseHandle`.
    """
    import win32api  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    adv = _win32_advapi32()
    h_tok = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_DUPLICATE
        | win32security.TOKEN_ASSIGN_PRIMARY
        | win32security.TOKEN_QUERY
        | win32security.TOKEN_ADJUST_DEFAULT
        | _TOKEN_ADJUST_SESSIONID,
    )

    def _make(flags: int) -> int:
        h_restricted = wt.HANDLE()
        ok = adv.CreateRestrictedToken(
            int(h_tok),
            flags,
            0,
            None,
            0,
            None,
            0,
            None,
            ctypes.byref(h_restricted),
        )
        if not ok or not h_restricted.value:
            err = ctypes.get_last_error()
            raise OSError(f"CreateRestrictedToken(flags={flags:#x}) failed: WinError {err}")

        p_low_sid = ctypes.c_void_p()
        if not adv.ConvertStringSidToSidW(LOW_MANDATORY_LEVEL_SID, ctypes.byref(p_low_sid)):
            err = ctypes.get_last_error()
            win32api.CloseHandle(int(h_restricted.value))
            raise OSError(f"ConvertStringSidToSidW(LOW) failed: WinError {err}")
        try:
            tml = _TOKEN_MANDATORY_LABEL()
            tml.Label.Sid = p_low_sid
            tml.Label.Attributes = _SE_GROUP_INTEGRITY
            if not adv.SetTokenInformation(
                h_restricted, _TOKEN_INTEGRITY_LEVEL, ctypes.byref(tml), ctypes.sizeof(tml)
            ):
                err = ctypes.get_last_error()
                win32api.CloseHandle(int(h_restricted.value))
                raise OSError(f"SetTokenInformation(LOW_MANDATORY_LEVEL) failed: WinError {err}")
        finally:
            _win32_local_free(p_low_sid)
        return int(h_restricted.value)

    try:
        # Prefer full LUA_TOKEN | DISABLE_MAX_PRIVILEGE + LOW_MANDATORY_LEVEL.
        lua_tok = _make(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)
        lua_cwd_ok = _token_can_read_dir(adv, lua_tok, cwd)
        lua_exe_ok, denied_exe = (
            _token_can_execute_file(adv, lua_tok, executable)
            if executable is not None and executable.is_file()
            else (True, None)
        )
        if lua_cwd_ok and lua_exe_ok:
            return lua_tok, True, None

        # Elevated Admin edge case (e.g. mkdtemp/pytest tmp_path owned by Administrators without user ACE):
        # keep DISABLE_MAX_PRIVILEGE + LOW_MANDATORY_LEVEL so MIC NO_WRITE_UP & privilege stripping hold.
        win32api.CloseHandle(lua_tok)
        nolua_tok = _make(DISABLE_MAX_PRIVILEGE)
        nolua_cwd_ok = _token_can_read_dir(adv, nolua_tok, cwd)
        nolua_exe_ok, nolua_denied_exe = (
            _token_can_execute_file(adv, nolua_tok, executable)
            if executable is not None and executable.is_file()
            else (True, None)
        )
        if nolua_cwd_ok and nolua_exe_ok:
            note = "admin_owned_cwd_acl_fallback" if not lua_cwd_ok else "admin_owned_exe_acl_fallback"
            return nolua_tok, False, note
        win32api.CloseHandle(nolua_tok)
        if not nolua_exe_ok:
            target_exe = nolua_denied_exe or denied_exe or executable
            raise _PreflightAccessError(
                "executable_acl_denied",
                f"executable_acl_denied: restricted low-IL token lacks FILE_EXECUTE on {target_exe}",
                winerror=5,
            )
        raise _PreflightAccessError(
            "cwd_acl_denied",
            f"cwd_acl_denied: restricted low-IL token cannot access cwd: {cwd}",
            winerror=5,
        )
    finally:
        win32api.CloseHandle(h_tok)


def _inject_pytest_sandbox_cache_dir(
    program: str,
    argv: list[str],
    sandbox_tmp: Path,
    cwd: Path,
) -> list[str]:
    """Avoid Python 3.13 `tempfile.mkdtemp(dir=medium_il_ws)` infinite retry under Low IL.

    Redirects pytest's `.pytest_cache` into the Low-IL sandbox temp dir and pins `--rootdir`
    to `cwd` (preventing parent-directory conftest/ini traversal outside the workspace).
    """
    is_pytest_cmd = (program == "pytest") or (
        program == "python" and len(argv) >= 3 and argv[1] == "-m" and argv[2] == "pytest"
    )
    if not is_pytest_cmd:
        return list(argv)
    extra: list[str] = []
    if not any("cache_dir" in tok for tok in argv):
        cache_path = str(sandbox_tmp / "pytest_cache")
        extra.extend(["-o", f"cache_dir={cache_path}"])
    if not any(tok == "--rootdir" or tok.startswith("--rootdir=") for tok in argv):
        extra.extend(["--rootdir", str(cwd)])
    if not extra:
        return list(argv)
    if len(argv) >= 3 and argv[1] == "-m" and argv[2] == "pytest":
        return [argv[0], "-m", "pytest", *extra, *argv[3:]]
    return [argv[0], *extra, *argv[1:]]


class _RestrictedPopen:
    """Minimal `subprocess.Popen`-compatible wrapper around a Win32 `CreateProcessAsUser` process."""

    def __init__(
        self,
        *,
        args: list[str],
        h_proc: Any,
        pid: int,
        stdout: Any,
        stderr: Any,
        sandbox_temp_dir: Optional[Path] = None,
    ) -> None:
        self.args = args
        self._h_proc_obj = h_proc
        self._handle = int(h_proc)
        self.pid = int(pid)
        self.stdin = None
        self.stdout = stdout
        self.stderr = stderr
        self.returncode: Optional[int] = None
        self._sandbox_temp_dir = sandbox_temp_dir
        self._lock = threading.Lock()
        self._closed = False

    def _cleanup_sandbox_dir(self) -> None:
        sd = self._sandbox_temp_dir
        if sd is not None:
            self._sandbox_temp_dir = None
            shutil.rmtree(sd, ignore_errors=True)

    def _close_proc_handle(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                if self._h_proc_obj is not None:
                    self._h_proc_obj.Close()
            except Exception:
                pass
            self._h_proc_obj = None

    def poll(self) -> Optional[int]:
        with self._lock:
            if self.returncode is not None:
                return self.returncode
            if self._h_proc_obj is None:
                return self.returncode
            import win32event  # type: ignore[import-untyped]
            import win32process  # type: ignore[import-untyped]

            res = win32event.WaitForSingleObject(self._h_proc_obj, 0)
            if res == win32event.WAIT_OBJECT_0:
                self.returncode = int(win32process.GetExitCodeProcess(self._h_proc_obj))
                self._close_proc_handle()
                self._cleanup_sandbox_dir()
            return self.returncode

    def wait(self, timeout: Optional[float] = None) -> int:
        with self._lock:
            if self.returncode is not None:
                return self.returncode
            h_proc = self._h_proc_obj
        if h_proc is None:
            return int(self.returncode or 0)

        import win32event  # type: ignore[import-untyped]
        import win32process  # type: ignore[import-untyped]

        timeout_ms = win32event.INFINITE if timeout is None else max(0, int(float(timeout) * 1000))
        res = win32event.WaitForSingleObject(h_proc, timeout_ms)
        if res == win32event.WAIT_TIMEOUT:
            raise subprocess.TimeoutExpired(self.args, timeout if timeout is not None else 0.0)
        with self._lock:
            if self.returncode is None and self._h_proc_obj is not None:
                self.returncode = int(win32process.GetExitCodeProcess(self._h_proc_obj))
                self._close_proc_handle()
                self._cleanup_sandbox_dir()
            return int(self.returncode if self.returncode is not None else 0)

    def kill(self) -> None:
        with self._lock:
            if self.returncode is not None or self._h_proc_obj is None:
                return
            try:
                import win32process  # type: ignore[import-untyped]

                win32process.TerminateProcess(self._h_proc_obj, 1)
            except Exception:
                pass

    def terminate(self) -> None:
        self.kill()

    def __del__(self) -> None:
        try:
            self._close_proc_handle()
            self._cleanup_sandbox_dir()
        except Exception:
            pass


def _spawn_win32_with_token(
    *,
    token_handle: int,
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    merge_stderr: bool,
    job: Any,
    sandbox_temp_dir: Optional[Path],
) -> _RestrictedPopen:
    """Create a suspended Windows process under `token_handle`, bind it to `job`, and resume it."""
    import msvcrt
    import win32api  # type: ignore[import-untyped]
    import win32con  # type: ignore[import-untyped]
    import win32file  # type: ignore[import-untyped]
    import win32pipe  # type: ignore[import-untyped]
    import win32process  # type: ignore[import-untyped]
    import win32security  # type: ignore[import-untyped]

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.bInheritHandle = True

    curr_proc = win32api.GetCurrentProcess()
    r_out, w_out = win32pipe.CreatePipe(sa, 0)
    win32api.SetHandleInformation(r_out, win32con.HANDLE_FLAG_INHERIT, 0)
    r_err = None
    w_err = None
    nul_in = None
    try:
        if merge_stderr:
            w_err = win32api.DuplicateHandle(
                curr_proc, w_out, curr_proc, 0, True, win32con.DUPLICATE_SAME_ACCESS
            )
        else:
            r_err, w_err = win32pipe.CreatePipe(sa, 0)
            win32api.SetHandleInformation(r_err, win32con.HANDLE_FLAG_INHERIT, 0)

        nul_in = win32file.CreateFile(
            "NUL",
            win32con.GENERIC_READ,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
            sa,
            win32con.OPEN_EXISTING,
            0,
            None,
        )

        si = win32process.STARTUPINFO()
        si.dwFlags = win32con.STARTF_USESTDHANDLES
        si.hStdInput = nul_in
        si.hStdOutput = w_out
        si.hStdError = w_err

        cmdline = subprocess.list2cmdline(argv)
        creation_flags = (
            win32con.CREATE_NEW_PROCESS_GROUP
            | win32con.CREATE_SUSPENDED
            | win32con.CREATE_UNICODE_ENVIRONMENT
        )
        h_proc, h_thread, pid, _tid = win32process.CreateProcessAsUser(
            token_handle,
            None,
            cmdline,
            None,
            None,
            True,
            creation_flags,
            env,
            str(cwd),
            si,
        )
        try:
            if job is not None:
                if not job.assign_handle(int(h_proc)):
                    raise RuntimeError("AssignProcessToJobObject failed for isolated process")
            win32process.ResumeThread(h_thread)
        except Exception:
            try:
                win32process.TerminateProcess(h_proc, 1)
            except Exception:
                pass
            h_proc.Close()
            raise
        finally:
            h_thread.Close()
    except Exception:
        for h in (r_out, r_err):
            if h is not None:
                try:
                    h.Close()
                except Exception:
                    pass
        raise
    finally:
        for h in (w_out, w_err, nul_in):
            if h is not None:
                try:
                    h.Close()
                except Exception:
                    pass

    out_fd = msvcrt.open_osfhandle(r_out.Detach(), os.O_RDONLY)
    stdout_file = os.fdopen(out_fd, "rb", buffering=0)
    stderr_file = None
    if r_err is not None:
        err_fd = msvcrt.open_osfhandle(r_err.Detach(), os.O_RDONLY)
        stderr_file = os.fdopen(err_fd, "rb", buffering=0)

    return _RestrictedPopen(
        args=argv,
        h_proc=h_proc,
        pid=pid,
        stdout=stdout_file,
        stderr=stderr_file,
        sandbox_temp_dir=sandbox_temp_dir,
    )


def spawn_isolated_exec_process(
    *,
    program: str,
    argv: list[str],
    cwd: Path,
    env: Mapping[str, str],
    merge_stderr: bool,
    cpu_time_limit_s: Optional[int],
    job_factory: Callable[..., Any],
    posix_preexec_fn: Optional[Callable[[], None]] = None,
    audit: Optional[AuditLogger] = None,
    untrusted_user: Optional[str] = None,
    untrusted_password: Optional[str] = None,
    untrusted_domain: str = ".",
    force_tier: Optional[str] = None,
    workspace_root: Optional[Path] = None,
) -> tuple[Any, Any, ExecIsolationInfo]:
    """Spawn a workspace-code-executing child process using the B3 isolation degrade ladder.

    Returns `(proc, job, isolation_info)`.
    Emits `b3.exec_isolation_active` (Tier 0/1) or `b3.exec_isolation_degraded` (Tier 2/3,
    including on total launch failure) when `audit` is provided.
    Raises `ExecIsolationUnavailableError` if all tiers fail to launch (never leaks raw WinError).
    """
    eff_cpu_limit = cpu_time_limit_s if cpu_time_limit_s is not None else DEFAULT_CPU_TIME_LIMIT_S
    degrade_reasons: list[str] = []
    attempts: list[dict[str, Any]] = []
    ws_target = workspace_root if workspace_root is not None else cwd
    exe_path = Path(argv[0]) if argv else None

    def _last_winerror() -> Optional[int]:
        for att in reversed(attempts):
            if att.get("winerror") is not None:
                return int(att["winerror"])
        return None

    # ------------------------------------------------------------------
    # Tier 0 (Primary): Optional explicit untrusted local user (Windows)
    # ------------------------------------------------------------------
    if (
        os.name == "nt"
        and force_tier in (None, "primary_untrusted_user")
        and untrusted_user
        and untrusted_password
    ):
        job = None
        h_user_tok = None
        try:
            import win32api  # type: ignore[import-untyped]
            import win32con  # type: ignore[import-untyped]
            import win32security  # type: ignore[import-untyped]

            h_user_tok = win32security.LogonUser(
                untrusted_user,
                untrusted_domain or ".",
                untrusted_password,
                win32con.LOGON32_LOGON_INTERACTIVE,
                win32con.LOGON32_PROVIDER_DEFAULT,
            )
            job = job_factory(
                hardened=True,
                cpu_time_limit_s=eff_cpu_limit,
                active_process_limit=DEFAULT_JOB_ACTIVE_PROCESS_LIMIT,
                job_memory_bytes=DEFAULT_JOB_MEMORY_BYTES,
                ui_restrictions=True,
            )
            proc = _spawn_win32_with_token(
                token_handle=int(h_user_tok),
                argv=list(argv),
                cwd=cwd,
                env=dict(env),
                merge_stderr=merge_stderr,
                job=job,
                sandbox_temp_dir=None,
            )
            info = ExecIsolationInfo(
                tier="primary_untrusted_user",
                active=True,
                degraded=False,
                integrity_level="untrusted_user",
                lua_token=True,
                privileges_stripped=True,
                job_object_assigned=job is not None,
                job_limits=tuple(getattr(job, "applied_limits", ())) if job is not None else (),
                reason=None,
                workspace_writable=True,
            )
            if audit is not None:
                audit.log(
                    "b3.exec_isolation_active",
                    ok=True,
                    actor="system",
                    detail={"program": program, "pid": proc.pid, **info.to_dict()},
                )
            return proc, job, info
        except Exception as exc:
            we = _extract_winerror(exc)
            reason_str = f"primary_untrusted_user_failed: {exc}"
            degrade_reasons.append(reason_str)
            attempts.append({"tier": "primary_untrusted_user", "reason": reason_str, "winerror": we})
            if job is not None:
                job.close()
        finally:
            if h_user_tok is not None:
                try:
                    import win32api  # type: ignore[import-untyped]

                    win32api.CloseHandle(h_user_tok)
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Tier 1 (Fallback 1 — MAINLINE): CreateRestrictedToken + LOW IL + Job Object
    # ------------------------------------------------------------------
    if os.name == "nt" and force_tier in (None, "fallback1_restricted_token_low_il"):
        job = None
        h_restricted_int: Optional[int] = None
        sandbox_tmp: Optional[Path] = None
        try:
            h_restricted_int, lua_enabled, note = _build_restricted_low_il_token(cwd, executable=exe_path)
            ws_writable = _ensure_workspace_low_il_writable(ws_target)
            if ws_writable and cwd.resolve() != ws_target.resolve():
                _ensure_workspace_low_il_writable(cwd)
            sandbox_tmp = _create_low_il_sandbox_temp_dir()
            home_sb = sandbox_tmp / "home"
            appdata_roaming = home_sb / "AppData" / "Roaming"
            appdata_local = home_sb / "AppData" / "Local"
            cache_sb = sandbox_tmp / "cache"
            for d in (home_sb, appdata_roaming, appdata_local, cache_sb):
                d.mkdir(parents=True, exist_ok=True)
            child_env = dict(env)
            child_env["TEMP"] = str(sandbox_tmp)
            child_env["TMP"] = str(sandbox_tmp)
            child_env["USERPROFILE"] = str(home_sb)
            child_env["HOME"] = str(home_sb)
            child_env["APPDATA"] = str(appdata_roaming)
            child_env["LOCALAPPDATA"] = str(appdata_local)
            child_env["XDG_CACHE_HOME"] = str(cache_sb)
            child_env["GOCACHE"] = str(cache_sb / "go")
            child_env["CARGO_HOME"] = str(cache_sb / "cargo")
            child_env["NPM_CONFIG_CACHE"] = str(cache_sb / "npm")
            child_argv = _inject_pytest_sandbox_cache_dir(program, list(argv), sandbox_tmp, cwd)

            job = job_factory(
                hardened=True,
                cpu_time_limit_s=eff_cpu_limit,
                active_process_limit=DEFAULT_JOB_ACTIVE_PROCESS_LIMIT,
                job_memory_bytes=DEFAULT_JOB_MEMORY_BYTES,
                ui_restrictions=True,
            )
            if job is None:
                raise RuntimeError("hardened Job Object creation failed")

            proc = _spawn_win32_with_token(
                token_handle=h_restricted_int,
                argv=child_argv,
                cwd=cwd,
                env=child_env,
                merge_stderr=merge_stderr,
                job=job,
                sandbox_temp_dir=sandbox_tmp,
            )
            sandbox_tmp = None  # ownership transferred to _RestrictedPopen
            info = ExecIsolationInfo(
                tier="fallback1_restricted_token_low_il",
                active=True,
                degraded=False,
                integrity_level=LOW_MANDATORY_LEVEL_SID,
                lua_token=lua_enabled,
                privileges_stripped=True,
                job_object_assigned=True,
                job_limits=tuple(getattr(job, "applied_limits", ())),
                reason=note,
                workspace_writable=ws_writable,
            )
            if audit is not None:
                audit.log(
                    "b3.exec_isolation_active",
                    ok=True,
                    actor="system",
                    detail={"program": program, "pid": proc.pid, **info.to_dict()},
                )
            return proc, job, info
        except Exception as exc:
            we = _extract_winerror(exc)
            if isinstance(exc, _PreflightAccessError):
                reason_str = str(exc)
            else:
                reason_str = f"fallback1_restricted_token_failed: {exc}"
            degrade_reasons.append(reason_str)
            attempts.append(
                {
                    "tier": "fallback1_restricted_token_low_il",
                    "reason": reason_str,
                    "winerror": we,
                }
            )
            if job is not None:
                job.close()
            if sandbox_tmp is not None:
                shutil.rmtree(sandbox_tmp, ignore_errors=True)
        finally:
            if h_restricted_int is not None:
                try:
                    import win32api  # type: ignore[import-untyped]

                    win32api.CloseHandle(h_restricted_int)
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Tier 2 (Fallback 2): Job Object + CPU time / memory / process limits
    # ------------------------------------------------------------------
    if os.name == "nt" and force_tier in (None, "fallback2_job_object_cpu_limit"):
        job = job_factory(
            hardened=True,
            cpu_time_limit_s=eff_cpu_limit,
            active_process_limit=DEFAULT_JOB_ACTIVE_PROCESS_LIMIT,
            job_memory_bytes=DEFAULT_JOB_MEMORY_BYTES,
            ui_restrictions=True,
        )
        if job is not None:
            popen_kwargs: dict[str, Any] = {
                "cwd": str(cwd),
                "env": dict(env),
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                "shell": False,
                "creationflags": subprocess.CREATE_NEW_PROCESS_GROUP,
            }
            if merge_stderr:
                popen_kwargs["bufsize"] = 0
            try:
                proc = subprocess.Popen(list(argv), **popen_kwargs)
            except Exception as exc:
                we = _extract_winerror(exc)
                reason_str = f"fallback2_launch_failed: {exc}"
                degrade_reasons.append(reason_str)
                attempts.append(
                    {
                        "tier": "fallback2_job_object_cpu_limit",
                        "reason": reason_str,
                        "winerror": we,
                    }
                )
                job.close()
                proc = None
            if proc is not None:
                if job.assign(proc):
                    reason = "; ".join(degrade_reasons) if degrade_reasons else (
                        f"forced_tier={force_tier}" if force_tier else "restricted_token_unavailable"
                    )
                    info = ExecIsolationInfo(
                        tier="fallback2_job_object_cpu_limit",
                        active=False,
                        degraded=True,
                        integrity_level=None,
                        lua_token=False,
                        privileges_stripped=False,
                        job_object_assigned=True,
                        job_limits=tuple(getattr(job, "applied_limits", ())),
                        reason=reason,
                        workspace_writable=True,
                    )
                    logger.warning(
                        "B3 exec isolation degraded to %s for %s (pid=%s): %s",
                        info.tier,
                        program,
                        proc.pid,
                        reason,
                    )
                    if audit is not None:
                        detail: dict[str, Any] = {"program": program, "pid": proc.pid, **info.to_dict()}
                        we = _last_winerror()
                        if we is not None:
                            detail["winerror"] = we
                        if attempts:
                            detail["attempts"] = attempts
                        audit.log(
                            "b3.exec_isolation_degraded",
                            ok=True,
                            actor="system",
                            detail=detail,
                        )
                    return proc, job, info
                job.close()
                degrade_reasons.append("fallback2_job_assign_failed")
                attempts.append(
                    {
                        "tier": "fallback2_job_object_cpu_limit",
                        "reason": "fallback2_job_assign_failed",
                        "winerror": None,
                    }
                )
        else:
            degrade_reasons.append("fallback2_job_create_failed")
            attempts.append(
                {
                    "tier": "fallback2_job_object_cpu_limit",
                    "reason": "fallback2_job_create_failed",
                    "winerror": None,
                }
            )

    # ------------------------------------------------------------------
    # Tier 3 (Fallback 3): Unisolated + mandatory warning & degraded audit
    # ------------------------------------------------------------------
    popen_kwargs = {
        "cwd": str(cwd),
        "env": dict(env),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        "shell": False,
    }
    if merge_stderr:
        popen_kwargs["bufsize"] = 0
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    elif posix_preexec_fn is not None:
        popen_kwargs["preexec_fn"] = posix_preexec_fn

    try:
        proc = subprocess.Popen(list(argv), **popen_kwargs)
    except Exception as exc:
        we = _extract_winerror(exc)
        reason_str = f"fallback3_launch_failed: {exc}"
        degrade_reasons.append(reason_str)
        attempts.append(
            {
                "tier": "fallback3_unisolated",
                "reason": reason_str,
                "winerror": we,
            }
        )
        combined_reason = "; ".join(degrade_reasons)
        logger.warning(
            "B3 exec isolation UNAVAILABLE (all tiers failed) for %s: %s",
            program,
            combined_reason,
        )
        if audit is not None:
            audit.log(
                "b3.exec_isolation_degraded",
                ok=False,
                actor="system",
                detail={
                    "program": program,
                    "pid": None,
                    "tier": "fallback3_unisolated",
                    "active": False,
                    "degraded": True,
                    "reason": combined_reason,
                    "winerror": we,
                    "attempts": attempts,
                },
            )
        raise ExecIsolationUnavailableError(
            f"failed to launch {program!r} across all B3 isolation tiers (winerror={we}): {combined_reason}",
            tier="fallback3_unisolated",
            reason=combined_reason,
            winerror=we,
            attempts=tuple(attempts),
        ) from exc

    reason = "; ".join(degrade_reasons) if degrade_reasons else (
        f"forced_tier={force_tier}" if force_tier else f"unsupported_platform:{os.name}"
    )
    info = ExecIsolationInfo(
        tier="fallback3_unisolated",
        active=False,
        degraded=True,
        integrity_level=None,
        lua_token=False,
        privileges_stripped=False,
        job_object_assigned=False,
        job_limits=(),
        reason=reason,
        workspace_writable=True,
    )
    logger.warning(
        "B3 exec isolation DEGRADED to %s (NO SANDBOX) for %s (pid=%s): %s",
        info.tier,
        program,
        proc.pid,
        reason,
    )
    if audit is not None:
        detail = {"program": program, "pid": proc.pid, **info.to_dict()}
        we = _last_winerror()
        if we is not None:
            detail["winerror"] = we
        if attempts:
            detail["attempts"] = attempts
        audit.log(
            "b3.exec_isolation_degraded",
            ok=True,
            actor="system",
            detail=detail,
        )
    return proc, None, info
