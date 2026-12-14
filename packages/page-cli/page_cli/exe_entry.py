"""Independent exe entrypoint (`gemini-page-cli.exe`, Spec Section 7).

Browser & gateway lifecycle modes:
1. Default foreground REPL mode (`gemini-page-cli.exe`, no args / double-click):
   - Rejects non-TTY with exit 64 immediately (never hangs waiting for input).
   - Pre-checks portable directory writability & git-repo boundary.
   - Enforces Windows named mutex single instance `Local\\gemini-page-cli-shell-<sha256(home)[:16]>`.
   - Auto-initializes default relative-path configs (`./workspace`, `./chrome-profile`) and independent free ports
     on first run without prompting (NEVER writes `permissions.json`).
   - If this instance already has a running background daemon (`--background`), explicitly reuses it and NEVER
     stops it when this terminal closes.
   - Otherwise starts dedicated Chrome silently (`hidden`, zero visible window / zero taskbar flash) + local gateway bound to this
     terminal's lifetime via graceful cleanup (`Browser.close` + gateway stop), Win32 `SetConsoleCtrlHandler`,
     and a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`). Closing REPL, Ctrl+C, startup failure
     exit, or closing the console window leaves ZERO residual Chrome/gateway processes while preserving
     `chrome-profile/` login state.
2. General background daemon mode (`gemini-page-cli.exe --background` / `start --background`):
   - Starts detached dedicated Chrome silently (`hidden`, zero visible window / zero taskbar flash)
     and detached local gateway (`CREATE_BREAKAWAY_FROM_JOB`) that keep running after the launching terminal closes.
   - Refuses to start if this instance already has an active foreground REPL session (modes never cross).
   - Bring Chrome to foreground on demand by double-clicking `open-login-window.bat` or running
     `.\\gemini-page-cli.exe show-chrome` (or `.\\gemini-page-cli.exe start --show-chrome`) in the bundle dir,
     hide it back with `.\\gemini-page-cli.exe hide-chrome`, and stop cleanly with `.\\gemini-page-cli.exe stop`
     (or `.\\gemini-gateway.exe stop`).
3. One-shot CLI pass-through (`gemini-page-cli.exe <page-cli args>`):
   - Transparently forwards to `page-cli` and exits immediately without pausing.
"""
from __future__ import annotations

import atexit
import ctypes
import ctypes.wintypes as wt
from dataclasses import replace as dc_replace
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from .addon_readonly import read_gateway_addon_snapshot, resolve_gateway_home_dir
from .addon_writes import run_new_conversation
from .cli import EXIT_ERROR, EXIT_USAGE, _ensure_utf8_stdio, cli
from .config import ConfigError, ResolvedConfig, load_config, resolve_app_base_dir
from .readonly_ops import run_doctor
from .repl import append_shell_log, run_repl

ERROR_ALREADY_EXISTS = 183
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_CTRL_CLOSE_EVENTS = frozenset({2, 5, 6})  # CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT
_STEP5_DOCTOR_READY_TIMEOUT_S = 30.0
_STEP5_DOCTOR_POLL_INTERVAL_S = 1.0
_STEP5_RETRYABLE_DOM_CHECK_IDS = frozenset(
    {
        "page.ready",
        "selectors.prompt",
        "selectors.send",
        "selectors.mode",
        "model.badge",
        "dom.probe",
    }
)


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wt.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wt.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wt.DWORD),
        ("SchedulingClass", wt.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class WindowsForegroundJob:
    """Windows Job Object with KILL_ON_JOB_CLOSE for foreground double-click REPL child trees."""

    def __init__(self) -> None:
        self._handle: Optional[int] = None
        if os.name != "nt":
            return
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
            k32.CreateJobObjectW.restype = wt.HANDLE
            k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
            k32.SetInformationJobObject.restype = wt.BOOL
            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = k32.SetInformationJobObject(
                handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if ok:
                self._handle = int(handle)
            else:
                k32.CloseHandle(handle)
        except Exception:
            self._handle = None

    @property
    def active(self) -> bool:
        return bool(self._handle)

    def assign_pid(self, pid: int) -> bool:
        if os.name != "nt" or not self._handle or not pid or pid <= 0:
            return False
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
            k32.OpenProcess.restype = wt.HANDLE
            k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
            k32.AssignProcessToJobObject.restype = wt.BOOL
            k32.CloseHandle.argtypes = [wt.HANDLE]
            k32.CloseHandle.restype = wt.BOOL
            hproc = k32.OpenProcess(
                _PROCESS_SET_QUOTA | _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION,
                False,
                int(pid),
            )
            if not hproc:
                return False
            try:
                return bool(k32.AssignProcessToJobObject(wt.HANDLE(self._handle), hproc))
            finally:
                k32.CloseHandle(hproc)
        except Exception:
            return False

    def close(self) -> None:
        if os.name != "nt" or not self._handle:
            return
        handle = self._handle
        self._handle = None
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CloseHandle.argtypes = [wt.HANDLE]
            k32.CloseHandle.restype = wt.BOOL
            k32.CloseHandle(wt.HANDLE(handle))
        except Exception:
            pass


class ConsoleCloseGuard:
    """Win32 SetConsoleCtrlHandler wrapper to run graceful cleanup when user closes the console window."""

    def __init__(self, cleanup_fn: Callable[[], None]) -> None:
        self._cleanup_fn = cleanup_fn
        self._handler_ref: Any = None
        self._installed: bool = False

    def install(self) -> bool:
        if os.name != "nt" or self._installed:
            return False
        try:
            handler_type = ctypes.WINFUNCTYPE(wt.BOOL, wt.DWORD)

            def _ctrl_handler(ctrl_type: int) -> bool:
                if int(ctrl_type) in _CTRL_CLOSE_EVENTS:
                    try:
                        self._cleanup_fn()
                    except Exception:
                        pass
                return False  # Allow default OS termination after cleanup completes

            self._handler_ref = handler_type(_ctrl_handler)
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wt.BOOL]
            k32.SetConsoleCtrlHandler.restype = wt.BOOL
            if k32.SetConsoleCtrlHandler(self._handler_ref, True):
                self._installed = True
                return True
        except Exception:
            self._handler_ref = None
        return False

    def uninstall(self) -> None:
        if os.name != "nt" or not self._installed or self._handler_ref is None:
            return
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wt.BOOL]
            k32.SetConsoleCtrlHandler.restype = wt.BOOL
            k32.SetConsoleCtrlHandler(self._handler_ref, False)
        except Exception:
            pass
        self._installed = False
        self._handler_ref = None


def _is_own_console_window() -> bool:
    """Return True on Windows when this process is the sole client on its console (e.g. double-click / shortcut)."""
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        arr = (ctypes.c_uint32 * 4)()
        count = int(kernel32.GetConsoleProcessList(arr, 4))
        return count == 1
    except Exception:
        return False


def should_pause_on_exit(
    *,
    in_tty: bool,
    out_tty: bool,
    has_args: bool,
    own_console: Optional[bool] = None,
    env: Optional[Mapping[str, str]] = None,
) -> bool:
    """Decide whether to pause for a keypress before exiting so a double-clicked window doesn't flash-close."""
    e = env if env is not None else os.environ
    if (e.get("PAGE_CLI_NO_PAUSE") or "").strip().lower() in ("1", "true", "yes"):
        return False
    if has_args:
        return False
    if not (in_tty and out_tty):
        return False
    if (e.get("PAGE_CLI_FORCE_PAUSE") or "").strip().lower() in ("1", "true", "yes"):
        return True
    if own_console is None:
        own_console = _is_own_console_window()
    return bool(own_console)


def _pause_before_exit(
    *,
    pause_fn: Optional[Callable[[], Any]] = None,
    err_fn: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True),
) -> None:
    """Wait for a single keypress (or Enter) so users can read error output before the console window closes."""
    err_fn("\n按任意键退出...")
    try:
        if pause_fn is not None:
            pause_fn()
            return
        if os.name == "nt":
            try:
                import msvcrt

                msvcrt.getwch()
                return
            except Exception:
                pass
        input()
    except (EOFError, KeyboardInterrupt, OSError):
        pass


def _preflight_check_portable_dirs(
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, Optional[str]]:
    """Verify portable bundle directory is outside git repos and writable; never silently fall back elsewhere."""
    app_dir_str = resolve_app_base_dir(env)
    if app_dir_str is None:
        return True, None

    from gateway.config import check_directory_writable, find_git_ancestor

    app_dir = Path(app_dir_str).resolve()
    gw_home = Path(resolve_gateway_home_dir(env)).resolve()
    git_parent = find_git_ancestor(gw_home)
    if git_parent is not None:
        return (
            False,
            f"程序目录位于 Git 仓库内（检测到 {git_parent / '.git'}），为防止令牌与数据库被误提交，网关拒绝在 Git 仓库内保存运行状态。\n"
            "请将整个文件夹移动到 Git 仓库之外的可写目录（例如 D:\\Tools\\gemini-page-cli）后重试。",
        )

    for target_dir in (app_dir, app_dir / "data" / "gateway", app_dir / "data" / "page-cli"):
        ok_w, err_w = check_directory_writable(target_dir)
        if not ok_w:
            return (
                False,
                f"程序目录不可写：{target_dir}（{err_w}）。\n"
                "请将整个文件夹复制或解压到当前用户可写目录（例如桌面、文档或 D:\\Tools\\gemini-page-cli），"
                "不要放在 Program Files、只读目录或压缩包预览路径内。",
            )
    return True, None


class ShellSingleInstanceMutex:
    """Windows named mutex `Local\\gemini-page-cli-shell-<sha256(home)[:16]>` (Spec 3.1 & 7.5)."""

    def __init__(self, home_dir: str) -> None:
        digest = hashlib.sha256(os.path.abspath(home_dir).lower().encode("utf-8")).hexdigest()[:16]
        self.name = f"Local\\gemini-page-cli-shell-{digest}"
        self._handle: Optional[int] = None

    def acquire(self) -> bool:
        if os.name != "nt":
            return True
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.CreateMutexW(None, False, self.name)
        if not handle:
            return True
        last_err = ctypes.get_last_error()
        if last_err == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            return False
        self._handle = int(handle)
        return True

    def release(self) -> None:
        if os.name != "nt" or not self._handle:
            return
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle(ctypes.c_void_p(self._handle))
        except Exception:
            pass
        self._handle = None


def _bootstrap_first_run_configs(
    cfg: ResolvedConfig,
    gw_home: Path,
    *,
    prompt_fn: Optional[Callable[[str], str]] = None,
    echo_fn: Callable[[str], None] = lambda s: print(s, flush=True),
    env: Optional[Mapping[str, str]] = None,
) -> Optional[Tuple[int, int]]:
    """Zero-prompt first-run bootstrap: ensure default relative-path configs & independent ports (NEVER writes permissions.json).

    Returns `(gateway_port, cdp_port)` if ports were allocated/verified, or None if existing config is corrupt/unchanged.
    """
    _ = prompt_fn  # Retained for backwards-compatible signature; first-run never prompts for absolute paths.
    svc_file = gw_home / "service.json"
    cfg_file = Path(cfg.config_path)

    from gateway.persistence import (
        ServiceConfigCorruptError,
        default_chrome_profile_dir,
        default_workspace_dir,
        detect_portable_root_from_home,
        ensure_instance_service_ready,
        load_service_config,
        sync_portable_page_cli_config,
    )

    try:
        svc = load_service_config(gw_home, env=env)
    except ServiceConfigCorruptError:
        return None  # Corrupt file will be caught and reported clearly in step [1/6]

    is_portable = (resolve_app_base_dir(env) is not None) or (detect_portable_root_from_home(gw_home) is not None)
    need_init_svc = (not svc_file.is_file()) or (not svc.port_configured) or (not svc.cdp_port_configured)
    need_init_cfg = not cfg_file.is_file()

    # Ensure default workspace & chrome-profile directories exist (never blocking on user path input)
    eff_ws = Path(svc.workspace_root) if svc.workspace_root else default_workspace_dir(gw_home, env=env)
    eff_prof = Path(svc.browser_expected_profile) if svc.browser_expected_profile else default_chrome_profile_dir(gw_home, env=env)
    if not svc.workspace_root or svc.raw_workspace_root in ("./workspace", "workspace", ".\\workspace"):
        eff_ws.mkdir(parents=True, exist_ok=True)
    if not svc.browser_expected_profile or svc.raw_browser_expected_profile in ("./chrome-profile", "chrome-profile", ".\\chrome-profile"):
        eff_prof.mkdir(parents=True, exist_ok=True)

    if need_init_svc:
        svc = ensure_instance_service_ready(
            gw_home,
            cli_home=cfg_file.parent,
            env=env,
        )
        echo_fn(
            f"首次运行：已自动初始化实例配置（workspace={svc.raw_workspace_root or svc.workspace_root}, "
            f"chrome-profile={svc.raw_browser_expected_profile or svc.browser_expected_profile}, "
            f"gateway={svc.port}, cdp={svc.browser_cdp_port}；未修改 permissions.json）。"
        )
    elif need_init_cfg:
        sync_portable_page_cli_config(
            cfg_file.parent,
            cdp_port=svc.browser_cdp_port,
            gateway_port=svc.port,
            profile_rel="./chrome-profile" if is_portable else str(eff_prof),
        )

    return (svc.port, svc.browser_cdp_port)


def _build_step5_failure_hint(
    failed_checks: List[Dict[str, Any]],
    failed_ids: List[str],
    *,
    timed_out_waiting: bool = False,
) -> str:
    """Return truthful, failure-specific Step 5 guidance; ONLY print login guidance on real account.marker failure."""
    failed_set = set(failed_ids)
    if "account.wrong" in failed_set:
        return (
            "检测到禁止或受保护的账号标记（account.wrong），程序已立即中止以保护日常账号。"
            "请切回本实例专用 chrome-profile，并在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 核查账号配置。"
        )
    if "account.marker" in failed_set:
        return (
            "专用 Chrome 默认完全无窗口静默启动（任务栏无图标属正常）。检测到当前 Gemini 账号尚未登录（account.marker 未通过）：\n"
            "  1. 【推荐】先按任意键关闭本窗口，再直接双击包目录里的 `open-login-window.bat` 唤出专用 Chrome 登录窗口（无需开终端）；\n"
            "     （备选命令：在解压后的包目录内打开终端，运行 `.\\gemini-page-cli.exe show-chrome` 或 `.\\gemini-gateway.exe show-chrome`）\n"
            "  2. 在弹出的专用 Chrome 窗口中手动登录 Gemini（登录态保存在 ./chrome-profile，软件绝不自动登录）；\n"
            "  3. 登录完成后：直接关闭该 Chrome 窗口（如为后台常驻模式，可在包目录终端运行 `.\\gemini-page-cli.exe hide-chrome` 收回静默后台），然后重新双击 `gemini-page-cli.exe` 即可继续进入对话。\n"
            "如需查看详细自检结果，可在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor`。"
        )
    if "guards.captcha" in failed_set:
        return (
            "Gemini 页面触发人机验证（guards.captcha），程序不会自动绕过或重试。"
            "请在解压后的包目录内打开终端运行 `.\\gemini-page-cli.exe show-chrome` 唤出专用 Chrome 窗口人工完成验证后重试。"
        )
    if "guards.quota" in failed_set or "quota.readability" in failed_set:
        return (
            "当前 Gemini 账号网页额度已达上限，请等待额度重置后再试；"
            "详细状态可在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 查看。"
        )
    if "page.ready" in failed_set:
        wait_note = "等待页面就绪超时后仍未完成加载" if timed_out_waiting else "页面尚未完成加载"
        return (
            f"Gemini {wait_note}（document.readyState 未达到 complete，非登录失败）。"
            "请检查网络连接或代理是否可正常访问 https://gemini.google.com/app，"
            "并在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 查看详细失败项"
            "（如需查看页面加载画面，可运行 `.\\gemini-page-cli.exe show-chrome`）。"
        )
    if failed_set & _STEP5_RETRYABLE_DOM_CHECK_IDS:
        return (
            "Gemini 页面已加载但部分关键界面选择器未匹配（如 selectors.mode / model.badge，非登录失败）。"
            "请确认页面停留在 https://gemini.google.com/app 且页面资源加载完整，"
            "在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 查看详细失败项"
            "（如需检查页面实际显示，可运行 `.\\gemini-page-cli.exe show-chrome`）。"
        )
    if "page.url" in failed_set:
        return (
            "当前标签页位于受保护对话或非预期页面，程序已停止读取。"
            "请在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 查看详情。"
        )
    if failed_set & {"chrome.reachable", "cdp.runtime", "cdp.network"}:
        return (
            "专用 Chrome CDP 连接或页面调试会话异常。"
            "请在解压后的包目录内打开终端运行 `.\\gemini-gateway.exe status` 与 `.\\page-cli.exe doctor` 排查。"
        )
    check_hints = [str(c.get("hint")).strip() for c in failed_checks if c.get("hint")]
    if check_hints:
        return (
            f"{'；'.join(dict.fromkeys(check_hints))}。"
            "详细状态可在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 查看。"
        )
    return "请在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 查看详细失败项并按提示修复。"


def run_exe_startup_init(
    cfg: ResolvedConfig,
    *,
    gw_home: Optional[Path] = None,
    echo_fn: Callable[[str], None] = lambda s: print(s, flush=True),
    err_fn: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True),
    bootstrap_prompt_fn: Optional[Callable[[str], str]] = None,
    auto_bootstrap: bool = False,
    bind_child_pid_fn: Optional[Callable[[int], Any]] = None,
    out_state: Optional[Dict[str, Any]] = None,
    start_gateway_fn: Optional[Callable[[Path], Tuple[dict, int]]] = None,
    doctor_fn: Optional[Callable[[ResolvedConfig], Tuple[dict, int]]] = None,
    ensure_task_fn: Optional[Callable[[ResolvedConfig], Tuple[dict, int]]] = None,
    doctor_ready_timeout: float = _STEP5_DOCTOR_READY_TIMEOUT_S,
    doctor_poll_interval: float = _STEP5_DOCTOR_POLL_INTERVAL_S,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, Optional[str]]:
    """Run Spec 7.3 6-step line-by-line startup initialization (never sends prompts or logs in)."""
    eff_gw_home = gw_home or Path(resolve_gateway_home_dir(env))
    eff_cfg = cfg
    started_any = False
    reused_background = False

    def _record_state() -> None:
        if out_state is not None:
            out_state["started_any"] = started_any
            out_state["reused_background"] = reused_background
            out_state["gw_home"] = str(eff_gw_home)
            out_state["cdp_port"] = eff_cfg.cdp_port

    def _abort(step_idx: int, label: str, reason: str, hint: str) -> Tuple[bool, str]:
        _record_state()
        echo_fn(f"[{step_idx}/6] {label} ... FAIL ({reason})")
        err_fn(f"gemini-page-cli: {reason}")
        err_fn(f"修复建议：{hint}")
        if reused_background:
            err_fn("当前复用的是后台常驻服务，关闭本窗口不会停止后台服务（如需停止，请在解压后的包目录内打开终端运行 `.\\gemini-page-cli.exe stop --yes` 或 `.\\gemini-gateway.exe stop --yes`）。")
        elif started_any:
            err_fn("关闭本窗口或按任意键后，本次启动的专用 Chrome 与本地网关将自动关闭（chrome-profile 数据保留）。")
        append_shell_log(eff_cfg.home_dir, f"init_step_{step_idx}_failed", level="error", reason=reason)
        return False, reason

    # Zero-prompt first-run bootstrap before step 1 validation (writes default relative paths + free ports; NEVER touches permissions.json)
    if auto_bootstrap or bootstrap_prompt_fn is not None:
        try:
            ports = _bootstrap_first_run_configs(
                eff_cfg,
                eff_gw_home,
                prompt_fn=bootstrap_prompt_fn,
                echo_fn=echo_fn,
                env=env,
            )
            if ports is not None:
                alloc_gw_port, alloc_cdp_port = ports
                eff_cfg = dc_replace(
                    eff_cfg,
                    cdp_port=alloc_cdp_port,
                    gateway_health_url=eff_cfg.gateway_health_url or f"http://127.0.0.1:{alloc_gw_port}/health",
                    gateway_base_url=eff_cfg.gateway_base_url or f"http://127.0.0.1:{alloc_gw_port}",
                )
        except OSError as exc:
            return _abort(
                1,
                "配置与权限",
                f"目录不可写，无法初始化默认配置：{exc}",
                "请将整个文件夹复制或解压到当前用户可写目录（如桌面、文档或 D:\\Tools\\gemini-page-cli）后重试。",
            )

    # [1/6] Config & Permissions (read-only; passes explicit gw_home; NEVER resets permissions.json!)
    gw_snap = read_gateway_addon_snapshot(eff_cfg, gateway_home=str(eff_gw_home), env=env)
    if gw_snap.get("perms_corrupt"):
        return _abort(
            1,
            "配置与权限",
            f"permissions.json 损坏 ({gw_snap['perms_corrupt']})",
            "在解压后的包目录内打开终端运行 `.\\gemini-gateway.exe perms readonly --repair`（源码安装环境为 `gemini-gateway perms readonly --repair`）或手工修复后重试。",
        )
    if gw_snap.get("entry_corrupt"):
        return _abort(
            1,
            "配置与权限",
            f"entry.json 损坏 ({gw_snap['entry_corrupt']})",
            "在解压后的包目录内打开终端运行 `.\\gemini-gateway.exe setup local`（源码安装环境为 `gemini-gateway setup local`）或手工修复后重试。",
        )
    if gw_snap.get("service_corrupt"):
        return _abort(
            1,
            "配置与权限",
            f"service.json 损坏 ({gw_snap['service_corrupt']})",
            f"手工修复 {eff_gw_home / 'service.json'} 后重试。",
        )
    pinfo = gw_snap["permissions"]
    echo_fn(f"[1/6] 配置与权限 ... ok (mode={pinfo['mode']}, source={pinfo['source']})")

    # [2/6] Dedicated Chrome & [3/6] Gateway & [4/6] Public Entry via gateway start orchestrator
    if start_gateway_fn is None:
        from gateway.addon_ops import run_gateway_start

        def _default_start(h: Path) -> Tuple[dict, int]:
            return run_gateway_start(
                h,
                owner="shell",
                background=False,
                breakaway_from_job=False,
                bind_child_pid_fn=bind_child_pid_fn,
            )

        start_gateway_fn = _default_start

    start_res, start_rc = start_gateway_fn(eff_gw_home)
    steps_by_name = {s.get("step"): s for s in (start_res.get("steps") or []) if isinstance(s, dict)}
    start_cls = str(start_res.get("classification") or "")
    reused_background = bool(start_res.get("reused_background"))
    _record_state()

    if reused_background:
        echo_fn(
            f"检测到本实例后台常驻服务正在运行（Chrome CDP {start_res.get('cdp_port') or eff_cfg.cdp_port}, "
            f"网关 127.0.0.1:{start_res.get('port') or gw_snap.get('service_port') or '?'}），"
            "本次将直接复用，不会重复拉起窗口；关闭本终端不会停止后台常驻服务。"
        )

    # S7 + portable preflight: Map config/workspace/writability failures accurately to step 1, NOT step 2 (Chrome)!
    if start_cls in (
        "perms_config_corrupt",
        "entry_config_corrupt",
        "service_config_corrupt",
        "workspace_not_configured",
        "dir_not_writable",
        "home_in_git_repo",
    ):
        reason = start_res.get("error") or start_cls
        if start_cls == "workspace_not_configured":
            hint = f"请在 {eff_gw_home / 'service.json'} 中配置有效的 workspace_root（或留空以使用默认 ./workspace）后重试。"
        elif start_cls in ("dir_not_writable", "home_in_git_repo"):
            hint = "请将整个文件夹移动到 Git 仓库之外的可写目录（如桌面、文档或 D:\\Tools\\gemini-page-cli）后重试。"
        else:
            hint = "检查配置文件是否损坏后重试。"
        return _abort(1, "配置与工作区", str(reason), hint)

    # Align effective config ports with actual started/allocated gateway & CDP ports
    svc_port = start_res.get("port") or gw_snap.get("service_port") or 8790
    eff_cdp_port = start_res.get("cdp_port") or eff_cfg.cdp_port
    if eff_cdp_port != eff_cfg.cdp_port or (
        isinstance(svc_port, int)
        and (not eff_cfg.gateway_health_url or not eff_cfg.gateway_base_url)
    ):
        eff_cfg = dc_replace(
            eff_cfg,
            cdp_port=int(eff_cdp_port),
            gateway_health_url=eff_cfg.gateway_health_url or f"http://127.0.0.1:{svc_port}/health",
            gateway_base_url=eff_cfg.gateway_base_url or f"http://127.0.0.1:{svc_port}",
        )

    ch_step = steps_by_name.get("chrome")
    if not ch_step or not ch_step.get("ok"):
        reason = start_res.get("error") or (ch_step or {}).get("detail") or "专用 Chrome 未就绪"
        is_missing_chrome = (
            start_cls == "chrome_not_found"
            or "chrome binary not found" in str(reason).lower()
            or "未检测到本机安装的 google chrome" in str(reason).lower()
        )
        ch_hint = (
            "本发布包不附带 Chrome 浏览器本体。请先安装 Google Chrome（https://www.google.com/chrome/），"
            "或设置环境变量 CHROME_PATH 指向 chrome.exe 后重新启动。"
            if is_missing_chrome
            else "如需手动登录或排障，请直接双击同目录的 `open-login-window.bat`（备选：在解压后的包目录内打开终端运行 `.\\gemini-page-cli.exe show-chrome` 或 `.\\gemini-gateway.exe show-chrome`）唤出专用 Chrome 窗口（软件绝不自动登录）。"
        )
        return _abort(
            2,
            "专用 Chrome",
            str(reason),
            ch_hint,
        )
    if ch_step.get("state") == "started":
        started_any = True
    echo_fn(f"[2/6] 专用 Chrome ... {ch_step.get('state', 'ok')} (CDP {eff_cfg.cdp_port})")

    gw_step = steps_by_name.get("gateway")
    if not gw_step or not gw_step.get("ok"):
        reason = start_res.get("error") or (gw_step or {}).get("detail") or "网关未就绪"
        return _abort(
            3,
            "网关",
            str(reason),
            "检查 `service.json` 中的端口与实例目录，或在解压后的包目录内打开终端运行 `.\\gemini-gateway.exe status` 排查。",
        )
    if gw_step.get("state") == "started":
        started_any = True
    echo_fn(f"[3/6] 网关 ... {gw_step.get('state', 'ok')} (127.0.0.1:{svc_port}, tools={start_res.get('tool_count', 13)})")

    entry_step = steps_by_name.get("entry")
    if start_rc != 0 or not entry_step or not entry_step.get("ok"):
        reason = start_res.get("error") or (entry_step or {}).get("detail") or "入口未就绪"
        return _abort(
            4,
            "公网入口",
            str(reason),
            "在解压后的包目录内打开终端运行 `.\\gemini-gateway.exe setup tailscale`、`.\\gemini-gateway.exe setup domain` 或 `.\\gemini-gateway.exe setup local` 检查入口配置。",
        )
    e_mode = entry_step.get("mode") or "local"
    e_detail = entry_step.get("public_url") if e_mode != "local" else "connector unavailable"
    echo_fn(f"[4/6] 公网入口 ... {e_mode} ({e_detail})")

    # [5/6] Doctor self-check (bounded polling retry for transient page-load/DOM-hydration race;
    # warn does NOT block; fail stops with truthful failure-specific instructions!)
    do_doctor = doctor_fn or (lambda c: run_doctor(c, timeout=5.0))
    eff_ready_timeout = max(0.0, float(doctor_ready_timeout))
    eff_poll_interval = max(0.05, float(doctor_poll_interval))
    t0 = monotonic_fn()
    doctor_attempts = 0
    notified_waiting = False
    timed_out_waiting = False

    while True:
        doctor_attempts += 1
        doc_res, doc_rc = do_doctor(eff_cfg)
        if doc_rc == 0:
            break
        failed_checks = [c for c in (doc_res.get("checks") or []) if c.get("status") == "fail"]
        failed_ids = [c["id"] for c in failed_checks]
        retryable = bool(failed_ids) and all(fid in _STEP5_RETRYABLE_DOM_CHECK_IDS for fid in failed_ids)
        if not retryable:
            break
        elapsed = max(0.0, monotonic_fn() - t0)
        if eff_ready_timeout <= 0.0 or elapsed >= eff_ready_timeout:
            timed_out_waiting = eff_ready_timeout > 0.0
            break
        if not notified_waiting:
            echo_fn(
                f"[5/6] 自检 ... 页面加载中，限时等待就绪（最多 {int(eff_ready_timeout)} 秒，"
                f"当前未就绪：{', '.join(failed_ids)}）..."
            )
            notified_waiting = True
        remaining = eff_ready_timeout - elapsed
        sleep_fn(min(eff_poll_interval, remaining))

    if out_state is not None:
        out_state["doctor_attempts"] = doctor_attempts
        out_state["doctor_waited_s"] = round(max(0.0, monotonic_fn() - t0), 2)

    if doc_rc != 0:
        failed_checks = [c for c in (doc_res.get("checks") or []) if c.get("status") == "fail"]
        failed_ids = [c["id"] for c in failed_checks]
        detail_parts = [f"{c['id']}({c.get('detail')})" for c in failed_checks if c.get("detail")]
        timeout_prefix = f"（等待页面就绪超时 {int(eff_ready_timeout)}s）" if timed_out_waiting else ""
        reason_str = (
            f"自检失败项{timeout_prefix}：{'; '.join(detail_parts)}"
            if detail_parts
            else f"自检失败项{timeout_prefix}：{', '.join(failed_ids) or 'unknown'}"
        )
        hint_str = _build_step5_failure_hint(
            failed_checks,
            failed_ids,
            timed_out_waiting=timed_out_waiting,
        )
        return _abort(5, "自检", reason_str, hint_str)
    by_id = {c["id"]: c for c in (doc_res.get("checks") or [])}
    q_st = "unknown"
    if "quota.readability" in by_id and by_id["quota.readability"]["status"] == "pass":
        q_st = "numeric"
    m_det = (by_id.get("model.badge") or {}).get("detail", "?")
    echo_fn(f"[5/6] 自检 ... ok (account=ok, page=ready, model={m_det}, quota={q_st})")

    # [6/6] Task mode conversation ready (Spec 7.3 #6 / S14: NEVER masks account_guard/adapter_broken as ready!)
    do_task = ensure_task_fn or (lambda c: run_new_conversation(c, new_tab=False, mode="task", preserve_existing=True))
    task_res, task_rc = do_task(eff_cfg)
    if task_rc != 0:
        t_cls = str(task_res.get("classification") or "")
        t_reason = str(task_res.get("reason") or "")
        if t_reason in ("existing_conversation_locked", "mode_locked_existing") or t_cls in ("mode_locked", "model_locked"):
            echo_fn("[6/6] 任务模式对话 ... ready (existing/locked)")
        elif t_cls == "protected_conversation":
            return _abort(
                6,
                "任务模式对话",
                "当前标签为受保护对话，未导航",
                "在解压后的包目录内打开终端运行 `.\\page-cli.exe new --new-tab` 开启新标签页后重试。",
            )
        else:
            err_msg = str(task_res.get("error") or t_reason or t_cls or "任务模式对话初始化失败")
            return _abort(
                6,
                "任务模式对话",
                err_msg,
                "在解压后的包目录内打开终端运行 `.\\page-cli.exe doctor` 排查账号/页面适配器状态。",
            )
    else:
        if task_res.get("reason") == "existing_conversation_locked":
            echo_fn(f"[6/6] 任务模式对话 ... ready (existing/locked: {task_res.get('url') or '/app'})")
        else:
            echo_fn(f"[6/6] 任务模式对话 ... ready ({task_res.get('url') or '/app'})")

    _record_state()
    append_shell_log(eff_cfg.home_dir, "init_ok")
    return True, None


def _print_exe_help() -> None:
    print(
        "Usage: .\\gemini-page-cli.exe [OPTIONS | COMMAND]\n"
        "（以下命令请在解压后的包目录内打开终端运行；exe 默认不在系统 PATH 中）\n"
        "\n"
        "浏览器生命周期与窗口控制（通用，不绑定任何特定 IDE）：\n"
        "  1. 前台双击 REPL 模式（默认，无参运行或双击）：\n"
        "     直接双击 gemini-page-cli.exe（或在包目录终端运行 .\\gemini-page-cli.exe）\n"
        "     静默启动本实例专用 Chrome（完全无可见窗口、不闪窗、任务栏无图标属正常）与本地网关，\n"
        "     并绑定当前终端生命周期。退出 REPL、Ctrl+C、启动失败退出或直接关闭终端窗口时，\n"
        "     自动关闭本次启动的专用 Chrome 与网关，不留后台残留，chrome-profile 登录态持久化保留。\n"
        "     若本实例已有后台常驻服务运行，则直接复用且关闭本窗口不停止后台服务。\n"
        "\n"
        "  2. 通用后台常驻模式（终端关闭后继续常驻，供 Gemini 网页调用本地 MCP 工具）：\n"
        "     .\\gemini-page-cli.exe --background [--show-chrome] [--local-only] [--timeout N] [--json]\n"
        "     .\\gemini-page-cli.exe start [--background] [--show-chrome] [--local-only] [--timeout N] [--json]\n"
        "     .\\gemini-page-cli.exe stop [--yes] [--keep-chrome] [--keep-gateway] [--json]\n"
        "     常驻专用 Chrome 默认完全无窗口静默运行；在包目录终端运行 `.\\gemini-page-cli.exe stop --yes`\n"
        "     （或 `.\\gemini-gateway.exe stop --yes`）可一次停干净专用 Chrome 与本地网关。\n"
        "\n"
        "  3. 专用 Chrome 窗口唤出与收起（用于首次手动登录或排障，软件绝不自动登录）：\n"
        "     【推荐】直接双击包目录里的 `open-login-window.bat`（无需开终端）\n"
        "     【备选命令】（在解压后的包目录内打开终端运行）：\n"
        "       .\\gemini-page-cli.exe show-chrome [--timeout N] [--json]\n"
        "       .\\gemini-page-cli.exe hide-chrome [--json]\n"
        "     双击 `open-login-window.bat` 或运行 `.\\gemini-page-cli.exe show-chrome` 可将本实例专用 Chrome 唤出到前台；\n"
        "     登录或排障完成后，直接关闭该 Chrome 窗口（或运行 `.\\gemini-page-cli.exe stop --yes`）再重新双击 `gemini-page-cli.exe`；\n"
        "     后台常驻模式下可运行 `.\\gemini-page-cli.exe hide-chrome` 将其无痕收起回静默后台（不断会话）。\n"
        "\n"
        "前置说明：\n"
        "  本程序不附带 Chrome 本体，需本机预装 Google Chrome（或通过环境变量 CHROME_PATH 指定 chrome.exe）。\n"
        "\n"
        "一次性 page-cli 命令透传（在包目录终端运行，不等待按键，按原退出码返回）：\n"
        "  ask, new, model, quota, sessions, list, logs, status, doctor, queue, tools, perms, diff, rollback, repl\n"
        "  运行 `.\\gemini-page-cli.exe <子命令> --help` 查看具体命令帮助。",
        flush=True,
    )


def _parse_background_or_start_args(args: List[str]) -> Tuple[bool, Dict[str, Any], Optional[str]]:
    """Parse flags for `gemini-page-cli --background ...` or `gemini-page-cli start ...`."""
    opts: Dict[str, Any] = {
        "show_chrome": False,
        "local_only": False,
        "as_json": False,
        "timeout": 30,
        "help": False,
    }
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-h", "--help"):
            opts["help"] = True
            return True, opts, None
        if tok in ("--background", "-b"):
            i += 1
        elif tok == "--show-chrome":
            opts["show_chrome"] = True
            i += 1
        elif tok == "--local-only":
            opts["local_only"] = True
            i += 1
        elif tok == "--json":
            opts["as_json"] = True
            i += 1
        elif tok == "--yes":
            i += 1
        elif tok == "--timeout":
            if i + 1 >= len(args):
                return False, opts, "--timeout 需要整数秒（1-300）。"
            try:
                val = int(args[i + 1])
            except ValueError:
                return False, opts, "--timeout 必须是整数（1-300）。"
            if val < 1 or val > 300:
                return False, opts, "--timeout 必须在 1 到 300 之间。"
            opts["timeout"] = val
            i += 2
        elif tok.startswith("--timeout="):
            raw = tok.split("=", 1)[1]
            try:
                val = int(raw)
            except ValueError:
                return False, opts, "--timeout 必须是整数（1-300）。"
            if val < 1 or val > 300:
                return False, opts, "--timeout 必须在 1 到 300 之间。"
            opts["timeout"] = val
            i += 1
        else:
            return False, opts, f"未知参数：{tok}"
    return True, opts, None


def _run_background_start_cli(
    args: List[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    ok_p, opts, err_p = _parse_background_or_start_args(args)
    if not ok_p:
        print(f"gemini-page-cli: {err_p}", file=sys.stderr, flush=True)
        return EXIT_USAGE
    if opts["help"]:
        print(
            "Usage: .\\gemini-page-cli.exe --background [OPTIONS]\n"
            "       .\\gemini-page-cli.exe start [--background] [OPTIONS]\n"
            "（请在解压后的包目录内打开终端运行）\n"
            "\n"
            "以通用后台常驻模式静默启动本实例的专用 Chrome（无可见窗口、不闪窗）与本地网关。\n"
            "关闭启动终端不影响后台运行；需要登录或查看窗口请直接双击 `open-login-window.bat`（或在包目录终端运行 `.\\gemini-page-cli.exe show-chrome`），\n"
            "完成后运行 `.\\gemini-page-cli.exe hide-chrome` 收回后台；停止全部服务请运行 `.\\gemini-page-cli.exe stop --yes`。\n"
            "\n"
            "Options:\n"
            "  --background, -b   显式指定后台常驻模式（`start` 子命令默认后台常驻）\n"
            "  --show-chrome      启动时直接打开或将专用 Chrome 窗口唤出到前台（用于手动登录或排障）\n"
            "  --local-only       仅本地回环启动，不启用公网入口\n"
            "  --timeout INTEGER  启动就绪超时秒数（1-300，默认 30）\n"
            "  --json             输出 gemini-gateway/start/v1 JSON\n"
            "  -h, --help         显示帮助",
            flush=True,
        )
        return 0

    ok_dir, dir_err = _preflight_check_portable_dirs(env=env)
    if not ok_dir:
        if opts["as_json"]:
            print(
                json.dumps(
                    {
                        "schema": "gemini-gateway/start/v1",
                        "ok": False,
                        "state": "error",
                        "classification": "dir_not_writable",
                        "error": dir_err,
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
        else:
            print(f"gemini-page-cli: {dir_err}", file=sys.stderr, flush=True)
        return EXIT_ERROR

    gw_home = Path(resolve_gateway_home_dir(env))
    try:
        cfg = load_config(env=env)
        _bootstrap_first_run_configs(
            cfg,
            gw_home,
            echo_fn=(lambda _s: None) if opts["as_json"] else (lambda s: print(s, flush=True)),
            env=env,
        )
    except ConfigError as exc:
        print(f"gemini-page-cli: 配置错误：{exc}", file=sys.stderr, flush=True)
        return EXIT_USAGE
    except OSError as exc:
        print(f"gemini-page-cli: 无法初始化默认配置：{exc}", file=sys.stderr, flush=True)
        return EXIT_ERROR

    from gateway.addon_ops import run_gateway_start

    payload, rc = run_gateway_start(
        gw_home,
        show_chrome=bool(opts["show_chrome"]),
        local_only=bool(opts["local_only"]),
        background=True,
        timeout=float(opts["timeout"]),
    )
    if opts["as_json"]:
        print(json.dumps(payload, ensure_ascii=False), flush=True)
    else:
        for st in payload.get("steps") or []:
            mark = "OK" if st.get("ok") else "FAIL"
            print(f"[{mark}] {st.get('step')}: {st.get('detail', '')}", flush=True)
        if payload.get("ok"):
            print(
                "后台常驻模式已就绪（专用 Chrome 默认无窗口静默运行，关闭本终端不影响后台服务继续运行）。\n"
                "唤出窗口登录/排障：直接双击包目录里的 `open-login-window.bat`，或在包目录终端运行 `.\\gemini-page-cli.exe show-chrome`（完成后运行 `.\\gemini-page-cli.exe hide-chrome` 收回后台）。\n"
                "停止全部常驻服务：在包目录终端运行 `.\\gemini-page-cli.exe stop --yes`（或 `.\\gemini-gateway.exe stop --yes`）。",
                flush=True,
            )
        else:
            print(f"gemini-page-cli: {payload.get('error')}", file=sys.stderr, flush=True)
    return int(rc)


def _run_show_chrome_cli(
    args: List[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    as_json = False
    timeout = 30
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-h", "--help"):
            print(
                "Usage: .\\gemini-page-cli.exe show-chrome [OPTIONS]\n"
                "（在解压后的包目录内打开终端运行；新手可直接双击包目录里的 `open-login-window.bat`，无需开终端）\n"
                "\n"
                "将本实例专用 Chrome 窗口唤出到前台（若尚未运行则以可见窗口启动），用于首次手动登录 Gemini 或排障。\n"
                "软件绝不自动登录，也不会触碰你的日常 Chrome。\n"
                "登录完成后：在包目录终端运行 `.\\gemini-page-cli.exe hide-chrome` 可将其无痕收起回静默后台，\n"
                "或直接关闭该 Chrome 窗口（/运行 `.\\gemini-page-cli.exe stop --yes`），再重新双击 `gemini-page-cli.exe` 即可。\n"
                "\n"
                "Options:\n"
                "  --timeout INTEGER  启动就绪超时秒数（1-300，默认 30）\n"
                "  --json             输出 gemini-gateway/chrome/v1 JSON\n"
                "  -h, --help         显示帮助",
                flush=True,
            )
            return 0
        if tok == "--json":
            as_json = True
            i += 1
        elif tok == "--timeout":
            if i + 1 >= len(args):
                print("gemini-page-cli show-chrome: --timeout 需要整数秒（1-300）。", file=sys.stderr, flush=True)
                return EXIT_USAGE
            try:
                timeout = int(args[i + 1])
            except ValueError:
                print("gemini-page-cli show-chrome: --timeout 必须是整数（1-300）。", file=sys.stderr, flush=True)
                return EXIT_USAGE
            if timeout < 1 or timeout > 300:
                print("gemini-page-cli show-chrome: --timeout 必须在 1 到 300 之间。", file=sys.stderr, flush=True)
                return EXIT_USAGE
            i += 2
        elif tok.startswith("--timeout="):
            try:
                timeout = int(tok.split("=", 1)[1])
            except ValueError:
                print("gemini-page-cli show-chrome: --timeout 必须是整数（1-300）。", file=sys.stderr, flush=True)
                return EXIT_USAGE
            if timeout < 1 or timeout > 300:
                print("gemini-page-cli show-chrome: --timeout 必须在 1 到 300 之间。", file=sys.stderr, flush=True)
                return EXIT_USAGE
            i += 1
        else:
            print(f"gemini-page-cli show-chrome: 未知参数：{tok}", file=sys.stderr, flush=True)
            return EXIT_USAGE

    ok_dir, dir_err = _preflight_check_portable_dirs(env=env)
    if not ok_dir:
        if as_json:
            print(
                json.dumps(
                    {
                        "schema": "gemini-gateway/chrome/v1",
                        "ok": False,
                        "action": "show",
                        "state": "error",
                        "classification": "dir_not_writable",
                        "error": dir_err,
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
        else:
            print(f"gemini-page-cli: {dir_err}", file=sys.stderr, flush=True)
        return EXIT_ERROR

    gw_home = Path(resolve_gateway_home_dir(env))
    try:
        cfg = load_config(env=env)
        _bootstrap_first_run_configs(
            cfg,
            gw_home,
            echo_fn=(lambda _s: None) if as_json else (lambda s: print(s, flush=True)),
            env=env,
        )
    except ConfigError as exc:
        print(f"gemini-page-cli: 配置错误：{exc}", file=sys.stderr, flush=True)
        return EXIT_USAGE
    except OSError as exc:
        print(f"gemini-page-cli: 无法初始化默认配置：{exc}", file=sys.stderr, flush=True)
        return EXIT_ERROR

    from gateway.addon_ops import run_gateway_show_chrome

    payload, rc = run_gateway_show_chrome(gw_home, timeout=float(timeout))
    if as_json:
        print(json.dumps(payload, ensure_ascii=False), flush=True)
    else:
        if payload.get("ok"):
            print(
                f"专用 Chrome 窗口已唤出到前台（state={payload.get('state')}, CDP {payload.get('cdp_port')}）。\n"
                "请在弹出的专用 Chrome 窗口中手动登录 Gemini（登录态保存在 ./chrome-profile，软件绝不自动登录）。\n"
                "完成后：\n"
                "  - 双击 REPL 模式：直接关闭该专用 Chrome 窗口（或在包目录终端运行 `.\\gemini-page-cli.exe stop --yes`），然后重新双击 `gemini-page-cli.exe` 即可；\n"
                "  - 后台常驻模式：在包目录终端运行 `.\\gemini-page-cli.exe hide-chrome` 将窗口无痕收起回静默后台（不断会话）。",
                flush=True,
            )
        else:
            print(f"gemini-page-cli: {payload.get('error')}", file=sys.stderr, flush=True)
    return int(rc)


def _run_hide_chrome_cli(
    args: List[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    as_json = False
    for tok in args:
        if tok in ("-h", "--help"):
            print(
                "Usage: .\\gemini-page-cli.exe hide-chrome [OPTIONS]\n"
                "（请在解压后的包目录内打开终端运行）\n"
                "\n"
                "将本实例运行中的专用 Chrome 窗口无痕收起回静默后台（任务栏无图标，浏览器与已登录会话继续保持）。\n"
                "需要再次查看或登录请双击 `open-login-window.bat`（或在包目录终端运行 `.\\gemini-page-cli.exe show-chrome`）；彻底停止请运行 `.\\gemini-page-cli.exe stop --yes`。\n"
                "\n"
                "Options:\n"
                "  --json      输出 gemini-gateway/chrome/v1 JSON\n"
                "  -h, --help  显示帮助",
                flush=True,
            )
            return 0
        if tok == "--json":
            as_json = True
        else:
            print(f"gemini-page-cli hide-chrome: 未知参数：{tok}", file=sys.stderr, flush=True)
            return EXIT_USAGE

    from gateway.addon_ops import run_gateway_hide_chrome

    gw_home = Path(resolve_gateway_home_dir(env))
    payload, rc = run_gateway_hide_chrome(gw_home)
    if as_json:
        print(json.dumps(payload, ensure_ascii=False), flush=True)
    else:
        if payload.get("ok"):
            if payload.get("state") == "not_running":
                print("当前没有运行中的本实例专用 Chrome。", flush=True)
            else:
                print(
                    f"专用 Chrome 窗口已收起至静默后台（CDP {payload.get('cdp_port')}，任务栏无图标，浏览器会话继续保持）。\n"
                    "需要再次唤出请双击 `open-login-window.bat`（或在包目录终端运行 `.\\gemini-page-cli.exe show-chrome`）；彻底停止请运行 `.\\gemini-page-cli.exe stop --yes`。",
                    flush=True,
                )
        else:
            print(f"gemini-page-cli: {payload.get('error')}", file=sys.stderr, flush=True)
    return int(rc)


def _run_stop_cli(
    args: List[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    yes_flag = False
    keep_chrome = False
    keep_gateway = False
    as_json = False
    for tok in args:
        if tok in ("-h", "--help"):
            print(
                "Usage: .\\gemini-page-cli.exe stop [OPTIONS]\n"
                "（请在解压后的包目录内打开终端运行）\n"
                "\n"
                "干净停止本实例受管的公网入口、本地网关与专用 Chrome（保留 chrome-profile 登录态，绝不误杀其他实例或日常 Chrome）。\n"
                "\n"
                "Options:\n"
                "  --yes           跳过交互确认（脚本模式推荐）\n"
                "  --keep-chrome   保留专用 Chrome 运行\n"
                "  --keep-gateway  保留本地网关运行\n"
                "  --json          输出 gemini-gateway/stop/v1 JSON\n"
                "  -h, --help      显示帮助",
                flush=True,
            )
            return 0
        if tok == "--yes":
            yes_flag = True
        elif tok == "--keep-chrome":
            keep_chrome = True
        elif tok == "--keep-gateway":
            keep_gateway = True
        elif tok == "--json":
            as_json = True
        else:
            print(f"gemini-page-cli stop: 未知参数：{tok}", file=sys.stderr, flush=True)
            return EXIT_USAGE

    from gateway.addon_ops import run_gateway_stop

    gw_home = Path(resolve_gateway_home_dir(env))
    is_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())

    def _prompt_confirm(msg: str) -> str:
        print(msg, end="", file=sys.stderr, flush=True)
        try:
            return input()
        except (EOFError, KeyboardInterrupt):
            return ""

    payload, rc = run_gateway_stop(
        gw_home,
        yes=yes_flag,
        keep_chrome=keep_chrome,
        keep_gateway=keep_gateway,
        is_tty=is_tty,
        prompt_fn=_prompt_confirm if is_tty else None,
    )
    if as_json:
        print(json.dumps(payload, ensure_ascii=False), flush=True)
    else:
        for st in payload.get("steps") or []:
            print(f"[{st.get('service')}] {st.get('action')} {st.get('detail', '')}".strip(), flush=True)
        if payload.get("state") != "ok":
            print(f"gemini-page-cli: {payload.get('error')}", file=sys.stderr, flush=True)
    return int(rc)


def main(
    argv: Optional[List[str]] = None,
    *,
    own_console: Optional[bool] = None,
    pause_fn: Optional[Callable[[], Any]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    multiprocessing.freeze_support()
    _ensure_utf8_stdio()
    args = list(sys.argv[1:]) if argv is None else list(argv)

    # Top-level help & general background daemon / Chrome window lifecycle commands
    if args in (["--help"], ["-h"]):
        _print_exe_help()
        return 0
    if args and args[0] in ("--background", "-b"):
        return _run_background_start_cli(args, env=env)
    if args and args[0] == "start":
        return _run_background_start_cli(args[1:], env=env)
    if args and args[0] == "stop":
        return _run_stop_cli(args[1:], env=env)
    if args and args[0] in ("show-chrome", "--show-chrome"):
        return _run_show_chrome_cli(args[1:], env=env)
    if args and args[0] in ("hide-chrome", "--hide-chrome"):
        return _run_hide_chrome_cli(args[1:], env=env)

    # Other arguments -> transparent one-shot `page-cli` pass-through (Spec 2.3 & 7.2; NEVER pauses)
    if args:
        return int(cli.main(args=args, prog_name="gemini-page-cli", standalone_mode=False) or 0)

    # No arguments -> interactive foreground REPL mode (must be TTY, Spec 7.4)
    in_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    out_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    if not (in_tty and out_tty):
        print(
            "gemini-page-cli: 非交互式环境不能启动 REPL 壳，请在解压后的包目录内打开终端并传参使用一次性命令（如 .\\gemini-page-cli.exe ask ... 或 .\\gemini-page-cli.exe --background）。",
            file=sys.stderr,
        )
        return EXIT_USAGE

    pause_on_fail = should_pause_on_exit(
        in_tty=in_tty,
        out_tty=out_tty,
        has_args=False,
        own_console=own_console,
        env=env,
    )

    def _finish_error(code: int) -> int:
        if pause_on_fail:
            _pause_before_exit(pause_fn=pause_fn)
        return code

    # Pre-flight writability & git-repo check for portable bundles (Constraint 5)
    ok_dir, dir_err = _preflight_check_portable_dirs(env=env)
    if not ok_dir:
        print(f"gemini-page-cli: {dir_err}", file=sys.stderr, flush=True)
        return _finish_error(EXIT_ERROR)

    try:
        cfg = load_config(env=env)
    except ConfigError as exc:
        print(f"gemini-page-cli: 配置错误：{exc}", file=sys.stderr, flush=True)
        print("修复建议：请检查并修复 config.json（或从全新压缩包恢复默认 config.json）后重试。", file=sys.stderr, flush=True)
        return _finish_error(EXIT_USAGE)

    mutex = ShellSingleInstanceMutex(cfg.home_dir)
    if not mutex.acquire():
        print(
            f"shell 已在运行（pid {os.getpid()} 检测到同类互斥体）；本窗口退出。",
            file=sys.stderr,
            flush=True,
        )
        if pause_on_fail:
            _pause_before_exit(pause_fn=pause_fn)
        return 0

    gw_home = Path(resolve_gateway_home_dir(env))
    fg_job = WindowsForegroundJob()
    init_state: Dict[str, Any] = {"started_any": False, "reused_background": False}
    cleanup_lock = threading.Lock()
    cleaned_up = {"done": False}

    def _cleanup_foreground_services() -> Tuple[bool, str]:
        with cleanup_lock:
            if cleaned_up["done"]:
                return True, "本次启动的服务已关闭。"
            cleaned_up["done"] = True
        try:
            if init_state.get("reused_background"):
                return True, "已退出壳；后台常驻服务保持运行。"
            if not init_state.get("started_any") and not (gw_home / "managed_pids.json").is_file():
                return True, "本次未启动需清理的服务。"
            from gateway.addon_ops import run_gateway_stop

            res, rc = run_gateway_stop(gw_home, yes=True, only_owner="shell")
            if rc == 0:
                return True, "已关闭本次启动的专用 Chrome 与本地网关（chrome-profile 数据已保留）。"
            return False, str(res.get("error") or "部分服务停止失败")
        except Exception as exc:
            return False, f"关闭受管服务时发生异常：{exc}"
        finally:
            # Close Windows Job Object handle as OS-kernel backstop (guaranteed zero child residuals)
            fg_job.close()

    def _cleanup_void() -> None:
        _cleanup_foreground_services()

    close_guard = ConsoleCloseGuard(_cleanup_void)
    close_guard.install()
    atexit.register(_cleanup_void)

    try:
        ok, _err = run_exe_startup_init(
            cfg,
            gw_home=gw_home,
            auto_bootstrap=True,
            bind_child_pid_fn=fg_job.assign_pid,
            out_state=init_state,
            env=env,
        )
        if not ok:
            return _finish_error(EXIT_ERROR)

        # Reload config in case first-run bootstrap allocated and persisted fresh instance ports
        try:
            cfg = load_config(env=env)
        except ConfigError:
            pass

        reused_bg = bool(init_state.get("reused_background"))
        if reused_bg:
            # Attached to an existing persistent background daemon -> NEVER stop it on exit!
            return run_repl(
                cfg,
                mode="task",
                require_tty=False,
                stop_shell_services_fn=None,
                auto_stop_on_exit=False,
                ctrl_c_exits_on_empty=True,
            )

        def _stop_shell_owned(_yes_flag: bool) -> Tuple[bool, str]:
            return _cleanup_foreground_services()

        return run_repl(
            cfg,
            mode="task",
            require_tty=False,
            stop_shell_services_fn=_stop_shell_owned,
            auto_stop_on_exit=True,
            ctrl_c_exits_on_empty=True,
        )
    except KeyboardInterrupt:
        print("\ngemini-page-cli: 已中断，正在收尾退出...", file=sys.stderr, flush=True)
        return 130
    except Exception as exc:
        print(f"gemini-page-cli: 启动异常 ({type(exc).__name__}: {exc})", file=sys.stderr, flush=True)
        return _finish_error(EXIT_ERROR)
    finally:
        close_guard.uninstall()
        _cleanup_foreground_services()
        try:
            atexit.unregister(_cleanup_void)
        except Exception:
            pass
        mutex.release()


if __name__ == "__main__":
    sys.exit(main())
