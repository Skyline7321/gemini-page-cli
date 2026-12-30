"""cli-anything-chrome: drive a real Chrome/Chromium through CDP from the shell.

Windows-hardened CDP driver for gemini-page-cli:
- Cross-platform file locking & default state/profile paths (Windows + POSIX)
- Windows Chrome binary discovery (PATH + standard install dirs + Registry)
- Explicit --headed (default) / --headless startup modes, Linux-only flags gated
- Explicit target resolution (--target, --url-match, --no-fallback)
- Proxy-bypassing loopback CDP client + graceful browser stop/attach
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

import click

from .utils import cdp
from .utils.state import load_state, save_state

WINDOWS_CANDIDATES = ["chrome", "chrome.exe", "chromium", "chromium.exe"]
POSIX_CANDIDATES = [
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
]
BLOCK_TYPES_LITE = {"Image", "Media", "Font"}
GEMINI_STATIC_FONT_PROBES = (
    ("fonts.gstatic.com", "/s/googlesans/v62/4UaRrENHsxJlGDuGo1OIlJfC6l_24rlCK1Yo_Iq2vgCI.woff2"),
    ("www.gstatic.com", "/lamda/images/gemini_sparkle_aurora_33f86dc0c0257da337c63.svg"),
    ("fonts.googleapis.com", "/css2?family=Material+Symbols+Outlined"),
)
_SW_HIDE = 0
_SW_SHOWNORMAL = 1
_SW_SHOWMINNOACTIVE = 7
_SW_RESTORE = 9
_GW_OWNER = 4
_GWL_STYLE = -16
_WS_CAPTION = 0x00C00000


def _ensure_utf8_stdio():
    """Avoid UnicodeEncodeError on Windows GBK consoles when pages contain unicode."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _windows_chrome_paths():
    candidates = []
    for env_key in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        root = os.environ.get(env_key)
        if root:
            candidates.append(os.path.join(root, "Google", "Chrome", "Application", "chrome.exe"))
    # Fixed fallbacks in case env vars are stripped.
    candidates.extend([
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ])
    # Windows App Paths registry fallback.
    try:
        import winreg

        subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    val, _ = winreg.QueryValueEx(key, None)
                    if val:
                        candidates.append(val)
            except OSError:
                pass
    except ImportError:
        pass
    # Deduplicate preserving order.
    seen = set()
    unique = []
    for p in candidates:
        norm = os.path.normcase(os.path.abspath(p))
        if norm not in seen:
            seen.add(norm)
            unique.append(p)
    return unique


def find_chrome_binary(explicit_path=None):
    """Locate Chrome/Chromium binary across Windows, macOS, and Linux."""
    if explicit_path:
        if os.path.isfile(explicit_path):
            return explicit_path
        raise click.ClickException(f"Chrome binary not found at: {explicit_path}")

    for env_var in ("CHROME_CLI_BINARY", "CHROME_PATH"):
        env_path = os.environ.get(env_var)
        if env_path and os.path.isfile(env_path):
            return env_path

    names = WINDOWS_CANDIDATES if os.name == "nt" else POSIX_CANDIDATES
    for name in names:
        found = shutil.which(name)
        if found:
            return found

    if os.name == "nt":
        for path in _windows_chrome_paths():
            if os.path.isfile(path):
                return path
    elif sys.platform == "darwin":
        for path in (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ):
            if os.path.isfile(path):
                return path
    return None


def build_launch_cmd(binary, port, profile, headless=False, url="about:blank", window_size="1280,900"):
    """Build cross-platform Chrome launch command with explicit headed/headless handling."""
    cmd = [
        binary,
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--window-size={window_size}",
    ]
    if headless:
        cmd.extend(["--headless=new", "--disable-gpu"])
    if sys.platform.startswith("linux"):
        cmd.extend(["--no-sandbox", "--disable-dev-shm-usage"])
    if url:
        cmd.append(url)
    return cmd


def _parse_xy_pair(raw, default_pair):
    try:
        parts = [int(p.strip()) for p in str(raw).split(",")]
        if len(parts) == 2:
            return parts[0], parts[1]
    except Exception:
        pass
    return default_pair


def _read_system_http_proxy():
    """Return (raw_proxy_server, https_proxy_url, existing_bypass_str) or (None, None, '') when no HTTP proxy is active."""
    raw_server = None
    override = ""
    if os.name == "nt":
        try:
            import winreg

            subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                try:
                    enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except OSError:
                    enabled = 0
                if int(enabled or 0) == 1:
                    try:
                        val, _ = winreg.QueryValueEx(key, "ProxyServer")
                        if isinstance(val, str) and val.strip():
                            raw_server = val.strip()
                    except OSError:
                        pass
                    try:
                        ov, _ = winreg.QueryValueEx(key, "ProxyOverride")
                        if isinstance(ov, str) and ov.strip():
                            override = ov.strip()
                    except OSError:
                        pass
        except Exception:
            pass
    if not raw_server:
        for env_key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            val = (os.environ.get(env_key) or "").strip()
            if val:
                raw_server = val
                override = (os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "").strip()
                break
    if not raw_server:
        return None, None, ""

    # Resolve an HTTP/HTTPS proxy URL usable by urllib for probing.
    probe_url = None
    if "=" in raw_server and "://" not in raw_server:
        mapping = {}
        for part in raw_server.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                mapping[k.strip().lower()] = v.strip()
        cand = mapping.get("https") or mapping.get("http")
        if cand:
            probe_url = cand if "://" in cand else f"http://{cand}"
    else:
        low = raw_server.lower()
        if low.startswith(("socks://", "socks4://", "socks5://", "socks5h://")):
            return None, None, ""
        probe_url = raw_server if "://" in raw_server else f"http://{raw_server}"
    return raw_server, probe_url, override


def _probe_https_host(host, path, *, proxy_url=None, timeout=2.0):
    """Return True if an HTTPS HEAD request completes TLS handshake and receives any HTTP status."""
    handler = (
        urllib.request.ProxyHandler({"https": proxy_url, "http": proxy_url})
        if proxy_url
        else urllib.request.ProxyHandler({})
    )
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(f"https://{host}{path}", method="HEAD")
    try:
        with opener.open(req, timeout=timeout):
            return True
    except urllib.error.HTTPError:
        # Receiving an HTTP status code proves TCP + TLS + HTTP reached the remote host cleanly.
        return True
    except Exception:
        return False


def detect_chrome_proxy_bypass_flags(
    *,
    timeout=2.0,
    probes=GEMINI_STATIC_FONT_PROBES,
    proxy_info_fn=None,
    probe_fn=None,
):
    """Detect Google static/icon-font hosts broken through the active system proxy but reachable direct.

    Root-cause guard for Gemini Material/Luminous/Google Symbols icon font garbling:
    when a local proxy terminates TLS on fonts.gstatic.com / www.gstatic.com / fonts.googleapis.com
    (net::ERR_CONNECTION_CLOSED) while direct CDN connections succeed (HTTP 200), emit
    `--proxy-server` + `--proxy-bypass-list` preserving all existing bypass rules plus ONLY
    the verified broken-via-proxy-but-ok-direct hosts.

    Returns (chrome_flags_list, bypassed_hosts_list). Never modifies behavior when no proxy is active,
    when the proxy already loads fonts cleanly, or when direct connections also fail.
    """
    opt = (os.environ.get("CHROME_PROXY_AUTO_BYPASS") or "").strip().lower()
    if opt in ("0", "false", "no", "off"):
        return [], []
    read_proxy = proxy_info_fn or _read_system_http_proxy
    do_probe = probe_fn or _probe_https_host
    try:
        raw_server, probe_url, existing_override = read_proxy()
    except Exception:
        return [], []
    if not raw_server or not probe_url or not probes:
        return [], []

    results = {}
    try:
        with ThreadPoolExecutor(max_workers=min(6, len(probes) * 2)) as pool:
            futs = {}
            for host, path in probes:
                futs[(host, "proxy")] = pool.submit(do_probe, host, path, proxy_url=probe_url, timeout=timeout)
                futs[(host, "direct")] = pool.submit(do_probe, host, path, proxy_url=None, timeout=timeout)
            for key, fut in futs.items():
                try:
                    results[key] = bool(fut.result(timeout=timeout + 1.0))
                except Exception:
                    results[key] = False
    except Exception:
        return [], []

    bypass_hosts = [
        host
        for host, _path in probes
        if (not results.get((host, "proxy"), False)) and results.get((host, "direct"), False)
    ]
    if not bypass_hosts:
        return [], []

    # Merge existing ProxyOverride + loopback safeguards + verified broken static/font hosts.
    merged = []
    seen = set()
    raw_items = [p.strip() for p in existing_override.replace(",", ";").split(";") if p.strip()]
    for item in [*raw_items, "localhost", "127.0.0.1", *bypass_hosts]:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            merged.append(item)

    flags = [
        f"--proxy-server={raw_server}",
        f"--proxy-bypass-list={';'.join(merged)}",
    ]
    return flags, bypass_hosts


def find_chrome_browser_hwnds(pids):
    """Return top-level Chrome_WidgetWin_1 browser windows belonging strictly to `pids` (Windows only)."""
    if os.name != "nt" or not pids:
        return []
    pid_set = {int(p) for p in pids if isinstance(p, int) and p > 0}
    if not pid_set:
        return []
    try:
        import ctypes
        import ctypes.wintypes as wt

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
        wins = []

        def _cb(hwnd, _lparam):
            pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if int(pid.value) not in pid_set:
                return True
            cls = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls, 256)
            if cls.value != "Chrome_WidgetWin_1":
                return True
            if user32.GetWindow(hwnd, _GW_OWNER):
                return True
            style = int(user32.GetWindowLongW(hwnd, _GWL_STYLE))
            if (style & _WS_CAPTION) == 0:
                return True
            length = int(user32.GetWindowTextLengthW(hwnd))
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value or ""
            rect = wt.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(rect))
            width = int(rect.right - rect.left)
            height = int(rect.bottom - rect.top)
            if not title and (width < 100 or height < 100):
                return True
            wins.append(
                {
                    "hwnd": int(hwnd),
                    "pid": int(pid.value),
                    "visible": bool(user32.IsWindowVisible(hwnd)),
                    "iconic": bool(user32.IsIconic(hwnd)),
                    "title": title,
                    "rect": [int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)],
                }
            )
            return True

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        return wins
    except Exception:
        return []


def set_chrome_windows_visibility(pids, *, visible):
    """Show or hide top-level dedicated Chrome browser windows strictly for `pids` (Windows only)."""
    if os.name != "nt":
        return []
    wins = find_chrome_browser_hwnds(pids)
    if not wins:
        return []
    try:
        import ctypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        for w in wins:
            hwnd = int(w["hwnd"])
            if visible:
                cmd = _SW_RESTORE if user32.IsIconic(hwnd) else _SW_SHOWNORMAL
                user32.ShowWindow(hwnd, cmd)
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
            else:
                user32.ShowWindow(hwnd, _SW_HIDE)
        return find_chrome_browser_hwnds(pids)
    except Exception:
        return wins


def build_background_launch_cmd(
    binary,
    port,
    profile,
    *,
    window_mode="hidden",
    window_position="-32000,-32000",
    window_size="1280,900",
    url="https://gemini.google.com/app",
    show_chrome=False,
    extra_args=None,
):
    """Build Chrome launch command obeying Section 6.2 silent/no-focus rules.

    - show_chrome=True: visible headed window for explicit manual login or troubleshooting.
    - window_mode='hidden' (default): on Windows launches headed Chrome with SW_HIDE
      (STARTUPINFO) and anti-throttling flags (zero visible window, zero taskbar flash,
      normal on-screen bounds, real Chrome UA, instant in-place show/hide); on non-Windows
      falls back to --headless=new.
    - window_mode='headless': explicit --headless=new (opt-in).
    - window_mode in ('offscreen', 'minimized'): legacy headed Chrome with --no-startup-window
      and CDP Target.createTarget.
    """
    cmd = [
        binary,
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--window-size={window_size}",
    ]
    if sys.platform.startswith("linux"):
        cmd.extend(["--no-sandbox", "--disable-dev-shm-usage"])
    if extra_args:
        cmd.extend(list(extra_args))

    if show_chrome:
        cmd.extend(
            [
                "--disable-background-timer-throttling",
                "--disable-renderer-backgrounding",
                "--disable-backgrounding-occluded-windows",
            ]
        )
        if url:
            cmd.append(url)
        return cmd

    if window_mode == "headless":
        cmd.extend(["--headless=new", "--disable-gpu"])
        if url:
            cmd.append(url)
        return cmd

    if window_mode == "hidden":
        if os.name != "nt":
            cmd.extend(["--headless=new", "--disable-gpu"])
        else:
            cmd.extend(
                [
                    "--disable-background-timer-throttling",
                    "--disable-renderer-backgrounding",
                    "--disable-backgrounding-occluded-windows",
                ]
            )
        if url:
            cmd.append(url)
        return cmd

    cmd.append("--no-startup-window")
    if window_mode == "offscreen":
        cmd.append(f"--window-position={window_position}")
    elif window_position and window_position != "-32000,-32000":
        cmd.append(f"--window-position={window_position}")
    cmd.extend(
        [
            "--disable-background-timer-throttling",
            "--disable-renderer-backgrounding",
            "--disable-backgrounding-occluded-windows",
        ]
    )
    return cmd


def _spawn_browser(cmd, *, no_activate=False, hide_window=False, breakaway_from_job=True):
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        if hide_window or no_activate:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = _SW_HIDE if hide_window else _SW_SHOWMINNOACTIVE
            kwargs["startupinfo"] = si
        base_flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        breakaway = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0) if breakaway_from_job else 0
        if breakaway:
            try:
                return subprocess.Popen(cmd, creationflags=base_flags | breakaway, **kwargs)
            except PermissionError:
                pass
        kwargs["creationflags"] = base_flags
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)


def launch_dedicated_chrome(
    binary,
    port,
    profile,
    *,
    url="https://gemini.google.com/app",
    window_mode="hidden",
    window_position="-32000,-32000",
    window_size="1280,900",
    launch_timeout_seconds=30,
    show_chrome=False,
    breakaway_from_job=True,
    on_spawn_pid=None,
    auto_proxy_bypass=True,
):
    """Launch dedicated Chrome silently (or visible when show_chrome=True) and wait for CDP ready."""
    extra_args = []
    bypassed_hosts = []
    if auto_proxy_bypass and url and "gemini.google.com" in str(url).lower():
        extra_args, bypassed_hosts = detect_chrome_proxy_bypass_flags()

    cmd = build_background_launch_cmd(
        binary,
        port,
        profile,
        window_mode=window_mode,
        window_position=window_position,
        window_size=window_size,
        url=url,
        show_chrome=show_chrome,
        extra_args=extra_args,
    )
    proc = _spawn_browser(
        cmd,
        no_activate=(not show_chrome),
        hide_window=(not show_chrome and window_mode == "hidden"),
        breakaway_from_job=breakaway_from_job,
    )
    if on_spawn_pid is not None:
        try:
            on_spawn_pid(int(proc.pid))
        except Exception:
            pass
    deadline = time.time() + max(5, int(launch_timeout_seconds))
    version = None
    while time.time() < deadline:
        try:
            version = cdp.get_version(port)
            break
        except cdp.CDPError:
            if proc.poll() is not None:
                raise cdp.CDPError(f"Chrome exited early with code {proc.returncode}")
            time.sleep(0.25)
    if version is None:
        _terminate_pid(proc.pid)
        raise cdp.CDPError(f"Chrome CDP port {port} did not become ready within {launch_timeout_seconds}s")

    initial_target = None
    if not show_chrome and window_mode in ("offscreen", "minimized") and url:
        pos_x, pos_y = _parse_xy_pair(window_position, (-32000, -32000))
        win_w, win_h = _parse_xy_pair(window_size, (1280, 900))
        if window_mode == "minimized":
            initial_target = cdp.create_target_background(
                port,
                url=url,
                new_window=True,
                window_state="minimized",
                width=win_w,
                height=win_h,
                timeout=min(15, int(launch_timeout_seconds)),
            )
        else:
            initial_target = cdp.create_target_background(
                port,
                url=url,
                new_window=True,
                left=pos_x,
                top=pos_y,
                width=win_w,
                height=win_h,
                timeout=min(15, int(launch_timeout_seconds)),
            )

    return {
        "pid": proc.pid,
        "port": int(port),
        "version": version,
        "window_mode": "visible" if show_chrome else window_mode,
        "initial_target_id": initial_target.get("id") if isinstance(initial_target, dict) else None,
        "proxy_bypass_hosts": bypassed_hosts,
        "cmd": cmd,
    }


def _terminate_pid(pid):
    if not pid:
        return False
    if os.name == "nt":
        result = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return result.returncode == 0
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def emit(ctx, data, human):
    if ctx.obj.get("json"):
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        click.echo(human)


def effective_state(ctx):
    state = load_state()
    if ctx.obj.get("port") is not None:
        state["port"] = ctx.obj["port"]
    return state


def resolve_target(ctx, state):
    target, fell_back = cdp.find_target(
        state["port"],
        target_id=ctx.obj.get("target"),
        url_contains=ctx.obj.get("url_match"),
        preferred_id=state.get("active_target"),
        allow_fallback=not ctx.obj.get("no_fallback", False),
    )
    if fell_back:
        click.echo(
            f"[warn] saved active_target {state.get('active_target')} not found; "
            f"falling back to {target['id']} ({target.get('url', '')})",
            err=True,
        )
    return target


def connect(ctx, state):
    target = resolve_target(ctx, state)
    session = cdp.PageSession(target["webSocketDebuggerUrl"])
    session.send("Runtime.enable")
    return target, session


class CDPGroup(click.Group):
    """Convert CDPError into clean ClickException errors (exit code 1)."""

    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except cdp.CDPError as exc:
            raise click.ClickException(str(exc)) from exc


@click.group(cls=CDPGroup)
@click.option("--json", "use_json", is_flag=True, help="Machine-readable JSON output")
@click.option("--port", default=None, type=int, envvar="CHROME_CLI_PORT", help="Override CDP port")
@click.option("--target", default=None, type=str, help="Explicit CDP target ID (strict, no fallback)")
@click.option("--url-match", default=None, type=str, help="Select target whose URL contains substring (strict)")
@click.option("--no-fallback", is_flag=True, help="Fail if saved active target is gone instead of falling back")
@click.pass_context
def cli(ctx, use_json, port, target, url_match, no_fallback):
    ctx.ensure_object(dict)
    ctx.obj["json"] = use_json
    ctx.obj["port"] = port
    ctx.obj["target"] = target
    ctx.obj["url_match"] = url_match
    ctx.obj["no_fallback"] = no_fallback


# ---------------------------------------------------------------- browser

@cli.group()
def browser():
    """Manage or attach to a Chrome/Chromium process."""


@browser.command("start")
@click.option("--port", default=None, type=int, help="CDP remote debugging port")
@click.option("--profile", default=None, type=str, help="Chrome --user-data-dir path")
@click.option("--headless/--headed", default=False, help="Launch headless or visible window (default: headed)")
@click.option("--url", default="about:blank", type=str, help="Initial URL to open")
@click.option("--chrome-path", default=None, type=str, help="Explicit path to chrome executable")
@click.option("--window-size", default="1280,900", type=str, help="Initial window size W,H")
@click.pass_context
def browser_start(ctx, port, profile, headless, url, chrome_path, window_size):
    state = effective_state(ctx)
    if port is not None:
        state["port"] = port
    if profile:
        state["profile"] = profile
    try:
        version = cdp.get_version(state["port"])
        emit(
            ctx,
            {
                "running": True,
                "already_running": True,
                "browser": version.get("Browser"),
                "port": state["port"],
            },
            f"already running: {version.get('Browser')} on port {state['port']}",
        )
        return
    except cdp.CDPError:
        pass

    binary = find_chrome_binary(chrome_path)
    if not binary:
        raise click.ClickException(
            "no Chrome/Chromium binary found (install Chrome or pass --chrome-path / CHROME_CLI_BINARY)"
        )
    os.makedirs(state["profile"], exist_ok=True)
    cmd = build_launch_cmd(
        binary=binary,
        port=state["port"],
        profile=state["profile"],
        headless=headless,
        url=url,
        window_size=window_size,
    )
    proc = _spawn_browser(cmd)
    state["pid"] = proc.pid
    state["managed"] = True

    deadline = time.time() + 20
    version = None
    while time.time() < deadline:
        try:
            version = cdp.get_version(state["port"])
            break
        except cdp.CDPError:
            time.sleep(0.3)
    if version is None:
        raise click.ClickException(f"Chrome did not open debug port {state['port']} in 20s")

    # Wait briefly for at least one attachable page target to appear.
    targets = []
    target_deadline = time.time() + 5
    while time.time() < target_deadline:
        try:
            targets = cdp.list_targets(state["port"])
            if targets:
                break
        except cdp.CDPError:
            pass
        time.sleep(0.2)

    state["active_target"] = targets[0]["id"] if targets else None
    save_state(state)
    emit(
        ctx,
        {
            "running": True,
            "browser": version.get("Browser"),
            "port": state["port"],
            "pid": proc.pid,
            "profile": state["profile"],
            "headless": headless,
            "binary": binary,
            "active_target": state["active_target"],
        },
        f"started {version.get('Browser')} on port {state['port']} (pid {proc.pid}, "
        f"{'headless' if headless else 'headed'})",
    )


@browser.command("attach")
@click.option("--port", default=None, type=int, help="CDP port of an already-running Chrome")
@click.pass_context
def browser_attach(ctx, port):
    """Attach CLI state to an externally started Chrome without taking ownership of its PID."""
    state = effective_state(ctx)
    if port is not None:
        state["port"] = port
    version = cdp.get_version(state["port"])
    targets = cdp.list_targets(state["port"])
    active = None
    if targets:
        try:
            chosen, _ = cdp.find_target(
                state["port"],
                target_id=ctx.obj.get("target"),
                url_contains=ctx.obj.get("url_match"),
                preferred_id=state.get("active_target"),
                allow_fallback=True,
            )
            active = chosen["id"]
        except cdp.CDPError:
            active = targets[0]["id"]
    state["pid"] = None
    state["managed"] = False
    state["active_target"] = active
    save_state(state)
    emit(
        ctx,
        {
            "attached": True,
            "browser": version.get("Browser"),
            "protocol": version.get("Protocol-Version"),
            "port": state["port"],
            "tabs": len(targets),
            "active_target": active,
        },
        f"attached to {version.get('Browser')} on port {state['port']} ({len(targets)} tab(s))",
    )


@browser.command("stop")
@click.option("--force", is_flag=True, help="Close browser via CDP even if not started by this CLI")
@click.pass_context
def browser_stop(ctx, force):
    state = effective_state(ctx)
    pid = state.get("pid")
    managed = bool(state.get("managed") or pid)
    if not managed and not force:
        emit(
            ctx,
            {"running": None, "stopped": False, "reason": "unmanaged browser (pass --force to close)"},
            "browser is externally managed; pass --force to close it via CDP",
        )
        return

    stopped = False
    method = None
    # Prefer graceful CDP Browser.close so profile state flushes cleanly.
    try:
        cdp.close_browser(state["port"])
        deadline = time.time() + 4
        while time.time() < deadline:
            try:
                cdp.get_version(state["port"])
                time.sleep(0.2)
            except cdp.CDPError:
                stopped = True
                method = "cdp"
                break
    except cdp.CDPError:
        pass

    if not stopped and pid:
        if _terminate_pid(pid):
            stopped = True
            method = "pid"

    state["pid"] = None
    state["managed"] = False
    state["active_target"] = None
    save_state(state)
    emit(
        ctx,
        {"running": False, "stopped": stopped, "method": method, "stopped_pid": pid if stopped else None},
        f"browser stopped ({method})" if stopped else "no managed browser process found",
    )


@browser.command("status")
@click.pass_context
def browser_status(ctx):
    state = effective_state(ctx)
    try:
        version = cdp.get_version(state["port"])
        targets = cdp.list_targets(state["port"])
        emit(
            ctx,
            {
                "running": True,
                "browser": version.get("Browser"),
                "protocol": version.get("Protocol-Version"),
                "port": state["port"],
                "pid": state.get("pid"),
                "managed": bool(state.get("managed")),
                "tabs": len(targets),
                "profile": state["profile"],
            },
            f"{version.get('Browser')} on port {state['port']}, {len(targets)} tab(s)",
        )
    except cdp.CDPError:
        emit(
            ctx,
            {"running": False, "port": state["port"]},
            f"not running (port {state['port']})",
        )


# ---------------------------------------------------------------- tabs

@cli.group()
def tab():
    """Manage tabs (targets)."""


@tab.command("list")
@click.option("--all", "include_internal", is_flag=True, help="Include internal devtools/extension page targets")
@click.pass_context
def tab_list(ctx, include_internal):
    state = effective_state(ctx)
    targets = cdp.list_targets(state["port"], include_internal=include_internal)
    rows = [
        {
            "index": i,
            "id": t["id"],
            "title": t.get("title", ""),
            "url": t.get("url", ""),
            "active": t["id"] == state.get("active_target"),
            "attachable": bool(t.get("webSocketDebuggerUrl")),
        }
        for i, t in enumerate(targets)
    ]
    human = "\n".join(
        f"{r['index']}{'*' if r['active'] else ' '} {r['title'][:50]}  {r['url']}"
        for r in rows
    ) or "(no tabs)"
    emit(ctx, {"tabs": rows}, human)


@tab.command("new")
@click.argument("url", default="about:blank")
@click.pass_context
def tab_new(ctx, url):
    state = effective_state(ctx)
    t = cdp.new_target(state["port"], url)
    state["active_target"] = t["id"]
    save_state(state)
    emit(ctx, {"id": t["id"], "url": t.get("url", url)}, f"new tab {t['id']} -> {url}")


@tab.command("close")
@click.argument("index", type=int)
@click.pass_context
def tab_close(ctx, index):
    state = effective_state(ctx)
    targets = cdp.list_targets(state["port"])
    if index < 0 or index >= len(targets):
        raise click.ClickException(f"tab index {index} out of range ({len(targets)} tabs)")
    victim = targets[index]
    cdp.close_target(state["port"], victim["id"])
    if state.get("active_target") == victim["id"]:
        state["active_target"] = None
        save_state(state)
    emit(ctx, {"closed": victim["id"]}, f"closed tab {index} ({victim.get('url', '')})")


@tab.command("activate")
@click.argument("index", type=int)
@click.pass_context
def tab_activate(ctx, index):
    state = effective_state(ctx)
    targets = cdp.list_targets(state["port"])
    if index < 0 or index >= len(targets):
        raise click.ClickException(f"tab index {index} out of range ({len(targets)} tabs)")
    t = targets[index]
    cdp.activate_target(state["port"], t["id"])
    state["active_target"] = t["id"]
    save_state(state)
    emit(ctx, {"active": t["id"], "url": t.get("url", "")}, f"active tab {index}: {t.get('url', '')}")


# ---------------------------------------------------------------- navigation

@cli.command()
@click.argument("url")
@click.option("--lite", is_flag=True, help="Block images/media/fonts during load (saves traffic)")
@click.option("--timeout", default=30, type=int)
@click.pass_context
def goto(ctx, url, lite, timeout):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.send("Page.enable")
        if lite:
            session.fetch_block_types = BLOCK_TYPES_LITE
            session.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})
        result = session.send("Page.navigate", {"url": url})
        if result.get("errorText"):
            raise click.ClickException(f"navigation error: {result['errorText']}")
        loaded = session.wait_for_load(timeout=timeout)
        if lite:
            try:
                session.send("Fetch.disable")
            except cdp.CDPError:
                pass
        state["lite"] = lite
        save_state(state)
        current = session.evaluate("location.href")
        title_val = session.evaluate("document.title")
        emit(
            ctx,
            {"url": current, "title": title_val, "loaded": loaded, "lite": lite},
            f"{title_val}\n{current}",
        )
    finally:
        session.close()


@cli.command()
@click.pass_context
def back(ctx):
    _history(ctx, "history.back()")


@cli.command()
@click.pass_context
def forward(ctx):
    _history(ctx, "history.forward()")


def _history(ctx, expr):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.evaluate(expr)
        session.wait_for_load(timeout=15)
        current = session.evaluate("location.href")
        emit(ctx, {"url": current}, current)
    finally:
        session.close()


@cli.command()
@click.pass_context
def reload(ctx):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.send("Page.enable")
        session.send("Page.reload")
        session.wait_for_load(timeout=30)
        current = session.evaluate("location.href")
        emit(ctx, {"url": current}, current)
    finally:
        session.close()


@cli.command()
@click.pass_context
def url(ctx):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        u = session.evaluate("location.href")
        emit(ctx, {"url": u}, u)
    finally:
        session.close()


@cli.command()
@click.pass_context
def title(ctx):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        t = session.evaluate("document.title")
        emit(ctx, {"title": t}, t)
    finally:
        session.close()


# ---------------------------------------------------------------- inspection

@cli.command()
@click.option("--selector", default=None)
@click.option("--max-chars", default=20000, type=int)
@click.pass_context
def text(ctx, selector, max_chars):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        if selector:
            expr = (
                f"(() => {{ const el = document.querySelector({json.dumps(selector)});"
                f" return el ? el.innerText : null; }})()"
            )
        else:
            expr = "document.body ? document.body.innerText : ''"
        value = session.evaluate(expr)
        if value is None:
            raise click.ClickException(f"selector not found: {selector}")
        value = value[:max_chars]
        emit(ctx, {"text": value, "chars": len(value)}, value)
    finally:
        session.close()


@cli.command()
@click.option("--selector", default=None)
@click.pass_context
def html(ctx, selector):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        if selector:
            expr = (
                f"(() => {{ const el = document.querySelector({json.dumps(selector)});"
                f" return el ? el.outerHTML : null; }})()"
            )
        else:
            expr = "document.documentElement.outerHTML"
        value = session.evaluate(expr)
        if value is None:
            raise click.ClickException(f"selector not found: {selector}")
        emit(ctx, {"html": value}, value)
    finally:
        session.close()


@cli.command()
@click.argument("selector")
@click.option("--limit", default=20, type=int)
@click.pass_context
def query(ctx, selector, limit):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        expr = f"""(() => {{
          const els = Array.from(document.querySelectorAll({json.dumps(selector)})).slice(0, {limit});
          return els.map(el => ({{
            tag: el.tagName.toLowerCase(),
            text: (el.innerText || el.textContent || '').trim().slice(0, 200),
            id: el.id || null,
            class: (typeof el.className === 'string' ? el.className : null),
            href: el.getAttribute('href'), src: el.getAttribute('src'),
            name: el.getAttribute('name'), type: el.getAttribute('type'),
            placeholder: el.getAttribute('placeholder'),
            autocomplete: el.getAttribute('autocomplete'),
            aria_label: el.getAttribute('aria-label'),
            title: el.getAttribute('title'),
            value: (el.getAttribute('type') === 'password' ? null : ('value' in el ? String(el.value).slice(0, 200) : null))
          }}));
        }})()"""
        rows = session.evaluate(expr)
        human = "\n".join(f"<{r['tag']}> {r['text'][:80]}" for r in rows) or "(no matches)"
        emit(ctx, {"matches": rows, "count": len(rows)}, human)
    finally:
        session.close()


@cli.command()
@click.pass_context
def links(ctx):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        rows = session.evaluate(
            """(() => Array.from(document.querySelectorAll('a[href]')).map(a => ({
          text: (a.innerText || '').trim().slice(0, 120), href: a.href })))()"""
        )
        human = "\n".join(f"{r['text'][:60]}  {r['href']}" for r in rows) or "(no links)"
        emit(ctx, {"links": rows, "count": len(rows)}, human)
    finally:
        session.close()


# ---------------------------------------------------------------- actions

@cli.command("click")
@click.argument("selector")
@click.pass_context
def click_cmd(ctx, selector):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.send("DOM.enable")
        session.evaluate(
            f"document.querySelector({json.dumps(selector)})?.scrollIntoView({{block: 'center'}})"
        )
        doc = session.send("DOM.getDocument")
        node = session.send(
            "DOM.querySelector",
            {"nodeId": doc["root"]["nodeId"], "selector": selector},
        )
        if not node.get("nodeId"):
            raise click.ClickException(f"selector not found: {selector}")
        quads = session.send("DOM.getContentQuads", {"nodeId": node["nodeId"]})
        if quads.get("quads"):
            q = quads["quads"][0]
            x = sum(q[0::2]) / 4
            y = sum(q[1::2]) / 4
            for etype in ("mousePressed", "mouseReleased"):
                session.send(
                    "Input.dispatchMouseEvent",
                    {"type": etype, "x": x, "y": y, "button": "left", "clickCount": 1},
                )
        else:
            session.evaluate(f"document.querySelector({json.dumps(selector)}).click()")
        emit(ctx, {"clicked": selector}, f"clicked {selector}")
    finally:
        session.close()


@cli.command()
@click.argument("selector")
@click.argument("value")
@click.pass_context
def fill(ctx, selector, value):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.send("DOM.enable")
        doc = session.send("DOM.getDocument")
        node = session.send(
            "DOM.querySelector",
            {"nodeId": doc["root"]["nodeId"], "selector": selector},
        )
        if not node.get("nodeId"):
            raise click.ClickException(f"selector not found: {selector}")
        session.send("DOM.focus", {"nodeId": node["nodeId"]})
        session.send(
            "Input.dispatchKeyEvent",
            {
                "type": "keyDown",
                "key": "a",
                "code": "KeyA",
                "modifiers": 2,
                "windowsVirtualKeyCode": 65,
            },
        )
        session.send(
            "Input.dispatchKeyEvent",
            {
                "type": "keyUp",
                "key": "a",
                "code": "KeyA",
                "modifiers": 2,
                "windowsVirtualKeyCode": 65,
            },
        )
        session.send("Input.insertText", {"text": value})
        readback = session.evaluate(f"document.querySelector({json.dumps(selector)}).value")
        emit(ctx, {"filled": selector, "value": readback}, f"filled {selector} = {readback!r}")
    finally:
        session.close()


KEYS = {
    "Enter": (13, "Enter"),
    "Tab": (9, "Tab"),
    "Escape": (27, "Escape"),
    "Backspace": (8, "Backspace"),
    "Delete": (46, "Delete"),
    "ArrowDown": (40, "ArrowDown"),
    "ArrowUp": (38, "ArrowUp"),
    "ArrowLeft": (37, "ArrowLeft"),
    "ArrowRight": (39, "ArrowRight"),
    " ": (32, " "),
    "Space": (32, " "),
}


@cli.command()
@click.argument("key")
@click.pass_context
def press(ctx, key):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        if key in KEYS:
            code, text_value = KEYS[key]
            for etype in ("keyDown", "keyUp"):
                session.send(
                    "Input.dispatchKeyEvent",
                    {
                        "type": etype,
                        "key": key,
                        "code": key,
                        "windowsVirtualKeyCode": code,
                        "text": text_value if etype == "keyDown" else "",
                    },
                )
        elif len(key) == 1:
            session.send("Input.insertText", {"text": key})
        else:
            raise click.ClickException(f"unknown key: {key} (known: {', '.join(KEYS)})")
        emit(ctx, {"pressed": key}, f"pressed {key}")
    finally:
        session.close()


@cli.command()
@click.argument("selector")
@click.option("--timeout", default=15, type=int)
@click.pass_context
def wait(ctx, selector, timeout):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        deadline = time.time() + timeout
        found = False
        while time.time() < deadline:
            found = bool(session.evaluate(f"!!document.querySelector({json.dumps(selector)})"))
            if found:
                break
            time.sleep(0.3)
        if not found:
            raise click.ClickException(f"timeout after {timeout}s waiting for: {selector}")
        emit(ctx, {"found": selector}, f"found {selector}")
    finally:
        session.close()


@cli.command("eval")
@click.argument("expression")
@click.option("--await-promise", is_flag=True)
@click.pass_context
def eval_cmd(ctx, expression, await_promise):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        value = session.evaluate(expression, await_promise=await_promise)
        emit(ctx, {"value": value}, json.dumps(value, ensure_ascii=False))
    finally:
        session.close()


# ---------------------------------------------------------------- capture

@cli.command()
@click.argument("path")
@click.option("--full", is_flag=True, help="Capture full page, beyond the viewport")
@click.pass_context
def screenshot(ctx, path, full):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.send("Page.enable")
        params = {"format": "png", "fromSurface": True}
        if full:
            metrics = session.send("Page.getLayoutMetrics")
            size = metrics["contentSize"]
            params["captureBeyondViewport"] = True
            params["clip"] = {
                "x": 0,
                "y": 0,
                "width": size["width"],
                "height": size["height"],
                "scale": 1,
            }
        result = session.send("Page.captureScreenshot", params, timeout=60)
        raw = base64.b64decode(result["data"])
        _write_verified(path, raw, b"\x89PNG", "PNG")
        emit(ctx, {"path": path, "bytes": len(raw)}, f"screenshot saved: {path} ({len(raw):,} bytes)")
    finally:
        session.close()


@cli.command()
@click.argument("path")
@click.pass_context
def pdf(ctx, path):
    state = effective_state(ctx)
    _, session = connect(ctx, state)
    try:
        session.send("Page.enable")
        result = session.send("Page.printToPDF", {"printBackground": True}, timeout=60)
        raw = base64.b64decode(result["data"])
        _write_verified(path, raw, b"%PDF-", "PDF")
        emit(ctx, {"path": path, "bytes": len(raw)}, f"pdf saved: {path} ({len(raw):,} bytes)")
    finally:
        session.close()


def _write_verified(path, raw, magic, kind):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "wb") as f:
        f.write(raw)
    with open(path, "rb") as f:
        head = f.read(len(magic))
    if head != magic:
        raise click.ClickException(f"output verification failed: {path} is not a valid {kind}")


def main():
    _ensure_utf8_stdio()
    cli(standalone_mode=True)


if __name__ == "__main__":
    main()
