"""Configuration and profile loading for page-cli (Spec Section 5, C01).

Precedence (highest to lowest):
1. CLI options
2. Environment variables (PAGE_CLI_*)
3. Selected profile (`profiles.<name>`)
4. `profiles.default`
5. Built-in defaults

Null values in profile dicts mean "unset, fall back to the layer below".
Empty env vars:
- PAGE_CLI_GATEWAY_AUDIT_LOG / EVENTS_LOG / BASE_URL == "" -> None
- PAGE_CLI_GATEWAY_HEALTH_URL == "" -> "" (skip HTTP health check)
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple
import urllib.parse

from .adapter_gemini import ADAPTER


class ConfigError(RuntimeError):
    """Configuration or profile validation failure (always exits 64)."""

    def __init__(self, message: str, *, path: Optional[str] = None, detail: Optional[str] = None) -> None:
        super().__init__(message)
        self.path = path
        self.detail = detail or message


VALID_MODES = ("task", "chat")
VALID_TELEMETRY_MODES = ("auto", "gembridge", "native", "none")
VALID_WINDOW_MODES = ("hidden", "offscreen", "minimized", "headless")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

DEFAULT_FORBIDDEN_CHROME_PROFILE_MARKERS: Tuple[str, ...] = (
    "google\\chrome\\user data",
    "google/chrome/user data",
)

ATTACH_HARD_MAX_FILES = 10
ATTACH_HARD_MAX_FILE_BYTES = 100_000_000
ATTACH_HARD_MAX_VIDEO_BYTES = 2_000_000_000
ATTACH_HARD_MAX_TOTAL_BYTES = 2_000_000_000
ATTACH_HARD_MAX_VIDEO_DURATION_SECONDS = 3600

DEFAULT_ATTACH_ALLOWED_EXTENSIONS: Tuple[str, ...] = (
    ".pdf", ".txt", ".md",
    ".png", ".jpg", ".jpeg", ".webp",
    ".mp4", ".mov", ".webm",
    ".mp3", ".wav", ".m4a",
    ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx",
    ".csv", ".json", ".zip",
)

BUILTIN_DEFAULT_PROFILE: Dict[str, Any] = {
    "chrome": {
        "cdp_port": 9322,
        "url": ADAPTER["url"],
        "executable": None,
        "user_data_dir": None,
        "window_mode": "offscreen",
        "window_position": "-32000,-32000",
        "window_size": "1280,900",
        "launch_timeout_seconds": 30,
    },
    "attach": {
        "max_files": ATTACH_HARD_MAX_FILES,
        "max_file_bytes": ATTACH_HARD_MAX_FILE_BYTES,
        "max_video_bytes": ATTACH_HARD_MAX_VIDEO_BYTES,
        "max_total_bytes": ATTACH_HARD_MAX_TOTAL_BYTES,
        "max_video_duration_seconds": ATTACH_HARD_MAX_VIDEO_DURATION_SECONDS,
        "ready_timeout_seconds": 300,
        "allowed_extensions": list(DEFAULT_ATTACH_ALLOWED_EXTENSIONS),
    },
    "ask": {
        "timeout_seconds": 600,
        "mode": "task",
        "gateway_telemetry": "auto",
    },
    "gateway": {
        "audit_log": None,
        "health_url": "http://127.0.0.1:8790/health",
        "events_log": None,
        "base_url": None,
    },
    "paths": {
        "lock_dir": None,
        "history_file": None,
    },
    "repl": {
        "status_line": True,
        "persist_history": True,
        "history_limit": 1000,
    },
    "limits": {
        "prompt_file_bytes": 1048576,
        "diff_bytes": 262144,
        "list_limit": 20,
    },
    "account": {
        "expected": None,
        "forbidden_markers": [],
        "protected_conversations": [],
        "guard_retry_ms": 6000,
        "guard_retry_interval_ms": 500,
    },
}

BUILTIN_PROFILE_OVERLAYS: Dict[str, Dict[str, Any]] = {
    "default": {},
    "orca": {
        "ask": {
            "timeout_seconds": 480,
        },
    },
}

KNOWN_TOP_KEYS = {"default_profile", "profiles"}
KNOWN_SECTION_KEYS: Dict[str, set[str]] = {
    section: set(keys.keys()) for section, keys in BUILTIN_DEFAULT_PROFILE.items()
}


@dataclass(frozen=True)
class ResolvedConfig:
    home_dir: str
    config_path: str
    config_exists: bool
    profile: str
    cdp_port: int
    chrome_url: str
    timeout_seconds: int
    mode: str
    gateway_telemetry: str
    gateway_audit_log: Optional[str]
    gateway_health_url: Optional[str]
    gateway_events_log: Optional[str]
    gateway_base_url: Optional[str]
    lock_dir: str
    history_file: str
    repl_status_line: bool
    repl_persist_history: bool
    repl_history_limit: int
    limit_prompt_file_bytes: int
    limit_diff_bytes: int
    limit_list_limit: int
    expected_account: Optional[str] = None
    forbidden_account_markers: Tuple[str, ...] = field(default_factory=tuple)
    protected_conversations: Tuple[str, ...] = field(default_factory=tuple)
    warnings: Tuple[str, ...] = field(default_factory=tuple)
    port_lock_conflicts: Tuple[str, ...] = field(default_factory=tuple)
    # Addon CLI Section 5.1 extensions
    chrome_executable: Optional[str] = None
    chrome_user_data_dir: Optional[str] = None
    chrome_window_mode: str = "offscreen"
    chrome_window_position: str = "-32000,-32000"
    chrome_window_size: str = "1280,900"
    chrome_launch_timeout_seconds: int = 30
    attach_max_files: int = ATTACH_HARD_MAX_FILES
    attach_max_file_bytes: int = ATTACH_HARD_MAX_FILE_BYTES
    attach_max_video_bytes: int = ATTACH_HARD_MAX_VIDEO_BYTES
    attach_max_total_bytes: int = ATTACH_HARD_MAX_TOTAL_BYTES
    attach_max_video_duration_seconds: int = ATTACH_HARD_MAX_VIDEO_DURATION_SECONDS
    attach_ready_timeout_seconds: int = 300
    attach_allowed_extensions: Tuple[str, ...] = DEFAULT_ATTACH_ALLOWED_EXTENSIONS
    account_guard_retry_ms: int = 6000
    account_guard_retry_interval_ms: int = 500


def resolve_app_base_dir(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Return executable directory for frozen portable bundles (or GEMINI_PAGE_CLI_APP_DIR override)."""
    e = env if env is not None else os.environ
    override = (e.get("GEMINI_PAGE_CLI_APP_DIR") or "").strip()
    if override:
        return os.path.abspath(override)
    if getattr(sys, "frozen", False):
        return os.path.abspath(os.path.dirname(os.path.realpath(sys.executable)))
    return None


def _detect_portable_root_from_cli_dir(cli_dir: str) -> Optional[str]:
    """Return `<bundle_root>` when `cli_dir` uses `<bundle_root>/data/page-cli` layout."""
    p = Path(cli_dir).resolve()
    if p.name.lower() == "page-cli" and p.parent.name.lower() == "data":
        return str(p.parent.parent)
    return None


def _resolve_relative_to_base(raw_path: Optional[str], base_dir: str) -> Optional[str]:
    if not isinstance(raw_path, str):
        return raw_path
    cleaned = raw_path.strip()
    if not cleaned:
        return cleaned
    expanded = os.path.expanduser(cleaned)
    if os.path.isabs(expanded):
        return os.path.abspath(expanded)
    return os.path.abspath(os.path.join(base_dir, expanded))


def _read_portable_service_ports(portable_root: str) -> Tuple[Optional[int], Optional[int]]:
    """Read allocated gateway port and CDP port from `<portable_root>/data/gateway/service.json` (read-only)."""
    svc_path = os.path.join(portable_root, "data", "gateway", "service.json")
    if not os.path.isfile(svc_path):
        return None, None
    try:
        raw = json.loads(open(svc_path, "r", encoding="utf-8").read())
        if not isinstance(raw, dict):
            return None, None
        p_val = raw.get("port")
        c_val = raw.get("browser_cdp_port")
        gw_port = p_val if isinstance(p_val, int) and not isinstance(p_val, bool) and 1 <= p_val <= 65535 else None
        cdp_port = c_val if isinstance(c_val, int) and not isinstance(c_val, bool) and 1 <= c_val <= 65535 else None
        return gw_port, cdp_port
    except (OSError, ValueError):
        return None, None


def resolve_home_dir(env: Optional[Mapping[str, str]] = None) -> str:
    e = env if env is not None else os.environ
    env_home = e.get("PAGE_CLI_HOME")
    if env_home:
        return os.path.abspath(env_home)
    app_dir = resolve_app_base_dir(e)
    if app_dir is not None:
        return os.path.abspath(os.path.join(app_dir, "data", "page-cli"))
    if os.name == "nt":
        base = e.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.abspath(os.path.join(base, "gemini-page-cli"))
    return os.path.abspath(os.path.join(os.path.expanduser("~"), ".gemini-page-cli"))


def default_config_path(env: Optional[Mapping[str, str]] = None) -> str:
    e = env if env is not None else os.environ
    if e.get("PAGE_CLI_CONFIG"):
        return os.path.abspath(e["PAGE_CLI_CONFIG"])
    return os.path.join(resolve_home_dir(e), "config.json")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _norm_dir(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _deep_merge_non_null(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Deep merge override onto base; None means 'unset, keep lower layer'."""
    out = copy.deepcopy(base)
    for key, val in override.items():
        if val is None:
            continue
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge_non_null(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def _validate_loopback_url(url: str, key_name: str, cfg_path: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：{key_name} 不是合法 HTTP(S) URL ({url!r})",
            path=cfg_path,
            detail=f"{key_name} invalid url",
        )
    if parts.hostname.lower() not in LOOPBACK_HOSTS:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：{key_name} 只允许回环地址 127.0.0.1/localhost ({parts.hostname!r})",
            path=cfg_path,
            detail=f"{key_name} non-loopback host",
        )


def _validate_profile_dict(
    profile_name: str,
    raw: Any,
    cfg_path: str,
    warnings: List[str],
) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：profiles.{profile_name} 必须是对象",
            path=cfg_path,
            detail=f"profiles.{profile_name} must be object",
        )
    cleaned: Dict[str, Any] = {}
    for sec_name, sec_val in raw.items():
        if sec_name not in KNOWN_SECTION_KEYS:
            warnings.append(f"unknown config key: profiles.{profile_name}.{sec_name}")
            continue
        if sec_val is None:
            continue
        if not isinstance(sec_val, dict):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：profiles.{profile_name}.{sec_name} 必须是对象",
                path=cfg_path,
                detail=f"profiles.{profile_name}.{sec_name} must be object",
            )
        sec_clean: Dict[str, Any] = {}
        known_keys = KNOWN_SECTION_KEYS[sec_name]
        for k, v in sec_val.items():
            if k not in known_keys:
                warnings.append(f"unknown config key: profiles.{profile_name}.{sec_name}.{k}")
                continue
            sec_clean[k] = v
        cleaned[sec_name] = sec_clean
    return cleaned


def _parse_csv_list(raw: str) -> List[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _validate_merged_values(merged: Dict[str, Any], cfg_path: str, profile_name: str) -> None:
    chrome = merged["chrome"]
    attach = merged["attach"]
    ask = merged["ask"]
    gw = merged["gateway"]
    paths = merged["paths"]
    repl = merged["repl"]
    limits = merged["limits"]
    account = merged["account"]

    cdp_port = chrome["cdp_port"]
    if not _is_int(cdp_port) or not (1 <= cdp_port <= 65535):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：profile {profile_name} 的 chrome.cdp_port 必须为 1-65535 整数 ({cdp_port!r})",
            path=cfg_path,
            detail="invalid chrome.cdp_port",
        )
    if chrome["url"] is not None and not isinstance(chrome["url"], str):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：chrome.url 必须是字符串",
            path=cfg_path,
            detail="invalid chrome.url",
        )
    for c_opt in ("executable", "user_data_dir"):
        val = chrome.get(c_opt)
        if val is not None and not isinstance(val, str):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：chrome.{c_opt} 必须是字符串或 null",
                path=cfg_path,
                detail=f"invalid chrome.{c_opt}",
            )
    if chrome.get("window_mode") not in VALID_WINDOW_MODES:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：chrome.window_mode 必须是 {VALID_WINDOW_MODES} 之一 ({chrome.get('window_mode')!r})",
            path=cfg_path,
            detail="invalid chrome.window_mode",
        )
    for pair_key in ("window_position", "window_size"):
        pv = chrome.get(pair_key)
        if not isinstance(pv, str) or len(pv.split(",")) != 2:
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：chrome.{pair_key} 必须是 'x,y' 格式 ({pv!r})",
                path=cfg_path,
                detail=f"invalid chrome.{pair_key}",
            )
        try:
            a_i, b_i = (int(x.strip()) for x in pv.split(","))
            if pair_key == "window_size" and (a_i < 200 or b_i < 200):
                raise ValueError("size too small")
        except ValueError as exc:
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：chrome.{pair_key} 数值非法 ({pv!r})",
                path=cfg_path,
                detail=f"invalid chrome.{pair_key}",
            ) from exc
    lt_s = chrome.get("launch_timeout_seconds")
    if not _is_int(lt_s) or not (5 <= lt_s <= 120):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：chrome.launch_timeout_seconds 必须为 5-120 整数 ({lt_s!r})",
            path=cfg_path,
            detail="invalid chrome.launch_timeout_seconds",
        )

    # Validate attach limits (Spec 5.1 hard caps: user may lower, cannot raise above official limits)
    if not _is_int(attach["max_files"]) or not (1 <= attach["max_files"] <= ATTACH_HARD_MAX_FILES):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.max_files 必须为 1-{ATTACH_HARD_MAX_FILES} 整数 ({attach['max_files']!r})",
            path=cfg_path,
            detail="invalid attach.max_files",
        )
    if not _is_int(attach["max_file_bytes"]) or not (1 <= attach["max_file_bytes"] <= ATTACH_HARD_MAX_FILE_BYTES):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.max_file_bytes 必须为 1-{ATTACH_HARD_MAX_FILE_BYTES} 整数 ({attach['max_file_bytes']!r})",
            path=cfg_path,
            detail="invalid attach.max_file_bytes",
        )
    if not _is_int(attach["max_video_bytes"]) or not (1 <= attach["max_video_bytes"] <= ATTACH_HARD_MAX_VIDEO_BYTES):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.max_video_bytes 必须为 1-{ATTACH_HARD_MAX_VIDEO_BYTES} 整数 ({attach['max_video_bytes']!r})",
            path=cfg_path,
            detail="invalid attach.max_video_bytes",
        )
    if not _is_int(attach["max_total_bytes"]) or not (1 <= attach["max_total_bytes"] <= ATTACH_HARD_MAX_TOTAL_BYTES):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.max_total_bytes 必须为 1-{ATTACH_HARD_MAX_TOTAL_BYTES} 整数 ({attach['max_total_bytes']!r})",
            path=cfg_path,
            detail="invalid attach.max_total_bytes",
        )
    if not _is_int(attach["max_video_duration_seconds"]) or not (1 <= attach["max_video_duration_seconds"] <= ATTACH_HARD_MAX_VIDEO_DURATION_SECONDS):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.max_video_duration_seconds 必须为 1-{ATTACH_HARD_MAX_VIDEO_DURATION_SECONDS} 整数",
            path=cfg_path,
            detail="invalid attach.max_video_duration_seconds",
        )
    if not _is_int(attach["ready_timeout_seconds"]) or not (5 <= attach["ready_timeout_seconds"] <= 1800):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.ready_timeout_seconds 必须为 5-1800 整数",
            path=cfg_path,
            detail="invalid attach.ready_timeout_seconds",
        )
    raw_exts = attach.get("allowed_extensions")
    if not isinstance(raw_exts, list) or not raw_exts or not all(isinstance(x, str) and x.strip().startswith(".") for x in raw_exts):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：attach.allowed_extensions 必须是非空扩展名数组（以 '.' 开头）",
            path=cfg_path,
            detail="invalid attach.allowed_extensions",
        )
    attach["allowed_extensions"] = [x.strip().lower() for x in raw_exts]

    timeout_s = ask["timeout_seconds"]
    if not _is_int(timeout_s) or not (1 <= timeout_s <= 3600):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：profile {profile_name} 的 ask.timeout_seconds 必须为 1-3600 整数 ({timeout_s!r})",
            path=cfg_path,
            detail="invalid ask.timeout_seconds",
        )
    if ask["mode"] not in VALID_MODES:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：ask.mode 必须是 {VALID_MODES} 之一 ({ask['mode']!r})",
            path=cfg_path,
            detail="invalid ask.mode",
        )
    if ask["gateway_telemetry"] not in VALID_TELEMETRY_MODES:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：ask.gateway_telemetry 必须是 {VALID_TELEMETRY_MODES} 之一 ({ask['gateway_telemetry']!r})",
            path=cfg_path,
            detail="invalid ask.gateway_telemetry",
        )

    for gw_key in ("audit_log", "health_url", "events_log", "base_url"):
        val = gw[gw_key]
        if val is not None and not isinstance(val, str):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：gateway.{gw_key} 必须是字符串或 null",
                path=cfg_path,
                detail=f"invalid gateway.{gw_key}",
            )
    if gw["health_url"]:
        _validate_loopback_url(gw["health_url"], "gateway.health_url", cfg_path)
    if gw["base_url"]:
        _validate_loopback_url(gw["base_url"], "gateway.base_url", cfg_path)

    for p_key in ("lock_dir", "history_file"):
        val = paths[p_key]
        if val is not None and not isinstance(val, str):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：paths.{p_key} 必须是字符串或 null",
                path=cfg_path,
                detail=f"invalid paths.{p_key}",
            )

    for b_key in ("status_line", "persist_history"):
        if not isinstance(repl[b_key], bool):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：repl.{b_key} 必须是布尔值",
                path=cfg_path,
                detail=f"invalid repl.{b_key}",
            )
    if not _is_int(repl["history_limit"]) or repl["history_limit"] < 0:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：repl.history_limit 必须是非负整数",
            path=cfg_path,
            detail="invalid repl.history_limit",
        )

    for l_key in ("prompt_file_bytes", "diff_bytes", "list_limit"):
        if not _is_int(limits[l_key]) or limits[l_key] < 1:
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：limits.{l_key} 必须是正整数",
                path=cfg_path,
                detail=f"invalid limits.{l_key}",
            )

    exp_acct = account["expected"]
    if exp_acct is not None and not isinstance(exp_acct, str):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：account.expected 必须是字符串或 null",
            path=cfg_path,
            detail="invalid account.expected",
        )
    for list_key in ("forbidden_markers", "protected_conversations"):
        raw_list = account[list_key]
        if raw_list is None:
            account[list_key] = []
        elif isinstance(raw_list, str):
            account[list_key] = _parse_csv_list(raw_list)
        elif isinstance(raw_list, list) and all(isinstance(item, str) for item in raw_list):
            account[list_key] = [item.strip() for item in raw_list if item.strip()]
        else:
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：account.{list_key} 必须是字符串数组或逗号分隔字符串",
                path=cfg_path,
                detail=f"invalid account.{list_key}",
            )

    # Validate account.guard_retry_ms (0..30000) & guard_retry_interval_ms (100..2000)
    gr_ms = account.get("guard_retry_ms")
    if not _is_int(gr_ms) or not (0 <= gr_ms <= 30000):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：account.guard_retry_ms 必须为 0-30000 整数 ({gr_ms!r})",
            path=cfg_path,
            detail="invalid account.guard_retry_ms",
        )
    gr_iv = account.get("guard_retry_interval_ms")
    if not _is_int(gr_iv) or not (100 <= gr_iv <= 2000):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：account.guard_retry_interval_ms 必须为 100-2000 整数 ({gr_iv!r})",
            path=cfg_path,
            detail="invalid account.guard_retry_interval_ms",
        )

    # Reject chrome.user_data_dir pointing at system default Chrome User Data or forbidden markers
    udd = chrome.get("user_data_dir")
    if isinstance(udd, str) and udd.strip():
        low_udd = udd.strip().lower().replace("/", "\\")
        for marker in DEFAULT_FORBIDDEN_CHROME_PROFILE_MARKERS:
            if marker.replace("/", "\\") in low_udd:
                raise ConfigError(
                    f"配置文件 {cfg_path} 有误：chrome.user_data_dir 不得指向系统默认 Chrome User Data",
                    path=cfg_path,
                    detail="forbidden chrome.user_data_dir",
                )
        for fmarker in account["forbidden_markers"]:
            if fmarker.lower() in low_udd:
                raise ConfigError(
                    f"配置文件 {cfg_path} 有误：chrome.user_data_dir 包含配置的禁用标记",
                    path=cfg_path,
                    detail="forbidden chrome.user_data_dir",
                )


def _check_port_lock_conflicts(
    cleaned_profiles: Dict[str, Dict[str, Any]],
    home_dir: str,
    env: Mapping[str, str],
) -> List[str]:
    """Detect profiles sharing a chrome.cdp_port with differing lock_dir values."""
    default_cfg = cleaned_profiles.get("default", {})
    names = sorted(set(["default", *cleaned_profiles.keys()]))
    port_to_locks: Dict[int, Dict[str, List[str]]] = {}
    env_lock = env.get("PAGE_CLI_LOCK_DIR") or None
    env_port_raw = env.get("PAGE_CLI_CDP_PORT")
    env_port: Optional[int] = None
    if env_port_raw:
        try:
            env_port = int(env_port_raw)
        except ValueError:
            env_port = None

    for name in names:
        merged = copy.deepcopy(BUILTIN_DEFAULT_PROFILE)
        merged = _deep_merge_non_null(merged, default_cfg)
        if name in BUILTIN_PROFILE_OVERLAYS:
            merged = _deep_merge_non_null(merged, BUILTIN_PROFILE_OVERLAYS[name])
        if name in cleaned_profiles and name != "default":
            merged = _deep_merge_non_null(merged, cleaned_profiles[name])
        port = env_port if env_port is not None else merged["chrome"]["cdp_port"]
        if not _is_int(port):
            continue
        raw_lock = env_lock or merged["paths"]["lock_dir"] or home_dir
        norm_lock = _norm_dir(raw_lock)
        port_to_locks.setdefault(port, {}).setdefault(norm_lock, []).append(name)

    conflicts: List[str] = []
    for port, locks_map in sorted(port_to_locks.items()):
        if len(locks_map) > 1:
            details = ", ".join(
                f"{'/'.join(profs)}={ldir}" for ldir, profs in sorted(locks_map.items())
            )
            conflicts.append(
                f"cdp_port {port} has conflicting lock_dir across profiles: {details}"
            )
    return conflicts


def load_config(
    *,
    cli_config: Optional[str] = None,
    cli_profile: Optional[str] = None,
    cli_cdp_port: Optional[int] = None,
    cli_lock_dir: Optional[str] = None,
    cli_timeout: Optional[int] = None,
    cli_mode: Optional[str] = None,
    cli_gateway_telemetry: Optional[str] = None,
    cli_gateway_audit_log: Optional[str] = None,
    cli_gateway_health_url: Optional[str] = None,
    cli_gateway_events_log: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    enforce_port_lock_consistency: bool = False,
) -> ResolvedConfig:
    """Load, merge, and validate configuration per Spec Section 5."""
    e = env if env is not None else os.environ
    home_dir = resolve_home_dir(e)
    cfg_path = os.path.abspath(cli_config) if cli_config else default_config_path(e)

    warnings: List[str] = []
    raw_doc: Dict[str, Any] = {}
    config_exists = os.path.exists(cfg_path)
    if config_exists:
        if os.path.isdir(cfg_path):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：路径是目录而不是文件",
                path=cfg_path,
                detail="config path is directory",
            )
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
        except (OSError, ValueError) as exc:
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：JSON 解析或读取失败 ({exc})",
                path=cfg_path,
                detail=str(exc),
            ) from exc
        if not isinstance(loaded, dict):
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：根节点必须是 JSON 对象",
                path=cfg_path,
                detail="root must be object",
            )
        raw_doc = loaded

    for top_key in raw_doc.keys():
        if top_key not in KNOWN_TOP_KEYS:
            warnings.append(f"unknown config key: {top_key}")

    doc_default_profile = raw_doc.get("default_profile")
    if doc_default_profile is not None:
        if not isinstance(doc_default_profile, str) or not doc_default_profile.strip():
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：default_profile 必须是非空字符串",
                path=cfg_path,
                detail="invalid default_profile",
            )

    raw_profiles = raw_doc.get("profiles")
    if raw_profiles is None:
        raw_profiles = {}
    elif not isinstance(raw_profiles, dict):
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：profiles 必须是对象",
            path=cfg_path,
            detail="invalid profiles",
        )

    cleaned_profiles: Dict[str, Dict[str, Any]] = {}
    for pname, pval in raw_profiles.items():
        if not isinstance(pname, str) or not pname.strip():
            raise ConfigError(
                f"配置文件 {cfg_path} 有误：profile 名称必须是非空字符串",
                path=cfg_path,
                detail="invalid profile name",
            )
        cleaned_profiles[pname] = _validate_profile_dict(pname, pval, cfg_path, warnings)

    selected_profile = (
        cli_profile
        or e.get("PAGE_CLI_PROFILE")
        or doc_default_profile
        or "default"
    )

    available_profiles = set(BUILTIN_PROFILE_OVERLAYS.keys()) | set(cleaned_profiles.keys())
    if selected_profile not in available_profiles:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：profile '{selected_profile}' 不存在",
            path=cfg_path,
            detail=f"profile {selected_profile!r} not found",
        )

    # Layer 5 -> 4 -> 3 (built-in default -> portable instance defaults -> profiles.default -> built-in overlay -> profiles.<name>)
    merged = copy.deepcopy(BUILTIN_DEFAULT_PROFILE)
    app_dir = resolve_app_base_dir(e)
    portable_root = app_dir or _detect_portable_root_from_cli_dir(os.path.dirname(os.path.abspath(cfg_path)))
    if portable_root is not None:
        svc_port, svc_cdp = _read_portable_service_ports(portable_root)
        merged["chrome"]["user_data_dir"] = os.path.abspath(os.path.join(portable_root, "chrome-profile"))
        if svc_cdp is not None:
            merged["chrome"]["cdp_port"] = svc_cdp
        if svc_port is not None:
            merged["gateway"]["health_url"] = f"http://127.0.0.1:{svc_port}/health"
            merged["gateway"]["base_url"] = f"http://127.0.0.1:{svc_port}"
        else:
            # Uninitialized portable bundle must NEVER fall back to probing production 8790!
            merged["gateway"]["health_url"] = None
            merged["gateway"]["base_url"] = None

    if "default" in cleaned_profiles:
        merged = _deep_merge_non_null(merged, cleaned_profiles["default"])
    if selected_profile in BUILTIN_PROFILE_OVERLAYS:
        merged = _deep_merge_non_null(merged, BUILTIN_PROFILE_OVERLAYS[selected_profile])
    if selected_profile != "default" and selected_profile in cleaned_profiles:
        merged = _deep_merge_non_null(merged, cleaned_profiles[selected_profile])

    # Resolve relative paths from config.json against exe/portable base dir (or config file dir), NEVER cwd!
    path_base_dir = portable_root or os.path.dirname(os.path.abspath(cfg_path))
    if isinstance(merged["chrome"].get("user_data_dir"), str) and merged["chrome"]["user_data_dir"].strip():
        merged["chrome"]["user_data_dir"] = _resolve_relative_to_base(merged["chrome"]["user_data_dir"], path_base_dir)
    for p_key in ("lock_dir", "history_file"):
        if isinstance(merged["paths"].get(p_key), str) and merged["paths"][p_key].strip():
            merged["paths"][p_key] = _resolve_relative_to_base(merged["paths"][p_key], path_base_dir)
    for gw_p_key in ("audit_log", "events_log"):
        if isinstance(merged["gateway"].get(gw_p_key), str) and merged["gateway"][gw_p_key].strip():
            merged["gateway"][gw_p_key] = _resolve_relative_to_base(merged["gateway"][gw_p_key], path_base_dir)

    # Layer 2: Environment variables
    if "PAGE_CLI_CDP_PORT" in e and e["PAGE_CLI_CDP_PORT"] != "":
        try:
            merged["chrome"]["cdp_port"] = int(e["PAGE_CLI_CDP_PORT"])
        except ValueError as exc:
            raise ConfigError(
                f"环境变量 PAGE_CLI_CDP_PORT 有误：必须是整数 ({e['PAGE_CLI_CDP_PORT']!r})",
                path=cfg_path,
                detail="invalid PAGE_CLI_CDP_PORT",
            ) from exc

    if "PAGE_CLI_LOCK_DIR" in e and e["PAGE_CLI_LOCK_DIR"] != "":
        merged["paths"]["lock_dir"] = e["PAGE_CLI_LOCK_DIR"]

    if "PAGE_CLI_GATEWAY_AUDIT_LOG" in e:
        val = e["PAGE_CLI_GATEWAY_AUDIT_LOG"]
        merged["gateway"]["audit_log"] = val if val != "" else None

    if "PAGE_CLI_GATEWAY_HEALTH_URL" in e:
        # Empty string explicitly skips HTTP health check
        merged["gateway"]["health_url"] = e["PAGE_CLI_GATEWAY_HEALTH_URL"]

    if "PAGE_CLI_GATEWAY_EVENTS_LOG" in e:
        val = e["PAGE_CLI_GATEWAY_EVENTS_LOG"]
        merged["gateway"]["events_log"] = val if val != "" else None

    if "PAGE_CLI_GATEWAY_BASE_URL" in e:
        val = e["PAGE_CLI_GATEWAY_BASE_URL"]
        merged["gateway"]["base_url"] = val if val != "" else None

    if "PAGE_CLI_EXPECTED_ACCOUNT" in e:
        val = e["PAGE_CLI_EXPECTED_ACCOUNT"].strip()
        merged["account"]["expected"] = val if val != "" else None

    if "PAGE_CLI_FORBIDDEN_MARKERS" in e:
        val = e["PAGE_CLI_FORBIDDEN_MARKERS"].strip()
        merged["account"]["forbidden_markers"] = _parse_csv_list(val) if val else []

    if "PAGE_CLI_PROTECTED_CONVERSATIONS" in e:
        val = e["PAGE_CLI_PROTECTED_CONVERSATIONS"].strip()
        merged["account"]["protected_conversations"] = _parse_csv_list(val) if val else []

    # Layer 1: CLI overrides
    if cli_cdp_port is not None:
        merged["chrome"]["cdp_port"] = cli_cdp_port
    if cli_lock_dir is not None:
        merged["paths"]["lock_dir"] = cli_lock_dir
    if cli_timeout is not None:
        merged["ask"]["timeout_seconds"] = cli_timeout
    if cli_mode is not None:
        merged["ask"]["mode"] = cli_mode
    if cli_gateway_telemetry is not None:
        merged["ask"]["gateway_telemetry"] = cli_gateway_telemetry
    if cli_gateway_audit_log is not None:
        merged["gateway"]["audit_log"] = cli_gateway_audit_log or None
    if cli_gateway_health_url is not None:
        merged["gateway"]["health_url"] = cli_gateway_health_url
    if cli_gateway_events_log is not None:
        merged["gateway"]["events_log"] = cli_gateway_events_log or None

    # Validate merged values
    _validate_merged_values(merged, cfg_path, selected_profile)

    # Check same-port different-lock_dir conflicts across profiles in config
    conflicts = _check_port_lock_conflicts(cleaned_profiles, home_dir, e)
    if enforce_port_lock_consistency and conflicts:
        raise ConfigError(
            f"配置文件 {cfg_path} 有误：{'; '.join(conflicts)}",
            path=cfg_path,
            detail="same cdp_port with different lock_dir",
        )

    eff_lock_dir = os.path.abspath(merged["paths"]["lock_dir"] or home_dir)
    eff_history_file = os.path.abspath(
        merged["paths"]["history_file"] or os.path.join(eff_lock_dir, "repl_history")
    )

    health_url_val = merged["gateway"]["health_url"]
    eff_health_url = health_url_val if health_url_val else None

    raw_expected_acct = merged["account"]["expected"]
    eff_expected_acct = raw_expected_acct.strip() if isinstance(raw_expected_acct, str) and raw_expected_acct.strip() else None
    eff_forbidden_markers = tuple(
        str(m).strip() for m in (merged["account"]["forbidden_markers"] or []) if str(m).strip()
    )
    eff_protected_convs = tuple(
        str(p).strip() for p in (merged["account"]["protected_conversations"] or []) if str(p).strip()
    )

    return ResolvedConfig(
        home_dir=home_dir,
        config_path=cfg_path,
        config_exists=config_exists,
        profile=selected_profile,
        cdp_port=int(merged["chrome"]["cdp_port"]),
        chrome_url=str(merged["chrome"]["url"] or ADAPTER["url"]),
        timeout_seconds=int(merged["ask"]["timeout_seconds"]),
        mode=str(merged["ask"]["mode"]),
        gateway_telemetry=str(merged["ask"]["gateway_telemetry"]),
        gateway_audit_log=merged["gateway"]["audit_log"],
        gateway_health_url=eff_health_url,
        gateway_events_log=merged["gateway"]["events_log"],
        gateway_base_url=merged["gateway"]["base_url"],
        lock_dir=eff_lock_dir,
        history_file=eff_history_file,
        repl_status_line=bool(merged["repl"]["status_line"]),
        repl_persist_history=bool(merged["repl"]["persist_history"]),
        repl_history_limit=int(merged["repl"]["history_limit"]),
        limit_prompt_file_bytes=int(merged["limits"]["prompt_file_bytes"]),
        limit_diff_bytes=int(merged["limits"]["diff_bytes"]),
        limit_list_limit=int(merged["limits"]["list_limit"]),
        expected_account=eff_expected_acct,
        forbidden_account_markers=eff_forbidden_markers,
        protected_conversations=eff_protected_convs,
        warnings=tuple(warnings),
        port_lock_conflicts=tuple(conflicts),
        chrome_executable=(merged["chrome"].get("executable") or None),
        chrome_user_data_dir=(merged["chrome"].get("user_data_dir") or None),
        chrome_window_mode=str(merged["chrome"]["window_mode"]),
        chrome_window_position=str(merged["chrome"]["window_position"]),
        chrome_window_size=str(merged["chrome"]["window_size"]),
        chrome_launch_timeout_seconds=int(merged["chrome"]["launch_timeout_seconds"]),
        attach_max_files=int(merged["attach"]["max_files"]),
        attach_max_file_bytes=int(merged["attach"]["max_file_bytes"]),
        attach_max_video_bytes=int(merged["attach"]["max_video_bytes"]),
        attach_max_total_bytes=int(merged["attach"]["max_total_bytes"]),
        attach_max_video_duration_seconds=int(merged["attach"]["max_video_duration_seconds"]),
        attach_ready_timeout_seconds=int(merged["attach"]["ready_timeout_seconds"]),
        attach_allowed_extensions=tuple(merged["attach"]["allowed_extensions"]),
        account_guard_retry_ms=int(merged["account"]["guard_retry_ms"]),
        account_guard_retry_interval_ms=int(merged["account"]["guard_retry_interval_ms"]),
    )
