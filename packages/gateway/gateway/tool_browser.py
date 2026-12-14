"""Block 7b browser tools (`browser_read` & `browser_act`) wrapping `cli-anything-chrome`.

Hermes security review & Block 7b hardening invariants:
1. Strict read/write tool separation (aligned with H-7 server-side `mutating` gate & S6):
   - `browser_read` (`L1_BROWSER_READ`, `mutating=False`, `readOnlyHint=True`):
     * In `read_only=True` or `write_paused=True`: ONLY inspection of the CURRENT page
       (`status`, `tabs`, `text`, `query`, `links`, `screenshot`) is allowed.
     * `goto` (navigation, S6) is gated as mutating AND requires `allow_browser_write=True`
       + non-read-only mode, preventing read-only cookie-bearing GET side effects.
   - `browser_act` (`L3_BROWSER_WRITE`, `mutating=True`, `readOnlyHint=False`, `destructiveHint=True`):
     `click`, `fill`, `press`, `wait`, `tab_new`, `tab_close`.
     Requires triple gate: gateway `read_only=False` AND `write_paused=False` AND explicit
     `config.allow_browser_write=True` (default `False`!).
2. Fail-closed domain allowlist + hardcoded sensitive-domain blocklist + dedicated profile binding (S8):
   - Empty `browser_allowed_domains` denies all navigation and page operations.
   - Even if misconfigured, Google account/Gemini/Mail/Drive/Cloud metadata domains are
     HARD-DENIED to prevent session hijacking or self-driving the Gemini Web connector UI.
   - S8: `browser status` MUST report a non-empty profile path (fail-closed), MUST NOT match
     default Chrome User Data or any configured forbidden profile markers, and when
     `expected_profile` (and optional marker SHA-256) is configured, MUST match it exactly.
   - S7: `SubprocessChromeCliBackend.build_argv` validates and supports optional leading
     `--target <target_id>` prefixes before allowlisted subcommands.
3. Redlines enforced in code (S3, S4, S5, O5):
   - NO arbitrary JS `eval`, NO cookie/storage extraction, NO touching default personal Chrome profile.
   - S5: `click` requires EXACTLY 1 matched element (rejects 0 or >1 ambiguous matches), inspects
     `text`/`aria_label`/`title`/`value`/`id`/`name`/`placeholder` against "Always allow"/"始终允许",
     verifies post-click URL stays inside allowlist, and audits the clicked element text.
   - S3: `press` with `Enter`/`Space` queries `:focus` first and blocks activation if focused
     element matches "Always allow"/"始终允许".
   - S4: `fill` queries the target element BEFORE filling and blocks `type=password`,
     password/OTP/payment `autocomplete`, and sensitive `name`/`id`/`placeholder`/`aria_label`.
   - O5: `goto` inspects BOTH page title AND page body text for CAPTCHA / verification gates.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Optional, Protocol
import urllib.parse

from mcp.server.mcpserver.exceptions import ToolError

from .audit import AuditLogger
from .path_jail import redact_tool_output
from .security import SecretRedactor
from .tool_runner import build_sanitized_env
from .tool_web import detect_verification_or_rate_limit

MAX_BROWSER_TEXT_CHARS = 16 * 1024
MAX_SCREENSHOT_B64_CHARS = 64 * 1024
DEFAULT_CLI_TIMEOUT_S = 20
PROFILE_MARKER_FILENAME = ".gateway_profile_marker"

# Domains that MUST NEVER be driven by the gateway browser tools (even if allowlisted by mistake).
HARD_DENIED_BROWSER_DOMAINS = frozenset(
    {
        "accounts.google.com",
        "myaccount.google.com",
        "gemini.google.com",
        "mail.google.com",
        "drive.google.com",
        "docs.google.com",
        "console.cloud.google.com",
        "aistudio.google.com",
        "169.254.169.254",
        "metadata.google.internal",
    }
)

# Default forbidden profile markers (redline: never touch default personal Chrome User Data).
FORBIDDEN_PROFILE_MARKERS = ("google\\chrome\\user data", "google/chrome/user data")

# Safe key allowlist for `browser_act(action="press")` — excludes OS/window-closing chords.
ALLOWED_PRESS_KEYS = frozenset(
    {
        "Enter",
        "Tab",
        "Escape",
        "Space",
        "Backspace",
        "ArrowUp",
        "ArrowDown",
        "ArrowLeft",
        "ArrowRight",
        "Home",
        "End",
        "PageUp",
        "PageDown",
    }
)

_ALWAYS_ALLOW_RE = re.compile(r"(?i)(always\s*allow|始终允许|总是允许|永久允许)")
_SENSITIVE_SELECTOR_RE = re.compile(
    r"(?i)(type\s*=\s*['\"]?password|password|passwd|secret|token|otp|2fa|cvv|card[-_]?num|credential)"
)
_SENSITIVE_AUTOCOMPLETE_RE = re.compile(
    r"(?i)(password|current-password|new-password|one-time-code|cc-number|cc-csc|cc-exp)"
)
_COOKIE_OR_STORAGE_RE = re.compile(r"(?i)(document\.cookie|localStorage|sessionStorage|indexedDB)")
_VALID_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


class BrowserPolicyError(PermissionError):
    """Raised when a browser action violates domain allowlist, write gate, profile binding, or redline guards."""


def _parse_int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}") from exc


def _host_matches(host: str, pattern: str) -> bool:
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p or h.endswith("." + p)


def _normalize_profile_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    cleaned = cleaned.rstrip("/")
    return cleaned.lower()


def _validate_target_id(target_id: str) -> str:
    if not isinstance(target_id, str) or not _VALID_TARGET_ID_RE.match(target_id.strip()):
        raise BrowserPolicyError(f"Invalid browser target_id format: {target_id!r}")
    return target_id.strip()


def _element_label_texts(elem: dict[str, Any]) -> list[str]:
    """Collect all user-visible / accessible label texts on a queried DOM element (S3/S5)."""
    vals: list[str] = []
    for key in ("text", "aria_label", "aria-label", "title", "value", "id", "name", "placeholder"):
        v = elem.get(key)
        if isinstance(v, str) and v.strip():
            vals.append(v.strip())
    return vals


def _element_is_sensitive_input(elem: dict[str, Any]) -> Optional[str]:
    """S4: Inspect real DOM attributes from `query` to detect password/OTP/secret inputs."""
    el_type = str(elem.get("type") or "").strip().lower()
    if el_type == "password":
        return "element has type='password'"
    ac = str(elem.get("autocomplete") or "").strip().lower()
    if ac and _SENSITIVE_AUTOCOMPLETE_RE.search(ac):
        return f"element has sensitive autocomplete={ac!r}"
    for key in ("name", "id", "placeholder", "aria_label", "aria-label", "title"):
        val = str(elem.get(key) or "").strip()
        if val and _SENSITIVE_SELECTOR_RE.search(val):
            return f"element attribute {key}={val!r} matches sensitive credential pattern"
    return None


class BrowserDomainPolicy:
    """Fail-closed domain allowlist and redline guard for browser tools."""

    def __init__(self, allowed_domains: tuple[str, ...] = ()) -> None:
        self.allowed_domains = tuple(d.strip().lower() for d in allowed_domains if d.strip())

    def validate_url(self, raw_url: str) -> str:
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise BrowserPolicyError("URL must be a non-empty string")
        cleaned = raw_url.strip()
        if len(cleaned) > 2048:
            raise BrowserPolicyError("URL exceeds maximum length (2048)")
        parsed = urllib.parse.urlsplit(cleaned)
        if parsed.scheme.lower() not in ("http", "https"):
            raise BrowserPolicyError(
                f"Browser tool only allows http/https URLs; rejected scheme {parsed.scheme!r}"
            )
        if parsed.username or parsed.password:
            raise BrowserPolicyError("URLs with embedded credentials are forbidden")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise BrowserPolicyError("URL must contain a valid hostname")

        for denied in HARD_DENIED_BROWSER_DOMAINS:
            if _host_matches(host, denied):
                raise BrowserPolicyError(
                    f"Domain {host!r} is hard-denied by browser security policy (account/Gemini/metadata protection)"
                )

        if not self.allowed_domains:
            raise BrowserPolicyError(
                "browser_allowed_domains is empty (fail-closed); configure explicit allowed domains first"
            )
        if not any(_host_matches(host, pat) for pat in self.allowed_domains):
            raise BrowserPolicyError(f"Domain {host!r} is not in browser_allowed_domains")
        return cleaned

    def is_url_allowed(self, raw_url: str) -> bool:
        try:
            self.validate_url(raw_url)
            return True
        except BrowserPolicyError:
            return False

    @staticmethod
    def validate_profile_hint(
        profile_path: Optional[str],
        *,
        expected_profile: Optional[str] = None,
        expected_marker_sha256: Optional[str] = None,
        forbidden_markers: tuple[str, ...] = (),
    ) -> None:
        """S8: Fail-closed Chrome profile validation (must be non-empty, non-forbidden, and match expected binding)."""
        if not isinstance(profile_path, str) or not profile_path.strip():
            raise BrowserPolicyError(
                "Chrome profile path missing from browser status (fail-closed to protect personal profiles)"
            )
        low = profile_path.lower()
        all_markers = (
            *FORBIDDEN_PROFILE_MARKERS,
            *(str(m).strip().lower() for m in forbidden_markers if str(m).strip()),
        )
        for marker in all_markers:
            if marker in low:
                raise BrowserPolicyError(
                    f"Forbidden Chrome profile detected ({marker!r}); refusing to touch protected/default profile"
                )
        if expected_profile is not None:
            want = _normalize_profile_path(expected_profile)
            got = _normalize_profile_path(profile_path)
            if got != want:
                raise BrowserPolicyError(
                    f"Chrome profile mismatch: connected instance reports {profile_path!r}, "
                    f"expected dedicated profile {expected_profile!r}"
                )
        if expected_marker_sha256 is not None:
            marker_file = Path(profile_path) / PROFILE_MARKER_FILENAME
            if not marker_file.is_file():
                raise BrowserPolicyError(
                    f"Expected dedicated profile marker file missing: {marker_file}"
                )
            got_hash = hashlib.sha256(marker_file.read_bytes()).hexdigest().lower()
            if got_hash != expected_marker_sha256.strip().lower():
                raise BrowserPolicyError(
                    "Chrome profile marker SHA-256 mismatch (fail-closed to protect personal profiles)"
                )


class ChromeCliBackendProtocol(Protocol):
    """Abstract invocation backend for `cli-anything-chrome` (enables offline unit testing)."""

    def invoke(self, args: list[str], *, timeout_s: int = DEFAULT_CLI_TIMEOUT_S) -> dict[str, Any]:
        ...


class SubprocessChromeCliBackend:
    """Real wrapper around `packages/cli-anything-chrome` using argv-only subprocess (`shell=False`)."""

    # Hard allowlist of cli-anything-chrome subcommands this gateway may ever invoke.
    # Notice `eval`, `browser start`, `browser stop`, `pdf` are intentionally EXCLUDED.
    ALLOWED_SUBCOMMANDS = frozenset(
        {
            ("browser", "status"),
            ("tab", "list"),
            ("tab", "new"),
            ("tab", "close"),
            ("goto",),
            ("url",),
            ("title",),
            ("text",),
            ("query",),
            ("links",),
            ("screenshot",),
            ("click",),
            ("fill",),
            ("press",),
            ("wait",),
        }
    )

    def __init__(
        self,
        *,
        cdp_port: Optional[int],
        python_executable: Optional[str] = None,
        package_root: Optional[Path] = None,
    ) -> None:
        self._cdp_port = cdp_port
        self._python = python_executable or sys.executable
        self._package_root = package_root or self._discover_package_root()

    @staticmethod
    def _discover_package_root() -> Optional[Path]:
        # packages/gateway/gateway/tool_browser.py -> parents[3] is packages/
        cand = Path(__file__).resolve().parents[3] / "cli-anything-chrome"
        if cand.is_dir():
            return cand
        return None

    def build_argv(self, args: list[str]) -> list[str]:
        """Validate optional `--target <id>` prefix (S7) and subcommand allowlist, returning argv."""
        if not args:
            raise BrowserPolicyError("cli-anything-chrome args must be non-empty")

        global_opts: list[str] = []
        sub_args = list(args)
        if sub_args[0] == "--target":
            if len(sub_args) < 3:
                raise BrowserPolicyError("--target requires a target_id followed by an allowlisted subcommand")
            tid = _validate_target_id(sub_args[1])
            global_opts = ["--target", tid]
            sub_args = sub_args[2:]

        if not sub_args:
            raise BrowserPolicyError("cli-anything-chrome subcommand is missing")
        cmd_key_2 = (sub_args[0], sub_args[1]) if len(sub_args) >= 2 else ()
        cmd_key_1 = (sub_args[0],)
        if cmd_key_2 not in self.ALLOWED_SUBCOMMANDS and cmd_key_1 not in self.ALLOWED_SUBCOMMANDS:
            raise BrowserPolicyError(f"cli-anything-chrome subcommand is not allowed: {sub_args[:2]!r}")
        if self._cdp_port is None:
            raise BrowserPolicyError(
                "browser_cdp_port is not configured; refusing to attach to an unspecified Chrome instance"
            )
        argv = [
            self._python,
            "-m",
            "cli_anything.chrome.chrome_cli",
            "--json",
            "--port",
            str(self._cdp_port),
            "--no-fallback",
            *global_opts,
            *sub_args,
        ]
        return argv

    def invoke(self, args: list[str], *, timeout_s: int = DEFAULT_CLI_TIMEOUT_S) -> dict[str, Any]:
        argv = self.build_argv(args)
        env = build_sanitized_env()
        if self._package_root is not None:
            existing_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = (
                f"{self._package_root}{os.pathsep}{existing_pp}" if existing_pp else str(self._package_root)
            )
        proc = subprocess.run(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=max(1, min(_parse_int_arg(timeout_s, "timeout_s"), 60)),
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or f"exit_code={proc.returncode}").strip()[:400]
            raise ToolError(f"cli-anything-chrome failed: {err_msg}")
        raw_out = (proc.stdout or "").strip()
        if not raw_out:
            return {"ok": True}
        try:
            parsed = json.loads(raw_out)
        except json.JSONDecodeError as exc:
            raise ToolError(f"cli-anything-chrome returned non-JSON output: {exc}") from exc
        if isinstance(parsed, dict):
            return parsed
        return {"data": parsed}


def _validate_css_selector(selector: str) -> str:
    if not isinstance(selector, str) or not selector.strip():
        raise BrowserPolicyError("selector must be a non-empty CSS selector string")
    cleaned = selector.strip()
    if len(cleaned) > 512:
        raise BrowserPolicyError("selector exceeds maximum length (512)")
    if "\x00" in cleaned:
        raise BrowserPolicyError("selector must not contain NUL bytes")
    if _COOKIE_OR_STORAGE_RE.search(cleaned):
        raise BrowserPolicyError("cookie/storage access references are forbidden")
    return cleaned


@dataclass
class BrowserToolService:
    """Backing service for `browser_read` (L1) and `browser_act` (L3)."""

    domain_policy: BrowserDomainPolicy
    backend: ChromeCliBackendProtocol
    audit: AuditLogger
    allow_browser_write: bool = False
    expected_profile: Optional[str] = None
    expected_profile_marker_sha256: Optional[str] = None
    forbidden_profile_markers: tuple[str, ...] = ()
    redactor: Optional[SecretRedactor] = None
    temp_dir: Optional[Path] = None

    def _check_status_profile(self) -> dict[str, Any]:
        res = self.backend.invoke(["browser", "status"])
        profile = res.get("profile") or res.get("user_data_dir")
        self.domain_policy.validate_profile_hint(
            profile if isinstance(profile, str) else None,
            expected_profile=self.expected_profile,
            expected_marker_sha256=self.expected_profile_marker_sha256,
            forbidden_markers=self.forbidden_profile_markers,
        )
        return res

    def _target_prefix(self, target_id: Optional[str]) -> list[str]:
        if target_id is None:
            return []
        return ["--target", _validate_target_id(target_id)]

    def _verify_target_url_allowed(self, target_id: Optional[str]) -> str:
        prefix = self._target_prefix(target_id)
        res = self.backend.invoke([*prefix, "url"])
        cur_url = str(res.get("url") or "").strip()
        return self.domain_policy.validate_url(cur_url)

    def _check_page_for_verification_gate(self, text: str, title: str = "") -> Optional[str]:
        return detect_verification_or_rate_limit(200, f"{title}\n{text}")

    def browser_read(
        self,
        action: str = "status",
        url: Optional[str] = None,
        selector: Optional[str] = None,
        target_id: Optional[str] = None,
        max_chars: int = 8000,
        limit: int = 30,
    ) -> dict[str, Any]:
        """Read-only browser inspection via cli-anything-chrome within domain allowlist (`L1_BROWSER_READ`)."""
        act = str(action).strip().lower()
        if act not in ("status", "tabs", "goto", "text", "query", "links", "screenshot"):
            raise ToolError(
                f"Unsupported browser_read action {action!r}; "
                "expected 'status', 'tabs', 'goto', 'text', 'query', 'links', or 'screenshot'"
            )

        try:
            if act == "status":
                st = self._check_status_profile()
                return {
                    "ok": True,
                    "action": "status",
                    "running": bool(st.get("running", False)),
                    "port": st.get("port"),
                    "tab_count": st.get("tabs", 0),
                    "allowed_domains": list(self.domain_policy.allowed_domains),
                    "write_enabled": self.allow_browser_write,
                    "profile_bound": self.expected_profile is not None,
                }

            if act == "tabs":
                self._check_status_profile()
                raw = self.backend.invoke(["tab", "list"])
                raw_tabs = raw.get("tabs", raw.get("data", []))
                if not isinstance(raw_tabs, list):
                    raw_tabs = []
                safe_tabs: list[dict[str, Any]] = []
                hidden_count = 0
                for tab in raw_tabs:
                    if not isinstance(tab, dict):
                        continue
                    t_url = str(tab.get("url") or "")
                    if self.domain_policy.is_url_allowed(t_url):
                        safe_tabs.append(
                            {
                                "id": str(tab.get("id") or ""),
                                "url": t_url,
                                "title": redact_tool_output(str(tab.get("title") or "")[:200], redactor=self.redactor),
                            }
                        )
                    else:
                        hidden_count += 1
                return {
                    "ok": True,
                    "action": "tabs",
                    "count": len(safe_tabs),
                    "hidden_non_allowlisted_count": hidden_count,
                    "tabs": safe_tabs,
                }

            prefix = self._target_prefix(target_id)

            if act == "goto":
                # S6: Navigation sends cookie-bearing requests and can have side effects;
                # require allow_browser_write=True (and server policy blocks goto in read_only/write_paused).
                if not self.allow_browser_write:
                    raise BrowserPolicyError(
                        "browser_read(action='goto') is disabled unless allow_browser_write=True "
                        "and gateway is not in read_only mode (read_only only inspects the current page)"
                    )
                if not url:
                    raise BrowserPolicyError("browser_read(action='goto') requires 'url'")
                safe_url = self.domain_policy.validate_url(url)
                self._check_status_profile()
                res = self.backend.invoke([*prefix, "goto", safe_url])
                final_url = str(res.get("url") or safe_url)
                # Re-validate after navigation in case server redirected out of allowlist!
                self.domain_policy.validate_url(final_url)
                title = redact_tool_output(str(res.get("title") or "")[:200], redactor=self.redactor)
                # O5: Inspect BOTH page title AND page body text for CAPTCHA / verification gates.
                body_sample = str(res.get("text") or "")
                if not body_sample:
                    try:
                        txt_res = self.backend.invoke([*prefix, "text"])
                        body_sample = str(txt_res.get("text") or "")[:8192]
                    except Exception:
                        body_sample = ""
                stop_reason = self._check_page_for_verification_gate(body_sample, title=title)
                if stop_reason is not None:
                    return {
                        "ok": False,
                        "action": "goto",
                        "url": final_url,
                        "stopped": True,
                        "stopped_reason": "verification_or_rate_limit_detected",
                        "detail": stop_reason,
                    }
                return {"ok": True, "action": "goto", "url": final_url, "title": title}

            # All remaining read actions verify profile & current tab URL stays within allowlist.
            self._check_status_profile()
            current_url = self._verify_target_url_allowed(target_id)

            if act == "text":
                args = [*prefix, "text"]
                if selector:
                    args.extend(["--selector", _validate_css_selector(selector)])
                res = self.backend.invoke(args)
                raw_text = str(res.get("text") or "")
                stop_reason = self._check_page_for_verification_gate(raw_text)
                if stop_reason is not None:
                    return {
                        "ok": False,
                        "action": "text",
                        "url": current_url,
                        "stopped": True,
                        "stopped_reason": "verification_or_rate_limit_detected",
                        "detail": stop_reason,
                        "text": "",
                    }
                cap = max(256, min(_parse_int_arg(max_chars, "max_chars"), MAX_BROWSER_TEXT_CHARS))
                truncated = len(raw_text) > cap
                clean_text = redact_tool_output(raw_text[: cap + 512], redactor=self.redactor)[:cap]
                return {
                    "ok": True,
                    "action": "text",
                    "url": current_url,
                    "truncated": truncated,
                    "text": clean_text,
                }

            if act == "query":
                sel = _validate_css_selector(selector or "")
                cap = max(1, min(_parse_int_arg(limit, "limit"), 50))
                res = self.backend.invoke([*prefix, "query", sel, "--limit", str(cap)])
                items = res.get("elements", res.get("matches", []))
                if not isinstance(items, list):
                    items = []
                safe_items = []
                for elem in items[:cap]:
                    if isinstance(elem, dict):
                        # S4: Preserve type/name/placeholder/autocomplete/aria_label (never raw password value).
                        safe_items.append(
                            {
                                "tag": str(elem.get("tag") or "")[:40],
                                "id": str(elem.get("id") or "")[:80],
                                "type": str(elem.get("type") or "")[:40],
                                "name": str(elem.get("name") or "")[:80],
                                "placeholder": redact_tool_output(
                                    str(elem.get("placeholder") or "")[:120], redactor=self.redactor
                                ),
                                "autocomplete": str(elem.get("autocomplete") or "")[:64],
                                "aria_label": redact_tool_output(
                                    str(elem.get("aria_label") or elem.get("aria-label") or "")[:160],
                                    redactor=self.redactor,
                                ),
                                "text": redact_tool_output(str(elem.get("text") or "")[:200], redactor=self.redactor),
                            }
                        )
                return {
                    "ok": True,
                    "action": "query",
                    "url": current_url,
                    "selector": sel,
                    "count": len(safe_items),
                    "elements": safe_items,
                }

            if act == "links":
                cap = max(1, min(_parse_int_arg(limit, "limit"), 50))
                res = self.backend.invoke([*prefix, "links", "--limit", str(cap)])
                raw_links = res.get("links", [])
                if not isinstance(raw_links, list):
                    raw_links = []
                safe_links = []
                for lk in raw_links[:cap]:
                    if isinstance(lk, dict):
                        href = str(lk.get("href") or "")
                        safe_links.append(
                            {
                                "text": redact_tool_output(str(lk.get("text") or "")[:160], redactor=self.redactor),
                                "href": href[:1024],
                                "in_allowlist": self.domain_policy.is_url_allowed(href),
                            }
                        )
                return {
                    "ok": True,
                    "action": "links",
                    "url": current_url,
                    "count": len(safe_links),
                    "links": safe_links,
                }

            # act == "screenshot": capture to an ephemeral temp file outside workspace (zero workspace mutation!)
            base_tmp = self.temp_dir or Path(tempfile.gettempdir())
            base_tmp.mkdir(parents=True, exist_ok=True)
            fd, shot_path_str = tempfile.mkstemp(prefix="gw_shot_", suffix=".png", dir=str(base_tmp))
            os.close(fd)
            shot_path = Path(shot_path_str)
            try:
                res = self.backend.invoke([*prefix, "screenshot", shot_path_str])
                if shot_path.exists() and shot_path.stat().st_size > 0:
                    raw_bytes = shot_path.read_bytes()
                    digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
                    b64 = base64.b64encode(raw_bytes).decode("ascii")
                    inline_b64 = b64 if len(b64) <= MAX_SCREENSHOT_B64_CHARS else None
                    return {
                        "ok": True,
                        "action": "screenshot",
                        "url": current_url,
                        "bytes": len(raw_bytes),
                        "sha256_16": digest,
                        "png_base64": inline_b64,
                        "inline_truncated": inline_b64 is None,
                    }
                return {
                    "ok": True,
                    "action": "screenshot",
                    "url": current_url,
                    "bytes": int(res.get("bytes", 0)),
                    "sha256_16": str(res.get("sha256_16", "")),
                    "png_base64": None,
                    "inline_truncated": False,
                }
            finally:
                try:
                    shot_path.unlink(missing_ok=True)
                except OSError:
                    pass
        except BrowserPolicyError as exc:
            raise ToolError(f"browser_policy_denied: {exc}") from exc

    def browser_act(
        self,
        action: str,
        selector: Optional[str] = None,
        text: Optional[str] = None,
        key: Optional[str] = None,
        url: Optional[str] = None,
        target_id: Optional[str] = None,
        timeout_s: int = 10,
    ) -> dict[str, Any]:
        """High-privilege browser write actions (`L3_BROWSER_WRITE`).

        Requires gateway `read_only=False`, `write_paused=False`, AND explicit `allow_browser_write=True`.
        """
        if not self.allow_browser_write:
            self.audit.log(
                "browser.write_denied",
                ok=False,
                actor="mcp",
                detail={"reason": "allow_browser_write_disabled", "action": str(action)[:64]},
            )
            try:
                raise BrowserPolicyError(
                    "browser write actions (L3_BROWSER_WRITE) are disabled (allow_browser_write=False); "
                    "start gateway with --allow-browser-write and --allow-write to permit interactive actions"
                )
            except BrowserPolicyError as exc:
                raise ToolError(f"browser_policy_denied: {exc}") from exc

        act = str(action).strip().lower()
        if act not in ("click", "fill", "press", "wait", "tab_new", "tab_close", "goto"):
            raise ToolError(
                f"Unsupported browser_act action {action!r}; "
                "expected 'click', 'fill', 'press', 'wait', 'tab_new', 'tab_close', or 'goto' (eval is permanently forbidden)"
            )

        try:
            prefix = self._target_prefix(target_id)
            self._check_status_profile()

            if act == "goto":
                if not url:
                    raise BrowserPolicyError("browser_act(action='goto') requires 'url'")
                safe_url = self.domain_policy.validate_url(url)
                res = self.backend.invoke([*prefix, "goto", safe_url])
                final_url = str(res.get("url") or safe_url)
                self.domain_policy.validate_url(final_url)
                title = redact_tool_output(str(res.get("title") or "")[:200], redactor=self.redactor)
                body_sample = str(res.get("text") or "")
                if not body_sample:
                    try:
                        txt_res = self.backend.invoke([*prefix, "text"])
                        body_sample = str(txt_res.get("text") or "")[:8192]
                    except Exception:
                        body_sample = ""
                stop_reason = self._check_page_for_verification_gate(body_sample, title=title)
                if stop_reason is not None:
                    return {
                        "ok": False,
                        "action": "goto",
                        "url": final_url,
                        "stopped": True,
                        "stopped_reason": "verification_or_rate_limit_detected",
                        "detail": stop_reason,
                    }
                self.audit.log(
                    "browser.write_action",
                    ok=True,
                    actor="mcp",
                    detail={"action": "goto", "domain": urllib.parse.urlsplit(final_url).hostname},
                )
                return {"ok": True, "action": "goto", "url": final_url, "title": title}

            if act == "tab_new":
                safe_url = self.domain_policy.validate_url(url or "")
                res = self.backend.invoke(["tab", "new", safe_url])
                self.audit.log(
                    "browser.write_action",
                    ok=True,
                    actor="mcp",
                    detail={"action": "tab_new", "domain": urllib.parse.urlsplit(safe_url).hostname},
                )
                return {"ok": True, "action": "tab_new", "url": safe_url, "tab_id": str(res.get("id") or "")}

            # Verify current tab URL is strictly inside allowlist BEFORE any write interaction!
            current_url = self._verify_target_url_allowed(target_id)

            if act == "tab_close":
                if not target_id:
                    raise BrowserPolicyError("browser_act(action='tab_close') requires explicit 'target_id'")
                clean_tid = _validate_target_id(target_id)
                self.backend.invoke(["tab", "close", clean_tid])
                self.audit.log(
                    "browser.write_action",
                    ok=True,
                    actor="mcp",
                    detail={"action": "tab_close", "domain": urllib.parse.urlsplit(current_url).hostname},
                )
                return {"ok": True, "action": "tab_close", "closed_target_id": clean_tid}

            if act == "click":
                sel = _validate_css_selector(selector or "")
                if _ALWAYS_ALLOW_RE.search(sel):
                    raise BrowserPolicyError("Refusing to click 'Always allow' / '始终允许' control (redline)")
                # S5: Require EXACTLY 1 matched element (reject 0 or >1 ambiguous matches)
                # and inspect text + aria-label + title + value + id + name + placeholder!
                q_res = self.backend.invoke([*prefix, "query", sel, "--limit", "2"])
                elems = q_res.get("elements", q_res.get("matches", []))
                if not isinstance(elems, list) or len(elems) == 0:
                    raise BrowserPolicyError(f"Click selector matched 0 elements: {sel!r}")
                if len(elems) > 1:
                    raise BrowserPolicyError(
                        f"Click selector matched multiple elements ({len(elems)}); provide a unique selector: {sel!r}"
                    )
                target_elem = elems[0] if isinstance(elems[0], dict) else {}
                labels = _element_label_texts(target_elem)
                for lbl in labels:
                    if _ALWAYS_ALLOW_RE.search(lbl):
                        raise BrowserPolicyError(
                            "Refusing to click element whose text/aria-label matches 'Always allow' / '始终允许' (redline)"
                        )
                self.backend.invoke([*prefix, "click", sel])
                # S5: Re-verify URL after click so any unintended navigation outside allowlist is caught.
                post_url = self._verify_target_url_allowed(target_id)
                audited_text = redact_tool_output(" | ".join(labels)[:200], redactor=self.redactor)
                self.audit.log(
                    "browser.write_action",
                    ok=True,
                    actor="mcp",
                    detail={
                        "action": "click",
                        "domain": urllib.parse.urlsplit(post_url).hostname,
                        "selector": sel[:120],
                        "element_text": audited_text,
                        "post_url": post_url[:256],
                    },
                )
                return {
                    "ok": True,
                    "action": "click",
                    "url": post_url,
                    "selector": sel,
                    "element_text": audited_text,
                }

            if act == "fill":
                sel = _validate_css_selector(selector or "")
                if _SENSITIVE_SELECTOR_RE.search(sel):
                    raise BrowserPolicyError(
                        "Refusing to fill password/secret/token/payment input selector via automated browser tool"
                    )
                if text is None:
                    raise BrowserPolicyError("browser_act(action='fill') requires 'text'")
                val = str(text)
                if len(val) > 4096:
                    raise BrowserPolicyError("fill text exceeds maximum length (4096)")
                # S4: Query actual DOM element attributes BEFORE filling (blocks #login input:nth-of-type(2) etc.)
                q_res = self.backend.invoke([*prefix, "query", sel, "--limit", "2"])
                elems = q_res.get("elements", q_res.get("matches", []))
                if not isinstance(elems, list) or len(elems) == 0:
                    raise BrowserPolicyError(f"Fill selector matched 0 elements: {sel!r}")
                for elem in elems:
                    if isinstance(elem, dict):
                        sensitive_reason = _element_is_sensitive_input(elem)
                        if sensitive_reason is not None:
                            raise BrowserPolicyError(
                                f"Refusing to fill sensitive input ({sensitive_reason})"
                            )
                self.backend.invoke([*prefix, "fill", sel, val])
                self.audit.log(
                    "browser.write_action",
                    ok=True,
                    actor="mcp",
                    detail={
                        "action": "fill",
                        "domain": urllib.parse.urlsplit(current_url).hostname,
                        "text_len": len(val),
                    },
                )
                return {"ok": True, "action": "fill", "url": current_url, "selector": sel, "chars": len(val)}

            if act == "press":
                if not key or str(key).strip() not in ALLOWED_PRESS_KEYS:
                    raise BrowserPolicyError(
                        f"Key {key!r} is not in safe key allowlist ({sorted(ALLOWED_PRESS_KEYS)})"
                    )
                safe_key = str(key).strip()
                # S3: Before activating the currently focused control via Enter/Space, inspect `:focus`
                # so Tab + Enter/Space can NEVER bypass the 'Always allow' / '始终允许' redline!
                if safe_key in ("Enter", "Space"):
                    focus_res = self.backend.invoke([*prefix, "query", ":focus", "--limit", "1"])
                    focus_elems = focus_res.get("elements", focus_res.get("matches", []))
                    if isinstance(focus_elems, list) and focus_elems and isinstance(focus_elems[0], dict):
                        for lbl in _element_label_texts(focus_elems[0]):
                            if _ALWAYS_ALLOW_RE.search(lbl):
                                raise BrowserPolicyError(
                                    f"Refusing to press {safe_key!r} while focused element matches "
                                    "'Always allow' / '始终允许' (redline)"
                                )
                self.backend.invoke([*prefix, "press", safe_key])
                self.audit.log(
                    "browser.write_action",
                    ok=True,
                    actor="mcp",
                    detail={"action": "press", "domain": urllib.parse.urlsplit(current_url).hostname, "key": safe_key},
                )
                return {"ok": True, "action": "press", "url": current_url, "key": safe_key}

            # act == "wait"
            sel = _validate_css_selector(selector or "")
            eff_to = max(1, min(_parse_int_arg(timeout_s, "timeout_s"), 30))
            self.backend.invoke([*prefix, "wait", sel, "--timeout", str(eff_to)])
            return {"ok": True, "action": "wait", "url": current_url, "selector": sel, "timeout_s": eff_to}
        except BrowserPolicyError as exc:
            self.audit.log(
                "browser.write_denied",
                ok=False,
                actor="mcp",
                detail={"reason": str(exc)[:200], "action": act},
            )
            raise ToolError(f"browser_policy_denied: {exc}") from exc
