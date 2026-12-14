"""Security primitives for the gateway.

Covers:
- Master token generation (64-hex / 256-bit), entropy check, owner-only storage, constant-time compare
- Pairing code generation (XXXX-XXXX, unambiguous alphabet) & normalization
- PKCE S256 verification (RFC 7636)
- Per-IP sliding-window rate limiting (DCR) and failure lockout (auth)
- Direct loopback enforcement (rejecting proxied/forwarded headers on local-only endpoints)
- Log/audit redaction (zero plaintext tokens/codes/secrets)
"""
from __future__ import annotations

import base64
from collections import OrderedDict, deque
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from typing import Any, Callable, Deque, Dict, Mapping, Optional, Tuple

from starlette.requests import HTTPConnection

PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PLACEHOLDER_PATTERNS = (
    "changeme",
    "replace",
    "example",
    "placeholder",
    "default",
    "password",
    "secret",
    "token",
    "test",
    "123456",
    "abcdef",
    "000000",
    "aaaaaa",
)

_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "pairing_code",
    "code_verifier",
    "auth_code",
    "api_key",
    "apikey",
    "cookie",
    "private_key",
)

# Match realistic Bearer/Basic credentials (>= 16 chars) without clobbering ordinary prose like "Bearer x".
_BEARER_VALUE_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{16,}=*")
_RAW_GW_TOKEN_RE = re.compile(r"\bgw_(?:at|rt|ac|sec)_[A-Za-z0-9\-_]{12,}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PAIRING_CODE_VALUE_RE = re.compile(
    r"\b(?=[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}\b)"
    r"(?!XXXX-XXXX\b)[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}\b"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")

_CONTENT_KEY_NAMES = frozenset(
    {
        "prompt",
        "answer",
        "content",
        "body",
        "diff",
        "file_content",
        "text",
        "markdown_text",
    }
)

_NON_SECRET_KEY_ALLOWLIST = frozenset(
    {
        "token_id",
        "token_type",
        "token_type_hint",
        "token_fingerprint",
        "refresh_token_id",
        "master_token_created",
        "master_token_fingerprint",
        "active_access_tokens",
        "active_refresh_tokens",
        "revoked_access_tokens",
        "revoked_refresh_tokens",
        "code_challenge_method",
        "revoked_kind",
        "token_count",
    }
)


class ACLEnforcementError(PermissionError):
    """Raised when owner-only ACL enforcement or read-back self-check fails."""


class SecretRedactor:
    """Thread-safe value-based secret redactor (pinned secrets + bounded LRU).

    Guarantees that any registered plaintext secret (master token, client_secret,
    access_token, refresh_token, auth_code, pairing_code) is scrubbed regardless
    of key name or formatting prefix.
    """

    def __init__(self, *, max_dynamic: int = 1024) -> None:
        self._max_dynamic = max(16, int(max_dynamic))
        self._lock = threading.Lock()
        self._pinned: set[str] = set()
        self._dynamic: OrderedDict[str, None] = OrderedDict()

    def register(self, value: Optional[str], *, pinned: bool = False) -> None:
        if not isinstance(value, str):
            return
        cleaned = value.strip()
        if len(cleaned) < 8:
            return
        with self._lock:
            if pinned:
                self._pinned.add(cleaned)
                self._dynamic.pop(cleaned, None)
                return
            if cleaned in self._pinned:
                return
            if cleaned in self._dynamic:
                self._dynamic.move_to_end(cleaned)
            else:
                self._dynamic[cleaned] = None
                while len(self._dynamic) > self._max_dynamic:
                    self._dynamic.popitem(last=False)

    def redact(self, text: str) -> str:
        if not text:
            return text
        with self._lock:
            if not self._pinned and not self._dynamic:
                return text
            # Longest-first prevents partial replacement when one secret contains another
            secrets_snapshot = sorted(
                (*self._pinned, *self._dynamic.keys()),
                key=len,
                reverse=True,
            )
        out = text
        for sec in secrets_snapshot:
            if sec in out:
                out = out.replace(sec, "[REDACTED_SECRET]")
        return out

    def snapshot_count(self) -> int:
        with self._lock:
            return len(self._pinned) + len(self._dynamic)

    def snapshot_secrets(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(
                sorted(
                    (*self._pinned, *self._dynamic.keys()),
                    key=len,
                    reverse=True,
                )
            )


DEFAULT_SECRET_REDACTOR = SecretRedactor()


def register_secret(
    value: Optional[str],
    *,
    pinned: bool = False,
    redactor: Optional[SecretRedactor] = None,
) -> None:
    """Register a plaintext secret in the process-wide and optional runtime redactor."""
    DEFAULT_SECRET_REDACTOR.register(value, pinned=pinned)
    if redactor is not None and redactor is not DEFAULT_SECRET_REDACTOR:
        redactor.register(value, pinned=pinned)

PROXY_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "forwarded",
        "cf-connecting-ip",
        "cf-ray",
        "tailscale-user-login",
        "tailscale-user-name",
        "tailscale-user-profile-pic",
        "via",
        "x-real-ip",
    }
)

LOOPBACK_CLIENT_HOSTS = frozenset({"127.0.0.1", "::1"})
LOOPBACK_HOST_NAMES = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def generate_master_token() -> str:
    """Return a 64-character lowercase hexadecimal master token (256 bits entropy)."""
    return secrets.token_hex(32)


def validate_master_token_entropy(token: str) -> None:
    """Validate master token length, character diversity, and reject placeholders."""
    if not isinstance(token, str):
        raise ValueError("Master token must be a string")
    cleaned = token.strip()
    if len(cleaned) < 32:
        raise ValueError("Master token must be at least 32 characters")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Master token must not contain whitespace")
    if len(set(cleaned)) < 10:
        raise ValueError("Master token has insufficient character entropy (<10 distinct characters)")
    lower = cleaned.lower()
    for pat in _PLACEHOLDER_PATTERNS:
        if pat in lower:
            raise ValueError(f"Master token rejected: contains disallowed placeholder pattern {pat!r}")


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def hash_secret(value: str) -> str:
    """Compute SHA-256 hex digest of a secret/token/code for storage."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def token_fingerprint(value: str) -> str:
    """Return a short non-reversible identifier safe for audit logs."""
    return f"sha256:{hash_secret(value)[:12]}"


def generate_opaque_secret(prefix: str, nbytes: int = 32) -> str:
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def generate_pairing_code() -> str:
    """Generate a single-use human-typable pairing code in XXXX-XXXX format."""
    part1 = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(4))
    part2 = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(4))
    return f"{part1}-{part2}"


def normalize_pairing_code(raw: str) -> Optional[str]:
    """Normalize user-entered pairing code to XXXX-XXXX or return None if malformed."""
    if not isinstance(raw, str):
        return None
    compact = re.sub(r"[\s\-_]+", "", raw.strip().upper())
    if len(compact) != 8:
        return None
    if any(ch not in PAIRING_ALPHABET for ch in compact):
        return None
    return f"{compact[:4]}-{compact[4:]}"


def pkce_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> bool:
    """Verify RFC 7636 PKCE S256 code_verifier against stored code_challenge."""
    if not isinstance(code_verifier, str) or not isinstance(expected_challenge, str):
        return False
    if not _PKCE_VERIFIER_RE.match(code_verifier):
        return False
    if not expected_challenge or len(expected_challenge) < 43:
        return False
    computed = pkce_s256_challenge(code_verifier)
    return constant_time_equals(computed, expected_challenge)


_WINDOWS_FORBIDDEN_SIDS = frozenset(
    {
        "S-1-1-0",        # Everyone
        "S-1-5-11",       # Authenticated Users
        "S-1-5-32-545",   # BUILTIN\Users
    }
)


def apply_owner_only_acl(path: Path, *, is_dir: bool = False) -> None:
    """Apply and verify owner-only ACL on a file or directory.

    Fail-closed: raises ACLEnforcementError instead of silently downgrading.
    """
    if os.name != "nt":
        mode = 0o700 if is_dir else 0o600
        try:
            os.chmod(path, mode)
            st_mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError as exc:
            raise ACLEnforcementError(f"Failed to set POSIX owner-only mode on {path}: {exc}") from exc
        if (st_mode & 0o077) != 0:
            raise ACLEnforcementError(
                f"POSIX permission self-check failed on {path}: mode {oct(st_mode)} exposes group/other bits"
            )
        return

    try:
        import ntsecuritycon as con  # type: ignore
        import win32api  # type: ignore
        import win32security  # type: ignore
    except Exception as exc:
        raise ACLEnforcementError(
            "pywin32 (win32security) is required on Windows to enforce owner-only NTFS DACL; "
            f"refusing to silently downgrade to chmod ({type(exc).__name__}: {exc})"
        ) from exc

    try:
        user_name = win32api.GetUserNameEx(win32api.NameSamCompatible)
        user_sid, _, _ = win32security.LookupAccountName(None, user_name)
        sd = win32security.SECURITY_DESCRIPTOR()
        dacl = win32security.ACL()
        if is_dir:
            inherit_flags = con.CONTAINER_INHERIT_ACE | con.OBJECT_INHERIT_ACE
            dacl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION,
                inherit_flags,
                con.FILE_ALL_ACCESS,
                user_sid,
            )
        else:
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION,
                con.FILE_ALL_ACCESS,
                user_sid,
            )
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        sd.SetSecurityDescriptorControl(
            win32security.SE_DACL_PROTECTED,
            win32security.SE_DACL_PROTECTED,
        )
        win32security.SetFileSecurity(
            str(path),
            win32security.DACL_SECURITY_INFORMATION,
            sd,
        )

        # Read-back DACL self-check
        got_sd = win32security.GetFileSecurity(
            str(path),
            win32security.DACL_SECURITY_INFORMATION,
        )
        ctrl_bits, _ = got_sd.GetSecurityDescriptorControl()
        if not (ctrl_bits & win32security.SE_DACL_PROTECTED):
            raise ACLEnforcementError(f"DACL self-check failed on {path}: SE_DACL_PROTECTED not set")
        got_dacl = got_sd.GetSecurityDescriptorDacl()
        if got_dacl is None or got_dacl.GetAceCount() < 1:
            raise ACLEnforcementError(f"DACL self-check failed on {path}: DACL missing or empty")
        for idx in range(got_dacl.GetAceCount()):
            ace = got_dacl.GetAce(idx)
            ace_sid = ace[2]
            sid_str = win32security.ConvertSidToStringSid(ace_sid)
            if sid_str in _WINDOWS_FORBIDDEN_SIDS or ace_sid != user_sid:
                raise ACLEnforcementError(
                    f"DACL self-check failed on {path}: unexpected ACE SID {sid_str}"
                )
    except ACLEnforcementError:
        raise
    except Exception as exc:
        raise ACLEnforcementError(
            f"Failed to apply/verify owner-only NTFS DACL on {path}: {type(exc).__name__}: {exc}"
        ) from exc


def _apply_owner_only_permissions(path: Path) -> None:
    apply_owner_only_acl(path, is_dir=path.is_dir())


def ensure_master_token(
    path: Path,
    *,
    enforce_acl: bool = True,
    redactor: Optional[SecretRedactor] = None,
) -> tuple[str, bool]:
    """Load and validate master token from path, or create a new 64-hex token if absent.

    Returns (token, created).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if enforce_acl:
        apply_owner_only_acl(path.parent, is_dir=True)
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        validate_master_token_entropy(token)
        if enforce_acl:
            apply_owner_only_acl(path, is_dir=False)
        register_secret(token, pinned=True, redactor=redactor)
        return token, False

    token = generate_master_token()
    validate_master_token_entropy(token)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(token + "\n", encoding="utf-8")
    if enforce_acl:
        apply_owner_only_acl(tmp_path, is_dir=False)
    os.replace(tmp_path, path)
    if enforce_acl:
        apply_owner_only_acl(path, is_dir=False)
    register_secret(token, pinned=True, redactor=redactor)
    return token, True


def client_ip_from_request(conn: HTTPConnection) -> str:
    if conn.client and conn.client.host:
        return str(conn.client.host)
    return "unknown"


def _extract_host_without_port(host_header: str) -> str:
    raw = host_header.strip().lower()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1] if end != -1 else raw
    if ":" in raw:
        return raw.split(":", 1)[0]
    return raw


def is_direct_loopback_request(conn: HTTPConnection) -> bool:
    """Return True iff request arrived directly on loopback with no proxy headers."""
    client_host = client_ip_from_request(conn)
    if client_host not in LOOPBACK_CLIENT_HOSTS:
        return False
    for header_name in conn.headers.keys():
        if header_name.lower() in PROXY_HEADERS:
            return False
    host_header = conn.headers.get("host", "")
    if not host_header:
        return False
    host_only = _extract_host_without_port(host_header)
    return host_only in LOOPBACK_HOST_NAMES


def redact_text(text: str, *, redactor: Optional[SecretRedactor] = None) -> str:
    """Scrub registered plaintext secrets, Bearer/Basic credentials, gw_ tokens, and raw emails."""
    out = text
    if redactor is not None:
        out = redactor.redact(out)
    if redactor is not DEFAULT_SECRET_REDACTOR:
        out = DEFAULT_SECRET_REDACTOR.redact(out)
    out = _BEARER_VALUE_RE.sub(r"\1 [REDACTED]", out)
    out = _RAW_GW_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = _EMAIL_RE.sub("[EMAIL]", out)
    return out


def sanitize_log_record_for_display(
    value: Any,
    *,
    key_hint: str = "",
    redactor: Optional[SecretRedactor] = None,
    counter: Optional[list[int]] = None,
) -> Any:
    """Strict display redaction for `logs` commands (Spec 4.6):
    redacts sensitive keys, content keys, Bearer/Basic, gw_ tokens, pairing codes, and emails.
    """
    low_key = key_hint.lower()
    if low_key in _CONTENT_KEY_NAMES:
        if counter is not None:
            counter[0] += 1
        return "[REDACTED_CONTENT]"
    if low_key and any(sub in low_key for sub in _SENSITIVE_KEY_SUBSTRINGS):
        if low_key not in _NON_SECRET_KEY_ALLOWLIST:
            if counter is not None:
                counter[0] += 1
            return "[REDACTED]"

    if isinstance(value, Mapping):
        return {
            str(k): sanitize_log_record_for_display(
                v, key_hint=str(k), redactor=redactor, counter=counter
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            sanitize_log_record_for_display(item, redactor=redactor, counter=counter)
            for item in value
        ]
    if isinstance(value, str):
        before = value
        out = redact_text(value, redactor=redactor)
        out = _PAIRING_CODE_VALUE_RE.sub("[REDACTED_PAIRING_CODE]", out)
        if out != before and counter is not None:
            counter[0] += 1
        return out
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    raw = str(value)
    out = _PAIRING_CODE_VALUE_RE.sub("[REDACTED_PAIRING_CODE]", redact_text(raw, redactor=redactor))
    if out != raw and counter is not None:
        counter[0] += 1
    return out


def scan_record_for_export_blockers(
    value: Any,
    *,
    key_hint: str = "",
    redactor: Optional[SecretRedactor] = None,
) -> list[str]:
    """Scan a raw log record BEFORE export (Spec 4.6).

    Returns list of blocker category strings if un-exportable sensitive keys/values appear:
    - content_key (prompt/answer/content/body/diff/file_content/text/markdown_text)
    - raw_secret (gw_at/rt/ac/sec, Bearer/Basic credential, registered plaintext secret)
    - pairing_code (XXXX-XXXX pairing code pattern)
    """
    blockers: list[str] = []
    low_key = key_hint.lower()
    if low_key in _CONTENT_KEY_NAMES and value not in (None, "", "[REDACTED_CONTENT]"):
        blockers.append(f"content_key:{low_key}")
    if low_key and any(sub in low_key for sub in _SENSITIVE_KEY_SUBSTRINGS):
        if low_key not in _NON_SECRET_KEY_ALLOWLIST and value not in (None, "", "[REDACTED]"):
            blockers.append(f"sensitive_key:{low_key}")

    if isinstance(value, Mapping):
        for k, v in value.items():
            blockers.extend(
                scan_record_for_export_blockers(v, key_hint=str(k), redactor=redactor)
            )
    elif isinstance(value, (list, tuple)):
        for item in value:
            blockers.extend(scan_record_for_export_blockers(item, redactor=redactor))
    elif isinstance(value, str):
        if _RAW_GW_TOKEN_RE.search(value):
            blockers.append("raw_gw_token")
        if _BEARER_VALUE_RE.search(value):
            blockers.append("bearer_credential")
        if _PAIRING_CODE_VALUE_RE.search(value):
            blockers.append("pairing_code")
        for r in (redactor, DEFAULT_SECRET_REDACTOR):
            if r is not None:
                for sec in r.snapshot_secrets():
                    if sec in value:
                        blockers.append("registered_secret")
                        break
    return sorted(set(blockers))


def sanitize_actor(
    actor: Any,
    *,
    max_len: int = 128,
    redactor: Optional[SecretRedactor] = None,
) -> str:
    """Redact, strip control chars, and length-cap an audit actor/identifier."""
    raw = str(actor) if actor is not None else ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw)
    redacted = redact_text(cleaned, redactor=redactor).strip()
    if not redacted:
        return "anonymous"
    return redacted[:max_len]


def sanitize_for_log(
    value: Any,
    *,
    key_hint: str = "",
    redactor: Optional[SecretRedactor] = None,
) -> Any:
    """Recursively sanitize a value so no plaintext tokens/secrets/codes enter logs."""
    low_key = key_hint.lower()
    if low_key and any(sub in low_key for sub in _SENSITIVE_KEY_SUBSTRINGS):
        # Allow safe non-secret identifiers (values still pass through value-based redaction below).
        if low_key not in _NON_SECRET_KEY_ALLOWLIST:
            return "[REDACTED]"

    if isinstance(value, Mapping):
        return {
            str(k): sanitize_for_log(v, key_hint=str(k), redactor=redactor)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_for_log(item, redactor=redactor) for item in value]
    if isinstance(value, str):
        return redact_text(value, redactor=redactor)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value), redactor=redactor)


class SlidingWindowRateLimiter:
    """Per-key sliding window rate limiter (bounded memory)."""

    def __init__(
        self,
        max_requests: int,
        window_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 4096,
    ) -> None:
        self.max_requests = max_requests
        self.window_s = window_s
        self._clock = clock
        self._max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = self._clock()
        cutoff = now - self.window_s
        with self._lock:
            if len(self._buckets) >= self._max_keys and key not in self._buckets:
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
                if len(self._buckets) >= self._max_keys:
                    oldest_key = next(iter(self._buckets))
                    del self._buckets[oldest_key]
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False
            dq.append(now)
            return True


class AuthFailureLockout:
    """Per-(bucket, key) authentication failure tracker with temporary lockout."""

    def __init__(
        self,
        max_failures: int = 5,
        window_s: float = 300.0,
        lockout_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 4096,
    ) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self.lockout_s = lockout_s
        self._clock = clock
        self._max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._failures: Dict[Tuple[str, str], Deque[float]] = {}
        self._locked_until: Dict[Tuple[str, str], float] = {}

    def _prune_locked(self, now: float) -> None:
        if len(self._failures) + len(self._locked_until) < self._max_keys:
            return
        cutoff = now - self.window_s
        stale_fail = [k for k, dq in self._failures.items() if not dq or dq[-1] <= cutoff]
        for k in stale_fail:
            del self._failures[k]
        stale_lock = [k for k, until in self._locked_until.items() if now >= until]
        for k in stale_lock:
            del self._locked_until[k]

    def is_locked(self, key: str, *, bucket: str = "default") -> tuple[bool, int]:
        """Return (locked, retry_after_seconds)."""
        now = self._clock()
        bkey = (bucket, key)
        with self._lock:
            until = self._locked_until.get(bkey)
            if until is not None and now < until:
                return True, max(1, int(until - now) + 1)
            if until is not None and now >= until:
                del self._locked_until[bkey]
            return False, 0

    def record_failure(self, key: str, *, bucket: str = "default") -> bool:
        """Record a failure for (bucket, key); returns True if this failure triggered a lockout."""
        now = self._clock()
        cutoff = now - self.window_s
        bkey = (bucket, key)
        with self._lock:
            self._prune_locked(now)
            dq = self._failures.setdefault(bkey, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.max_failures:
                self._locked_until[bkey] = now + self.lockout_s
                dq.clear()
                return True
            return False

    def record_success(self, key: str, *, bucket: str = "default") -> None:
        bkey = (bucket, key)
        with self._lock:
            self._failures.pop(bkey, None)
            self._locked_until.pop(bkey, None)
