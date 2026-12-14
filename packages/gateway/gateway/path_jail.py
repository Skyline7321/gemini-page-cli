"""Workspace PathJail, sensitive file blacklist, and tool-output secret redaction.

Security invariants (Block 7b / GemBridge audit baseline):
- Every workspace path must remain strictly inside `workspace_root`.
- Any existing path component (from workspace_root down to the target) that is a
  symlink or Windows junction/reparse point is rejected (stricter than resolve-and-compare).
- Absolute escape paths, `..` traversal, UNC paths, NUL bytes, and Windows reserved
  device names are rejected.
- Sensitive credential/config/session files (.env*, private keys, .ssh, .aws, .git/config,
  Chrome Cookies/Login Data, gateway master.token/gateway.db, etc.) are denied on read,
  write, list, and search.
- Tool outputs pass through value + pattern secret redaction before returning to the model.
"""
from __future__ import annotations

import ctypes
import errno
import fnmatch
import os
from pathlib import Path, PureWindowsPath
import re
import stat
from typing import Any, BinaryIO, Optional

from .security import SecretRedactor, redact_text

_FILE_ATTRIBUTE_DIRECTORY = 0x0010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_FILE_READ_ATTRIBUTES = 0x0080
_DELETE = 0x00010000
_GENERIC_WRITE = 0x40000000
_GENERIC_READ = 0x80000000
_FILE_SHARE_ALL = 0x00000007  # READ | WRITE | DELETE
_OPEN_EXISTING = 3
_OPEN_ALWAYS = 4
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_DISPOSITION_INFO = 4
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_ERROR_ALREADY_EXISTS = 183
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

# Directory segments anywhere in the path that are always forbidden.
# B1/B2: Includes VCS metadata directories (.git/.svn/.hg) at ANY depth so nested
# repositories cannot have hooks/config/index read or written via workspace tools.
SENSITIVE_DIR_NAMES = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        ".ssh",
        ".aws",
        ".kube",
        ".gnupg",
        ".gpg",
        ".docker",
        ".azure",
        ".gcloud",
    }
)

# Relative POSIX paths (case-insensitive) that are always forbidden.
SENSITIVE_REL_PATHS = frozenset(
    {
        ".git/config",
        ".git/credentials",
        ".git/hooks",
    }
)

# Basename glob patterns (case-insensitive) that are always forbidden.
SENSITIVE_FILENAME_PATTERNS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "id_dsa",
    "id_dsa.*",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "master.token",
    "gateway.db",
    "gateway.db-wal",
    "gateway.db-shm",
    "mcp_config.json",
    "credentials.json",
    "service-account*.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.toml",
    "*.secret",
    # Browser session / cookie / credential stores (redline: never extract cookies/sessions)
    "cookies",
    "cookies-journal",
    "login data",
    "login data-journal",
    "local state",
    "web data",
    "web data-journal",
)

# Additional output secret scrubbing patterns layered over gateway.security.redact_text.
_EXTRA_SECRET_PATTERNS = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(x-api-key|api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9\-._~+/]{16,}['\"]?"), r"\1=[REDACTED]"),
)


class PathJailError(PermissionError):
    """Raised when a path escapes the workspace jail, uses symlinks/junctions, or hits the sensitive blacklist."""


if os.name == "nt":
    import ctypes.wintypes as _wt

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", _wt.DWORD),
            ("ftCreationTime", _wt.FILETIME),
            ("ftLastAccessTime", _wt.FILETIME),
            ("ftLastWriteTime", _wt.FILETIME),
            ("dwVolumeSerialNumber", _wt.DWORD),
            ("nFileSizeHigh", _wt.DWORD),
            ("nFileSizeLow", _wt.DWORD),
            ("nNumberOfLinks", _wt.DWORD),
            ("nFileIndexHigh", _wt.DWORD),
            ("nFileIndexLow", _wt.DWORD),
        ]


    class _FILE_DISPOSITION_INFO_STRUCT(ctypes.Structure):
        _fields_ = [("DeleteFile", _wt.BOOLEAN)]


def _win32_path_kernel32() -> Any:
    """Return a 64-bit-safe typed kernel32 WinDLL for O7 handle-level path verification."""
    import ctypes.wintypes as wt

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    k32.CreateFileW.restype = wt.HANDLE
    k32.GetFileInformationByHandle.argtypes = [wt.HANDLE, ctypes.c_void_p]
    k32.GetFileInformationByHandle.restype = wt.BOOL
    k32.GetFinalPathNameByHandleW.argtypes = [wt.HANDLE, wt.LPWSTR, wt.DWORD, wt.DWORD]
    k32.GetFinalPathNameByHandleW.restype = wt.DWORD
    k32.SetFileInformationByHandle.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    k32.SetFileInformationByHandle.restype = wt.BOOL
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.CloseHandle.restype = wt.BOOL
    return k32


def _normalize_win_final_path(raw_final: str) -> str:
    """Strip Windows extended-length `\\\\?\\` prefix and reject UNC targets."""
    if raw_final.startswith("\\\\?\\UNC\\") or raw_final.startswith("\\\\?\\unc\\"):
        raise PathJailError(f"UNC final path is forbidden: {raw_final!r}")
    if raw_final.startswith("\\\\?\\"):
        raw_final = raw_final[4:]
    return os.path.normpath(raw_final)


def _verify_win_handle_attributes_and_final_path(
    k32: Any,
    handle: int,
    *,
    root_final_norm: Optional[str],
    rel_posix: str,
    require_regular_file: bool = False,
) -> tuple[str, int]:
    """Inspect an already-open Windows handle (zero name TOCTOU) for reparse attributes & jail containment.

    Returns `(normalized_final_path, file_attributes)`.
    """
    bhfi = _BY_HANDLE_FILE_INFORMATION()
    if not k32.GetFileInformationByHandle(handle, ctypes.byref(bhfi)):
        err = ctypes.get_last_error()
        raise PathJailError(
            f"GetFileInformationByHandle failed for {rel_posix!r}: WinError {err}"
        )
    attrs = int(bhfi.dwFileAttributes)
    if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise PathJailError(
            f"symlink or junction reparse point detected by handle check: {rel_posix!r}"
        )
    if require_regular_file and (attrs & _FILE_ATTRIBUTE_DIRECTORY):
        raise PathJailError(f"path is a directory, not a regular file: {rel_posix!r}")

    buf = ctypes.create_unicode_buffer(4096)
    n_chars = int(k32.GetFinalPathNameByHandleW(handle, buf, len(buf), 0))
    if n_chars == 0 or n_chars >= len(buf):
        err = ctypes.get_last_error()
        raise PathJailError(
            f"GetFinalPathNameByHandleW failed for {rel_posix!r}: WinError {err}"
        )
    final_path = _normalize_win_final_path(buf.value)
    if root_final_norm is not None:
        final_norm = os.path.normcase(final_path)
        if final_norm != root_final_norm and not final_norm.startswith(root_final_norm + os.sep):
            raise PathJailError(
                f"handle final path escapes workspace_root (TOCTOU/reparse blocked): {rel_posix!r}"
            )
    return final_path, attrs


def _is_link_or_reparse(path: Path) -> bool:
    """Return True if an existing path is a symlink or Windows junction/reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    return False


def _normalize_segment_for_blacklist(seg: str) -> str:
    """Normalize a path segment the way Windows CreateFileW does (case + trailing spaces/dots)."""
    return seg.rstrip(" .").lower()


def is_sensitive_relpath(
    rel_posix: str,
    *,
    forbidden_profile_markers: tuple[str, ...] = (),
) -> bool:
    """Check whether a workspace-relative POSIX path hits the sensitive file blacklist."""
    cleaned = rel_posix.replace("\\", "/").strip("/")
    if not cleaned or cleaned == ".":
        return False
    raw_parts = [p for p in cleaned.split("/") if p and p != "."]
    if not raw_parts:
        return False
    lower_parts = [_normalize_segment_for_blacklist(p) for p in raw_parts]
    if any(not seg for seg in lower_parts):
        return True

    for seg in lower_parts:
        if seg in SENSITIVE_DIR_NAMES:
            return True

    joined_lower = "/".join(lower_parts)
    for forbidden_rel in SENSITIVE_REL_PATHS:
        if joined_lower == forbidden_rel or joined_lower.startswith(forbidden_rel + "/"):
            return True

    # Block default Chrome User Data paths and any explicitly configured forbidden profile markers.
    if "google/chrome/user data" in joined_lower:
        return True
    if forbidden_profile_markers:
        clean_markers = tuple(m.strip().lower() for m in forbidden_profile_markers if str(m).strip())
        for seg in lower_parts:
            if any(m in seg for m in clean_markers) and (
                "chrome" in seg or "profile" in seg or "account" in seg or "cookie" in seg
            ):
                return True

    basename = lower_parts[-1]
    for pattern in SENSITIVE_FILENAME_PATTERNS:
        if fnmatch.fnmatch(basename, pattern):
            return True

    return False


def redact_tool_output(text: str, *, redactor: Optional[SecretRedactor] = None) -> str:
    """Apply gateway value/token redaction plus common API key / private key pattern scrubbing."""
    out = redact_text(text, redactor=redactor)
    for pattern, replacement in _EXTRA_SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_tool_output_window(
    prefix: str,
    body: str,
    suffix: str,
    *,
    redactor: Optional[SecretRedactor] = None,
) -> str:
    """Redact `body` using surrounding `prefix`/`suffix` context so secrets crossing chunk boundaries are fully scrubbed (O3)."""
    if not body:
        return ""
    if not prefix and not suffix:
        return redact_tool_output(body, redactor=redactor)

    full = prefix + body + suffix
    start = len(prefix)
    end = start + len(body)

    # Collect all secret spans in `full` (both registered literal values and regex patterns).
    from .security import DEFAULT_SECRET_REDACTOR, _BEARER_VALUE_RE, _RAW_GW_TOKEN_RE

    spans: list[tuple[int, int, str]] = []
    literal_sources: list[str] = list(DEFAULT_SECRET_REDACTOR.snapshot_secrets())
    if redactor is not None and redactor is not DEFAULT_SECRET_REDACTOR:
        literal_sources.extend(redactor.snapshot_secrets())
    for sec in sorted(set(literal_sources), key=len, reverse=True):
        if not sec:
            continue
        idx = full.find(sec)
        while idx != -1:
            if idx + len(sec) > start and idx < end:
                spans.append((idx, idx + len(sec), "[REDACTED_SECRET]"))
            idx = full.find(sec, idx + len(sec))

    for rx, repl in (
        (_BEARER_VALUE_RE, r"\1 [REDACTED]"),
        (_RAW_GW_TOKEN_RE, "[REDACTED_TOKEN]"),
        *_EXTRA_SECRET_PATTERNS,
    ):
        for m in rx.finditer(full):
            if m.end() > start and m.start() < end:
                spans.append((m.start(), m.end(), m.expand(repl)))

    if not spans:
        return redact_tool_output(body, redactor=redactor)

    # Sort and merge overlapping spans that intersect [start, end).
    relevant = sorted(
        (s for s in spans if s[1] > start and s[0] < end),
        key=lambda item: (item[0], -(item[1] - item[0])),
    )
    out_parts: list[str] = []
    cursor = start
    for s_start, s_end, repl in relevant:
        if s_end <= cursor:
            continue
        if s_start > cursor:
            out_parts.append(full[cursor:min(s_start, end)])
        out_parts.append(repl)
        cursor = max(cursor, min(s_end, end))
    if cursor < end:
        out_parts.append(full[cursor:end])
    return redact_tool_output("".join(out_parts), redactor=redactor)


class PathJail:
    """Strict workspace path boundary with per-segment handle verification, symlink/junction rejection, and sensitive blacklist."""

    def __init__(self, workspace_root: Path) -> None:
        raw_root = Path(workspace_root)
        if not raw_root.exists() or not raw_root.is_dir():
            raise ValueError(f"workspace_root must be an existing directory: {raw_root}")
        if _is_link_or_reparse(raw_root):
            raise PathJailError(f"workspace_root itself must not be a symlink or junction: {raw_root}")
        self.root: Path = raw_root.resolve()
        self._root_final_path: Path = self.root
        self._root_final_norm: str = os.path.normcase(os.path.normpath(str(self.root)))
        if os.name == "nt":
            k32 = _win32_path_kernel32()
            h_root = k32.CreateFileW(
                str(self.root),
                _FILE_READ_ATTRIBUTES,
                _FILE_SHARE_ALL,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if h_root == _INVALID_HANDLE_VALUE or not h_root:
                err = ctypes.get_last_error()
                raise PathJailError(
                    f"failed to open workspace_root handle with FILE_FLAG_OPEN_REPARSE_POINT: WinError {err}"
                )
            try:
                final_root, _attrs = _verify_win_handle_attributes_and_final_path(
                    k32,
                    int(h_root),
                    root_final_norm=None,
                    rel_posix=".",
                )
                self._root_final_path = Path(final_root)
                self._root_final_norm = os.path.normcase(final_root)
            finally:
                k32.CloseHandle(h_root)

    def _verify_segments_by_handle(
        self,
        parts: list[str],
        rel_posix: str,
        *,
        must_exist: bool = False,
    ) -> Optional[Path]:
        """O7: Walk every existing path segment via kernel handle with FILE_FLAG_OPEN_REPARSE_POINT / O_NOFOLLOW.

        Eliminates name-based TOCTOU between symlink check and resolution by verifying
        reparse attributes and canonical kernel final path directly on open handles.
        """
        if os.name == "nt":
            k32 = _win32_path_kernel32()
            cursor = self.root
            last_verified: Optional[Path] = None
            for part in parts:
                cursor = cursor / part
                h = k32.CreateFileW(
                    str(cursor),
                    _FILE_READ_ATTRIBUTES,
                    _FILE_SHARE_ALL,
                    None,
                    _OPEN_EXISTING,
                    _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
                if h == _INVALID_HANDLE_VALUE or not h:
                    err = ctypes.get_last_error()
                    if err in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                        if must_exist:
                            raise FileNotFoundError(f"path does not exist in workspace: {rel_posix!r}")
                        return last_verified
                    raise PathJailError(
                        f"handle open with FILE_FLAG_OPEN_REPARSE_POINT failed for {rel_posix!r}: WinError {err}"
                    )
                try:
                    final_str, _attrs = _verify_win_handle_attributes_and_final_path(
                        k32,
                        int(h),
                        root_final_norm=self._root_final_norm,
                        rel_posix=rel_posix,
                    )
                    last_verified = Path(final_str)
                finally:
                    k32.CloseHandle(h)
            return last_verified

        # Non-Windows (Linux/macOS): per-segment openat(..., O_NOFOLLOW | O_CLOEXEC) (O7-R4)
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        dir_fd = os.open(str(self.root), os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
        try:
            for idx, part in enumerate(parts):
                is_last = idx == len(parts) - 1
                flags = os.O_RDONLY | o_nofollow | o_cloexec
                if not is_last:
                    flags |= o_directory
                try:
                    next_fd = os.open(part, flags, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise PathJailError(
                            f"symlink component rejected by O_NOFOLLOW in workspace path: {rel_posix!r}"
                        ) from exc
                    if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                        if must_exist:
                            raise FileNotFoundError(f"path does not exist in workspace: {rel_posix!r}") from exc
                        return None
                    raise PathJailError(
                        f"O_NOFOLLOW handle open failed for {rel_posix!r}: {exc}"
                    ) from exc
                try:
                    st = os.fstat(next_fd)
                    if stat.S_ISLNK(st.st_mode):
                        raise PathJailError(
                            f"symlink component detected by fstat in workspace path: {rel_posix!r}"
                        )
                except Exception:
                    os.close(next_fd)
                    raise
                os.close(dir_fd)
                dir_fd = next_fd
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass
        return None

    def open_file_safe(
        self,
        raw_path: str,
        *,
        allow_sensitive: bool = False,
    ) -> tuple[BinaryIO, Path, str]:
        """O7: Open an existing workspace regular file via a reparse-safe handle (zero read TOCTOU).

        On Windows uses `CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT)` and verifies
        both `GetFileInformationByHandle` and `GetFinalPathNameByHandleW` on the open handle
        before wrapping it into a Python binary stream. On POSIX uses `O_NOFOLLOW`.
        """
        resolved, rel_posix = self.resolve(
            raw_path,
            allow_root=False,
            must_exist=True,
            allow_sensitive=allow_sensitive,
        )
        if os.name == "nt":
            import msvcrt

            k32 = _win32_path_kernel32()
            h = k32.CreateFileW(
                str(resolved),
                _GENERIC_READ,
                _FILE_SHARE_ALL,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if h == _INVALID_HANDLE_VALUE or not h:
                err = ctypes.get_last_error()
                if err in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                    raise FileNotFoundError(f"path does not exist in workspace: {rel_posix!r}")
                raise PathJailError(
                    f"FILE_FLAG_OPEN_REPARSE_POINT open failed for {rel_posix!r}: WinError {err}"
                )
            try:
                final_str, _attrs = _verify_win_handle_attributes_and_final_path(
                    k32,
                    int(h),
                    root_final_norm=self._root_final_norm,
                    rel_posix=rel_posix,
                    require_regular_file=True,
                )
                final_path = Path(final_str)
                try:
                    final_rel = final_path.relative_to(self._root_final_path).as_posix()
                except ValueError:
                    final_rel_str = os.path.relpath(final_str, str(self._root_final_path)).replace("\\", "/")
                    if final_rel_str.startswith(".."):
                        raise PathJailError(
                            f"open handle final path escapes workspace_root: {rel_posix!r}"
                        )
                    final_rel = final_rel_str
                if (not allow_sensitive) and is_sensitive_relpath(final_rel):
                    raise PathJailError(
                        f"access to sensitive handle path is denied: {final_rel!r}"
                    )
                fd = msvcrt.open_osfhandle(int(h), os.O_RDONLY)
            except Exception:
                k32.CloseHandle(h)
                raise
            return os.fdopen(fd, "rb"), resolved, rel_posix

        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(str(resolved), os.O_RDONLY | o_nofollow | o_cloexec)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PathJailError(f"symlink rejected by O_NOFOLLOW: {rel_posix!r}") from exc
            if exc.errno == errno.ENOENT:
                raise FileNotFoundError(f"path does not exist in workspace: {rel_posix!r}") from exc
            raise PathJailError(f"O_NOFOLLOW open failed for {rel_posix!r}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PathJailError(f"path is not a regular file: {rel_posix!r}")
        except Exception:
            os.close(fd)
            raise
        return os.fdopen(fd, "rb"), resolved, rel_posix

    def open_file_for_write_safe(
        self,
        raw_path: str,
        *,
        create_parents: bool = False,
        allow_sensitive: bool = False,
    ) -> tuple[BinaryIO, Path, str]:
        """O7-F1: Open a workspace file for writing via a reparse-safe handle (zero write TOCTOU).

        Eliminates post-`resolve()` junction-swap races (e.g. swapping a parent dir to a junction
        pointing at `.git/` or outside workspace after `resolve()` returns):
        - Windows: verifies every parent segment by handle (`FILE_FLAG_OPEN_REPARSE_POINT`),
          opens target with `CreateFileW(GENERIC_WRITE | DELETE, OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT)`
          (never truncates before verification!), verifies `GetFileInformationByHandle` (not reparse,
          not directory) + `GetFinalPathNameByHandleW` (strictly inside `workspace_root`, matches expected
          canonical path, not sensitive), and only then wraps the verified handle for writing.
          If a newly created handle fails verification, marks it delete-on-close via
          `SetFileInformationByHandle(FileDispositionInfo)` before closing.
        - POSIX: walks parents via `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and opens the
          final component via `openat(..., O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC)`.
        """
        resolved, rel_posix = self.resolve(
            raw_path,
            allow_root=False,
            must_exist=False,
            allow_sensitive=allow_sensitive,
        )
        parts = [p for p in rel_posix.split("/") if p not in ("", ".")]
        if not parts:
            raise PathJailError("workspace root '.' is not allowed for write")
        if (not allow_sensitive) and is_sensitive_relpath(rel_posix):
            raise PathJailError(f"write access to sensitive path is denied: {rel_posix!r}")

        parent_parts = parts[:-1]
        if os.name == "nt":
            import msvcrt

            k32 = _win32_path_kernel32()
            # 1) Verify (and optionally create) every parent directory segment by handle.
            cursor = self.root
            for idx, part in enumerate(parent_parts):
                cursor = cursor / part
                expected_dir_norm = os.path.normcase(
                    os.path.normpath(str(self._root_final_path.joinpath(*parent_parts[: idx + 1])))
                )
                h_dir = k32.CreateFileW(
                    str(cursor),
                    _FILE_READ_ATTRIBUTES,
                    _FILE_SHARE_ALL,
                    None,
                    _OPEN_EXISTING,
                    _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
                if h_dir == _INVALID_HANDLE_VALUE or not h_dir:
                    err = ctypes.get_last_error()
                    if err in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                        if not create_parents:
                            raise FileNotFoundError(
                                f"parent directory does not exist in workspace: {rel_posix!r}"
                            )
                        try:
                            os.mkdir(cursor)
                        except FileExistsError:
                            pass
                        except OSError as exc:
                            raise PathJailError(
                                f"failed to create parent directory for {rel_posix!r}: {exc}"
                            ) from exc
                        h_dir = k32.CreateFileW(
                            str(cursor),
                            _FILE_READ_ATTRIBUTES,
                            _FILE_SHARE_ALL,
                            None,
                            _OPEN_EXISTING,
                            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                            None,
                        )
                        if h_dir == _INVALID_HANDLE_VALUE or not h_dir:
                            err2 = ctypes.get_last_error()
                            raise PathJailError(
                                f"parent handle verification failed for {rel_posix!r}: WinError {err2}"
                            )
                    else:
                        raise PathJailError(
                            f"parent handle open with FILE_FLAG_OPEN_REPARSE_POINT failed for {rel_posix!r}: WinError {err}"
                        )
                try:
                    final_dir, attrs_dir = _verify_win_handle_attributes_and_final_path(
                        k32,
                        int(h_dir),
                        root_final_norm=self._root_final_norm,
                        rel_posix="/".join(parent_parts[: idx + 1]),
                    )
                    if not (attrs_dir & _FILE_ATTRIBUTE_DIRECTORY):
                        raise PathJailError(
                            f"parent path component is not a directory: {rel_posix!r}"
                        )
                    if os.path.normcase(final_dir) != expected_dir_norm:
                        raise PathJailError(
                            f"parent handle final path mismatch (TOCTOU/junction blocked): {rel_posix!r}"
                        )
                finally:
                    k32.CloseHandle(h_dir)

            # 2) Open target file with OPEN_ALWAYS (never truncates before verification!) and
            #    FILE_FLAG_OPEN_REPARSE_POINT, then verify attributes + final path on the open handle.
            expected_file_norm = os.path.normcase(
                os.path.normpath(str(self._root_final_path.joinpath(*parts)))
            )
            h_file = k32.CreateFileW(
                str(resolved),
                _GENERIC_WRITE | _DELETE,
                _FILE_SHARE_ALL,
                None,
                _OPEN_ALWAYS,
                _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            open_err = ctypes.get_last_error()
            if h_file == _INVALID_HANDLE_VALUE or not h_file:
                if open_err in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                    raise FileNotFoundError(
                        f"parent directory does not exist in workspace: {rel_posix!r}"
                    )
                raise PathJailError(
                    f"FILE_FLAG_OPEN_REPARSE_POINT write open failed for {rel_posix!r}: WinError {open_err}"
                )
            newly_created = open_err != _ERROR_ALREADY_EXISTS
            try:
                final_str, _attrs = _verify_win_handle_attributes_and_final_path(
                    k32,
                    int(h_file),
                    root_final_norm=self._root_final_norm,
                    rel_posix=rel_posix,
                    require_regular_file=True,
                )
                final_path = Path(final_str)
                try:
                    final_rel = final_path.relative_to(self._root_final_path).as_posix()
                except ValueError:
                    final_rel_str = os.path.relpath(final_str, str(self._root_final_path)).replace("\\", "/")
                    if final_rel_str.startswith(".."):
                        raise PathJailError(
                            f"write handle final path escapes workspace_root: {rel_posix!r}"
                        )
                    final_rel = final_rel_str
                if (not allow_sensitive) and is_sensitive_relpath(final_rel):
                    raise PathJailError(
                        f"write access to sensitive handle path is denied: {final_rel!r}"
                    )
                if os.path.normcase(final_str) != expected_file_norm:
                    raise PathJailError(
                        f"write handle final path mismatch (TOCTOU/junction blocked): {rel_posix!r} -> {final_rel!r}"
                    )
                fd = msvcrt.open_osfhandle(int(h_file), os.O_WRONLY)
            except Exception:
                if newly_created:
                    try:
                        disp = _FILE_DISPOSITION_INFO_STRUCT(DeleteFile=True)
                        k32.SetFileInformationByHandle(
                            h_file,
                            _FILE_DISPOSITION_INFO,
                            ctypes.byref(disp),
                            ctypes.sizeof(disp),
                        )
                    except Exception:
                        pass
                k32.CloseHandle(h_file)
                raise
            return os.fdopen(fd, "wb"), final_path, rel_posix

        # Non-Windows (POSIX): walk parent dirs with openat(O_DIRECTORY | O_NOFOLLOW) and open target with O_NOFOLLOW.
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        dir_fd = os.open(str(self.root), os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
        try:
            for part in parent_parts:
                try:
                    next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow | o_cloexec, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise PathJailError(
                            f"symlink parent rejected by O_NOFOLLOW: {rel_posix!r}"
                        ) from exc
                    if exc.errno == errno.ENOENT:
                        if not create_parents:
                            raise FileNotFoundError(
                                f"parent directory does not exist in workspace: {rel_posix!r}"
                            ) from exc
                        os.mkdir(part, dir_fd=dir_fd)
                        next_fd = os.open(
                            part, os.O_RDONLY | o_directory | o_nofollow | o_cloexec, dir_fd=dir_fd
                        )
                    else:
                        raise PathJailError(f"O_NOFOLLOW parent open failed for {rel_posix!r}: {exc}") from exc
                os.close(dir_fd)
                dir_fd = next_fd
            try:
                file_fd = os.open(
                    parts[-1],
                    os.O_WRONLY | os.O_CREAT | o_nofollow | o_cloexec,
                    0o600,
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PathJailError(f"symlink target rejected by O_NOFOLLOW: {rel_posix!r}") from exc
                raise PathJailError(f"O_NOFOLLOW write open failed for {rel_posix!r}: {exc}") from exc
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise PathJailError(f"write target is not a regular file: {rel_posix!r}")
        except Exception:
            os.close(file_fd)
            raise
        return os.fdopen(file_fd, "wb"), resolved, rel_posix

    def write_file_safe(
        self,
        raw_path: str,
        data: bytes,
        *,
        create_parents: bool = False,
        allow_sensitive: bool = False,
    ) -> tuple[Path, str]:
        """O7-F1: Write `data` directly through a handle verified by `open_file_for_write_safe`."""
        fh, final_path, rel_posix = self.open_file_for_write_safe(
            raw_path,
            create_parents=create_parents,
            allow_sensitive=allow_sensitive,
        )
        with fh:
            fh.seek(0)
            fh.write(data)
            fh.truncate(len(data))
            fh.flush()
        return final_path, rel_posix

    def resolve(
        self,
        raw_path: str = ".",
        *,
        allow_root: bool = False,
        must_exist: bool = False,
        allow_sensitive: bool = False,
    ) -> tuple[Path, str]:
        """Validate and resolve a workspace-relative (or strictly contained) path.

        Returns `(resolved_abs_path, normalized_rel_posix)`.
        """
        if not isinstance(raw_path, str):
            raise PathJailError("path must be a string")
        cleaned = raw_path.strip()
        if "\x00" in cleaned:
            raise PathJailError("path must not contain NUL bytes")
        if cleaned in ("", "."):
            if not allow_root:
                raise PathJailError("workspace root '.' is not allowed for this operation")
            return self.root, "."

        # Reject UNC / extended device paths immediately.
        if cleaned.startswith("\\\\") or cleaned.startswith("//"):
            raise PathJailError(f"UNC or network paths are forbidden: {raw_path!r}")

        # Convert slashes uniformly and parse relative vs absolute.
        normalized_input = cleaned.replace("\\", "/")
        win_pure = PureWindowsPath(cleaned)
        if win_pure.drive or normalized_input.startswith("/"):
            # Only allow an absolute path if it is literally inside self.root without symlinks.
            candidate_abs = Path(cleaned)
            try:
                rel_candidate = candidate_abs.relative_to(self.root)
            except ValueError as exc:
                raise PathJailError(f"path escapes workspace_root: {raw_path!r}") from exc
            parts = list(rel_candidate.parts)
        else:
            parts = [p for p in normalized_input.split("/") if p not in ("", ".")]

        if not parts:
            if not allow_root:
                raise PathJailError("workspace root '.' is not allowed for this operation")
            return self.root, "."

        for part in parts:
            if part == "..":
                raise PathJailError(f"parent traversal '..' is forbidden: {raw_path!r}")
            # B1: Reject trailing spaces or dots on any path component (Windows CreateFileW strips them).
            if part != part.rstrip(" .") or not part.strip(" ."):
                raise PathJailError(
                    f"path segment with trailing spaces or dots is forbidden: {raw_path!r}"
                )
            if ":" in part:
                raise PathJailError(f"drive or ADS colon segment is forbidden: {raw_path!r}")
            stem_lower = part.split(".", 1)[0].lower()
            if stem_lower in _WINDOWS_RESERVED_NAMES:
                raise PathJailError(f"reserved Windows device name is forbidden: {raw_path!r}")

        rel_posix = "/".join(parts)
        if (not allow_sensitive) and is_sensitive_relpath(rel_posix):
            raise PathJailError(f"access to sensitive path is denied: {rel_posix!r}")

        # Walk every component from root down and reject any symlink or Windows junction (O7-R2 defense-in-depth).
        cursor = self.root
        for part in parts:
            cursor = cursor / part
            if cursor.exists() or os.path.lexists(cursor):
                if _is_link_or_reparse(cursor):
                    raise PathJailError(
                        f"symlink or junction component is forbidden in workspace path: {rel_posix!r}"
                    )

        # O7-R1/R3/R4: Per-segment handle verification using FILE_FLAG_OPEN_REPARSE_POINT (Windows)
        # or openat(..., O_NOFOLLOW) (POSIX), eliminating name-based TOCTOU before resolution.
        self._verify_segments_by_handle(parts, rel_posix, must_exist=must_exist)

        # Final containment check on resolved path (handles case/normalization edge cases).
        try:
            resolved = cursor.resolve()
        except OSError as exc:
            raise PathJailError(f"failed to resolve path {rel_posix!r}: {exc}") from exc

        try:
            resolved_rel = resolved.relative_to(self.root)
        except ValueError as exc:
            raise PathJailError(f"resolved path escapes workspace_root: {rel_posix!r}") from exc

        resolved_rel_posix = resolved_rel.as_posix()
        if resolved_rel_posix == ".":
            if not allow_root:
                raise PathJailError("workspace root '.' is not allowed for this operation")
        elif (not allow_sensitive) and is_sensitive_relpath(resolved_rel_posix):
            raise PathJailError(f"access to sensitive resolved path is denied: {resolved_rel_posix!r}")

        if must_exist and not resolved.exists():
            raise FileNotFoundError(f"path does not exist in workspace: {rel_posix!r}")

        return resolved, resolved_rel_posix
