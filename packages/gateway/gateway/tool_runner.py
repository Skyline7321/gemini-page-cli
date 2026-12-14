"""Block 7b whitelisted command runner (`command_run`) and managed long-process controller (`process_manage`).

Hermes security review & Block 7b hardening invariants:
- Zero shell interpolation: ALWAYS `subprocess.run` / `subprocess.Popen(..., shell=False)`.
- B3 High-Risk Exec Switch (`allow_exec`, default OFF):
  * When `allow_exec=False`, ALL workspace-code/plugin-executing commands/subcommands (`pytest`,
    `python -m pytest|unittest|mypy|flake8`, `mypy`, `npm|pnpm test|run`, `go test|build|vet|fmt`,
    `cargo test|build|check|clippy|fmt|metadata|tree`) are denied. Only pure analysis / VCS inspection
    commands (`git`, `rg`, `ruff`, `python -P -m py_compile|compileall|ruff`,
    `npm|pnpm ls|outdated|audit`, `go version|list`, `cargo --version`) run.
  * When `allow_exec=True`, workspace test/build/plugin commands are permitted (explicitly documented
    in `/v1/perms` and README as equivalent to giving the model a shell as the current user;
    low-privilege account / container isolation is scheduled for Block 7c).
- B4/B5/B6/N1/N3/N5 Structured per-program & per-subcommand option allowlists + PathJail + sensitive filtering:
  * Unknown flags are rejected fail-closed.
  * Explicitly blocks `rg -L/--follow/--hidden/-./-I/--no-filename/--pre/--no-ignore`,
    `git grep -O/--open-files-in-pager/--untracked/-h`,
    `git diff --output=...`, `pytest --junitxml=/--log-file=/--basetemp=`, `mypy --install-types`,
    `go -exec/-toolexec/-o`, `cargo --config/--target-dir/--manifest-path`, etc.
  * All positional path arguments (including bare directory/junction names without `/` or `.`) are
    validated through PathJail relative to cwd; `rg` and `git grep` also inject sensitive-file
    exclusions AND filter sensitive/out-of-jail file lines at the output layer.
- S9 Protected branch + detached HEAD enforcement on BOTH `git commit` and `git stash push`.
- S1 Background TTL reaper thread (2s interval, configurable) + lazy reap fallback.
- S2/N6 Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + POSIX `PR_SET_PDEATHSIG` +
  startup orphan PID reconciliation verifying both image path and process creation time to prevent
  PID-reuse mis-kills.
- S10 Sanitized argv audit trail (`format_sanitized_argv`, capped at 512 chars).
- S11 + O3 Bounded streaming stdout/stderr pipe readers (no unbounded `communicate()`) with
  redact-before-truncate and overlap-window redaction in chunked output reads.
"""
from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass, field
import fnmatch
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Optional
import uuid

from mcp.server.mcpserver.exceptions import ToolError

from .audit import AuditLogger, utc_now_iso
from .exec_isolation import (
    ExecIsolationInfo,
    ExecIsolationUnavailableError,
    spawn_isolated_exec_process,
)
from .path_jail import (
    PathJail,
    PathJailError,
    SENSITIVE_DIR_NAMES,
    SENSITIVE_FILENAME_PATTERNS,
    _is_link_or_reparse,
    is_sensitive_relpath,
    redact_tool_output,
    redact_tool_output_window,
)
from .security import SecretRedactor, apply_owner_only_acl

MAX_ARGS_COUNT = 64
MAX_ARG_LENGTH = 4096
MAX_SYNC_TIMEOUT_S = 120
DEFAULT_SYNC_TIMEOUT_S = 30
MAX_SYNC_OUTPUT_BYTES = 64 * 1024
MAX_SYNC_DRAIN_BYTES = 16 * 1024 * 1024
MAX_PROCESS_BUFFER_BYTES = 128 * 1024
MAX_PROCESS_TTL_CAP_S = 3600
DEFAULT_REAPER_INTERVAL_S = 2.0
DEFAULT_ORPHAN_SCAN_INTERVAL_S = 60.0
_REDACT_OVERLAP_BYTES = 512
_AUDIT_ARGV_MAX_CHARS = 512

# Strictly allowlisted environment keys inherited by child processes (GemBridge audit baseline).
ALLOWED_ENV_KEYS = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "PATHEXT",
        "TEMP",
        "TMP",
        "OS",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "VIRTUAL_ENV",
    }
)

_GIT_READ_SUBCOMMANDS = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "branch",
        "rev-parse",
        "ls-files",
        "grep",
        "blame",
        "shortlog",
        "describe",
        "tag",
    }
)

_GIT_WRITE_SUBCOMMANDS = frozenset(
    {
        "add",
        "commit",
        "restore",
        "checkout",
        "switch",
        "stash",
    }
)

_GIT_FORBIDDEN_GLOBAL_PREFIXES = (
    "-c",
    "--config-env",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--attr-source",
    "--paginate",
)

_PYTHON_ALLOWED_MODULES = frozenset(
    {
        "pytest",
        "unittest",
        "py_compile",
        "compileall",
        "ruff",
        "mypy",
        "flake8",
    }
)

# B3/N4: Python modules that execute workspace code or load workspace config/plugins.
_PYTHON_EXEC_MODULES = frozenset({"pytest", "unittest", "mypy", "flake8"})

_NPM_ALLOWED_SCRIPTS = frozenset(
    {
        "test",
        "lint",
        "build",
        "typecheck",
        "check",
        "format:check",
    }
)

_NPM_READ_SUBCOMMANDS = frozenset({"ls", "outdated", "audit"})
_NPM_EXEC_SUBCOMMANDS = frozenset({"test", "run"})

_GO_SAFE_SUBCOMMANDS = frozenset({"list", "version"})
_GO_EXEC_SUBCOMMANDS = frozenset({"test", "vet", "build", "fmt"})
_GO_ALLOWED_SUBCOMMANDS = _GO_SAFE_SUBCOMMANDS | _GO_EXEC_SUBCOMMANDS

_CARGO_SAFE_SUBCOMMANDS = frozenset({"--version"})
_CARGO_EXEC_SUBCOMMANDS = frozenset({"test", "check", "clippy", "fmt", "build", "metadata", "tree"})
_CARGO_ALLOWED_SUBCOMMANDS = _CARGO_SAFE_SUBCOMMANDS | _CARGO_EXEC_SUBCOMMANDS

_SAFE_INT_RE = re.compile(r"^[0-9]{1,8}$")
_SAFE_TYPE_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_SAFE_GIT_COUNT_RE = re.compile(r"^-[0-9]{1,5}$")
_SAFE_BLAME_RANGE_RE = re.compile(r"^[0-9]+,[+-]?[0-9]+$")


@dataclass(frozen=True)
class _OptSpec:
    """Structured option descriptor for allowlisted CLI flags (B4/B5/B6)."""

    kind: str  # "bool" | "int" | "str" | "enum" | "pattern" | "path"
    choices: frozenset[str] = frozenset()
    allow_attached: bool = False  # e.g. -n5, -U3, -A2, -ePAT


_COLOR_ENUM = frozenset({"auto", "always", "never", "ansi", "yes", "no"})


def _bool_opts(*flags: str) -> dict[str, _OptSpec]:
    return {f: _OptSpec("bool") for f in flags}


# Per-command structured option allowlists (fail-closed: unknown flags are denied).
_RG_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts(
        "-n", "--line-number",
        "-N", "--no-line-number",
        "-i", "--ignore-case",
        "-s", "--case-sensitive",
        "-S", "--smart-case",
        "-l", "--files-with-matches",
        "-c", "--count",
        "--count-matches",
        "-w", "--word-regexp",
        "-F", "--fixed-strings",
        "-v", "--invert-match",
        "-q", "--quiet",
        "--files",
        "--json",
        "--vimgrep",
        "--heading",
        "--no-heading",
        "-H", "--with-filename",
        "-o", "--only-matching",
        "--multiline", "-U",
        "--stats",
        "--sort-files",
    ),
    "-m": _OptSpec("int", allow_attached=True),
    "--max-count": _OptSpec("int"),
    "-A": _OptSpec("int", allow_attached=True),
    "--after-context": _OptSpec("int"),
    "-B": _OptSpec("int", allow_attached=True),
    "--before-context": _OptSpec("int"),
    "-C": _OptSpec("int", allow_attached=True),
    "--context": _OptSpec("int"),
    "--max-depth": _OptSpec("int"),
    "-g": _OptSpec("pattern", allow_attached=True),
    "--glob": _OptSpec("pattern"),
    "--iglob": _OptSpec("pattern"),
    "-t": _OptSpec("str", allow_attached=True),
    "--type": _OptSpec("str"),
    "-T": _OptSpec("str", allow_attached=True),
    "--type-not": _OptSpec("str"),
    "-e": _OptSpec("pattern", allow_attached=True),
    "--regexp": _OptSpec("pattern"),
    "--color": _OptSpec("enum", _COLOR_ENUM),
}

_GIT_SUBCOMMAND_OPTS: dict[str, dict[str, _OptSpec]] = {
    "status": {
        **_bool_opts("-s", "--short", "-b", "--branch", "--porcelain", "--ignored", "--no-renames", "-u"),
        "--untracked-files": _OptSpec("enum", frozenset({"no", "normal", "all"})),
    },
    "diff": {
        **_bool_opts(
            "--stat", "--numstat", "--shortstat", "--name-only", "--name-status",
            "--cached", "--staged", "--summary", "--patch", "-p",
            "-w", "--ignore-all-space", "-b", "--ignore-space-change",
            "--no-color", "--no-ext-diff", "--check", "--compact-summary",
            "--word-diff", "--no-patch", "-s",
        ),
        "-U": _OptSpec("int", allow_attached=True),
        "--unified": _OptSpec("int"),
        "--color": _OptSpec("enum", _COLOR_ENUM),
    },
    "log": {
        **_bool_opts(
            "--oneline", "--stat", "--numstat", "--name-only", "--name-status",
            "--graph", "--decorate", "--all", "--no-merges", "--merges",
            "--first-parent", "-p", "--patch", "--no-color", "--abbrev-commit",
        ),
        "-n": _OptSpec("int", allow_attached=True),
        "--max-count": _OptSpec("int"),
        "--format": _OptSpec("str"),
        "--pretty": _OptSpec("str"),
        "--since": _OptSpec("str"),
        "--until": _OptSpec("str"),
        "--author": _OptSpec("str"),
        "--grep": _OptSpec("pattern"),
        "--color": _OptSpec("enum", _COLOR_ENUM),
    },
    "show": {
        **_bool_opts(
            "--stat", "--numstat", "--name-only", "--name-status",
            "--oneline", "--no-patch", "-s", "--no-color",
        ),
        "--format": _OptSpec("str"),
        "--pretty": _OptSpec("str"),
        "--color": _OptSpec("enum", _COLOR_ENUM),
    },
    "branch": {
        **_bool_opts(
            "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose",
            "--list", "--show-current", "--merged", "--no-merged", "--no-color",
        ),
        "--contains": _OptSpec("str"),
        "--sort": _OptSpec("str"),
        "--color": _OptSpec("enum", _COLOR_ENUM),
    },
    "rev-parse": _bool_opts(
        "--abbrev-ref", "--short", "--verify", "--show-toplevel",
        "--is-inside-work-tree", "--symbolic-full-name",
    ),
    "ls-files": _bool_opts(
        "--cached", "-c", "--others", "-o", "--modified", "-m",
        "--deleted", "-d", "--exclude-standard", "--ignored", "-i",
        "--stage", "-s",
    ),
    "grep": {
        **_bool_opts(
            "-n", "--line-number", "-i", "--ignore-case", "-l", "--files-with-matches",
            "-c", "--count", "-w", "--word-regexp", "-E", "--extended-regexp",
            "-F", "--fixed-strings", "-P", "--perl-regexp", "-v", "--invert-match",
            "-q", "--quiet", "-I", "-H", "--heading", "--break",
            "--no-color",
        ),
        "-e": _OptSpec("pattern", allow_attached=True),
        "-A": _OptSpec("int", allow_attached=True),
        "-B": _OptSpec("int", allow_attached=True),
        "-C": _OptSpec("int", allow_attached=True),
        "--max-count": _OptSpec("int"),
        "--color": _OptSpec("enum", _COLOR_ENUM),
    },
    "blame": {
        **_bool_opts("-n", "-e", "-s", "-w", "--porcelain", "--line-porcelain"),
        "-L": _OptSpec("str", allow_attached=True),
    },
    "shortlog": _bool_opts("-s", "--summary", "-n", "--numbered", "-e", "--email", "--all", "--no-merges"),
    "describe": {
        **_bool_opts("--tags", "--always", "--long", "--dirty", "--exact-match"),
        "--abbrev": _OptSpec("int"),
    },
    "tag": {
        **_bool_opts("-l", "--list", "-n"),
        "--sort": _OptSpec("str"),
    },
    "add": _bool_opts("-A", "--all", "-u", "--update", "-n", "--dry-run", "-v", "--verbose"),
    "commit": {
        **_bool_opts("--allow-empty", "-s", "--signoff", "--dry-run", "--short", "--porcelain"),
        "-m": _OptSpec("str"),
        "--message": _OptSpec("str"),
    },
    "restore": {
        **_bool_opts("--staged", "-S", "--worktree", "-W"),
        "--source": _OptSpec("str"),
    },
    "checkout": {
        "-b": _OptSpec("str"),
    },
    "switch": {
        "-c": _OptSpec("str"),
        "--create": _OptSpec("str"),
    },
    "stash_list": _bool_opts("--oneline", "--stat"),
    "stash_show": _bool_opts("-p", "--patch", "--stat", "--name-only"),
    "stash_push": {
        **_bool_opts("-u", "--include-untracked", "--staged"),
        "-m": _OptSpec("str"),
        "--message": _OptSpec("str"),
    },
}

_PYTEST_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts(
        "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-s",
        "-x", "--exitfirst", "--lf", "--last-failed", "--ff", "--failed-first",
        "--nf", "--new-first", "--collect-only", "--co", "--no-header",
        "--no-summary", "--strict-markers", "--strict-config", "-l", "--showlocals",
    ),
    "--tb": _OptSpec("enum", frozenset({"auto", "long", "short", "line", "native", "no"})),
    "-k": _OptSpec("pattern"),
    "-m": _OptSpec("pattern"),
    "--maxfail": _OptSpec("int"),
    "--durations": _OptSpec("int"),
    "--color": _OptSpec("enum", frozenset({"yes", "no", "auto"})),
    "-r": _OptSpec("str", allow_attached=True),
}

_UNITTEST_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts("-v", "--verbose", "-q", "--quiet", "-f", "--failfast", "-c", "--catch", "-b", "--buffer", "--locals"),
    "-s": _OptSpec("path"),
    "--start-directory": _OptSpec("path"),
    "-p": _OptSpec("pattern"),
    "--pattern": _OptSpec("pattern"),
    "-t": _OptSpec("path"),
    "--top-level-directory": _OptSpec("path"),
    "-k": _OptSpec("pattern"),
}

_PY_COMPILE_OPT_SPECS: dict[str, _OptSpec] = _bool_opts("-q")

_COMPILEALL_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts("-q", "-f", "-b"),
    "-j": _OptSpec("int"),
}

_FLAKE8_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts("--count", "--statistics", "-q", "--quiet", "-v", "--verbose"),
    "--select": _OptSpec("str"),
    "--ignore": _OptSpec("str"),
    "--extend-ignore": _OptSpec("str"),
    "--max-line-length": _OptSpec("int"),
    "--format": _OptSpec("str"),
}

_NPM_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts("-s", "--silent", "--if-present", "--json", "--all", "--long"),
    "--depth": _OptSpec("int"),
    "--omit": _OptSpec("str"),
    "--audit-level": _OptSpec("enum", frozenset({"info", "low", "moderate", "high", "critical"})),
}

_GO_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts("-v", "-short", "-race", "-json", "-failfast", "-n", "-trimpath"),
    "-count": _OptSpec("int"),
    "-run": _OptSpec("pattern"),
    "-timeout": _OptSpec("str"),
    "-tags": _OptSpec("str"),
    "-parallel": _OptSpec("int"),
    "-p": _OptSpec("int"),
    "-f": _OptSpec("str"),
}

_CARGO_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts(
        "-q", "--quiet", "-v", "--verbose", "--lib", "--bins", "--tests",
        "--workspace", "--all-targets", "--all-features", "--no-default-features",
        "--release", "--no-run", "--nocapture", "--locked", "--offline", "--frozen",
        "--check", "--no-deps",
    ),
    "-p": _OptSpec("str"),
    "--package": _OptSpec("str"),
    "--bin": _OptSpec("str"),
    "--test": _OptSpec("str"),
    "--features": _OptSpec("str"),
    "--color": _OptSpec("enum", _COLOR_ENUM),
    "--message-format": _OptSpec("str"),
    "--format-version": _OptSpec("int"),
    "--depth": _OptSpec("int"),
}

_RUFF_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts(
        "--check", "--diff", "-q", "--quiet", "-v", "--verbose",
        "--statistics", "--no-cache", "--show-fixes", "--no-fix",
    ),
    "--select": _OptSpec("str"),
    "--ignore": _OptSpec("str"),
    "--extend-select": _OptSpec("str"),
    "--output-format": _OptSpec("str"),
}

_MYPY_OPT_SPECS: dict[str, _OptSpec] = {
    **_bool_opts(
        "--strict", "--no-error-summary", "--show-error-codes", "--pretty",
        "--ignore-missing-imports", "--no-incremental", "--no-site-packages",
        "--check-untyped-defs", "--disallow-untyped-defs", "--warn-unused-ignores",
        "--warn-redundant-casts", "--no-color-output", "-v", "--verbose",
    ),
    "--follow-imports": _OptSpec("enum", frozenset({"normal", "silent", "skip", "error"})),
    "-m": _OptSpec("str"),
    "-p": _OptSpec("str"),
}


class CommandPolicyError(PermissionError):
    """Raised when a requested command violates the argv allowlist, flag rules, or PathJail."""


def _parse_int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}") from exc


def format_sanitized_argv(
    program: Optional[str],
    args: Optional[list[str]],
    *,
    redactor: Optional[SecretRedactor] = None,
    max_chars: int = _AUDIT_ARGV_MAX_CHARS,
) -> str:
    """Format program + argv into a redacted, length-bounded audit string (S10)."""
    parts: list[str] = []
    if program:
        parts.append(str(program).strip())
    if isinstance(args, (list, tuple)):
        for tok in args:
            parts.append(str(tok))
    joined = " ".join(parts)
    scrubbed = redact_tool_output(joined, redactor=redactor)
    if len(scrubbed) > max_chars:
        return scrubbed[: max_chars - 3] + "..."
    return scrubbed


def make_command_args_summarizer(
    redactor: Optional[SecretRedactor] = None,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """S10: Record redacted program + argv + cwd + timeout in command_run audit receipts."""

    def _summarize(bound: dict[str, Any]) -> dict[str, Any]:
        prog = bound.get("program")
        raw_args = bound.get("args")
        return {
            "program": str(prog)[:64] if prog is not None else None,
            "argv": format_sanitized_argv(
                str(prog) if prog is not None else None,
                raw_args if isinstance(raw_args, list) else None,
                redactor=redactor,
            ),
            "argc": len(raw_args) if isinstance(raw_args, list) else 0,
            "cwd": str(bound.get("cwd", "."))[:128],
            "timeout_s": bound.get("timeout_s"),
        }

    return _summarize


def make_process_args_summarizer(
    redactor: Optional[SecretRedactor] = None,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """S10: Record action, process_id, and redacted program + argv in process_manage audit receipts."""

    def _summarize(bound: dict[str, Any]) -> dict[str, Any]:
        prog = bound.get("program")
        raw_args = bound.get("args")
        summary: dict[str, Any] = {
            "action": str(bound.get("action", "status"))[:32],
            "process_id": str(bound.get("process_id"))[:64] if bound.get("process_id") else None,
            "cwd": str(bound.get("cwd", "."))[:128],
        }
        if prog is not None:
            summary["program"] = str(prog)[:64]
            summary["argv"] = format_sanitized_argv(
                str(prog),
                raw_args if isinstance(raw_args, list) else None,
                redactor=redactor,
            )
            summary["ttl_s"] = bound.get("ttl_s")
        return summary

    return _summarize


def build_sanitized_env(base_env: Optional[Mapping[str, str]] = None) -> dict[str, str]:
    """Construct a minimal clean subprocess environment with zero credential leakage."""
    src = base_env if base_env is not None else os.environ
    clean: dict[str, str] = {}
    for key in ALLOWED_ENV_KEYS:
        val = src.get(key)
        if val is not None:
            clean[key] = val
    # Enforce deterministic non-interactive UTF-8 behavior.
    clean["PYTHONUTF8"] = "1"
    clean["PYTHONIOENCODING"] = "utf-8"
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    clean["GIT_TERMINAL_PROMPT"] = "0"
    clean["GIT_CONFIG_NOSYSTEM"] = "1"
    return clean


class _WinJobObject:
    """Windows Job Object wrapper with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (S2).

    Guarantees two critical properties on Windows:
    1. If the gateway crashes, OOMs, or is force-killed, the OS kernel closes this handle
       and immediately terminates the entire child process tree (zero orphans).
    2. `terminate()` kills the entire process tree atomically by kernel handle without
       `taskkill /PID` PID-reuse race windows.
    """

    def __init__(self, handle: Any, applied_limits: tuple[str, ...] = ()) -> None:
        self._handle = handle
        self._closed = False
        self._lock = threading.Lock()
        self.applied_limits: tuple[str, ...] = applied_limits

    @classmethod
    def create(
        cls,
        *,
        hardened: bool = False,
        cpu_time_limit_s: Optional[int] = None,
        active_process_limit: Optional[int] = None,
        job_memory_bytes: Optional[int] = None,
        ui_restrictions: bool = False,
    ) -> Optional["_WinJobObject"]:
        if os.name != "nt":
            return None
        try:
            import win32job  # type: ignore[import-untyped]

            handle = win32job.CreateJobObject(None, "")
            info = win32job.QueryInformationJobObject(
                handle, win32job.JobObjectExtendedLimitInformation
            )
            applied: list[str] = ["KILL_ON_JOB_CLOSE"]
            limit_flags = (
                info["BasicLimitInformation"]["LimitFlags"]
                | win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            )
            if cpu_time_limit_s is not None and int(cpu_time_limit_s) > 0:
                limit_flags |= win32job.JOB_OBJECT_LIMIT_PROCESS_TIME
                info["BasicLimitInformation"]["PerProcessUserTimeLimit"] = (
                    int(cpu_time_limit_s) * 10_000_000
                )
                applied.append(f"PROCESS_TIME={int(cpu_time_limit_s)}s")
            if active_process_limit is not None and int(active_process_limit) > 0:
                limit_flags |= win32job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                info["BasicLimitInformation"]["ActiveProcessLimit"] = int(active_process_limit)
                applied.append(f"ACTIVE_PROCESS={int(active_process_limit)}")
            if job_memory_bytes is not None and int(job_memory_bytes) > 0:
                limit_flags |= win32job.JOB_OBJECT_LIMIT_JOB_MEMORY
                info["JobMemoryLimit"] = int(job_memory_bytes)
                applied.append(f"JOB_MEMORY={int(job_memory_bytes)}")
            info["BasicLimitInformation"]["LimitFlags"] = limit_flags
            win32job.SetInformationJobObject(
                handle, win32job.JobObjectExtendedLimitInformation, info
            )
            if hardened or ui_restrictions:
                try:
                    ui_flags = (
                        win32job.JOB_OBJECT_UILIMIT_HANDLES
                        | win32job.JOB_OBJECT_UILIMIT_READCLIPBOARD
                        | win32job.JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                        | win32job.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                        | win32job.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                        | win32job.JOB_OBJECT_UILIMIT_GLOBALATOMS
                        | win32job.JOB_OBJECT_UILIMIT_DESKTOP
                        | win32job.JOB_OBJECT_UILIMIT_EXITWINDOWS
                    )
                    win32job.SetInformationJobObject(
                        handle,
                        win32job.JobObjectBasicUIRestrictions,
                        {"UIRestrictionsClass": ui_flags},
                    )
                    applied.append("UI_RESTRICTIONS")
                except Exception:
                    pass
            return cls(handle, applied_limits=tuple(applied))
        except Exception:
            return None

    def assign_handle(self, proc_handle: int) -> bool:
        with self._lock:
            if self._closed or self._handle is None:
                return False
            try:
                import win32job  # type: ignore[import-untyped]

                win32job.AssignProcessToJobObject(self._handle, int(proc_handle))
                return True
            except Exception:
                return False

    def assign(self, proc: Any) -> bool:
        proc_handle = getattr(proc, "_handle", None)
        if proc_handle is None:
            return False
        return self.assign_handle(int(proc_handle))

    def active_process_count(self) -> int:
        """Return the number of currently active processes assigned to this Job Object (0 if closed/unavailable)."""
        with self._lock:
            if self._closed or self._handle is None:
                return 0
            try:
                import win32job  # type: ignore[import-untyped]

                acct = win32job.QueryInformationJobObject(
                    self._handle, win32job.JobObjectBasicAccountingInformation
                )
                return max(0, int(acct.get("ActiveProcesses", 0)))
            except Exception:
                return 0

    def terminate(self, exit_code: int = 1) -> bool:
        with self._lock:
            if self._closed or self._handle is None:
                return False
            try:
                import win32job  # type: ignore[import-untyped]

                win32job.TerminateJobObject(self._handle, exit_code)
                return True
            except Exception:
                return False
            finally:
                self._close_locked()

    def close(self) -> None:
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._handle is not None:
            try:
                import win32api  # type: ignore[import-untyped]

                win32api.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


def _posix_set_pdeathsig() -> None:
    """On Linux, ask the kernel to SIGKILL the child if the gateway parent dies unexpectedly (S2)."""
    os.setsid()
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            # PR_SET_PDEATHSIG = 1
            libc.prctl(1, signal.SIGKILL)
        except Exception:
            pass


def _terminate_process_tree(
    proc: subprocess.Popen[Any],
    *,
    job: Optional[_WinJobObject] = None,
) -> None:
    """Terminate a process and all its descendants (Job Object first on Windows, then fallback)."""
    if job is not None:
        if job.terminate(1):
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
            return
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
                shell=False,
            )
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _win32_kernel32() -> Any:
    """Return a properly-typed private kernel32 WinDLL for 64-bit safe HANDLE calls (N6)."""
    import ctypes.wintypes as wt

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.OpenProcess.restype = wt.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.LPWSTR,
        ctypes.POINTER(wt.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wt.BOOL
    k32.GetProcessTimes.argtypes = [
        wt.HANDLE,
        ctypes.POINTER(wt.FILETIME),
        ctypes.POINTER(wt.FILETIME),
        ctypes.POINTER(wt.FILETIME),
        ctypes.POINTER(wt.FILETIME),
    ]
    k32.GetProcessTimes.restype = wt.BOOL
    k32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    k32.GetExitCodeProcess.restype = wt.BOOL
    k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k32.TerminateProcess.restype = wt.BOOL
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.CloseHandle.restype = wt.BOOL
    return k32


def _normalize_image_path(image_path: str) -> str:
    return os.path.normcase(os.path.normpath(image_path.strip()))


def _query_win_handle_identity(k32: Any, handle: int) -> Optional[tuple[str, int]]:
    """Query (normalized_image_path, creation_time_100ns) from an open Windows process handle (N6)."""
    import ctypes.wintypes as wt

    buf = ctypes.create_unicode_buffer(4096)
    size = wt.DWORD(len(buf))
    if not k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return None
    img = buf.value.strip()
    if not img:
        return None
    ct, et, kt, ut = wt.FILETIME(), wt.FILETIME(), wt.FILETIME(), wt.FILETIME()
    if not k32.GetProcessTimes(
        handle,
        ctypes.byref(ct),
        ctypes.byref(et),
        ctypes.byref(kt),
        ctypes.byref(ut),
    ):
        return None
    ctime = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
    if ctime <= 0:
        return None
    return _normalize_image_path(img), ctime


def _get_process_identity(pid: int) -> Optional[tuple[str, int]]:
    """Return `(normalized_image_path, creation_time)` for a live PID, or None if unavailable (N6)."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    if os.name == "nt":
        try:
            k32 = _win32_kernel32()
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                return None
            try:
                return _query_win_handle_identity(k32, h)
            finally:
                k32.CloseHandle(h)
        except Exception:
            return None
    else:
        try:
            exe = os.path.realpath(f"/proc/{pid}/exe")
            stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen == -1:
                return None
            fields = stat_text[rparen + 2 :].split()
            # Field 22 in /proc/pid/stat (1-based) is index 19 after comm
            starttime = int(fields[19])
            if not exe or starttime <= 0:
                return None
            return _normalize_image_path(exe), starttime
        except Exception:
            return None


def _is_pid_alive(pid: int) -> bool:
    """Best-effort check whether an OS PID is currently running (Windows/POSIX)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes.wintypes as wt

            k32 = _win32_kernel32()
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                # Access denied (5) still means the PID exists; invalid parameter (87) means dead.
                return ctypes.get_last_error() == 5
            try:
                exit_code = wt.DWORD(0)
                return bool(k32.GetExitCodeProcess(h, ctypes.byref(exit_code)) and exit_code.value == 259)
            finally:
                k32.CloseHandle(h)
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


def _reconcile_orphan_pids(
    pid_state_path: Path,
    audit: AuditLogger,
    *,
    active_pids: frozenset[int] = frozenset(),
) -> int:
    """S2/N6: Inspect persisted PID state and terminate verified stale orphans.

    Verifies BOTH process image path and kernel creation time on the same open handle
    (Windows) or /proc identity (POSIX) before terminating to prevent PID-reuse mis-kills.
    Emits `s2.orphan_cleaned` (with `pid` and `image_path`) alongside `process.orphan_reconciled`.
    """
    if not pid_state_path.exists():
        return 0
    try:
        raw = json.loads(pid_state_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        try:
            pid_state_path.unlink(missing_ok=True)
        except OSError:
            pass
        return 0
    if not isinstance(raw, list):
        return 0
    reconciled = 0
    retained: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        pid = entry.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or pid == os.getpid():
            continue
        if pid in active_pids:
            retained.append(entry)
            continue
        expected_image = entry.get("image_path")
        expected_ctime = entry.get("create_time")
        if (
            not isinstance(expected_image, str)
            or not expected_image.strip()
            or not isinstance(expected_ctime, int)
            or isinstance(expected_ctime, bool)
            or expected_ctime <= 0
        ):
            # Legacy bare PID entry: if process is already dead, prune it cleanly;
            # if still alive, fail-closed (never kill without verified image_path + create_time).
            if not _is_pid_alive(pid):
                reconciled += 1
                audit.log(
                    "s2.orphan_cleaned",
                    ok=True,
                    actor="system",
                    detail={
                        "pid": pid,
                        "program": entry.get("program"),
                        "image_path": str(expected_image or ""),
                        "reason": "legacy_bare_pid_dead_pruned",
                    },
                )
            else:
                audit.log(
                    "process.orphan_skipped",
                    ok=True,
                    actor="system",
                    detail={
                        "pid": pid,
                        "program": entry.get("program"),
                        "reason": "missing_process_identity",
                    },
                )
            continue
        expected_norm = _normalize_image_path(expected_image)

        terminated = False
        already_dead = False
        term_failed = False
        if os.name == "nt":
            try:
                import ctypes.wintypes as wt

                k32 = _win32_kernel32()
                PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                PROCESS_TERMINATE = 0x0001
                h = k32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    False,
                    pid,
                )
                if not h:
                    err = ctypes.get_last_error()
                    if err == 5:  # Access denied -> live process we cannot open
                        term_failed = True
                        audit.log(
                            "process.orphan_terminate_failed",
                            ok=False,
                            actor="system",
                            detail={
                                "pid": pid,
                                "program": entry.get("program"),
                                "image_path": expected_norm,
                                "reason": f"open_process_denied:WinError {err}",
                            },
                        )
                    else:
                        already_dead = True
                else:
                    try:
                        exit_code = wt.DWORD(0)
                        # STILL_ACTIVE = 259
                        if not k32.GetExitCodeProcess(h, ctypes.byref(exit_code)) or exit_code.value != 259:
                            already_dead = True
                        else:
                            ident = _query_win_handle_identity(k32, h)
                            if ident is None:
                                audit.log(
                                    "process.orphan_skipped",
                                    ok=True,
                                    actor="system",
                                    detail={
                                        "pid": pid,
                                        "program": entry.get("program"),
                                        "reason": "identity_unreadable",
                                    },
                                )
                                continue
                            actual_norm, actual_ctime = ident
                            if actual_norm != expected_norm or actual_ctime != expected_ctime:
                                audit.log(
                                    "process.orphan_skipped",
                                    ok=True,
                                    actor="system",
                                    detail={
                                        "pid": pid,
                                        "program": entry.get("program"),
                                        "reason": "identity_mismatch",
                                        "expected_image": expected_norm,
                                        "actual_image": actual_norm,
                                        "expected_create_time": expected_ctime,
                                        "actual_create_time": actual_ctime,
                                    },
                                )
                                continue
                            if k32.TerminateProcess(h, 1):
                                terminated = True
                            else:
                                term_failed = True
                                audit.log(
                                    "process.orphan_terminate_failed",
                                    ok=False,
                                    actor="system",
                                    detail={
                                        "pid": pid,
                                        "program": entry.get("program"),
                                        "image_path": expected_norm,
                                        "reason": f"terminate_failed:WinError {ctypes.get_last_error()}",
                                    },
                                )
                    finally:
                        k32.CloseHandle(h)
            except Exception:
                terminated = False
        else:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                already_dead = True
            except Exception:
                continue
            if not already_dead:
                ident = _get_process_identity(pid)
                if ident is None:
                    audit.log(
                        "process.orphan_skipped",
                        ok=True,
                        actor="system",
                        detail={
                            "pid": pid,
                            "program": entry.get("program"),
                            "reason": "identity_unreadable",
                        },
                    )
                    continue
                actual_norm, actual_ctime = ident
                if actual_norm != expected_norm or actual_ctime != expected_ctime:
                    audit.log(
                        "process.orphan_skipped",
                        ok=True,
                        actor="system",
                        detail={
                            "pid": pid,
                            "program": entry.get("program"),
                            "reason": "identity_mismatch",
                            "expected_image": expected_norm,
                            "actual_image": actual_norm,
                            "expected_create_time": expected_ctime,
                            "actual_create_time": actual_ctime,
                        },
                    )
                    continue
                try:
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                    terminated = True
                except Exception as exc:
                    term_failed = True
                    audit.log(
                        "process.orphan_terminate_failed",
                        ok=False,
                        actor="system",
                        detail={
                            "pid": pid,
                            "program": entry.get("program"),
                            "image_path": expected_norm,
                            "reason": f"sigkill_failed:{exc}",
                        },
                    )
        if term_failed:
            retained.append(entry)
            continue
        if already_dead:
            reconciled += 1
            audit.log(
                "s2.orphan_cleaned",
                ok=True,
                actor="system",
                detail={
                    "pid": pid,
                    "program": entry.get("program"),
                    "image_path": expected_norm,
                    "create_time": expected_ctime,
                    "reason": "stale_dead_pid_pruned",
                },
            )
            continue
        if terminated:
            reconciled += 1
            detail = {
                "pid": pid,
                "program": entry.get("program"),
                "image_path": expected_norm,
                "create_time": expected_ctime,
            }
            audit.log(
                "process.orphan_reconciled",
                ok=True,
                actor="system",
                detail=detail,
            )
            audit.log(
                "s2.orphan_cleaned",
                ok=True,
                actor="system",
                detail={**detail, "reason": "verified_orphan_terminated"},
            )
    try:
        pid_state_path.write_text(json.dumps(retained, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return reconciled


def _build_rg_sensitive_exclude_args() -> list[str]:
    """Build ripgrep `--iglob !...` exclusion arguments covering all sensitive dirs & filenames (N1)."""
    out: list[str] = []
    for d in sorted(SENSITIVE_DIR_NAMES):
        out.extend(["--iglob", f"!{d}", "--iglob", f"!{d}/**", "--iglob", f"!**/{d}/**"])
    for pat in SENSITIVE_FILENAME_PATTERNS:
        out.extend(["--iglob", f"!{pat}"])
    return out


def _build_git_grep_sensitive_exclude_args() -> list[str]:
    """Build git pathspec `:(exclude,icase)...` arguments covering all sensitive dirs & filenames (N5)."""
    out: list[str] = []
    for d in sorted(SENSITIVE_DIR_NAMES):
        out.append(f":(exclude,icase){d}")
        out.append(f":(exclude,icase){d}/**")
        out.append(f":(exclude,icase)**/{d}/**")
    for pat in SENSITIVE_FILENAME_PATTERNS:
        out.append(f":(exclude,icase){pat}")
        out.append(f":(exclude,icase)**/{pat}")
    return out


# N9: Relative path extractors must stop at the FIRST `:` (excluding Windows drive prefix handled first)
# so lines like `ok.txt:host:8080:hello` or `ok.txt:.env:1:val` extract `ok.txt` without false positives.
_WIN_ABS_PATH_PREFIX_RE = re.compile(r"^([A-Za-z]:[\\/][^:]+?)(?::[0-9]+:|-?[0-9]+-|:)")
_LINE_PATH_COLON_NUM_RE = re.compile(r"^([^:]+?):[0-9]+:")
_LINE_PATH_CTX_NUM_RE = re.compile(r"^([^:]+?)-[0-9]+-")
_LINE_PATH_COLON_RE = re.compile(r"^([^:]+?):")
_BINARY_FILE_MATCH_RE = re.compile(r"^[Bb]inary file\s+(.+?)\s+matches$")
_RG_BINARY_LINE_RE = re.compile(r"^([^:]+?):\s*binary file matches\b", re.IGNORECASE)

_GIT_DIFF_HEADER_RE = re.compile(
    r'^diff --git\s+(?:"a/([^"]+)"|a/(\S+))\s+(?:"b/([^"]+)"|b/(\S+))\s*$'
)
_GIT_DIFF_COMBINED_RE = re.compile(r'^diff --(?:cc|combined)\s+(?:"([^"]+)"|(\S+))\s*$')
_GIT_BINARY_DIFFER_RE = re.compile(
    r'^Binary files\s+(?:"?a/([^"]+)"?|/dev/null)\s+and\s+(?:"?b/([^"]+)"?|/dev/null)\s+differ\s*$'
)
_GIT_STAT_LINE_RE = re.compile(r"^\s+(.+?)\s+\|\s+(?:[0-9]+|Bin\b)")
_GIT_NUMSTAT_LINE_RE = re.compile(r"^(?:[0-9]+|-)\t(?:[0-9]+|-)\t(.+)$")
_GIT_NAME_STATUS_LINE_RE = re.compile(r"^[AMDTRCUX][0-9]*\t(.+)$")


def _unquote_git_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


def _extract_rg_json_path(data: dict[str, Any]) -> Optional[str]:
    p_obj = data.get("path")
    if isinstance(p_obj, str):
        return p_obj
    if isinstance(p_obj, dict):
        if isinstance(p_obj.get("text"), str):
            return p_obj["text"]
        b64 = p_obj.get("bytes")
        if isinstance(b64, str):
            try:
                return base64.b64decode(b64).decode("utf-8", errors="replace")
            except Exception:
                return b64
    return None


def _is_rg_json_binary_event(obj: dict[str, Any]) -> bool:
    data = obj.get("data")
    if not isinstance(data, dict):
        return False
    if data.get("binary_offset") is not None:
        return True
    lines_obj = data.get("lines")
    if isinstance(lines_obj, dict) and "bytes" in lines_obj:
        return True
    submatches = data.get("submatches")
    if isinstance(submatches, list):
        for sm in submatches:
            if isinstance(sm, dict) and isinstance(sm.get("match"), dict) and "bytes" in sm["match"]:
                return True
    return False


def _is_blocked_search_output_path(raw_path: str, *, jail: PathJail, rel_cwd: str) -> bool:
    """Return True if a file path reported by rg/git hits sensitive blacklist, symlink/junction, or escapes jail (N1/N3/N5)."""
    cleaned = _unquote_git_path(raw_path)
    if not cleaned:
        return False
    norm = cleaned.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm:
        return False
    if norm.startswith("//") or norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha()):
        # Absolute path in search output: only allow if strictly inside jail without sensitive/link hits.
        try:
            jail.resolve(cleaned, allow_root=True, must_exist=False)
            return False
        except PathJailError:
            return True
    if ".." in norm.split("/"):
        return True
    rel_cand = norm if rel_cwd in ("", ".") else f"{rel_cwd}/{norm}"
    if is_sensitive_relpath(rel_cand):
        return True
    # Check existing components for symlink/junction reparse points and jail containment.
    cursor = jail.root
    for part in [p for p in rel_cand.split("/") if p and p != "."]:
        cursor = cursor / part
        if cursor.exists() or os.path.lexists(cursor):
            if _is_link_or_reparse(cursor):
                return True
    try:
        jail.resolve(rel_cand, allow_root=True, must_exist=False)
    except PathJailError:
        return True
    return False


def _extract_search_line_path_candidates(line: str) -> list[str]:
    """Extract the leading file path candidate from a single rg / git grep output line (N9 false-positive safe)."""
    stripped = line.strip()
    if not stripped or stripped == "--":
        return []
    m_bin = _BINARY_FILE_MATCH_RE.match(stripped)
    if m_bin:
        return [_unquote_git_path(m_bin.group(1))]
    m_rg_bin = _RG_BINARY_LINE_RE.match(line)
    if m_rg_bin:
        return [m_rg_bin.group(1)]
    m_win = _WIN_ABS_PATH_PREFIX_RE.match(line)
    if m_win:
        return [m_win.group(1)]
    m_num = _LINE_PATH_COLON_NUM_RE.match(line)
    if m_num:
        return [m_num.group(1)]
    m_ctx = _LINE_PATH_CTX_NUM_RE.match(line)
    if m_ctx:
        return [m_ctx.group(1)]
    m_col = _LINE_PATH_COLON_RE.match(line)
    if m_col:
        return [m_col.group(1)]
    # Bare filename line (e.g., `-l`, `--files-with-matches`, `--files`)
    return [stripped]


def _filter_sensitive_search_output(
    text: str,
    *,
    jail: PathJail,
    rel_cwd: str,
    is_json: bool = False,
    has_heading: bool = False,
) -> tuple[str, int]:
    """Output-layer defense-in-depth filter for `rg` and `git grep` stdout (N1/N3/N5/N9).

    - Drops any match/header/JSON/Binary-file line referencing a sensitive file, symlink/junction, or out-of-jail path.
    - N9-R1: Redacts binary file paths in `rg --json` events (`[REDACTED_BINARY_PATH]`).
    - N9-R2: Filters `Binary file <path> matches` messages referencing sensitive/blocked paths.
    - N9-R3: Does not drop non-sensitive lines whose text body mentions colons or sensitive names.
    """
    if not text:
        return text, 0
    lines = text.splitlines(keepends=True)
    kept: list[str] = []
    blocked = 0

    if is_json:
        # Two-pass JSON scan so `begin`/`match`/`end` events for the same binary file all get redacted
        # when `binary_offset` is emitted on `end` or `bytes` is emitted on `match`.
        parsed_rows: list[tuple[str, Optional[dict[str, Any]], Optional[str]]] = []
        blocked_paths: set[str] = set()
        binary_paths: set[str] = set()
        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped:
                parsed_rows.append((raw_line, None, None))
                continue
            try:
                obj = json.loads(stripped)
            except Exception:
                parsed_rows.append((raw_line, None, None))
                continue
            if isinstance(obj, dict):
                data = obj.get("data")
                p_val = _extract_rg_json_path(data) if isinstance(data, dict) else None
                if isinstance(p_val, str):
                    if _is_blocked_search_output_path(p_val, jail=jail, rel_cwd=rel_cwd):
                        blocked_paths.add(p_val)
                    if _is_rg_json_binary_event(obj):
                        binary_paths.add(p_val)
                parsed_rows.append((raw_line, obj, p_val))
            else:
                parsed_rows.append((raw_line, None, None))

        for raw_line, obj, p_val in parsed_rows:
            if obj is None:
                stripped = raw_line.strip()
                if not stripped:
                    kept.append(raw_line)
                    continue
                if any(
                    _is_blocked_search_output_path(c, jail=jail, rel_cwd=rel_cwd)
                    for c in _extract_search_line_path_candidates(stripped)
                ):
                    blocked += 1
                else:
                    kept.append(raw_line)
                continue
            if isinstance(p_val, str) and p_val in blocked_paths:
                blocked += 1
                continue
            if isinstance(p_val, str) and p_val in binary_paths:
                data = obj.get("data")
                if isinstance(data, dict) and "path" in data:
                    data["path"] = {"text": "[REDACTED_BINARY_PATH]"}
                ending = "\n" if raw_line.endswith("\n") else ""
                kept.append(json.dumps(obj, ensure_ascii=False) + ending)
                continue
            kept.append(raw_line)
        return "".join(kept), blocked

    if has_heading:
        in_blocked_block = False
        expect_header = True
        for raw_line in lines:
            body = raw_line.rstrip("\r\n")
            if not body:
                if not in_blocked_block:
                    kept.append(raw_line)
                in_blocked_block = False
                expect_header = True
                continue
            if expect_header:
                expect_header = False
                if _is_blocked_search_output_path(body, jail=jail, rel_cwd=rel_cwd):
                    in_blocked_block = True
                    blocked += 1
                    continue
                if any(
                    _is_blocked_search_output_path(c, jail=jail, rel_cwd=rel_cwd)
                    for c in _extract_search_line_path_candidates(body)
                ):
                    in_blocked_block = True
                    blocked += 1
                    continue
                kept.append(raw_line)
                continue
            if in_blocked_block:
                blocked += 1
                continue
            kept.append(raw_line)
        return "".join(kept), blocked

    for raw_line in lines:
        body = raw_line.rstrip("\r\n")
        if not body:
            kept.append(raw_line)
            continue
        drop = False
        for cand in _extract_search_line_path_candidates(body):
            if _is_blocked_search_output_path(cand, jail=jail, rel_cwd=rel_cwd):
                drop = True
                break
        if drop:
            blocked += 1
        else:
            kept.append(raw_line)
    return "".join(kept), blocked


def _filter_sensitive_git_diff_output(
    text: str,
    *,
    jail: PathJail,
    rel_cwd: str,
    is_name_only: bool = False,
) -> tuple[str, int]:
    """Output-layer filter for `git diff`, `git log -p/--stat`, `git show`, and `git stash show` (N5).

    Drops any diff block, binary-differ line, or stat/numstat/name-status/name-only entry
    referencing a sensitive path, symlink/junction, or out-of-jail path.
    """
    if not text:
        return text, 0
    lines = text.splitlines(keepends=True)
    kept: list[str] = []
    blocked = 0
    in_blocked_diff = False

    def _any_blocked(paths: list[str]) -> bool:
        return any(
            _is_blocked_search_output_path(p, jail=jail, rel_cwd=rel_cwd)
            for p in paths
            if p and p != "/dev/null"
        )

    for raw_line in lines:
        body = raw_line.rstrip("\r\n")

        # Commit boundary resets diff block state (for `git log -p` / `git show`)
        if body.startswith("commit ") and len(body) >= 14:
            in_blocked_diff = False
            kept.append(raw_line)
            continue

        # Standard unified diff header: `diff --git a/... b/...`
        m_diff = _GIT_DIFF_HEADER_RE.match(body)
        if m_diff:
            p_a = m_diff.group(1) or m_diff.group(2) or ""
            p_b = m_diff.group(3) or m_diff.group(4) or ""
            if _any_blocked([p_a, p_b]):
                in_blocked_diff = True
                blocked += 1
                continue
            in_blocked_diff = False
            kept.append(raw_line)
            continue

        # Combined merge diff header: `diff --cc <path>` / `diff --combined <path>`
        m_cc = _GIT_DIFF_COMBINED_RE.match(body)
        if m_cc:
            p_c = m_cc.group(1) or m_cc.group(2) or ""
            if _any_blocked([p_c]):
                in_blocked_diff = True
                blocked += 1
                continue
            in_blocked_diff = False
            kept.append(raw_line)
            continue

        if in_blocked_diff:
            blocked += 1
            continue

        # N5-R4: Standalone `Binary files a/<p1> and b/<p2> differ` check
        m_bin = _GIT_BINARY_DIFFER_RE.match(body)
        if m_bin:
            p1 = m_bin.group(1) or ""
            p2 = m_bin.group(2) or ""
            if _any_blocked([p1, p2]):
                blocked += 1
                continue
            kept.append(raw_line)
            continue

        # `--stat` summary line: ` .env | 3 +++`
        m_stat = _GIT_STAT_LINE_RE.match(body)
        if m_stat:
            stat_path = m_stat.group(1).strip()
            # Handle rename format `old => new` or `{a => b}` conservatively
            parts = [p.strip() for p in re.split(r"\s*=>\s*", stat_path.replace("{", "").replace("}", ""))]
            if _any_blocked(parts):
                blocked += 1
                continue
            kept.append(raw_line)
            continue

        # `--numstat` line: `3\t0\t.env`
        m_num = _GIT_NUMSTAT_LINE_RE.match(body)
        if m_num:
            num_path = m_num.group(1).strip()
            parts = [p.strip() for p in re.split(r"\s*=>\s*", num_path.replace("{", "").replace("}", ""))]
            if _any_blocked(parts):
                blocked += 1
                continue
            kept.append(raw_line)
            continue

        # `--name-status` line: `M\t.env` or `R100\told\tnew`
        m_ns = _GIT_NAME_STATUS_LINE_RE.match(body)
        if m_ns:
            ns_parts = [p.strip() for p in m_ns.group(1).split("\t") if p.strip()]
            if _any_blocked(ns_parts):
                blocked += 1
                continue
            kept.append(raw_line)
            continue

        # `--name-only`: bare file paths (skip commit metadata & indented commit message lines)
        if is_name_only and body and not body.startswith((" ", "\t", "Author:", "Date:", "Merge:")):
            if _any_blocked([body]):
                blocked += 1
                continue

        kept.append(raw_line)

    return "".join(kept), blocked


@dataclass(frozen=True)
class ValidatedCommand:
    program: str
    executable: str
    argv: tuple[str, ...]
    cwd: Path
    rel_cwd: str
    requires_exec_isolation: bool = False


class CommandPolicy:
    """Strict argv-only allowlist validator for `command_run` and `process_manage`."""

    ALLOWED_PROGRAMS = frozenset({"git", "pytest", "python", "npm", "pnpm", "go", "cargo", "rg", "ruff", "mypy"})

    def __init__(
        self,
        jail: PathJail,
        *,
        protected_branches: tuple[str, ...] = ("main", "master"),
        allow_exec: bool = False,
        python_executable: Optional[str] = None,
        resolve_executables: bool = True,
    ) -> None:
        self._jail = jail
        self._protected_branches = tuple(b.strip() for b in protected_branches if b.strip())
        self._allow_exec = bool(allow_exec)
        self._python_executable = python_executable or sys.executable
        self._resolve_executables = resolve_executables

    @property
    def allow_exec(self) -> bool:
        return self._allow_exec

    @property
    def jail(self) -> PathJail:
        return self._jail

    def _require_allow_exec(self, label: str) -> None:
        if not self._allow_exec:
            raise CommandPolicyError(
                f"workspace code execution ({label}) is disabled by default; "
                "start gateway with --allow-exec to enable (WARNING: equivalent to shell access)"
            )

    def _validate_path_arg(
        self,
        arg: str,
        *,
        allow_root: bool = True,
        force_path: bool = False,
        rel_cwd: str = ".",
    ) -> None:
        """Ensure any path or positional argument (including bare names & `--flag=path` RHS, B4/N3/B6) stays inside PathJail."""
        if arg in ("", "-"):
            return

        # B6 defense-in-depth: if this is a `-flag=value` token, inspect the RHS too!
        if arg.startswith("-") and "=" in arg:
            _, rhs = arg.split("=", 1)
            if rhs and (
                force_path
                or "/" in rhs
                or "\\" in rhs
                or ":" in rhs
                or ".." in rhs
                or rhs.startswith(".")
            ):
                self._validate_path_arg(rhs, allow_root=allow_root, force_path=True, rel_cwd=rel_cwd)
            return

        # Check for parent traversal or drive/UNC/root escape.
        if ".." in arg.replace("\\", "/").split("/"):
            raise CommandPolicyError(f"parent traversal '..' is forbidden in command argument: {arg!r}")
        if arg.startswith("\\\\") or arg.startswith("//"):
            raise CommandPolicyError(f"UNC path is forbidden in command argument: {arg!r}")
        if len(arg) >= 2 and arg[1] == ":" and arg[0].isalpha():
            try:
                self._jail.resolve(arg, allow_root=allow_root, must_exist=False)
            except PathJailError as exc:
                raise CommandPolicyError(str(exc)) from exc
            return
        if arg.startswith("/"):
            try:
                self._jail.resolve(arg, allow_root=allow_root, must_exist=False)
            except PathJailError as exc:
                raise CommandPolicyError(str(exc)) from exc
            return
        # B4/N3: Validate ALL non-flag positional arguments against PathJail (including bare
        # directory/junction names without `/`, `\`, or `.`), resolved relative to `rel_cwd`.
        if not arg.startswith("-"):
            # Strip pytest nodeid suffix `path/to/test.py::test_fn` before jail check.
            base_part = arg.split("::", 1)[0]
            if base_part in ("./...", "..."):
                return
            if not base_part:
                return
            # Allow git revision ranges like HEAD~1..HEAD or a...b (no slashes/backslashes) when not force_path
            if (
                not force_path
                and ("/" not in base_part and "\\" not in base_part)
                and ".." in base_part
            ):
                if base_part == "..":
                    raise CommandPolicyError(f"parent traversal '..' is forbidden: {arg!r}")
                return
            candidate = base_part if rel_cwd in ("", ".") else f"{rel_cwd}/{base_part}"
            try:
                self._jail.resolve(candidate, allow_root=allow_root, must_exist=False)
            except PathJailError as exc:
                raise CommandPolicyError(str(exc)) from exc

    def _validate_opt_value(
        self,
        flag: str,
        val: str,
        spec: _OptSpec,
        *,
        cmd_label: str,
        rel_cwd: str = ".",
    ) -> None:
        if spec.kind == "int":
            if not _SAFE_INT_RE.match(val):
                raise CommandPolicyError(f"{cmd_label} option {flag!r} expects a non-negative integer; got {val!r}")
        elif spec.kind == "enum":
            if val.lower() not in spec.choices:
                raise CommandPolicyError(
                    f"{cmd_label} option {flag!r} value {val!r} not in {sorted(spec.choices)}"
                )
        elif spec.kind == "path":
            self._validate_path_arg(val, allow_root=True, force_path=True, rel_cwd=rel_cwd)
        elif spec.kind == "pattern":
            if "\x00" in val or ".." in val.replace("\\", "/").split("/"):
                raise CommandPolicyError(f"{cmd_label} option {flag!r} contains forbidden pattern {val!r}")
        elif spec.kind == "str":
            if len(val) > 512:
                raise CommandPolicyError(f"{cmd_label} option {flag!r} value too long")
            # Reject path escapes hidden in string options (e.g. --foo=C:/outside)
            if (
                val.startswith("\\\\")
                or val.startswith("//")
                or (len(val) >= 2 and val[1] == ":" and val[0].isalpha())
                or ".." in val.replace("\\", "/").split("/")
            ):
                raise CommandPolicyError(
                    f"{cmd_label} option {flag!r} must not reference paths outside workspace: {val!r}"
                )

    def _validate_structured_args(
        self,
        args: list[str],
        specs: Mapping[str, _OptSpec],
        *,
        cmd_label: str,
        allow_git_count_shorthand: bool = False,
        allow_positional_paths: bool = True,
        force_positional_paths: bool = False,
        rel_cwd: str = ".",
    ) -> list[str]:
        """Validate argv tokens against a strict per-command option schema (B4/B5/B6/N3).

        Returns the list of positional arguments (validated against PathJail when enabled).
        """
        positionals: list[str] = []
        end_of_flags = False
        i = 0
        while i < len(args):
            tok = args[i]
            if not end_of_flags and tok == "--":
                end_of_flags = True
                i += 1
                continue

            if not end_of_flags and tok.startswith("-") and tok != "-":
                # Allow git log `-10` shorthand count when enabled
                if allow_git_count_shorthand and _SAFE_GIT_COUNT_RE.match(tok):
                    i += 1
                    continue

                # Case 1: `--flag=value` or `-f=value`
                if "=" in tok:
                    flag_part, val_part = tok.split("=", 1)
                    spec = specs.get(flag_part)
                    if spec is None:
                        # Defense-in-depth path check on RHS for unknown flags (B6)
                        self._validate_path_arg(tok, allow_root=True, rel_cwd=rel_cwd)
                        raise CommandPolicyError(
                            f"{cmd_label} flag {flag_part!r} is not in allowlist"
                        )
                    if spec.kind == "bool":
                        raise CommandPolicyError(
                            f"{cmd_label} boolean flag {flag_part!r} does not accept a value"
                        )
                    # N9: Only force PathJail path validation on path-typed options; `str` options
                    # (e.g., `git log --pretty=format:%H`, `--since=2026-12-01T00:00:00`) are validated
                    # by `_validate_opt_value`, which still blocks drive/UNC/.. escapes while allowing colons.
                    if spec.kind == "path":
                        self._validate_path_arg(tok, allow_root=True, force_path=True, rel_cwd=rel_cwd)
                    self._validate_opt_value(flag_part, val_part, spec, cmd_label=cmd_label, rel_cwd=rel_cwd)
                    i += 1
                    continue

                # Case 2: exact flag match
                spec = specs.get(tok)
                if spec is not None:
                    if spec.kind == "bool":
                        i += 1
                        continue
                    if i + 1 >= len(args):
                        raise CommandPolicyError(f"{cmd_label} option {tok!r} requires a value")
                    self._validate_opt_value(tok, args[i + 1], spec, cmd_label=cmd_label, rel_cwd=rel_cwd)
                    i += 2
                    continue

                # Case 3: short flag with attached value (e.g. `-n5`, `-U3`, `-ePAT`, `-L1,10`)
                if len(tok) > 2 and tok[0] == "-" and tok[1] != "-":
                    short = tok[:2]
                    spec_short = specs.get(short)
                    if spec_short is not None and spec_short.allow_attached and spec_short.kind != "bool":
                        attached_val = tok[2:]
                        self._validate_opt_value(
                            short, attached_val, spec_short, cmd_label=cmd_label, rel_cwd=rel_cwd
                        )
                        i += 1
                        continue

                raise CommandPolicyError(f"{cmd_label} flag {tok!r} is not in allowlist")

            # Positional argument
            if allow_positional_paths:
                self._validate_path_arg(
                    tok,
                    allow_root=True,
                    force_path=force_positional_paths,
                    rel_cwd=rel_cwd,
                )
            positionals.append(tok)
            i += 1

        return positionals

    def _is_protected_branch(self, branch_name: str) -> bool:
        b = branch_name.strip()
        for pat in self._protected_branches:
            if fnmatch.fnmatch(b, pat):
                return True
        return False

    def _current_git_branch(self, cwd: Path) -> Optional[str]:
        git_bin = shutil.which("git")
        if not git_bin:
            return None
        for cmd in (
            [git_bin, "symbolic-ref", "--short", "HEAD"],
            [git_bin, "rev-parse", "--abbrev-ref", "HEAD"],
        ):
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(cwd),
                    env=build_sanitized_env(),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    shell=False,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return proc.stdout.strip()
            except Exception:
                continue
        return None

    def _check_not_protected_or_detached(self, cwd: Path, action_label: str) -> None:
        """S9: Block mutating git operations on protected branches OR detached HEAD."""
        current = self._current_git_branch(cwd)
        if current is None or current == "HEAD":
            raise CommandPolicyError(
                f"{action_label} on detached/unknown HEAD ({current!r}) is blocked by protected-branch policy"
            )
        if self._is_protected_branch(current):
            raise CommandPolicyError(
                f"{action_label} on protected branch {current!r} is blocked by policy"
            )

    def _validate_git(self, args: list[str], cwd: Path, *, rel_cwd: str = ".") -> list[str]:
        if not args:
            raise CommandPolicyError("git requires an allowlisted subcommand")
        sub = args[0]
        if sub.startswith("-"):
            raise CommandPolicyError(f"git global flags before subcommand are forbidden: {sub!r}")
        if sub not in _GIT_READ_SUBCOMMANDS and sub not in _GIT_WRITE_SUBCOMMANDS:
            raise CommandPolicyError(f"git subcommand {sub!r} is not in allowlist")

        rest = args[1:]

        # N9: Case-sensitive `-c` check so `-C` (context lines in `git grep -C 3`) is never misclassified
        # as git config override `-c`, and allow exact `-c` for subcommands that legitimately define it
        # (`grep -c` count, `switch -c` create branch, `ls-files -c` cached).
        seen_sep_global = False
        for tok in rest:
            if not seen_sep_global and tok == "--":
                seen_sep_global = True
                continue
            if seen_sep_global:
                continue
            low = tok.lower()
            if tok.startswith("-c=") or (tok.startswith("-c") and len(tok) > 2):
                raise CommandPolicyError(f"git config override flag is forbidden: {tok!r}")
            if tok == "-c" and sub not in ("grep", "switch", "ls-files"):
                raise CommandPolicyError(f"git config override flag is forbidden: {tok!r}")
            for pref in _GIT_FORBIDDEN_GLOBAL_PREFIXES:
                if pref == "-c":
                    continue
                if low == pref or low.startswith(pref + "="):
                    raise CommandPolicyError(f"git global flag is forbidden: {tok!r}")
            if low.startswith("--config="):
                raise CommandPolicyError(f"git config override flag is forbidden: {tok!r}")

        if sub == "grep":
            # B5 & N5 explicit guards before structured check for clearest error message
            seen_sep = False
            for tok in rest:
                if not seen_sep and tok == "--":
                    seen_sep = True
                    continue
                if not seen_sep:
                    low = tok.lower()
                    if tok.startswith("-O") or low == "--open-files-in-pager" or low.startswith("--open-files-in-pager="):
                        raise CommandPolicyError(
                            f"git grep pager execution flag is forbidden: {tok!r}"
                        )
                    if low == "--untracked":
                        raise CommandPolicyError(
                            "git grep --untracked is forbidden (sensitive file and junction bypass)"
                        )
                    if tok == "-h":
                        raise CommandPolicyError(
                            "git grep -h (no-filename) is forbidden (sensitive output filter requires filenames)"
                        )
            self._validate_structured_args(
                rest,
                _GIT_SUBCOMMAND_OPTS["grep"],
                cmd_label="git grep",
                allow_positional_paths=False,
                rel_cwd=rel_cwd,
            )
            # N3/N5: Identify pattern vs pathspec positionals and validate EVERY pathspec through PathJail.
            sep_idx = rest.index("--") if "--" in rest else -1
            before_sep = rest[:sep_idx] if sep_idx >= 0 else rest
            after_sep = rest[sep_idx + 1 :] if sep_idx >= 0 else []

            has_explicit_pattern = False
            pre_sep_positionals: list[tuple[int, str]] = []
            idx = 0
            grep_specs = _GIT_SUBCOMMAND_OPTS["grep"]
            while idx < len(before_sep):
                tok = before_sep[idx]
                if tok.startswith("-") and tok != "-":
                    if "=" in tok:
                        flag_p = tok.split("=", 1)[0]
                        if flag_p == "-e":
                            has_explicit_pattern = True
                        idx += 1
                        continue
                    spec = grep_specs.get(tok)
                    if spec is not None:
                        if tok == "-e":
                            has_explicit_pattern = True
                        idx += 1 if spec.kind == "bool" else 2
                        continue
                    if len(tok) > 2 and tok[0] == "-" and tok[1] != "-":
                        if tok[:2] == "-e":
                            has_explicit_pattern = True
                        idx += 1
                        continue
                pre_sep_positionals.append((idx, tok))
                idx += 1

            # Validate ALL pathspec positionals (including bare junction names) with force_path=True
            for p_tok in after_sep:
                self._validate_path_arg(p_tok, allow_root=True, force_path=True, rel_cwd=rel_cwd)
            extra_pre = pre_sep_positionals if has_explicit_pattern else pre_sep_positionals[1:]
            for _pos_i, p_tok in extra_pre:
                self._validate_path_arg(p_tok, allow_root=True, force_path=True, rel_cwd=rel_cwd)

            # Always force `-H` (with filename) and append sensitive pathspec exclusions (N5).
            excludes = _build_git_grep_sensitive_exclude_args()
            if sep_idx >= 0:
                new_after = list(after_sep) if after_sep else ["."]
                return ["grep", "-H", *before_sep, "--", *new_after, *excludes]
            if not extra_pre:
                return ["grep", "-H", *rest, "--", ".", *excludes]
            first_extra_idx = extra_pre[0][0]
            all_extra_exist = all((cwd / p_tok).exists() or os.path.lexists(cwd / p_tok) for _, p_tok in extra_pre)
            if all_extra_exist:
                return [
                    "grep",
                    "-H",
                    *rest[:first_extra_idx],
                    "--",
                    *rest[first_extra_idx:],
                    *excludes,
                ]
            return ["grep", "-H", *rest, "--", ".", *excludes]

        if sub == "stash":
            if not rest or rest[0] not in ("list", "show", "push"):
                raise CommandPolicyError("git stash only allows 'list', 'show', or 'push'")
            stash_sub = rest[0]
            if stash_sub == "push":
                # S9: `git stash push` mutates the working tree; enforce protected/detached branch guard!
                self._check_not_protected_or_detached(cwd, "git stash push")
            self._validate_structured_args(
                rest[1:],
                _GIT_SUBCOMMAND_OPTS[f"stash_{stash_sub}"],
                cmd_label=f"git stash {stash_sub}",
                rel_cwd=rel_cwd,
            )
            return list(args)

        if sub == "commit":
            self._validate_structured_args(
                rest, _GIT_SUBCOMMAND_OPTS["commit"], cmd_label="git commit", rel_cwd=rel_cwd
            )
            # S9: Protected branch + detached HEAD guard
            self._check_not_protected_or_detached(cwd, "git commit")
            return list(args)

        if sub == "tag":
            positionals = self._validate_structured_args(
                rest,
                _GIT_SUBCOMMAND_OPTS["tag"],
                cmd_label="git tag",
                allow_positional_paths=False,
                rel_cwd=rel_cwd,
            )
            # `git tag` is read-only listing only: require `-l`/`--list` if any pattern is given
            if positionals and not any(t in ("-l", "--list") for t in rest):
                raise CommandPolicyError("git tag only allows read-only listing (-l/--list)")
            return list(args)

        if sub == "branch":
            positionals = self._validate_structured_args(
                rest,
                _GIT_SUBCOMMAND_OPTS["branch"],
                cmd_label="git branch",
                allow_positional_paths=False,
                rel_cwd=rel_cwd,
            )
            if positionals and "--list" not in rest:
                raise CommandPolicyError("git branch only allows read-only listing; branch creation is blocked")
            return list(args)

        if sub in ("checkout", "switch"):
            positionals = self._validate_structured_args(
                rest, _GIT_SUBCOMMAND_OPTS[sub], cmd_label=f"git {sub}", rel_cwd=rel_cwd
            )
            if sub == "switch" and positionals and self._is_protected_branch(positionals[0]):
                raise CommandPolicyError(
                    f"switching to protected branch {positionals[0]!r} via agent runner is blocked"
                )
            return list(args)

        if sub == "blame":
            self._validate_structured_args(
                rest, _GIT_SUBCOMMAND_OPTS["blame"], cmd_label="git blame", rel_cwd=rel_cwd
            )
            for idx, tok in enumerate(rest):
                if tok == "-L" and idx + 1 < len(rest):
                    if not _SAFE_BLAME_RANGE_RE.match(rest[idx + 1]):
                        raise CommandPolicyError(f"git blame -L expects numeric line range; got {rest[idx + 1]!r}")
                elif tok.startswith("-L") and len(tok) > 2:
                    if not _SAFE_BLAME_RANGE_RE.match(tok[2:]):
                        raise CommandPolicyError(f"git blame -L expects numeric line range; got {tok[2:]!r}")
            return list(args)

        opts = _GIT_SUBCOMMAND_OPTS.get(sub, {})
        self._validate_structured_args(
            rest,
            opts,
            cmd_label=f"git {sub}",
            allow_git_count_shorthand=(sub == "log"),
            rel_cwd=rel_cwd,
        )
        # N5-R1/R2/R3: Inject sensitive pathspec exclusions on `git diff`, `git log`, and `git show`
        # so tracked `.env`, `secrets.json`, private keys, etc. are excluded at git invocation time
        # (in addition to output-layer `_filter_sensitive_git_diff_output` defense-in-depth).
        if sub in ("diff", "log", "show"):
            excludes = _build_git_grep_sensitive_exclude_args()
            if "--" in rest:
                sep_i = rest.index("--")
                before = rest[:sep_i]
                after = rest[sep_i + 1 :]
                new_after = list(after) if after else ["."]
                return [sub, *before, "--", *new_after, *excludes]
            # Locate positional args (skip flags and their option values) so existing file paths
            # passed without `--` (e.g. `git diff a.txt`) stay after `--` instead of causing git ambiguity.
            pos_indices: list[int] = []
            idx = 0
            while idx < len(rest):
                tok = rest[idx]
                if tok.startswith("-") and tok != "-":
                    if sub == "log" and _SAFE_GIT_COUNT_RE.match(tok):
                        idx += 1
                        continue
                    if "=" in tok:
                        idx += 1
                        continue
                    spec = opts.get(tok)
                    if spec is not None:
                        idx += 1 if spec.kind == "bool" else 2
                        continue
                    if len(tok) > 2 and tok[0] == "-" and tok[1] != "-":
                        idx += 1
                        continue
                pos_indices.append(idx)
                idx += 1
            first_path_idx: Optional[int] = None
            for p_idx in pos_indices:
                p_tok = rest[p_idx]
                if (cwd / p_tok).exists() or os.path.lexists(cwd / p_tok):
                    first_path_idx = p_idx
                    break
            if first_path_idx is not None:
                return [sub, *rest[:first_path_idx], "--", *rest[first_path_idx:], *excludes]
            return [sub, *rest, "--", ".", *excludes]
        return list(args)

    def _validate_pytest(self, args: list[str], *, rel_cwd: str = ".") -> None:
        self._require_allow_exec("pytest")
        self._validate_structured_args(args, _PYTEST_OPT_SPECS, cmd_label="pytest", rel_cwd=rel_cwd)

    def _validate_python(self, args: list[str], *, rel_cwd: str = ".") -> list[str]:
        if len(args) < 2 or args[0] != "-m":
            raise CommandPolicyError(
                "python runner only permits '-m <allowlisted_module> ...'; raw scripts and '-c' are forbidden"
            )
        module = args[1]
        if module not in _PYTHON_ALLOWED_MODULES:
            raise CommandPolicyError(
                f"python module {module!r} is not in allowlist ({sorted(_PYTHON_ALLOWED_MODULES)})"
            )
        rest = args[2:]
        if module == "pytest":
            self._validate_pytest(rest, rel_cwd=rel_cwd)
            return list(args)
        elif module == "unittest":
            self._require_allow_exec("python -m unittest")
            # Optional leading `discover` subcommand
            u_args = rest[1:] if (rest and rest[0] == "discover") else rest
            self._validate_structured_args(
                u_args, _UNITTEST_OPT_SPECS, cmd_label="python -m unittest", rel_cwd=rel_cwd
            )
            return list(args)
        elif module == "py_compile":
            self._validate_structured_args(
                rest, _PY_COMPILE_OPT_SPECS, cmd_label="python -m py_compile", rel_cwd=rel_cwd
            )
            # B3/N4 defense-in-depth: `-P` prevents cwd from shadowing stdlib modules on sys.path.
            return ["-P", *args]
        elif module == "compileall":
            self._validate_structured_args(
                rest, _COMPILEALL_OPT_SPECS, cmd_label="python -m compileall", rel_cwd=rel_cwd
            )
            return ["-P", *args]
        elif module == "ruff":
            self._validate_ruff(rest, rel_cwd=rel_cwd)
            return ["-P", *args]
        elif module == "mypy":
            # B3/N4: mypy can import workspace plugins configured in mypy.ini/pyproject.toml/setup.cfg.
            self._validate_mypy(rest, rel_cwd=rel_cwd, label="python -m mypy")
            return list(args)
        elif module == "flake8":
            # B3/N4: flake8 can import workspace plugins via [flake8:local-plugins] in .flake8/setup.cfg/tox.ini.
            self._require_allow_exec("python -m flake8")
            self._validate_structured_args(
                rest, _FLAKE8_OPT_SPECS, cmd_label="python -m flake8", rel_cwd=rel_cwd
            )
            return list(args)
        return list(args)

    def _validate_npm(self, prog: str, args: list[str], *, rel_cwd: str = ".") -> None:
        if not args:
            raise CommandPolicyError(f"{prog} requires an allowlisted subcommand")
        sub = args[0]
        if sub not in _NPM_READ_SUBCOMMANDS and sub not in _NPM_EXEC_SUBCOMMANDS:
            raise CommandPolicyError(f"{prog} subcommand {sub!r} is not in allowlist")
        if sub in _NPM_EXEC_SUBCOMMANDS:
            self._require_allow_exec(f"{prog} {sub}")
        rest = args[1:]
        if sub == "run":
            if not rest or rest[0] not in _NPM_ALLOWED_SCRIPTS:
                raise CommandPolicyError(
                    f"{prog} run only permits allowlisted scripts ({sorted(_NPM_ALLOWED_SCRIPTS)})"
                )
            rest = rest[1:]
        self._validate_structured_args(rest, _NPM_OPT_SPECS, cmd_label=f"{prog} {sub}", rel_cwd=rel_cwd)

    def _validate_go(self, args: list[str], *, rel_cwd: str = ".") -> None:
        if not args or args[0] not in _GO_ALLOWED_SUBCOMMANDS:
            raise CommandPolicyError(f"go subcommand must be in {sorted(_GO_ALLOWED_SUBCOMMANDS)}")
        sub = args[0]
        if sub in _GO_EXEC_SUBCOMMANDS:
            self._require_allow_exec(f"go {sub}")
        self._validate_structured_args(args[1:], _GO_OPT_SPECS, cmd_label=f"go {sub}", rel_cwd=rel_cwd)

    def _validate_cargo(self, args: list[str], *, rel_cwd: str = ".") -> None:
        if not args or args[0] not in _CARGO_ALLOWED_SUBCOMMANDS:
            raise CommandPolicyError(f"cargo subcommand must be in {sorted(_CARGO_ALLOWED_SUBCOMMANDS)}")
        sub = args[0]
        if sub in _CARGO_EXEC_SUBCOMMANDS:
            self._require_allow_exec(f"cargo {sub}")
        rest = args[1:]
        if sub == "fmt" and "--check" not in rest:
            raise CommandPolicyError("cargo fmt requires '--check'")
        self._validate_structured_args(rest, _CARGO_OPT_SPECS, cmd_label=f"cargo {sub}", rel_cwd=rel_cwd)

    def _validate_rg(self, args: list[str], *, rel_cwd: str = ".") -> list[str]:
        # B4/N1 explicit guards for symlink-following, hidden-file, no-filename, and exec flags
        seen_sep = False
        for tok in args:
            if not seen_sep and tok == "--":
                seen_sep = True
                continue
            if not seen_sep:
                if tok in ("-L", "--follow"):
                    raise CommandPolicyError(f"rg symlink-following flag {tok!r} is forbidden (PathJail bypass)")
                if tok in ("--hidden", "-."):
                    raise CommandPolicyError(
                        f"rg hidden-file flag {tok!r} is forbidden (sensitive file blacklist bypass)"
                    )
                if tok in ("-I", "--no-filename"):
                    raise CommandPolicyError(
                        f"rg no-filename flag {tok!r} is forbidden (sensitive output filter requires filenames)"
                    )
                if (
                    tok in ("--pre", "--pre-glob", "--hostname-bin", "--no-ignore", "--unrestricted", "-u", "-uu", "-uuu")
                    or tok.startswith("--pre=")
                    or tok.startswith("--pre-glob=")
                    or tok.startswith("--hostname-bin=")
                ):
                    raise CommandPolicyError(f"rg unsafe flag {tok!r} is forbidden")

        positionals = self._validate_structured_args(
            args,
            _RG_OPT_SPECS,
            cmd_label="rg",
            allow_positional_paths=False,
            rel_cwd=rel_cwd,
        )

        # B4/N3: Inspect flags before `--` to separate pattern vs path positionals,
        # then validate EVERY path positional (including bare junction names!) through PathJail.
        sep_idx = args.index("--") if "--" in args else -1
        before_sep = args[:sep_idx] if sep_idx >= 0 else args
        after_sep = args[sep_idx + 1 :] if sep_idx >= 0 else []

        has_files_flag = False
        has_json_flag = False
        has_explicit_pattern = False
        idx = 0
        while idx < len(before_sep):
            tok = before_sep[idx]
            if tok.startswith("-") and tok != "-":
                if "=" in tok:
                    flag_p = tok.split("=", 1)[0]
                    if flag_p in ("-e", "--regexp"):
                        has_explicit_pattern = True
                    idx += 1
                    continue
                spec = _RG_OPT_SPECS.get(tok)
                if spec is not None:
                    if tok == "--files":
                        has_files_flag = True
                    elif tok == "--json":
                        has_json_flag = True
                    elif tok in ("-e", "--regexp"):
                        has_explicit_pattern = True
                    idx += 1 if spec.kind == "bool" else 2
                    continue
                if len(tok) > 2 and tok[0] == "-" and tok[1] != "-":
                    if tok[:2] == "-e":
                        has_explicit_pattern = True
                    idx += 1
                    continue
            idx += 1

        path_positionals = positionals if (has_files_flag or has_explicit_pattern) else positionals[1:]
        for p_tok in path_positionals:
            self._validate_path_arg(p_tok, allow_root=True, force_path=True, rel_cwd=rel_cwd)

        # N1: Always enforce filename output (unless --files/--json) and append case-insensitive
        # sensitive exclusion globs AFTER all user flags (so last-match-wins blocks `-g .env` etc.).
        prefix_args: list[str] = [] if (has_files_flag or has_json_flag) else ["-H"]
        exclude_args = _build_rg_sensitive_exclude_args()
        if sep_idx >= 0:
            return [*prefix_args, *before_sep, *exclude_args, "--", *after_sep]
        return [*prefix_args, *before_sep, *exclude_args]

    def _validate_ruff(self, args: list[str], *, rel_cwd: str = ".") -> None:
        if not args or args[0] not in ("check", "format"):
            raise CommandPolicyError("ruff only permits 'check' or 'format --check'")
        sub = args[0]
        rest = args[1:]
        if sub == "format" and "--check" not in rest:
            raise CommandPolicyError("ruff format requires '--check' (use fs_write for edits)")
        self._validate_structured_args(rest, _RUFF_OPT_SPECS, cmd_label=f"ruff {sub}", rel_cwd=rel_cwd)

    def _validate_mypy(self, args: list[str], *, rel_cwd: str = ".", label: str = "mypy") -> None:
        # B3/N4: mypy loads workspace plugins from mypy.ini/setup.cfg/pyproject.toml and executes them.
        self._require_allow_exec(label)
        self._validate_structured_args(args, _MYPY_OPT_SPECS, cmd_label=label, rel_cwd=rel_cwd)

    def validate(self, program: str, args: Optional[list[str]] = None, cwd: str = ".") -> ValidatedCommand:
        if not isinstance(program, str) or not program.strip():
            raise CommandPolicyError("program must be a non-empty string")
        prog_clean = program.strip()
        if "/" in prog_clean or "\\" in prog_clean or ":" in prog_clean:
            raise CommandPolicyError(
                f"program must be a bare allowlisted command name without path separators: {program!r}"
            )
        prog_key = prog_clean.lower()
        if prog_key.endswith(".exe"):
            prog_key = prog_key[:-4]
        if prog_key not in self.ALLOWED_PROGRAMS:
            raise CommandPolicyError(
                f"program {program!r} is not in allowlist ({sorted(self.ALLOWED_PROGRAMS)})"
            )

        arg_list: list[str] = []
        if args is not None:
            if not isinstance(args, list):
                raise CommandPolicyError("args must be a list of strings")
            if len(args) > MAX_ARGS_COUNT:
                raise CommandPolicyError(f"args count exceeds limit ({MAX_ARGS_COUNT})")
            for item in args:
                if not isinstance(item, str):
                    raise CommandPolicyError(f"every arg must be a string; got {type(item).__name__}")
                if "\x00" in item:
                    raise CommandPolicyError("command arguments must not contain NUL bytes")
                if len(item) > MAX_ARG_LENGTH:
                    raise CommandPolicyError(f"command argument exceeds {MAX_ARG_LENGTH} characters")
                arg_list.append(item)

        try:
            resolved_cwd, rel_cwd = self._jail.resolve(cwd, allow_root=True, must_exist=True)
        except (PathJailError, FileNotFoundError) as exc:
            raise CommandPolicyError(f"cwd_denied: {exc}") from exc
        if not resolved_cwd.is_dir():
            raise CommandPolicyError(f"cwd is not a directory: {rel_cwd!r}")

        effective_args: list[str] = list(arg_list)
        requires_exec_isolation = False
        if prog_key == "git":
            effective_args = self._validate_git(arg_list, resolved_cwd, rel_cwd=rel_cwd)
        elif prog_key == "pytest":
            self._validate_pytest(arg_list, rel_cwd=rel_cwd)
            requires_exec_isolation = True
        elif prog_key == "python":
            effective_args = self._validate_python(arg_list, rel_cwd=rel_cwd)
            if len(arg_list) >= 2 and arg_list[0] == "-m" and arg_list[1] in _PYTHON_EXEC_MODULES:
                requires_exec_isolation = True
        elif prog_key in ("npm", "pnpm"):
            self._validate_npm(prog_key, arg_list, rel_cwd=rel_cwd)
            if arg_list and arg_list[0] in _NPM_EXEC_SUBCOMMANDS:
                requires_exec_isolation = True
        elif prog_key == "go":
            self._validate_go(arg_list, rel_cwd=rel_cwd)
            if arg_list and arg_list[0] in _GO_EXEC_SUBCOMMANDS:
                requires_exec_isolation = True
        elif prog_key == "cargo":
            self._validate_cargo(arg_list, rel_cwd=rel_cwd)
            if arg_list and arg_list[0] in _CARGO_EXEC_SUBCOMMANDS:
                requires_exec_isolation = True
        elif prog_key == "rg":
            effective_args = self._validate_rg(arg_list, rel_cwd=rel_cwd)
        elif prog_key == "ruff":
            self._validate_ruff(arg_list, rel_cwd=rel_cwd)
        elif prog_key == "mypy":
            self._validate_mypy(arg_list, rel_cwd=rel_cwd)
            requires_exec_isolation = True

        if prog_key == "python":
            executable = self._python_executable
            argv = (executable, *effective_args)
        elif prog_key == "pytest":
            executable = self._python_executable
            argv = (executable, "-m", "pytest", *effective_args)
        else:
            found = shutil.which(prog_key) if self._resolve_executables else prog_key
            if not found:
                raise CommandPolicyError(f"allowlisted program {prog_key!r} is not installed on PATH")
            executable = found
            argv = (executable, *effective_args)

        return ValidatedCommand(
            program=prog_key,
            executable=executable,
            argv=argv,
            cwd=resolved_cwd,
            rel_cwd=rel_cwd,
            requires_exec_isolation=requires_exec_isolation,
        )


def _read_stream_bounded(
    stream: Any,
    *,
    store_limit: int,
    drain_limit: int,
    result_box: dict[str, Any],
    on_drain_exceeded: Optional[Callable[[], None]] = None,
) -> None:
    """S11: Read a subprocess pipe with hard RAM & total-drain caps (never OOMs)."""
    buf = bytearray()
    total = 0
    truncated = False
    drain_exceeded = False
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            total += len(chunk)
            if len(buf) < store_limit:
                take = min(len(chunk), store_limit - len(buf))
                buf.extend(chunk[:take])
                if take < len(chunk):
                    truncated = True
            else:
                truncated = True
            if total > drain_limit:
                drain_exceeded = True
                if on_drain_exceeded is not None:
                    on_drain_exceeded()
                break
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    result_box["data"] = bytes(buf)
    result_box["truncated"] = truncated
    result_box["drain_exceeded"] = drain_exceeded
    result_box["total_bytes"] = total


def _redact_then_truncate(
    raw: bytes,
    *,
    max_bytes: int,
    already_truncated: bool,
    redactor: Optional[SecretRedactor],
) -> tuple[str, bool]:
    """O3: Redact decoded text (including overlap bytes) BEFORE applying final MAX_SYNC_OUTPUT_BYTES cut."""
    decoded = raw.decode("utf-8", errors="replace")
    redacted = redact_tool_output(decoded, redactor=redactor)
    encoded = redacted.encode("utf-8")
    if len(encoded) > max_bytes:
        return encoded[:max_bytes].decode("utf-8", errors="ignore"), True
    return redacted, already_truncated


def run_whitelisted_command(
    policy: CommandPolicy,
    *,
    program: str,
    args: Optional[list[str]] = None,
    cwd: str = ".",
    timeout_s: int = DEFAULT_SYNC_TIMEOUT_S,
    redactor: Optional[SecretRedactor] = None,
    audit: Optional[AuditLogger] = None,
    exec_untrusted_user: Optional[str] = None,
    exec_untrusted_password: Optional[str] = None,
    exec_untrusted_domain: str = ".",
    force_isolation_tier: Optional[str] = None,
) -> dict[str, Any]:
    """Synchronously execute an allowlisted command with shell=False, clean env, B3 exec isolation, Job Object, bounded pipes, and redaction."""
    try:
        validated = policy.validate(program, args=args, cwd=cwd)
    except CommandPolicyError as exc:
        raise ToolError(f"command_policy_denied: {exc}") from exc

    eff_timeout = max(1, min(_parse_int_arg(timeout_s, "timeout_s"), MAX_SYNC_TIMEOUT_S))
    env = build_sanitized_env()
    t0 = time.monotonic()

    isolation_info: Optional[ExecIsolationInfo] = None
    if validated.requires_exec_isolation:
        try:
            proc, job, isolation_info = spawn_isolated_exec_process(
                program=validated.program,
                argv=list(validated.argv),
                cwd=validated.cwd,
                env=env,
                merge_stderr=False,
                cpu_time_limit_s=eff_timeout,
                job_factory=_WinJobObject.create,
                posix_preexec_fn=_posix_set_pdeathsig if os.name != "nt" else None,
                audit=audit,
                untrusted_user=exec_untrusted_user,
                untrusted_password=exec_untrusted_password,
                untrusted_domain=exec_untrusted_domain,
                force_tier=force_isolation_tier,
                workspace_root=policy.jail.root,
            )
        except ExecIsolationUnavailableError as exc:
            raise ToolError(f"b3_exec_isolation_unavailable: {exc}") from exc
    else:
        popen_kwargs: dict[str, Any] = {
            "cwd": str(validated.cwd),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["preexec_fn"] = _posix_set_pdeathsig

        job = _WinJobObject.create()
        proc = subprocess.Popen(list(validated.argv), **popen_kwargs)
        if job is not None and not job.assign(proc):
            job.close()
            job = None

    store_limit = MAX_SYNC_OUTPUT_BYTES + _REDACT_OVERLAP_BYTES
    out_box: dict[str, Any] = {"data": b"", "truncated": False, "drain_exceeded": False}
    err_box: dict[str, Any] = {"data": b"", "truncated": False, "drain_exceeded": False}
    killed_for_flood = threading.Event()

    def _kill_flood() -> None:
        if not killed_for_flood.is_set():
            killed_for_flood.set()
            _terminate_process_tree(proc, job=job)

    t_out = threading.Thread(
        target=_read_stream_bounded,
        args=(proc.stdout,),
        kwargs={
            "store_limit": store_limit,
            "drain_limit": MAX_SYNC_DRAIN_BYTES,
            "result_box": out_box,
            "on_drain_exceeded": _kill_flood,
        },
        daemon=True,
    )
    t_err = threading.Thread(
        target=_read_stream_bounded,
        args=(proc.stderr,),
        kwargs={
            "store_limit": store_limit,
            "drain_limit": MAX_SYNC_DRAIN_BYTES,
            "result_box": err_box,
            "on_drain_exceeded": _kill_flood,
        },
        daemon=True,
    )
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=eff_timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_process_tree(proc, job=job)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    finally:
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        if job is not None:
            job.close()

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    raw_stdout_bytes: bytes = out_box["data"]
    user_args = list(args or ())
    # N1/N3/N5/N9: Output-layer sensitive-file & jail-escape filter for rg and git grep BEFORE truncation.
    is_search_cmd = (validated.program == "rg") or (
        validated.program == "git" and bool(user_args) and user_args[0] == "grep"
    )
    if is_search_cmd and raw_stdout_bytes:
        is_json = validated.program == "rg" and "--json" in user_args
        has_heading = "--heading" in user_args
        decoded_out = raw_stdout_bytes.decode("utf-8", errors="replace")
        filtered_out, _blocked_lines = _filter_sensitive_search_output(
            decoded_out,
            jail=policy.jail,
            rel_cwd=validated.rel_cwd,
            is_json=is_json,
            has_heading=has_heading,
        )
        raw_stdout_bytes = filtered_out.encode("utf-8")

    # N5: Output-layer sensitive-path filter for `git diff`, `git log`, `git show`, and `git stash show`.
    is_git_diff_like = validated.program == "git" and bool(user_args) and (
        user_args[0] in ("diff", "log", "show")
        or (user_args[0] == "stash" and len(user_args) >= 2 and user_args[1] == "show")
    )
    if is_git_diff_like and raw_stdout_bytes:
        is_name_only = "--name-only" in user_args
        decoded_out = raw_stdout_bytes.decode("utf-8", errors="replace")
        filtered_out, _blocked_lines = _filter_sensitive_git_diff_output(
            decoded_out,
            jail=policy.jail,
            rel_cwd=validated.rel_cwd,
            is_name_only=is_name_only,
        )
        raw_stdout_bytes = filtered_out.encode("utf-8")

    stdout_text, out_truncated = _redact_then_truncate(
        raw_stdout_bytes,
        max_bytes=MAX_SYNC_OUTPUT_BYTES,
        already_truncated=bool(out_box["truncated"]),
        redactor=redactor,
    )
    stderr_text, err_truncated = _redact_then_truncate(
        err_box["data"],
        max_bytes=MAX_SYNC_OUTPUT_BYTES,
        already_truncated=bool(err_box["truncated"]),
        redactor=redactor,
    )

    result: dict[str, Any] = {
        "ok": (not timed_out) and (not killed_for_flood.is_set()) and (proc.returncode == 0),
        "program": validated.program,
        "cwd": validated.rel_cwd,
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "output_flood_killed": killed_for_flood.is_set(),
        "duration_ms": elapsed_ms,
        "stdout_truncated": out_truncated,
        "stderr_truncated": err_truncated,
        "stdout": stdout_text,
        "stderr": stderr_text,
    }
    if isolation_info is not None:
        result["exec_isolation"] = isolation_info.to_dict()
    return result


@dataclass
class _ManagedProcess:
    process_id: str
    program: str
    argv_summary: str
    rel_cwd: str
    proc: Any
    started_at: str
    started_mono: float
    ttl_s: float
    image_path: Optional[str] = None
    create_time: Optional[int] = None
    job: Optional[_WinJobObject] = None
    isolation: Optional[ExecIsolationInfo] = None
    status: str = "running"
    exit_code: Optional[int] = None
    finished_at: Optional[str] = None
    kill_reason: Optional[str] = None
    abnormal_exit: bool = False
    orphan_active_count: int = 0
    orphan_cleaned: bool = False
    exited_audited: bool = False
    output_buf: bytearray = field(default_factory=bytearray)
    total_output_bytes: int = 0
    dropped_prefix_bytes: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


class ProcessManager:
    """Managed long-running background process controller with active TTL reaper, periodic orphan scan, B3 isolation, Job Objects, bounded buffers, emergency stop, and audit."""

    def __init__(
        self,
        policy: CommandPolicy,
        audit: AuditLogger,
        *,
        redactor: Optional[SecretRedactor] = None,
        max_processes: int = 4,
        default_ttl_s: int = 600,
        mono_clock: Callable[[], float] = time.monotonic,
        reaper_interval_s: float = DEFAULT_REAPER_INTERVAL_S,
        orphan_scan_interval_s: float = DEFAULT_ORPHAN_SCAN_INTERVAL_S,
        pid_state_path: Optional[Path] = None,
        enforce_acl: bool = True,
        exec_untrusted_user: Optional[str] = None,
        exec_untrusted_password: Optional[str] = None,
        exec_untrusted_domain: str = ".",
        force_isolation_tier: Optional[str] = None,
    ) -> None:
        self._policy = policy
        self._audit = audit
        self._redactor = redactor
        self._max_processes = max(1, int(max_processes))
        self._default_ttl_s = max(1, min(int(default_ttl_s), MAX_PROCESS_TTL_CAP_S))
        self._mono = mono_clock
        self._reaper_interval_s = max(0.0, float(reaper_interval_s))
        self._orphan_scan_interval_s = max(0.0, float(orphan_scan_interval_s))
        self._last_orphan_scan_mono = self._mono()
        self._pid_state_path = Path(pid_state_path) if pid_state_path is not None else None
        self._enforce_acl = enforce_acl
        self._exec_untrusted_user = exec_untrusted_user
        self._exec_untrusted_password = exec_untrusted_password
        self._exec_untrusted_domain = exec_untrusted_domain
        self._force_isolation_tier = force_isolation_tier
        self._lock = threading.Lock()
        self._procs: dict[str, _ManagedProcess] = {}
        self._stop_reaper = threading.Event()
        self._reaper_thread: Optional[threading.Thread] = None

        # S2: Startup orphan reconciliation if a PID state file exists from a prior hard crash.
        if self._pid_state_path is not None:
            self._pid_state_path.parent.mkdir(parents=True, exist_ok=True)
            _reconcile_orphan_pids(self._pid_state_path, self._audit)

        # S1 + S2: Start background daemon reaper + periodic orphan scanner thread.
        if self._reaper_interval_s > 0 or self._orphan_scan_interval_s > 0:
            self._reaper_thread = threading.Thread(
                target=self._reaper_loop,
                name="gw-proc-reaper",
                daemon=True,
            )
            self._reaper_thread.start()

    def _persist_active_pids_locked(self) -> None:
        if self._pid_state_path is None:
            return
        active = [
            {
                "process_id": mp.process_id,
                "pid": mp.proc.pid,
                "program": mp.program,
                "started_at": mp.started_at,
                "image_path": mp.image_path,
                "create_time": mp.create_time,
            }
            for mp in self._procs.values()
            if mp.status == "running"
        ]
        try:
            self._pid_state_path.write_text(
                json.dumps(active, ensure_ascii=False), encoding="utf-8"
            )
            if self._enforce_acl:
                apply_owner_only_acl(self._pid_state_path, is_dir=False)
        except Exception:
            pass

    def _record_exit_under_mp_lock(self, mp: _ManagedProcess, rc: int) -> None:
        """Finalize a running managed process that has exited (must hold `mp.lock`).

        S2-F1: Distinguish genuine surviving orphan descendants (active processes still inside
        the Job Object after the root child exited, or POSIX signal termination `rc < 0`) from
        normal non-zero exits (e.g. failed `pytest`/`unittest` with `rc=1` and zero surviving
        descendants). Normal non-zero exits only emit `process.exited(ok=False)` and NEVER emit
        `s2.orphan_cleaned`.
        """
        mp.status = "exited"
        mp.exit_code = rc
        mp.finished_at = utc_now_iso()
        if mp.job is not None:
            surviving = mp.job.active_process_count()
            if surviving > 0:
                mp.abnormal_exit = True
                mp.orphan_active_count = surviving
                mp.job.terminate(1)
            else:
                mp.abnormal_exit = False
                mp.job.close()
        elif os.name != "nt" and rc < 0:
            # POSIX signal kill (e.g. SIGKILL = -9)
            mp.abnormal_exit = True
            mp.orphan_active_count = 0
        else:
            mp.abnormal_exit = False
        if not mp.exited_audited:
            mp.exited_audited = True
            self._audit.log(
                "process.exited",
                ok=(rc == 0),
                actor="system",
                detail={
                    "process_id": mp.process_id,
                    "program": mp.program,
                    "exit_code": rc,
                },
            )

    def _scan_orphans_locked(self) -> int:
        """S2: Periodic orphan scan — clean up externally killed managed trees and stale persisted PIDs."""
        cleaned = 0
        any_changed = False
        for mp in list(self._procs.values()):
            with mp.lock:
                if mp.status == "running":
                    rc = mp.proc.poll()
                    if rc is not None:
                        self._record_exit_under_mp_lock(mp, rc)
                        any_changed = True
                if mp.abnormal_exit and not mp.orphan_cleaned:
                    if mp.job is not None:
                        mp.job.terminate(1)
                    mp.orphan_cleaned = True
                    cleaned += 1
                    any_changed = True
                    self._audit.log(
                        "s2.orphan_cleaned",
                        ok=True,
                        actor="system",
                        detail={
                            "pid": mp.proc.pid,
                            "process_id": mp.process_id,
                            "program": mp.program,
                            "image_path": mp.image_path,
                            "create_time": mp.create_time,
                            "exit_code": mp.exit_code,
                            "active_orphans_terminated": mp.orphan_active_count,
                            "reason": "external_kill_orphan_tree_cleaned",
                        },
                    )
        if self._pid_state_path is not None and self._pid_state_path.exists():
            active_pids = frozenset(
                mp.proc.pid for mp in self._procs.values() if mp.status == "running"
            )
            cleaned += _reconcile_orphan_pids(
                self._pid_state_path,
                self._audit,
                active_pids=active_pids,
            )
        if any_changed:
            self._persist_active_pids_locked()
        self._last_orphan_scan_mono = self._mono()
        return cleaned

    def scan_orphans(self) -> int:
        """Run an immediate orphan PID scan (S2)."""
        with self._lock:
            return self._scan_orphans_locked()

    def _reaper_loop(self) -> None:
        positive_intervals = [
            iv for iv in (self._reaper_interval_s, self._orphan_scan_interval_s) if iv > 0
        ]
        tick_s = min(positive_intervals) if positive_intervals else DEFAULT_REAPER_INTERVAL_S
        while not self._stop_reaper.wait(tick_s):
            try:
                with self._lock:
                    if self._reaper_interval_s > 0:
                        self._reap_expired_locked()
                    if (
                        self._orphan_scan_interval_s > 0
                        and (self._mono() - self._last_orphan_scan_mono) >= self._orphan_scan_interval_s
                    ):
                        self._scan_orphans_locked()
            except Exception:
                pass

    def close(self) -> None:
        """Stop the background TTL reaper, terminate all running managed processes, and clean up Job handles."""
        self._stop_reaper.set()
        self.kill_all(reason="gateway_shutdown", actor="system")
        if self._reaper_thread is not None and self._reaper_thread.is_alive():
            self._reaper_thread.join(timeout=1.5)
        with self._lock:
            for mp in self._procs.values():
                if mp.job is not None:
                    mp.job.close()
            self._persist_active_pids_locked()

    def _append_output(self, mp: _ManagedProcess, chunk: bytes) -> None:
        if not chunk:
            return
        with mp.lock:
            mp.output_buf.extend(chunk)
            mp.total_output_bytes += len(chunk)
            if len(mp.output_buf) > MAX_PROCESS_BUFFER_BYTES:
                overflow = len(mp.output_buf) - MAX_PROCESS_BUFFER_BYTES
                del mp.output_buf[:overflow]
                mp.dropped_prefix_bytes += overflow

    def _reader_loop(self, mp: _ManagedProcess) -> None:
        stream = mp.proc.stdout
        if stream is not None:
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    self._append_output(mp, chunk)
            except Exception:
                pass
        rc = mp.proc.wait()
        changed = False
        with mp.lock:
            if mp.status == "running":
                self._record_exit_under_mp_lock(mp, rc)
                changed = True
        if changed:
            with self._lock:
                self._persist_active_pids_locked()

    def _reap_expired_locked(self) -> None:
        now = self._mono()
        any_changed = False
        for mp in list(self._procs.values()):
            with mp.lock:
                if mp.status == "running":
                    rc = mp.proc.poll()
                    if rc is not None:
                        self._record_exit_under_mp_lock(mp, rc)
                        any_changed = True
                    elif (now - mp.started_mono) >= mp.ttl_s:
                        _terminate_process_tree(mp.proc, job=mp.job)
                        mp.status = "timed_out"
                        mp.kill_reason = "ttl_expired"
                        mp.exit_code = mp.proc.poll()
                        mp.finished_at = utc_now_iso()
                        any_changed = True
                        self._audit.log(
                            "process.timed_out",
                            ok=False,
                            actor="system",
                            detail={
                                "process_id": mp.process_id,
                                "program": mp.program,
                                "argv": mp.argv_summary,
                                "ttl_s": mp.ttl_s,
                            },
                        )
        if any_changed:
            self._persist_active_pids_locked()

    def _snapshot_process(self, mp: _ManagedProcess) -> dict[str, Any]:
        now = self._mono()
        with mp.lock:
            snap: dict[str, Any] = {
                "process_id": mp.process_id,
                "program": mp.program,
                "cwd": mp.rel_cwd,
                "pid": mp.proc.pid,
                "status": mp.status,
                "exit_code": mp.exit_code,
                "started_at": mp.started_at,
                "finished_at": mp.finished_at,
                "elapsed_s": round(max(0.0, now - mp.started_mono), 2),
                "ttl_s": mp.ttl_s,
                "kill_reason": mp.kill_reason,
                "job_object_assigned": mp.job is not None,
                "buffered_bytes": len(mp.output_buf),
                "total_output_bytes": mp.total_output_bytes,
                "dropped_prefix_bytes": mp.dropped_prefix_bytes,
            }
            if mp.isolation is not None:
                snap["exec_isolation"] = mp.isolation.to_dict()
            return snap

    def start(
        self,
        *,
        program: str,
        args: Optional[list[str]] = None,
        cwd: str = ".",
        ttl_s: Optional[int] = None,
        actor: str = "mcp",
    ) -> dict[str, Any]:
        try:
            validated = self._policy.validate(program, args=args, cwd=cwd)
        except CommandPolicyError as exc:
            raise ToolError(f"command_policy_denied: {exc}") from exc

        eff_ttl = (
            self._default_ttl_s
            if ttl_s is None
            else max(1, min(_parse_int_arg(ttl_s, "ttl_s"), MAX_PROCESS_TTL_CAP_S))
        )
        argv_summary = format_sanitized_argv(validated.program, args, redactor=self._redactor)

        with self._lock:
            self._reap_expired_locked()
            running_count = sum(1 for p in self._procs.values() if p.status == "running")
            if running_count >= self._max_processes:
                raise ToolError(
                    f"max_background_processes ({self._max_processes}) reached; stop an existing process first"
                )

            env = build_sanitized_env()
            isolation_info: Optional[ExecIsolationInfo] = None
            if validated.requires_exec_isolation:
                try:
                    proc, job, isolation_info = spawn_isolated_exec_process(
                        program=validated.program,
                        argv=list(validated.argv),
                        cwd=validated.cwd,
                        env=env,
                        merge_stderr=True,
                        cpu_time_limit_s=eff_ttl,
                        job_factory=_WinJobObject.create,
                        posix_preexec_fn=_posix_set_pdeathsig if os.name != "nt" else None,
                        audit=self._audit,
                        untrusted_user=self._exec_untrusted_user,
                        untrusted_password=self._exec_untrusted_password,
                        untrusted_domain=self._exec_untrusted_domain,
                        force_tier=self._force_isolation_tier,
                        workspace_root=self._policy.jail.root,
                    )
                except ExecIsolationUnavailableError as exc:
                    raise ToolError(f"b3_exec_isolation_unavailable: {exc}") from exc
            else:
                popen_kwargs: dict[str, Any] = {
                    "cwd": str(validated.cwd),
                    "env": env,
                    "stdin": subprocess.DEVNULL,
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.STDOUT,
                    "bufsize": 0,
                    "shell": False,
                }
                if os.name == "nt":
                    popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
                else:
                    popen_kwargs["preexec_fn"] = _posix_set_pdeathsig

                job = _WinJobObject.create()
                proc = subprocess.Popen(list(validated.argv), **popen_kwargs)
                if job is not None and not job.assign(proc):
                    job.close()
                    job = None
            ident = _get_process_identity(proc.pid)
            proc_image = ident[0] if ident is not None else _normalize_image_path(validated.executable)
            proc_ctime = ident[1] if ident is not None else None

            pid_key = f"proc_{uuid.uuid4().hex[:10]}"
            mp = _ManagedProcess(
                process_id=pid_key,
                program=validated.program,
                argv_summary=argv_summary,
                rel_cwd=validated.rel_cwd,
                proc=proc,
                started_at=utc_now_iso(),
                started_mono=self._mono(),
                ttl_s=float(eff_ttl),
                image_path=proc_image,
                create_time=proc_ctime,
                job=job,
                isolation=isolation_info,
            )
            self._procs[pid_key] = mp
            # Keep registry bounded to last 32 historical entries.
            if len(self._procs) > 32:
                finished_keys = [k for k, v in self._procs.items() if v.status != "running"]
                for old_k in finished_keys[: len(self._procs) - 32]:
                    old_mp = self._procs.pop(old_k, None)
                    if old_mp is not None and old_mp.job is not None:
                        old_mp.job.close()
            self._persist_active_pids_locked()

        reader = threading.Thread(
            target=self._reader_loop,
            args=(mp,),
            name=f"gw-proc-{pid_key}",
            daemon=True,
        )
        reader.start()

        # S10: Record redacted program + argv in process.started audit event
        started_detail: dict[str, Any] = {
            "process_id": pid_key,
            "program": validated.program,
            "argv": argv_summary,
            "cwd": validated.rel_cwd,
            "pid": proc.pid,
            "ttl_s": eff_ttl,
            "job_object_assigned": job is not None,
        }
        if isolation_info is not None:
            started_detail["exec_isolation"] = isolation_info.to_dict()
        self._audit.log(
            "process.started",
            ok=True,
            actor=actor,
            detail=started_detail,
        )
        return {"ok": True, "action": "start", "process": self._snapshot_process(mp)}

    def status(self, process_id: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            self._reap_expired_locked()
            if process_id:
                mp = self._procs.get(process_id)
                if mp is None:
                    raise ToolError(f"Unknown process_id: {process_id!r}")
                return {"ok": True, "action": "status", "process": self._snapshot_process(mp)}
            items = [self._snapshot_process(p) for p in self._procs.values()]
        running = sum(1 for item in items if item["status"] == "running")
        return {
            "ok": True,
            "action": "status",
            "running_count": running,
            "total_count": len(items),
            "processes": items,
        }

    def output(
        self,
        process_id: str,
        *,
        offset: int = 0,
        max_bytes: int = 16384,
    ) -> dict[str, Any]:
        with self._lock:
            self._reap_expired_locked()
            mp = self._procs.get(process_id)
            if mp is None:
                raise ToolError(f"Unknown process_id: {process_id!r}")

        req_offset = max(0, _parse_int_arg(offset, "offset"))
        cap = max(256, min(_parse_int_arg(max_bytes, "max_bytes"), MAX_SYNC_OUTPUT_BYTES))
        with mp.lock:
            base = mp.dropped_prefix_bytes
            effective_offset = max(req_offset, base)
            rel_start = effective_offset - base
            rel_end = rel_start + cap
            chunk = bytes(mp.output_buf[rel_start:rel_end])
            # O3: Grab overlap prefix/suffix context so secrets split across chunk boundaries are fully redacted.
            pre_bytes = bytes(mp.output_buf[max(0, rel_start - _REDACT_OVERLAP_BYTES) : rel_start])
            post_bytes = bytes(mp.output_buf[rel_start + len(chunk) : rel_start + len(chunk) + _REDACT_OVERLAP_BYTES])
            next_offset = effective_offset + len(chunk)
            total_bytes = mp.total_output_bytes
            truncated_prefix = req_offset < base
            proc_status = mp.status
            exit_code = mp.exit_code

        text = redact_tool_output_window(
            pre_bytes.decode("utf-8", errors="replace"),
            chunk.decode("utf-8", errors="replace"),
            post_bytes.decode("utf-8", errors="replace"),
            redactor=self._redactor,
        )
        return {
            "ok": True,
            "action": "output",
            "process_id": process_id,
            "status": proc_status,
            "exit_code": exit_code,
            "offset": effective_offset,
            "next_offset": next_offset,
            "total_output_bytes": total_bytes,
            "dropped_prefix": truncated_prefix,
            "output": text,
        }

    def stop(
        self,
        process_id: str,
        *,
        reason: str = "requested_stop",
        actor: str = "mcp",
    ) -> dict[str, Any]:
        with self._lock:
            self._reap_expired_locked()
            mp = self._procs.get(process_id)
            if mp is None:
                raise ToolError(f"Unknown process_id: {process_id!r}")

        killed = False
        with mp.lock:
            if mp.status == "running":
                _terminate_process_tree(mp.proc, job=mp.job)
                mp.status = "killed"
                mp.kill_reason = reason
                mp.exit_code = mp.proc.poll()
                mp.finished_at = utc_now_iso()
                killed = True
        if killed:
            with self._lock:
                self._persist_active_pids_locked()

        self._audit.log(
            "process.stopped",
            ok=True,
            actor=actor,
            detail={
                "process_id": process_id,
                "program": mp.program,
                "argv": mp.argv_summary,
                "was_running": killed,
                "reason": reason,
            },
        )
        return {
            "ok": True,
            "action": "stop",
            "was_running": killed,
            "process": self._snapshot_process(mp),
        }

    def kill_all(
        self,
        *,
        reason: str = "emergency_stop",
        actor: str = "system",
    ) -> dict[str, Any]:
        """Emergency stop: immediately terminate every running managed process and audit each one."""
        killed_ids: list[str] = []
        with self._lock:
            procs_snapshot = list(self._procs.values())

        for mp in procs_snapshot:
            with mp.lock:
                if mp.status == "running":
                    _terminate_process_tree(mp.proc, job=mp.job)
                    mp.status = "killed"
                    mp.kill_reason = reason
                    mp.exit_code = mp.proc.poll()
                    mp.finished_at = utc_now_iso()
                    killed_ids.append(mp.process_id)
                    self._audit.log(
                        "process.emergency_killed",
                        ok=True,
                        actor=actor,
                        detail={
                            "process_id": mp.process_id,
                            "program": mp.program,
                            "argv": mp.argv_summary,
                            "pid": mp.proc.pid,
                            "reason": reason,
                        },
                    )
        if killed_ids:
            with self._lock:
                self._persist_active_pids_locked()
        return {
            "ok": True,
            "action": "kill_all",
            "reason": reason,
            "killed_count": len(killed_ids),
            "killed_process_ids": killed_ids,
        }
