"""Block 7b workspace file, search, and code-intelligence tools.

Tools implemented here (3 tools covering roadmap files + search + v1 code intelligence):
1. `fs_read` (`mutating=False`, `L0_WORKSPACE_READ`):
   Merged read / outline / list_dir operations inside PathJail.
2. `fs_write` (`mutating=True`, `L2_WORKSPACE_WRITE`):
   Merged atomic write / exact-match patch operations inside PathJail (also handles TASKS.md).
3. `code_search` (`mutating=False`, `L0_WORKSPACE_READ`):
   Merged full-repo grep / glob + code intelligence (outline / symbol / references).
"""
from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional

from mcp.server.mcpserver.exceptions import ToolError

from .path_jail import PathJail, PathJailError, _is_link_or_reparse, is_sensitive_relpath, redact_tool_output
from .security import SecretRedactor
from .tool_runner import (
    _WinJobObject,
    _posix_set_pdeathsig,
    _terminate_process_tree,
    build_sanitized_env,
)
from .tools import effective_task_id_var

MAX_READ_BYTES = 128 * 1024
MAX_OPEN_FILE_BYTES = 8 * 1024 * 1024
MAX_WRITE_BYTES = 512 * 1024
MAX_LIST_ENTRIES = 200
MAX_SEARCH_RESULTS = 100
MAX_SEARCH_FILE_BYTES = 1024 * 1024
MAX_SEARCH_LINE_CHARS = 8192
MAX_REGEX_PATTERN_CHARS = 512
CODE_SEARCH_TIMEOUT_S = 5.0
MAX_SCANNED_FILES = 4000
_REDACT_OVERLAP_BYTES = 512
REGEX_GREP_MAX_CONCURRENT = 3
_REGEX_GREP_SEMAPHORE = threading.Semaphore(REGEX_GREP_MAX_CONCURRENT)

_DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

# Regex extractors for non-Python outlines/symbols (JS/TS/Go/Rust/Markdown).
_NON_PY_SYMBOL_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "js": (
        ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)")),
        (
            "function",
            re.compile(
                r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
            ),
        ),
        (
            "const_fn",
            re.compile(
                r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"
            ),
        ),
    ),
    "go": (
        ("func", re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")),
        ("type", re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b")),
    ),
    "rust": (
        ("fn", re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
        ("type", re.compile(r"^\s*(?:pub\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ),
    "md": (("heading", re.compile(r"^(#{1,6}\s+.+?)\s*$")),),
}

_EXT_LANG_MAP = {
    ".py": "py",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".go": "go",
    ".rs": "rust",
    ".md": "md",
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _sha256_file_stream(path: Path) -> str:
    """Compute truncated SHA-256 of a file in bounded 64KB chunks without loading it all into RAM."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()[:16]


def _parse_int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}") from exc


def _check_regex_redos_safe(pattern: str) -> None:
    """Reject overly long or catastrophically backtracking regex patterns (S12/N8 ReDoS guard).

    Covers:
    - Nested quantifiers (`(a+)+$`, `([a-z]+)*$`, `(.*a){5}`)
    - Chained/sequential quantifiers (`a{2,4}{2,4}`, `a*a*a*a*b`, `a+a+a+b`, `(a*)(a*)(a*)b`, `a{1,1000}a{1,1000}b`)
    - Duplicate or overlapping alternations inside quantifiers (`(a|a)+$`, `(.|a)+$`, `(\\w|a)+$`, `(a|b?a)+$`)
    - Common-prefix-factored alternations inside quantifiers (`(a|aa)+$`, `(ab|a)+$`, `(a|ab)+$`, `(foo|foobar)+$`)
      which Python's `re._parser` normalizes into `prefix + BRANCH([], [...])`
    - Optional elements overlapping sibling atoms inside quantifiers (`(a?a)+$`, `(aa?)+$`)
    - Backreferences inside quantifiers
    """
    if len(pattern) > MAX_REGEX_PATTERN_CHARS:
        raise ToolError(
            f"regex_policy_denied: regex pattern exceeds {MAX_REGEX_PATTERN_CHARS} characters"
        )
    try:
        import re._parser as _re_parser  # type: ignore[import-not-found]
    except Exception:
        _re_parser = None

    if _re_parser is not None:
        try:
            parsed = _re_parser.parse(pattern)
        except re.error as exc:
            if "multiple repeat" in str(exc).lower():
                raise ToolError(
                    f"regex_policy_denied: chained/sequential quantifiers are forbidden to prevent ReDoS ({exc})"
                ) from exc
            raise ToolError(f"Invalid regex pattern: {exc}") from exc

        max_repeat_op = getattr(_re_parser, "MAX_REPEAT", None)
        min_repeat_op = getattr(_re_parser, "MIN_REPEAT", None)
        possessive_op = getattr(_re_parser, "POSSESSIVE_REPEAT", None)
        subpattern_op = getattr(_re_parser, "SUBPATTERN", None)
        branch_op = getattr(_re_parser, "BRANCH", None)
        groupref_op = getattr(_re_parser, "GROUPREF", None)
        literal_op = getattr(_re_parser, "LITERAL", None)
        not_literal_op = getattr(_re_parser, "NOT_LITERAL", None)
        any_op = getattr(_re_parser, "ANY", None)
        in_op = getattr(_re_parser, "IN", None)
        category_op = getattr(_re_parser, "CATEGORY", None)
        range_op = getattr(_re_parser, "RANGE", None)
        negate_op = getattr(_re_parser, "NEGATE", None)
        at_op = getattr(_re_parser, "AT", None)
        assert_op = getattr(_re_parser, "ASSERT", None)
        assert_not_op = getattr(_re_parser, "ASSERT_NOT", None)
        repeat_ops = {op for op in (max_repeat_op, min_repeat_op, possessive_op) if op is not None}
        zero_width_ops = {op for op in (at_op, assert_op, assert_not_op) if op is not None}
        maxrepeat_const = getattr(_re_parser, "MAXREPEAT", 2**32 - 1)

        cat_digit = getattr(_re_parser, "CATEGORY_DIGIT", None)
        cat_not_digit = getattr(_re_parser, "CATEGORY_NOT_DIGIT", None)
        cat_space = getattr(_re_parser, "CATEGORY_SPACE", None)
        cat_not_space = getattr(_re_parser, "CATEGORY_NOT_SPACE", None)
        cat_word = getattr(_re_parser, "CATEGORY_WORD", None)
        cat_not_word = getattr(_re_parser, "CATEGORY_NOT_WORD", None)

        _ALL_128 = (1 << 128) - 1
        _DIGIT_MASK = sum(1 << c for c in range(ord("0"), ord("9") + 1))
        _SPACE_MASK = sum(1 << ord(ch) for ch in " \t\n\r\f\v")
        _WORD_MASK = (
            _DIGIT_MASK
            | sum(1 << c for c in range(ord("a"), ord("z") + 1))
            | sum(1 << c for c in range(ord("A"), ord("Z") + 1))
            | (1 << ord("_"))
        )

        def _is_nullable_seq(seq: Any) -> bool:
            for op, av in seq:
                if op in zero_width_ops:
                    continue
                if op in repeat_ops:
                    if av[0] == 0:
                        continue
                    if not _is_nullable_seq(av[2]):
                        return False
                elif op == subpattern_op:
                    if not _is_nullable_seq(av[-1]):
                        return False
                elif op == branch_op:
                    if not any(_is_nullable_seq(b) for b in av[1]):
                        return False
                else:
                    return False
            return True

        def _collect_first_tokens(seq: Any) -> list[tuple[str, Any]]:
            """Collect conservative first-character match tokens for a sequence, looking past nullable prefixes."""
            tokens: list[tuple[str, Any]] = []
            for op, av in seq:
                if op in zero_width_ops:
                    continue
                if op == literal_op:
                    tokens.append(("LIT", av))
                    break
                if op == not_literal_op:
                    tokens.append(("NOT_LIT", av))
                    break
                if op == any_op:
                    tokens.append(("ANY", None))
                    break
                if op == category_op:
                    tokens.append(("CAT", av))
                    break
                if op == in_op:
                    tokens.append(("IN", av))
                    break
                if op == subpattern_op:
                    sub_seq = av[-1]
                    tokens.extend(_collect_first_tokens(sub_seq))
                    if not _is_nullable_seq(sub_seq):
                        break
                elif op == branch_op:
                    branches = av[1]
                    for b in branches:
                        tokens.extend(_collect_first_tokens(b))
                    if not any(_is_nullable_seq(b) for b in branches):
                        break
                elif op in repeat_ops:
                    min_r, _max_r, sub_seq = av
                    tokens.extend(_collect_first_tokens(sub_seq))
                    if min_r > 0 and not _is_nullable_seq(sub_seq):
                        break
                else:
                    tokens.append(("UNKNOWN", op))
                    break
            return tokens

        def _category_charset(cat: Any) -> tuple[int, bool, bool, bool]:
            """Map regex category to `(ascii_mask, na_word, na_space, na_other)`."""
            if cat == cat_digit:
                return (_DIGIT_MASK, True, False, False)
            if cat == cat_word:
                return (_WORD_MASK, True, False, False)
            if cat == cat_space:
                return (_SPACE_MASK, False, True, False)
            if cat == cat_not_digit:
                return (_ALL_128 & ~_DIGIT_MASK, True, True, True)
            if cat == cat_not_word:
                return (_ALL_128 & ~_WORD_MASK, False, True, True)
            if cat == cat_not_space:
                return (_ALL_128 & ~_SPACE_MASK, True, False, True)
            return (_ALL_128, True, True, True)

        def _lit_charset(code: int) -> tuple[int, bool, bool, bool]:
            ch = chr(code)
            mask = 0
            na_w = na_s = na_o = False
            for variant in {ch, ch.lower(), ch.upper()}:
                if len(variant) == 1:
                    vc = ord(variant)
                    if vc < 128:
                        mask |= 1 << vc
                    elif variant.isspace():
                        na_s = True
                    elif variant.isalnum() or variant == "_":
                        na_w = True
                    else:
                        na_o = True
            return (mask, na_w, na_s, na_o)

        def _token_charset(tok: tuple[str, Any]) -> tuple[int, bool, bool, bool]:
            kind, val = tok
            if kind in ("ANY", "UNKNOWN"):
                return (_ALL_128, True, True, True)
            if kind == "LIT":
                return _lit_charset(val)
            if kind == "NOT_LIT":
                lm, _, _, _ = _lit_charset(val)
                return (_ALL_128 & ~lm, True, True, True)
            if kind == "CAT":
                return _category_charset(val)
            if kind == "IN":
                items = list(val)
                negated = bool(items and items[0][0] == negate_op)
                if negated:
                    items = items[1:]
                mask = 0
                na_w = na_s = na_o = False
                for sub_op, sub_av in items:
                    if sub_op == literal_op:
                        m, w, s, o = _lit_charset(sub_av)
                        mask |= m
                        na_w = na_w or w
                        na_s = na_s or s
                        na_o = na_o or o
                    elif sub_op == range_op:
                        lo, hi = sub_av
                        if lo < 128:
                            for c in range(lo, min(hi, 127) + 1):
                                m, _, _, _ = _lit_charset(c)
                                mask |= m
                        if hi >= 128:
                            na_w = na_s = na_o = True
                    elif sub_op == category_op:
                        m, w, s, o = _category_charset(sub_av)
                        mask |= m
                        na_w = na_w or w
                        na_s = na_s or s
                        na_o = na_o or o
                    else:
                        return (_ALL_128, True, True, True)
                if negated:
                    return (_ALL_128 & ~mask, True, True, True)
                return (mask, na_w, na_s, na_o)
            return (_ALL_128, True, True, True)

        def _tokens_overlap(t1: tuple[str, Any], t2: tuple[str, Any]) -> bool:
            m1, w1, s1, o1 = _token_charset(t1)
            m2, w2, s2, o2 = _token_charset(t2)
            return bool((m1 & m2) or (w1 and w2) or (s1 and s2) or (o1 and o2))

        def _token_lists_overlap(l1: list[tuple[str, Any]], l2: list[tuple[str, Any]]) -> bool:
            for t1 in l1:
                for t2 in l2:
                    if _tokens_overlap(t1, t2):
                        return True
            return False

        def _unwrap_variable_repeat(op: Any, av: Any) -> Optional[tuple[int, int, Any]]:
            """Return `(min_r, max_r, sub_seq)` if node is a variable-length repeat (directly or via subpattern)."""
            if op in repeat_ops:
                min_r, max_r, sub_seq = av
                is_var_multi = (max_r == maxrepeat_const) or (
                    isinstance(max_r, int) and max_r > 1 and max_r > min_r
                )
                if is_var_multi:
                    return (int(min_r), int(max_r), sub_seq)
                return None
            if op == subpattern_op:
                sub_items = [it for it in av[-1] if it[0] not in zero_width_ops]
                if len(sub_items) == 1:
                    return _unwrap_variable_repeat(sub_items[0][0], sub_items[0][1])
            return None

        def _is_single_any_repeat(sub_seq: Any) -> bool:
            """Return True if `sub_seq` matches a single wildcard `ANY` (unwrapping trivial subpatterns)."""
            non_zw = [it for it in sub_seq if it[0] not in zero_width_ops]
            if len(non_zw) != 1:
                return False
            op0, av0 = non_zw[0]
            if op0 == any_op:
                return True
            if op0 == subpattern_op:
                return _is_single_any_repeat(av0[-1])
            return False

        def _collect_simple_body_tokens(seq: Any, inside_inner_repeat: bool) -> Optional[list[tuple[str, Any]]]:
            """Collect all character tokens in `seq`; return None if nested repeats, branches, or grouprefs appear."""
            out: list[tuple[str, Any]] = []
            for op, av in seq:
                if op in zero_width_ops:
                    continue
                if op == literal_op:
                    out.append(("LIT", av))
                elif op == not_literal_op:
                    out.append(("NOT_LIT", av))
                elif op == any_op:
                    out.append(("ANY", None))
                elif op == category_op:
                    out.append(("CAT", av))
                elif op == in_op:
                    out.append(("IN", av))
                elif op == subpattern_op:
                    sub_toks = _collect_simple_body_tokens(av[-1], inside_inner_repeat)
                    if sub_toks is None:
                        return None
                    out.extend(sub_toks)
                elif op in repeat_ops:
                    _mn, mx, sub_seq = av
                    is_multi = (mx == maxrepeat_const) or (isinstance(mx, int) and mx > 1)
                    if inside_inner_repeat and is_multi:
                        return None
                    sub_toks = _collect_simple_body_tokens(sub_seq, inside_inner_repeat or is_multi)
                    if sub_toks is None:
                        return None
                    out.extend(sub_toks)
                else:
                    # BRANCH, GROUPREF, or unknown op -> not a simple delimited linear body
                    return None
            return out

        def _extract_safe_delimited_rest(sub_seq: Any) -> Optional[list[Any]]:
            """S12-F1: Recognize strictly delimited linear repeat bodies such as `(?:_[a-z]+)+` or `(\\.\\w+)*`.

            Returns the remainder item list `items[1:]` if `sub_seq` starts with a single mandatory,
            non-nullable, non-wildcard delimiter atom whose character set is strictly disjoint from
            every character token in `items[1:]` (and `items[1:]` contains no branches, backrefs, or
            nested-within-nested repeats). Because the delimiter uniquely partitions iterations,
            backtracking is strictly linear O(n). Returns None otherwise.
            """
            items = [it for it in sub_seq if it[0] not in zero_width_ops]
            while len(items) == 1 and items[0][0] == subpattern_op:
                items = [it for it in items[0][1][-1] if it[0] not in zero_width_ops]
            if len(items) < 2:
                return None
            first_op, first_av = items[0]
            if first_op not in (literal_op, not_literal_op, in_op, category_op):
                return None
            delim_tokens = _collect_first_tokens([(first_op, first_av)])
            if not delim_tokens:
                return None
            rest = items[1:]
            rest_tokens = _collect_simple_body_tokens(rest, inside_inner_repeat=False)
            if rest_tokens is None or not rest_tokens:
                return None
            if _token_lists_overlap(delim_tokens, rest_tokens):
                return None
            return rest

        def _walk(items: Any, in_repeat: bool) -> None:
            item_list = list(items)
            # N8: Inside a repeat, check for nullable items (like `a?` in `(a?a)+$` or `(aa?)+$`)
            # whose matchable first-set overlaps with a sibling item in the same repeated sequence.
            if in_repeat and len(item_list) >= 2:
                for idx_i, (op_i, av_i) in enumerate(item_list):
                    is_opt_repeat = op_i in repeat_ops and av_i[0] == 0
                    is_opt_sub = op_i == subpattern_op and _is_nullable_seq(av_i[-1])
                    if is_opt_repeat or is_opt_sub:
                        opt_firsts = _collect_first_tokens([(op_i, av_i)])
                        for idx_j, (op_j, av_j) in enumerate(item_list):
                            if idx_j == idx_i or op_j in zero_width_ops:
                                continue
                            sib_firsts = _collect_first_tokens([(op_j, av_j)])
                            if _token_lists_overlap(opt_firsts, sib_firsts):
                                raise ToolError(
                                    "regex_policy_denied: ambiguous optional atom inside quantifier is forbidden (ReDoS)"
                                )

            # S12: Detect adjacent sequential overlapping variable quantifiers
            # (e.g. `a*a*a*a*b`, `a+a+a+b`, `(a*)(a*)(a*)b`, `a{1,1000}a{1,1000}b`, `a{2,4}a{2,4}`).
            # Separated by zero-width/nullable items still counts as adjacent; disjoint classes
            # like `def\s+\w+` remain allowed.
            # S12-F1: A top-level trailing wildcard (`.*` or `.+` followed only by zero-width anchors)
            # after a non-ANY quantifier (e.g. `\d+.*`, `import\s+.*`, `^(?P<k>\w+)\s*=\s*(?P<v>.+)$`)
            # cannot backtrack catastrophically because nothing consuming follows it, while `.*.*`
            # and `\d+.*b` remain rejected.
            prev_var_repeats: list[tuple[list[tuple[str, Any]], bool]] = []
            for idx, (op, av) in enumerate(item_list):
                if op in zero_width_ops:
                    continue
                vr = _unwrap_variable_repeat(op, av)
                if vr is not None:
                    min_r, _max_r, sub_seq = vr
                    cur_firsts = _collect_first_tokens(sub_seq)
                    cur_is_any = _is_single_any_repeat(sub_seq)
                    is_trailing_wildcard = (
                        (not in_repeat)
                        and cur_is_any
                        and all(o in zero_width_ops for o, _ in item_list[idx + 1 :])
                    )
                    for prev_firsts, prev_is_any in prev_var_repeats:
                        if _token_lists_overlap(prev_firsts, cur_firsts):
                            if is_trailing_wildcard and not prev_is_any:
                                continue
                            raise ToolError(
                                "regex_policy_denied: sequential overlapping quantifiers are forbidden to prevent ReDoS"
                            )
                    if min_r == 0 or _is_nullable_seq(sub_seq):
                        prev_var_repeats.append((cur_firsts, cur_is_any))
                    else:
                        prev_var_repeats = [(cur_firsts, cur_is_any)]
                elif _is_nullable_seq([(op, av)]):
                    continue
                else:
                    prev_var_repeats = []

            for op, av in item_list:
                if op in repeat_ops:
                    _min_r, max_r, sub = av
                    is_unbounded_or_multi = (max_r == maxrepeat_const) or (
                        isinstance(max_r, int) and max_r > 1
                    )
                    if in_repeat and is_unbounded_or_multi:
                        raise ToolError(
                            "regex_policy_denied: nested quantifiers are forbidden to prevent ReDoS"
                        )
                    if is_unbounded_or_multi and not in_repeat:
                        safe_rest = _extract_safe_delimited_rest(sub)
                        if safe_rest is not None:
                            # Delimiter uniquely partitions outer iterations; still check `safe_rest`
                            # for sequential overlapping quantifiers and disallow deeper nesting.
                            _walk(safe_rest, False)
                            continue
                    _walk(sub, in_repeat or is_unbounded_or_multi)
                elif op == subpattern_op:
                    # av = (group, add_flags, del_flags, p)
                    _walk(av[-1], in_repeat)
                elif op == branch_op:
                    # av = (None, [branch1, branch2, ...])
                    branches = av[1]
                    if in_repeat and len(branches) >= 2:
                        # N8: Common-prefix-factored alternations like `(a|aa)+$` or `(ab|a)+$`
                        # normalize to `prefix + BRANCH([[], [suffix]])`. Any empty/nullable branch
                        # inside a quantifier creates exponential backtracking ambiguity!
                        if any(_is_nullable_seq(br) for br in branches):
                            raise ToolError(
                                "regex_policy_denied: overlapping/factored alternation inside quantifier is forbidden (ReDoS)"
                            )
                        branch_str = [repr(b) for b in branches]
                        if len(set(branch_str)) < len(branch_str):
                            raise ToolError(
                                "regex_policy_denied: duplicate alternation inside quantifier is forbidden (ReDoS)"
                            )
                        branch_firsts = [_collect_first_tokens(br) for br in branches]
                        for b_i in range(len(branch_firsts)):
                            for b_j in range(b_i + 1, len(branch_firsts)):
                                if _token_lists_overlap(branch_firsts[b_i], branch_firsts[b_j]):
                                    raise ToolError(
                                        "regex_policy_denied: overlapping alternation inside quantifier is forbidden (ReDoS)"
                                    )
                    for br in branches:
                        _walk(br, in_repeat)
                elif op == groupref_op and in_repeat:
                    raise ToolError(
                        "regex_policy_denied: backreference inside quantifier is forbidden (ReDoS)"
                    )

        _walk(parsed, False)
    else:
        # Fallback heuristic if private _parser module is unavailable
        if re.search(r"\([^)]*[+*?][^)]*\)[+*{]", pattern) or re.search(r"\([^)]*\|[^)]*\)[+*{]", pattern):
            raise ToolError("regex_policy_denied: nested quantifiers are forbidden to prevent ReDoS")


# S12/N8: Isolated subprocess worker script for regex `code_search(regex=True)`.
# Runs under `python -I` in its own OS process so regex backtracking NEVER holds the gateway
# process GIL and can ALWAYS be hard-terminated at the wall-clock deadline even mid-line.
_REGEX_GREP_WORKER_SCRIPT = r"""
import json, os, re, sys

def main():
    raw = sys.stdin.read()
    if not raw:
        return
    cfg = json.loads(raw)
    rx = re.compile(cfg["pattern"], int(cfg["flags"]))
    cap = int(cfg["max_results"])
    max_file_bytes = int(cfg["max_file_bytes"])
    max_line_chars = int(cfg["max_line_chars"])
    count = 0
    for fpath, frel in cfg["files"]:
        try:
            if os.path.getsize(fpath) > max_file_bytes:
                continue
            with open(fpath, "rb") as fh:
                data = fh.read()
            if b"\x00" in data[:8192]:
                continue
            text = data.decode("utf-8", errors="replace")
        except OSError:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            scan_line = line[:max_line_chars]
            if rx.search(scan_line):
                sys.stdout.write(json.dumps({
                    "path": frel,
                    "line": line_no,
                    "text": line.strip()[:1024],
                }, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                count += 1
                if count >= cap:
                    return

if __name__ == "__main__":
    main()
"""


def _run_isolated_regex_grep(
    *,
    pattern: str,
    flags: int,
    candidate_files: list[tuple[Path, str]],
    max_results: int,
    timeout_s: float,
    redactor: Optional[SecretRedactor],
) -> tuple[list[dict[str, Any]], bool]:
    """Execute regex grep in an isolated subprocess with a hard OS-level timeout (S12/N8).

    Returns `(matches, timed_out)`. Never blocks the gateway GIL; hard-kills the worker if
    single-line backtracking exceeds `timeout_s`.
    """
    if not candidate_files:
        return [], False

    deadline = time.monotonic() + max(0.1, float(timeout_s))
    acquired = _REGEX_GREP_SEMAPHORE.acquire(timeout=max(0.05, deadline - time.monotonic()))
    if not acquired:
        return [], True

    payload = json.dumps(
        {
            "pattern": pattern,
            "flags": int(flags),
            "max_results": int(max_results),
            "max_file_bytes": MAX_SEARCH_FILE_BYTES,
            "max_line_chars": MAX_SEARCH_LINE_CHARS,
            "files": [[str(fp), fr] for fp, fr in candidate_files],
        },
        ensure_ascii=False,
    ).encode("utf-8")

    popen_kwargs: dict[str, Any] = {
        "env": build_sanitized_env(),
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "shell": False,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["preexec_fn"] = _posix_set_pdeathsig

    job = None
    proc = None
    raw_matches: list[dict[str, Any]] = []
    timed_out = False
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return [], True
        job = _WinJobObject.create()
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _REGEX_GREP_WORKER_SCRIPT],
            **popen_kwargs,
        )
        if job is not None and not job.assign(proc):
            job.close()
            job = None

        def _read_stdout() -> None:
            assert proc is not None and proc.stdout is not None
            try:
                for raw_line in proc.stdout:
                    if len(raw_matches) >= max_results:
                        break
                    text_line = raw_line.decode("utf-8", errors="replace").strip()
                    if not text_line:
                        continue
                    try:
                        item = json.loads(text_line)
                        if isinstance(item, dict) and "path" in item and "line" in item:
                            raw_matches.append(item)
                    except Exception:
                        continue
            except Exception:
                pass
            finally:
                try:
                    proc.stdout.close()
                except Exception:
                    pass

        reader = threading.Thread(target=_read_stdout, name="gw-regex-reader", daemon=True)
        reader.start()

        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.write(payload)
                except (BrokenPipeError, OSError):
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass
            try:
                proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_tree(proc, job=job)
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
        finally:
            reader.join(timeout=1.5)
            if proc.poll() is None:
                _terminate_process_tree(proc, job=job)
            if job is not None:
                job.close()
    finally:
        _REGEX_GREP_SEMAPHORE.release()

    matches: list[dict[str, Any]] = []
    for item in raw_matches[:max_results]:
        redacted_line = redact_tool_output(str(item.get("text", "")), redactor=redactor)
        matches.append(
            {
                "path": str(item["path"]),
                "line": int(item["line"]),
                "text": redacted_line[:240],
            }
        )
    return matches, timed_out


def _is_binary_bytes(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def _iter_safe_workspace_files(
    jail: PathJail,
    base_dir: Path,
    *,
    max_files: int = MAX_SCANNED_FILES,
) -> list[tuple[Path, str]]:
    """Walk base_dir inside PathJail, skipping symlinks/junctions, build caches, and sensitive files."""
    results: list[tuple[Path, str]] = []
    for root_str, dirnames, filenames in os.walk(base_dir, followlinks=False):
        root_path = Path(root_str)
        # Prune forbidden directories and symlinks/junctions in-place.
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _DEFAULT_SKIP_DIRS:
                continue
            cand = root_path / d
            if _is_link_or_reparse(cand):
                continue
            try:
                rel_d = cand.relative_to(jail.root).as_posix()
            except ValueError:
                continue
            if is_sensitive_relpath(rel_d):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = root_path / fname
            if _is_link_or_reparse(fpath):
                continue
            try:
                rel_f = fpath.relative_to(jail.root).as_posix()
            except ValueError:
                continue
            if is_sensitive_relpath(rel_f):
                continue
            results.append((fpath, rel_f))
            if len(results) >= max_files:
                return results
    return results


def extract_file_symbols(path: Path, text: str) -> list[dict[str, Any]]:
    """Extract structured symbols (kind, name, start_line, end_line, signature) from a source file."""
    lang = _EXT_LANG_MAP.get(path.suffix.lower(), "other")
    lines = text.splitlines()
    if lang == "py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        symbols: list[dict[str, Any]] = []

        def _visit(node: ast.AST, parent_name: Optional[str] = None) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    kind = (
                        "class"
                        if isinstance(child, ast.ClassDef)
                        else ("method" if parent_name else "function")
                    )
                    qname = f"{parent_name}.{child.name}" if parent_name else child.name
                    start = int(getattr(child, "lineno", 1))
                    end = int(getattr(child, "end_lineno", start) or start)
                    sig_line = lines[start - 1].strip() if 1 <= start <= len(lines) else child.name
                    symbols.append(
                        {
                            "kind": kind,
                            "name": child.name,
                            "qualified_name": qname,
                            "start_line": start,
                            "end_line": end,
                            "signature": sig_line[:200],
                        }
                    )
                    if isinstance(child, ast.ClassDef):
                        _visit(child, parent_name=qname)

        _visit(tree)
        return symbols

    patterns = _NON_PY_SYMBOL_PATTERNS.get(lang)
    if not patterns:
        return []
    found: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        for kind, rx in patterns:
            m = rx.match(line)
            if m:
                sym_name = m.group(1).strip()
                found.append(
                    {
                        "kind": kind,
                        "name": sym_name,
                        "qualified_name": sym_name,
                        "start_line": idx,
                        "end_line": min(len(lines), idx + 30),
                        "signature": line.strip()[:200],
                    }
                )
                break
    return found


class WorkspaceFileTools:
    """Implementation backing `fs_read`, `fs_write`, and `code_search`."""

    def __init__(
        self,
        jail: PathJail,
        *,
        redactor: Optional[SecretRedactor] = None,
        search_timeout_s: float = CODE_SEARCH_TIMEOUT_S,
        snapshot_store: Optional[Any] = None,
    ) -> None:
        self._jail = jail
        self._redactor = redactor
        self._search_timeout_s = max(0.1, float(search_timeout_s))
        self._snapshot_store = snapshot_store

    def fs_read(
        self,
        action: str = "read",
        path: str = ".",
        start_line: int = 1,
        end_line: Optional[int] = None,
        max_entries: int = 100,
    ) -> dict[str, Any]:
        """Read a workspace file, inspect its symbol outline, or list a workspace directory."""
        act = str(action).strip().lower()
        if act not in ("read", "outline", "list"):
            raise ToolError(f"Unsupported fs_read action {action!r}; expected 'read', 'outline', or 'list'")

        try:
            resolved, rel_posix = self._jail.resolve(
                path,
                allow_root=(act == "list"),
                must_exist=True,
            )
        except (PathJailError, FileNotFoundError) as exc:
            raise ToolError(f"path_denied: {exc}") from exc

        if act == "list":
            if not resolved.is_dir():
                raise ToolError(f"Not a directory: {rel_posix!r}")
            cap = max(1, min(_parse_int_arg(max_entries, "max_entries"), MAX_LIST_ENTRIES))
            entries: list[dict[str, Any]] = []
            truncated = False
            for child in sorted(resolved.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
                if _is_link_or_reparse(child):
                    continue
                child_rel = child.relative_to(self._jail.root).as_posix()
                if is_sensitive_relpath(child_rel):
                    continue
                if child.name == ".git":
                    continue
                if len(entries) >= cap:
                    truncated = True
                    break
                is_dir = child.is_dir()
                entry: dict[str, Any] = {
                    "name": child.name,
                    "path": child_rel,
                    "type": "dir" if is_dir else "file",
                }
                if not is_dir:
                    try:
                        entry["bytes"] = child.stat().st_size
                    except OSError:
                        entry["bytes"] = 0
                entries.append(entry)
            return {
                "ok": True,
                "action": "list",
                "path": rel_posix,
                "count": len(entries),
                "truncated": truncated,
                "entries": entries,
            }

        if not resolved.is_file():
            raise ToolError(f"Not a regular file: {rel_posix!r}")

        # O7 + S11: Open the target via PathJail's reparse-safe handle (FILE_FLAG_OPEN_REPARSE_POINT / O_NOFOLLOW)
        # so stat, binary peek, and streaming reads all operate on the single verified kernel handle.
        try:
            safe_fh, resolved, rel_posix = self._jail.open_file_safe(path)
        except (PathJailError, FileNotFoundError) as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        except OSError as exc:
            raise ToolError(f"Failed to open file {rel_posix!r}: {exc}") from exc

        with safe_fh as f:
            try:
                file_size = os.fstat(f.fileno()).st_size
            except OSError as exc:
                raise ToolError(f"Failed to stat file {rel_posix!r}: {exc}") from exc

            # Peek first 8KB for binary check without loading the whole file.
            try:
                head = f.read(8192)
            except OSError as exc:
                raise ToolError(f"Failed to read file {rel_posix!r}: {exc}") from exc
            if _is_binary_bytes(head):
                raise ToolError(f"Refusing to read binary file as text: {rel_posix!r}")
            f.seek(0)

            if act == "outline":
                if file_size > MAX_OPEN_FILE_BYTES:
                    raise ToolError(
                        f"File too large for outline ({file_size} bytes > {MAX_OPEN_FILE_BYTES} bytes): {rel_posix!r}"
                    )
                text = f.read().decode("utf-8", errors="replace")
                all_lines = text.splitlines()
                symbols = extract_file_symbols(resolved, text)
                for sym in symbols:
                    sym["signature"] = redact_tool_output(sym["signature"], redactor=self._redactor)
                return {
                    "ok": True,
                    "action": "outline",
                    "path": rel_posix,
                    "total_lines": len(all_lines),
                    "symbol_count": len(symbols),
                    "symbols": symbols[:200],
                }

            s_line = max(1, _parse_int_arg(start_line, "start_line"))
            req_end = None if end_line is None else max(s_line, _parse_int_arg(end_line, "end_line"))

            # S11 + O3: Stream line-by-line with a bounded byte budget (+ redaction overlap window)
            # so multi-GB files never enter RAM and secrets crossing the truncation boundary are still redacted.
            selected_lines: list[str] = []
            collected_bytes = 0
            byte_budget = MAX_READ_BYTES + _REDACT_OVERLAP_BYTES
            truncated = False
            total_lines = 0
            reached_end_line = 0
            stream_stopped_early = False
            hasher = hashlib.sha256()

            for line_no, raw_line in enumerate(f, start=1):
                total_lines = line_no
                if file_size <= MAX_OPEN_FILE_BYTES:
                    hasher.update(raw_line)
                if line_no < s_line:
                    continue
                if req_end is not None and line_no > req_end:
                    if file_size > MAX_OPEN_FILE_BYTES:
                        stream_stopped_early = True
                        break
                    continue
                if not truncated:
                    decoded_line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    line_bytes = len(decoded_line.encode("utf-8")) + (1 if selected_lines else 0)
                    if collected_bytes + line_bytes > byte_budget:
                        # Take partial slice up to budget so O3 redaction sees across MAX_READ_BYTES boundary
                        remaining = max(0, byte_budget - collected_bytes)
                        if remaining > 0:
                            selected_lines.append(
                                decoded_line.encode("utf-8")[:remaining].decode("utf-8", errors="ignore")
                            )
                            collected_bytes += remaining
                            reached_end_line = line_no
                        truncated = True
                        if file_size > MAX_OPEN_FILE_BYTES:
                            stream_stopped_early = True
                            break
                    else:
                        selected_lines.append(decoded_line)
                        collected_bytes += line_bytes
                        reached_end_line = line_no
                elif file_size > MAX_OPEN_FILE_BYTES:
                    stream_stopped_early = True
                    break

        joined = "\n".join(selected_lines)
        # O3: Redact BEFORE applying the final MAX_READ_BYTES truncation so secrets spanning
        # the boundary are fully scrubbed instead of half-leaked.
        redacted_full = redact_tool_output(joined, redactor=self._redactor)
        encoded_redacted = redacted_full.encode("utf-8")
        if len(encoded_redacted) > MAX_READ_BYTES:
            redacted = encoded_redacted[:MAX_READ_BYTES].decode("utf-8", errors="ignore")
            truncated = True
        else:
            redacted = redacted_full

        e_line = reached_end_line if reached_end_line >= s_line else (
            min(total_lines, req_end) if req_end is not None else total_lines
        )
        return {
            "ok": True,
            "action": "read",
            "path": rel_posix,
            "start_line": s_line,
            "end_line": e_line,
            "total_lines": None if stream_stopped_early else total_lines,
            "file_bytes": file_size,
            "truncated": truncated,
            "sha256_16": None if file_size > MAX_OPEN_FILE_BYTES else hasher.hexdigest()[:16],
            "content": redacted,
        }

    def fs_write(
        self,
        action: str,
        path: str,
        content: Optional[str] = None,
        target: Optional[str] = None,
        replacement: Optional[str] = None,
        replace_all: bool = False,
        create_parents: bool = False,
    ) -> dict[str, Any]:
        """Write or patch a workspace text file atomically within PathJail."""
        act = str(action).strip().lower()
        if act not in ("write", "patch"):
            raise ToolError(f"Unsupported fs_write action {action!r}; expected 'write' or 'patch'")

        try:
            resolved, rel_posix = self._jail.resolve(
                path,
                allow_root=False,
                must_exist=(act == "patch"),
            )
        except (PathJailError, FileNotFoundError) as exc:
            raise ToolError(f"path_denied: {exc}") from exc

        if resolved.exists() and resolved.is_dir():
            raise ToolError(f"Cannot write to directory: {rel_posix!r}")

        before_sha: Optional[str] = None
        if act == "write":
            if content is None:
                raise ToolError("fs_write(action='write') requires 'content'")
            new_text = str(content)
            new_bytes = new_text.encode("utf-8")
            if len(new_bytes) > MAX_WRITE_BYTES:
                raise ToolError(f"Content exceeds MAX_WRITE_BYTES ({MAX_WRITE_BYTES} bytes)")
            pre_existed = False
            pre_bytes: Optional[bytes] = None
            pre_mtime: Optional[float] = None
            try:
                safe_pre, _, _ = self._jail.open_file_safe(rel_posix)
            except FileNotFoundError:
                safe_pre = None
            except PathJailError as exc:
                raise ToolError(f"path_denied: {exc}") from exc
            if safe_pre is not None:
                pre_existed = True
                with safe_pre as pre_fh:
                    st_pre = os.fstat(pre_fh.fileno())
                    pre_mtime = float(st_pre.st_mtime)
                    if st_pre.st_size <= 2 * 1024 * 1024:
                        pre_bytes = pre_fh.read()
                        before_sha = hashlib.sha256(pre_bytes).hexdigest()[:16]
                    else:
                        h_stream = hashlib.sha256()
                        while True:
                            chunk = pre_fh.read(65536)
                            if not chunk:
                                break
                            h_stream.update(chunk)
                        before_sha = h_stream.hexdigest()[:16]
            if not resolved.parent.exists() and not create_parents:
                raise ToolError(f"Parent directory does not exist (set create_parents=True): {rel_posix!r}")
            snapshot_id: Optional[str] = None
            if self._snapshot_store is not None:
                snapshot_id = self._snapshot_store.capture_pre_write_async(
                    effective_task_id_var.get(),
                    rel_posix,
                    pre_write_bytes=pre_bytes,
                    pre_write_existed=pre_existed,
                    pre_write_mtime=pre_mtime,
                    trigger="fs_write:write",
                )
            try:
                self._jail.write_file_safe(rel_posix, new_bytes, create_parents=create_parents)
            except PathJailError as exc:
                raise ToolError(f"path_denied: {exc}") from exc
            except FileNotFoundError as exc:
                raise ToolError(
                    f"Parent directory does not exist (set create_parents=True): {rel_posix!r}"
                ) from exc
            out_write: dict[str, Any] = {
                "ok": True,
                "action": "write",
                "path": rel_posix,
                "bytes_written": len(new_bytes),
                "before_sha256_16": before_sha,
                "after_sha256_16": _sha256_text(new_text),
                "changed_files": [rel_posix],
            }
            if snapshot_id is not None:
                out_write["snapshot_id"] = snapshot_id
            return out_write

        # action == "patch"
        if not target:
            raise ToolError("fs_write(action='patch') requires non-empty 'target'")
        if replacement is None:
            raise ToolError("fs_write(action='patch') requires 'replacement'")
        try:
            safe_fh, resolved, rel_posix = self._jail.open_file_safe(path)
        except (PathJailError, FileNotFoundError) as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        except OSError as exc:
            raise ToolError(f"Failed to open file {rel_posix!r}: {exc}") from exc
        with safe_fh as fh:
            try:
                st_existing = os.fstat(fh.fileno())
                existing_size = st_existing.st_size
                existing_mtime = float(st_existing.st_mtime)
            except OSError as exc:
                raise ToolError(f"Failed to stat file {rel_posix!r}: {exc}") from exc
            if existing_size > MAX_WRITE_BYTES:
                raise ToolError(
                    f"Existing file exceeds MAX_WRITE_BYTES ({existing_size} > {MAX_WRITE_BYTES} bytes): {rel_posix!r}"
                )
            raw = fh.read()
        if _is_binary_bytes(raw):
            raise ToolError(f"Refusing to patch binary file: {rel_posix!r}")
        original = raw.decode("utf-8", errors="strict")
        occurrences = original.count(target)
        if occurrences == 0:
            raise ToolError(f"Patch target not found in {rel_posix!r}")
        if occurrences > 1 and not replace_all:
            raise ToolError(
                f"Patch target matched {occurrences} times in {rel_posix!r}; "
                "provide a more specific target or set replace_all=True"
            )
        updated = original.replace(target, replacement) if replace_all else original.replace(target, replacement, 1)
        updated_bytes = updated.encode("utf-8")
        if len(updated_bytes) > MAX_WRITE_BYTES:
            raise ToolError(f"Patched file exceeds MAX_WRITE_BYTES ({MAX_WRITE_BYTES} bytes)")
        snapshot_id = None
        if self._snapshot_store is not None:
            snapshot_id = self._snapshot_store.capture_pre_write_async(
                effective_task_id_var.get(),
                rel_posix,
                pre_write_bytes=raw,
                pre_write_existed=True,
                pre_write_mtime=existing_mtime,
                trigger="fs_write:patch",
            )
        try:
            self._jail.write_file_safe(rel_posix, updated_bytes, create_parents=False)
        except PathJailError as exc:
            raise ToolError(f"path_denied: {exc}") from exc
        out_patch: dict[str, Any] = {
            "ok": True,
            "action": "patch",
            "path": rel_posix,
            "replacements": occurrences if replace_all else 1,
            "bytes_written": len(updated_bytes),
            "before_sha256_16": _sha256_text(original),
            "after_sha256_16": _sha256_text(updated),
            "changed_files": [rel_posix],
        }
        if snapshot_id is not None:
            out_patch["snapshot_id"] = snapshot_id
        return out_patch

    @staticmethod
    def _atomic_write(target_path: Path, data: bytes) -> None:
        fd, tmp_name = tempfile.mkstemp(prefix=".gw_tmp_", dir=str(target_path.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
            os.replace(tmp_name, target_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def code_search(
        self,
        action: str = "grep",
        query: str = "",
        path: str = ".",
        glob_pattern: Optional[str] = None,
        regex: bool = False,
        case_sensitive: bool = True,
        max_results: int = 40,
    ) -> dict[str, Any]:
        """Search workspace text/filenames and perform code-intelligence queries (outline/symbol/references)."""
        act = str(action).strip().lower()
        if act not in ("grep", "glob", "outline", "symbol", "references"):
            raise ToolError(
                f"Unsupported code_search action {action!r}; "
                "expected 'grep', 'glob', 'outline', 'symbol', or 'references'"
            )

        cap = max(1, min(_parse_int_arg(max_results, "max_results"), MAX_SEARCH_RESULTS))
        try:
            resolved, rel_posix = self._jail.resolve(path, allow_root=True, must_exist=True)
        except (PathJailError, FileNotFoundError) as exc:
            raise ToolError(f"path_denied: {exc}") from exc

        if act == "outline":
            if resolved.is_file():
                return self.fs_read(action="outline", path=rel_posix)
            files = _iter_safe_workspace_files(self._jail, resolved)
            outlines: list[dict[str, Any]] = []
            for fpath, frel in files:
                if glob_pattern and not fnmatch.fnmatch(frel, glob_pattern) and not fnmatch.fnmatch(fpath.name, glob_pattern):
                    continue
                if fpath.suffix.lower() not in _EXT_LANG_MAP:
                    continue
                if fpath.stat().st_size > MAX_SEARCH_FILE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
                syms = extract_file_symbols(fpath, text)
                if syms:
                    for s in syms:
                        s["signature"] = redact_tool_output(s["signature"], redactor=self._redactor)
                    outlines.append({"path": frel, "symbols": syms[:50]})
                if len(outlines) >= cap:
                    break
            return {
                "ok": True,
                "action": "outline",
                "path": rel_posix,
                "file_count": len(outlines),
                "files": outlines,
            }

        if act == "glob":
            pattern = query.strip() or (glob_pattern or "*")
            base_files = (
                [(resolved, rel_posix)]
                if resolved.is_file()
                else _iter_safe_workspace_files(self._jail, resolved)
            )
            matched: list[str] = []
            for fpath, frel in base_files:
                if fnmatch.fnmatch(frel, pattern) or fnmatch.fnmatch(fpath.name, pattern):
                    matched.append(frel)
                    if len(matched) >= cap:
                        break
            return {
                "ok": True,
                "action": "glob",
                "path": rel_posix,
                "pattern": pattern,
                "count": len(matched),
                "matches": matched,
            }

        if not query.strip():
            raise ToolError(f"code_search(action={act!r}) requires a non-empty 'query'")

        candidate_files = (
            [(resolved, rel_posix)]
            if resolved.is_file()
            else _iter_safe_workspace_files(self._jail, resolved)
        )
        if glob_pattern:
            candidate_files = [
                (fp, fr)
                for fp, fr in candidate_files
                if fnmatch.fnmatch(fr, glob_pattern) or fnmatch.fnmatch(fp.name, glob_pattern)
            ]

        if act == "symbol":
            target_sym = query.strip()
            hits: list[dict[str, Any]] = []
            for fpath, frel in candidate_files:
                if fpath.suffix.lower() not in _EXT_LANG_MAP:
                    continue
                try:
                    if fpath.stat().st_size > MAX_SEARCH_FILE_BYTES:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lines = text.splitlines()
                for sym in extract_file_symbols(fpath, text):
                    if sym["name"] == target_sym or sym["qualified_name"] == target_sym:
                        s_ln = sym["start_line"]
                        e_ln = min(sym["end_line"], s_ln + 80)
                        snippet = "\n".join(lines[s_ln - 1 : e_ln])
                        hits.append(
                            {
                                "path": frel,
                                "kind": sym["kind"],
                                "name": sym["name"],
                                "qualified_name": sym["qualified_name"],
                                "start_line": s_ln,
                                "end_line": sym["end_line"],
                                "snippet": redact_tool_output(snippet, redactor=self._redactor),
                            }
                        )
                        if len(hits) >= cap:
                            break
                if len(hits) >= cap:
                    break
            return {
                "ok": True,
                "action": "symbol",
                "symbol": target_sym,
                "count": len(hits),
                "definitions": hits,
            }

        if act == "references":
            sym_name = query.strip()
            if not re.match(r"^[A-Za-z_$][A-Za-z0-9_$.]*$", sym_name):
                raise ToolError(f"Invalid symbol identifier for references search: {sym_name!r}")
            rx = re.compile(rf"\b{re.escape(sym_name)}\b")
            definitions: list[dict[str, Any]] = []
            references: list[dict[str, Any]] = []
            total = 0
            for fpath, frel in candidate_files:
                try:
                    if fpath.stat().st_size > MAX_SEARCH_FILE_BYTES:
                        continue
                    raw = fpath.read_bytes()
                    if _is_binary_bytes(raw):
                        continue
                    text = raw.decode("utf-8", errors="replace")
                except OSError:
                    continue
                def_lines = {
                    s["start_line"]
                    for s in extract_file_symbols(fpath, text)
                    if s["name"] == sym_name or s["qualified_name"] == sym_name
                }
                for line_no, line in enumerate(text.splitlines(), start=1):
                    if rx.search(line):
                        item = {
                            "path": frel,
                            "line": line_no,
                            "text": redact_tool_output(line.strip()[:240], redactor=self._redactor),
                        }
                        if line_no in def_lines:
                            definitions.append(item)
                        else:
                            references.append(item)
                        total += 1
                        if total >= cap:
                            break
                if total >= cap:
                    break
            return {
                "ok": True,
                "action": "references",
                "symbol": sym_name,
                "definition_count": len(definitions),
                "reference_count": len(references),
                "definitions": definitions,
                "references": references,
            }

        # act == "grep"
        if regex:
            flags = 0 if case_sensitive else re.IGNORECASE
            _check_regex_redos_safe(query)
            try:
                re.compile(query, flags)
            except re.error as exc:
                raise ToolError(f"Invalid regex pattern: {exc}") from exc
            # S12/N8: Execute regex matching in an isolated child process with a hard OS timeout
            # so single-line backtracking can always be interrupted and never holds the gateway GIL.
            matches, timed_out = _run_isolated_regex_grep(
                pattern=query,
                flags=flags,
                candidate_files=candidate_files,
                max_results=cap,
                timeout_s=self._search_timeout_s,
                redactor=self._redactor,
            )
            return {
                "ok": True,
                "action": "grep",
                "path": rel_posix,
                "query": query,
                "count": len(matches),
                "timed_out": timed_out,
                "matches": matches,
            }

        # Literal substring search (guaranteed linear time, zero backtracking).
        needle = query if case_sensitive else query.lower()
        deadline = time.monotonic() + self._search_timeout_s
        timed_out = False
        matches: list[dict[str, Any]] = []
        for fpath, frel in candidate_files:
            if time.monotonic() > deadline:
                timed_out = True
                break
            try:
                if fpath.stat().st_size > MAX_SEARCH_FILE_BYTES:
                    continue
                raw = fpath.read_bytes()
                if _is_binary_bytes(raw):
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                if (line_no & 63) == 0 and time.monotonic() > deadline:
                    timed_out = True
                    break
                scan_line = line[:MAX_SEARCH_LINE_CHARS]
                haystack = scan_line if case_sensitive else scan_line.lower()
                if needle in haystack:
                    # O3: Redact before truncating preview line
                    redacted_line = redact_tool_output(line.strip()[:1024], redactor=self._redactor)
                    matches.append(
                        {
                            "path": frel,
                            "line": line_no,
                            "text": redacted_line[:240],
                        }
                    )
                    if len(matches) >= cap:
                        break
            if len(matches) >= cap or timed_out:
                break

        return {
            "ok": True,
            "action": "grep",
            "path": rel_posix,
            "query": query,
            "count": len(matches),
            "timed_out": timed_out,
            "matches": matches,
        }
