"""Prompt file loading (`--file`) and attachment upload (`--attach`) for page-cli (Spec 4.1.1 & 4.1.2).

Strict separation:
- `--file`: reads UTF-8 text as PROMPT body ONLY; never uploads an attachment.
- `--attach`: prechecks files locally BEFORE lock/CDP, then uploads via CDP `DOM.setFileInputFiles`
  on hidden `input[type=file]` (never opens OS file dialog, never passes through gateway, never logs
  file contents — only filename, size, SHA-256, count, elapsed).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import zipfile

from cli_anything.chrome.utils.cdp import CDPError, PageSession

from .adapter_gemini import ADAPTER
from .config import ResolvedConfig

VIDEO_EXTENSIONS = frozenset({".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"})
IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"})
AUDIO_EXTENSIONS = frozenset({".mp3", ".wav", ".m4a", ".ogg", ".flac", ".aac"})
ZIP_MAX_ENTRIES = 10
ZIP_MAX_BYTES = 100_000_000


class PromptFileError(RuntimeError):
    """Error loading `--file` prompt body (always exits 64)."""

    def __init__(self, message: str, *, reason: str = "prompt_file_invalid") -> None:
        super().__init__(message)
        self.classification = "usage"
        self.reason = reason


class AttachPrecheckError(RuntimeError):
    """Local precheck failure for `--attach` (always exits 64, zero lock/CDP/page actions)."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.classification = "attach_precheck_failed"
        self.reason = reason


class AttachRuntimeError(RuntimeError):
    """Page-side attachment failure (exits 3, never sends plain text)."""

    def __init__(
        self,
        message: str,
        *,
        classification: str = "attach_failed",
        reason: str = "upload_not_ready",
        cleanup_status: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.classification = classification
        self.reason = reason
        self.cleanup_status = cleanup_status


@dataclass(frozen=True)
class PromptFileResult:
    text: str
    byte_length: int
    sha256: str


@dataclass(frozen=True)
class AttachmentSpec:
    path: str
    name: str
    size_bytes: int
    sha256: str
    ext: str
    is_video: bool
    is_image: bool
    is_audio: bool
    duration_seconds: Optional[float] = None
    duration_unchecked: bool = False
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    def to_log_summary(self) -> Dict[str, Any]:
        """Sanitized metadata ONLY (never file contents, never upload URL)."""
        return {
            "name": self.name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "ext": self.ext,
            "is_video": self.is_video,
            "duration_seconds": self.duration_seconds,
            "duration_unchecked": self.duration_unchecked,
        }


# ---------------------------------------------------------------------------
# Section 4.1.1: `--file` (Prompt body ONLY, NOT an attachment)
# ---------------------------------------------------------------------------

def load_prompt_file(
    path: str,
    *,
    max_bytes: int = 1048576,
    stdin_stream: Any = None,
) -> PromptFileResult:
    """Read UTF-8 prompt text from file path or '-' (stdin). Fails closed with exit 64."""
    if path == "-":
        stream = stdin_stream if stdin_stream is not None else sys.stdin
        try:
            is_tty = bool(stream.isatty())
        except Exception:
            is_tty = False
        if is_tty:
            raise PromptFileError(
                "page-cli: --file - 不能从交互式终端(TTY)读取，请通过管道输入或指定文件路径。",
                reason="stdin_is_tty",
            )
        if hasattr(stream, "buffer"):
            raw_bytes = stream.buffer.read(max_bytes + 1)
        else:
            raw_text = stream.read(max_bytes + 1)
            raw_bytes = raw_text.encode("utf-8") if isinstance(raw_text, str) else bytes(raw_text)
    else:
        if not os.path.exists(path):
            raise PromptFileError(f"page-cli: --file 提示词文件不存在：{path}", reason="missing_file")
        if os.path.isdir(path):
            raise PromptFileError(f"page-cli: --file 路径是目录而不是文件：{path}", reason="is_directory")
        try:
            st = os.stat(path)
            if not stat.S_ISREG(st.st_mode):
                raise PromptFileError(f"page-cli: --file 不是普通文件：{path}", reason="not_regular_file")
            if st.st_size > max_bytes:
                raise PromptFileError(
                    f"page-cli: --file 提示词文件超过上限 {max_bytes} 字节（实际 {st.st_size} 字节）。"
                    "注意：--file 只把文件内容当问题正文，不上传附件；上传附件请用 --attach。",
                    reason="prompt_file_too_large",
                )
            with open(path, "rb") as f:
                raw_bytes = f.read(max_bytes + 1)
        except OSError as exc:
            raise PromptFileError(f"page-cli: 读取 --file 失败 ({exc})", reason="read_error") from exc

    if len(raw_bytes) > max_bytes:
        raise PromptFileError(
            f"page-cli: --file 提示词正文超过上限 {max_bytes} 字节。",
            reason="prompt_file_too_large",
        )

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PromptFileError(
            f"page-cli: --file 必须是 UTF-8 文本文件 ({exc})；上传二进制/媒体附件请使用 --attach。",
            reason="non_utf8",
        ) from exc

    # Strip UTF-8 BOM and normalize CRLF -> LF
    if decoded.startswith("\ufeff"):
        decoded = decoded[1:]
    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.strip():
        raise PromptFileError(
            "page-cli: --file 提示词文件为空或仅含空白/BOM，未发送。",
            reason="empty_prompt_file",
        )

    digest = hashlib.sha256(raw_bytes).hexdigest()
    return PromptFileResult(text=normalized, byte_length=len(raw_bytes), sha256=digest)


# ---------------------------------------------------------------------------
# Section 4.1.2: `--attach` local precheck
# ---------------------------------------------------------------------------

def _is_unc_path(raw_path: str) -> bool:
    s = (raw_path or "").strip()
    return s.startswith("\\\\") or s.startswith("//")


def _is_symlink_or_reparse(path: str) -> bool:
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
    except OSError:
        return False
    return False


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _probe_video_duration_ffprobe(path: str) -> Tuple[Optional[float], bool]:
    """Return (duration_seconds_or_None, ffprobe_available)."""
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return None, False
    try:
        res = subprocess.run(
            [
                ffprobe,
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=noprint_wrappers=1:nokey=1",
                path,
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return float(res.stdout.strip()), True
    except Exception:
        pass
    return None, True


def _validate_zip_file(path: str, size_bytes: int) -> None:
    if size_bytes > ZIP_MAX_BYTES:
        raise AttachPrecheckError(
            f"page-cli: ZIP 附件 {os.path.basename(path)} 超过 100,000,000 字节上限。",
            reason="too_large",
        )
    try:
        with zipfile.ZipFile(path, "r") as zf:
            entries = [info for info in zf.infolist() if not info.is_dir()]
            if len(entries) > ZIP_MAX_ENTRIES:
                raise AttachPrecheckError(
                    f"page-cli: ZIP 附件 {os.path.basename(path)} 含 {len(entries)} 个文件，超过上限 {ZIP_MAX_ENTRIES}。",
                    reason="count_exceeded",
                )
            for info in entries:
                entry_ext = os.path.splitext(info.filename)[1].lower()
                if entry_ext in VIDEO_EXTENSIONS or entry_ext in AUDIO_EXTENSIONS:
                    raise AttachPrecheckError(
                        f"page-cli: ZIP 附件 {os.path.basename(path)} 不得包含视频或音频条目 ({os.path.basename(info.filename)})。",
                        reason="type_rejected",
                    )
    except AttachPrecheckError:
        raise
    except (zipfile.BadZipFile, OSError) as exc:
        raise AttachPrecheckError(
            f"page-cli: ZIP 附件 {os.path.basename(path)} 无法解析 ({exc})。",
            reason="type_rejected",
        ) from exc


def precheck_attachments(
    paths: Sequence[str],
    cfg: ResolvedConfig,
    *,
    probe_duration_fn: Callable[[str], Tuple[Optional[float], bool]] = _probe_video_duration_ffprobe,
) -> Tuple[List[AttachmentSpec], List[str]]:
    """Run all Spec 4.1.2 local prechecks BEFORE acquiring lock or touching CDP.

    Returns (deduped_specs, warnings). Raises AttachPrecheckError (exit 64) on any violation.
    """
    if not paths:
        return [], []

    allowed_exts = frozenset(ext.lower() for ext in cfg.attach_allowed_extensions)
    seen_norm: set[str] = set()
    specs: List[AttachmentSpec] = []
    warnings: List[str] = []
    total_bytes = 0

    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            raise AttachPrecheckError("page-cli: --attach 路径不能为空。", reason="missing_file")
        if _is_unc_path(raw):
            raise AttachPrecheckError(f"page-cli: 拒绝 UNC 网络路径附件：{raw}", reason="unc_path_rejected")
        if not os.path.lexists(raw):
            raise AttachPrecheckError(f"page-cli: 附件文件不存在：{raw}", reason="missing_file")
        if _is_symlink_or_reparse(raw):
            raise AttachPrecheckError(
                f"page-cli: 拒绝符号链接或重解析点附件：{raw}",
                reason="symlink_rejected",
            )
        abs_path = os.path.abspath(raw)
        norm_key = os.path.normcase(abs_path)
        if norm_key in seen_norm:
            continue
        seen_norm.add(norm_key)

        try:
            st = os.stat(abs_path)
        except OSError as exc:
            raise AttachPrecheckError(f"page-cli: 无法访问附件：{raw} ({exc})", reason="missing_file") from exc
        if not stat.S_ISREG(st.st_mode):
            raise AttachPrecheckError(
                f"page-cli: 附件必须是普通文件（拒绝目录/设备/管道）：{raw}",
                reason="missing_file",
            )

        name = os.path.basename(abs_path)
        ext = os.path.splitext(name)[1].lower()
        if not ext or ext not in allowed_exts:
            raise AttachPrecheckError(
                f"page-cli: 附件类型不支持 ({name}，扩展名 {ext or '无'})；允许扩展名：{', '.join(sorted(allowed_exts))}。",
                reason="type_rejected",
            )

        size_bytes = int(st.st_size)
        is_video = ext in VIDEO_EXTENSIONS
        is_image = ext in IMAGE_EXTENSIONS
        is_audio = ext in AUDIO_EXTENSIONS

        max_single = cfg.attach_max_video_bytes if is_video else cfg.attach_max_file_bytes
        if size_bytes > max_single:
            kind_lbl = "视频" if is_video else "文件"
            raise AttachPrecheckError(
                f"page-cli: {kind_lbl}附件 {name} 大小 {size_bytes} 字节超过单文件上限 {max_single} 字节。",
                reason="too_large",
            )

        total_bytes += size_bytes
        if total_bytes > cfg.attach_max_total_bytes:
            raise AttachPrecheckError(
                f"page-cli: 附件总大小 {total_bytes} 字节超过本机保护上限 {cfg.attach_max_total_bytes} 字节（本机保护上限，非网页限额）。",
                reason="too_large",
            )

        if ext == ".zip":
            _validate_zip_file(abs_path, size_bytes)

        duration_s: Optional[float] = None
        duration_unchecked = False
        file_warnings: List[str] = []
        if is_video:
            duration_s, ffprobe_ok = probe_duration_fn(abs_path)
            if not ffprobe_ok:
                duration_unchecked = True
                warnings.append(f"attach_duration_unchecked: ffprobe 不可用，跳过视频时长预检 ({name})")
            elif duration_s is not None:
                if duration_s > cfg.attach_max_video_duration_seconds:
                    raise AttachPrecheckError(
                        f"page-cli: 视频附件 {name} 时长 {int(duration_s)}s 超过上限 {cfg.attach_max_video_duration_seconds}s。",
                        reason="too_large",
                    )
                if duration_s > 300:
                    w_msg = f"视频附件 {name} 时长 {int(duration_s)}s (>300s)：免费档可能只允许 5 分钟。"
                    file_warnings.append(w_msg)
                    warnings.append(w_msg)

        digest = _sha256_file(abs_path)
        specs.append(
            AttachmentSpec(
                path=abs_path,
                name=name,
                size_bytes=size_bytes,
                sha256=digest,
                ext=ext,
                is_video=is_video,
                is_image=is_image,
                is_audio=is_audio,
                duration_seconds=duration_s,
                duration_unchecked=duration_unchecked,
                warnings=tuple(file_warnings),
            )
        )

    if len(specs) > cfg.attach_max_files:
        raise AttachPrecheckError(
            f"page-cli: 附件去重后共 {len(specs)} 个，超过上限 {cfg.attach_max_files} 个。",
            reason="count_exceeded",
        )

    return specs, warnings


# ---------------------------------------------------------------------------
# Section 4.1.2: Page-side CDP upload, chip readiness, and cleanup
# ---------------------------------------------------------------------------

def _normalize_chip_filename(name: str) -> str:
    return " ".join((name or "").strip().split()).lower()


def _query_file_input_node_id(session: PageSession, selector_list: str) -> Optional[int]:
    doc = session.send("DOM.getDocument", {"depth": -1, "pierce": True})
    root_id = (doc.get("root") or {}).get("nodeId")
    if not root_id:
        return None
    for sel in [s.strip() for s in selector_list.split(",") if s.strip()]:
        try:
            res = session.send("DOM.querySelector", {"nodeId": root_id, "selector": sel})
            nid = (res or {}).get("nodeId")
            if nid and int(nid) > 0:
                return int(nid)
        except CDPError:
            continue
    return None


def _probe_attach_chips(session: PageSession) -> Dict[str, Any]:
    expr = (
        """(() => {
      const a = %s;
      const chipEls = Array.from(document.querySelectorAll(a.attach_chip));
      const chips = chipEls.map(el => {
        const text = (el.textContent || '').replace(/\\s+/g, ' ').trim();
        const aria = el.getAttribute('aria-label') || '';
        const title = el.getAttribute('title') || '';
        const busy = el.getAttribute('aria-busy') === 'true'
          || !!el.querySelector('[role="progressbar"], mat-progress-spinner, mat-progress-bar, [aria-busy="true"]');
        const lower = (text + ' ' + aria).toLowerCase();
        const hasError = a.attach_error_markers.some(m => lower.includes(m.toLowerCase()))
          || !!el.querySelector('[role="alert"], .error, .upload-error');
        const processing = a.attach_processing_markers.some(m => lower.includes(m.toLowerCase()));
        return { text, aria, title, busy, hasError, processing };
      });
      const bodyLower = (document.body?.textContent || '').toLowerCase();
      const pageUploadError = a.attach_error_markers.some(m => bodyLower.includes(m.toLowerCase()));
      const sendBtn = document.querySelector(a.send_button);
      const sendDisabled = sendBtn ? (!!sendBtn.disabled || sendBtn.getAttribute('aria-disabled') === 'true') : false;
      return {
        chips,
        pageUploadError,
        sendPresent: !!sendBtn,
        sendDisabled
      };
    })()"""
        % json.dumps(ADAPTER, ensure_ascii=False)
    )
    res = session.evaluate(expr, await_promise=True)
    if not isinstance(res, dict):
        raise CDPError("attach chip probe returned non-dict")
    return res


def cleanup_attachments_cdp(session: PageSession) -> Tuple[bool, str]:
    """Attempt to clear composer text and remove uploaded attachment chips (NEVER clicks send)."""
    try:
        res = session.evaluate(
            """(() => {
          const a = %s;
          const prompt = document.querySelector(a.prompt);
          if (prompt && (prompt.textContent || '').trim()) {
            prompt.textContent = '';
          }
          const chips = Array.from(document.querySelectorAll(a.attach_chip));
          let clicked = 0;
          for (const chip of chips) {
            const btn = chip.querySelector(a.attach_remove_button);
            if (btn) { btn.click(); clicked += 1; }
          }
          const remaining = document.querySelectorAll(a.attach_chip).length;
          return { clicked, remaining };
        })()"""
            % json.dumps(ADAPTER, ensure_ascii=False),
            await_promise=True,
        )
        if isinstance(res, dict) and int(res.get("remaining", 0)) == 0:
            return True, "ok"
        # Wait briefly and recheck after click
        time.sleep(0.3)
        rem = session.evaluate(
            f"document.querySelectorAll({json.dumps(ADAPTER['attach_chip'])}).length",
            await_promise=True,
        )
        if int(rem or 0) == 0:
            return True, "ok"
        return False, f"remaining_chips={rem}"
    except Exception as exc:
        return False, str(exc)


def upload_attachments_cdp(
    session: PageSession,
    specs: Sequence[AttachmentSpec],
    cfg: ResolvedConfig,
    *,
    progress_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    """Upload prechecked attachments via CDP DOM.setFileInputFiles and wait for chip readiness.

    On any failure: attempts cleanup and raises AttachRuntimeError (exit 3), NEVER sends plain text.
    """
    if not specs:
        return {"uploaded": 0, "elapsed_seconds": 0.0, "files": []}

    t0 = monotonic_fn()
    try:
        session.send("DOM.enable")
    except CDPError as exc:
        raise AttachRuntimeError(
            f"page-cli: 页面适配器失效：DOM.enable 失败 ({exc})，未发送。",
            classification="adapter_broken",
            reason="attach_selector_missing",
        ) from exc

    media_paths = [s.path for s in specs if s.is_image or s.is_video]
    doc_paths = [s.path for s in specs if not (s.is_image or s.is_video)]

    groups: List[Tuple[str, List[str]]] = []
    if doc_paths:
        groups.append((ADAPTER["file_input_docs"], doc_paths))
    if media_paths:
        groups.append((ADAPTER["file_input_media"], media_paths))

    for sel_list, file_paths in groups:
        node_id = _query_file_input_node_id(session, sel_list)
        if not node_id:
            node_id = _query_file_input_node_id(session, ADAPTER["file_input_any"])
        if not node_id:
            raise AttachRuntimeError(
                "page-cli: 页面适配器失效：找不到隐藏的 input[type=file] 上传选择器，整条未发送。",
                classification="adapter_broken",
                reason="attach_selector_missing",
            )
        try:
            session.send("DOM.setFileInputFiles", {"nodeId": node_id, "files": file_paths})
        except CDPError as exc:
            clean_ok, clean_detail = cleanup_attachments_cdp(session)
            if progress_cb:
                progress_cb("attach_cleanup", {"status": "ok" if clean_ok else "attach_cleanup_failed", "detail": clean_detail})
            raise AttachRuntimeError(
                f"page-cli: 附件注入失败 ({exc})，整条未发送。",
                classification="attach_failed",
                reason="attach_cleanup_failed" if not clean_ok else "upload_not_ready",
                cleanup_status="ok" if clean_ok else "attach_cleanup_failed",
            ) from exc

    if progress_cb:
        progress_cb(
            "attach_injected",
            {"count": len(specs), "files": [s.to_log_summary() for s in specs]},
        )

    expected_names = [_normalize_chip_filename(s.name) for s in specs]
    has_video = any(s.is_video for s in specs)
    deadline = monotonic_fn() + float(cfg.attach_ready_timeout_seconds)

    while True:
        try:
            probe = _probe_attach_chips(session)
        except CDPError as exc:
            clean_ok, _ = cleanup_attachments_cdp(session)
            raise AttachRuntimeError(
                f"page-cli: 附件状态探针失败 ({exc})，整条未发送。",
                classification="attach_failed",
                reason="attach_cleanup_failed" if not clean_ok else "upload_not_ready",
                cleanup_status="ok" if clean_ok else "attach_cleanup_failed",
            ) from exc

        chips = probe.get("chips") if isinstance(probe.get("chips"), list) else []
        if probe.get("pageUploadError") or any(c.get("hasError") for c in chips):
            clean_ok, clean_detail = cleanup_attachments_cdp(session)
            if progress_cb:
                progress_cb("attach_cleanup", {"status": "ok" if clean_ok else "attach_cleanup_failed", "detail": clean_detail})
            raise AttachRuntimeError(
                "page-cli: 页面报告附件上传错误，整条未发送（不发送纯文本）。"
                + ("" if clean_ok else " 警告：自动清理附件失败，请人工检查浏览器页面。"),
                classification="attach_failed",
                reason="attach_cleanup_failed" if not clean_ok else "upload_not_ready",
                cleanup_status="ok" if clean_ok else "attach_cleanup_failed",
            )

        if len(chips) == len(specs):
            any_busy = any(c.get("busy") or c.get("processing") for c in chips)
            if not any_busy and (not has_video or not probe.get("sendDisabled")):
                # Verify every expected filename matches a chip (normalized exact/stem match)
                chip_haystacks = [
                    _normalize_chip_filename(
                        f"{c.get('text', '')} {c.get('aria', '')} {c.get('title', '')}"
                    )
                    for c in chips
                ]
                matched_indices: set[int] = set()
                all_matched = True
                for exp_name in expected_names:
                    found_idx = None
                    for idx, hay in enumerate(chip_haystacks):
                        if idx in matched_indices:
                            continue
                        if exp_name in hay:
                            found_idx = idx
                            break
                    if found_idx is None:
                        all_matched = False
                        break
                    matched_indices.add(found_idx)

                if all_matched:
                    elapsed = round(monotonic_fn() - t0, 3)
                    if progress_cb:
                        progress_cb(
                            "attach_ready",
                            {
                                "count": len(specs),
                                "elapsed_seconds": elapsed,
                                "files": [s.to_log_summary() for s in specs],
                            },
                        )
                    return {
                        "uploaded": len(specs),
                        "elapsed_seconds": elapsed,
                        "files": [s.to_log_summary() for s in specs],
                    }
                # Wrong chip names while not busy -> chip_mismatch
                if monotonic_fn() >= deadline:
                    clean_ok, clean_detail = cleanup_attachments_cdp(session)
                    if progress_cb:
                        progress_cb("attach_cleanup", {"status": "ok" if clean_ok else "attach_cleanup_failed", "detail": clean_detail})
                    raise AttachRuntimeError(
                        "page-cli: 页面附件 chip 名称与待发文件不匹配，整条未发送。"
                        + ("" if clean_ok else " 警告：自动清理附件失败，请人工检查浏览器页面。"),
                        classification="attach_failed",
                        reason="attach_cleanup_failed" if not clean_ok else "chip_mismatch",
                        cleanup_status="ok" if clean_ok else "attach_cleanup_failed",
                    )

        if monotonic_fn() >= deadline:
            clean_ok, clean_detail = cleanup_attachments_cdp(session)
            if progress_cb:
                progress_cb("attach_cleanup", {"status": "ok" if clean_ok else "attach_cleanup_failed", "detail": clean_detail})
            reason = "chip_mismatch" if len(chips) == len(specs) else "upload_not_ready"
            raise AttachRuntimeError(
                f"page-cli: 附件在 {cfg.attach_ready_timeout_seconds}s 内未就绪（期望 {len(specs)} 个，实际 {len(chips)} 个），整条未发送。"
                + ("" if clean_ok else " 警告：自动清理附件失败，请人工检查浏览器页面。"),
                classification="attach_failed",
                reason="attach_cleanup_failed" if not clean_ok else reason,
                cleanup_status="ok" if clean_ok else "attach_cleanup_failed",
            )

        sleep_fn(0.25)
