"""Gemini page contract: selectors, protocol endpoints, and observable page states."""

from typing import Any, Dict, Iterable, Optional

PROTECTED_CONVERSATION_IDS: tuple[str, ...] = ()
EXPECTED_ACCOUNT: str = ""
FORBIDDEN_ACCOUNT_MARKERS: tuple[str, ...] = ()

ADAPTER = {
    "url": "https://gemini.google.com/app",
    "process_session_host": "geminiweb-pa.clients6.google.com",
    "process_session_path": "/v1/processSession",
    "task_button": "button[aria-pressed][jslog*='370080']",
    "chat_button": "button[aria-pressed][jslog*='370079']",
    "prompt": "[contenteditable='true'][data-placeholder], [contenteditable='true'][aria-label]",
    "model_button": "button[data-test-id='bard-mode-menu-button'], button[aria-label*='模式选择器']",
    "model_menu_item": ".cdk-overlay-container gem-menu-item[role='menuitemradio'], .cdk-overlay-container [role='menuitemradio']",
    "model_tier_aliases": {
        "neon": ("4 Neon", "Neon"),
        "hydrogen": ("4 Hydrogen", "Hydrogen"),
        "carbon": ("4 Carbon", "Carbon"),
    },
    "file_input_docs": "images-files-uploader input.hidden-file-input[type='file'], uploader input.hidden-file-input[type='file']:not([accept*='image'])",
    "file_input_media": "uploader input.hidden-file-input[type='file'][accept*='image'], input[type='file'][accept*='image']",
    "file_input_any": "input.hidden-file-input[type='file'], input[type='file']",
    "attach_chip": "uploader-file-preview, [data-test-id*='file-preview'], file-preview-chip, .file-preview-container, .attachment-chip",
    "attach_remove_button": "button[aria-label*='移除'], button[aria-label*='删除'], button[aria-label*='Remove'], button[aria-label*='Delete'], button[data-test-id*='remove']",
    "attach_error_markers": ("上传失败", "无法上传", "不支持", "超过上限", "upload failed", "couldn't upload", "unsupported file", "too large"),
    "attach_processing_markers": ("上传中", "处理中", "uploading", "processing"),
    "send_button": "button[aria-label*='发送'], button[aria-label*='Send']",
    "stop_button": "button[aria-label*='停止回答'], button[aria-label*='Stop']",
    "mic_button": "button[aria-label*='语音输入'], button[aria-label*='Microphone'], speech-dictation-mic-button",
    "sidebar_list": "conversations-list",
    "sidebar_item": "conversations-list gem-nav-list-item[data-test-id='conversation']",
    "sidebar_link": "a[href*='/app/']",
    "user_query": "user-query",
    "answer": "model-response",
    "answer_text": ".markdown-main-panel",
    "copy_button": "button[aria-label*='复制回答'], button[aria-label*='Copy response']",
    "code_copy": "button[aria-label*='复制代码'], button[aria-label*='Copy code']",
    "confirm_dialog": "mat-dialog-container, [role='dialog']",
    "confirm_phrases": ('Patch Workspace File(s)', 'Submit Async Job', 'Write Workspace File', 'Delete Workspace File'),
    "account_markers": (),
    "wrong_account_markers": FORBIDDEN_ACCOUNT_MARKERS,
    "captcha_markers": ('unusual traffic', 'verify you are human', '人机验证'),
    "quota_markers": ('you have reached your limit', '用量限额'),
    "protected_conversations": PROTECTED_CONVERSATION_IDS,
}


def build_adapter(
    *,
    expected_account: Optional[str] = None,
    forbidden_markers: Iterable[str] = (),
    protected_conversations: Iterable[str] = (),
) -> Dict[str, Any]:
    """Build a runtime copy of ADAPTER with configured account/protected guards."""
    adapter = dict(ADAPTER)
    exp = (expected_account or "").strip()
    adapter["account_markers"] = (exp,) if exp else ()
    adapter["wrong_account_markers"] = tuple(
        str(m).strip() for m in forbidden_markers if str(m).strip()
    )
    adapter["protected_conversations"] = tuple(
        str(p).strip() for p in protected_conversations if str(p).strip()
    )
    return adapter
