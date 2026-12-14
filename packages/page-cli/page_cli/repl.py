"""Interactive REPL shell for page-cli & gemini-page-cli.exe (Spec Section 8).

Design invariants:
- Every REPL slash action delegates to the exact same one-shot CLI logic; no duplicate semantics.
- Strictly refuses `/setup`, `/pair`, `/start`, `/stop`, `/perms <mode>` inside the shell.
- Status line is strictly read-only, refreshed lazily (<= 1 per 2s), never estimates quota.
- Pending attachments live only in memory; cleared on successful send, kept on failure,
  discarded with a warning on exit (never written to disk).
- Default exit (`/quit`, `/exit`, Ctrl-D) does NOT stop gateway or Chrome; `--stop` only stops
  shell-managed processes with explicit confirmation.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from .addon_readonly import (
    read_gateway_addon_snapshot,
    run_logs,
    run_model_readonly,
    run_quota,
    run_sessions,
)
from .addon_writes import (
    resolve_rollback_snapshot_id,
    run_model_switch,
    run_new_conversation,
    run_queue_clear,
    run_rollback,
)
from .attach import AttachmentSpec, AttachPrecheckError, precheck_attachments
from .config import ResolvedConfig
from .readonly_ops import (
    run_diff,
    run_doctor,
    run_list,
    run_perms,
    run_queue_view,
    run_status,
    run_tools,
)
from .state_store import (
    StateStoreError,
    inspect_queue_state,
    read_last_task,
    resolve_continue_last,
    rfc3339_now,
)
from .target_selector import (
    TargetSelectionError,
    assert_not_protected,
    extract_conversation_id,
    parse_continue_target,
)

EXIT_OK = 0
EXIT_ERROR = 3
EXIT_USAGE = 64

FORBIDDEN_REPL_COMMANDS = frozenset({"/setup", "/pair", "/start", "/stop"})

SHELL_LOG_MAX_BYTES = 5 * 1024 * 1024
SHELL_LOG_BACKUPS = 3


def append_shell_log(
    home_dir: str,
    event: str,
    *,
    level: str = "info",
    task_id: Optional[str] = None,
    reason: Optional[str] = None,
) -> None:
    """Append a sanitized event to `<page-cli home>/logs/shell.log` (5MB x 3 rotation, zero prompt/answer/secrets)."""
    log_dir = os.path.join(os.path.abspath(home_dir), "logs")
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, "shell.log")
    record = {
        "ts": rfc3339_now(),
        "event": str(event),
        "level": str(level),
        "task_id": str(task_id) if task_id else None,
        "reason": str(reason) if reason else None,
    }
    raw = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        if os.path.exists(path) and os.path.getsize(path) + len(raw) > SHELL_LOG_MAX_BYTES:
            oldest = f"{path}.{SHELL_LOG_BACKUPS}"
            if os.path.exists(oldest):
                try:
                    os.unlink(oldest)
                except OSError:
                    pass
            for idx in range(SHELL_LOG_BACKUPS - 1, 0, -1):
                src = f"{path}.{idx}"
                dst = f"{path}.{idx + 1}"
                if os.path.exists(src):
                    os.replace(src, dst)
            os.replace(path, f"{path}.1")
        with open(path, "ab") as f:
            f.write(raw)
    except OSError:
        pass


def copy_text_to_clipboard(text: str) -> Tuple[bool, str]:
    if not text:
        return False, "没有可复制的上一条回答。"
    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["clip"],
                input=text.encode("utf-16-le"),
                capture_output=True,
                check=False,
                timeout=5,
            )
            return (proc.returncode == 0, "已复制到剪贴板。" if proc.returncode == 0 else "clip 失败。")
        if sys.platform == "darwin":
            proc = subprocess.run(["pbcopy"], input=text.encode("utf-8"), capture_output=True, check=False, timeout=5)
            return (proc.returncode == 0, "已复制到剪贴板。" if proc.returncode == 0 else "pbcopy 失败。")
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            try:
                proc = subprocess.run(cmd, input=text.encode("utf-8"), capture_output=True, check=False, timeout=5)
                if proc.returncode == 0:
                    return True, "已复制到剪贴板。"
            except FileNotFoundError:
                continue
        return False, "未找到可用剪贴板工具。"
    except Exception as exc:
        return False, f"复制失败：{exc}"


def _enable_windows_vt() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong(0)
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    except Exception:
        return False


class ReplSession:
    """Stateful REPL shell controller (Spec Section 8)."""

    def __init__(
        self,
        cfg: ResolvedConfig,
        *,
        mode: Optional[str] = None,
        timeout: Optional[int] = None,
        target_id: Optional[str] = None,
        status_line: Optional[bool] = None,
        invoke_ask_fn: Optional[Callable[[List[str]], Tuple[int, str, str]]] = None,
        stop_shell_services_fn: Optional[Callable[[bool], Tuple[bool, str]]] = None,
        auto_stop_on_exit: bool = False,
        ctrl_c_exits_on_empty: bool = False,
        out_stream: Optional[TextIO] = None,
        err_stream: Optional[TextIO] = None,
    ) -> None:
        self.cfg = cfg
        self.mode = mode or cfg.mode
        self.timeout = timeout or cfg.timeout_seconds
        self.target_id = target_id
        self.status_line = cfg.repl_status_line if status_line is None else bool(status_line)
        self.invoke_ask_fn = invoke_ask_fn
        self.stop_shell_services_fn = stop_shell_services_fn
        self.auto_stop_on_exit = bool(auto_stop_on_exit)
        self.ctrl_c_exits_on_empty = bool(ctrl_c_exits_on_empty)
        self.out = out_stream if out_stream is not None else sys.stdout
        self.err = err_stream if err_stream is not None else sys.stderr

        self.current_conv_url: Optional[str] = None
        self.pending_attachments: List[AttachmentSpec] = []
        self.last_answer: Optional[str] = None
        self.history: List[str] = []
        self._last_status_refresh: float = 0.0
        self._cached_model: str = "?"
        self._cached_perms: str = "?"
        self._cached_quota: str = "unknown"
        self._initial_perms_sig: Optional[str] = None
        self._config_changed: bool = False
        self._running: bool = True
        self._exit_code: int = 0

        self._load_history()

    def _println(self, text: str) -> None:
        self.out.write(text + "\n")
        self.out.flush()

    def _errln(self, text: str) -> None:
        self.err.write(text + "\n")
        self.err.flush()

    def _load_history(self) -> None:
        if not self.cfg.repl_persist_history or self.cfg.repl_history_limit <= 0:
            return
        try:
            if os.path.isfile(self.cfg.history_file):
                lines = open(self.cfg.history_file, "r", encoding="utf-8", errors="replace").read().splitlines()
                self.history = lines[-self.cfg.repl_history_limit :]
        except OSError:
            pass

    def _record_history(self, line: str) -> None:
        clean = line.strip()
        if not clean or not self.cfg.repl_persist_history or self.cfg.repl_history_limit <= 0:
            return
        self.history.append(clean)
        if len(self.history) > self.cfg.repl_history_limit:
            self.history = self.history[-self.cfg.repl_history_limit :]
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.cfg.history_file)), exist_ok=True)
            with open(self.cfg.history_file, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(self.history) + "\n")
        except OSError:
            pass

    def refresh_status_cache(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_status_refresh) < 2.0:
            return
        self._last_status_refresh = now
        try:
            gw_snap = read_gateway_addon_snapshot(self.cfg, timeout=0.6)
            p_mode = str((gw_snap.get("permissions") or {}).get("mode") or "?")
            e_mode = str((gw_snap.get("entry") or {}).get("mode") or "local")
            sig = f"{p_mode}|{e_mode}"
            if self._initial_perms_sig is None:
                self._initial_perms_sig = sig
            elif sig != self._initial_perms_sig:
                self._config_changed = True
                self._initial_perms_sig = sig
            self._cached_perms = p_mode
        except Exception:
            self._cached_perms = "?"

    def format_prompt(self) -> str:
        self.refresh_status_cache()
        held_prefix = ""
        try:
            q = inspect_queue_state(self.cfg.lock_dir)
            if q.get("queue_held") and q.get("task_id"):
                held_prefix = f"HELD {str(q['task_id'])[:8]}"
        except Exception:
            pass
        mode_tag = held_prefix or self.mode
        conv_tail = extract_conversation_id(self.current_conv_url or "") or "-"
        if len(conv_tail) > 10:
            conv_tail = conv_tail[:10]
        changed_tag = " [config_changed]" if self._config_changed else ""
        att_tag = f" attach={len(self.pending_attachments)}" if self.pending_attachments else ""
        if not self.status_line:
            return f"page-cli[{mode_tag}]{changed_tag} > "
        return (
            f"page-cli[{mode_tag}] model={self._cached_model} perms={self._cached_perms} "
            f"conv={conv_tail} quota={self._cached_quota}{att_tag}{changed_tag} > "
        )

    def _run_ask_text(
        self,
        prompt_text: str,
        *,
        continue_arg: Optional[str] = None,
    ) -> int:
        # Refresh last_task before sending so one-shot asks share state cleanly (Spec 7.7)
        _ = read_last_task(self.cfg.lock_dir)
        args: List[str] = ["ask", "--json", "--mode", self.mode, "--timeout", str(self.timeout)]
        if self.target_id:
            args.extend(["--target-id", self.target_id])
        eff_continue = continue_arg
        if eff_continue is None and self.current_conv_url:
            eff_continue = self.current_conv_url
        if eff_continue:
            args.extend(["--continue", eff_continue])
        for spec in self.pending_attachments:
            args.extend(["--attach", spec.path])
        args.append(prompt_text)

        if self.invoke_ask_fn is None:
            from click.testing import CliRunner
            from .cli import cli

            # Execute via in-process CLI invocation sharing exact one-shot semantics
            runner = CliRunner()
            res = runner.invoke(cli, args, catch_exceptions=False)
            rc, out_s, err_s = res.exit_code, res.stdout, res.stderr
        else:
            rc, out_s, err_s = self.invoke_ask_fn(args)

        parsed: Optional[Dict[str, Any]] = None
        if out_s and out_s.strip():
            try:
                parsed = json.loads(out_s.strip().splitlines()[-1])
            except ValueError:
                parsed = None

        if rc == 0 and isinstance(parsed, dict) and parsed.get("state") == "done":
            ans = str(parsed.get("answer") or "")
            self.last_answer = ans
            self._println(ans)
            conv_url = parsed.get("conversation_url")
            if isinstance(conv_url, str) and extract_conversation_id(conv_url):
                self.current_conv_url = conv_url
            self.pending_attachments.clear()
            return 0

        # Error or UNKNOWN: do NOT update cursor, keep pending attachments and report!
        err_msg = (parsed or {}).get("error") if isinstance(parsed, dict) else (err_s.strip() or f"ask exited with code {rc}")
        self._errln(str(err_msg))
        if self.pending_attachments:
            self._errln("待发附件已保留（发送失败未清空）：")
            for sp in self.pending_attachments:
                self._errln(f"  - {sp.name} ({sp.size_bytes} B, sha256={sp.sha256[:16]}...)")
        return rc

    def handle_line(
        self,
        raw_line: str,
        *,
        confirm_fn: Optional[Callable[[str], str]] = None,
    ) -> int:
        """Process one complete user line (slash command or prompt). Returns exit/status code."""
        if not raw_line.strip():
            if self.pending_attachments:
                self._errln("page-cli: 当前有待发附件，但问题为空；请输入问题文本后再发送（仅附件无文本不发送）。")
            return 0

        self._record_history(raw_line)

        # Leading `//` sends literal prompt starting with `/` (Spec 8.2)
        if raw_line.startswith("//"):
            return self._run_ask_text(raw_line[1:])

        # Non-slash -> ask
        if not raw_line.startswith("/"):
            return self._run_ask_text(raw_line)

        # Slash command parsing (preserve Windows backslash paths)
        try:
            raw_parts = shlex.split(raw_line, posix=(os.name != "nt"))
            parts = [
                p[1:-1] if (os.name == "nt" and len(p) >= 2 and p[0] == p[-1] and p[0] in ("'", '"')) else p
                for p in raw_parts
            ]
        except ValueError as exc:
            self._errln(f"page-cli: 命令解析失败 ({exc})。")
            return EXIT_USAGE
        if not parts:
            return 0
        cmd = parts[0].lower()
        rest = parts[1:]

        # Forbidden shell commands (Spec 8.3)
        if cmd in FORBIDDEN_REPL_COMMANDS:
            gw_bin = ".\\gemini-gateway.exe" if getattr(sys, "frozen", False) else "gemini-gateway"
            self._errln(
                f"page-cli: 壳内不提供 {cmd}（生命周期/入口/一次性配对码操作请使用一次性命令 `{gw_bin} {cmd.lstrip('/')}`）。"
            )
            return EXIT_USAGE

        if cmd == "/help":
            exit_desc = (
                "退出壳并自动关闭本次启动的专用 Chrome 与本地网关（chrome-profile 保留）"
                if self.auto_stop_on_exit
                else "退出壳（默认不停后台常驻服务；--stop 仅停壳管理的进程）"
            )
            self._println(
                "可用壳内命令：\n"
                "  /help                     显示帮助\n"
                "  /status                   只读状态快照\n"
                "  /doctor [--timeout N]     分段自检\n"
                "  /new [--new-tab] [--mode task|chat]  新开对话\n"
                "  /sessions [--limit N]     最近可见对话\n"
                "  /list [--limit N]         兼容低层对话列表\n"
                "  /resume <id|last>         设置当前续接游标（无页面动作）\n"
                "  /continue <id|last> <文本> 续接并发送一轮\n"
                "  /model [neon|hydrogen|carbon|keep]  显示或切换模型\n"
                "  /quota                    诚实额度三档\n"
                "  /attach <path...> | list | clear    管理下一条待发附件\n"
                "  /perms                    权限只读视图（改档请用 gemini-gateway perms）\n"
                "  /tools [name]             网关工具目录\n"
                "  /diff [--task ID] [--stat] 任务差异\n"
                "  /logs [--tail N] [--tool NAME] [--failed]  脱敏日志\n"
                "  /queue [--clear]          单飞队列状态/人工清队\n"
                "  /rollback [--task ID]     任务回滚\n"
                "  /copy                     复制上一条回答到剪贴板\n"
                f"  /quit | /exit [--stop]    {exit_desc}\n"
                "提示：行首 // 发送字面 / 开头的问题；行尾 \\ 续行。"
            )
            return 0

        if cmd in ("/quit", "/exit"):
            do_stop = "--stop" in rest
            yes_flag = "--yes" in rest
            if self.pending_attachments:
                self._errln(f"page-cli: 警告：丢弃 {len(self.pending_attachments)} 个未发送的待发附件（未写盘）。")
                self.pending_attachments.clear()
            if self.auto_stop_on_exit:
                if self.stop_shell_services_fn is not None:
                    ok_s, msg_s = self.stop_shell_services_fn(True)
                    self._println(msg_s)
                    if not ok_s:
                        self._errln("page-cli: 部分受管服务停止失败。")
                else:
                    self._println("已退出壳。")
            elif do_stop:
                if not yes_flag:
                    if confirm_fn is None:
                        self._errln("page-cli: /exit --stop 需要确认；取消停止。")
                        return EXIT_USAGE
                    ans = (confirm_fn("确认停止本壳启动的受管服务？（不会杀复用进程）输入 STOP 确认：") or "").strip()
                    if ans != "STOP":
                        self._errln("page-cli: 确认短语不匹配，未停止服务。")
                        return EXIT_USAGE
                if self.stop_shell_services_fn is not None:
                    ok_s, msg_s = self.stop_shell_services_fn(True)
                    self._println(msg_s)
                    if not ok_s:
                        self._errln("page-cli: 部分受管服务停止失败。")
                else:
                    gw_bin = ".\\gemini-gateway.exe" if getattr(sys, "frozen", False) else "gemini-gateway"
                    self._println(f"当前 REPL 会话未关联受管后台服务，无可停服务（如需停服务请运行 `{gw_bin} stop`）。")
            else:
                gw_bin = ".\\gemini-gateway.exe" if getattr(sys, "frozen", False) else "gemini-gateway"
                cli_bin = ".\\gemini-page-cli.exe" if getattr(sys, "frozen", False) else "gemini-page-cli"
                self._println(f"已退出壳；后台常驻网关与 Chrome 保持运行（如需停止，请运行 `{gw_bin} stop --yes` 或 `{cli_bin} stop --yes`）。")
            try:
                q = inspect_queue_state(self.cfg.lock_dir)
                if q.get("queue_held") and q.get("task_id"):
                    self._errln(f"提示：队列仍由 task {q['task_id']} 持有；下次发送仍会被拒绝。")
            except Exception:
                pass
            append_shell_log(self.cfg.home_dir, "shell_exit", reason="auto_stop" if self.auto_stop_on_exit else ("stop" if do_stop else "normal"))
            self._running = False
            return 0

        if cmd == "/status":
            payload, rc = run_status(self.cfg, target_id=self.target_id)
            if payload.get("model_label"):
                self._cached_model = str(payload["model_label"])
            q_state = (payload.get("quota") or {}).get("state")
            if q_state:
                self._cached_quota = "limit" if q_state == "limit_reached" else str(q_state)
            self._println(json.dumps(payload, ensure_ascii=False, indent=2))
            return rc

        if cmd == "/doctor":
            to_s = 5.0
            if "--timeout" in rest:
                idx = rest.index("--timeout")
                if idx + 1 >= len(rest):
                    self._errln("page-cli: /doctor --timeout 需要整数秒。")
                    return EXIT_USAGE
                try:
                    to_s = float(int(rest[idx + 1]))
                except ValueError:
                    self._errln("page-cli: /doctor --timeout 必须是整数。")
                    return EXIT_USAGE
            payload, rc = run_doctor(self.cfg, timeout=to_s)
            for c in payload.get("checks") or []:
                self._println(f"[{c['status'].upper()}] {c['id']}: {c['detail']}")
            return rc

        if cmd == "/new":
            new_tab = "--new-tab" in rest
            mode_arg = self.mode
            if "--mode" in rest:
                idx = rest.index("--mode")
                if idx + 1 < len(rest) and rest[idx + 1] in ("task", "chat"):
                    mode_arg = rest[idx + 1]
                else:
                    self._errln("page-cli: /new --mode 必须是 task 或 chat。")
                    return EXIT_USAGE
            payload, rc = run_new_conversation(self.cfg, new_tab=new_tab, mode=mode_arg, target_id=self.target_id)
            if rc == 0:
                self.current_conv_url = None
                self.mode = mode_arg
                self._println(f"new ready: target_id={payload['target_id']} mode={mode_arg} url={payload['url']}")
            else:
                self._errln(str(payload.get("error") or "新建对话失败"))
            return rc

        if cmd in ("/sessions", "/list"):
            lim = self.cfg.limit_list_limit
            if "--limit" in rest:
                idx = rest.index("--limit")
                if idx + 1 >= len(rest):
                    self._errln("page-cli: --limit 需要整数。")
                    return EXIT_USAGE
                try:
                    lim = int(rest[idx + 1])
                except ValueError:
                    self._errln("page-cli: --limit 必须是 1-100 整数。")
                    return EXIT_USAGE
            fn = run_sessions if cmd == "/sessions" else run_list
            payload, rc = fn(self.cfg, limit=lim, target_id=self.target_id)
            if rc != 0:
                self._errln(str(payload.get("error") or "读取列表失败"))
            else:
                for c in payload.get("conversations") or []:
                    mark = "*" if c.get("active") else " "
                    self._println(f"{mark} {c['conversation_id']}  {c['title']}  ({c['url']})")
            return rc

        if cmd == "/resume":
            if len(rest) != 1:
                self._errln("page-cli: 用法：/resume <conversation-id|url|last>")
                return EXIT_USAGE
            arg = rest[0].strip()
            if arg.lower() == "last":
                try:
                    rec = resolve_continue_last(self.cfg.lock_dir, current_profile=self.cfg.profile)
                    target_url = str(rec["conversation_url"])
                except StateStoreError as exc:
                    self._errln(str(exc))
                    return EXIT_ERROR
            else:
                try:
                    _cid, target_url = parse_continue_target(arg)
                except ValueError as exc:
                    self._errln(f"page-cli: 无效会话标识：{exc}")
                    return EXIT_USAGE
            try:
                assert_not_protected(target_url, protected_ids=self.cfg.protected_conversations)
            except TargetSelectionError as exc:
                self._errln(str(exc))
                return EXIT_ERROR
            self.current_conv_url = target_url
            self._println(f"当前续接游标已设为：{extract_conversation_id(target_url)} ({target_url})")
            return 0

        if cmd == "/continue":
            if len(rest) < 2:
                self._errln("page-cli: 用法：/continue <conversation-id|url|last> <prompt>")
                return EXIT_USAGE
            return self._run_ask_text(" ".join(rest[1:]), continue_arg=rest[0])

        if cmd == "/model":
            req_tier = rest[0].lower() if rest else None
            if req_tier not in (None, "keep", "neon", "hydrogen", "carbon"):
                self._errln("page-cli: 用法：/model [neon|hydrogen|carbon|keep]")
                return EXIT_USAGE
            if req_tier in (None, "keep"):
                payload, rc = run_model_readonly(self.cfg, requested=req_tier, target_id=self.target_id)
            else:
                payload, rc = run_model_switch(self.cfg, req_tier, target_id=self.target_id)
            if rc == 0:
                if payload.get("current_label"):
                    self._cached_model = str(payload["current_label"])
                self._println(f"model={payload['current_label']} (key={payload['current_key']}, verified={payload['verified']})")
            else:
                self._errln(str(payload.get("error") or "模型操作失败"))
            return rc

        if cmd == "/quota":
            payload, rc = run_quota(self.cfg, target_id=self.target_id)
            if rc == 0:
                q = payload["quota"]
                self._cached_quota = "limit" if q["state"] == "limit_reached" else q["state"]
                self._println(q["detail"])
            else:
                self._errln(str(payload.get("error") or "读取额度失败"))
            return rc

        if cmd == "/attach":
            if not rest:
                self._errln("page-cli: 用法：/attach <path...> | /attach list | /attach clear")
                return EXIT_USAGE
            if rest == ["list"]:
                if not self.pending_attachments:
                    self._println("(无待发附件)")
                else:
                    for sp in self.pending_attachments:
                        self._println(f"- {sp.name}  {sp.size_bytes} B  sha256={sp.sha256}")
                return 0
            if rest == ["clear"]:
                self.pending_attachments.clear()
                self._println("已清空待发附件清单。")
                return 0
            combined = [sp.path for sp in self.pending_attachments] + list(rest)
            try:
                specs, warns = precheck_attachments(combined, self.cfg)
            except AttachPrecheckError as exc:
                self._errln(str(exc))
                return EXIT_USAGE
            self.pending_attachments = list(specs)
            for w in warns:
                self._errln(f"warning: {w}")
            self._println(f"已挂载 {len(self.pending_attachments)} 个待发附件（将在下一条问题发送时上传）。")
            return 0

        if cmd == "/perms":
            # Spec 8.3: strictly read-only in REPL; reject ANY arguments like --always-allow / mode changes!
            if rest:
                gw_bin = ".\\gemini-gateway.exe" if getattr(sys, "frozen", False) else "gemini-gateway"
                self._errln(f"page-cli: 壳内 /perms 仅支持只读查看，不提供改档或 --always-allow；改档请使用一次性命令 `{gw_bin} perms <mode>`。")
                return EXIT_USAGE
            payload, rc = run_perms(self.cfg)
            self._println(json.dumps(payload, ensure_ascii=False, indent=2))
            return rc

        if cmd == "/tools":
            t_name = rest[0] if rest else None
            payload, rc = run_tools(self.cfg, name=t_name)
            if rc != 0:
                self._errln(str(payload.get("error") or "工具目录不可用"))
            else:
                for t in payload.get("tools") or []:
                    self._println(f"- {t['name']} (read_only={t['read_only']}, confirmation={t['confirmation']})")
            return rc

        if cmd == "/diff":
            task_arg = None
            stat_only = "--stat" in rest
            if "--task" in rest:
                idx = rest.index("--task")
                if idx + 1 < len(rest):
                    task_arg = rest[idx + 1]
            payload, rc = run_diff(self.cfg, task_id=task_arg, stat=stat_only)
            if rc != 0:
                self._errln(str(payload.get("error") or "无法取得差异"))
            else:
                self._println(json.dumps(payload, ensure_ascii=False, indent=2))
            return rc

        if cmd == "/logs":
            tail_n = 50
            tool_f = None
            failed_f = "--failed" in rest
            if "--tail" in rest:
                idx = rest.index("--tail")
                if idx + 1 < len(rest):
                    try:
                        tail_n = max(1, min(1000, int(rest[idx + 1])))
                    except ValueError:
                        return EXIT_USAGE
            if "--tool" in rest:
                idx = rest.index("--tool")
                if idx + 1 < len(rest):
                    tool_f = rest[idx + 1]
            payload, rc = run_logs(self.cfg, tail=tail_n, tool=tool_f, failed=failed_f)
            if rc != 0:
                self._errln(str(payload.get("error") or "读取日志失败"))
            else:
                for ln in payload.get("lines") or []:
                    self._println(json.dumps(ln, ensure_ascii=False))
            return rc

        if cmd == "/queue":
            if "--clear" in rest:
                q = inspect_queue_state(self.cfg.lock_dir)
                hint = f"CLEAR {q['task_id']}" if q.get("task_id") else "CLEAR-QUEUE"
                if confirm_fn is None:
                    self._errln(f"page-cli: /queue --clear 需要交互原样输入确认短语 {hint!r}。")
                    return EXIT_USAGE
                ans = (confirm_fn(f"请输入精确确认短语 {hint} 以清队：") or "").strip()
                if not ans or ans != hint:
                    self._errln("page-cli: 确认短语不匹配（不接受直接回车），未清队。")
                    return EXIT_USAGE
                payload, rc = run_queue_clear(self.cfg, confirm_phrase=ans)
                if rc == 0:
                    self._println("队列已清除。")
                else:
                    self._errln(str(payload.get("error") or "清队失败"))
                return rc
            payload, rc = run_queue_view(self.cfg)
            self._println(json.dumps(payload, ensure_ascii=False, indent=2))
            return rc

        if cmd == "/rollback":
            task_arg = None
            snap_arg = None
            if "--task" in rest:
                idx = rest.index("--task")
                if idx + 1 < len(rest):
                    task_arg = rest[idx + 1]
            if "--snapshot" in rest:
                idx = rest.index("--snapshot")
                if idx + 1 < len(rest):
                    snap_arg = rest[idx + 1]
            eff_tid = task_arg
            if not eff_tid:
                rec = read_last_task(self.cfg.lock_dir)
                if isinstance(rec, dict) and rec.get("task_id"):
                    eff_tid = str(rec["task_id"])
            if not eff_tid:
                self._errln("page-cli: 没有可回滚的任务记录。")
                return EXIT_ERROR
            eff_sid = snap_arg
            if not eff_sid:
                eff_sid, _sr, _st, snap_err = resolve_rollback_snapshot_id(self.cfg, eff_tid)
                if not eff_sid:
                    self._errln(f"page-cli: 无法获取任务 {eff_tid!r} 的快照 ID：{snap_err}")
                    return EXIT_ERROR
            expected = f"rollback {eff_tid} {eff_sid}"
            if confirm_fn is None:
                self._errln(f"page-cli: /rollback 需要原样输入 {expected!r}。")
                return EXIT_USAGE
            ans = (confirm_fn(f"请输入精确确认短语 {expected} 以回滚：") or "").strip()
            if not ans or ans != expected:
                self._errln("page-cli: 确认短语不匹配（不接受直接回车），未回滚。")
                return EXIT_USAGE
            payload, rc = run_rollback(self.cfg, task_id=eff_tid, snapshot_id=eff_sid, confirm_phrase=ans)
            if rc == 0:
                self._println(f"已回滚 task {eff_tid} (snapshot {eff_sid})。")
            else:
                self._errln(str(payload.get("error") or "回滚失败"))
            return rc

        if cmd == "/copy":
            ok_c, msg_c = copy_text_to_clipboard(self.last_answer or "")
            if ok_c:
                self._println(msg_c)
                return 0
            self._errln(f"page-cli: {msg_c}")
            return EXIT_ERROR

        # Unknown slash command -> error, NEVER send!
        self._errln(f"page-cli: 未知壳内命令 {cmd!r}（输入 /help 查看命令表，或用 //{cmd.lstrip('/')} 发送字面提示词）。")
        return EXIT_USAGE

    def run_loop(
        self,
        *,
        input_fn: Optional[Callable[[str], str]] = None,
    ) -> int:
        read_line = input_fn or input
        vt_ok = _enable_windows_vt()
        if not vt_ok and self.status_line:
            self.status_line = False
            self._errln("page-cli: 控制台不支持 VT，已降级为普通提示符。")
        append_shell_log(self.cfg.home_dir, "shell_started")
        buf_lines: List[str] = []
        while self._running:
            prompt_str = "...> " if buf_lines else self.format_prompt()
            try:
                line = read_line(prompt_str)
            except EOFError:
                # Ctrl-D on empty line exits 0 (Spec 8.4)
                if not buf_lines:
                    self.handle_line("/exit")
                    return 0
                full_text = "\n".join(buf_lines)
                buf_lines.clear()
                self.handle_line(full_text, confirm_fn=read_line)
                continue
            except KeyboardInterrupt:
                if buf_lines:
                    # Ctrl-C during multiline input cancels current buffer and returns to prompt (Spec 8.4)
                    buf_lines.clear()
                    self._errln("")
                    continue
                if self.ctrl_c_exits_on_empty:
                    self._errln("")
                    self.handle_line("/exit")
                    return 130
                self._errln("")
                continue

            if buf_lines:
                # Spec 8.2 / S9: While in multiline continuation buffer, keep accumulating non-empty lines;
                # ONLY an empty line ends the multiline input and sends (if non-blank).
                if line == "":
                    full_text = "\n".join(buf_lines)
                    buf_lines.clear()
                    if full_text.strip():
                        self.handle_line(full_text, confirm_fn=read_line)
                    continue
                buf_lines.append(line[:-1] if line.endswith("\\") else line)
                continue
            if line.endswith("\\"):
                buf_lines.append(line[:-1])
                continue

            self.handle_line(line, confirm_fn=read_line)
        return 0


def run_repl(
    cfg: ResolvedConfig,
    *,
    mode: Optional[str] = None,
    timeout: Optional[int] = None,
    target_id: Optional[str] = None,
    status_line: Optional[bool] = None,
    require_tty: bool = True,
    stop_shell_services_fn: Optional[Callable[[bool], Tuple[bool, str]]] = None,
    auto_stop_on_exit: bool = False,
    ctrl_c_exits_on_empty: bool = False,
) -> int:
    if require_tty:
        in_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
        out_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
        if not (in_tty and out_tty):
            print("page-cli: repl 需要交互式终端(TTY)；非交互场景请使用一次性命令（如 page-cli ask）。", file=sys.stderr)
            return EXIT_USAGE
    sess = ReplSession(
        cfg,
        mode=mode,
        timeout=timeout,
        target_id=target_id,
        status_line=status_line,
        stop_shell_services_fn=stop_shell_services_fn,
        auto_stop_on_exit=auto_stop_on_exit,
        ctrl_c_exits_on_empty=ctrl_c_exits_on_empty,
    )
    return sess.run_loop()
