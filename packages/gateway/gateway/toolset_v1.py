"""Block 7b/8 finalized v1 toolset registration (13 tools total including 7a `gateway_ping` and Block 8 `task_board`).

Tool inventory & count accounting (13 / 13):
 1. `gateway_ping`   (7a probe, L0_PROBE, mutating=False)
 2. `fs_read`        (files read/outline/list, L0_WORKSPACE_READ, mutating=False)
 3. `fs_write`       (files write/patch incl. TASKS.md, L2_WORKSPACE_WRITE, mutating=True)
 4. `code_search`    (grep/glob + code intel outline/symbol/references, L0_WORKSPACE_READ, mutating=False)
 5. `command_run`    (whitelisted argv runner, L2_WORKSPACE_EXEC, mutating=True)
 6. `process_manage` (managed long processes + kill_all emergency stop, L2_PROCESS_CONTROL, mutating=True)
 7. `web_research`   (merged SearXNG search + SSRF-safe fetch, L1_WEB_READ, mutating=False)
 8. `browser_read`   (cli-anything-chrome read-only + domain allowlist, L1_BROWSER_READ, mutating=False)
 9. `browser_act`    (cli-anything-chrome write actions + triple gate, L3_BROWSER_WRITE, mutating=True)
10. `ask_human`      (non-blocking human ticket queue, L1_HUMAN_CHANNEL, mutating=False)
11. `generate_image` (v1 interface stub, L2_STUB_EXTERNAL_WRITE, mutating=True)
12. `dispatch_task`  (v1 interface stub for Block 10 Orca, L3_STUB_DELEGATION, mutating=True)
13. `task_board`     (structured progress task board over TASKS.md managed block, L2_WORKSPACE_WRITE, mutating=True)

Not included in v1 (per 2026-12-10/11 decision): desktop, spreadsheet/table.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional
import time

from mcp_types import ToolAnnotations

from .audit import AuditLogger
from .config import GatewayConfig
from .path_jail import PathJail
from .security import SecretRedactor
from .snapshots import SnapshotStore
from .tool_browser import (
    BrowserDomainPolicy,
    BrowserToolService,
    ChromeCliBackendProtocol,
    SubprocessChromeCliBackend,
)
from .tool_files import WorkspaceFileTools
from .tool_human_and_stubs import HumanTicketQueue, V1StubTools
from .tool_runner import (
    CommandPolicy,
    ProcessManager,
    make_command_args_summarizer,
    make_process_args_summarizer,
    run_whitelisted_command,
)
from .tool_task_board import TaskBoardService
from .tool_web import WebResearchService, default_dns_resolver
from .tools import ToolRegistry


def _task_board_mutating(args: dict[str, Any]) -> bool:
    return str(args.get("action", "")).strip().lower() not in ("list", "get")


@dataclass
class ToolsetV1Handles:
    """Live runtime handles for Block 7b/8 tools, exposed to control plane and lifecycle hooks."""

    path_jail: PathJail
    file_tools: WorkspaceFileTools
    command_policy: CommandPolicy
    process_manager: ProcessManager
    web_service: WebResearchService
    browser_service: BrowserToolService
    human_queue: HumanTicketQueue
    stub_tools: V1StubTools
    snapshot_store: SnapshotStore
    task_board: TaskBoardService


def register_v1_toolset(
    registry: ToolRegistry,
    *,
    config: GatewayConfig,
    audit: AuditLogger,
    redactor: Optional[SecretRedactor] = None,
    mono_clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time,
    browser_backend: Optional[ChromeCliBackendProtocol] = None,
    web_http_client_factory: Optional[Callable[[], Any]] = None,
    web_dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
) -> ToolsetV1Handles:
    """Register all 13 tools (7a `gateway_ping` + 7b/8 twelve)."""
    if config.workspace_root is None:
        raise ValueError("workspace_root must be configured to register the Block 7b v1 toolset")

    jail = PathJail(config.workspace_root)
    snapshot_store = SnapshotStore(
        config.snapshots_dir,
        jail,
        audit,
        enforce_acl=config.enforce_owner_only_acl,
        redactor=redactor,
        wall_clock=wall_clock,
    )
    file_tools = WorkspaceFileTools(jail, redactor=redactor, snapshot_store=snapshot_store)
    command_policy = CommandPolicy(
        jail,
        protected_branches=config.protected_branches,
        allow_exec=config.allow_exec,
    )
    process_manager = ProcessManager(
        command_policy,
        audit,
        redactor=redactor,
        max_processes=config.max_background_processes,
        default_ttl_s=config.max_process_ttl_s,
        mono_clock=mono_clock,
        orphan_scan_interval_s=config.orphan_scan_interval_s,
        pid_state_path=config.managed_pids_path,
        enforce_acl=config.enforce_owner_only_acl,
        exec_untrusted_user=config.exec_untrusted_user,
        exec_untrusted_domain=config.exec_untrusted_domain,
    )
    web_service = WebResearchService(
        searxng_url=config.searxng_url,
        allowed_fetch_domains=config.web_fetch_allowed_domains,
        redactor=redactor,
        dns_resolver=web_dns_resolver,
        http_client_factory=web_http_client_factory,
        audit=audit,
    )
    domain_policy = BrowserDomainPolicy(config.browser_allowed_domains)
    eff_browser_backend = browser_backend or SubprocessChromeCliBackend(
        cdp_port=config.browser_cdp_port,
        python_executable=config.browser_cli_python,
    )
    browser_service = BrowserToolService(
        domain_policy=domain_policy,
        backend=eff_browser_backend,
        audit=audit,
        allow_browser_write=config.allow_browser_write,
        expected_profile=config.browser_expected_profile,
        expected_profile_marker_sha256=config.browser_profile_marker_sha256,
        forbidden_profile_markers=config.browser_forbidden_profile_markers,
        redactor=redactor,
        temp_dir=config.home_dir / "tmp",
    )
    human_queue = HumanTicketQueue(
        config.human_queue_path,
        audit,
        enforce_acl=config.enforce_owner_only_acl,
        redactor=redactor,
    )
    stub_tools = V1StubTools(
        jail,
        audit,
        redactor=redactor,
        allow_dispatch=config.allow_dispatch,
        orca_cli_path=config.orca_cli_path,
        orca_appdata=config.orca_appdata,
        orca_worktree=config.orca_worktree,
        orca_from_handle=config.orca_from_handle,
        orca_dispatch_timeout_s=config.orca_dispatch_timeout_s,
    )
    task_board_service = TaskBoardService(
        jail,
        audit,
        snapshot_store=snapshot_store,
        redactor=redactor,
    )

    # 2. fs_read
    registry.register(
        file_tools.fs_read,
        name="fs_read",
        title="Workspace File Read / Outline / List",
        description=(
            "Read a workspace text file (with optional line range), inspect its symbol outline, "
            "or list a workspace directory. Enforces PathJail, symlink/junction blocking, and sensitive-file blacklist. "
            "Also used to read file-based task board TASKS.md."
        ),
        annotations=ToolAnnotations(
            title="Workspace File Read / Outline / List",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
        mutating=False,
        confirmation="always",
        permission_level="L0_WORKSPACE_READ",
    )

    # 3. fs_write
    registry.register(
        file_tools.fs_write,
        name="fs_write",
        title="Workspace File Write / Patch",
        description=(
            "Atomically write or exact-target patch a workspace text file (including TASKS.md) "
            "within PathJail. Blocked in read_only or write_paused mode; sensitive files are denied."
        ),
        annotations=ToolAnnotations(
            title="Workspace File Write / Patch",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        mutating=True,
        confirmation="always",
        permission_level="L2_WORKSPACE_WRITE",
    )

    # 4. code_search
    registry.register(
        file_tools.code_search,
        name="code_search",
        title="Code Search & Code Intelligence",
        description=(
            "Unified workspace search and code intelligence: grep (text/regex), glob (filenames), "
            "outline (symbol index), symbol (definition + code snippet), and references (cross-reference scan). "
            "Strictly scoped to PathJail with sensitive-file filtering and output redaction."
        ),
        annotations=ToolAnnotations(
            title="Code Search & Code Intelligence",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
        mutating=False,
        confirmation="always",
        permission_level="L0_WORKSPACE_READ",
    )

    # 5. command_run
    def command_run(
        program: str,
        args: Optional[list[str]] = None,
        cwd: str = ".",
        timeout_s: int = 30,
    ) -> dict[str, Any]:
        """Run an allowlisted local dev command (git/pytest/python -m/npm/go/cargo/rg/ruff/mypy) with argv-only shell=False."""
        return run_whitelisted_command(
            command_policy,
            program=program,
            args=args,
            cwd=cwd,
            timeout_s=timeout_s,
            redactor=redactor,
            audit=audit,
            exec_untrusted_user=config.exec_untrusted_user,
            exec_untrusted_domain=config.exec_untrusted_domain,
        )

    registry.register(
        command_run,
        name="command_run",
        title="Whitelisted Command Runner",
        description=(
            "Execute an allowlisted development command using strict argv arrays (shell=False), "
            "structured option allowlists, sanitized environment, PathJail cwd/path checks, and protected-branch checks. "
            "Workspace-code/plugin-executing commands (pytest/unittest/mypy/flake8/npm/go/cargo) require --allow-exec (default OFF)."
        ),
        annotations=ToolAnnotations(
            title="Whitelisted Command Runner",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        mutating=True,
        confirmation="always",
        permission_level="L2_WORKSPACE_EXEC",
        args_summarizer=make_command_args_summarizer(redactor),
    )

    # 6. process_manage
    def process_manage(
        action: str = "status",
        process_id: Optional[str] = None,
        program: Optional[str] = None,
        args: Optional[list[str]] = None,
        cwd: str = ".",
        ttl_s: Optional[int] = None,
        offset: int = 0,
        max_bytes: int = 16384,
    ) -> dict[str, Any]:
        """Manage long-running whitelisted background processes: start, status, output, stop, or kill_all emergency stop."""
        act = str(action).strip().lower()
        if act == "start":
            if not program:
                from mcp.server.mcpserver.exceptions import ToolError

                raise ToolError("process_manage(action='start') requires 'program'")
            return process_manager.start(program=program, args=args, cwd=cwd, ttl_s=ttl_s, actor="mcp")
        if act == "status":
            return process_manager.status(process_id=process_id)
        if act == "output":
            if not process_id:
                from mcp.server.mcpserver.exceptions import ToolError

                raise ToolError("process_manage(action='output') requires 'process_id'")
            return process_manager.output(process_id=process_id, offset=offset, max_bytes=max_bytes)
        if act == "stop":
            if not process_id:
                from mcp.server.mcpserver.exceptions import ToolError

                raise ToolError("process_manage(action='stop') requires 'process_id'")
            return process_manager.stop(process_id=process_id, reason="mcp_requested_stop", actor="mcp")
        if act == "kill_all":
            return process_manager.kill_all(reason="mcp_emergency_stop", actor="mcp")
        from mcp.server.mcpserver.exceptions import ToolError

        raise ToolError(
            f"Unsupported process_manage action {action!r}; "
            "expected 'start', 'status', 'output', 'stop', or 'kill_all'"
        )

    registry.register(
        process_manage,
        name="process_manage",
        title="Long-Process Manager (with Emergency Stop)",
        description=(
            "Start, monitor, read chunked output from, stop, or emergency kill_all whitelisted background processes. "
            "Enforces the same argv allowlist, --allow-exec gate, bounded concurrency, background TTL reaper, "
            "Job Object tree isolation, and full audit logging. status/output/stop/kill_all remain available in read_only/write_paused."
        ),
        annotations=ToolAnnotations(
            title="Long-Process Manager (with Emergency Stop)",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        mutating=True,
        confirmation="always",
        permission_level="L2_PROCESS_CONTROL",
        args_summarizer=make_process_args_summarizer(redactor),
        # B10: Only `start` (or unknown actions, fail-closed) mutates/launches processes;
        # `status`, `output`, `stop`, and `kill_all` remain available in read_only and write_paused modes!
        mutating_predicate=lambda a: str(a.get("action", "status")).strip().lower()
        not in ("status", "output", "stop", "kill_all"),
    )

    # 7. web_research
    registry.register(
        web_service.web_research,
        name="web_research",
        title="Web Search & Page Fetch",
        description=(
            "Unified read-only web research: search via configured SearXNG endpoint or fetch & extract readable text "
            "from an http(s) URL with SSRF protection, no cookies, and immediate stop on rate-limit/CAPTCHA."
        ),
        annotations=ToolAnnotations(
            title="Web Search & Page Fetch",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        mutating=False,
        confirmation="always",
        permission_level="L1_WEB_READ",
    )

    # 8. browser_read
    registry.register(
        browser_service.browser_read,
        name="browser_read",
        title="Browser Read-Only Inspection (cli-anything-chrome)",
        description=(
            "Browser inspection wrapped over cli-anything-chrome (status, tabs, text, query, links, screenshot; "
            "plus goto navigation gated by non-read-only + allow_browser_write=True). "
            "Enforces fail-closed domain allowlist, dedicated profile binding, hard-denies Google/Gemini/account domains, "
            "and never extracts cookies or runs eval."
        ),
        annotations=ToolAnnotations(
            title="Browser Read-Only Inspection (cli-anything-chrome)",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
        mutating=False,
        confirmation="always",
        permission_level="L1_BROWSER_READ",
        # S6: In read_only/write_paused mode, only current-page inspection is allowed; `goto` is gated.
        mutating_predicate=lambda a: str(a.get("action", "status")).strip().lower() == "goto",
    )

    # 9. browser_act
    registry.register(
        browser_service.browser_act,
        name="browser_act",
        title="Browser Interactive Write Actions (L3 High-Privilege)",
        description=(
            "High-privilege browser write actions (click, fill, press, wait, tab_new, tab_close) over cli-anything-chrome. "
            "Disabled by default; requires non-read-only mode AND explicit allow_browser_write=True, domain allowlist, "
            "blocks 'Always allow' clicks, password fills, and permanently forbids eval."
        ),
        annotations=ToolAnnotations(
            title="Browser Interactive Write Actions (L3 High-Privilege)",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        mutating=True,
        confirmation="explicit_per_call",
        permission_level="L3_BROWSER_WRITE",
    )

    # 10. ask_human
    registry.register(
        human_queue.ask_human,
        name="ask_human",
        title="Ask Human (Non-Blocking Ticket Queue)",
        description=(
            "Submit a non-blocking question ticket to the human operator queue (or check status / list session tickets). "
            "Intentional gateway-state-only write exception: appends solely to gateway-owned human_queue.jsonl outside "
            "the workspace (never touches workspace files), with per-session rate limits and answered-ticket archiving. "
            "Remains available even in read_only or write_paused mode."
        ),
        annotations=ToolAnnotations(
            title="Ask Human (Non-Blocking Ticket Queue)",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        mutating=False,
        confirmation="always",
        permission_level="L1_HUMAN_CHANNEL",
        policy_note=(
            "gateway_state_only_exception: writes only to gateway-owned human_queue.jsonl outside workspace "
            "(never mutates workspace files); rate-limited per session and archives answered tickets"
        ),
    )

    # 11. generate_image (v1 stub)
    registry.register(
        stub_tools.generate_image,
        name="generate_image",
        title="Generate Image (v1 Interface Stub)",
        description=(
            "Reserved v1 interface contract for image generation. Validates prompt, aspect_ratio, and PathJail paths, "
            "returning stub_unwired until an image pipeline is approved."
        ),
        annotations=ToolAnnotations(
            title="Generate Image (v1 Interface Stub)",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        mutating=True,
        confirmation="explicit_per_call",
        permission_level="L2_STUB_EXTERNAL_WRITE",
    )

    # 12. dispatch_task (Block 10 Orca worker-start bridge; default OFF -> safe stub)
    registry.register(
        stub_tools.dispatch_task,
        name="dispatch_task",
        title="Dispatch Task to Agent (Orca Bridge)",
        description=(
            "Delegate a task to an allowlisted Orca agent via `orca orchestration worker-start`. "
            "Disabled by default (returns validated stub_deferred_block10); requires non-read-only mode, "
            "explicit --allow-dispatch / GATEWAY_ALLOW_DISPATCH=1, configured --orca-worktree, PathJail "
            "context_paths, and mandatory require_approval=True."
        ),
        annotations=ToolAnnotations(
            title="Dispatch Task to Agent (Orca Bridge)",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        mutating=True,
        confirmation="explicit_per_call",
        permission_level="L3_STUB_DELEGATION",
    )

    # 13. task_board (Block 8 structured progress ledger over TASKS.md managed block)
    registry.register(
        task_board_service.task_board,
        name="task_board",
        title="Structured Task Board (TASKS.md)",
        description=(
            "Manage structured progress tasks stored inside a managed JSON block in workspace TASKS.md "
            "(list, get, add, update). Preserves human-written Markdown outside the block byte-for-byte, "
            "enforces a strict status state machine, optimistic concurrency, atomic writes, pre-write snapshots, "
            "and PathJail. list/get remain available in read_only and write_paused modes."
        ),
        annotations=ToolAnnotations(
            title="Structured Task Board (TASKS.md)",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        mutating=True,
        confirmation="always",
        permission_level="L2_WORKSPACE_WRITE",
        mutating_predicate=_task_board_mutating,
    )

    return ToolsetV1Handles(
        path_jail=jail,
        file_tools=file_tools,
        command_policy=command_policy,
        process_manager=process_manager,
        web_service=web_service,
        browser_service=browser_service,
        human_queue=human_queue,
        stub_tools=stub_tools,
        snapshot_store=snapshot_store,
        task_board=task_board_service,
    )
