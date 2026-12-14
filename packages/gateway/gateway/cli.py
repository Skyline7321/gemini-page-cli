"""CLI entrypoint (`gemini-gateway`) for Self-Hosted Remote MCP Gateway + Addon CLI.

Subcommands:
- init: Initialize home directory, master token (owner-only), SQLite DB, and log files.
- serve: Start the gateway strictly bound to 127.0.0.1:<port> (reads permissions.json; never resets it).
- perms: View or persist permission mode (`readonly|standard|advanced`) with per-item confirmation.
- pair: Mint a one-time 120s pairing code (with pending-auth timing guard) or `--check` real pairing evidence.
- logs: Read-only redacted audit/telemetry log tail, filtering, and guarded `--export`.
- setup: Configure public entry (`tailscale|domain|local`) with step checks, 4 public probes, and rollback.
- start / stop / status: Orchestrate dedicated Chrome, gateway, and entry lifecycle.
- revoke-all: Emergency revocation of all active access and refresh tokens.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Optional

import click
import uvicorn

from . import __version__
from .addon_ops import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_USAGE,
    run_gateway_hide_chrome,
    run_gateway_logs,
    run_gateway_pair,
    run_gateway_pair_check,
    run_gateway_perms,
    run_gateway_setup,
    run_gateway_show_chrome,
    run_gateway_start,
    run_gateway_status,
    run_gateway_stop,
)
from .audit import AuditLogger
from .config import DEFAULT_PORT, GatewayConfig, STRICT_BIND_HOST, default_home_dir
from .persistence import (
    PermissionsCorruptError,
    load_permissions,
    permissions_path,
)
from .security import (
    apply_owner_only_acl,
    ensure_master_token,
    token_fingerprint,
)
from .server import create_gateway_runtime
from .storage import GatewayStorage
from .telemetry import TelemetryEmitter


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


class GatewayCliGroup(click.Group):
    """Custom Click group normalizing usage errors to exit 64 and uncaught errors to exit 3."""

    def main(
        self,
        args: Any = None,
        prog_name: Optional[str] = None,
        complete_var: Optional[str] = None,
        standalone_mode: bool = True,
        **extra: Any,
    ) -> Any:
        _ensure_utf8_stdio()
        arg_list = list(args) if args is not None else list(sys.argv[1:])
        json_mode = "--json" in arg_list
        try:
            rv = super().main(
                args=arg_list,
                prog_name=prog_name,
                complete_var=complete_var,
                standalone_mode=False,
                **extra,
            )
            if standalone_mode:
                sys.exit(rv if isinstance(rv, int) and not isinstance(rv, bool) else 0)
            return rv
        except click.exceptions.Exit as exc:
            if standalone_mode:
                sys.exit(exc.exit_code)
            return exc.exit_code
        except click.UsageError as exc:
            msg = exc.format_message()
            if json_mode:
                click.echo(
                    json.dumps(
                        {
                            "schema": "gemini-gateway/cli/v1",
                            "state": "error",
                            "classification": "usage",
                            "reason": "usage",
                            "error": msg,
                        },
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(f"gemini-gateway: {msg}", err=True)
            if standalone_mode:
                sys.exit(EXIT_USAGE)
            return EXIT_USAGE
        except click.ClickException as exc:
            msg = exc.format_message()
            if json_mode:
                click.echo(
                    json.dumps(
                        {
                            "schema": "gemini-gateway/cli/v1",
                            "state": "error",
                            "classification": "internal",
                            "reason": "cli_error",
                            "error": msg,
                        },
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(f"gemini-gateway: {msg}", err=True)
            if standalone_mode:
                sys.exit(EXIT_ERROR)
            return EXIT_ERROR
        except KeyboardInterrupt:
            click.echo("gemini-gateway: interrupted", err=True)
            if standalone_mode:
                sys.exit(130)
            return 130
        except Exception as exc:
            msg = f"internal error: {type(exc).__name__}: {exc}"
            if json_mode:
                click.echo(
                    json.dumps(
                        {
                            "schema": "gemini-gateway/cli/v1",
                            "state": "error",
                            "classification": "internal",
                            "reason": "internal",
                            "error": msg,
                        },
                        ensure_ascii=False,
                    )
                )
            else:
                click.echo(f"gemini-gateway: {msg}", err=True)
            if standalone_mode:
                sys.exit(EXIT_ERROR)
            return EXIT_ERROR


@click.group(cls=GatewayCliGroup, context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="gemini-gateway")
def cli() -> None:
    """Self-hosted loopback Remote MCP gateway for a dedicated signed-in Gemini Web session."""
    _ensure_utf8_stdio()


@cli.command("init")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory (outside workspace).")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON (never includes raw token).")
def cmd_init(home_dir: Optional[Path], as_json: bool) -> None:
    """Initialize gateway home, owner-only master token, SQLite DB, and telemetry/audit files. Never resets permissions.json."""
    try:
        cfg = GatewayConfig.from_env(home_dir=home_dir)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    cfg.home_dir.mkdir(parents=True, exist_ok=True)
    cfg.logs_dir.mkdir(parents=True, exist_ok=True)
    cfg.snapshots_dir.mkdir(parents=True, exist_ok=True)
    if cfg.enforce_owner_only_acl:
        apply_owner_only_acl(cfg.home_dir, is_dir=True)
        apply_owner_only_acl(cfg.logs_dir, is_dir=True)
        apply_owner_only_acl(cfg.snapshots_dir, is_dir=True)
    token, created = ensure_master_token(cfg.master_token_path, enforce_acl=cfg.enforce_owner_only_acl)
    storage = GatewayStorage(cfg.db_path)
    storage.close()
    AuditLogger(cfg.audit_log_path, max_bytes=cfg.audit_max_bytes, max_backups=cfg.audit_max_backups)
    TelemetryEmitter(cfg.telemetry_events_path)
    if cfg.enforce_owner_only_acl:
        for state_file in (cfg.db_path, cfg.audit_log_path, cfg.telemetry_events_path):
            if state_file.exists():
                apply_owner_only_acl(state_file, is_dir=False)

    payload = {
        "ok": True,
        "home_dir": str(cfg.home_dir),
        "master_token_path": str(cfg.master_token_path),
        "master_token_created": created,
        "master_token_fingerprint": token_fingerprint(token),
        "db_path": str(cfg.db_path),
        "telemetry_events_path": str(cfg.telemetry_events_path),
        "audit_log_path": str(cfg.audit_log_path),
        "snapshots_dir": str(cfg.snapshots_dir),
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        click.echo(f"Gateway home initialized: {cfg.home_dir}")
        click.echo(f"Master token file: {cfg.master_token_path} (created={created}, fp={payload['master_token_fingerprint']})")
        click.echo(f"Telemetry events: {cfg.telemetry_events_path}")
        click.echo(f"Audit log: {cfg.audit_log_path}")


@cli.command("serve")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--port", type=int, default=None, help=f"Loopback TCP port (default {DEFAULT_PORT}; avoids reserved port 8787).")
@click.option("--public-url", type=str, default=None, help="Optional public origin URL for OAuth metadata (e.g. https://<machine>.<tailnet>.ts.net).")
@click.option("--read-only/--allow-write", default=None, help="Override permission mode for this process only (does not modify permissions.json).")
@click.option("--workspace", "workspace_root", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None, help="Workspace directory enabling the 13-tool v1 toolset.")
@click.option("--allow-master-bearer", is_flag=True, default=False, help="HIGH RISK (single-process only, never persisted): permit master token as direct Bearer on /mcp.")
@click.option("--allow-exec", is_flag=True, default=False, help="HIGH RISK: permit workspace code execution for this process only.")
@click.option("--allow-browser-write", is_flag=True, default=False, help="HIGH RISK: enable L3 browser write actions for this process only.")
@click.option("--browser-allow-domain", "browser_allowed_domains", multiple=True, help="Allowed domain for browser tools (repeatable; fail-closed if empty).")
@click.option("--browser-cdp-port", type=int, default=None, help="Dedicated Chrome CDP port for cli-anything-chrome wrapper.")
@click.option("--browser-expected-profile", type=str, default=None, help="Expected dedicated Chrome profile directory path (fail-closed on mismatch).")
@click.option("--browser-profile-marker-sha256", type=str, default=None, help="Optional SHA-256 digest of .gateway_profile_marker in the dedicated profile.")
@click.option("--browser-forbidden-profile-marker", "browser_forbidden_profile_markers", multiple=True, help="Additional forbidden Chrome profile path marker.")
@click.option("--searxng-url", type=str, default=None, help="Configured SearXNG base URL for web_research(action='search').")
@click.option("--web-allow-domain", "web_fetch_allowed_domains", multiple=True, help="Allowed domain for web_research(action='fetch') (repeatable; fail-closed if empty).")
@click.option("--allow-dispatch", is_flag=True, default=False, help="HIGH RISK: enable dispatch_task execution for this process only.")
@click.option("--orca-cli-path", type=str, default=None, help="Path to CLI executable for dispatch_task.")
@click.option("--orca-appdata", type=str, default=None, help="Explicit APPDATA directory passed to CLI subprocess.")
@click.option("--orca-worktree", type=str, default=None, help="Target worktree selector passed to worker-start --worktree.")
@click.option("--orca-from-handle", type=str, default=None, help="Optional caller handle passed to worker-start --from.")
@click.option("--orca-dispatch-timeout", "orca_dispatch_timeout_s", type=int, default=None, help="Hard timeout in seconds for dispatch_task subprocess (1..300).")
@click.option("--console-path", "console_path_prefix", type=str, default=None, help="Mount prefix for the local-only Web Console (default '/ui' -> '/ui/console').")
@click.option("--log-level", type=click.Choice(["critical", "error", "warning", "info", "debug"]), default="warning")
@click.pass_context
def cmd_serve(
    ctx: click.Context,
    home_dir: Optional[Path],
    port: Optional[int],
    public_url: Optional[str],
    read_only: Optional[bool],
    workspace_root: Optional[Path],
    allow_master_bearer: bool,
    allow_exec: bool,
    allow_browser_write: bool,
    browser_allowed_domains: tuple[str, ...],
    browser_cdp_port: Optional[int],
    browser_expected_profile: Optional[str],
    browser_profile_marker_sha256: Optional[str],
    browser_forbidden_profile_markers: tuple[str, ...],
    searxng_url: Optional[str],
    web_fetch_allowed_domains: tuple[str, ...],
    allow_dispatch: bool,
    orca_cli_path: Optional[str],
    orca_appdata: Optional[str],
    orca_worktree: Optional[str],
    orca_from_handle: Optional[str],
    orca_dispatch_timeout_s: Optional[int],
    console_path_prefix: Optional[str],
    log_level: str,
) -> None:
    """Run the Remote MCP gateway bound strictly to 127.0.0.1 (reads persisted permissions.json)."""
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    try:
        persisted_perms = load_permissions(resolved_home)
    except PermissionsCorruptError as exc:
        click.echo(f"gemini-gateway: {exc.classification} ({exc.reason}): {exc}", err=True)
        raise click.exceptions.Exit(EXIT_ERROR)

    if persisted_perms.legacy_schema:
        click.echo("gemini-gateway: warning: perms_schema_legacy (loaded legacy permissions.json without modifying file)", err=True)

    # Spec 5.6 precedence: build default -> permissions.json -> explicit serve CLI overrides (never written back)
    eff_ro = persisted_perms.read_only
    eff_exec = persisted_perms.allow_exec
    eff_bw = persisted_perms.allow_browser_write
    eff_disp = persisted_perms.allow_dispatch
    perms_source = persisted_perms.source

    cli_override = False
    if read_only is not None:
        eff_ro = bool(read_only)
        cli_override = True
    if allow_exec:
        eff_exec = True
        cli_override = True
    if allow_browser_write:
        eff_bw = True
        cli_override = True
    if allow_dispatch:
        eff_disp = True
        cli_override = True

    if cli_override:
        perms_source = "cli_override"
        click.echo("gemini-gateway: perms_override (CLI flags override persisted permissions for this process only)", err=True)

    try:
        base_cfg = GatewayConfig.from_env(
            home_dir=resolved_home,
            port=port,
            public_base_url=public_url,
            read_only=eff_ro,
            allow_master_token_bearer=(True if allow_master_bearer else None),
            workspace_root=workspace_root,
            allow_exec=eff_exec,
            allow_browser_write=eff_bw,
            browser_allowed_domains=browser_allowed_domains if browser_allowed_domains else None,
            browser_cdp_port=browser_cdp_port,
            browser_expected_profile=browser_expected_profile,
            browser_profile_marker_sha256=browser_profile_marker_sha256,
            browser_forbidden_profile_markers=(
                browser_forbidden_profile_markers if browser_forbidden_profile_markers else None
            ),
            searxng_url=searxng_url,
            web_fetch_allowed_domains=web_fetch_allowed_domains if web_fetch_allowed_domains else None,
            allow_dispatch=eff_disp,
            orca_cli_path=orca_cli_path,
            orca_appdata=orca_appdata,
            orca_worktree=orca_worktree,
            orca_from_handle=orca_from_handle,
            orca_dispatch_timeout_s=orca_dispatch_timeout_s,
            console_path_prefix=console_path_prefix,
        )
        cfg = GatewayConfig(
            **{
                **base_cfg.__dict__,
                "persisted_mode": persisted_perms.mode,
                "perms_source": perms_source,
                "perms_path": str(permissions_path(resolved_home)),
            }
        )
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc

    if cfg.allow_master_token_bearer:
        click.echo(
            "WARNING: --allow-master-bearer is ENABLED (master token accepted as direct Bearer on /mcp).",
            err=True,
        )
    if cfg.allow_exec or cfg.allow_browser_write or cfg.allow_dispatch:
        click.echo(
            f"HIGH RISK PERMISSIONS ACTIVE (mode=advanced, source={perms_source}): "
            f"allow_exec={cfg.allow_exec} allow_browser_write={cfg.allow_browser_write} allow_dispatch={cfg.allow_dispatch}",
            err=True,
        )
    if cfg.public_base_url is None:
        click.echo(
            "Warning: --public-url is not set; OAuth metadata endpoints will reject non-loopback/proxied requests with 503.",
            err=True,
        )
    runtime = create_gateway_runtime(cfg)
    try:
        uvicorn.run(
            runtime.app,
            host=STRICT_BIND_HOST,
            port=cfg.port,
            log_level=log_level,
            access_log=False,
        )
    finally:
        runtime.close()


@cli.command("perms")
@click.argument("mode", required=False, default=None, type=click.Choice(["readonly", "standard", "advanced"], case_sensitive=False))
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--allow-exec", is_flag=True, default=False, help="Enable workspace command execution (advanced mode only).")
@click.option("--allow-browser-write", is_flag=True, default=False, help="Enable L3 browser write actions (advanced mode only).")
@click.option("--allow-dispatch", is_flag=True, default=False, help="Enable task dispatch execution (advanced mode only).")
@click.option("--restart", is_flag=True, default=False, help="Restart managed gateway after persisting and verify /v1/perms readback.")
@click.option("--yes", is_flag=True, default=False, help="Skip interactive confirmation prompt for advanced items (still prints risk and audits).")
@click.option("--repair", is_flag=True, default=False, help="Back up corrupt permissions.json before writing target mode.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/perms/v1 single-line JSON on stdout.")
def cmd_perms(
    mode: Optional[str],
    home_dir: Optional[Path],
    allow_exec: bool,
    allow_browser_write: bool,
    allow_dispatch: bool,
    restart: bool,
    yes: bool,
    repair: bool,
    as_json: bool,
) -> None:
    """View or persist gateway permission mode (`readonly|standard|advanced`). Persists across restarts."""
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    is_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    payload, exit_code = run_gateway_perms(
        resolved_home,
        mode=mode,
        allow_exec=allow_exec,
        allow_browser_write=allow_browser_write,
        allow_dispatch=allow_dispatch,
        restart=restart,
        yes=yes,
        repair=repair,
        is_tty=is_tty,
        prompt_fn=(lambda msg: click.prompt(msg, err=True)) if is_tty else None,
        err_fn=lambda msg: click.echo(msg, err=True),
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
        else:
            click.echo(
                f"mode={payload['effective_after']} source={payload['source']} persisted={payload['persisted']} "
                f"gateway_active={payload['gateway_active']} active_mode={payload['active_mode']} "
                f"restart_required={payload['restart_required']}"
            )
            for w in payload.get("warnings") or []:
                click.echo(f"warning: {w}", err=True)
            if payload.get("restart_required"):
                click.echo("提示：请重启网关使新权限档生效（或加 --restart）。", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("pair")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--check", "check_mode", is_flag=True, help="Verify pairing via real token exchange DB record + real gateway_ping tool.receipt.")
@click.option("--force", is_flag=True, default=False, help="Generate pairing code even when no authorization request is pending (120s TTL may be wasted).")
@click.option("--timeout", default=120, type=int, show_default=True, help="Wait timeout in seconds for --check (1-600).")
@click.option("--interval", default=2, type=int, show_default=True, help="Polling interval in seconds for --check (1-30).")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON on stdout.")
def cmd_pair(
    home_dir: Optional[Path],
    check_mode: bool,
    force: bool,
    timeout: int,
    interval: int,
    as_json: bool,
) -> None:
    """Mint a 120s single-use pairing code (after auth page opens) or verify real pairing evidence (`--check`)."""
    if timeout < 0 or timeout > 600:
        raise click.UsageError("--timeout must be between 0 and 600")
    if interval < 1 or interval > 30:
        raise click.UsageError("--interval must be between 1 and 30")
    try:
        cfg = GatewayConfig.from_env(home_dir=home_dir)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc

    if check_mode:
        payload, exit_code = run_gateway_pair_check(cfg, timeout=float(timeout), interval=float(interval))
        if as_json:
            click.echo(json.dumps(payload, ensure_ascii=False))
        else:
            if payload.get("state") == "ok":
                click.echo(
                    f"paired=true token_issued_at={payload['token_issued_at']} gateway_ping_receipt_at={payload['gateway_ping_receipt_at']}"
                )
            else:
                click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
        raise click.exceptions.Exit(exit_code)

    payload, exit_code = run_gateway_pair(cfg, force=force)
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
        else:
            if force and payload.get("pending_auth_requests", 0) == 0:
                click.echo("警告：当前无授权请求在途，码 120 秒后失效，可能白耗。", err=True)
            # Spec 3.3 & 4.8.1: pairing code and countdown hints go to stderr in human mode
            click.echo(f"Pairing code: {payload['code']}  (120 秒一次性，过期时间 {payload['expires_at']})", err=True)
            click.echo("步骤提醒：client ID / secret 留空走 DCR；工具确认框只点 Allow once（绝不点 Always allow）。", err=True)
            click.echo("完成后运行 `gemini-gateway pair --check` 核验真实调用证据。", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("logs")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--audit", "use_audit", is_flag=True, default=False, help="Read logs/audit.jsonl (default).")
@click.option("--telemetry", "use_telemetry", is_flag=True, default=False, help="Read logs/telemetry_events.jsonl.")
@click.option("--tail", default=50, type=int, show_default=True, help="Number of newest entries to display (1-1000).")
@click.option("--tool", "tool_name", default=None, help="Filter entries by tool name.")
@click.option("--failed", is_flag=True, default=False, help="Show only failed entries.")
@click.option("--export", "export_path", type=click.Path(path_type=Path), default=None, help="Export redacted JSONL to PATH (owner-only ACL; blocks if sensitive items detected).")
@click.option("--force", is_flag=True, default=False, help="Allow overwriting an existing --export file.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/logs/v1 single-line JSON on stdout.")
def cmd_logs(
    home_dir: Optional[Path],
    use_audit: bool,
    use_telemetry: bool,
    tail: int,
    tool_name: Optional[str],
    failed: bool,
    export_path: Optional[Path],
    force: bool,
    as_json: bool,
) -> None:
    """Read-only redacted tail, filter, and guarded export of gateway audit/telemetry logs."""
    if use_audit and use_telemetry:
        raise click.UsageError("--audit and --telemetry are mutually exclusive")
    if tail < 1 or tail > 1000:
        raise click.UsageError("--tail must be between 1 and 1000")
    try:
        cfg = GatewayConfig.from_env(home_dir=home_dir)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    payload, exit_code = run_gateway_logs(
        cfg,
        use_telemetry=use_telemetry,
        tail=tail,
        tool=tool_name,
        failed=failed,
        export_path=export_path,
        force=force,
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("state") != "ok":
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
            for b in (payload.get("export") or {}).get("blocked_lines") or []:
                click.echo(f"  blocked line {b['line']}: {', '.join(b['categories'])}", err=True)
        else:
            if payload["export"]["path"]:
                click.echo(
                    f"exported {payload['export']['bytes']} bytes -> {payload['export']['path']} (sha256={payload['export']['sha256']})"
                )
            elif not payload["lines"]:
                click.echo("(no matching log entries)")
            else:
                for rec in payload["lines"]:
                    click.echo(json.dumps(rec, ensure_ascii=False))
    raise click.exceptions.Exit(exit_code)


@cli.command("setup")
@click.argument("mode", type=click.Choice(["tailscale", "domain", "local"], case_sensitive=False))
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--https-port", default=443, type=int, show_default=True, help="Tailscale Funnel public HTTPS port (443|8443|10000).")
@click.option("--hostname", default=None, help="Public hostname for `setup domain` (never fabricated).")
@click.option("--tunnel-name", default=None, help="Tunnel name for `setup domain`.")
@click.option("--force", is_flag=True, default=False, help="Continue even when custom DERP / OmitDefaultRegions is detected.")
@click.option("--yes", is_flag=True, default=False, help="Non-interactive confirmation.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/setup/v1 JSON on stdout.")
def cmd_setup(
    mode: str,
    home_dir: Optional[Path],
    https_port: int,
    hostname: Optional[str],
    tunnel_name: Optional[str],
    force: bool,
    yes: bool,
    as_json: bool,
) -> None:
    """Configure gateway public entry (`tailscale|domain|local`), run four public probes, and roll back on failure."""
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    payload, exit_code = run_gateway_setup(
        resolved_home,
        mode,
        https_port=https_port,
        hostname=hostname,
        tunnel_name=tunnel_name,
        force=force,
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        for st in payload.get("steps") or []:
            mark = "WARN" if st.get("warning") else ("OK" if st.get("ok") else "FAIL")
            click.echo(f"[{mark}] {st.get('step')}: {st.get('detail', '')}")
        for warn_msg in payload.get("warnings") or []:
            click.echo(f"gemini-gateway: warning: {warn_msg}", err=True)
        if payload.get("state") != "ok":
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
            if payload.get("doc_url"):
                click.echo(f"参考文档：{payload['doc_url']}", err=True)
        elif payload.get("notice"):
            click.echo(payload["notice"])
        else:
            click.echo(f"entry ready: mode={payload['mode']} public_url={payload.get('public_url')}")
    raise click.exceptions.Exit(exit_code)


def _gw_cmd() -> str:
    return ".\\gemini-gateway.exe" if getattr(sys, "frozen", False) else "gemini-gateway"


@cli.command("start")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--background", "background", is_flag=True, default=False, help="Run dedicated Chrome and local gateway in persistent background daemon mode (survives terminal close; stop with `gemini-gateway stop`).")
@click.option("--show-chrome", is_flag=True, default=False, help="Open or bring the dedicated Chrome window to the foreground for manual sign-in or troubleshooting (never logs in automatically).")
@click.option("--local-only", is_flag=True, default=False, help="Skip public entry activation; run local loopback only.")
@click.option("--yes", is_flag=True, default=False, help="Non-interactive mode.")
@click.option("--timeout", default=30, type=int, show_default=True, help="Startup readiness timeout in seconds.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/start/v1 JSON on stdout.")
def cmd_start(
    home_dir: Optional[Path],
    background: bool,
    show_chrome: bool,
    local_only: bool,
    yes: bool,
    timeout: int,
    as_json: bool,
) -> None:
    """Start dedicated Chrome, local gateway, and configured entry in persistent background mode with live verification."""
    if timeout < 1 or timeout > 300:
        raise click.UsageError("--timeout must be between 1 and 300")
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    payload, exit_code = run_gateway_start(
        resolved_home,
        show_chrome=show_chrome,
        local_only=local_only,
        background=background,
        timeout=float(timeout),
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        for st in payload.get("steps") or []:
            mark = "OK" if st.get("ok") else "FAIL"
            click.echo(f"[{mark}] {st.get('step')}: {st.get('detail', '')}")
        if payload.get("ok"):
            gw_cmd = _gw_cmd()
            click.echo(
                "后台常驻已就绪（专用 Chrome 默认无窗口静默运行，任务栏无图标属正常；"
                f"需要手动登录或排障请直接双击包目录里的 `open-login-window.bat` 或运行 `{gw_cmd} show-chrome`，"
                f"完成后运行 `{gw_cmd} hide-chrome` 收回后台；"
                f"停止全部服务请运行 `{gw_cmd} stop --yes`）。"
            )
        else:
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("show-chrome")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--timeout", default=30, type=int, show_default=True, help="Chrome launch readiness timeout in seconds.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/chrome/v1 JSON on stdout.")
def cmd_show_chrome(home_dir: Optional[Path], timeout: int, as_json: bool) -> None:
    """Bring the dedicated Chrome window to the foreground (or launch it visibly) for manual Gemini login or troubleshooting."""
    if timeout < 1 or timeout > 300:
        raise click.UsageError("--timeout must be between 1 and 300")
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    payload, exit_code = run_gateway_show_chrome(resolved_home, timeout=float(timeout))
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("ok"):
            gw_cmd = _gw_cmd()
            click.echo(
                f"专用 Chrome 窗口已唤出到前台（state={payload.get('state')}, CDP {payload.get('cdp_port')}）。\n"
                "请在弹出的专用 Chrome 窗口中手动登录 Gemini（登录态保存在 ./chrome-profile，软件绝不自动登录）。\n"
                f"完成后：运行 `{gw_cmd} hide-chrome` 可将其无痕收起回静默后台；"
                f"或直接关闭该 Chrome 窗口（/运行 `{gw_cmd} stop --yes`），下次双击/启动将继续静默运行。"
            )
        else:
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("hide-chrome")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/chrome/v1 JSON on stdout.")
def cmd_hide_chrome(home_dir: Optional[Path], as_json: bool) -> None:
    """Hide the dedicated Chrome window back into silent background mode without closing Chrome or losing tabs."""
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    payload, exit_code = run_gateway_hide_chrome(resolved_home)
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        if payload.get("ok"):
            if payload.get("state") == "not_running":
                click.echo("当前没有运行中的本实例专用 Chrome。")
            else:
                gw_cmd = _gw_cmd()
                click.echo(
                    f"专用 Chrome 窗口已收起至静默后台（CDP {payload.get('cdp_port')}，任务栏无图标，浏览器会话继续保持；"
                    f"需要再次打开请双击 `open-login-window.bat` 或运行 `{gw_cmd} show-chrome`，彻底停止请运行 `{gw_cmd} stop --yes`）。"
                )
        else:
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("stop")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--yes", is_flag=True, default=False, help="Skip interactive confirmation.")
@click.option("--keep-chrome", is_flag=True, default=False, help="Keep dedicated Chrome running.")
@click.option("--keep-gateway", is_flag=True, default=False, help="Keep local gateway running.")
@click.option("--json", "as_json", is_flag=True, help="Output gemini-gateway/stop/v1 JSON on stdout.")
def cmd_stop(
    home_dir: Optional[Path],
    yes: bool,
    keep_chrome: bool,
    keep_gateway: bool,
    as_json: bool,
) -> None:
    """Stop managed entry, local gateway, and dedicated Chrome cleanly in reverse order (preserves chrome-profile; never kills unmanaged processes)."""
    resolved_home = Path(home_dir).resolve() if home_dir else default_home_dir()
    is_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    payload, exit_code = run_gateway_stop(
        resolved_home,
        yes=yes,
        keep_chrome=keep_chrome,
        keep_gateway=keep_gateway,
        is_tty=is_tty,
        prompt_fn=(lambda msg: click.prompt(msg, err=True)) if is_tty else None,
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        for st in payload.get("steps") or []:
            click.echo(f"[{st.get('service')}] {st.get('action')} {st.get('detail', '')}".strip())
        if payload.get("state") != "ok":
            click.echo(f"gemini-gateway: {payload.get('error')}", err=True)
    raise click.exceptions.Exit(exit_code)


@cli.command("revoke-all")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--json", "as_json", is_flag=True, help="Output JSON summary.")
def cmd_revoke_all(home_dir: Optional[Path], as_json: bool) -> None:
    """Emergency revoke all active OAuth access and refresh tokens."""
    try:
        cfg = GatewayConfig.from_env(home_dir=home_dir)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    storage = GatewayStorage(cfg.db_path)
    try:
        access_n, refresh_n = storage.revoke_all_tokens()
        audit = AuditLogger(cfg.audit_log_path)
        audit.log(
            "auth.revoke_all",
            ok=True,
            actor="cli",
            detail={"revoked_access_count": access_n, "revoked_refresh_count": refresh_n},
        )
    finally:
        storage.close()

    payload = {
        "ok": True,
        "revoked_access_tokens": access_n,
        "revoked_refresh_tokens": refresh_n,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        click.echo(f"Revoked {access_n} access token(s) and {refresh_n} refresh token(s).")


@cli.command("status")
@click.option("--home", "home_dir", type=click.Path(path_type=Path), default=None, help="Gateway state directory.")
@click.option("--local", "local_only", is_flag=True, default=False, help="Show original local DB & telemetry counters only.")
@click.option("--probes", "run_probes", is_flag=True, default=False, help="Run read-only public four probes against configured entry.")
@click.option("--json", "as_json", is_flag=True, help="Output JSON status.")
def cmd_status(home_dir: Optional[Path], local_only: bool, run_probes: bool, as_json: bool) -> None:
    """Show gateway service orchestration status + local DB/telemetry counters (read-only; never outputs secrets)."""
    try:
        cfg = GatewayConfig.from_env(home_dir=home_dir)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    payload, exit_code = run_gateway_status(cfg, local_only=local_only, run_probes=run_probes)
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
    else:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
    raise click.exceptions.Exit(exit_code)
