# gemini-page-gateway

Self-hosted loopback Remote MCP gateway (`127.0.0.1` only, default port `8790`) with OAuth 2.1, structured telemetry, audit logging, and a frozen 13-tool v1 toolset for `gemini-page-cli`.

For installation, end-to-end quick start, and Tailscale Funnel setup, see the repository root [README.md](../../README.md) and [TAILSCALE.md](../../TAILSCALE.md).

## Hard Security Redlines

1. **Loopback-only bind (`127.0.0.1`)** and port `8787` (reserved) is hard-forbidden.
2. **Fixed 13-tool cap (`MAX_TOOL_COUNT = 13`)**: frozen at startup; `mcp_server.add_tool()` is blocked after freeze.
3. **Dedicated Chrome profile only — NEVER touch personal default Chrome User Data**:
   - Browser CDP port (`--browser-cdp-port` / `GATEWAY_BROWSER_CDP_PORT`) **MUST** point to your dedicated Chrome instance.
   - Bind the expected profile directory with `--browser-expected-profile` (`GATEWAY_BROWSER_EXPECTED_PROFILE`), optional `--browser-profile-marker-sha256` (`GATEWAY_BROWSER_PROFILE_MARKER_SHA256`), and optional `--browser-forbidden-profile-marker` (`GATEWAY_BROWSER_FORBIDDEN_PROFILE_MARKERS`). If `browser status` omits `profile`, references default `Google\Chrome\User Data` or a configured forbidden marker, or mismatches the bound path/marker, the gateway fails closed.
4. **Master token public-surface restriction**:
   - By default `allow_master_token_bearer=False`: the master token is **not** accepted as a Bearer token on `/mcp` (explicit escape hatch `--allow-master-bearer` / `GATEWAY_ALLOW_MASTER_TOKEN_BEARER=1`, default OFF).
   - `/oauth/authorize` only accepts `master_token` form approval on direct loopback requests; proxied/public requests must use a 120s one-time pairing code (`gemini-gateway pair`).
   - Local control plane routes (`/local/pair`, `/v1/control/*`, `/v1/human/tickets`) remain direct-loopback-only and authenticated with the master token.
5. **Never click "Always allow" / "始终允许"**: enforced on `browser_act(click)` (single unique element match + `text`/`aria-label`/`title` check) and `browser_act(press)` (`Enter`/`Space` inspect `:focus` first).
6. **Never auto-resend**: zero retry loops on HTTP 429, CAPTCHA, or anti-bot verification gates.
7. **Persistent Emergency Stop**: `POST /v1/control/emergency-stop` pauses writes on disk (`home_dir/write_paused.flag`, surviving restart until explicitly resumed) and terminates all managed process trees via Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) / POSIX process groups. `process_manage(status|output|stop|kill_all)` remains available even in `read_only` or `write_paused` modes.

## High-Risk Switch: `--allow-exec` (Default OFF)

> **WARNING**: Enabling `--allow-exec` (or `GATEWAY_ALLOW_EXEC=1`) **is equivalent to handing a shell to the model as the current OS user.**

- **When `--allow-exec` is OFF (default)**: `command_run` and `process_manage` **reject all commands/subcommands that execute workspace code or load workspace config/plugins**, including `pytest`, `python -m pytest`, `python -m unittest`, `mypy`, `python -m mypy`, `python -m flake8`, `npm test`, `npm run *`, `pnpm test`, `pnpm run *`, `go test`, `go build`, `go vet`, `go fmt`, `cargo test`, `cargo build`, `cargo check`, `cargo clippy`, `cargo fmt`, `cargo metadata`, and `cargo tree`. Only pure analysis and allowlisted VCS commands (`git`, `rg`, `ruff check`, `ruff format --check`, `python -P -m py_compile|compileall|ruff`, `npm|pnpm ls|outdated|audit`, `go version|list`, `cargo --version`) are allowed under strict structured option allowlists, with `PathJail` enforcement on all positional path arguments and sensitive-file filtering (blocking `rg --hidden`, `git grep --untracked`, and sensitive matches in output).
- **When `--allow-exec` is ON**: workspace code/plugin-executing commands run under Windows execution isolation (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)` + Low Mandatory Level `S-1-16-4096` + hardened Job Object `KILL_ON_JOB_CLOSE`/`ACTIVE_PROCESS`/`JOB_MEMORY`/`PROCESS_TIME`/`UI_RESTRICTIONS`; degrades explicitly with `b3.exec_isolation_degraded` audit logs). Low IL enforces `NO_WRITE_UP` and strips admin/debug privileges, but same-user read access and outbound sockets still require a dedicated untrusted OS account + Windows Firewall rule — therefore `/v1/perms` continues to report `policy.allow_exec = true` with a `HIGH_RISK` shell-equivalent warning.

## High-Risk Switch: `--allow-browser-write` / `browser_act` (Default OFF)

> **HIGH RISK**: `browser_act` (`L3_BROWSER_WRITE`) performs interactive browser writes (`click`, `fill`, `press`, `goto`, `tab_new`, `tab_close`) inside the dedicated Chrome session.

- **Triple Gate (Fail-Closed)**: `browser_act` is **denied by default** and requires ALL THREE gates to be open simultaneously: `read_only=False` (`--allow-write`) AND `write_paused=False` AND `allow_browser_write=True` (`--allow-browser-write` / `GATEWAY_ALLOW_BROWSER_WRITE=1`).
- **Domain Allowlist Required**: `--browser-allow-domain` is fail-closed when empty; Google/Gemini/Mail/Drive/Cloud metadata domains are permanently hard-denied.
- `/v1/perms` reports `policy.allow_browser_write`, `policy.allow_browser_write_warning`, `policy.browser_allowed_domains`, and `policy.browser_cdp_port`.

## Snapshot Storage, Diff & Rollback Control Plane

- **Snapshot Storage**: Before each `fs_write` (`write`/`patch`), the gateway captures pre-write file bytes + metadata (`path`, `mtime`, `size`) and persists them asynchronously under `{gateway_home}/snapshots/{task_id}/{snapshot_id}/` (with `_meta.json` and owner-only NTFS/POSIX ACL).
- **Snapshot Diff (`GET /v1/tasks/{task_id}/diff`)**: Direct loopback-only unified diff with `path` (PathJail-validated), `stat=true`, `max_bytes` (default 256KB), `cursor` pagination, and binary file marking (`binary=true`).
- **Rollback (`POST /v1/control/rollback`)**: Direct loopback + master token authenticated; requires exact case-sensitive `confirm="rollback <task_id> <snapshot_id>"`, supports `dry_run=true`, enforces a per-`task_id` single-flight lock (`409 busy`), and emits `control.rollback_initiated` / `control.rollback_completed` audit events. Never runs automatically.

## Local-Only Web Console

- **`GET /ui/console`** (configurable via `--console-path` / `GATEWAY_CONSOLE_PATH_PREFIX`, default `/ui`): Strictly bound to `127.0.0.1` (non-loopback/proxied requests return `404`), zero external resource dependencies (inline HTML/CSS/JS + strict CSP), read-only display of `/health`, `/v1/catalog`, `/v1/perms`, `/v1/processes`, and `/v1/audit` (10s polling), plus a two-step confirmed Emergency Stop action.
- **`GET /v1/audit`**: Direct loopback-only sanitized audit log query (`limit`, `offset`, `type`).

## Fail-Closed Domain Policies

- **Browser (`--browser-allow-domain` / `GATEWAY_BROWSER_ALLOWED_DOMAINS`)**: empty list is fail-closed. Google/Gemini/Mail/Drive/Cloud metadata domains are hard-denied even if misconfigured. In `read_only` mode, `browser_read` only inspects the current page (`status`/`tabs`/`text`/`query`/`links`/`screenshot`); `goto` requires `--allow-write` AND `--allow-browser-write`.
- **Web Fetch (`--web-allow-domain` / `GATEWAY_WEB_FETCH_ALLOWED_DOMAINS`)**: empty list is fail-closed. Enforces strict SSRF protection rejecting all non-global IPs (including `100.64.0.0/10` CGNAT/Tailscale, `198.18.0.0/15`, RFC1918, loopback, link-local, metadata) and uses single-resolution DNS-pinned TCP transport to prevent DNS rebinding TOCTOU.
  - *Environment note*: On hosts with transparent TUN/fake-IP proxies returning `198.18.x.x` from system DNS, `web_research(action="fetch")` will deny those fake IPs as non-global until DNS/proxy topology is configured explicitly.

## `ask_human` Policy Exception

`ask_human` (`L1_HUMAN_CHANNEL`) intentionally keeps `mutating=False` (available even in `read_only=True` or `write_paused=True`) while declaring `readOnlyHint=False, idempotentHint=False`: it **never mutates workspace files** and only appends redacted tickets to gateway-owned `home_dir/human_queue.jsonl` (owner-only ACL, outside workspace). It enforces per-session rate limits, scopes MCP `list`/`status` to the caller's session, requires the master token on `GET /v1/human/tickets`, and automatically archives answered tickets to `human_queue.archive.jsonl` so the pending-ticket capacity cannot be permanently exhausted.

## CLI Quick Reference

> **Portable bundle vs. source install (`PATH`)**: Bare `gemini-gateway ...` commands below assume an activated source/venv install on `PATH`. In the standalone Windows portable bundle (not on `PATH`), open a terminal **inside the extracted bundle folder** and prefix commands with `.\` and `.exe` (e.g., `.\gemini-gateway.exe show-chrome`, `.\gemini-gateway.exe status`, `.\gemini-gateway.exe stop --yes`). For first-time manual Gemini login in the portable bundle, **prefer double-clicking `open-login-window.bat`** in the bundle root (no terminal required).

See the repository root [README.md](../../README.md), [ADDON-CLI.md](../../ADDON-CLI.md), and [TAILSCALE.md](../../TAILSCALE.md) for full installation, public entry setup, and lifecycle guides.

| Command | Mode | Description |
|---|---|---|
| `gemini-gateway init` | Write | Initialize gateway home, owner-only `master.token`, SQLite DB, and log/snapshot directories (never resets `permissions.json`). |
| `gemini-gateway serve` | Foreground | Run loopback gateway on `127.0.0.1:<port>`, reading persisted `permissions.json` (single-process CLI permission overrides apply to `serve` only). |
| `gemini-gateway perms [readonly\|standard\|advanced]` | Read / Write | View or persist permission mode in `permissions.json` (atomic write + `.bak` + owner-only ACL); `advanced` requires explicit item flags and confirmation (`--yes` still prints risk notices to stderr and writes audit); supports `--restart` and `--repair`. |
| `gemini-gateway pair [--check] [--force]` | Write / Read | Mint a 120s one-time pairing code (requires a pending auth request unless `--force`), or `--check` live gateway health + real token exchange DB record + real `gateway_ping` tool receipt. |
| `gemini-gateway setup <tailscale\|domain\|local>` | Entry Orchestration | Configure public entry (Tailscale Funnel, managed `cloudflared` tunnel, or local-only), run four public probes, roll back on failure, and close old owned entry on switch (offline unit-tested; not yet verified live online). |
| `gemini-gateway start` | Orchestration | Start/reuse silent dedicated Chrome (`hidden`, zero visible window/taskbar flash; verified against `browser_expected_profile` and read-only account guard; requires pre-installed Google Chrome, bundle does not ship Chrome) -> local gateway (13 tools + `/v1/perms` & entry match) -> configured entry -> pair summary (`--background`, `--show-chrome`, `--local-only`). Refuses `--background` while a foreground REPL owns the instance. |
| `gemini-gateway show-chrome` | Window Control | Unhide and bring this instance's dedicated Chrome window to the foreground in-place (or launch it visibly if not yet running) for manual Gemini login or troubleshooting (`--timeout`, `--json`); never logs in automatically and never touches personal Chrome. Portable bundle users can double-click `open-login-window.bat` (recommended) or run `.\gemini-gateway.exe show-chrome` inside the bundle folder. |
| `gemini-gateway hide-chrome` | Window Control | Hide this instance's running dedicated Chrome window back into silent background mode (`SW_HIDE` on Windows, zero taskbar icon) without closing Chrome or losing open tabs (`--json`). |
| `gemini-gateway stop` | Orchestration | Gracefully stop managed entry -> gateway -> dedicated Chrome (`Browser.close` first so `chrome-profile` persists cleanly, then PID tree/dedicated-profile sweep) in reverse order (`--yes`, `--keep-chrome`, `--keep-gateway`); verifies Funnel mapping ownership and never kills unmanaged processes or other instances. |
| `gemini-gateway status` | Read-only | Service orchestration status (`chrome`/`gateway`/`entry`/`pair`/`workspace`/`permissions`) + original local DB/telemetry counters (`--local`, `--probes`, `--json`). |
| `gemini-gateway logs [--audit\|--telemetry]` | Read-only / Export | Redacted reverse-chronological log tail, filter (`--tail`, `--tool`, `--failed`), and sensitive-content-guarded `--export PATH`. |
| `gemini-gateway revoke-all` | Emergency | Immediately revoke all active OAuth access and refresh tokens. |

State files under `--home` (default `%LOCALAPPDATA%\gemini-page-gateway` for source installs, or `<exe_dir>\data\gateway` for the standalone Windows portable bundle; always outside any workspace/git repo): `service.json`, `permissions.json` (+ `.bak`), `entry.json`, `managed_pids.json`, `service.lock`, `master.token`, `gateway.db`, `logs/audit.jsonl`, `logs/telemetry_events.jsonl`. Relative paths in `service.json` (`./workspace`, `./chrome-profile`) resolve relative to the executable directory (never `cwd`). Each portable bundle auto-allocates and persists free loopback gateway/CDP ports on first run (never claiming `8787`, `8790`, or `9322`) and verifies `instance_id` before reusing any running gateway.

```powershell
gemini-gateway init --home "C:\Users\example\AppData\Local\gemini-page-gateway"
gemini-gateway serve `
  --home "C:\Users\example\AppData\Local\gemini-page-gateway" `
  --workspace "C:\Users\example\workspace" `
  --port 8790 `
  --public-url "https://gw.example.com" `
  --searxng-url "http://127.0.0.1:8888" `
  --web-allow-domain docs.python.org `
  --browser-allow-domain example.org `
  --browser-cdp-port 9322 `
  --browser-expected-profile "C:\Users\example\gemini-chrome-profile"
```

- Runs in `--read-only` mode by default. Add `--allow-write` to enable `fs_write`, `task_board`, and allowlisted mutating `git` operations; add `--allow-browser-write` to enable `browser_act` and `browser_read(goto)`; add `--allow-exec` ONLY when you intentionally accept full shell-equivalent risk for workspace test/build execution.
- `--home` must reside outside any git repository/workspace (default on Windows: `%LOCALAPPDATA%\gemini-page-gateway`).

### `page-cli` Native Telemetry Integration

Structured telemetry events are written to `%LOCALAPPDATA%\gemini-page-gateway\logs\telemetry_events.jsonl` (`seq/task_id/call_id/phase`). To wire `page-cli` in `native` telemetry mode, configure `%LOCALAPPDATA%\gemini-page-cli\config.json`:

```json
{
  "default_profile": "default",
  "profiles": {
    "default": {
      "ask": { "gateway_telemetry": "native" },
      "gateway": {
        "health_url": "http://127.0.0.1:8790/health",
        "events_log": "C:\\Users\\example\\AppData\\Local\\gemini-page-gateway\\logs\\telemetry_events.jsonl"
      }
    }
  }
}
```

You can also pass `--gateway-telemetry native --gateway-events "<path>"` or set `PAGE_CLI_GATEWAY_EVENTS_LOG` (when `gateway.events_log` is configured, `auto` mode automatically selects `native`).
