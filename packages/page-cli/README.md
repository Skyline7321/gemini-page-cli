# gemini-page-cli (`page-cli`)

CLI remote controller for driving a dedicated, already signed-in Gemini Web page via Chrome DevTools Protocol (CDP).

For full three-package installation and end-to-end gateway setup, see the repository root [README.md](../../README.md).

## Installation Order

`gemini-page-cli` depends on the local package `cli-anything-chrome` (not published on PyPI). Install `cli-anything-chrome` first:

```powershell
py -3.11 -m pip install ./packages/cli-anything-chrome ./packages/page-cli
```

## Commands

> **Portable bundle vs. source install (`PATH`)**: Bare `page-cli ...` commands below assume an activated source/venv install on `PATH`. In the standalone Windows portable bundle (not on `PATH`), open a terminal **inside the extracted bundle folder** and run with `.\` and `.exe` (e.g., `.\page-cli.exe doctor`, `.\gemini-page-cli.exe ask "..."`, `.\gemini-page-cli.exe show-chrome`). For first-time manual Gemini sign-in in the portable bundle, **prefer double-clicking `open-login-window.bat`** in the bundle root (no terminal required).

| Command | Mode | Description |
|---|---|---|
| `page-cli ask [PROMPT]` | Write / Wait | Send a single prompt to Gemini Web, wait for completion, and print only the new answer (`--json`, `--file`, `--attach`, `--model`, `--continue`, `--mode task\|chat`, `--timeout`, `--target-id`, `--resume-task-id`, `--marker`, `--trace-out`). |
| `page-cli new` | Write (Lock) | Open or reset a fresh `/app` conversation and set mode (`--new-tab`, `--mode task\|chat`, `--target-id`); respects protected conversations and never sends. |
| `page-cli model [TIER\|keep]` | Read / Write | Inspect current model badge read-only (no lock) or switch model tier on a fresh `/app` page (acquires lock; readback verified; existing conversations return `model_locked` exit `3`). |
| `page-cli quota` | Read-only | Honest 3-tier quota readout (`numeric` when explicitly exposed in DOM / `limit_reached` / `unknown`); never navigates, clicks, or estimates. |
| `page-cli sessions` | Read-only | List rendered sidebar conversations (`--limit 1..100`, `--target-id`) with title, URL tail, and parsed time; excludes protected conversations. |
| `page-cli list` | Read-only | Low-level compatible sidebar conversation list (`--limit 1..100`, `--target-id`); filters out configured protected conversations. |
| `page-cli logs` | Read-only | Redacted reverse-chronological tail and filter of local CLI/gateway logs (`--tail 1..1000`, `--tool`, `--failed`, `--json`). |
| `page-cli status` | Read-only | Snapshot of Chrome CDP reachability, page readiness, selected target, account guard, mode, quota, entry, permissions, pair summary, single-flight lock/queue, and gateway health/catalog. |
| `page-cli doctor` | Read-only | Segmented diagnostics for config, lock/home writability, Chrome targets, DOM selectors, account guard retry, safety guards, quota readability, model badge, attachment limits, permissions persistence, entry state, pair status, log redaction, and protected conversations. |
| `page-cli queue` | Read / Write | Inspect single-flight OS lock and queue-hold state (`idle` / `in_flight` / `held` / `stale` / `corrupted`); `--clear --confirm '<phrase>'` manually releases a held queue. |
| `page-cli tools [NAME]` | Read-only | Inspect the local gateway 13-tool catalog (`GET /v1/catalog`); never touches Chrome or local workspace files. |
| `page-cli perms` | Read-only | Inspect local redlines, gateway policy posture, persisted mode, and per-tool confirmation annotations (`GET /v1/perms`); exits `0` for `ok` and `partial`. |
| `page-cli diff` | Read-only | View workspace snapshot diff from the local gateway (`GET /v1/tasks/{task_id}/diff`, `--task`, `--path`, `--stat`, `--max-bytes`, `--cursor`). |
| `page-cli rollback` | Write (Lock) | Roll back a task's workspace snapshot via local gateway (`--task`, `--snapshot`, `--confirm 'rollback <task_id> <snapshot_id>'`, `--dry-run`, `--json`); acquires single-flight lock. |
| `page-cli repl` | Interactive | Enter the interactive REPL shell (`--profile`, `--mode`, `--timeout`, `--target-id`, `--status-line/--no-status-line`; requires TTY; bare `page-cli` prints help only). |

Global options on `page-cli`: `--config <path>`, `--profile <name>`, `--cdp-port <port>`, `--lock-dir <dir>`.

## Configuration & Precedence

Configuration precedence (highest to lowest):

1. CLI options
2. Environment variables (`PAGE_CLI_*`)
3. Selected profile (`profiles.<name>`) in `config.json`
4. `profiles.default` in `config.json`
5. Built-in defaults

Default home directory on Windows: `%LOCALAPPDATA%\gemini-page-cli` for source installs (override via `PAGE_CLI_HOME`), or `<exe_dir>\data\page-cli` for the standalone Windows portable bundle. Default config file: `<home>\config.json` (override via `PAGE_CLI_CONFIG`). Relative paths in `config.json` (such as `./chrome-profile`) are resolved relative to the executable directory in portable bundles (or the config file directory for source installs), never the caller's current working directory (`cwd`).

### Environment Variables & Profile Keys

| Env Variable | Profile Key (`config.json`) | Default | Purpose |
|---|---|---|---|
| `PAGE_CLI_HOME` | — | `%LOCALAPPDATA%\gemini-page-cli` | State, lock, and default config directory |
| `PAGE_CLI_CONFIG` | — | `<home>\config.json` | Explicit config file path |
| `PAGE_CLI_PROFILE` | `default_profile` | `default` | Active profile name (`default` or any user-defined profile in `config.json`) |
| `PAGE_CLI_CDP_PORT` | `chrome.cdp_port` | `9322` | Dedicated Chrome remote debugging port |
| — | `chrome.window_mode` | `hidden` (portable bundle) / `offscreen` (legacy config default) | Dedicated Chrome launch window mode (`hidden` \| `minimized` \| `offscreen` \| `headless`); `hidden` starts completely silently with zero visible window or taskbar flash (in the portable bundle, double-click `open-login-window.bat` to open the login window without a terminal, or run `.\gemini-page-cli.exe show-chrome` / `.\gemini-page-cli.exe hide-chrome` from a terminal inside the extracted bundle folder; source installs on `PATH` may use `gemini-gateway show-chrome` / `hide-chrome`). Pre-installed Google Chrome is required (the release bundle does not include Chrome; missing Chrome reports `chrome_not_found` with install / `CHROME_PATH` guidance). |
| — | `chrome.user_data_dir` | `null` | Dedicated Chrome profile directory (never default Chrome User Data) |
| — | `attach.max_files` | `10` | Max files per prompt (hard cap 10; `max_file_bytes` 100 MB, `max_video_bytes` 2 GB, `max_total_bytes` 2 GB local protection cap) |
| — | `account.guard_retry_ms` | `6000` | Account guard hydration wait window in ms (0..30000; `guard_retry_interval_ms` 100..2000) |
| — | `limits.prompt_file_bytes` | `1048576` | Max UTF-8 prompt file size for `ask --file` (1 MiB) |
| `PAGE_CLI_LOCK_DIR` | `paths.lock_dir` | `<home>` | Single-flight lock & queue state directory |
| `PAGE_CLI_GATEWAY_HEALTH_URL` | `gateway.health_url` | `http://127.0.0.1:8790/health` | Loopback gateway health endpoint (empty string skips check) |
| `PAGE_CLI_GATEWAY_BASE_URL` | `gateway.base_url` | `null` (`http://127.0.0.1:8790`) | Loopback gateway base URL for `/v1/*` read-only endpoints |
| `PAGE_CLI_GATEWAY_EVENTS_LOG` | `gateway.events_log` | `null` | Native gateway structured telemetry JSONL path |
| `PAGE_CLI_GATEWAY_AUDIT_LOG` | `gateway.audit_log` | `null` | Legacy audit log telemetry path |
| `PAGE_CLI_EXPECTED_ACCOUNT` | `account.expected` | `null` (empty) | Optional expected account marker required in page text |
| `PAGE_CLI_FORBIDDEN_MARKERS` | `account.forbidden_markers` | `[]` (empty) | Optional comma-separated markers that trigger `account_guard` if present |
| `PAGE_CLI_PROTECTED_CONVERSATIONS` | `account.protected_conversations` | `[]` (empty) | Optional comma-separated conversation IDs refused before any attach/click/nav |

## Account Guard & Privacy Behavior

- **Release default (empty)**: `account.expected`, `account.forbidden_markers`, and `account.protected_conversations` are all empty by default. `page-cli` verifies that the attached tab is a logged-in Gemini page (fails closed if redirected to Google sign-in or logged out), without matching any hardcoded account.
- **No email echo**: Even when `PAGE_CLI_EXPECTED_ACCOUNT` or `PAGE_CLI_FORBIDDEN_MARKERS` is configured, `doctor`, `status`, `perms`, and `ask` outputs **never echo the raw email or marker string** — they only report boolean/count posture (e.g. `configured: true/false`, `account_configured`, `forbidden_account_markers_count`).
- **Fail-closed order**: Protected-conversation and account checks execute immediately on attach before reading conversation/sidebar DOM or sending input.

### Enabling Strict Self-Hosted Guards

To pin `page-cli` strictly to a dedicated Gemini account, block a personal account marker, and protect specific conversation IDs, configure environment variables or `config.json` with your own values (placeholders shown below):

**Option A — Environment variables (highest precedence, comma-separated for lists):**

```powershell
$env:PAGE_CLI_EXPECTED_ACCOUNT = "<dedicated-account-marker>"
$env:PAGE_CLI_FORBIDDEN_MARKERS = "<personal-account-marker>,<forbidden-tag>"
$env:PAGE_CLI_PROTECTED_CONVERSATIONS = "<protected-conv-id-1>,<protected-conv-id-2>"
```

**Option B — Profile configuration (`%LOCALAPPDATA%\gemini-page-cli\config.json`):**

```json
{
  "default_profile": "default",
  "profiles": {
    "default": {
      "chrome": { "cdp_port": 9322 },
      "account": {
        "expected": "<dedicated-account-marker>",
        "forbidden_markers": ["<personal-account-marker>"],
        "protected_conversations": ["<protected-conv-id-1>"]
      }
    }
  }
}
```

Setting an environment variable to an empty string (`""`) explicitly clears the corresponding profile value for that invocation.

## `UNKNOWN` Semantics & Exit Codes

`page-cli` enforces a cross-process single-flight lock (`SingleFlightGuard`) and never auto-resends after a click has been dispatched:

| Exit Code | Meaning | Queue / Lock State |
|---|---|---|
| `0` | Success (`done` / `ok` / `partial` for `perms` / warn-only `doctor`) | Released (`idle`) |
| `2` | `UNKNOWN` (e.g. `turn_timeout`, `send_unconfirmed`, `session_unbound`, `network_unavailable`, `tool_still_in_flight`, `gateway_telemetry_unavailable`) | **Held** (`queue_held=true`) to prevent duplicate sends; recover read-only via `page-cli ask --resume-task-id <id>` |
| `3` | Operational / safety error (`account_guard`, `protected_conversation`, `adapter_broken`, `safety_stop`, `confirmation_blocked`, `round_binding_failed`) | Released if failed before send; held if failed after send |
| `4` | Busy (another `ask` is in flight or queue is held from an unresolved `UNKNOWN`) | Unchanged (`retry_after` reported) |
| `64` | Usage or configuration validation error (`ConfigError`, invalid flags/ranges) | Untouched |
| `130` | Interrupted (`SIGINT` / `SIGTERM`) | Held if already submitted (`UNKNOWN`), released otherwise |
