# cli-anything-chrome (Windows Port)

Windows-hardened CDP driver CLI used by `gemini-page-cli` and `gemini-page-gateway`.

## Key Highlights

1. **Cross-platform file locking (`utils/state.py`)**: replaced POSIX-only `fcntl.flock` with `msvcrt.locking` on Windows (and `fcntl.flock` on POSIX) plus retry-safe atomic `os.replace`.
2. **Cross-platform paths (`utils/state.py`)**: replaced hardcoded `/data/chrome-cli/{state.json,profile}` with `%LOCALAPPDATA%\cli-anything-chrome` on Windows (`~/.cli-anything-chrome` on POSIX), overridable via `CHROME_CLI_STATE`, `CHROME_CLI_PROFILE`, `CHROME_CLI_PORT`.
3. **Windows Chrome discovery & headed mode (`chrome_cli.py`)**: replaced POSIX `PATH.split(":")` lookup with `shutil.which` + Windows standard Chrome install dirs + Registry `App Paths`. Replaced forced `--headless=new` / `--no-sandbox` / `--disable-dev-shm-usage` with explicit `--headed` (default) / `--headless`, Linux-gated flags, Windows detached spawn, `browser attach`, and graceful `Browser.close` / `taskkill` stop.
4. **Loopback proxy bypass & explicit target resolution (`utils/cdp.py`)**: HTTP `/json/*` uses `ProxyHandler({})` and WebSocket passes `http_no_proxy=["127.0.0.1", "localhost", "::1"]` so local proxies (e.g. Clash) never break CDP. `list_targets` filters out unattachable/`devtools://`/`chrome-extension://` targets by default, and `find_target` adds strict `--target` / `--url-match` / `--no-fallback` semantics.

## Install

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -e packages\cli-anything-chrome
```

## Quick Usage

```powershell
# Attach to an already-running Chrome on port 9322
cli-anything-chrome --port 9322 --json browser status
cli-anything-chrome --port 9322 --json tab list
cli-anything-chrome --port 9322 --json eval "document.title"

# Or launch a managed headless test Chrome
cli-anything-chrome --json browser start --headless --port 9323 --profile C:\Users\example\test-profile
cli-anything-chrome --json browser stop
```

> **Note for running E2E tests**: Clear `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` before running `pytest packages/cli-anything-chrome`, because Chromium inherits proxy environment variables and may fail to connect to loopback test fixtures.
