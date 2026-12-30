# gemini-page-cli

[中文](README.md) | English

![version](https://img.shields.io/badge/version-v0.3.1-blue)
![platform](https://img.shields.io/badge/platform-Windows-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)
![tests](https://img.shields.io/badge/tests-295%20passed-brightgreen)

gemini-page-cli: built to meet most people's needs for working with the Gemini web app, this project lets you use Gemini on the web the way you use a terminal. It also comes with tools that can call your local machine, so now it can work on your computer just like other CLIs.

## Features

- **Terminal chat**: Talk to the Gemini web app from your terminal, without keeping a browser window open
- **File attachments**: Send local files to Gemini, images and videos included
- **Local tools**: Gemini can call local tools to read files, write files, search code, run commands, and look things up on the web
- **Models and quota**: Switch models, check quota, and view session history, each with its own command
- **Silent browser**: The dedicated browser runs quietly in the background, no flashing window, no stealing focus; close the terminal and the browser closes with it, your login stays
- **Ready out of the box**: The package ships with a default workspace and a dedicated browser profile, no manual path setup
- **Multiple instances**: Copy the whole folder and rename it to run more accounts; each copy has its own workspace, login, and ports
- **Three permission levels**: Read-only / Standard / Advanced; switch once and it stays
- **Public entry**: Optional Tailscale Funnel or your own domain tunnel, so the web app can reach your local tools from outside
- **Honest errors**: Hits a limit, not logged in, or the page changed — it stops and tells you, no silent fallback, no auto-retry

## Architecture

```mermaid
flowchart LR
    U[Your terminal<br/>gemini-page-cli.exe] -->|ask / REPL| P[page-cli<br/>page driver]
    P -->|CDP control| C[Dedicated Chrome<br/>logged into Gemini web]
    C -->|custom MCP connector| G[Local gateway<br/>gemini-gateway]
    G --> T[13 local tools<br/>files / commands / web]
    G -.optional public entry.-> F[Tailscale Funnel<br/>or domain tunnel]
    F -.-> C
```

Three parts:

- `gemini-page-cli.exe`: The main program. Double-click to start chatting; this is the only one most users need to touch
- `page-cli.exe`: The low-level page driver — sends questions, reads replies, runs self-checks
- `gemini-gateway.exe`: The local gateway that provides MCP tools to the Gemini web app

## Quick start

### Requirements

- Windows
- Chrome installed (this package does not bundle Chrome itself; it needs to already be on your computer)

### Steps

1. Download the zip and extract it to any folder (not inside a Git repository)
2. Double-click `open-login-window.bat` and log into Gemini manually in the dedicated Chrome window that pops up (the software never logs in for you)
3. Close that window once you are logged in
4. Double-click `gemini-page-cli.exe` and wait for the six-step self-check:
   - `[1/6]` Config and permissions
   - `[2/6]` Dedicated Chrome starts (silent, no window; no taskbar icon is normal)
   - `[3/6]` Local gateway starts
   - `[4/6]` Public entry (defaults to local; skip it if you only use it on this machine)
   - `[5/6]` Self-check (waits for the page to load, up to 30 seconds)
   - `[6/6]` Ready, you are in the chat
5. Just type to ask. Slash commands like `/doctor` and `/quota` show status

The package already includes a default workspace `workspace/` and a dedicated browser profile `chrome-profile/`, so there is no path setup to do.

### Running multiple accounts

You get one instance by default. To run more, copy the whole folder and rename it; each copy has its own workspace, login, and ports, and they do not interfere with each other.

Note: only copy a fresh, never-logged-in package. Do not copy a folder that is already logged in and paired.

### Background mode

Double-clicking runs in the foreground: close the terminal and the browser closes too. To keep the browser and gateway running in the background (so the web app can call local tools any time):

```powershell
.\gemini-page-cli.exe --background
.\gemini-page-cli.exe stop
```

## Commands

| Command | Description |
|---|---|
| `gemini-page-cli.exe` | Double-click or run with no arguments to start chatting |
| `ask "question"` | Ask a single question |
| `ask --file <path>` | Ask with a local file attached, images and videos included |
| `ask --model <model>` | Ask with a specific model |
| `ask --continue` | Continue the previous conversation |
| `model` | View / switch model |
| `quota` | Check quota (honestly shows unknown when the page does not expose a number) |
| `sessions` | View session history |
| `logs` | View logs |
| `doctor` | Full self-check |
| `perms` | View / switch permission level |
| `setup tailscale` | Set up a Tailscale Funnel public entry |
| `setup domain` | Set up your own domain tunnel entry |
| `setup local` | Local use only |
| `pair` | Pair the connector with the Gemini web app |
| `show-chrome` | Bring up the dedicated Chrome window (for logging in) |
| `hide-chrome` | Send the dedicated Chrome back to the silent background |
| `start` / `stop` / `status` | Background mode start, stop, and status |

Run commands from a terminal opened inside the extracted package folder, with the `.\` prefix, for example `.\gemini-page-cli.exe show-chrome`.

## Local tools (13)

The Gemini web app calls these through a custom MCP connector. You click the confirmation dialogs yourself:

| Tool | Description |
|---|---|
| `gateway_ping` | Gateway health check |
| `fs_read` | Read local files |
| `fs_write` | Write local files |
| `code_search` | Search code |
| `command_run` | Run local commands |
| `process_manage` | Manage local processes |
| `web_research` | Look things up on the web |
| `browser_read` | Read browser pages |
| `browser_act` | Act on browser pages |
| `ask_human` | Ask the user to confirm |
| `generate_image` | Image generation (reserved) |
| `dispatch_task` | Dispatch local tasks |
| `task_board` | Task board |

## Permission levels

These control what Gemini is allowed to do. Switch once and it stays until you change it:

| Level | Read | Write files | Run commands / dispatch |
|---|---|---|---|
| Read-only (default) | ✅ | ❌ | ❌ |
| Standard | ✅ | ✅ | ❌ |
| Advanced | ✅ | ✅ | ✅ |

Read-only by default; switch up when you need to. Switching to Advanced asks for confirmation. If the permissions file is corrupted, it stops with an error instead of silently downgrading.

## Configuration

- `workspace/`: The default workspace, the range Gemini can read and write
- `chrome-profile/`: The dedicated browser profile; your login lives here. Do not share it, and do not copy a logged-in one
- `data/`: This instance's state, pairing, logs, and port records
- Ports are auto-assigned from free ports on first start and remembered, so multiple instances do not clash
- Public entry config is stored per instance; tunnel conflicts error out clearly instead of silently sharing

## Public entry

If you want the Gemini web app to reach your computer from outside and call local tools, set up a public entry:

- Tailscale Funnel (recommended)
- Your own domain tunnel

Run `.\gemini-page-cli.exe setup tailscale` or `setup domain` in a terminal inside the package folder and follow the prompts. Local-only use needs none of this.

## FAQ

**Why is there no browser window after startup?**
The dedicated Chrome starts fully silent with no window by design — no flashing, no stealing focus, and no taskbar icon is normal. Double-click `open-login-window.bat` when you need to log in.

**Do I have to log in again every time?**
No. Your login is stored in `chrome-profile/`; log in once and every later start is already logged in.

**What happens to the browser when I close the terminal?**
In double-click foreground mode it closes with the terminal, login kept. In background mode it stays; use `stop` to shut it down.

**Can I run multiple accounts?**
Yes. Copy a fresh, never-logged-in folder and rename it; each copy is independent. Do not copy a logged-in folder.

**Can I use it without Chrome?**
No. The package only ships an empty browser profile; Chrome itself must already be installed on your computer. Edge and other browsers are not supported yet — feel free to fork and add them.

**Why does quota show unknown?**
When the Gemini page does not expose a remaining-quota number, it honestly shows unknown instead of estimating.

**Why does step 5 of the self-check take a while?**
Cold page loads are slow; the self-check waits for the page to be ready (up to 30 seconds) and then passes on its own.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Says not logged in after double-click | Double-click `open-login-window.bat`, log in manually, close the window, then double-click the main program again |
| Icons show as garbled text | Usually a proxy breaking font domains; the program already bypasses those directly. If it persists, check your proxy rules |
| Refuses to start inside a Git repository | Move it to a normal folder outside the repo; this guard prevents tokens from being committed by accident |
| Command not found | Open the terminal inside the package folder and use the `.\` prefix |
| Selectors break after a page redesign | The program reports the broken adapter and stops, no silent fallback; wait for an update or open an issue |
| Hit a limit / verification appears | The program stops and does not auto-retry; wait for the limit to reset or handle the verification manually |

For a detailed self-check, run `.\page-cli.exe doctor` in a terminal inside the package folder.

## Usage notes and red lines

- Use your own Gemini account only. Login is fully manual; the software does not extract sessions, export cookies, or bypass limits
- It stops when it hits a limit or a verification, with no auto-retry
- You click tool confirmation dialogs yourself; nothing auto-approves
- Please follow Gemini's terms of service. This project is not for bulk multi-account use or resale

## Roadmap

- [ ] Faster self-check
- [ ] More browser engines (contributions welcome)
- [ ] Wire up the image generation tool
- [ ] Full test pass on a clean Windows environment

## Contributing

Issues and PRs are welcome. If you change page-adapter code, please describe the current Gemini page structure and how you verified it. Run the full test suite before submitting.

## License

MIT

## Thanks

Thanks to everyone who tried it, reported back, and shared suggestions.
