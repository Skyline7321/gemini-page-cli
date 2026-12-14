# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller onedir spec for gemini-page-cli Windows release bundle (Spec Section 7.1).

Produces a single shared-runtime onedir directory `gemini-page-cli/` containing:
  - gemini-page-cli.exe  (interactive startup initializer + REPL shell / pass-through)
  - page-cli.exe         (one-shot page-cli entrypoint)
  - gemini-gateway.exe   (local MCP gateway & orchestration entrypoint)
  - _internal/           (shared Python runtime, 3 local packages, and pinned deps)
"""
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

SPEC_DIR = Path(SPECPATH).resolve()
REPO_ROOT = SPEC_DIR.parent
ICON_PATH = str(REPO_ROOT / "assets" / "gemini-page-cli.ico")
VERSION_INFO = str(SPEC_DIR / "version_info.txt")

EXTRA_PATHS = [
    str(REPO_ROOT / "packages" / "cli-anything-chrome"),
    str(REPO_ROOT / "packages" / "page-cli"),
    str(REPO_ROOT / "packages" / "gateway"),
]

HIDDEN_IMPORTS = sorted(
    set(
        [
            "cli_anything.chrome",
            "cli_anything.chrome.chrome_cli",
            "cli_anything.chrome.utils.cdp",
            "cli_anything.chrome.utils.state",
            "page_cli",
            "page_cli.cli",
            "page_cli.exe_entry",
            "page_cli.repl",
            "page_cli.addon_readonly",
            "page_cli.addon_writes",
            "page_cli.attach",
            "page_cli.readonly_ops",
            "page_cli.adapter_gemini",
            "page_cli.config",
            "page_cli.gateway_client",
            "page_cli.gateway_telemetry",
            "page_cli.single_flight",
            "page_cli.state_store",
            "page_cli.target_selector",
            "page_cli.wait_done",
            "gateway",
            "gateway.cli",
            "gateway.addon_ops",
            "gateway.audit",
            "gateway.config",
            "gateway.console_ui",
            "gateway.exec_isolation",
            "gateway.oauth",
            "gateway.path_jail",
            "gateway.persistence",
            "gateway.security",
            "gateway.server",
            "gateway.snapshots",
            "gateway.storage",
            "gateway.telemetry",
            "gateway.tool_browser",
            "gateway.tool_files",
            "gateway.tool_human_and_stubs",
            "gateway.tool_runner",
            "gateway.tool_task_board",
            "gateway.tool_web",
            "gateway.tools",
            "gateway.toolset_v1",
            "uvicorn.logging",
            "uvicorn.loops",
            "uvicorn.loops.auto",
            "uvicorn.loops.asyncio",
            "uvicorn.protocols",
            "uvicorn.protocols.http",
            "uvicorn.protocols.http.auto",
            "uvicorn.protocols.http.h11_impl",
            "uvicorn.protocols.websockets",
            "uvicorn.protocols.websockets.auto",
            "uvicorn.lifespan",
            "uvicorn.lifespan.on",
            "uvicorn.lifespan.off",
            "uvicorn.importer",
            "anyio._backends._asyncio",
            "sse_starlette.sse",
            "websocket",
            "win32security",
            "win32api",
            "win32con",
            "ntsecuritycon",
            "pywintypes",
            "truststore",
        ]
        + collect_submodules("uvicorn")
        + collect_submodules("starlette")
        + collect_submodules("mcp", filter=lambda name: not name.startswith("mcp.cli"))
        + collect_submodules("mcp_types")
    )
)

DATAS = (
    collect_data_files("certifi")
    + collect_data_files("jsonschema_specifications")
    + copy_metadata("mcp")
    + copy_metadata("mcp-types")
    + copy_metadata("starlette")
    + copy_metadata("uvicorn")
    + copy_metadata("httpx")
    + copy_metadata("httpcore")
    + copy_metadata("sse-starlette")
    + copy_metadata("anyio")
    + copy_metadata("pydantic")
    + copy_metadata("click")
    + copy_metadata("gemini-page-cli")
    + copy_metadata("gemini-page-gateway")
    + copy_metadata("cli-anything-chrome")
)
EXCLUDES = ["PIL", "pytest", "_pytest", "tkinter", "unittest.mock", "mcp.cli"]

a_shell = Analysis(
    [str(SPEC_DIR / "entries" / "gemini_page_cli_main.py")],
    pathex=EXTRA_PATHS,
    binaries=[],
    datas=DATAS,
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
)

a_page = Analysis(
    [str(SPEC_DIR / "entries" / "page_cli_main.py")],
    pathex=EXTRA_PATHS,
    binaries=[],
    datas=DATAS,
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
)

a_gw = Analysis(
    [str(SPEC_DIR / "entries" / "gemini_gateway_main.py")],
    pathex=EXTRA_PATHS,
    binaries=[],
    datas=DATAS,
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
)

pyz_shell = PYZ(a_shell.pure)
exe_shell = EXE(
    pyz_shell,
    a_shell.scripts,
    [],
    exclude_binaries=True,
    name="gemini-page-cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    icon=ICON_PATH,
    version=VERSION_INFO,
)

pyz_page = PYZ(a_page.pure)
exe_page = EXE(
    pyz_page,
    a_page.scripts,
    [],
    exclude_binaries=True,
    name="page-cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    icon=ICON_PATH,
    version=VERSION_INFO,
)

pyz_gw = PYZ(a_gw.pure)
exe_gw = EXE(
    pyz_gw,
    a_gw.scripts,
    [],
    exclude_binaries=True,
    name="gemini-gateway",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    icon=ICON_PATH,
    version=VERSION_INFO,
)

coll = COLLECT(
    exe_shell,
    a_shell.binaries,
    a_shell.datas,
    exe_page,
    a_page.binaries,
    a_page.datas,
    exe_gw,
    a_gw.binaries,
    a_gw.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="gemini-page-cli",
)
