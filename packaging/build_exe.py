"""Build Windows onedir release bundle for gemini-page-cli (Spec Section 7.1).

Usage:
    python packaging/build_exe.py --dist-dir <output_dir>

Outputs:
    <output_dir>/gemini-page-cli/
        gemini-page-cli.exe
        open-login-window.bat
        page-cli.exe
        gemini-gateway.exe
        _internal/
        workspace/.gitkeep
        chrome-profile/.gitkeep
        data/gateway/service.json      (clean default relative-path template)
        data/page-cli/config.json      (clean default relative-path template)
        README.md, ADDON-CLI.md, TAILSCALE.md, LICENSE, gemini-page-cli.ico, gemini-page-cli.png
    <output_dir>/gemini-page-cli-win64.zip
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = REPO_ROOT / "packaging" / "gemini-page-cli.spec"
ICON_SCRIPT = REPO_ROOT / "assets" / "generate_icon.py"
ICON_ICO = REPO_ROOT / "assets" / "gemini-page-cli.ico"
ICON_PNG = REPO_ROOT / "assets" / "gemini-page-cli.png"
LOGIN_SCRIPT_NAME = "open-login-window.bat"
LOGIN_SCRIPT_SRC = REPO_ROOT / "packaging" / LOGIN_SCRIPT_NAME

DEFAULT_BUNDLE_SERVICE_CONFIG: dict = {
    "schema": "gemini-gateway/service/v1",
    "workspace_root": "./workspace",
    "port": None,
    "browser_cdp_port": None,
    "browser_expected_profile": "./chrome-profile",
    "searxng_url": None,
    "browser_allowed_domains": [],
    "web_fetch_allowed_domains": [],
    "orca": {
        "cli_path": None,
        "appdata": None,
        "worktree": None,
        "from_handle": None,
        "dispatch_timeout_s": 60,
    },
    "updated_at": None,
}

DEFAULT_BUNDLE_PAGE_CLI_CONFIG: dict = {
    "default_profile": "default",
    "profiles": {
        "default": {
            "chrome": {
                "cdp_port": None,
                "user_data_dir": "./chrome-profile",
                "window_mode": "hidden",
            },
            "gateway": {
                "health_url": None,
                "base_url": None,
            },
        }
    },
}

FORBIDDEN_BUNDLE_FILENAMES = frozenset(
    {
        "permissions.json",
        "permissions.json.bak",
        "entry.json",
        "entry.json.bak",
        "gateway.db",
        "master.token",
        "managed_pids.json",
        "service.lock",
        ".env",
        "audit.jsonl",
        "telemetry_events.jsonl",
        "human_queue.jsonl",
        "single_flight.lock",
        "single_flight_state.json",
    }
)


def populate_default_bundle_layout(bundle_dir: Path) -> None:
    """Create out-of-the-box workspace/, chrome-profile/, and clean relative-path default templates."""
    ws_dir = bundle_dir / "workspace"
    prof_dir = bundle_dir / "chrome-profile"
    gw_data_dir = bundle_dir / "data" / "gateway"
    cli_data_dir = bundle_dir / "data" / "page-cli"

    for d in (ws_dir, prof_dir, gw_data_dir, cli_data_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Placeholder files ensure all unzip tools preserve empty directories without adding any profile data
    (ws_dir / ".gitkeep").write_text("", encoding="utf-8")
    (prof_dir / ".gitkeep").write_text("", encoding="utf-8")

    (gw_data_dir / "service.json").write_text(
        json.dumps(DEFAULT_BUNDLE_SERVICE_CONFIG, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (cli_data_dir / "config.json").write_text(
        json.dumps(DEFAULT_BUNDLE_PAGE_CLI_CONFIG, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    if not LOGIN_SCRIPT_SRC.is_file():
        raise RuntimeError(f"Expected login helper script missing: {LOGIN_SCRIPT_SRC}")
    shutil.copy2(LOGIN_SCRIPT_SRC, bundle_dir / LOGIN_SCRIPT_NAME)


def verify_bundle_hygiene(bundle_dir: Path) -> None:
    """Fail build if any forbidden runtime/sensitive file is present or required helper is missing."""
    if not (bundle_dir / LOGIN_SCRIPT_NAME).is_file():
        raise RuntimeError(f"Bundle hygiene check failed; missing login script: {LOGIN_SCRIPT_NAME}")
    violations: list[str] = []
    for p in sorted(bundle_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(bundle_dir).as_posix()
        name_low = p.name.lower()
        if name_low in FORBIDDEN_BUNDLE_FILENAMES or name_low.endswith((".token", ".jsonl", ".db")):
            violations.append(rel)
        if rel.startswith("chrome-profile/") and p.name != ".gitkeep":
            violations.append(f"unexpected chrome-profile file: {rel}")
    if violations:
        raise RuntimeError(f"Bundle hygiene check failed; forbidden files found: {violations}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_bundle(dist_dir: Path, work_dir: Path) -> dict:
    if not ICON_ICO.is_file() or not ICON_PNG.is_file():
        subprocess.run([sys.executable, str(ICON_SCRIPT)], check=True)

    dist_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--clean",
        "--noconfirm",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        str(SPEC_PATH),
    ]
    print("Running:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=str(REPO_ROOT))

    bundle_dir = dist_dir / "gemini-page-cli"
    if not bundle_dir.is_dir():
        raise RuntimeError(f"Expected bundle directory missing: {bundle_dir}")

    # Copy release docs and icon resources alongside the executables
    for fname in ("README.md", "ADDON-CLI.md", "TAILSCALE.md", "LICENSE"):
        src = REPO_ROOT / fname
        if src.is_file():
            shutil.copy2(src, bundle_dir / fname)
    for asset in (ICON_ICO, ICON_PNG):
        if asset.is_file():
            shutil.copy2(asset, bundle_dir / asset.name)

    # Populate default portable directories and clean relative-path config templates
    populate_default_bundle_layout(bundle_dir)
    verify_bundle_hygiene(bundle_dir)

    # Create release zip archive
    zip_path = dist_dir / "gemini-page-cli-win64.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for file_path in sorted(bundle_dir.rglob("*")):
            if file_path.is_file():
                arcname = Path("gemini-page-cli") / file_path.relative_to(bundle_dir)
                zf.write(file_path, arcname=arcname.as_posix())

    report_files = [
        bundle_dir / "gemini-page-cli.exe",
        bundle_dir / LOGIN_SCRIPT_NAME,
        bundle_dir / "page-cli.exe",
        bundle_dir / "gemini-gateway.exe",
        zip_path,
    ]
    summary = {}
    for p in report_files:
        if not p.is_file():
            raise RuntimeError(f"Missing expected build artifact: {p}")
        info = {"path": str(p), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        summary[p.name] = info
        print(f"{p.name}: {info['bytes']} bytes | sha256={info['sha256']} | {info['path']}", flush=True)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Build gemini-page-cli Windows onedir release bundle.")
    parser.add_argument(
        "--dist-dir",
        default=str(REPO_ROOT / "dist"),
        help="Output directory for onedir bundle and zip (default: ./dist)",
    )
    parser.add_argument(
        "--work-dir",
        default=str(REPO_ROOT / "build" / "pyinstaller"),
        help="Temporary PyInstaller work directory (default: ./build/pyinstaller)",
    )
    args = parser.parse_args()
    build_bundle(Path(args.dist_dir).resolve(), Path(args.work_dir).resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
