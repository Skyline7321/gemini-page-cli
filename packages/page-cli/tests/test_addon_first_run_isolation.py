"""First-run experience, portable relative paths, console pause, and bundle hygiene tests for page-cli."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
from typing import List

import pytest

from gateway.persistence import ensure_instance_service_ready
from page_cli.config import load_config
import page_cli.exe_entry as exe_entry
from page_cli.exe_entry import main as exe_main, run_exe_startup_init, should_pause_on_exit


def _make_portable_bundle(bundle_dir: Path) -> tuple[Path, Path]:
    (bundle_dir / "workspace").mkdir(parents=True, exist_ok=True)
    (bundle_dir / "chrome-profile").mkdir(parents=True, exist_ok=True)
    gw_home = bundle_dir / "data" / "gateway"
    cli_home = bundle_dir / "data" / "page-cli"
    gw_home.mkdir(parents=True, exist_ok=True)
    cli_home.mkdir(parents=True, exist_ok=True)
    (gw_home / "service.json").write_text(
        json.dumps(
            {
                "schema": "gemini-gateway/service/v1",
                "workspace_root": "./workspace",
                "port": None,
                "browser_cdp_port": None,
                "browser_expected_profile": "./chrome-profile",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (cli_home / "config.json").write_text(
        json.dumps(
            {
                "default_profile": "default",
                "profiles": {
                    "default": {
                        "chrome": {
                            "cdp_port": None,
                            "user_data_dir": "./chrome-profile",
                            "window_mode": "offscreen",
                        },
                        "gateway": {
                            "health_url": None,
                            "base_url": None,
                        },
                    }
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return gw_home, cli_home


def test_portable_config_relative_paths_and_port_isolation_across_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle_a = tmp_path / "copy-a"
    bundle_b = tmp_path / "copy-b"
    other_cwd = tmp_path / "external-cwd"
    other_cwd.mkdir()
    gw_a, cli_a = _make_portable_bundle(bundle_a)
    gw_b, cli_b = _make_portable_bundle(bundle_b)

    monkeypatch.chdir(other_cwd)

    # Before first-run allocation: portable bundle MUST NOT default health_url to prod 8790!
    cfg_a0 = load_config(env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle_a)})
    assert cfg_a0.home_dir == str(cli_a.resolve())
    assert cfg_a0.chrome_user_data_dir == str((bundle_a / "chrome-profile").resolve())
    assert cfg_a0.gateway_health_url is None
    assert cfg_a0.gateway_base_url is None

    # After first-run allocation on A and B: each points to its own folder & ports, never cwd or each other
    svc_a = ensure_instance_service_ready(gw_a, cli_home=cli_a, env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle_a)}, enforce_acl=False)
    svc_b = ensure_instance_service_ready(gw_b, cli_home=cli_b, env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle_b)}, enforce_acl=False)

    cfg_a = load_config(env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle_a)})
    cfg_b = load_config(env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle_b)})

    assert cfg_a.home_dir == str(cli_a.resolve())
    assert cfg_b.home_dir == str(cli_b.resolve())
    assert cfg_a.chrome_user_data_dir == str((bundle_a / "chrome-profile").resolve())
    assert cfg_b.chrome_user_data_dir == str((bundle_b / "chrome-profile").resolve())
    assert cfg_a.cdp_port == svc_a.browser_cdp_port
    assert cfg_b.cdp_port == svc_b.browser_cdp_port
    assert cfg_a.cdp_port != cfg_b.cdp_port
    assert cfg_a.gateway_health_url == f"http://127.0.0.1:{svc_a.port}/health"
    assert cfg_b.gateway_health_url == f"http://127.0.0.1:{svc_b.port}/health"

    # Explicit env override still wins over portable defaults
    cfg_override = load_config(
        env={
            "GEMINI_PAGE_CLI_APP_DIR": str(bundle_a),
            "PAGE_CLI_CDP_PORT": "19999",
            "PAGE_CLI_GATEWAY_HEALTH_URL": "http://127.0.0.1:19998/health",
        }
    )
    assert cfg_override.cdp_port == 19999
    assert cfg_override.gateway_health_url == "http://127.0.0.1:19998/health"


def test_first_run_zero_prompt_bootstrap_does_not_block_or_create_permissions(tmp_path: Path) -> None:
    bundle = tmp_path / "fresh-zero-prompt"
    gw_home, cli_home = _make_portable_bundle(bundle)
    env = {"GEMINI_PAGE_CLI_APP_DIR": str(bundle)}
    cfg = load_config(env=env)

    lines: List[str] = []
    errs: List[str] = []
    prompt_called = [0]

    def _forbid_prompt(_msg: str) -> str:
        prompt_called[0] += 1
        raise AssertionError("First-run bootstrap MUST NOT prompt for absolute paths!")

    seen_ports: dict[str, int] = {}

    def _fake_start(h: Path):
        svc = json.loads((h / "service.json").read_text(encoding="utf-8"))
        seen_ports["gw"] = svc["port"]
        seen_ports["cdp"] = svc["browser_cdp_port"]
        return (
            {
                "ok": True,
                "port": svc["port"],
                "cdp_port": svc["browser_cdp_port"],
                "tool_count": 13,
                "steps": [
                    {"step": "chrome", "ok": True, "state": "started"},
                    {"step": "gateway", "ok": True, "state": "started"},
                    {"step": "entry", "ok": True, "mode": "local"},
                ],
            },
            0,
        )

    ok, err = run_exe_startup_init(
        cfg,
        gw_home=gw_home,
        echo_fn=lines.append,
        err_fn=errs.append,
        bootstrap_prompt_fn=_forbid_prompt,
        auto_bootstrap=True,
        start_gateway_fn=_fake_start,
        doctor_fn=lambda c: ({"ok": True, "checks": [{"id": "model.badge", "status": "pass", "detail": "Hydrogen"}]}, 0),
        ensure_task_fn=lambda c: ({"state": "ok", "url": "https://gemini.google.com/app"}, 0),
        env=env,
    )
    assert ok is True
    assert err is None
    assert prompt_called[0] == 0
    assert not (gw_home / "permissions.json").exists()
    assert any(f"127.0.0.1:{seen_ports['gw']}" in ln for ln in lines)
    assert any(f"CDP {seen_ports['cdp']}" in ln for ln in lines)
    # Relative paths remain relative on disk
    svc_disk = json.loads((gw_home / "service.json").read_text(encoding="utf-8"))
    assert svc_disk["workspace_root"] == "./workspace"
    assert svc_disk["browser_expected_profile"] == "./chrome-profile"


def test_double_click_pause_policy_and_noninteractive_never_hangs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Pure decision matrix
    assert should_pause_on_exit(in_tty=True, out_tty=True, has_args=False, own_console=True, env={}) is True
    assert should_pause_on_exit(in_tty=False, out_tty=False, has_args=False, own_console=True, env={}) is False
    assert should_pause_on_exit(in_tty=True, out_tty=True, has_args=True, own_console=True, env={}) is False
    assert should_pause_on_exit(in_tty=True, out_tty=True, has_args=False, own_console=False, env={}) is False
    assert should_pause_on_exit(in_tty=True, out_tty=True, has_args=False, own_console=True, env={"PAGE_CLI_NO_PAUSE": "1"}) is False

    # 2. Corrupt config.json under simulated double-click (TTY + own_console=True) -> pauses ONCE and exits 64
    bundle = tmp_path / "corrupt-bundle"
    _gw, cli_home = _make_portable_bundle(bundle)
    (cli_home / "config.json").write_text("{broken json", encoding="utf-8")

    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    paused = [0]
    monkeypatch.setattr(sys, "stdin", _FakeTTY())
    monkeypatch.setattr(sys, "stdout", _FakeTTY())
    rc_dc = exe_main(
        [],
        own_console=True,
        pause_fn=lambda: paused.__setitem__(0, paused[0] + 1),
        env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle)},
    )
    assert rc_dc == 64
    assert paused[0] == 1

    # 3. Same corrupt config under non-interactive (non-TTY) -> exits 64 immediately, 0 pauses!
    paused_ni = [0]
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    rc_ni = exe_main(
        [],
        own_console=True,
        pause_fn=lambda: paused_ni.__setitem__(0, paused_ni[0] + 1),
        env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle)},
    )
    assert rc_ni == 64
    assert paused_ni[0] == 0

    # 4. Unwritable portable bundle under double-click -> prints move guidance, pauses ONCE, exits 3
    paused_ro = [0]
    monkeypatch.setattr(sys, "stdin", _FakeTTY())
    monkeypatch.setattr(sys, "stdout", _FakeTTY())
    monkeypatch.setattr(
        exe_entry,
        "_preflight_check_portable_dirs",
        lambda env=None: (False, "程序目录不可写：请换到可写目录。"),
    )
    rc_ro = exe_main(
        [],
        own_console=True,
        pause_fn=lambda: paused_ro.__setitem__(0, paused_ro[0] + 1),
        env={"GEMINI_PAGE_CLI_APP_DIR": str(bundle)},
    )
    assert rc_ro == 3
    assert paused_ro[0] == 1

    # 5. With arguments -> pass-through NEVER pauses
    paused_args = [0]
    rc_ver = exe_main(
        ["--version"],
        own_console=True,
        pause_fn=lambda: paused_args.__setitem__(0, paused_args[0] + 1),
    )
    assert rc_ver == 0
    assert paused_args[0] == 0


def test_default_bundle_structure_hygiene_and_multisize_ico(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    build_script = repo_root / "packaging" / "build_exe.py"
    spec = importlib.util.spec_from_file_location("build_exe_mod", str(build_script))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    bundle = tmp_path / "dist-check"
    bundle.mkdir()
    mod.populate_default_bundle_layout(bundle)
    mod.verify_bundle_hygiene(bundle)

    assert (bundle / "workspace" / ".gitkeep").is_file()
    assert (bundle / "chrome-profile" / ".gitkeep").is_file()
    assert mod.LOGIN_SCRIPT_NAME == "open-login-window.bat"
    assert mod.LOGIN_SCRIPT_NAME.isascii(), "login script filename must be ASCII to survive all Windows unzip tools"
    login_bat = bundle / mod.LOGIN_SCRIPT_NAME
    assert login_bat.is_file()
    bat_bytes = login_bat.read_bytes()
    assert not bat_bytes.startswith(b"\xef\xbb\xbf"), "batch file must not have UTF-8 BOM"
    assert b"\r\n" in bat_bytes and b"\n" not in bat_bytes.replace(b"\r\n", b""), "batch file must use CRLF"
    assert len(bat_bytes) < 1000, "keep UTF-8 batch file under 1024B to avoid cmd.exe chcp 65001 buffer split bug"
    bat_text = bat_bytes.decode("utf-8")
    assert "%~dp0" in bat_text
    assert "gemini-page-cli.exe" in bat_text
    assert "show-chrome" in bat_text
    assert "pause" in bat_text.lower()
    svc = json.loads((bundle / "data" / "gateway" / "service.json").read_text(encoding="utf-8"))
    cfg = json.loads((bundle / "data" / "page-cli" / "config.json").read_text(encoding="utf-8"))
    assert svc["workspace_root"] == "./workspace"
    assert svc["browser_expected_profile"] == "./chrome-profile"
    assert svc["port"] is None
    assert svc["browser_cdp_port"] is None
    assert cfg["profiles"]["default"]["chrome"]["user_data_dir"] == "./chrome-profile"
    assert cfg["profiles"]["default"]["chrome"]["cdp_port"] is None
    assert cfg["profiles"]["default"]["gateway"]["health_url"] is None

    # Hygiene check MUST catch missing login script, leaked sensitive files, or real profile data
    login_bat.unlink()
    with pytest.raises(RuntimeError, match="missing login script"):
        mod.verify_bundle_hygiene(bundle)
    mod.populate_default_bundle_layout(bundle)

    (bundle / "data" / "gateway" / "master.token").write_text("secret", encoding="utf-8")
    with pytest.raises(RuntimeError, match="hygiene"):
        mod.verify_bundle_hygiene(bundle)
    (bundle / "data" / "gateway" / "master.token").unlink()

    (bundle / "chrome-profile" / "Local State").write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match="chrome-profile"):
        mod.verify_bundle_hygiene(bundle)

    # Verify assets/gemini-page-cli.ico contains all 7 required multi-size entries
    ico_bytes = (repo_root / "assets" / "gemini-page-cli.ico").read_bytes()
    _res, ico_type, count = struct.unpack_from("<HHH", ico_bytes, 0)
    assert ico_type == 1
    sizes = set()
    for i in range(count):
        w, h = struct.unpack_from("<BB", ico_bytes, 6 + 16 * i)
        sizes.add((w or 256, h or 256))
    for req_sz in (16, 24, 32, 48, 64, 128, 256):
        assert (req_sz, req_sz) in sizes, f"Missing ICO size {req_sz}x{req_sz}"
