"""Stage 1 offline tests: page-cli Section 5.1 configuration extensions and validation."""
from __future__ import annotations

import json
from pathlib import Path
import pytest

from page_cli.config import (
    ATTACH_HARD_MAX_FILES,
    ATTACH_HARD_MAX_FILE_BYTES,
    ATTACH_HARD_MAX_VIDEO_BYTES,
    ConfigError,
    load_config,
)


def _write_cfg(path: Path, data: dict) -> str:
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_section51_defaults(tmp_path: Path) -> None:
    cfg = load_config(cli_config=str(tmp_path / "missing.json"), env={"PAGE_CLI_HOME": str(tmp_path)})
    assert cfg.chrome_window_mode == "offscreen"
    assert cfg.chrome_window_position == "-32000,-32000"
    assert cfg.chrome_window_size == "1280,900"
    assert cfg.chrome_launch_timeout_seconds == 30
    assert cfg.attach_max_files == 10
    assert cfg.attach_max_file_bytes == 100_000_000
    assert cfg.attach_max_video_bytes == 2_000_000_000
    assert cfg.attach_max_total_bytes == 2_000_000_000
    assert cfg.attach_max_video_duration_seconds == 3600
    assert cfg.attach_ready_timeout_seconds == 300
    assert ".pdf" in cfg.attach_allowed_extensions
    assert cfg.account_guard_retry_ms == 6000
    assert cfg.account_guard_retry_interval_ms == 500


def test_attach_caps_can_lower_but_cannot_exceed_official(tmp_path: Path) -> None:
    # Lowering is allowed
    p_ok = _write_cfg(
        tmp_path / "ok.json",
        {
            "profiles": {
                "default": {
                    "attach": {
                        "max_files": 5,
                        "max_file_bytes": 10_000_000,
                        "max_video_bytes": 500_000_000,
                    }
                }
            }
        },
    )
    cfg = load_config(cli_config=p_ok, env={"PAGE_CLI_HOME": str(tmp_path)})
    assert cfg.attach_max_files == 5
    assert cfg.attach_max_file_bytes == 10_000_000

    # Raising above official caps fails with ConfigError (exit 64)
    for bad_key, bad_val in (
        ("max_files", ATTACH_HARD_MAX_FILES + 1),
        ("max_file_bytes", ATTACH_HARD_MAX_FILE_BYTES + 1),
        ("max_video_bytes", ATTACH_HARD_MAX_VIDEO_BYTES + 1),
    ):
        p_bad = _write_cfg(
            tmp_path / f"bad_{bad_key}.json",
            {"profiles": {"default": {"attach": {bad_key: bad_val}}}},
        )
        with pytest.raises(ConfigError):
            load_config(cli_config=p_bad, env={"PAGE_CLI_HOME": str(tmp_path)})


def test_chrome_window_mode_and_forbidden_user_data_dir(tmp_path: Path) -> None:
    p_bad_mode = _write_cfg(
        tmp_path / "bad_mode.json",
        {"profiles": {"default": {"chrome": {"window_mode": "fullscreen"}}}},
    )
    with pytest.raises(ConfigError):
        load_config(cli_config=p_bad_mode, env={"PAGE_CLI_HOME": str(tmp_path)})

    p_default_udd = _write_cfg(
        tmp_path / "default_udd.json",
        {
            "profiles": {
                "default": {
                    "chrome": {
                        "user_data_dir": r"C:\Users\example\AppData\Local\Google\Chrome\User Data"
                    }
                }
            }
        },
    )
    with pytest.raises(ConfigError):
        load_config(cli_config=p_default_udd, env={"PAGE_CLI_HOME": str(tmp_path)})

    p_forb_udd = _write_cfg(
        tmp_path / "forb_udd.json",
        {
            "profiles": {
                "default": {
                    "account": {"forbidden_markers": ["personal-acct"]},
                    "chrome": {"user_data_dir": r"D:\profiles\personal-acct-chrome"},
                }
            }
        },
    )
    with pytest.raises(ConfigError):
        load_config(cli_config=p_forb_udd, env={"PAGE_CLI_HOME": str(tmp_path)})


def test_account_guard_retry_bounds(tmp_path: Path) -> None:
    p_bad1 = _write_cfg(
        tmp_path / "bad_gr1.json",
        {"profiles": {"default": {"account": {"guard_retry_ms": 30001}}}},
    )
    with pytest.raises(ConfigError):
        load_config(cli_config=p_bad1, env={"PAGE_CLI_HOME": str(tmp_path)})

    p_bad2 = _write_cfg(
        tmp_path / "bad_gr2.json",
        {"profiles": {"default": {"account": {"guard_retry_interval_ms": 50}}}},
    )
    with pytest.raises(ConfigError):
        load_config(cli_config=p_bad2, env={"PAGE_CLI_HOME": str(tmp_path)})
