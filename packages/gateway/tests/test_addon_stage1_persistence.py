"""Stage 1 offline tests: gateway persistence schemas, atomic writes, service lock, and log redaction."""
from __future__ import annotations

import json
from pathlib import Path
import pytest

from gateway.persistence import (
    DEFAULT_BUILD_PERMS_MODE,
    ENTRY_SCHEMA,
    PERMISSIONS_SCHEMA,
    EntryConfig,
    EntryCorruptError,
    PermissionsCorruptError,
    ServiceConfig,
    ServiceConfigCorruptError,
    ServiceLock,
    ServiceLockBusyError,
    backup_corrupt_permissions,
    entry_config_path,
    load_entry_config,
    load_managed_pids,
    load_permissions,
    load_service_config,
    permissions_path,
    record_managed_pid,
    remove_managed_pid,
    save_entry_config,
    save_permissions,
    save_service_config,
    update_entry_last_probe,
)
from gateway.security import (
    redact_text,
    sanitize_log_record_for_display,
    scan_record_for_export_blockers,
)


def test_permissions_missing_defaults_readonly_without_creating_file(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    cfg = load_permissions(home)
    assert cfg.mode == DEFAULT_BUILD_PERMS_MODE == "readonly"
    assert cfg.source == "default"
    assert cfg.read_only is True
    assert cfg.policy_mode_label == "read_only"
    assert not permissions_path(home).exists()


def test_permissions_save_load_and_backup(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    saved1 = save_permissions(home, mode="standard", enforce_acl=False)
    assert saved1.mode == "standard"
    assert saved1.source == "persisted"
    assert saved1.policy_mode_label == "standard"
    assert permissions_path(home).exists()

    saved2 = save_permissions(home, mode="advanced", allow_exec=True, enforce_acl=False)
    assert saved2.mode == "advanced"
    assert saved2.allow_exec is True
    assert saved2.policy_mode_label == "advanced"
    bak = permissions_path(home).with_name("permissions.json.bak")
    assert bak.exists()
    assert json.loads(bak.read_text(encoding="utf-8"))["mode"] == "standard"


def test_permissions_corrupt_detection_and_repair_backup(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    p = permissions_path(home)
    p.write_text("{bad json", encoding="utf-8")
    with pytest.raises(PermissionsCorruptError) as ei:
        load_permissions(home)
    assert ei.value.classification == "perms_config_corrupt"

    # Mismatched booleans for readonly
    p.write_text(
        json.dumps({"schema": PERMISSIONS_SCHEMA, "mode": "readonly", "allow_exec": True}),
        encoding="utf-8",
    )
    with pytest.raises(PermissionsCorruptError):
        load_permissions(home)

    # Advanced with zero items enabled
    p.write_text(
        json.dumps(
            {
                "schema": PERMISSIONS_SCHEMA,
                "mode": "advanced",
                "allow_exec": False,
                "allow_browser_write": False,
                "allow_dispatch": False,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PermissionsCorruptError):
        load_permissions(home)

    corrupt_bak = backup_corrupt_permissions(home, enforce_acl=False)
    assert corrupt_bak is not None and corrupt_bak.exists()
    repaired = save_permissions(home, mode="readonly", enforce_acl=False)
    assert repaired.mode == "readonly"


def test_permissions_legacy_schema_warning_read_without_modifying(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    p = permissions_path(home)
    raw = json.dumps({"mode": "standard", "allow_exec": False})
    p.write_text(raw, encoding="utf-8")
    loaded = load_permissions(home)
    assert loaded.mode == "standard"
    assert loaded.legacy_schema is True
    # Must NOT auto-rewrite on read
    assert p.read_text(encoding="utf-8") == raw


def test_entry_config_valid_corrupt_and_probe_update(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    # Missing defaults to local
    e0 = load_entry_config(home)
    assert e0.mode == "local"
    assert e0.exists is False

    saved = save_entry_config(
        home,
        EntryConfig(mode="tailscale", public_url="https://box.tailnet.ts.net", tailscale_https_port=443),
        enforce_acl=False,
    )
    assert saved.mode == "tailscale"
    assert saved.public_url == "https://box.tailnet.ts.net"

    probed = update_entry_last_probe(home, ok=True, failed=[], enforce_acl=False)
    assert probed is not None and probed.last_probe_ok is True

    # Corrupt entry.json stops instead of falling back to local
    entry_config_path(home).write_text(json.dumps({"schema": ENTRY_SCHEMA, "mode": "tailscale", "public_url": None}), encoding="utf-8")
    with pytest.raises(EntryCorruptError) as ei:
        load_entry_config(home)
    assert ei.value.classification == "entry_config_corrupt"


def test_service_config_and_managed_pids(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    s0 = load_service_config(home)
    assert s0.exists is False
    saved = save_service_config(
        home,
        ServiceConfig(workspace_root=str(tmp_path), port=8790, browser_cdp_port=9322),
        enforce_acl=False,
    )
    assert saved.exists is True
    assert saved.workspace_root == str(tmp_path)

    (home / "service.json").write_text("{broken", encoding="utf-8")
    with pytest.raises(ServiceConfigCorruptError):
        load_service_config(home)

    record_managed_pid(home, "gateway", pid=12345, owner="start", cmd_summary="gemini-gateway serve", enforce_acl=False)
    pids = load_managed_pids(home)
    assert pids["services"]["gateway"]["pid"] == 12345
    remove_managed_pid(home, "gateway", enforce_acl=False)
    assert "gateway" not in load_managed_pids(home)["services"]


def test_service_lock_contention_and_stale_recovery(tmp_path: Path) -> None:
    home = tmp_path / "gw-home"
    home.mkdir()
    lock1 = ServiceLock(home, action="setup")
    lock2 = ServiceLock(home, action="perms")
    with lock1:
        with pytest.raises(ServiceLockBusyError) as ei:
            lock2.acquire()
        assert ei.value.classification == "busy"
        assert ei.value.reason == "service_lock_held"
    # Releasing allows next acquire
    with lock2:
        assert (home / "service.lock").exists()
    assert not (home / "service.lock").exists()

    # Stale lock with dead PID is automatically recovered
    (home / "service.lock").write_text(json.dumps({"pid": 99999999, "action": "old"}), encoding="utf-8")
    with ServiceLock(home, action="start"):
        holder = json.loads((home / "service.lock").read_text(encoding="utf-8"))
        assert holder["action"] == "start"


def test_log_redaction_and_export_blocker_scan() -> None:
    assert "[EMAIL]" in redact_text("user alice@example.com logged in")
    assert "alice@example.com" not in redact_text("user alice@example.com logged in")

    counter = [0]
    rec = {
        "ts": "2026-12-13T12:00:00Z",
        "event": "test",
        "detail": {
            "user": "bob@example.org",
            "prompt": "secret user prompt",
            "note": "code A2B3-C4D5 and token gw_at_abcdefghijkl123456",
            "access_token": "rawtokenvalue",
        },
    }
    disp = sanitize_log_record_for_display(rec, counter=counter)
    assert counter[0] >= 4
    assert disp["detail"]["user"] == "[EMAIL]"
    assert disp["detail"]["prompt"] == "[REDACTED_CONTENT]"
    assert disp["detail"]["access_token"] == "[REDACTED]"
    assert "A2B3-C4D5" not in disp["detail"]["note"]
    assert "gw_at_" not in disp["detail"]["note"]

    blockers = scan_record_for_export_blockers(rec)
    assert "content_key:prompt" in blockers
    assert "sensitive_key:access_token" in blockers
    assert "raw_gw_token" in blockers
    assert "pairing_code" in blockers

    clean_rec = {"ts": "2026-12-13T12:00:00Z", "event": "tool.receipt", "ok": True, "detail": {"tool": "gateway_ping"}}
    assert scan_record_for_export_blockers(clean_rec) == []
