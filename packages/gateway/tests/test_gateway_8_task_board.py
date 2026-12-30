"""Block 8 acceptance tests for `task_board` (TB1..TB18) and 13-tool cap (TC1..TC6)."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
from typing import Any

import httpx
import pytest
from mcp_types import ToolAnnotations

from gateway.config import MAX_TOOL_COUNT
from gateway.server import create_gateway_runtime
from gateway.tool_task_board import (
    BEGIN_MARKER,
    END_MARKER,
    FENCE_CLOSE,
    FENCE_OPEN,
)
from gateway.tools import ToolRegistry

from test_gateway_7a import _do_oauth_flow, _parse_mcp_response
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import EXPECTED_V1_TOOL_NAMES, _make_7b_config, _mcp_call


def _read_audit_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ---------------------------------------------------------------------------
# TC1..TC6: Tool count 13, catalog/perms, 14th cap rejection, /health, console
# ---------------------------------------------------------------------------


def test_tc1_to_tc6_tool_count_13_cap_and_surfaces(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path / "tc", read_only=True)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # TC1: MCP tools/list == 13 in exact EXPECTED_V1_TOOL_NAMES order
                    r_list = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    )
                    assert r_list.status_code == 200
                    tools = _parse_mcp_response(r_list)["result"]["tools"]
                    assert len(tools) == 13
                    assert [t["name"] for t in tools] == EXPECTED_V1_TOOL_NAMES

                    # TC2: GET /v1/catalog
                    cat = (await client.get("/v1/catalog")).json()
                    assert cat["tool_count"] == 13
                    assert cat["max_tools"] == 13
                    cat_names = [t["name"] for t in cat["tools"]]
                    assert "task_board" in cat_names and len(cat_names) == 13

                    # TC3: GET /v1/perms
                    perms = (await client.get("/v1/perms")).json()
                    tb_perm = {t["name"]: t for t in perms["tools"]}["task_board"]
                    assert tb_perm["permission_level"] == "L2_WORKSPACE_WRITE"
                    assert tb_perm["mutating"] is True
                    assert tb_perm["confirmation"] == "always"

                    # TC5: GET /health and /v1/status report tool_count=13
                    h = (await client.get("/health")).json()
                    assert h["tool_count"] == 13
                    st = (await client.get("/v1/status")).json()
                    assert st["tool_count"] == 13

                    # TC6: Console HTML default badge / fallback uses 13
                    html = (await client.get("/ui/console")).text
                    assert "0 / 13" in html
                    assert "(data.max_tools || 13)" in html
        finally:
            rt.close()

        # TC4: Attempting to register a 14th tool raises ValueError capacity exceeded
        def _try_register_14(reg: ToolRegistry) -> None:
            assert reg.count == 13
            with pytest.raises(ValueError, match="capacity exceeded"):
                reg.register(
                    lambda: "nope",
                    name="extra_14th_tool",
                    title="14th",
                    description="Exceeds 13 cap",
                    annotations=ToolAnnotations(
                        read_only_hint=True,
                        destructive_hint=False,
                        idempotent_hint=True,
                        open_world_hint=False,
                    ),
                    mutating=False,
                )

        assert MAX_TOOL_COUNT == 13
        cfg2, _ = _make_7b_config(tmp_path / "tc4", read_only=True)
        rt2 = create_gateway_runtime(cfg2, register_extra_tools=_try_register_14)
        try:
            assert rt2.tool_registry.count == 13
        finally:
            rt2.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# TB1..TB8, TB18: Core CRUD, state machine, optimistic concurrency, audit
# ---------------------------------------------------------------------------


def test_tb1_to_tb8_and_tb18_crud_state_machine_optimistic_lock_and_audit(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # TB1: list on empty workspace -> initialized=False, tasks=[]
                    err, r1 = await _mcp_call(client, hdrs, 1, "task_board", {"action": "list"})
                    assert not err
                    assert r1["ok"] is True
                    assert r1["initialized"] is False
                    assert r1["tasks"] == []
                    assert r1["total"] == 0
                    init_rev = r1["board_revision"]

                    # TB2: add task -> task_0001, status=pending, version=1
                    secret_title = "接入 SearXNG SECRET-TITLE-TOKEN-991"
                    secret_desc = "SECRET-DESC-BODY-882"
                    err, r2 = await _mcp_call(
                        client,
                        hdrs,
                        2,
                        "task_board",
                        {
                            "action": "add",
                            "title": secret_title,
                            "description": secret_desc,
                            "priority": "high",
                            "assignee": "aili",
                            "tags": ["block8", "searxng", "block8"],
                        },
                    )
                    assert not err
                    assert r2["ok"] is True
                    assert r2["snapshot_id"] is None  # first creation of file
                    t1 = r2["task"]
                    assert t1["id"] == "task_0001"
                    assert t1["status"] == "pending"
                    assert t1["priority"] == "high"
                    assert t1["version"] == 1
                    assert t1["updated_by"] == "mcp"
                    assert t1["tags"] == ["block8", "searxng"]  # dedup preserving order
                    assert t1["completed_at"] is None
                    rev_after_add = r2["board_revision"]
                    assert rev_after_add != init_rev

                    # TB3: get task -> full fields
                    err, r3 = await _mcp_call(
                        client, hdrs, 3, "task_board", {"action": "get", "task_id": "task_0001"}
                    )
                    assert not err
                    assert r3["ok"] is True
                    assert r3["task"]["id"] == "task_0001"
                    assert r3["task"]["description"] == secret_desc

                    # list omits description and note
                    err, r_list = await _mcp_call(client, hdrs, 4, "task_board", {"action": "list"})
                    assert not err and r_list["initialized"] is True and r_list["total"] == 1
                    assert "description" not in r_list["tasks"][0]
                    assert "note" not in r_list["tasks"][0]

                    # TB4: update pending -> in_progress -> version=2, from_status/to_status
                    err, r4 = await _mcp_call(
                        client,
                        hdrs,
                        5,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "in_progress"},
                    )
                    assert not err
                    assert r4["ok"] is True
                    assert r4["from_status"] == "pending"
                    assert r4["to_status"] == "in_progress"
                    assert r4["task"]["version"] == 2
                    assert isinstance(r4["snapshot_id"], str) and r4["snapshot_id"].startswith("snap_")

                    # TB5: update status=blocked WITHOUT blocked_reason -> invalid_argument
                    err, msg5 = await _mcp_call(
                        client,
                        hdrs,
                        6,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "blocked"},
                    )
                    assert err and "invalid_argument" in msg5 and "blocked_reason" in msg5

                    # TB6: update status=blocked WITH blocked_reason -> ok; leave blocked -> blocked_reason cleared
                    secret_blocked = "pending-approval-SECRET-BLOCK-773"
                    err, r6a = await _mcp_call(
                        client,
                        hdrs,
                        7,
                        "task_board",
                        {
                            "action": "update",
                            "task_id": "task_0001",
                            "status": "blocked",
                            "blocked_reason": secret_blocked,
                        },
                    )
                    assert not err and r6a["task"]["status"] == "blocked"
                    assert r6a["task"]["blocked_reason"] == secret_blocked
                    assert r6a["task"]["version"] == 3

                    # blocked -> done is forbidden
                    err, msg_bd = await _mcp_call(
                        client,
                        hdrs,
                        8,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "done"},
                    )
                    assert err and "invalid_transition" in msg_bd

                    err, r6b = await _mcp_call(
                        client,
                        hdrs,
                        9,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "in_progress"},
                    )
                    assert not err and r6b["task"]["status"] == "in_progress"
                    assert r6b["task"]["blocked_reason"] is None
                    assert r6b["task"]["version"] == 4

                    # in_progress -> done sets completed_at; done -> pending forbidden; done -> in_progress clears completed_at
                    err, r_done = await _mcp_call(
                        client,
                        hdrs,
                        10,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "done"},
                    )
                    assert not err and r_done["task"]["completed_at"] is not None
                    err, msg_dp = await _mcp_call(
                        client,
                        hdrs,
                        11,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "pending"},
                    )
                    assert err and "invalid_transition" in msg_dp
                    err, r_reopen = await _mcp_call(
                        client,
                        hdrs,
                        12,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "in_progress"},
                    )
                    assert not err and r_reopen["task"]["completed_at"] is None

                    # TB8: stale_task when expected_version mismatches (actual is 6)
                    err, msg8 = await _mcp_call(
                        client,
                        hdrs,
                        13,
                        "task_board",
                        {
                            "action": "update",
                            "task_id": "task_0001",
                            "note": "stale write",
                            "expected_version": 1,
                        },
                    )
                    assert err and "stale_task" in msg8

                    # stale_board when expected_revision mismatches
                    err, msg_sb = await _mcp_call(
                        client,
                        hdrs,
                        14,
                        "task_board",
                        {
                            "action": "update",
                            "task_id": "task_0001",
                            "note": "stale rev",
                            "expected_revision": "0000000000000000",
                        },
                    )
                    assert err and "stale_board" in msg_sb

                    # TB7: cancelled is terminal -> cancelled -> pending rejected
                    err, r7a = await _mcp_call(
                        client,
                        hdrs,
                        15,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "cancelled"},
                    )
                    assert not err and r7a["task"]["status"] == "cancelled"
                    err, msg7b = await _mcp_call(
                        client,
                        hdrs,
                        16,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "status": "pending"},
                    )
                    assert err and "invalid_transition" in msg7b

                    # Same-state update on cancelled (e.g. adding a note) is still allowed
                    secret_note = "SECRET-NOTE-664"
                    err, r7c = await _mcp_call(
                        client,
                        hdrs,
                        17,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "note": secret_note},
                    )
                    assert not err and r7c["task"]["note"] == secret_note

                    # TB18: Audit log has structured events and NEVER logs title/description/note/blocked_reason body
                    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
                    for body_secret in (secret_title, secret_desc, secret_blocked, secret_note):
                        assert body_secret not in raw_audit
                    ev_names = {e["event"] for e in _read_audit_events(cfg.audit_log_path)}
                    assert "task_board.board_initialized" in ev_names
                    assert "task_board.task_added" in ev_names
                    assert "task_board.task_updated" in ev_names
                    assert "task_board.invalid_transition" in ev_names
                    assert "task_board.stale_task" in ev_names
                    assert "task_board.stale_revision" in ev_names
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# TB9, TB10, TB11: Concurrency, human content byte-preservation, corrupt fail-closed
# ---------------------------------------------------------------------------


def test_tb9_tb10_tb11_concurrency_byte_preservation_and_corrupt_fail_closed(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False)
        # TB10 setup: pre-existing human TASKS.md with UTF-8 BOM + CRLF and free-form Markdown
        human_prefix = "# 项目进度\r\n\r\n## Notes\r\n人类手写计划（保留每个字节！）\r\n"
        (ws / "TASKS.md").write_bytes(b"\xef\xbb\xbf" + human_prefix.encode("utf-8"))

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58003))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Uninitialized free-form TASKS.md -> list returns initialized=False, not error
                    err, pre_list = await _mcp_call(client, hdrs, 1, "task_board", {"action": "list"})
                    assert not err and pre_list["initialized"] is False and pre_list["tasks"] == []

                    # TB9: 10 concurrent add calls via asyncio.gather -> 10 unique IDs, valid block
                    coros = [
                        _mcp_call(
                            client,
                            hdrs,
                            10 + i,
                            "task_board",
                            {"action": "add", "title": f"Concurrent task {i}"},
                        )
                        for i in range(10)
                    ]
                    results = await asyncio.gather(*coros)
                    ids = []
                    for is_err, payload in results:
                        assert not is_err, payload
                        ids.append(payload["task"]["id"])
                    assert len(set(ids)) == 10

                    err, post_list = await _mcp_call(client, hdrs, 30, "task_board", {"action": "list"})
                    assert not err and post_list["total"] == 10 and post_list["initialized"] is True

                    # TB10: Verify BOM, CRLF, and human text outside block are preserved byte-for-byte
                    raw_after = (ws / "TASKS.md").read_bytes()
                    assert raw_after.startswith(b"\xef\xbb\xbf")
                    text_after = raw_after[3:].decode("utf-8")
                    assert text_after.startswith(human_prefix)

                    # Append human suffix AFTER the managed block, then add 11th task -> both prefix and suffix preserved
                    human_suffix = "\r\n## Footer Notes\r\n尾部备注 — exact bytes 123!\r\n"
                    (ws / "TASKS.md").write_bytes(raw_after + human_suffix.encode("utf-8"))
                    err, r11 = await _mcp_call(
                        client, hdrs, 31, "task_board", {"action": "add", "title": "Task 11 after footer"}
                    )
                    assert not err and r11["task"]["id"] == "task_0011"
                    raw_after2 = (ws / "TASKS.md").read_bytes()
                    assert raw_after2.startswith(b"\xef\xbb\xbf")
                    text_after2 = raw_after2[3:].decode("utf-8")
                    assert text_after2.startswith(human_prefix)
                    assert text_after2.endswith(human_suffix)

                    # TB11: Corrupt block JSON -> list & add both fail-closed with board_corrupt and DO NOT overwrite
                    corrupt_content = (
                        f"# Keep me\n\n{BEGIN_MARKER}\n{FENCE_OPEN}\n{{\n{FENCE_CLOSE}\n{END_MARKER}\n"
                    ).encode("utf-8")
                    (ws / "TASKS.md").write_bytes(corrupt_content)
                    err_cl, msg_cl = await _mcp_call(client, hdrs, 32, "task_board", {"action": "list"})
                    assert err_cl and "board_corrupt" in msg_cl
                    err_ca, msg_ca = await _mcp_call(
                        client, hdrs, 33, "task_board", {"action": "add", "title": "Should fail"}
                    )
                    assert err_ca and "board_corrupt" in msg_ca
                    assert (ws / "TASKS.md").read_bytes() == corrupt_content

                    # Unsupported schema version > 1 -> board_version_unsupported
                    v2_content = (
                        f"{BEGIN_MARKER}\n{FENCE_OPEN}\n"
                        + json.dumps({"version": 2, "seq": 1, "tasks": []})
                        + f"\n{FENCE_CLOSE}\n{END_MARKER}\n"
                    ).encode("utf-8")
                    (ws / "TASKS.md").write_bytes(v2_content)
                    err_v2, msg_v2 = await _mcp_call(client, hdrs, 34, "task_board", {"action": "list"})
                    assert err_v2 and "board_version_unsupported" in msg_v2

                    # Invalid UTF-8 -> board_encoding_error
                    (ws / "TASKS.md").write_bytes(b"\xff\xfe\x80\x81invalid-utf8")
                    err_enc, msg_enc = await _mcp_call(client, hdrs, 35, "task_board", {"action": "list"})
                    assert err_enc and "board_encoding_error" in msg_enc
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# TB12, TB13, TB14: read_only & emergency-stop (write_paused) policy gates
# ---------------------------------------------------------------------------


def test_tb12_tb13_tb14_read_only_and_emergency_stop_gates(tmp_path: Path) -> None:
    async def _run() -> None:
        # First create a task in writable mode so TB12 can verify both list and get
        cfg_rw, ws = _make_7b_config(tmp_path / "rw", read_only=False)
        rt_rw = create_gateway_runtime(cfg_rw)
        try:
            async with rt_rw.app.router.lifespan_context(rt_rw.app):
                transport = httpx.ASGITransport(app=rt_rw.app, client=("127.0.0.1", 58004))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_rw)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, r_add = await _mcp_call(
                        client, hdrs, 1, "task_board", {"action": "add", "title": "Before emergency stop"}
                    )
                    assert not err and r_add["task"]["id"] == "task_0001"

                    # TB14: Trigger POST /v1/control/emergency-stop -> list/get still work, add/update denied
                    em_resp = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"Authorization": f"Bearer {rt_rw.master_token}"},
                    )
                    assert em_resp.status_code == 200

                    err_l, res_l = await _mcp_call(client, hdrs, 2, "task_board", {"action": "list"})
                    assert not err_l and res_l["total"] == 1
                    err_g, res_g = await _mcp_call(
                        client, hdrs, 3, "task_board", {"action": "get", "task_id": "task_0001"}
                    )
                    assert not err_g and res_g["task"]["id"] == "task_0001"

                    err_a, msg_a = await _mcp_call(
                        client, hdrs, 4, "task_board", {"action": "add", "title": "Blocked by pause"}
                    )
                    assert err_a and "policy_denied: gateway writes are paused" in msg_a

                    # Unknown action is fail-closed as mutating
                    err_u, msg_u = await _mcp_call(client, hdrs, 5, "task_board", {"action": "delete_all"})
                    assert err_u and "policy_denied: gateway writes are paused" in msg_u
        finally:
            rt_rw.close()

        # TB12 & TB13: read_only=True sharing the same workspace -> list/get OK, add/update denied
        cfg_ro, _ = _make_7b_config(tmp_path / "ro", read_only=True, workspace_root=ws)
        rt_ro = create_gateway_runtime(cfg_ro)
        try:
            async with rt_ro.app.router.lifespan_context(rt_ro.app):
                transport = httpx.ASGITransport(app=rt_ro.app, client=("127.0.0.1", 58005))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_ro)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err_l, res_l = await _mcp_call(client, hdrs, 1, "task_board", {"action": "list"})
                    assert not err_l and res_l["total"] == 1
                    err_g, res_g = await _mcp_call(
                        client, hdrs, 2, "task_board", {"action": "get", "task_id": "task_0001"}
                    )
                    assert not err_g and res_g["task"]["id"] == "task_0001"

                    err_a, msg_a = await _mcp_call(
                        client, hdrs, 3, "task_board", {"action": "add", "title": "Denied RO"}
                    )
                    assert err_a and "policy_denied: gateway is in read_only mode" in msg_a
        finally:
            rt_ro.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# TB15: Pre-write snapshot -> GET /v1/tasks/t1/diff -> POST /v1/control/rollback
# ---------------------------------------------------------------------------


def test_tb15_snapshot_diff_and_rollback(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False, allow_master_token_bearer=True)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58006))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    _, hdrs = await _init_mcp_session(client, rt.master_token)
                    hdrs_t1 = {**hdrs, "X-Task-Id": "t1"}

                    err, r1 = await _mcp_call(
                        client, hdrs_t1, 1, "task_board", {"action": "add", "title": "Original Title"}
                    )
                    assert not err and r1["task"]["id"] == "task_0001"
                    bytes_before_update = (ws / "TASKS.md").read_bytes()

                    err, r2 = await _mcp_call(
                        client,
                        hdrs_t1,
                        2,
                        "task_board",
                        {"action": "update", "task_id": "task_0001", "title": "Modified Title", "status": "in_progress"},
                    )
                    assert not err
                    snap_id = r2["snapshot_id"]
                    assert isinstance(snap_id, str) and snap_id.startswith("snap_")

                    diff_resp = await client.get("/v1/tasks/t1/diff")
                    assert diff_resp.status_code == 200
                    diff_data = diff_resp.json()
                    assert any(f.get("path") == "TASKS.md" for f in diff_data.get("files", []))
                    assert "Modified Title" in diff_data.get("diff", "")

                    rb_resp = await client.post(
                        "/v1/control/rollback",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                        json={
                            "task_id": "t1",
                            "snapshot_id": snap_id,
                            "confirm": f"rollback t1 {snap_id}",
                        },
                    )
                    assert rb_resp.status_code == 200, rb_resp.text
                    assert (ws / "TASKS.md").read_bytes() == bytes_before_update
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# TB16: PathJail rejects junction/symlink TASKS.md escaping workspace
# ---------------------------------------------------------------------------


def test_tb16_path_jail_rejects_junction_or_symlink_tasks_md(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "tb16", read_only=False)
        outside = tmp_path / "outside_dir"
        outside.mkdir()
        link_path = ws / "TASKS.md"

        created = False
        if os.name == "nt":
            res = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
                capture_output=True,
            )
            created = res.returncode == 0
        if not created:
            os.symlink(outside, link_path)

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58007))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, msg = await _mcp_call(
                        client, hdrs, 1, "task_board", {"action": "add", "title": "Should be denied"}
                    )
                    assert err and "path_denied" in msg

                    err2, msg2 = await _mcp_call(client, hdrs, 2, "task_board", {"action": "list"})
                    assert err2 and "path_denied" in msg2
        finally:
            rt.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# TB17: Pagination, limit clamping (500 -> 200), filters, 64 KiB cap, get truncation
# ---------------------------------------------------------------------------


def test_tb17_pagination_clamping_filtering_and_truncation(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path, read_only=False)
        # Seed 250 tasks via valid managed block (fast) + verify via MCP add/list
        tasks = [
            {
                "id": f"task_{i:04d}",
                "title": f"Task item {i:04d} {'alpha' if i % 5 == 0 else 'beta'}",
                "description": "",
                "status": "done" if i % 10 == 0 else "pending",
                "priority": "normal",
                "assignee": "alice" if i % 3 == 0 else "bob",
                "tags": ["bulk"],
                "blocked_reason": None,
                "note": None,
                "created_at": "2026-12-12T08:00:00Z",
                "updated_at": "2026-12-12T08:00:00Z",
                "updated_by": "mcp",
                "version": 1,
                "completed_at": "2026-12-12T08:00:00Z" if i % 10 == 0 else None,
            }
            for i in range(1, 250)
        ]
        board_json = json.dumps(
            {"version": 1, "seq": 250, "updated_at": "2026-12-12T08:00:00Z", "tasks": tasks},
            indent=2,
        )
        (ws / "TASKS.md").write_text(
            f"{BEGIN_MARKER}\n{FENCE_OPEN}\n{board_json}\n{FENCE_CLOSE}\n{END_MARKER}\n",
            encoding="utf-8",
        )

        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58008))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # Add 250th task through MCP so total == 250
                    err, r250 = await _mcp_call(
                        client, hdrs, 1, "task_board", {"action": "add", "title": "Task item 0250 alpha"}
                    )
                    assert not err and r250["task"]["id"] == "task_0250"

                    # Default list: limit=50, truncated=True, next_offset=50
                    err, l_def = await _mcp_call(client, hdrs, 2, "task_board", {"action": "list"})
                    assert not err
                    assert l_def["total"] == 250
                    assert l_def["returned"] == 50
                    assert l_def["truncated"] is True
                    assert l_def["next_offset"] == 50
                    assert l_def["counts_by_status"]["done"] == 24
                    assert l_def["counts_by_status"]["pending"] == 226

                    # limit=500 clamped to 200
                    err, l_max = await _mcp_call(
                        client, hdrs, 3, "task_board", {"action": "list", "limit": 500}
                    )
                    assert not err
                    assert l_max["total"] == 250
                    assert l_max["returned"] == 200
                    assert l_max["truncated"] is True
                    assert l_max["next_offset"] == 200

                    # Filters: status_filter + query substring (case-insensitive, non-regex)
                    err, l_flt = await _mcp_call(
                        client,
                        hdrs,
                        4,
                        "task_board",
                        {"action": "list", "status_filter": "done", "query": "ALPHA"},
                    )
                    assert not err
                    assert l_flt["total"] == 24
                    assert all(t["status"] == "done" for t in l_flt["tasks"])

                    # Manually-edited oversized description triggers truncated_fields on get
                    tasks[0]["description"] = "Z" * 5000
                    board_json2 = json.dumps(
                        {"version": 1, "seq": 251, "updated_at": "2026-12-12T08:00:00Z", "tasks": tasks},
                        indent=2,
                    )
                    (ws / "TASKS.md").write_text(
                        f"{BEGIN_MARKER}\n{FENCE_OPEN}\n{board_json2}\n{FENCE_CLOSE}\n{END_MARKER}\n",
                        encoding="utf-8",
                    )
                    err, g_trunc = await _mcp_call(
                        client, hdrs, 5, "task_board", {"action": "get", "task_id": "task_0001"}
                    )
                    assert not err
                    assert "description" in g_trunc.get("truncated_fields", [])
                    assert len(g_trunc["task"]["description"]) == 4000
        finally:
            rt.close()

    asyncio.run(_run())


def test_tb_external_concurrent_modification_retry_and_exhaustion(tmp_path: Path) -> None:
    """Verify external modification triggers concurrent_retry and fails after 3 retries."""
    cfg, ws = _make_7b_config(tmp_path, read_only=False)
    rt = create_gateway_runtime(cfg)
    try:
        assert rt.toolset_v1 is not None
        tb = rt.toolset_v1.task_board
        # Create initial board
        r1 = tb.task_board(action="add", title="Initial")
        assert r1["ok"] is True

        # Simulate persistent external writer changing file before every atomic write
        orig_stat = tb._current_file_stat
        calls = 0

        def _always_changed(target: Path) -> tuple[int, int, str]:
            nonlocal calls
            calls += 1
            return (999999 + calls, calls, f"external_change_{calls}")

        tb._current_file_stat = _always_changed  # type: ignore[method-assign]
        try:
            with pytest.raises(Exception, match="board_concurrent_modification"):
                tb.task_board(action="add", title="Will exhaust retries")
        finally:
            tb._current_file_stat = orig_stat  # type: ignore[method-assign]

        retries = [e for e in _read_audit_events(cfg.audit_log_path) if e["event"] == "task_board.concurrent_retry"]
        assert len(retries) == 3
    finally:
        rt.close()


def test_b8_2_post_write_concurrent_modification_does_not_replay_mutation(tmp_path: Path) -> None:
    """B8-2: External modification occurring AFTER os.replace must NOT replay add/update or drop audit."""
    cfg, ws = _make_7b_config(tmp_path / "b82", read_only=False)
    rt = create_gateway_runtime(cfg)
    try:
        assert rt.toolset_v1 is not None
        tb = rt.toolset_v1.task_board

        r1 = tb.task_board(action="add", title="Seed task 1")
        assert r1["ok"] is True and r1["task"]["id"] == "task_0001"

        # Inject an external writer into the post-write verify read (after os.replace committed task_0002)
        orig_read = tb._read_board_locked
        read_calls = 0
        injected_add = False

        def _inject_after_add_commit() -> Any:
            nonlocal read_calls, injected_add
            read_calls += 1
            snap = orig_read()
            # 1st call inside add is the pre-write read; 2nd call is post-write verification
            if read_calls == 2 and not injected_add:
                injected_add = True
                # External process sees task_0001 + task_0002 and appends task_0900
                ext_tasks = list(snap.tasks)
                ext_tasks.append(
                    {
                        "id": "task_0900",
                        "title": "External writer task",
                        "description": "",
                        "status": "pending",
                        "priority": "normal",
                        "assignee": None,
                        "tags": [],
                        "blocked_reason": None,
                        "note": None,
                        "created_at": "2026-12-12T09:00:00Z",
                        "updated_at": "2026-12-12T09:00:00Z",
                        "updated_by": "human",
                        "version": 1,
                        "completed_at": None,
                    }
                )
                payload = {
                    "version": 1,
                    "seq": 901,
                    "updated_at": "2026-12-12T09:00:00Z",
                    "tasks": ext_tasks,
                }
                (ws / "TASKS.md").write_text(
                    f"{BEGIN_MARKER}\n{FENCE_OPEN}\n{json.dumps(payload, indent=2)}\n{FENCE_CLOSE}\n{END_MARKER}\n",
                    encoding="utf-8",
                )
                return orig_read()
            return snap

        tb._read_board_locked = _inject_after_add_commit  # type: ignore[method-assign]
        try:
            r2 = tb.task_board(action="add", title="Committed once despite post-write race")
        finally:
            tb._read_board_locked = orig_read  # type: ignore[method-assign]

        assert injected_add is True
        assert r2["ok"] is True
        assert r2["task"]["id"] == "task_0002"
        assert r2["post_write_concurrent_modification"] is True
        assert r2["committed_revision"] != r2["board_revision"]
        assert isinstance(r2["snapshot_id"], str) and r2["snapshot_id"].startswith("snap_")

        # Board MUST contain exactly task_0001, task_0002, task_0900 (NO duplicate task_0901!)
        listed = tb.task_board(action="list")
        assert [t["id"] for t in listed["tasks"]] == ["task_0001", "task_0002", "task_0900"]
        assert listed["board_revision"] == r2["board_revision"]

        events = _read_audit_events(cfg.audit_log_path)
        added_ids = [e["detail"]["task_id"] for e in events if e["event"] == "task_board.task_added"]
        assert added_ids == ["task_0001", "task_0002"]
        retries = [e for e in events if e["event"] == "task_board.concurrent_retry"]
        assert retries == []
        drift_evs = [e for e in events if e["event"] == "task_board.post_write_concurrent_modification"]
        assert len(drift_evs) == 1
        assert drift_evs[0]["detail"]["snapshot_id"] == r2["snapshot_id"]

        # Same post-write race during update MUST NOT replay update (version increments only once: 1 -> 2)
        upd_read_calls = 0
        injected_upd = False

        def _inject_after_update_commit() -> Any:
            nonlocal upd_read_calls, injected_upd
            upd_read_calls += 1
            snap = orig_read()
            if upd_read_calls == 2 and not injected_upd:
                injected_upd = True
                ext_tasks = list(snap.tasks)
                ext_tasks.append(
                    {
                        "id": "task_0950",
                        "title": "External writer after update",
                        "description": "",
                        "status": "pending",
                        "priority": "low",
                        "assignee": None,
                        "tags": [],
                        "blocked_reason": None,
                        "note": None,
                        "created_at": "2026-12-12T09:05:00Z",
                        "updated_at": "2026-12-12T09:05:00Z",
                        "updated_by": "human",
                        "version": 1,
                        "completed_at": None,
                    }
                )
                payload = {
                    "version": 1,
                    "seq": 951,
                    "updated_at": "2026-12-12T09:05:00Z",
                    "tasks": ext_tasks,
                }
                (ws / "TASKS.md").write_text(
                    f"{BEGIN_MARKER}\n{FENCE_OPEN}\n{json.dumps(payload, indent=2)}\n{FENCE_CLOSE}\n{END_MARKER}\n",
                    encoding="utf-8",
                )
                return orig_read()
            return snap

        tb._read_board_locked = _inject_after_update_commit  # type: ignore[method-assign]
        try:
            ru = tb.task_board(action="update", task_id="task_0002", status="in_progress")
        finally:
            tb._read_board_locked = orig_read  # type: ignore[method-assign]

        assert injected_upd is True
        assert ru["ok"] is True
        assert ru["task"]["version"] == 2
        assert ru["post_write_concurrent_modification"] is True
        got2 = tb.task_board(action="get", task_id="task_0002")
        assert got2["task"]["version"] == 2
        assert got2["task"]["status"] == "in_progress"
        events2 = _read_audit_events(cfg.audit_log_path)
        assert [e for e in events2 if e["event"] == "task_board.concurrent_retry"] == []
        upd_evs = [e for e in events2 if e["event"] == "task_board.task_updated"]
        assert len(upd_evs) == 1 and upd_evs[0]["detail"]["version"] == 2
    finally:
        rt.close()


def test_b8_3_corrupt_per_task_field_types_fail_closed_with_board_corrupt(tmp_path: Path) -> None:
    """B8-3: Persisted tasks with invalid version/status/priority/tags/etc. must return board_corrupt + audit,
    never UnexpectedToolError, and must block add/update without modifying TASKS.md."""
    base_task = {
        "id": "task_0001",
        "title": "TOPSECRET-CORRUPT-TITLE-445",
        "description": "TOPSECRET-CORRUPT-DESC-446",
        "status": "pending",
        "priority": "normal",
        "assignee": None,
        "tags": ["ok"],
        "blocked_reason": None,
        "note": None,
        "created_at": "2026-12-12T08:00:00Z",
        "updated_at": "2026-12-12T08:00:00Z",
        "updated_by": "mcp",
        "version": 1,
        "completed_at": None,
    }
    bad_mutations: list[tuple[str, dict[str, Any]]] = [
        ("version_str", {**base_task, "version": "abc"}),
        ("version_bool", {**base_task, "version": True}),
        ("version_zero", {**base_task, "version": 0}),
        ("status_invalid", {**base_task, "status": "bogus_status"}),
        ("status_int", {**base_task, "status": 42}),
        ("priority_invalid", {**base_task, "priority": "urgent"}),
        ("tags_not_list", {**base_task, "tags": "not-a-list"}),
        ("tags_elem_int", {**base_task, "tags": ["ok", 123]}),
        ("title_int", {**base_task, "title": 999}),
        ("description_list", {**base_task, "description": ["bad"]}),
        ("assignee_dict", {**base_task, "assignee": {"name": "a"}}),
    ]

    async def _run() -> None:
        cfg, ws = _make_7b_config(tmp_path / "b83", read_only=False)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58019))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    req_id = 1
                    for label, bad_task in bad_mutations:
                        board_json = json.dumps(
                            {"version": 1, "seq": 2, "updated_at": "2026-12-12T08:00:00Z", "tasks": [bad_task]},
                            indent=2,
                        )
                        raw = f"{BEGIN_MARKER}\n{FENCE_OPEN}\n{board_json}\n{FENCE_CLOSE}\n{END_MARKER}\n".encode(
                            "utf-8"
                        )
                        (ws / "TASKS.md").write_bytes(raw)

                        err_l, msg_l = await _mcp_call(client, hdrs, req_id, "task_board", {"action": "list"})
                        req_id += 1
                        assert err_l and "board_corrupt:" in msg_l, f"{label} list: {msg_l}"
                        assert msg_l.strip() != "Error executing tool task_board"
                        assert "ValueError" not in msg_l and "UnexpectedToolError" not in msg_l

                        err_g, msg_g = await _mcp_call(
                            client, hdrs, req_id, "task_board", {"action": "get", "task_id": "task_0001"}
                        )
                        req_id += 1
                        assert err_g and "board_corrupt" in msg_g, f"{label} get: {msg_g}"

                        err_a, msg_a = await _mcp_call(
                            client, hdrs, req_id, "task_board", {"action": "add", "title": "Should not write"}
                        )
                        req_id += 1
                        assert err_a and "board_corrupt" in msg_a, f"{label} add: {msg_a}"
                        assert (ws / "TASKS.md").read_bytes() == raw, f"{label} add mutated corrupt board"

                        err_u, msg_u = await _mcp_call(
                            client,
                            hdrs,
                            req_id,
                            "task_board",
                            {"action": "update", "task_id": "task_0001", "note": "Should not write"},
                        )
                        req_id += 1
                        assert err_u and "board_corrupt" in msg_u, f"{label} update: {msg_u}"
                        assert (ws / "TASKS.md").read_bytes() == raw, f"{label} update mutated corrupt board"

                    # Also check invalid board-level seq type
                    bad_seq_json = json.dumps(
                        {"version": 1, "seq": "two", "updated_at": "2026-12-12T08:00:00Z", "tasks": [base_task]},
                        indent=2,
                    )
                    raw_seq = f"{BEGIN_MARKER}\n{FENCE_OPEN}\n{bad_seq_json}\n{FENCE_CLOSE}\n{END_MARKER}\n".encode(
                        "utf-8"
                    )
                    (ws / "TASKS.md").write_bytes(raw_seq)
                    err_s, msg_s = await _mcp_call(client, hdrs, req_id, "task_board", {"action": "list"})
                    assert err_s and "board_corrupt" in msg_s

                    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
                    assert "TOPSECRET-CORRUPT-TITLE-445" not in raw_audit
                    assert "TOPSECRET-CORRUPT-DESC-446" not in raw_audit
                    corrupt_evs = [
                        e for e in _read_audit_events(cfg.audit_log_path) if e["event"] == "task_board.corrupt"
                    ]
                    assert len(corrupt_evs) >= len(bad_mutations) * 4 + 1
                    assert all(e["ok"] is False for e in corrupt_evs)
        finally:
            rt.close()

    asyncio.run(_run())
