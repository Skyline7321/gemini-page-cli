"""Block 8 acceptance tests for `ask_human` cross-session resume (G-A1, GA1..GA6)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from gateway.security import token_fingerprint
from gateway.server import create_gateway_runtime

from test_gateway_7a import _do_oauth_flow
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import _make_7b_config, _mcp_call


def test_ga1_to_ga6_ask_human_cross_session_resume_and_isolation(tmp_path: Path) -> None:
    async def _run() -> None:
        # GA4: read_only=True still permits ask_human, and queue file lives outside workspace
        cfg, ws = _make_7b_config(tmp_path, read_only=True)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58201))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # Two distinct OAuth clients: Client A and Client B
                    flow_a = await _do_oauth_flow(client, rt)
                    flow_b = await _do_oauth_flow(client, rt)

                    sid_a1, hdrs_a1 = await _init_mcp_session(client, flow_a["access_token"])
                    sid_a2, hdrs_a2 = await _init_mcp_session(client, flow_a["access_token"])
                    _sid_b1, hdrs_b1 = await _init_mcp_session(client, flow_b["access_token"])
                    assert sid_a1 != sid_a2

                    # GA1 + GA4: Client A session S1 asks a question
                    err, r_ask = await _mcp_call(
                        client,
                        hdrs_a1,
                        1,
                        "ask_human",
                        {"action": "ask", "question": "Should we deploy block 8?", "urgency": "high"},
                    )
                    assert not err and r_ask["ok"] is True
                    tid = r_ask["ticket"]["ticket_id"]
                    assert r_ask["ticket"]["client_fp"] == token_fingerprint(flow_a["client_id"])
                    assert r_ask["ticket"]["task_id"] == "default"
                    assert cfg.human_queue_path.exists()
                    assert ws not in cfg.human_queue_path.parents

                    # Audit log contains client_fp and task_id (never raw access token)
                    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
                    assert flow_a["access_token"] not in raw_audit
                    aud_events = [json.loads(ln) for ln in raw_audit.splitlines() if ln.strip()]
                    created_ev = next(
                        e for e in aud_events if e["event"] == "human.ticket_created" and e["detail"]["ticket_id"] == tid
                    )
                    assert created_ev["detail"]["client_fp"] == token_fingerprint(flow_a["client_id"])
                    assert created_ev["detail"]["task_id"] == "default"

                    # GA1: Client A new session S2 can read status(ticket_id) across sessions!
                    err_a2, st_a2 = await _mcp_call(
                        client, hdrs_a2, 2, "ask_human", {"action": "status", "ticket_id": tid}
                    )
                    assert not err_a2 and st_a2["ok"] is True
                    assert st_a2["ticket"]["ticket_id"] == tid
                    assert st_a2["ticket"]["status"] == "pending"

                    # GA2: Client B session S2 CANNOT see Client A's ticket -> Unknown ticket_id
                    err_b1, msg_b1 = await _mcp_call(
                        client, hdrs_b1, 3, "ask_human", {"action": "status", "ticket_id": tid}
                    )
                    assert err_b1 and "Unknown ticket_id" in msg_b1

                    # Bound task_id cross-session visibility for both status and list (same client)
                    bind_r = await client.post(
                        "/v1/tasks/resume_task_42/bind",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                        json={"client_id": flow_a["client_id"], "ttl_s": 600},
                    )
                    assert bind_r.status_code == 200
                    hdrs_a1_t = {**hdrs_a1, "X-Task-Id": "resume_task_42"}
                    hdrs_a2_t = {**hdrs_a2, "X-Task-Id": "resume_task_42"}
                    err_bt, r_bt = await _mcp_call(
                        client, hdrs_a1_t, 4, "ask_human", {"action": "ask", "question": "Bound task question?"}
                    )
                    assert not err_bt and r_bt["ticket"]["task_id"] == "resume_task_42"
                    tid_bound = r_bt["ticket"]["ticket_id"]
                    err_bl, r_bl = await _mcp_call(client, hdrs_a2_t, 5, "ask_human", {"action": "list"})
                    assert not err_bl and any(t["ticket_id"] == tid_bound for t in r_bl["tickets"])

                    # GA6: POST /v1/human/tickets/{id}/reply (master token) -> Client A S2 sees answered + answer
                    rep = await client.post(
                        f"/v1/human/tickets/{tid}/reply",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                        json={"answer": "Approved for block 8", "answered_by": "boss"},
                    )
                    assert rep.status_code == 200
                    err_ans, st_ans = await _mcp_call(
                        client, hdrs_a2, 6, "ask_human", {"action": "status", "ticket_id": tid}
                    )
                    assert not err_ans
                    assert st_ans["ticket"]["status"] == "answered"
                    assert st_ans["ticket"]["answer"] == "Approved for block 8"

                    # Operator /v1/human/tickets still returns all tickets
                    op_list = await client.get(
                        "/v1/human/tickets",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                    )
                    assert op_list.status_code == 200
                    op_ids = {t["ticket_id"] for t in op_list.json()["tickets"]}
                    assert tid in op_ids and tid_bound in op_ids

                    # GA3: Legacy ticket (no client_fp, only session_id of S1) -> invisible to S2, visible to S1
                    legacy_tid = "hum_legacy000001"
                    legacy_rec = {
                        "ticket_id": legacy_tid,
                        "status": "pending",
                        "blocking": False,
                        "question": "Legacy session-only ticket",
                        "context": "",
                        "options": [],
                        "urgency": "normal",
                        "session_id": token_fingerprint(sid_a1),
                        "created_at": "2026-12-12T07:00:00Z",
                        "answered_at": None,
                        "answer": None,
                        "answered_by": None,
                    }
                    with cfg.human_queue_path.open("ab") as f:
                        f.write((json.dumps(legacy_rec) + "\n").encode("utf-8"))

                    err_leg_s2, msg_leg_s2 = await _mcp_call(
                        client, hdrs_a2, 7, "ask_human", {"action": "status", "ticket_id": legacy_tid}
                    )
                    assert err_leg_s2 and "Unknown ticket_id" in msg_leg_s2

                    err_leg_s1, st_leg_s1 = await _mcp_call(
                        client, hdrs_a1, 8, "ask_human", {"action": "status", "ticket_id": legacy_tid}
                    )
                    assert not err_leg_s1 and st_leg_s1["ticket"]["ticket_id"] == legacy_tid

                    # GA5: Same session 11 asks (rate limit 10/min) -> 11th returns rate_limited
                    _sid_rl, hdrs_rl = await _init_mcp_session(client, flow_b["access_token"])
                    for idx in range(10):
                        err_ok, _ = await _mcp_call(
                            client,
                            hdrs_rl,
                            100 + idx,
                            "ask_human",
                            {"action": "ask", "question": f"Rate limit probe #{idx}"},
                        )
                        assert not err_ok
                    err_11, msg_11 = await _mcp_call(
                        client,
                        hdrs_rl,
                        111,
                        "ask_human",
                        {"action": "ask", "question": "Rate limit probe #11 should fail"},
                    )
                    assert err_11 and "rate_limited" in msg_11
        finally:
            rt.close()

    asyncio.run(_run())


def test_b8_5_legacy_ticket_without_client_fp_never_crosses_client_via_shared_task_id(tmp_path: Path) -> None:
    """B8-5: Legacy tickets lacking `client_fp` remain strictly session-scoped even if `task_id` matches
    another client (or another session of the same client) bound to that task."""
    async def _run() -> None:
        cfg, _ws = _make_7b_config(tmp_path / "b85", read_only=True)
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58202))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow_a = await _do_oauth_flow(client, rt)
                    flow_b = await _do_oauth_flow(client, rt)

                    sid_a1, hdrs_a1 = await _init_mcp_session(client, flow_a["access_token"])
                    _sid_a2, hdrs_a2 = await _init_mcp_session(client, flow_a["access_token"])
                    _sid_b1, hdrs_b1 = await _init_mcp_session(client, flow_b["access_token"])

                    # Bind task "shared_t1" to Client A first so Client A can create a modern bound ticket
                    r_bind_a = await client.post(
                        "/v1/tasks/shared_t1/bind",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                        json={"client_id": flow_a["client_id"], "ttl_s": 600},
                    )
                    assert r_bind_a.status_code == 200
                    hdrs_a1_t = {**hdrs_a1, "X-Task-Id": "shared_t1"}
                    hdrs_a2_t = {**hdrs_a2, "X-Task-Id": "shared_t1"}
                    hdrs_b1_t = {**hdrs_b1, "X-Task-Id": "shared_t1"}

                    err_mod, r_mod = await _mcp_call(
                        client, hdrs_a1_t, 1, "ask_human", {"action": "ask", "question": "Modern bound ticket"}
                    )
                    assert not err_mod and r_mod["ticket"]["task_id"] == "shared_t1"
                    modern_tid = r_mod["ticket"]["ticket_id"]

                    # Inject two legacy tickets (no client_fp, and explicit null client_fp) with task_id="shared_t1"
                    legacy_tid_omit = "hum_legacy_task_omit"
                    legacy_tid_null = "hum_legacy_task_null"
                    legacy_omit = {
                        "ticket_id": legacy_tid_omit,
                        "status": "pending",
                        "blocking": False,
                        "question": "Legacy ticket without client_fp key",
                        "context": "",
                        "options": [],
                        "urgency": "normal",
                        "session_id": token_fingerprint(sid_a1),
                        "task_id": "shared_t1",
                        "created_at": "2026-12-12T07:00:00Z",
                        "answered_at": None,
                        "answer": None,
                        "answered_by": None,
                    }
                    legacy_null = {**legacy_omit, "ticket_id": legacy_tid_null, "client_fp": None}
                    with cfg.human_queue_path.open("ab") as f:
                        f.write((json.dumps(legacy_omit) + "\n").encode("utf-8"))
                        f.write((json.dumps(legacy_null) + "\n").encode("utf-8"))

                    # Original session S1 STILL sees both legacy tickets via session match
                    for idx, ltid in enumerate((legacy_tid_omit, legacy_tid_null), start=2):
                        err_s1, st_s1 = await _mcp_call(
                            client, hdrs_a1_t, idx, "ask_human", {"action": "status", "ticket_id": ltid}
                        )
                        assert not err_s1 and st_s1["ticket"]["ticket_id"] == ltid
                    err_l1, list_a1 = await _mcp_call(client, hdrs_a1_t, 10, "ask_human", {"action": "list"})
                    assert not err_l1
                    a1_ids = {t["ticket_id"] for t in list_a1["tickets"]}
                    assert legacy_tid_omit in a1_ids and legacy_tid_null in a1_ids

                    # Client A NEW session S2 with same bound task: sees modern ticket, CANNOT see legacy tickets
                    err_m2, st_m2 = await _mcp_call(
                        client, hdrs_a2_t, 11, "ask_human", {"action": "status", "ticket_id": modern_tid}
                    )
                    assert not err_m2 and st_m2["ticket"]["ticket_id"] == modern_tid
                    for idx, ltid in enumerate((legacy_tid_omit, legacy_tid_null), start=12):
                        err_s2, msg_s2 = await _mcp_call(
                            client, hdrs_a2_t, idx, "ask_human", {"action": "status", "ticket_id": ltid}
                        )
                        assert err_s2 and "Unknown ticket_id" in msg_s2
                    err_l2, list_a2 = await _mcp_call(client, hdrs_a2_t, 15, "ask_human", {"action": "list"})
                    assert not err_l2
                    a2_ids = {t["ticket_id"] for t in list_a2["tickets"]}
                    assert modern_tid in a2_ids
                    assert legacy_tid_omit not in a2_ids and legacy_tid_null not in a2_ids

                    # Re-bind "shared_t1" to Client B: Client B MUST NOT see legacy OR modern tickets!
                    r_bind_b = await client.post(
                        "/v1/tasks/shared_t1/bind",
                        headers={"Authorization": f"Bearer {rt.master_token}"},
                        json={"client_id": flow_b["client_id"], "ttl_s": 600},
                    )
                    assert r_bind_b.status_code == 200
                    for idx, tid in enumerate((modern_tid, legacy_tid_omit, legacy_tid_null), start=20):
                        err_b, msg_b = await _mcp_call(
                            client, hdrs_b1_t, idx, "ask_human", {"action": "status", "ticket_id": tid}
                        )
                        assert err_b and "Unknown ticket_id" in msg_b
                    err_lb, list_b = await _mcp_call(client, hdrs_b1_t, 30, "ask_human", {"action": "list"})
                    assert not err_lb
                    b_ids = {t["ticket_id"] for t in list_b["tickets"]}
                    assert modern_tid not in b_ids
                    assert legacy_tid_omit not in b_ids and legacy_tid_null not in b_ids
        finally:
            rt.close()

    asyncio.run(_run())
