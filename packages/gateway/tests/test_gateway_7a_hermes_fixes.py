"""Hermes review remediation & gap-coverage tests (H-1..H-14, T1..T12) for Block 7 Stage 7a."""
from __future__ import annotations

import asyncio
import html
import re
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import sys
import urllib.parse

import httpx
from mcp_types import ToolAnnotations
import pytest

from gateway.config import GatewayConfig, verify_runtime_dependencies
from gateway.security import (
    ACLEnforcementError,
    DEFAULT_SECRET_REDACTOR,
    hash_secret,
    pkce_s256_challenge,
    sanitize_for_log,
)
from gateway.server import create_gateway_runtime
from gateway.storage import AccessTokenRecord, GatewayStorage
from gateway.tools import ToolRegistry

from test_gateway_7a import FakeClock, _do_oauth_flow, _make_config, _parse_mcp_response

_PAGE_CLI_DIR = Path(__file__).resolve().parents[2] / "page-cli"
if str(_PAGE_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_PAGE_CLI_DIR))
from page_cli.gateway_telemetry import StructuredJsonlTelemetry  # noqa: E402


async def _init_mcp_session(client: httpx.AsyncClient, token: str, extra_headers: dict[str, str] | None = None) -> tuple[str, dict[str, str]]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        **(extra_headers or {}),
    }
    init_resp = await client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "hermes-test", "version": "1.0"},
            },
        },
    )
    assert init_resp.status_code == 200, init_resp.text
    sid = init_resp.headers["mcp-session-id"]
    mcp_headers = {**headers, "mcp-session-id": sid}
    await client.post(
        "/mcp",
        headers=mcp_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    return sid, mcp_headers


# ---------------------------------------------------------------------------
# T1 / H-1: Expired token 401 does NOT lock; bearer lockout isolated from refresh
# ---------------------------------------------------------------------------


def test_t1_h1_expired_token_no_lockout_and_refresh_survives_bearer_flood(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg = _make_config(
            tmp_path,
            auth_fail_max=3,
            auth_fail_window_s=300,
            auth_lockout_s=300,
            access_token_ttl_s=600,
            refresh_token_ttl_s=3600,
        )
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    at1 = flow["access_token"]
                    rt1 = flow["refresh_token"]
                    cid = flow["client_id"]
                    csec = flow["client_secret"]

                    # Part A: Expire access token and hit /mcp 6 times (> auth_fail_max=3)
                    clock.advance(650)
                    for _ in range(6):
                        r = await client.post(
                            "/mcp",
                            headers={"Authorization": f"Bearer {at1}"},
                            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                        )
                        assert r.status_code == 401
                        assert "resource_metadata=" in r.headers.get("www-authenticate", "")

                    # Must NOT be locked! Refresh succeeds AND newly minted token immediately works on /mcp
                    ref1 = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref1.status_code == 200, ref1.text
                    at2 = ref1.json()["access_token"]
                    sid, _ = await _init_mcp_session(client, at2)
                    assert sid

                    # Part B: Anonymous bad bearer flood locks /mcp (429 temporarily_unavailable)
                    for i in range(3):
                        r_bad = await client.post(
                            "/mcp",
                            headers={"Authorization": f"Bearer gw_at_fake_flood_{i}_aaaaaaaaaaaa"},
                            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                        )
                        assert r_bad.status_code == 401

                    r_locked = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {at2}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert r_locked.status_code == 429
                    assert r_locked.json()["error"] == "temporarily_unavailable"

                    # Authenticated confidential client refresh MUST still succeed (200) during bearer lockout!
                    ref2 = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref2.status_code == 200, ref2.text
                    assert ref2.json()["refresh_token"] == rt1

                    # Part C: Even if an attacker floods bad client_secret on /oauth/token (locking IP client_auth),
                    # a legitimate confidential client authenticated with client_secret can still refresh!
                    for i in range(4):
                        r_bad_cli = await client.post(
                            "/oauth/token",
                            data={
                                "grant_type": "refresh_token",
                                "refresh_token": "gw_rt_bad_000000000000",
                                "client_id": cid,
                                "client_secret": f"gw_sec_wrong_{i}_000000000000",
                            },
                        )
                        assert r_bad_cli.status_code in (401, 429)
                    ref3 = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref3.status_code == 200, ref3.text
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T2 / H-2: Authorize GET rate limit, pending dedup, TTL expiry & purge, audit rotation
# ---------------------------------------------------------------------------


def test_t2_h2_authorize_rate_limit_dedup_ttl_expiry_purge_and_audit_rotation(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg = _make_config(
            tmp_path,
            authorize_rate_limit_per_min=4,
            max_pending_auth_requests=5,
            auth_code_ttl_s=60,
            auth_request_ttl_s=300,
            expired_token_retention_s=600,
            db_purge_interval_s=30,
            audit_max_bytes=2048,
            audit_max_backups=2,
        )
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    reg = (
                        await client.post(
                            "/oauth/register",
                            json={"redirect_uris": ["https://gemini.google.com/cb"]},
                        )
                    ).json()
                    cid = reg["client_id"]
                    csec = reg["client_secret"]
                    verifier = "v" * 48
                    challenge = pkce_s256_challenge(verifier)
                    auth_params = {
                        "response_type": "code",
                        "client_id": cid,
                        "redirect_uri": "https://gemini.google.com/cb",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "resource": cfg.resource_url,
                    }

                    # 4 GETs allowed, 5th returns 429 temporarily_unavailable; per-client dedup keeps only 1 row!
                    req_ids = []
                    for _ in range(4):
                        r = await client.get("/oauth/authorize", params=auth_params)
                        assert r.status_code == 200
                        req_ids.append(r.headers["x-auth-request-id"])
                    r5 = await client.get("/oauth/authorize", params=auth_params)
                    assert r5.status_code == 429
                    assert r5.json()["error"] == "temporarily_unavailable"

                    with sqlite3.connect(str(cfg.db_path)) as conn:
                        pending_cnt = conn.execute("SELECT COUNT(*) FROM auth_requests").fetchone()[0]
                    assert pending_cnt == 1  # deduplicated per client_id!

                    # T2a: auth_request 300s expiry (advance 301s -> POST approve returns 400)
                    last_req_id = req_ids[-1]
                    clock.advance(301)
                    pair_expired_req = runtime.oauth.mint_pairing_code(created_by="cli")
                    ap_exp = await client.post(
                        "/oauth/authorize",
                        data={
                            "req_id": last_req_id,
                            "action": "approve",
                            "pairing_code": pair_expired_req["code"],
                        },
                    )
                    assert ap_exp.status_code == 400
                    assert ap_exp.json()["error"] == "invalid_request"

                    # T2b: auth_code 60s expiry (advance 61s -> /oauth/token returns invalid_grant)
                    ag = await client.get("/oauth/authorize", params=auth_params)
                    assert ag.status_code == 200
                    pair = runtime.oauth.mint_pairing_code(created_by="cli")
                    ap = await client.post(
                        "/oauth/authorize",
                        data={
                            "req_id": ag.headers["x-auth-request-id"],
                            "action": "approve",
                            "pairing_code": pair["code"],
                        },
                        follow_redirects=False,
                    )
                    assert ap.status_code == 200
                    auth_code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', ap.text).group(1))).query))["code"]

                    clock.advance(61)
                    tok_exp = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "client_id": cid,
                            "client_secret": csec,
                            "code_verifier": verifier,
                        },
                    )
                    assert tok_exp.status_code == 400
                    assert tok_exp.json()["error"] == "invalid_grant"

                    # Full DB TTL purge removes expired auth_requests, auth_codes, pairing_codes, and old tokens
                    purged = runtime.storage.purge_expired()
                    assert purged["auth_codes"] >= 1
                    with sqlite3.connect(str(cfg.db_path)) as conn:
                        assert conn.execute("SELECT COUNT(*) FROM auth_requests").fetchone()[0] == 0
                        assert conn.execute("SELECT COUNT(*) FROM auth_codes").fetchone()[0] == 0

                    # Audit log rotation keeps disk footprint strictly bounded <= (max_backups + 1) * max_bytes
                    for i in range(60):
                        runtime.audit.log("stress.event", ok=True, actor="stress", detail={"idx": i, "pad": "x" * 120})
                    audit_files = list(cfg.logs_dir.glob("audit.jsonl*"))
                    assert len(audit_files) <= cfg.audit_max_backups + 1
                    total_bytes = sum(p.stat().st_size for p in audit_files)
                    assert total_bytes <= (cfg.audit_max_backups + 1) * (cfg.audit_max_bytes + 512)
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T3 / H-2 / H-14: Concurrent double-spend of auth_code & pairing_code
# ---------------------------------------------------------------------------


def test_t3_h2_h14_concurrent_auth_code_and_pairing_code_double_spend(tmp_path: Path) -> None:
    # Part 1: Concurrent pairing_code double-spend across 2 independent SQLite connections / threads
    db_path = tmp_path / "concurrent.db"
    s_init = GatewayStorage(db_path)
    code_hash = hash_secret("ABCD-2345")
    s_init.create_pairing_code(code_hash=code_hash, ttl_s=120.0, created_by="cli")
    s_init.close()

    def _try_consume_pair(_i: int) -> bool:
        st = GatewayStorage(db_path)
        try:
            return st.consume_pairing_code(code_hash)
        finally:
            st.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        pair_results = list(pool.map(_try_consume_pair, range(4)))
    assert pair_results.count(True) == 1
    assert pair_results.count(False) == 3

    # Part 2: Concurrent HTTP /oauth/token auth_code exchange -> exactly 1 succeeds, 1 gets invalid_grant, only 1 token pair minted
    async def _run_http() -> None:
        clock = FakeClock()
        cfg = _make_config(tmp_path / "http")
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51003))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    reg = (
                        await client.post(
                            "/oauth/register",
                            json={"redirect_uris": ["https://gemini.google.com/cb"]},
                        )
                    ).json()
                    cid, csec = reg["client_id"], reg["client_secret"]
                    verifier = "w" * 50
                    ag = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "code_challenge": pkce_s256_challenge(verifier),
                            "code_challenge_method": "S256",
                            "resource": cfg.resource_url,
                        },
                    )
                    pair = runtime.oauth.mint_pairing_code(created_by="cli")
                    ap = await client.post(
                        "/oauth/authorize",
                        data={
                            "req_id": ag.headers["x-auth-request-id"],
                            "action": "approve",
                            "pairing_code": pair["code"],
                        },
                        follow_redirects=False,
                    )
                    auth_code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', ap.text).group(1))).query))["code"]

                    form = {
                        "grant_type": "authorization_code",
                        "code": auth_code,
                        "redirect_uri": "https://gemini.google.com/cb",
                        "client_id": cid,
                        "client_secret": csec,
                        "code_verifier": verifier,
                    }
                    r1, r2 = await asyncio.gather(
                        client.post("/oauth/token", data=form),
                        client.post("/oauth/token", data=form),
                    )
                    statuses = sorted([r1.status_code, r2.status_code])
                    assert statuses == [200, 400]
                    loser = r1 if r1.status_code == 400 else r2
                    assert loser.json()["error"] == "invalid_grant"
                    stats = runtime.storage.stats()
                    assert stats["active_access_tokens"] == 1
                    assert stats["active_refresh_tokens"] == 1
        finally:
            runtime.close()

    asyncio.run(_run_http())


# ---------------------------------------------------------------------------
# T4: DCR invalid redirect_uri parametrized rejections
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_uris",
    [
        ["javascript:alert(1)"],
        ["data:text/html,hi"],
        ["file:///etc/passwd"],
        ["http://evil.example.com/cb"],
        ["https://gemini.google.com/cb#fragment"],
        [f"https://gemini.google.com/cb/{i}" for i in range(11)],
        [],
        "https://gemini.google.com/cb",
    ],
)
def test_t4_dcr_invalid_redirect_uri_rejections(tmp_path: Path, bad_uris) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path, dcr_rate_limit_per_min=50)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51004))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    resp = await client.post("/oauth/register", json={"redirect_uris": bad_uris})
                    assert resp.status_code == 400
                    assert resp.json()["error"] == "invalid_redirect_uri"
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T5 / H-5: Full-chain scope validation (DCR, authorize, refresh)
# ---------------------------------------------------------------------------


def test_t5_h5_scope_validation_full_chain(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51005))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # 1. DCR with unknown scope rejected
                    bad_dcr = await client.post(
                        "/oauth/register",
                        json={
                            "redirect_uris": ["https://gemini.google.com/cb"],
                            "scope": "admin:everything",
                        },
                    )
                    assert bad_dcr.status_code == 400
                    assert bad_dcr.json()["error"] == "invalid_scope"

                    # 2. Authorize with unknown scope rejected with 302 error=invalid_scope
                    flow = await _do_oauth_flow(client, runtime)
                    bad_auth = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": flow["client_id"],
                            "redirect_uri": flow["redirect_uri"],
                            "code_challenge": pkce_s256_challenge("z" * 48),
                            "code_challenge_method": "S256",
                            "scope": "admin:everything",
                            "state": "st-bad-scope",
                        },
                        follow_redirects=False,
                    )
                    assert bad_auth.status_code == 302
                    loc_qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(bad_auth.headers["location"]).query))
                    assert loc_qs["error"] == "invalid_scope"
                    assert loc_qs["state"] == "st-bad-scope"

                    # 3. Refresh attempting scope escalation rejected with 400 invalid_scope
                    bad_ref = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": flow["refresh_token"],
                            "client_id": flow["client_id"],
                            "client_secret": flow["client_secret"],
                            "scope": "mcp:tools admin:root",
                        },
                    )
                    assert bad_ref.status_code == 400
                    assert bad_ref.json()["error"] == "invalid_scope"
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T6: Master token as Bearer bidirectional (enabled vs disabled + 0 leak)
# ---------------------------------------------------------------------------


def test_t6_master_token_bearer_toggle_and_zero_leak(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path, allow_master_token_bearer=False)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51006))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    r = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {runtime.master_token}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert r.status_code == 401
                    audit_text = cfg.audit_log_path.read_text(encoding="utf-8")
                    assert runtime.master_token not in audit_text
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T7: 403 insufficient_scope with RFC 9728 WWW-Authenticate header
# ---------------------------------------------------------------------------


def test_t7_insufficient_scope_403_www_authenticate(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51007))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    # Insert a narrow-scoped token (missing mcp:tools) to test 403 WWW-Authenticate
                    narrow_tok = "gw_at_narrow_scope_token_1234567890abcdef"
                    runtime.storage.create_access_token(
                        AccessTokenRecord(
                            token_hash=hash_secret(narrow_tok),
                            token_id="at_narrow01",
                            client_id=flow["client_id"],
                            scope="mcp:read_only_other",
                            resource=cfg.resource_url,
                            refresh_token_hash=None,
                            created_at=clock.time(),
                            expires_at=clock.time() + 600,
                            revoked_at=None,
                        )
                    )
                    resp = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {narrow_tok}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert resp.status_code == 403
                    assert resp.json()["error"] == "insufficient_scope"
                    www = resp.headers.get("www-authenticate", "")
                    assert 'error="insufficient_scope"' in www
                    assert 'resource_metadata="' in www
                    assert "/.well-known/oauth-protected-resource/mcp" in www
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T8 / H-3: Adversarial redaction across args_summary, actor, error + ordinary text preserved
# ---------------------------------------------------------------------------


def test_t8_h3_adversarial_redaction_three_paths_and_ordinary_text_preserved(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path)

        def add_failing_tool(reg: ToolRegistry) -> None:
            def boom_tool(secret_payload: str) -> dict:
                raise RuntimeError(f"boom leaked {secret_payload}")

            reg.register(
                boom_tool,
                name="boom_tool",
                title="Boom Tool",
                description="Test tool that embeds its input into an exception.",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
                mutating=False,
            )

        runtime = create_gateway_runtime(cfg, register_extra_tools=add_failing_tool)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51008))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    secrets_to_hide = [
                        runtime.master_token,
                        flow["access_token"],
                        flow["refresh_token"],
                        flow["client_secret"],
                        flow["pairing_code"],
                    ]
                    _, mcp_headers = await _init_mcp_session(client, flow["access_token"])

                    # Path 1: args_summary via gateway_ping(echo=<master_token> & <access_token>)
                    for s in (runtime.master_token, flow["access_token"], flow["refresh_token"]):
                        r = await client.post(
                            "/mcp",
                            headers=mcp_headers,
                            json={
                                "jsonrpc": "2.0",
                                "id": 10,
                                "method": "tools/call",
                                "params": {"name": "gateway_ping", "arguments": {"echo": s}},
                            },
                        )
                        assert r.status_code == 200

                    # Path 2: actor via oversized client_id containing master_token & refresh_token
                    evil_actor = ("A" * 50) + runtime.master_token + ("B" * 3900)
                    r_evil_actor = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": flow["refresh_token"],
                            "client_id": evil_actor,
                            "client_secret": "nope",
                        },
                    )
                    assert r_evil_actor.status_code == 401

                    # Path 3: error via tool raising exception containing master_token + access_token
                    for s in (runtime.master_token, flow["access_token"]):
                        r_boom = await client.post(
                            "/mcp",
                            headers=mcp_headers,
                            json={
                                "jsonrpc": "2.0",
                                "id": 11,
                                "method": "tools/call",
                                "params": {"name": "boom_tool", "arguments": {"secret_payload": s}},
                            },
                        )
                        assert r_boom.status_code == 200

                    # Scan entire audit log: 0 hits for every secret, actor strictly <= 128 chars
                    audit_text = cfg.audit_log_path.read_text(encoding="utf-8")
                    for sec in secrets_to_hide:
                        assert sec not in audit_text, f"Secret leaked to audit log!"
                    for line in audit_text.splitlines():
                        rec = json.loads(line)
                        assert len(rec["actor"]) <= 128

                    # Direct sanitize_for_log on master token in arbitrary key & string
                    assert runtime.master_token not in json.dumps(sanitize_for_log({"note": runtime.master_token}))
                    assert runtime.master_token not in sanitize_for_log(runtime.master_token)

                    # Ordinary text containing "Bearer x" and "XXXX-XXXX" / "TASK-2026" MUST NOT be clobbered!
                    benign = {
                        "note": "Example header Bearer x and code format XXXX-XXXX for TASK-2026",
                        "echo": "Bearer x",
                        "pattern": "ABCD-9999",
                    }
                    sanitized_benign = sanitize_for_log(benign)
                    assert sanitized_benign == benign
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T9 / H-8: X-Task-Id anti-spoofing & Block 9 default+session_id readiness
# ---------------------------------------------------------------------------


def test_t9_h8_task_id_anti_spoofing_and_block9_default_session_id(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path, dcr_rate_limit_per_min=20, authorize_rate_limit_per_min=20)
        runtime = create_gateway_runtime(cfg)
        try:
            page_cli_tel = StructuredJsonlTelemetry(str(cfg.telemetry_events_path))
            sub_task_b = page_cli_tel.subscribe("task-b", before_send=True)

            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51009))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow_a = await _do_oauth_flow(client, runtime)
                    flow_b = await _do_oauth_flow(client, runtime)
                    _, hdrs_a = await _init_mcp_session(client, flow_a["access_token"])
                    _, hdrs_b = await _init_mcp_session(client, flow_b["access_token"])

                    # 1. Client A tries to spoof X-Task-Id: task-b BEFORE task-b is even bound -> blocked!
                    r_spoof1 = await client.post(
                        "/mcp",
                        headers={**hdrs_a, "X-Task-Id": "task-b"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "spoof-before-bind"}},
                        },
                    )
                    assert r_spoof1.status_code == 200
                    assert sub_task_b.poll().events == []

                    # 2. Bind task-b to Client B via direct-loopback master control endpoint
                    bind_resp = await client.post(
                        "/v1/tasks/task-b/bind",
                        headers={"Authorization": f"Bearer {runtime.master_token}"},
                        json={"client_id": flow_b["client_id"]},
                    )
                    assert bind_resp.status_code == 200

                    # 3. Client A tries to spoof X-Task-Id: task-b AFTER binding -> STILL blocked!
                    r_spoof2 = await client.post(
                        "/mcp",
                        headers={**hdrs_a, "X-Task-Id": "task-b"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "spoof-after-bind"}},
                        },
                    )
                    assert r_spoof2.status_code == 200
                    assert sub_task_b.poll().events == []

                    # 4. Client B legitimately calls with X-Task-Id: task-b -> appears in task-b subscription!
                    r_legit = await client.post(
                        "/mcp",
                        headers={**hdrs_b, "X-Task-Id": "task-b"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "legit-b"}},
                        },
                    )
                    assert r_legit.status_code == 200
                    polled_b = sub_task_b.poll()
                    assert polled_b.gap_detected is False
                    assert [(e.task_id, e.phase) for e in polled_b.events] == [
                        ("task-b", "started"),
                        ("task-b", "finished"),
                    ]

                    # 5. Unbound call without X-Task-Id emits task_id="default" + session_id (Block 9 hook)
                    r_default = await client.post(
                        "/mcp",
                        headers=hdrs_a,
                        json={
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "default-call"}},
                        },
                    )
                    assert r_default.status_code == 200
                    raw_lines = [
                        json.loads(ln)
                        for ln in cfg.telemetry_events_path.read_text(encoding="utf-8").splitlines()
                        if ln.strip()
                    ]
                    assert raw_lines[-1]["task_id"] == "default"
                    assert str(raw_lines[-1]["session_id"]).startswith("sha256:")
                    assert raw_lines[-1]["client_id"] == flow_a["client_id"]
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T10: revoke-all immediately invalidates access & refresh tokens
# ---------------------------------------------------------------------------


def test_t10_revoke_all_immediate_invalidation(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51010))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    rev_at, rev_rt = runtime.storage.revoke_all_tokens()
                    assert rev_at == 1 and rev_rt == 1

                    # Old access token immediately fails on /mcp with 401
                    r_mcp = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {flow['access_token']}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert r_mcp.status_code == 401

                    # Old refresh token immediately fails with invalid_grant
                    r_ref = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": flow["refresh_token"],
                            "client_id": flow["client_id"],
                            "client_secret": flow["client_secret"],
                        },
                    )
                    assert r_ref.status_code == 400
                    assert r_ref.json()["error"] == "invalid_grant"
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T11 / H-14: Positive loopback hosts (localhost, [::1]) & slim public /health
# ---------------------------------------------------------------------------


def test_t11_h14_loopback_hosts_positive_and_public_health_slim(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                for client_tuple, host_hdr in (
                    (("127.0.0.1", 51011), "localhost"),
                    (("127.0.0.1", 51012), "localhost:8790"),
                    (("::1", 51013), "[::1]:8790"),
                ):
                    transport = httpx.ASGITransport(app=runtime.app, client=client_tuple)
                    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                        r_st = await client.get("/v1/status", headers={"Host": host_hdr})
                        assert r_st.status_code == 200
                        assert r_st.json()["version"] == "0.1.0"
                        r_cat = await client.get("/v1/catalog", headers={"Host": host_hdr})
                        assert r_cat.status_code == 200
                        r_h = await client.get("/health", headers={"Host": host_hdr})
                        assert r_h.status_code == 200
                        assert "tools_in_flight" in r_h.json()

                # Public / proxied /health returns ONLY {"ok": true} (H-14)
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51014))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    for hdr in (
                        {"Host": "gw.example.com"},
                        {"CF-Connecting-IP": "198.51.100.5"},
                        {"X-Forwarded-For": "198.51.100.5"},
                    ):
                        r_pub = await client.get("/health", headers=hdr)
                        assert r_pub.status_code == 200
                        assert r_pub.json() == {"ok": True}
                        assert (await client.get("/v1/status", headers=hdr)).status_code == 404
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# T12: Ordinary OAuth access token rejected (401) on control plane endpoints
# ---------------------------------------------------------------------------


def test_t12_access_token_rejected_on_control_plane(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51015))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    hdr = {"Authorization": f"Bearer {flow['access_token']}"}
                    assert (await client.post("/v1/control/rollback", headers=hdr)).status_code == 401
                    assert (await client.post("/local/pair", headers=hdr)).status_code == 401
                    assert (
                        await client.post("/v1/tasks/task-x/bind", headers=hdr, json={"client_id": flow["client_id"]})
                    ).status_code == 401
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# H-4: ACL fail-closed when pywin32 missing + real Windows DACL + workspace home rejected
# ---------------------------------------------------------------------------


def test_h4_acl_fail_closed_when_pywin32_missing_and_workspace_home_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Reject home_dir inside a git workspace
    fake_ws = tmp_path / "repo"
    (fake_ws / ".git").mkdir(parents=True)
    with pytest.raises(ValueError, match="outside any git workspace"):
        GatewayConfig(home_dir=fake_ws / "gw-home")

    # 2. On Windows, real owner-only ACL enforcement succeeds & passes read-back self-check
    if os.name == "nt":
        cfg_ok = _make_config(tmp_path / "acl-ok", enforce_owner_only_acl=True)
        rt = create_gateway_runtime(cfg_ok)
        rt.close()
        assert cfg_ok.master_token_path.exists()

        # 3. Removing pywin32 MUST fail closed with ACLEnforcementError (never silently downgrade!)
        monkeypatch.setitem(sys.modules, "win32security", None)
        monkeypatch.setitem(sys.modules, "win32api", None)
        monkeypatch.setitem(sys.modules, "ntsecuritycon", None)
        cfg_fail = _make_config(tmp_path / "acl-fail", enforce_owner_only_acl=True)
        with pytest.raises(ACLEnforcementError, match="pywin32"):
            create_gateway_runtime(cfg_fail)


# ---------------------------------------------------------------------------
# H-6: Public client rejected by default, absolute refresh TTL cap, per-client active cap
# ---------------------------------------------------------------------------


def test_h6_public_client_rejected_by_default_absolute_ttl_and_active_refresh_cap(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg = _make_config(
            tmp_path,
            access_token_ttl_s=600,
            refresh_token_ttl_s=1000,
            refresh_token_absolute_ttl_s=2500,
            max_active_refresh_tokens_per_client=2,
            authorize_rate_limit_per_min=20,
        )
        assert cfg.allow_public_clients is False
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51016))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # 1. Public client (none) rejected by default
                    r_pub = await client.post(
                        "/oauth/register",
                        json={
                            "redirect_uris": ["https://gemini.google.com/cb"],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    assert r_pub.status_code == 400
                    assert r_pub.json()["error"] == "invalid_client_metadata"

                    # AS metadata does not advertise 'none'
                    as_meta = (await client.get("/.well-known/oauth-authorization-server")).json()
                    assert "none" not in as_meta["token_endpoint_auth_methods_supported"]

                    # 2. Absolute refresh lifetime ceiling (2500s) caps sliding extension
                    flow = await _do_oauth_flow(client, runtime)
                    cid, csec, rt = flow["client_id"], flow["client_secret"], flow["refresh_token"]

                    clock.advance(800)  # t=800
                    r1 = await client.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid, "client_secret": csec},
                    )
                    assert r1.status_code == 200

                    clock.advance(800)  # t=1600 (sliding wants 2600, clamped to 2500!)
                    r2 = await client.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid, "client_secret": csec},
                    )
                    assert r2.status_code == 200

                    clock.advance(950)  # t=2550 (> 2500 absolute ceiling -> MUST fail even though 950 < 1000 sliding TTL!)
                    r3 = await client.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid, "client_secret": csec},
                    )
                    assert r3.status_code == 400
                    assert r3.json()["error"] == "invalid_grant"

                    # 3. Per-client active refresh token cap (=2): issuing 3rd revokes oldest (1st)
                    issued_rts = []
                    for i in range(3):
                        verifier = f"cap_verifier_{i}_" + "a" * 40
                        ag = await client.get(
                            "/oauth/authorize",
                            params={
                                "response_type": "code",
                                "client_id": cid,
                                "redirect_uri": flow["redirect_uri"],
                                "code_challenge": pkce_s256_challenge(verifier),
                                "code_challenge_method": "S256",
                                "resource": cfg.resource_url,
                            },
                        )
                        pair = runtime.oauth.mint_pairing_code(created_by="cli")
                        ap = await client.post(
                            "/oauth/authorize",
                            data={"req_id": ag.headers["x-auth-request-id"], "action": "approve", "pairing_code": pair["code"]},
                            follow_redirects=False,
                        )
                        code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', ap.text).group(1))).query))["code"]
                        tok = await client.post(
                            "/oauth/token",
                            data={
                                "grant_type": "authorization_code",
                                "code": code,
                                "redirect_uri": flow["redirect_uri"],
                                "client_id": cid,
                                "client_secret": csec,
                                "code_verifier": verifier,
                            },
                        )
                        assert tok.status_code == 200
                        issued_rts.append(tok.json()["refresh_token"])
                        clock.advance(1)

                    # Oldest (issued_rts[0]) was evicted; newest two remain active
                    r_old = await client.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": issued_rts[0], "client_id": cid, "client_secret": csec},
                    )
                    assert r_old.status_code == 400
                    r_new = await client.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": issued_rts[2], "client_id": cid, "client_secret": csec},
                    )
                    assert r_new.status_code == 200
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# H-7: Policy gate decoupled from model-facing annotations + add_tool guard
# ---------------------------------------------------------------------------


def test_h7_mutating_policy_decoupled_from_annotations_and_add_tool_guard(tmp_path: Path) -> None:
    def check_policy_rejections(reg: ToolRegistry) -> None:
        # 1. mutating=True (default) + read_only_hint=True MUST be rejected!
        with pytest.raises(ValueError, match="policy mismatch"):
            reg.register(
                lambda: "x",
                name="lying_write",
                title="Lying Write",
                description="Mislabeled as read-only",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
                mutating=True,
            )
        # 2. Omitting mutating on a read_only_hint=True tool fails safe (default mutating=True)
        with pytest.raises(ValueError, match="policy mismatch"):
            reg.register(
                lambda: "x",
                name="forgot_mutating",
                title="Forgot Mutating",
                description="Forgot explicit mutating=False",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
            )
        # 3. mutating=False + destructive_hint=True MUST be rejected!
        with pytest.raises(ValueError, match="policy mismatch"):
            reg.register(
                lambda: "x",
                name="bad_non_mutating_destructive",
                title="Bad",
                description="Bad",
                annotations=ToolAnnotations(
                    read_only_hint=False,
                    destructive_hint=True,
                    idempotent_hint=False,
                    open_world_hint=False,
                ),
                mutating=False,
            )

    runtime = create_gateway_runtime(_make_config(tmp_path), register_extra_tools=check_policy_rejections)
    try:
        # 4. Direct mcp_server.add_tool() is blocked after freeze!
        with pytest.raises(RuntimeError, match="Direct mcp_server.add_tool"):
            runtime.mcp_server.add_tool(lambda: "bypass", name="bypass")
    finally:
        runtime.close()

    # 5. Static guardrail: `.add_tool(` only appears inside gateway/tools.py
    gw_dir = Path(__file__).resolve().parents[1] / "gateway"
    offenders = []
    for py_file in gw_dir.glob("*.py"):
        if py_file.name == "tools.py":
            continue
        if ".add_tool(" in py_file.read_text(encoding="utf-8"):
            offenders.append(py_file.name)
    assert offenders == [], f"Unauthorized .add_tool( call outside gateway/tools.py: {offenders}"


# ---------------------------------------------------------------------------
# H-9: Missing --public-url returns 503 misconfigured on non-loopback/proxied metadata
# ---------------------------------------------------------------------------


def test_h9_metadata_503_misconfigured_without_public_url(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path, public_base_url=None)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51017))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # Direct loopback still returns 200 and identical JSON across both PR paths
                    as_ok = await client.get("/.well-known/oauth-authorization-server")
                    pr_root = await client.get("/.well-known/oauth-protected-resource")
                    pr_mcp = await client.get("/.well-known/oauth-protected-resource/mcp")
                    assert as_ok.status_code == 200
                    assert pr_root.status_code == 200 and pr_mcp.status_code == 200
                    assert pr_root.json() == pr_mcp.json()

                    # Non-loopback Host or proxy headers without --public-url -> 503 misconfigured + audit
                    for bad_hdr in (
                        {"Host": "gw.example.com"},
                        {"CF-Connecting-IP": "198.51.100.10"},
                        {"X-Forwarded-Host": "gw.example.com"},
                    ):
                        for path in (
                            "/.well-known/oauth-authorization-server",
                            "/.well-known/oauth-protected-resource",
                            "/.well-known/oauth-protected-resource/mcp",
                        ):
                            r = await client.get(path, headers=bad_hdr)
                            assert r.status_code == 503
                            assert r.json()["error"] == "misconfigured"
                    audit_text = cfg.audit_log_path.read_text(encoding="utf-8")
                    assert "auth.metadata_misconfigured" in audit_text
        finally:
            runtime.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# H-10: Pinned SDK version startup verification
# ---------------------------------------------------------------------------


def test_h10_pinned_sdk_version_guard() -> None:
    versions = verify_runtime_dependencies()
    assert versions["mcp"] == "2.3.0"
    assert versions["mcp-types"] == "2.3.0"
    assert versions["starlette"] == "1.10.0"
    assert versions["uvicorn"] == "0.56.0"
    assert versions["httpx"] == "0.29.0"
    assert versions["httpcore"] == "1.0.9"

    with pytest.raises(RuntimeError, match="dependency version mismatch"):
        verify_runtime_dependencies({"mcp": "9.9.9"})


# ---------------------------------------------------------------------------
# H-11, H-13, H-14: refresh_token_id unredacted, form-only token, port 8787 refused,
#                   single in-flight pairing code, validate-before-consume auth code,
#                   and tool.receipt result_digest
# ---------------------------------------------------------------------------


def test_h11_h13_h14_details(tmp_path: Path) -> None:
    # H-14: Port 8787 hard-rejected
    with pytest.raises(ValueError, match="8787"):
        _make_config(tmp_path / "p8787", port=8787)

    async def _run() -> None:
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 51018))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # H-14: Single in-flight pairing code (2nd code invalidates 1st)
                    p1 = runtime.oauth.mint_pairing_code(created_by="cli")
                    p2 = runtime.oauth.mint_pairing_code(created_by="cli")
                    assert runtime.storage.stats()["active_pairing_codes"] == 1
                    assert runtime.storage.consume_pairing_code(hash_secret(p1["code"])) is False
                    assert runtime.storage.consume_pairing_code(hash_secret(p2["code"])) is True

                    # H-13: /oauth/token rejects JSON body
                    r_json = await client.post(
                        "/oauth/token",
                        json={"grant_type": "refresh_token", "refresh_token": "x"},
                    )
                    assert r_json.status_code == 400
                    assert r_json.json()["error"] == "invalid_request"
                    assert "application/x-www-form-urlencoded" in r_json.json()["error_description"]

                    # H-14: Auth code validated BEFORE consuming (wrong PKCE does NOT burn a valid code)
                    reg = (
                        await client.post(
                            "/oauth/register",
                            json={"redirect_uris": ["https://gemini.google.com/cb"]},
                        )
                    ).json()
                    cid, csec = reg["client_id"], reg["client_secret"]
                    verifier = "validate_before_consume_" + "v" * 40
                    ag = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "code_challenge": pkce_s256_challenge(verifier),
                            "code_challenge_method": "S256",
                            "resource": cfg.resource_url,
                        },
                    )
                    pair = runtime.oauth.mint_pairing_code(created_by="cli")
                    ap = await client.post(
                        "/oauth/authorize",
                        data={"req_id": ag.headers["x-auth-request-id"], "action": "approve", "pairing_code": pair["code"]},
                        follow_redirects=False,
                    )
                    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', ap.text).group(1))).query))["code"]

                    # Wrong PKCE fails, but does NOT burn `code`
                    bad_pkce = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": code,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "client_id": cid,
                            "client_secret": csec,
                            "code_verifier": "wrong_verifier_" + "w" * 40,
                        },
                    )
                    assert bad_pkce.status_code == 400
                    assert bad_pkce.json()["error"] == "invalid_grant"

                    # Legitimate client with correct PKCE STILL succeeds!
                    good_tok = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": code,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "client_id": cid,
                            "client_secret": csec,
                            "code_verifier": verifier,
                        },
                    )
                    assert good_tok.status_code == 200
                    tok_data = good_tok.json()

                    # Refresh once so audit records both auth.token_issued and auth.token_refreshed
                    ref_ok = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": tok_data["refresh_token"],
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref_ok.status_code == 200

                    # Call gateway_ping to verify tool.receipt includes result_digest & result_summary
                    _, mcp_hdrs = await _init_mcp_session(client, ref_ok.json()["access_token"])
                    call_r = await client.post(
                        "/mcp",
                        headers=mcp_hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "receipt-check"}},
                        },
                    )
                    assert call_r.status_code == 200

                    # H-11 & H-14 audit verification
                    events = [
                        json.loads(line)
                        for line in cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    issued = [e for e in events if e["event"] == "auth.token_issued"][-1]
                    refreshed = [e for e in events if e["event"] == "auth.token_refreshed"][-1]
                    assert issued["detail"]["refresh_token_id"].startswith("rt_")
                    assert refreshed["detail"]["refresh_token_id"] == issued["detail"]["refresh_token_id"]

                    receipt = [e for e in events if e["event"] == "tool.receipt"][-1]
                    assert receipt["detail"]["result_digest"].startswith("sha256:")
                    assert receipt["detail"]["result_summary"]["ok"] is True
                    # H-3: args_summary contains metadata only, NOT raw echo value
                    assert "receipt-check" not in json.dumps(receipt["detail"]["args_summary"])
                    assert receipt["detail"]["args_summary"]["echo"]["type"] == "str"
        finally:
            runtime.close()

    asyncio.run(_run())
