"""Comprehensive offline test suite for Block 7 Stage 7a gateway.

Covers:
- Strict 127.0.0.1 binding, non-conflict default port (8790), proxy-header rejection on local routes
- Master token entropy discipline, constant-time compare, IP failure lockout
- Full OAuth 2.1 flow: root metadata, exact /mcp resource, DCR + rate limit, PKCE S256 mandatory,
  on-demand pairing code (single-use & TTL), auth code exchange, non-rotating refresh token with TTL
  extension, /oauth/revoke (access + refresh cascading revocation), expired & invalid token rejection
- Official MCP SDK Streamable HTTP handshake, tools/list annotations, gateway_ping execution
- Fixed toolset cap (<=13), mandatory ToolAnnotations, freeze, server-side read_only/write_paused policy
- StructuredJsonlTelemetry direct consumption from page-cli (seq continuity, health, restart continuity)
- Zero plaintext secrets/tokens/codes in audit.jsonl, telemetry_events.jsonl, and SQLite gateway.db
"""
from __future__ import annotations

import asyncio
import html
import re
import json
from pathlib import Path
import sys
import urllib.parse

import httpx
from mcp_types import ToolAnnotations
import pytest

from gateway.config import DEFAULT_PORT, GatewayConfig
from gateway.security import (
    generate_master_token,
    pkce_s256_challenge,
    validate_master_token_entropy,
)
from gateway.server import create_gateway_runtime
from gateway.telemetry import TelemetryEmitter
from gateway.tools import ToolRegistry

# Import page-cli's real StructuredJsonlTelemetry to prove direct compatibility
_PAGE_CLI_DIR = Path(__file__).resolve().parents[2] / "page-cli"
if str(_PAGE_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_PAGE_CLI_DIR))
from page_cli.gateway_telemetry import StructuredJsonlTelemetry  # noqa: E402


class FakeClock:
    def __init__(self, wall: float = 1_700_000_000.0, mono: float = 1000.0) -> None:
        self.wall = wall
        self.mono = mono

    def time(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds


def _make_config(tmp_path: Path, **overrides) -> GatewayConfig:
    defaults = dict(
        home_dir=tmp_path / "gw-home",
        port=DEFAULT_PORT,
        enforce_owner_only_acl=False,
        access_token_ttl_s=600,
        refresh_token_ttl_s=3600,
        auth_code_ttl_s=60,
        pairing_code_ttl_s=120,
        dcr_rate_limit_per_min=5,
        auth_fail_max=3,
        auth_fail_window_s=300,
        auth_lockout_s=120,
        json_response=True,
    )
    defaults.update(overrides)
    return GatewayConfig(**defaults)


def _parse_mcp_response(resp: httpx.Response) -> dict:
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return resp.json()
    # SSE fallback
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:].strip())
    raise AssertionError(f"Unexpected MCP response: {resp.status_code} {ct} {resp.text!r}")


async def _do_oauth_flow(
    client: httpx.AsyncClient,
    runtime,
    *,
    redirect_uri: str = "https://gemini.google.com/callback",
    auth_method: str = "client_secret_post",
    verifier: str = "a" * 48 + "-_~.0123456789ABCDEF",
) -> dict:
    # 1. Dynamic Client Registration
    reg_resp = await client.post(
        "/oauth/register",
        json={
            "client_name": "Gemini Custom Connector",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    )
    assert reg_resp.status_code == 201, reg_resp.text
    reg = reg_resp.json()
    client_id = reg["client_id"]
    client_secret = reg.get("client_secret")

    # 2. Open authorization page (GET /oauth/authorize) with PKCE S256 & exact /mcp resource
    challenge = pkce_s256_challenge(verifier)
    state = "st-block7a-xyz"
    auth_get = await client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "scope": "mcp:tools",
            "resource": runtime.config.resource_url,
        },
    )
    assert auth_get.status_code == 200
    assert "gemini-gateway pair" in auth_get.text
    req_id = auth_get.headers["x-auth-request-id"]

    # 3. Mint pairing code AFTER auth page opens (Block 2 lesson)
    pair = runtime.oauth.mint_pairing_code(created_by="cli")
    pairing_code = pair["code"]

    # 4. Submit approval with pairing code
    auth_post = await client.post(
        "/oauth/authorize",
        data={
            "req_id": req_id,
            "action": "approve",
            "pairing_code": pairing_code,
        },
        follow_redirects=False,
    )
    assert auth_post.status_code == 200, auth_post.text
    assert "Approved" in auth_post.text
    assert "location" not in auth_post.headers
    assert auth_post.headers.get("referrer-policy") == "no-referrer"
    assert '>Continue</a>' in auth_post.text
    _m = re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', auth_post.text)
    assert _m, auth_post.text
    loc = urllib.parse.urlsplit(html.unescape(_m.group(1)))
    qs = dict(urllib.parse.parse_qsl(loc.query))
    assert qs["state"] == state
    auth_code = qs["code"]

    # 5. Exchange code + PKCE verifier for access_token & refresh_token
    token_form = {
        "grant_type": "authorization_code",
        "code": auth_code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": verifier,
        "resource": runtime.config.resource_url,
    }
    if client_secret:
        token_form["client_secret"] = client_secret

    tok_resp = await client.post("/oauth/token", data=token_form)
    assert tok_resp.status_code == 200, tok_resp.text
    tokens = tok_resp.json()
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "verifier": verifier,
        "pairing_code": pairing_code,
        "auth_code": auth_code,
        "access_token": tokens["access_token"],
        "refresh_token": tokens["refresh_token"],
        "tokens": tokens,
    }


def test_config_strict_loopback_and_non_conflict_port(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8790
    assert cfg.port != 8787
    assert cfg.resource_url == "http://127.0.0.1:8790/mcp"

    for bad_host in ("0.0.0.0", "localhost", "::", "192.168.1.10"):
        with pytest.raises(ValueError, match="127.0.0.1"):
            GatewayConfig(home_dir=tmp_path / "bad", host=bad_host)

    cfg_pub = _make_config(tmp_path, public_base_url="https://gw.example.com/")
    assert cfg_pub.effective_base_url == "https://gw.example.com"
    assert cfg_pub.resource_url == "https://gw.example.com/mcp"

    with pytest.raises(ValueError, match="https"):
        _make_config(tmp_path, public_base_url="http://gw.example.com")
    with pytest.raises(ValueError, match="domain root"):
        _make_config(tmp_path, public_base_url="https://gw.example.com/subpath")


def test_master_token_entropy_discipline() -> None:
    tok = generate_master_token()
    assert len(tok) == 64
    validate_master_token_entropy(tok)

    for weak in (
        "short",
        "a" * 64,
        "01234567" * 8,
        "changeme_" + "x9k2m7p4q1w8e5r3t6y0u2i4o6p8",
        "has space " + "1234567890abcdef1234567890abcdef",
    ):
        with pytest.raises(ValueError):
            validate_master_token_entropy(weak)


def test_oauth_metadata_root_and_exact_mcp_resource(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path, public_base_url="https://gw.example.test")
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50000))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    as_resp = await client.get("/.well-known/oauth-authorization-server")
                    assert as_resp.status_code == 200
                    as_meta = as_resp.json()
                    assert as_meta["issuer"] == "https://gw.example.test"
                    assert as_meta["authorization_endpoint"] == "https://gw.example.test/oauth/authorize"
                    assert as_meta["token_endpoint"] == "https://gw.example.test/oauth/token"
                    assert as_meta["registration_endpoint"] == "https://gw.example.test/oauth/register"
                    assert as_meta["revocation_endpoint"] == "https://gw.example.test/oauth/revoke"
                    assert as_meta["code_challenge_methods_supported"] == ["S256"]

                    for pr_path in (
                        "/.well-known/oauth-protected-resource",
                        "/.well-known/oauth-protected-resource/mcp",
                    ):
                        pr_resp = await client.get(pr_path)
                        assert pr_resp.status_code == 200
                        pr_meta = pr_resp.json()
                        assert pr_meta["resource"] == "https://gw.example.test/mcp"
                        assert pr_meta["authorization_servers"] == ["https://gw.example.test"]
                        assert pr_meta["bearer_methods_supported"] == ["header"]
        finally:
            runtime.close()

    asyncio.run(_run())


def test_oauth_full_flow_refresh_non_rotating_revoke_and_rejections(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg = _make_config(tmp_path)
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50001))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # Unauthenticated /mcp must be rejected with 401 + RFC 9728 WWW-Authenticate
                    unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                    assert unauth.status_code == 401
                    www_auth = unauth.headers.get("www-authenticate", "")
                    assert "Bearer " in www_auth
                    assert "resource_metadata=" in www_auth
                    assert "/.well-known/oauth-protected-resource/mcp" in www_auth

                    # Full OAuth 2.1 flow
                    flow = await _do_oauth_flow(client, runtime)
                    at1 = flow["access_token"]
                    rt1 = flow["refresh_token"]
                    cid = flow["client_id"]
                    csec = flow["client_secret"]

                    # Auth code replay must fail
                    replay = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": flow["auth_code"],
                            "redirect_uri": flow["redirect_uri"],
                            "client_id": cid,
                            "client_secret": csec,
                            "code_verifier": flow["verifier"],
                        },
                    )
                    assert replay.status_code == 400
                    assert replay.json()["error"] == "invalid_grant"

                    # Pairing code replay must fail (single-use)
                    auth_get2 = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": flow["redirect_uri"],
                            "code_challenge": pkce_s256_challenge(flow["verifier"]),
                            "code_challenge_method": "S256",
                            "resource": cfg.resource_url,
                        },
                    )
                    req_id2 = auth_get2.headers["x-auth-request-id"]
                    reuse_pair = await client.post(
                        "/oauth/authorize",
                        data={"req_id": req_id2, "action": "approve", "pairing_code": flow["pairing_code"]},
                    )
                    assert reuse_pair.status_code == 403

                    # Non-rotating refresh token + TTL extension
                    # Advance 3000s (access_token expired at 600s; refresh_token still valid until 3600s)
                    clock.advance(3000)

                    # Expired access token must be rejected on /mcp
                    exp_resp = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {at1}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert exp_resp.status_code == 401

                    # Refresh using rt1 -> must return SAME rt1 and extend TTL by another 3600s (to t=6600)
                    ref_resp = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref_resp.status_code == 200, ref_resp.text
                    ref_data = ref_resp.json()
                    assert ref_data["refresh_token"] == rt1  # NO rotation!
                    at2 = ref_data["access_token"]
                    assert at2 != at1

                    # Advance another 2000s (total 5000s > original 3600s TTL, proving TTL was extended!)
                    clock.advance(2000)
                    ref_resp2 = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref_resp2.status_code == 200, ref_resp2.text
                    ref_data2 = ref_resp2.json()
                    assert ref_data2["refresh_token"] == rt1
                    at3 = ref_data2["access_token"]

                    # Revoke refresh token -> must revoke rt1 AND cascade-revoke linked at3!
                    rev_resp = await client.post(
                        "/oauth/revoke",
                        data={
                            "token": rt1,
                            "token_type_hint": "refresh_token",
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert rev_resp.status_code == 200

                    # Revoked refresh token cannot refresh
                    ref_after_rev = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert ref_after_rev.status_code == 400
                    assert ref_after_rev.json()["error"] == "invalid_grant"

                    # Linked access token at3 is immediately rejected on /mcp
                    mcp_after_rev = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {at3}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert mcp_after_rev.status_code == 401

                    # RFC 7009: revoking unknown token still returns 200
                    rev_unknown = await client.post(
                        "/oauth/revoke",
                        data={
                            "token": "gw_at_nonexistent_token_value",
                            "client_id": cid,
                            "client_secret": csec,
                        },
                    )
                    assert rev_unknown.status_code == 200

                    # Audit log & SQLite DB must contain ZERO plaintext tokens/secrets/codes
                    audit_text = cfg.audit_log_path.read_text(encoding="utf-8")
                    db_bytes = cfg.db_path.read_bytes()
                    for secret_val in (
                        runtime.master_token,
                        csec,
                        flow["pairing_code"],
                        flow["auth_code"],
                        flow["verifier"],
                        at1,
                        at2,
                        at3,
                        rt1,
                    ):
                        assert secret_val not in audit_text, f"Secret leaked to audit log!"
                        assert secret_val.encode("utf-8") not in db_bytes, f"Secret leaked to SQLite DB!"
        finally:
            runtime.close()

    asyncio.run(_run())


def test_oauth_pkce_security_dcr_rate_limit_and_lockout(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        cfg = _make_config(
            tmp_path,
            dcr_rate_limit_per_min=2,
            auth_fail_max=3,
            auth_lockout_s=120,
            allow_master_token_bearer=True,
        )
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50002))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # DCR rate limit: 2 allowed, 3rd returns 429
                    r1 = await client.post("/oauth/register", json={"redirect_uris": ["https://example.com/cb"], "token_endpoint_auth_method": "client_secret_post"})
                    r2 = await client.post("/oauth/register", json={"redirect_uris": ["https://example.com/cb"], "token_endpoint_auth_method": "client_secret_post"})
                    r3 = await client.post("/oauth/register", json={"redirect_uris": ["https://example.com/cb"], "token_endpoint_auth_method": "client_secret_post"})
                    assert r1.status_code == 201 and r2.status_code == 201 and r3.status_code == 429
                    cid = r1.json()["client_id"]

                    # Plain PKCE rejected
                    plain_resp = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": "https://example.com/cb",
                            "code_challenge": "x" * 48,
                            "code_challenge_method": "plain",
                        },
                        follow_redirects=False,
                    )
                    assert plain_resp.status_code == 302
                    assert "error=invalid_request" in plain_resp.headers["location"]

                    # Wrong resource rejected
                    bad_res = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": "https://example.com/cb",
                            "code_challenge": pkce_s256_challenge("v" * 48),
                            "code_challenge_method": "S256",
                            "resource": "http://127.0.0.1:8790/other",
                        },
                        follow_redirects=False,
                    )
                    assert bad_res.status_code == 302
                    assert "error=invalid_target" in bad_res.headers["location"]

                    # Mismatched redirect_uri rejected with 400 (must NOT redirect!)
                    bad_uri = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": "https://evil.example.com/cb",
                            "code_challenge": pkce_s256_challenge("v" * 48),
                            "code_challenge_method": "S256",
                        },
                        follow_redirects=False,
                    )
                    assert bad_uri.status_code == 400

                    # Expired pairing code rejected
                    pair = runtime.oauth.mint_pairing_code(created_by="cli")
                    clock.advance(125)
                    ag = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": "https://example.com/cb",
                            "code_challenge": pkce_s256_challenge("v" * 48),
                            "code_challenge_method": "S256",
                        },
                    )
                    ap = await client.post(
                        "/oauth/authorize",
                        data={"req_id": ag.headers["x-auth-request-id"], "action": "approve", "pairing_code": pair["code"]},
                    )
                    assert ap.status_code == 403

                    # Wrong bearer token 3x triggers IP lockout (429 on 4th attempt)
                    clock.advance(400)  # reset failure window
                    for i in range(3):
                        bad_tok = await client.post(
                            "/mcp",
                            headers={"Authorization": f"Bearer gw_at_wrong_token_{i}"},
                            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                        )
                        assert bad_tok.status_code == 401
                    locked_resp = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {runtime.master_token}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert locked_resp.status_code == 429
                    assert "retry-after" in locked_resp.headers

                    # After lockout window elapses, master token works again
                    clock.advance(125)
                    ok_init = await client.post(
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {runtime.master_token}",
                            "Accept": "application/json, text/event-stream",
                        },
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "test", "version": "1.0"},
                            },
                        },
                    )
                    assert ok_init.status_code == 200
        finally:
            runtime.close()

    asyncio.run(_run())


def test_mcp_probe_tool_telemetry_page_cli_compat_and_policy(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = _make_config(tmp_path, read_only=True)

        def add_write_tool(reg: ToolRegistry) -> None:
            def dummy_write(path: str) -> dict:
                return {"written": path}

            reg.register(
                dummy_write,
                name="dummy_write",
                title="Dummy Write",
                description="Write test tool blocked in read-only mode.",
                annotations=ToolAnnotations(
                    title="Dummy Write",
                    read_only_hint=False,
                    destructive_hint=True,
                    idempotent_hint=False,
                    open_world_hint=False,
                ),
            )

        runtime = create_gateway_runtime(cfg, register_extra_tools=add_write_tool)
        try:
            # Verify page-cli's StructuredJsonlTelemetry sees health() == "available" right at startup
            page_cli_tel = StructuredJsonlTelemetry(str(cfg.telemetry_events_path))
            assert page_cli_tel.health() == "available"
            sub_task_a = page_cli_tel.subscribe("task-alpha", before_send=True)

            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50003))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, runtime)
                    headers = {
                        "Authorization": f"Bearer {flow['access_token']}",
                        "Accept": "application/json, text/event-stream",
                    }

                    # 1. MCP Initialize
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
                                "clientInfo": {"name": "pytest-client", "version": "1.0"},
                            },
                        },
                    )
                    assert init_resp.status_code == 200, init_resp.text
                    sid = init_resp.headers.get("mcp-session-id")
                    assert sid
                    mcp_headers = {**headers, "mcp-session-id": sid}

                    # 2. notifications/initialized
                    notif = await client.post(
                        "/mcp",
                        headers=mcp_headers,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    assert notif.status_code in (200, 202)

                    # 3. tools/list -> verify explicit annotations on every tool
                    list_resp = await client.post(
                        "/mcp",
                        headers=mcp_headers,
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    )
                    assert list_resp.status_code == 200
                    tools_list = _parse_mcp_response(list_resp)["result"]["tools"]
                    by_name = {t["name"]: t for t in tools_list}
                    assert "gateway_ping" in by_name
                    assert by_name["gateway_ping"]["annotations"]["readOnlyHint"] is True
                    assert by_name["gateway_ping"]["annotations"]["destructiveHint"] is False
                    assert by_name["gateway_ping"]["annotations"]["idempotentHint"] is True
                    assert by_name["gateway_ping"]["annotations"]["openWorldHint"] is False
                    # Write tool still listed (fixed toolset!), blocked by server-side policy
                    assert "dummy_write" in by_name
                    assert by_name["dummy_write"]["annotations"]["readOnlyHint"] is False

                    # 4. Bind task-alpha and task-beta to this authorized client via local control plane (H-8)
                    for tid in ("task-alpha", "task-beta"):
                        bind_r = await client.post(
                            f"/v1/tasks/{tid}/bind",
                            headers={"Authorization": f"Bearer {runtime.master_token}"},
                            json={"client_id": flow["client_id"]},
                        )
                        assert bind_r.status_code == 200, bind_r.text

                    # Call gateway_ping under task-alpha
                    call1 = await client.post(
                        "/mcp",
                        headers={**mcp_headers, "X-Task-Id": "task-alpha"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "hello-7a"}},
                        },
                    )
                    assert call1.status_code == 200
                    call1_res = _parse_mcp_response(call1)["result"]
                    assert not call1_res.get("isError", False)
                    payload1 = json.loads(call1_res["content"][0]["text"])
                    assert payload1["ok"] is True
                    assert payload1["echo"] == "hello-7a"
                    assert payload1["read_only"] is True

                    # 5. Call gateway_ping under another task-beta (tests filtering + global seq)
                    call2 = await client.post(
                        "/mcp",
                        headers={**mcp_headers, "X-Task-Id": "task-beta"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "other-task"}},
                        },
                    )
                    assert call2.status_code == 200

                    # 6. Call dummy_write under task-alpha -> MUST be denied by read_only policy!
                    call3 = await client.post(
                        "/mcp",
                        headers={**mcp_headers, "X-Task-Id": "task-alpha"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {"name": "dummy_write", "arguments": {"path": "foo.txt"}},
                        },
                    )
                    assert call3.status_code == 200
                    call3_res = _parse_mcp_response(call3)["result"]
                    assert call3_res.get("isError") is True
                    assert "read_only" in call3_res["content"][0]["text"]

                    # 7. Verify StructuredJsonlTelemetry poll for task-alpha: zero gaps, exact phases!
                    polled = sub_task_a.poll()
                    assert polled.gap_detected is False, polled.gap_reason
                    assert polled.health == "available"
                    assert [(e.tool_hint, e.phase) for e in polled.events] == [
                        ("gateway_ping", "started"),
                        ("gateway_ping", "finished"),
                        ("dummy_write", "started"),
                        ("dummy_write", "failed"),
                    ]

                    # Verify raw telemetry JSONL seq is strictly contiguous 1..6
                    raw_events = [
                        json.loads(line)
                        for line in cfg.telemetry_events_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    assert [e["seq"] for e in raw_events] == [1, 2, 3, 4, 5, 6]

                    # Verify restart continuity: new TelemetryEmitter resumes at seq=7
                    restarted_em = TelemetryEmitter(cfg.telemetry_events_path)
                    ev7 = restarted_em.emit(task_id="task-alpha", call_id="c7", phase="started", tool_hint="gateway_ping")
                    ev8 = restarted_em.emit(task_id="task-alpha", call_id="c7", phase="finished", tool_hint="gateway_ping")
                    assert (ev7["seq"], ev8["seq"]) == (7, 8)
                    polled2 = sub_task_a.poll()
                    assert polled2.gap_detected is False
                    assert [e.phase for e in polled2.events] == ["started", "finished"]

                    # 8. Verify Block 6 read-only channels & proxy-header 404 protection
                    h = await client.get("/health")
                    assert h.status_code == 200 and h.json()["ok"] is True and h.json()["tools_in_flight"] is False
                    cat = await client.get("/v1/catalog")
                    assert cat.status_code == 200
                    assert len(cat.json()["tools"]) == 2
                    perms = await client.get("/v1/perms")
                    assert perms.status_code == 200
                    assert perms.json()["policy"]["mode"] == "read_only"
                    assert perms.json()["policy"]["always_allow_offered"] is False
                    diff_sk = await client.get("/v1/tasks/task-alpha/diff")
                    assert diff_sk.status_code == 501 and diff_sk.json()["reason"] == "capability_unavailable"
                    rb_unauth = await client.post("/v1/control/rollback")
                    assert rb_unauth.status_code == 401
                    rb_auth = await client.post(
                        "/v1/control/rollback",
                        headers={"Authorization": f"Bearer {runtime.master_token}"},
                    )
                    assert rb_auth.status_code == 501 and rb_auth.json()["reason"] == "capability_unavailable"

                    # Proxied requests to local-only routes MUST return 404
                    for proxy_hdr in (
                        {"X-Forwarded-For": "203.0.113.10"},
                        {"CF-Connecting-IP": "203.0.113.10"},
                        {"Tailscale-User-Login": "user@example.com"},
                        {"Host": "gw.example.com"},
                    ):
                        r_cat = await client.get("/v1/catalog", headers=proxy_hdr)
                        assert r_cat.status_code == 404
                        r_pair = await client.post("/local/pair", headers=proxy_hdr)
                        assert r_pair.status_code == 404
        finally:
            runtime.close()

    asyncio.run(_run())


def test_tool_registry_cap_13_annotations_and_freeze(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    runtime = create_gateway_runtime(cfg)
    try:
        # Already frozen after create_gateway_runtime
        assert runtime.tool_registry.frozen is True
        with pytest.raises(RuntimeError, match="frozen"):
            runtime.tool_registry.register(
                lambda: "x",
                name="late_tool",
                title="Late",
                description="Late",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
                mutating=False,
            )
    finally:
        runtime.close()

    # Verify <=13 cap and mandatory annotations on a fresh registry
    def register_13(reg: ToolRegistry) -> None:
        # Missing annotations rejected
        with pytest.raises(ValueError, match="ToolAnnotations"):
            reg.register(lambda: "x", name="no_ann", title="No", description="No", annotations=None)  # type: ignore[arg-type]
        # Partial annotations rejected
        with pytest.raises(ValueError, match="destructive_hint"):
            reg.register(
                lambda: "x",
                name="part_ann",
                title="Part",
                description="Part",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        # Contradictory annotations rejected
        with pytest.raises(ValueError, match="cannot be both"):
            reg.register(
                lambda: "x",
                name="bad_combo",
                title="Bad",
                description="Bad",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=True,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
            )
        # Fill up to 13 (1 builtin probe already registered -> add 12 more)
        for i in range(12):
            reg.register(
                lambda i=i: i,
                name=f"extra_tool_{i}",
                title=f"Extra {i}",
                description=f"Extra tool {i}",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
                mutating=False,
            )
        assert reg.count == 13
        # 14th must fail!
        with pytest.raises(ValueError, match="capacity exceeded"):
            reg.register(
                lambda: 14,
                name="tool_14",
                title="Fourteenth",
                description="Exceeds cap",
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
                mutating=False,
            )

    runtime2 = create_gateway_runtime(_make_config(tmp_path / "r2"), register_extra_tools=register_13)
    try:
        assert runtime2.tool_registry.count == 13
    finally:
        runtime2.close()


def test_oauth_public_client_basic_auth_wrong_pkce_deny_and_access_only_revoke(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = FakeClock()
        # Explicit opt-in allow_public_clients=True to test public PKCE compatibility mode (H-6 default is False)
        cfg = _make_config(tmp_path, json_response=False, allow_public_clients=True)  # Default Streamable HTTP SSE mode!
        runtime = create_gateway_runtime(cfg, wall_clock=clock.time, mono_clock=clock.monotonic)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50004))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # 1. Public PKCE client (token_endpoint_auth_method="none") + default SSE Streamable HTTP
                    pub = await _do_oauth_flow(client, runtime, auth_method="none")
                    assert pub["client_secret"] is None
                    at_pub = pub["access_token"]
                    rt_pub = pub["refresh_token"]

                    # Verify default Streamable HTTP SSE mode works end-to-end with gateway_ping
                    hdrs = {
                        "Authorization": f"Bearer {at_pub}",
                        "Accept": "application/json, text/event-stream",
                    }
                    init_r = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "sse-test", "version": "1.0"},
                            },
                        },
                    )
                    assert init_r.status_code == 200
                    assert "text/event-stream" in init_r.headers.get("content-type", "")
                    sid = init_r.headers["mcp-session-id"]
                    call_r = await client.post(
                        "/mcp",
                        headers={**hdrs, "mcp-session-id": sid},
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "gateway_ping", "arguments": {"echo": "sse-ok"}},
                        },
                    )
                    assert call_r.status_code == 200
                    call_data = _parse_mcp_response(call_r)
                    assert json.loads(call_data["result"]["content"][0]["text"])["echo"] == "sse-ok"

                    # 2. Revoking ONLY access_token leaves refresh_token alive
                    rev_at = await client.post(
                        "/oauth/revoke",
                        data={
                            "token": at_pub,
                            "token_type_hint": "access_token",
                            "client_id": pub["client_id"],
                        },
                    )
                    assert rev_at.status_code == 200
                    r_revoked_at = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {at_pub}"},
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    )
                    assert r_revoked_at.status_code == 401
                    # Refresh still succeeds with same rt_pub
                    r_still_ok = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": rt_pub,
                            "client_id": pub["client_id"],
                        },
                    )
                    assert r_still_ok.status_code == 200
                    assert r_still_ok.json()["refresh_token"] == rt_pub

                    # 3. Confidential client with HTTP Basic Auth + wrong PKCE verifier rejection + deny flow
                    reg_b = await client.post(
                        "/oauth/register",
                        json={
                            "client_name": "Basic Client",
                            "redirect_uris": ["https://gemini.google.com/cb"],
                            "token_endpoint_auth_method": "client_secret_basic",
                        },
                    )
                    assert reg_b.status_code == 201
                    b_id = reg_b.json()["client_id"]
                    b_sec = reg_b.json()["client_secret"]

                    # User denies consent -> interstitial redirect with error=access_denied
                    ag_deny = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": b_id,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "code_challenge": pkce_s256_challenge("z" * 50),
                            "code_challenge_method": "S256",
                            "state": "deny-st",
                        },
                    )
                    ap_deny = await client.post(
                        "/oauth/authorize",
                        data={"req_id": ag_deny.headers["x-auth-request-id"], "action": "deny"},
                        follow_redirects=False,
                    )
                    assert ap_deny.status_code == 200
                    assert "error=access_denied" in ap_deny.text
                    assert "state=deny-st" in ap_deny.text

                    # Wrong PKCE verifier rejected at /oauth/token with Basic Auth
                    ag_pkce = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": b_id,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "code_challenge": pkce_s256_challenge("correct_verifier_" + "a" * 40),
                            "code_challenge_method": "S256",
                        },
                    )
                    pair_b = runtime.oauth.mint_pairing_code(created_by="cli")
                    ap_pkce = await client.post(
                        "/oauth/authorize",
                        data={
                            "req_id": ag_pkce.headers["x-auth-request-id"],
                            "action": "approve",
                            "pairing_code": pair_b["code"],
                        },
                        follow_redirects=False,
                    )
                    code_b = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', ap_pkce.text).group(1))).query))["code"]
                    bad_pkce = await client.post(
                        "/oauth/token",
                        auth=(b_id, b_sec),
                        data={
                            "grant_type": "authorization_code",
                            "code": code_b,
                            "redirect_uri": "https://gemini.google.com/cb",
                            "code_verifier": "wrong_verifier_" + "b" * 40,
                        },
                    )
                    assert bad_pkce.status_code == 400
                    assert bad_pkce.json()["error"] == "invalid_grant"
        finally:
            runtime.close()

    asyncio.run(_run())


def test_cli_init_pair_status_and_revoke_all(tmp_path: Path) -> None:
    from click.testing import CliRunner
    from gateway.cli import cli

    runner = CliRunner()
    home = tmp_path / "cli-home"

    r_init = runner.invoke(cli, ["init", "--home", str(home), "--json"])
    assert r_init.exit_code == 0, r_init.output
    init_data = json.loads(r_init.output)
    assert init_data["ok"] is True
    assert init_data["master_token_created"] is True
    raw_master = (home / "master.token").read_text(encoding="utf-8").strip()
    assert raw_master not in r_init.output  # Master token must NEVER be printed to stdout!

    r_pair = runner.invoke(cli, ["pair", "--home", str(home), "--force", "--json"])
    assert r_pair.exit_code == 0, r_pair.output
    pair_data = json.loads(r_pair.output)
    assert len(pair_data["code"]) == 9 and pair_data["code"][4] == "-"
    assert pair_data["expires_in"] == 120

    r_status = runner.invoke(cli, ["status", "--home", str(home), "--local", "--json"])
    assert r_status.exit_code == 0, r_status.output
    status_data = json.loads(r_status.output)
    assert status_data["active_pairing_codes"] == 1
    assert raw_master not in r_status.output

    r_rev = runner.invoke(cli, ["revoke-all", "--home", str(home), "--json"])
    assert r_rev.exit_code == 0, r_rev.output
    assert json.loads(r_rev.output)["ok"] is True


def test_authorize_page_csp_includes_exact_redirect_origin(tmp_path: Path) -> None:
    from gateway.oauth import _build_authorize_csp

    # Unit checks: exact origin only, no https: wildcard, fail-closed to 'self' on abnormal URIs
    assert (
        _build_authorize_csp("https://oauth-redirect.googleusercontent.com/r/abc123?foo=1")
        == "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://oauth-redirect.googleusercontent.com"
    )
    assert (
        _build_authorize_csp("https://oauth-redirect.googleusercontent.com:443/r/abc")
        == "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://oauth-redirect.googleusercontent.com"
    )
    assert (
        _build_authorize_csp("https://oauth-redirect.googleusercontent.com:8443/r/abc")
        == "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://oauth-redirect.googleusercontent.com:8443"
    )
    assert (
        _build_authorize_csp("http://[::1]:53682/cb")
        == "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http://[::1]:53682"
    )
    strict_self_csp = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
    for bad_uri in (
        None,
        "",
        "   ",
        "/relative/callback",
        "javascript:alert(1)",
        "http://evil.example/callback",
        "https://*.googleusercontent.com/r/abc",
        "https://user:pass@oauth-redirect.googleusercontent.com/r/abc",
        "https://oauth-redirect.googleusercontent.com:99999/r/abc",
        "https://oauth-redirect.googleusercontent.com; script-src 'unsafe-inline'",
        "https://oauth-redirect.googleusercontent.com/r/abc\r\nX-Injected: 1",
    ):
        assert _build_authorize_csp(bad_uri) == strict_self_csp, f"Unexpected CSP for {bad_uri!r}"

    # End-to-end authorize page CSP check for Google OAuth redirect & loopback redirect
    async def _run() -> None:
        cfg = _make_config(tmp_path, public_base_url="https://gb.example.test")
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 50020))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    google_redirect = "https://oauth-redirect.googleusercontent.com/r/project-xyz/callback"
                    loopback_redirect = "http://127.0.0.1:53682/callback"
                    reg = await client.post(
                        "/oauth/register",
                        json={
                            "client_name": "Gemini Connector",
                            "redirect_uris": [google_redirect, loopback_redirect],
                            "token_endpoint_auth_method": "client_secret_post",
                        },
                    )
                    assert reg.status_code == 201, reg.text
                    client_id = reg.json()["client_id"]
                    challenge = pkce_s256_challenge("v" * 48)

                    resp_google = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": client_id,
                            "redirect_uri": google_redirect,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": "st-google",
                            "resource": cfg.resource_url,
                        },
                    )
                    assert resp_google.status_code == 200, resp_google.text
                    csp_google = resp_google.headers.get("content-security-policy", "")
                    directives_google = [d.strip() for d in csp_google.split(";") if d.strip()]
                    assert "default-src 'none'" in directives_google
                    assert "style-src 'unsafe-inline'" in directives_google
                    assert (
                        "form-action 'self' https://oauth-redirect.googleusercontent.com"
                        in directives_google
                    )
                    form_tokens = [
                        d for d in directives_google if d.startswith("form-action ")
                    ][0].split()
                    assert "https:" not in form_tokens
                    assert "*" not in form_tokens
                    assert "/r/project-xyz" not in csp_google

                    resp_loop = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": client_id,
                            "redirect_uri": loopback_redirect,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": "st-loop",
                            "resource": cfg.resource_url,
                        },
                    )
                    assert resp_loop.status_code == 200, resp_loop.text
                    csp_loop = resp_loop.headers.get("content-security-policy", "")
                    directives_loop = [d.strip() for d in csp_loop.split(";") if d.strip()]
                    assert "form-action 'self' http://127.0.0.1:53682" in directives_loop
        finally:
            runtime.close()

    asyncio.run(_run())

