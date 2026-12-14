"""Tests for B7 master token public-surface hardening and S6 configurable forbidden profile markers."""
from __future__ import annotations

import asyncio
from pathlib import Path

from click.testing import CliRunner
import httpx
import pytest

from gateway.audit import AuditLogger
from gateway.cli import cli as gateway_cli
from gateway.config import GatewayConfig
from gateway.path_jail import is_sensitive_relpath
from gateway.security import pkce_s256_challenge
from gateway.server import create_gateway_runtime
from gateway.tool_browser import BrowserDomainPolicy, BrowserToolService
from mcp.server.mcpserver.exceptions import ToolError

from test_gateway_7b_tools import FakeChromeBackend


def test_b7_master_token_bearer_default_off_and_explicit_escape_hatch(tmp_path: Path) -> None:
    cfg_default = GatewayConfig(home_dir=tmp_path / "h_def")
    assert cfg_default.allow_master_token_bearer is False

    cfg_env_def = GatewayConfig.from_env(home_dir=tmp_path / "h_env_def", env={})
    assert cfg_env_def.allow_master_token_bearer is False

    cfg_env_on = GatewayConfig.from_env(
        home_dir=tmp_path / "h_env_on",
        env={"GATEWAY_ALLOW_MASTER_TOKEN_BEARER": "1"},
    )
    assert cfg_env_on.allow_master_token_bearer is True

    runner = CliRunner()
    help_res = runner.invoke(gateway_cli, ["serve", "--help"])
    assert help_res.exit_code == 0
    assert "--allow-master-bearer" in help_res.output
    assert "--browser-forbidden-profile-marker" in help_res.output


def test_b7_default_rejects_master_bearer_on_mcp_but_preserves_loopback_control_plane(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = GatewayConfig(
            home_dir=tmp_path / "h_b7_def",
            public_base_url="https://gw.example.com",
            enforce_owner_only_acl=False,
        )
        assert cfg.allow_master_token_bearer is False
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 53100))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # 1. Default OFF: master token Bearer rejected on /mcp (direct loopback AND proxied)
                    for hdrs in (
                        {"Authorization": f"Bearer {runtime.master_token}"},
                        {
                            "Authorization": f"Bearer {runtime.master_token}",
                            "Host": "gw.example.com",
                            "X-Forwarded-For": "198.51.100.10",
                        },
                    ):
                        r = await client.post(
                            "/mcp",
                            headers=hdrs,
                            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                        )
                        assert r.status_code == 401

                    # 2. Direct loopback control plane routes STILL work with master token
                    pair_r = await client.post(
                        "/local/pair",
                        headers={"Authorization": f"Bearer {runtime.master_token}"},
                    )
                    assert pair_r.status_code == 201
                    assert "code" in pair_r.json()

                    es_r = await client.post(
                        "/v1/control/emergency-stop",
                        headers={"Authorization": f"Bearer {runtime.master_token}"},
                    )
                    assert es_r.status_code == 200 and es_r.json()["write_paused"] is True
        finally:
            runtime.close()

    asyncio.run(_run())


def test_b7_explicit_allow_master_bearer_allows_mcp_and_authorize_form_restricts_master_to_direct_loopback(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        cfg = GatewayConfig(
            home_dir=tmp_path / "h_b7_authz",
            public_base_url="https://gw.example.com",
            allow_master_token_bearer=True,
            enforce_owner_only_acl=False,
        )
        runtime = create_gateway_runtime(cfg)
        try:
            async with runtime.app.router.lifespan_context(runtime.app):
                transport = httpx.ASGITransport(app=runtime.app, client=("127.0.0.1", 53101))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    # 1. Explicit allow_master_token_bearer=True permits /mcp Bearer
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

                    # Register OAuth client
                    reg = await client.post(
                        "/oauth/register",
                        json={
                            "client_name": "Public Test Client",
                            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/demo/cb"],
                            "token_endpoint_auth_method": "client_secret_post",
                        },
                    )
                    assert reg.status_code == 201
                    cid = reg.json()["client_id"]
                    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/demo/cb"
                    challenge = pkce_s256_challenge("v" * 48)

                    async def _open_authz(headers: dict[str, str] | None = None) -> str:
                        ag = await client.get(
                            "/oauth/authorize",
                            headers=headers,
                            params={
                                "response_type": "code",
                                "client_id": cid,
                                "redirect_uri": redirect_uri,
                                "code_challenge": challenge,
                                "code_challenge_method": "S256",
                                "resource": cfg.resource_url,
                            },
                        )
                        assert ag.status_code == 200, ag.text
                        return ag.headers["x-auth-request-id"]

                    # 2. Proxied / non-direct-loopback /oauth/authorize POST with master_token MUST be rejected (403)
                    for proxy_hdrs in (
                        {"X-Forwarded-For": "198.51.100.22"},
                        {"CF-Connecting-IP": "198.51.100.22"},
                        {"Tailscale-User-Login": "user@example.com"},
                        {"Host": "gw.example.com"},
                    ):
                        req_id = await _open_authz(proxy_hdrs)
                        r_proxied_master = await client.post(
                            "/oauth/authorize",
                            headers=proxy_hdrs,
                            data={
                                "req_id": req_id,
                                "action": "approve",
                                "master_token": runtime.master_token,
                            },
                        )
                        assert r_proxied_master.status_code == 403, f"Expected 403 for {proxy_hdrs}"

                    # 3. Direct loopback /oauth/authorize POST with master_token STILL succeeds
                    req_id_local = await _open_authz()
                    r_local_master = await client.post(
                        "/oauth/authorize",
                        data={
                            "req_id": req_id_local,
                            "action": "approve",
                            "master_token": runtime.master_token,
                        },
                    )
                    assert r_local_master.status_code == 200
                    assert "code=" in r_local_master.text

                    # 4. Proxied /oauth/authorize POST with valid one-time pairing_code STILL succeeds
                    pair = runtime.oauth.mint_pairing_code(created_by="cli")
                    req_id_pair = await _open_authz({"Host": "gw.example.com", "X-Forwarded-For": "198.51.100.99"})
                    r_proxied_pair = await client.post(
                        "/oauth/authorize",
                        headers={"Host": "gw.example.com", "X-Forwarded-For": "198.51.100.99"},
                        data={
                            "req_id": req_id_pair,
                            "action": "approve",
                            "pairing_code": pair["code"],
                        },
                    )
                    assert r_proxied_pair.status_code == 200
                    assert "code=" in r_proxied_pair.text
        finally:
            runtime.close()

    asyncio.run(_run())


def test_s6_configurable_forbidden_profile_markers_no_hardcoded_digits(tmp_path: Path) -> None:
    # Default config does NOT reject arbitrary user directory names containing unrelated digits
    cfg_num = GatewayConfig(
        home_dir=tmp_path / "h_num",
        browser_expected_profile="C:/Users/example/project-1234-profile",
        enforce_owner_only_acl=False,
    )
    assert cfg_num.browser_expected_profile == "C:/Users/example/project-1234-profile"
    assert is_sensitive_relpath("chrome-1234-notes/readme.txt") is False
    assert is_sensitive_relpath("chrome-personal-profile/cookies", forbidden_profile_markers=("personal",)) is True
    assert is_sensitive_relpath("Google/Chrome/User Data/Default/Cookies") is True

    # Configured forbidden marker blocks both GatewayConfig and BrowserToolService
    cfg_forb = GatewayConfig.from_env(
        home_dir=tmp_path / "h_forb",
        env={"GATEWAY_BROWSER_FORBIDDEN_PROFILE_MARKERS": "personal-main, corp-sso"},
    )
    assert cfg_forb.browser_forbidden_profile_markers == ("personal-main", "corp-sso")

    audit = AuditLogger(tmp_path / "b_audit.jsonl")
    fake = FakeChromeBackend(profile="C:/Users/example/corp-sso-profile")
    svc = BrowserToolService(
        domain_policy=BrowserDomainPolicy(("app.example.com",)),
        backend=fake,
        audit=audit,
        forbidden_profile_markers=cfg_forb.browser_forbidden_profile_markers,
    )
    with pytest.raises(ToolError, match="corp-sso"):
        svc.browser_read(action="status")
