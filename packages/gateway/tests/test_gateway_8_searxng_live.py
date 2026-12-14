"""Opt-in live tailnet SearXNG probe (Block 8 §3.6 SR1..SR10).

Skipped by default in offline `pytest`. Enable explicitly with:
  GATEWAY_REAL_SEARXNG=1 GATEWAY_REAL_SEARXNG_URL=http://100.64.0.10:8888 pytest tests/test_gateway_8_searxng_live.py -v
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

from click.testing import CliRunner
import httpx
import pytest

from gateway.cli import cli as gateway_cli
from gateway.server import create_gateway_runtime

from test_gateway_7a import _do_oauth_flow
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import _make_7b_config, _mcp_call

pytestmark = pytest.mark.skipif(
    os.getenv("GATEWAY_REAL_SEARXNG") != "1",
    reason="set GATEWAY_REAL_SEARXNG=1 and GATEWAY_REAL_SEARXNG_URL to run live tailnet probe",
)

DEFAULT_LIVE_SEARXNG_URL = "http://100.64.0.10:8888"


def _live_url() -> str:
    return (os.getenv("GATEWAY_REAL_SEARXNG_URL") or DEFAULT_LIVE_SEARXNG_URL).strip().rstrip("/")


def test_sr1_sr2_direct_tailnet_searxng_healthz_and_search() -> None:
    base = _live_url()
    with httpx.Client(timeout=15.0, trust_env=False) as client:
        # SR1: /healthz == 200
        r_health = client.get(f"{base}/healthz")
        assert r_health.status_code == 200, f"SR1 failed: status={r_health.status_code} body={r_health.text[:200]}"

        # SR2: /search?q=mcp&format=json == 200 and len(results) > 0
        r_search = client.get(f"{base}/search", params={"q": "mcp", "format": "json"})
        assert r_search.status_code == 200, f"SR2 failed: status={r_search.status_code}"
        payload = r_search.json()
        results = payload.get("results", [])
        assert isinstance(results, list) and len(results) > 0, f"SR2 empty results: {payload!r}"


def test_sr3_to_sr10_real_mcp_gateway_against_tailnet_searxng(tmp_path: Path) -> None:
    base = _live_url()

    # SR7 & SR8: CLI rejects userinfo and link-local/metadata with non-zero exit
    runner = CliRunner()
    r_sr7 = runner.invoke(
        gateway_cli,
        ["serve", "--home", str(tmp_path / "h7"), "--searxng-url", "http://user:pass@100.64.0.10:8888"],
    )
    assert r_sr7.exit_code != 0 and "userinfo" in r_sr7.output.lower()

    r_sr8 = runner.invoke(
        gateway_cli,
        ["serve", "--home", str(tmp_path / "h8"), "--searxng-url", "http://169.254.169.254/"],
    )
    assert r_sr8.exit_code != 0

    async def _run() -> None:
        cfg, _ws = _make_7b_config(
            tmp_path / "live",
            read_only=True,
            searxng_url=base,
            web_fetch_allowed_domains=("docs.python.org",),
        )
        # NO mock HTTP factory — real pinned TCP connection to tailnet SearXNG!
        rt = create_gateway_runtime(cfg)
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58301))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # SR3: Real MCP web_research(action="search", query="mcp")
                    err, res = await _mcp_call(
                        client, hdrs, 1, "web_research", {"action": "search", "query": "mcp"}
                    )
                    assert not err, f"SR3 failed: {res}"
                    assert res["ok"] is True
                    assert res["count"] > 0
                    assert res["results"][0]["url"].startswith(("http://", "https://"))

                    # SR4: fetch to the configured SearXNG URL itself is STILL denied
                    err4, msg4 = await _mcp_call(
                        client,
                        hdrs,
                        2,
                        "web_research",
                        {"action": "fetch", "url": f"{base}/search?q=mcp&format=json"},
                    )
                    assert err4 and "web_policy_denied" in msg4

                    # SR5: fetch to loopback denied
                    err5, msg5 = await _mcp_call(
                        client, hdrs, 3, "web_research", {"action": "fetch", "url": "http://127.0.0.1:8888/"}
                    )
                    assert err5 and "web_policy_denied" in msg5

                    # SR6: fetch to RFC1918 denied
                    err6, msg6 = await _mcp_call(
                        client, hdrs, 4, "web_research", {"action": "fetch", "url": "http://10.0.0.1/"}
                    )
                    assert err6 and "web_policy_denied" in msg6

                    # SR10: query containing evil URL still hits configured origin & URL-encodes query
                    err10, res10 = await _mcp_call(
                        client,
                        hdrs,
                        5,
                        "web_research",
                        {"action": "search", "query": "mcp http://evil.example/"},
                    )
                    assert not err10 and res10["ok"] is True
                    assert res10["endpoint"] == base.split("://", 1)[1]
        finally:
            rt.close()

        # SR9: Unconfigured SearXNG returns not_configured
        cfg_none, _ = _make_7b_config(tmp_path / "live_none", read_only=True, searxng_url=None)
        rt_none = create_gateway_runtime(cfg_none)
        try:
            async with rt_none.app.router.lifespan_context(rt_none.app):
                transport = httpx.ASGITransport(app=rt_none.app, client=("127.0.0.1", 58302))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_none)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    err9, res9 = await _mcp_call(
                        client, hdrs, 6, "web_research", {"action": "search", "query": "mcp"}
                    )
                    assert not err9 and res9["status"] == "not_configured"
        finally:
            rt_none.close()

    asyncio.run(_run())
