"""Block 8 offline tests for SearXNG exact origin allowlist, config validation (G-W3), and query limit (G-W2)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import urllib.parse

from click.testing import CliRunner
import httpx
import pytest

from gateway.cli import cli as gateway_cli
from gateway.config import GatewayConfig
from gateway.server import create_gateway_runtime
from gateway.tool_web import (
    SearxngOrigin,
    WebPolicyError,
    resolve_and_validate_web_url,
    validate_and_normalize_searxng_url,
)

from test_gateway_7a import _do_oauth_flow
from test_gateway_7a_hermes_fixes import _init_mcp_session
from test_gateway_7b_tools import _make_7b_config, _mcp_call


# ---------------------------------------------------------------------------
# S1 / G-W3 / SR7 / SR8 / GW2: Config validation & CLI non-zero exit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url,expected_substr",
    [
        ("http://user:pass@100.64.0.10:8888", "userinfo"),
        ("http://@100.64.0.10:8888", "userinfo"),
        ("http://169.254.169.254/", "forbidden"),
        ("http://[fe80::1]:8888/", "forbidden"),
        ("http://metadata.google.internal/", "hard-denied"),
        ("http://0.0.0.0:8888/", "forbidden"),
        ("http://[::]:8888/", "forbidden"),
        ("http://224.0.0.1:8888/", "forbidden"),
        ("http://255.255.255.255:8888/", "forbidden"),
        ("http://192.0.2.5:8888/", "forbidden"),
        ("http://198.51.100.5:8888/", "forbidden"),
        ("http://203.0.113.5:8888/", "forbidden"),
        ("http://198.18.0.5:8888/", "forbidden"),
        ("http://192.0.0.5:8888/", "forbidden"),
        ("http://[2001:db8::1]:8888/", "forbidden"),
        ("http://[::ffff:192.0.2.5]:8888/", "forbidden"),
        ("http://100.64.0.10:8888/?x=1", "query"),
        ("http://100.64.0.10:8888/#frag", "fragment"),
        ("http://100.64.0.10:8888/../admin", ".."),
        ("http://100.64.0.10:99999/", "port"),
        ("ftp://100.64.0.10:8888/", "http"),
    ],
)
def test_s1_searxng_config_rejects_dangerous_urls(tmp_path: Path, bad_url: str, expected_substr: str) -> None:
    with pytest.raises(ValueError) as exc_info:
        GatewayConfig(home_dir=tmp_path / "home", searxng_url=bad_url)
    assert expected_substr in str(exc_info.value).lower()


def test_sr7_sr8_cli_serve_exits_nonzero_on_invalid_searxng_url(tmp_path: Path) -> None:
    runner = CliRunner()
    home = tmp_path / "home"
    # SR7: userinfo rejected with non-zero exit and message mentioning userinfo
    res_sr7 = runner.invoke(
        gateway_cli,
        ["serve", "--home", str(home), "--searxng-url", "http://user:pass@100.64.0.10:8888"],
    )
    assert res_sr7.exit_code != 0
    assert "userinfo" in res_sr7.output.lower()

    # SR8: link-local / metadata rejected with non-zero exit
    res_sr8 = runner.invoke(
        gateway_cli,
        ["serve", "--home", str(home), "--searxng-url", "http://169.254.169.254/"],
    )
    assert res_sr8.exit_code != 0


def test_s2_searxng_url_normalization_and_origin_matching() -> None:
    norm_ip, orig_ip = validate_and_normalize_searxng_url("http://100.64.0.10:8888/")
    assert norm_ip == "http://100.64.0.10:8888"
    assert orig_ip == SearxngOrigin(scheme="http", host="100.64.0.10", port=8888)
    assert orig_ip.matches("http://100.64.0.10:8888/search?q=mcp&format=json")
    assert not orig_ip.matches("https://100.64.0.10:8888/search?q=mcp")
    assert not orig_ip.matches("http://100.64.0.10:8889/search?q=mcp")
    assert not orig_ip.matches("http://100.64.0.11:8888/search?q=mcp")

    # Deploy prefix and IPv6 ULA
    norm_prefix, orig_prefix = validate_and_normalize_searxng_url("https://SEARXNG.Lab.Internal./searxng/")
    assert norm_prefix == "https://searxng.lab.internal/searxng"
    assert orig_prefix == SearxngOrigin(scheme="https", host="searxng.lab.internal", port=443)

    norm_v6, orig_v6 = validate_and_normalize_searxng_url("http://[fd00::1]:8888/")
    assert norm_v6 == "http://[fd00::1]:8888"
    assert orig_v6 == SearxngOrigin(scheme="http", host="fd00::1", port=8888)


# ---------------------------------------------------------------------------
# S3..S11: Exact origin search (CGNAT/RFC1918/DNS), fetch denial, redirect block,
#          query encoding, query length cap (GW1), not_configured (GW3), audit
# ---------------------------------------------------------------------------


def test_s3_to_s11_searxng_exact_origin_fetch_denial_redirects_and_audit(tmp_path: Path) -> None:
    async def _run() -> None:
        seen_requests: list[httpx.Request] = []

        def mock_handler(req: httpx.Request) -> httpx.Response:
            seen_requests.append(req)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(str(req.url)).query).get("q", [""])[0]
            if q == "redir_private":
                return httpx.Response(302, headers={"location": "http://10.0.0.1/"})
            if q == "redir_https":
                return httpx.Response(302, headers={"location": "https://100.64.0.10:8888/search?q=ok"})
            if q == "redir_public":
                return httpx.Response(302, headers={"location": "https://evil.example.com/leak"})
            if q == "redir_same_origin":
                return httpx.Response(302, headers={"location": "/search?q=final_ok&format=json"})
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "title": "MCP Spec",
                            "url": "https://modelcontextprotocol.io/docs",
                            "content": "Model Context Protocol documentation",
                            "engine": "duckduckgo",
                        }
                    ]
                },
            )

        cfg, _ws = _make_7b_config(
            tmp_path / "cgnat",
            read_only=True,
            searxng_url="http://100.64.0.10:8888",
            web_fetch_allowed_domains=("docs.python.org",),
        )
        rt = create_gateway_runtime(
            cfg,
            web_http_client_factory=lambda: httpx.Client(
                transport=httpx.MockTransport(mock_handler),
                follow_redirects=False,
            ),
            web_dns_resolver=lambda _h: ["93.184.216.34"],
        )
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58101))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    # S3: Tailnet CGNAT 100.64.0.10:8888 search succeeds via exact origin
                    err, res = await _mcp_call(
                        client, hdrs, 1, "web_research", {"action": "search", "query": "mcp"}
                    )
                    assert not err and res["ok"] is True and res["count"] == 1
                    assert res["results"][0]["url"].startswith("https://")
                    assert seen_requests[-1].url.host == "100.64.0.10"
                    assert seen_requests[-1].url.port == 8888

                    # SR4 / SR5 / SR6 / GW4: fetch STILL denies SearXNG CGNAT origin, loopback, RFC1918
                    req_before = len(seen_requests)
                    for bad_fetch_url in (
                        "http://100.64.0.10:8888/search?q=mcp&format=json",
                        "http://127.0.0.1:8888/",
                        "http://10.0.0.1/",
                        "http://100.64.0.5/",
                    ):
                        is_err, msg = await _mcp_call(
                            client, hdrs, 2, "web_research", {"action": "fetch", "url": bad_fetch_url}
                        )
                        assert is_err and "web_policy_denied" in msg, f"fetch not denied for {bad_fetch_url}: {msg}"
                    assert len(seen_requests) == req_before  # zero outbound requests

                    # SR10: query containing evil URL stays pinned to configured origin & is URL-encoded
                    evil_query = "http://evil.example/admin?a=1&b=2"
                    err, res_q = await _mcp_call(
                        client, hdrs, 3, "web_research", {"action": "search", "query": evil_query}
                    )
                    assert not err and res_q["ok"] is True
                    last_req = seen_requests[-1]
                    assert last_req.url.host == "100.64.0.10" and last_req.url.port == 8888
                    assert "evil.example" not in (last_req.url.host or "")
                    assert urllib.parse.parse_qs(last_req.url.query.decode("ascii"))["q"] == [evil_query]

                    # GW1 (G-W2): query > 512 chars rejected with clear invalid_argument error
                    err_513, msg_513 = await _mcp_call(
                        client, hdrs, 4, "web_research", {"action": "search", "query": "x" * 513}
                    )
                    assert err_513 and "invalid_argument: query exceeds maximum length (512)" in msg_513
                    err_512, res_512 = await _mcp_call(
                        client, hdrs, 5, "web_research", {"action": "search", "query": "x" * 512}
                    )
                    assert not err_512 and res_512["ok"] is True

                    # SR11: Redirect from configured origin to RFC1918 / https upgrade / public host -> ALL DENIED
                    for redir_q in ("redir_private", "redir_https", "redir_public"):
                        err_r, msg_r = await _mcp_call(
                            client, hdrs, 6, "web_research", {"action": "search", "query": redir_q}
                        )
                        assert err_r and "web_policy_denied" in msg_r

                    # Same-origin redirect is permitted
                    err_same, res_same = await _mcp_call(
                        client, hdrs, 7, "web_research", {"action": "search", "query": "redir_same_origin"}
                    )
                    assert not err_same and res_same["ok"] is True

                    # Audit check (§3.5): gateway.configured, web.searxng_search, web.searxng_denied; no raw query
                    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
                    assert evil_query not in raw_audit
                    events = [json.loads(ln) for ln in raw_audit.splitlines() if ln.strip()]
                    conf_ev = next(e for e in events if e["event"] == "gateway.configured")
                    assert conf_ev["detail"]["searxng_configured"] is True
                    assert conf_ev["detail"]["searxng_origin"] == "http://100.64.0.10:8888"
                    assert conf_ev["detail"]["searxng_allow_private"] is True

                    search_evs = [e for e in events if e["event"] == "web.searxng_search"]
                    assert len(search_evs) >= 2
                    assert search_evs[0]["detail"]["origin"] == "http://100.64.0.10:8888"
                    assert "query_sha256_8" in search_evs[0]["detail"]
                    assert "query_len" in search_evs[0]["detail"]
                    assert "query" not in search_evs[0]["detail"]

                    denied_evs = [e for e in events if e["event"] == "web.searxng_denied"]
                    assert len(denied_evs) >= 3
                    assert all(e["ok"] is False for e in denied_evs)
        finally:
            rt.close()

        # DNS-named configured SearXNG origin: offline startup, search resolves once, rejects link-local DNS
        dns_calls: list[str] = []

        def fake_dns_ok(host: str) -> list[str]:
            dns_calls.append(host)
            return ["100.64.0.10"]

        cfg_dns, _ = _make_7b_config(
            tmp_path / "dns_ok",
            read_only=True,
            searxng_url="http://searxng.lab.internal:8888",
        )
        rt_dns = create_gateway_runtime(
            cfg_dns,
            web_http_client_factory=lambda: httpx.Client(
                transport=httpx.MockTransport(mock_handler),
                follow_redirects=False,
            ),
            web_dns_resolver=fake_dns_ok,
        )
        try:
            # Offline startup: DNS NOT called yet
            assert dns_calls == []
            async with rt_dns.app.router.lifespan_context(rt_dns.app):
                transport = httpx.ASGITransport(app=rt_dns.app, client=("127.0.0.1", 58102))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_dns)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    err, res = await _mcp_call(
                        client, hdrs, 1, "web_research", {"action": "search", "query": "dns test"}
                    )
                    assert not err and res["ok"] is True
                    assert dns_calls == ["searxng.lab.internal"]
        finally:
            rt_dns.close()

        # DNS-named configured origin resolving to 169.254.169.254 MUST be denied
        orig_dns = SearxngOrigin(scheme="http", host="searxng.lab.internal", port=8888)
        with pytest.raises(WebPolicyError, match="blocked IP"):
            resolve_and_validate_web_url(
                "http://searxng.lab.internal:8888/search?q=mcp&format=json",
                allowed_origin=orig_dns,
                dns_resolver=lambda _h: ["169.254.169.254"],
            )

        # SR9 / GW3: Unconfigured SearXNG returns not_configured with zero outbound requests
        outbound_unconf = 0

        def fail_if_called(_req: httpx.Request) -> httpx.Response:
            nonlocal outbound_unconf
            outbound_unconf += 1
            return httpx.Response(500)

        cfg_none, _ = _make_7b_config(tmp_path / "unconf", read_only=True, searxng_url=None)
        rt_none = create_gateway_runtime(
            cfg_none,
            web_http_client_factory=lambda: httpx.Client(transport=httpx.MockTransport(fail_if_called)),
        )
        try:
            async with rt_none.app.router.lifespan_context(rt_none.app):
                transport = httpx.ASGITransport(app=rt_none.app, client=("127.0.0.1", 58103))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt_none)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])
                    err, res = await _mcp_call(
                        client, hdrs, 1, "web_research", {"action": "search", "query": "mcp"}
                    )
                    assert not err and res["status"] == "not_configured"
                    assert outbound_unconf == 0
        finally:
            rt_none.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# B8-1 & B8-6: IPv6 loopback [::1] + localhost SearXNG regression & reserved ranges
# ---------------------------------------------------------------------------


def test_b8_1_searxng_ipv6_loopback_origin_allowed_for_search_denied_for_fetch(tmp_path: Path) -> None:
    """B8-1: http://[::1]:8888 must be accepted as SearXNG origin for search while still blocked for fetch."""
    norm, orig = validate_and_normalize_searxng_url("http://[::1]:8888/")
    assert norm == "http://[::1]:8888"
    assert orig == SearxngOrigin(scheme="http", host="::1", port=8888)
    assert orig.matches("http://[::1]:8888/search?q=mcp&format=json")
    assert not orig.matches("http://[::1]:8889/search?q=mcp&format=json")

    cleaned, host, pinned = resolve_and_validate_web_url(
        "http://[::1]:8888/search?q=mcp&format=json",
        allowed_origin=orig,
    )
    assert cleaned.startswith("http://[::1]:8888/search")
    assert host == "::1"
    assert pinned == "::1"

    async def _run() -> None:
        seen_requests: list[httpx.Request] = []

        def mock_handler(req: httpx.Request) -> httpx.Response:
            seen_requests.append(req)
            return httpx.Response(
                200,
                json={"results": [{"title": "IPv6 Loopback OK", "url": "https://example.org/v6", "content": "ok"}]},
            )

        cfg, _ = _make_7b_config(
            tmp_path / "v6_loop",
            read_only=True,
            searxng_url="http://[::1]:8888",
            web_fetch_allowed_domains=("docs.python.org",),
        )
        rt = create_gateway_runtime(
            cfg,
            web_http_client_factory=lambda: httpx.Client(
                transport=httpx.MockTransport(mock_handler),
                follow_redirects=False,
            ),
        )
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58111))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, res = await _mcp_call(
                        client, hdrs, 1, "web_research", {"action": "search", "query": "ipv6 loopback"}
                    )
                    assert not err and res["ok"] is True and res["count"] == 1
                    assert len(seen_requests) == 1

                    # fetch to [::1] MUST remain denied by SSRF guard
                    err_f, msg_f = await _mcp_call(
                        client, hdrs, 2, "web_research", {"action": "fetch", "url": "http://[::1]:8888/"}
                    )
                    assert err_f and "web_policy_denied" in msg_f
                    assert len(seen_requests) == 1
        finally:
            rt.close()

    asyncio.run(_run())


def test_b8_1_searxng_localhost_dualstack_loopback_allowed_for_search_denied_for_fetch(tmp_path: Path) -> None:
    """B8-1: http://localhost:8888 resolving to [::1, 127.0.0.1] must succeed for search and stay blocked for fetch."""
    norm, orig = validate_and_normalize_searxng_url("http://localhost:8888/")
    assert norm == "http://localhost:8888"
    assert orig == SearxngOrigin(scheme="http", host="localhost", port=8888)

    cleaned, host, pinned = resolve_and_validate_web_url(
        "http://localhost:8888/search?q=mcp&format=json",
        allowed_origin=orig,
        dns_resolver=lambda _h: ["::1", "127.0.0.1"],
    )
    assert cleaned.startswith("http://localhost:8888/search")
    assert host == "localhost"
    assert pinned == "::1"

    async def _run() -> None:
        seen_requests: list[httpx.Request] = []

        def mock_handler(req: httpx.Request) -> httpx.Response:
            seen_requests.append(req)
            return httpx.Response(
                200,
                json={"results": [{"title": "Localhost OK", "url": "https://example.org/lh", "content": "ok"}]},
            )

        cfg, _ = _make_7b_config(
            tmp_path / "lh_loop",
            read_only=True,
            searxng_url="http://localhost:8888",
            web_fetch_allowed_domains=("docs.python.org",),
        )
        rt = create_gateway_runtime(
            cfg,
            web_http_client_factory=lambda: httpx.Client(
                transport=httpx.MockTransport(mock_handler),
                follow_redirects=False,
            ),
            web_dns_resolver=lambda _h: ["::1", "127.0.0.1"],
        )
        try:
            async with rt.app.router.lifespan_context(rt.app):
                transport = httpx.ASGITransport(app=rt.app, client=("127.0.0.1", 58112))
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8790") as client:
                    flow = await _do_oauth_flow(client, rt)
                    _sid, hdrs = await _init_mcp_session(client, flow["access_token"])

                    err, res = await _mcp_call(
                        client, hdrs, 1, "web_research", {"action": "search", "query": "localhost dualstack"}
                    )
                    assert not err and res["ok"] is True and res["count"] == 1
                    assert len(seen_requests) == 1

                    # fetch to localhost MUST remain denied by SSRF guard
                    err_f, msg_f = await _mcp_call(
                        client, hdrs, 2, "web_research", {"action": "fetch", "url": "http://localhost:8888/"}
                    )
                    assert err_f and "web_policy_denied" in msg_f
                    assert len(seen_requests) == 1
        finally:
            rt.close()

    asyncio.run(_run())


def test_b8_6_searxng_dns_rejects_test_net_and_benchmarking_and_reuses_matches() -> None:
    """B8-6: DNS resolution to TEST-NET/benchmarking is blocked; production path reuses SearxngOrigin.matches."""
    orig = SearxngOrigin(scheme="http", host="searxng.lab.internal", port=8888)
    for bad_ip in ("192.0.2.5", "198.51.100.5", "203.0.113.5", "198.18.0.5", "2001:db8::1"):
        with pytest.raises(WebPolicyError, match="blocked IP"):
            resolve_and_validate_web_url(
                "http://searxng.lab.internal:8888/search?q=mcp&format=json",
                allowed_origin=orig,
                dns_resolver=lambda _h, ip=bad_ip: [ip],
            )

    # Verify production path delegates origin matching to SearxngOrigin.matches
    calls: list[str] = []

    class _SpyOrigin(SearxngOrigin):
        def matches(self, raw_url: str) -> bool:
            calls.append(raw_url)
            return super().matches(raw_url)

    spy = _SpyOrigin(scheme="http", host="100.64.0.10", port=8888)
    url = "http://100.64.0.10:8888/search?q=mcp&format=json"
    resolve_and_validate_web_url(url, allowed_origin=spy)
    assert calls == [url]
    with pytest.raises(WebPolicyError, match="origin mismatch"):
        resolve_and_validate_web_url("http://100.64.0.10:8889/search?q=mcp", allowed_origin=spy)
    assert len(calls) == 2
