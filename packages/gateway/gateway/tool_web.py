"""Block 7b merged web fetch & web search tool (`web_research`).

Security & redline invariants (Hermes review hardened):
- `action="search"` queries only a configured SearXNG endpoint (e.g. lab SearXNG); never
  falls back silently to unauthorized third-party scraping or session cookies.
- `action="fetch"` enforces strict fail-closed domain allowlist + SSRF protection:
  * Empty `allowed_fetch_domains` is FAIL-CLOSED (B8/S14), matching browser policy.
  * Only `http`/`https` schemes (rejects file://, data://, javascript://, ftp://, etc.).
  * B7: Rejects ALL non-global IPs (`not ip.is_global`) PLUS explicit RFC 6598 CGNAT /
    Tailscale (`100.64.0.0/10`), `192.0.0.0/24`, `192.88.99.0/24`, `198.18.0.0/15`,
    RFC1918, loopback, link-local, multicast, unspecified, reserved, IPv4-mapped/6to4/Teredo,
    and cloud metadata hosts (checked on BOTH literal IPs and DNS-resolved addresses).
  * B8: Anti-DNS-rebinding transport resolves DNS ONCE per hop, validates EVERY returned IP,
    and connects TCP directly to the validated pinned IP while preserving `Host` header and
    TLS SNI/certificate validation for the original hostname.
  * Rejects sensitive Google/Gemini account hosts to prevent session/self-driving recursion.
  * Validates every redirect hop manually (max 3 redirects) and pins each hop's IP.
- S11 + O3: Uses `client.stream("GET", ...)` with bounded chunk reads (never loads unbounded
  `resp.content` into RAM) and redacts secrets BEFORE final truncation.
- O4: Rate-limit / CAPTCHA / anti-bot challenge detection avoids false positives on normal
  200 OK documentation pages while immediately stopping on 429/403/503 or explicit gates.
- Never sends cookies, never auto-retries, caps response size, and redacts output.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import re
import socket
import threading
from typing import Any, Callable, Mapping, Optional
import urllib.parse

import httpcore
import httpx
from mcp.server.mcpserver.exceptions import ToolError

from .audit import AuditLogger
from .path_jail import redact_tool_output
from .security import SecretRedactor

MAX_FETCH_BYTES = 512 * 1024
MAX_TEXT_CHARS = 32 * 1024
MAX_REDIRECTS = 3
DEFAULT_HTTP_TIMEOUT_S = 15.0
MAX_SEARCH_RESULTS = 10
MAX_SEARCH_QUERY_LEN = 512
_REDACT_OVERLAP_BYTES = 512

# Domains always denied for web fetch (prevents self-recursion & account scraping).
HARD_DENIED_WEB_DOMAINS = frozenset(
    {
        "accounts.google.com",
        "myaccount.google.com",
        "gemini.google.com",
        "mail.google.com",
        "drive.google.com",
        "console.cloud.google.com",
        "metadata.google.internal",
        "metadata",
    }
)

# B7: Explicit non-public / CGNAT / Tailscale / benchmarking / link-local / ULA ranges.
_EXTRA_FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT / Tailscale
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
)

# Markers checked on 403 / 503 responses (where challenge walls commonly live).
_VERIFICATION_MARKERS_ERROR_PAGE = (
    "verify you are human",
    "cf-turnstile",
    "cf-challenge",
    "checking your browser before accessing",
    "attention required! | cloudflare",
    "g-recaptcha",
    "hcaptcha",
    "unusual traffic from your computer network",
    "our systems have detected unusual traffic",
    "please complete the captcha",
    "too many requests",
)

# O4: Unambiguous interstitial gate phrases checked even on HTTP 200 (avoids false positives
# from normal pages merely mentioning `g-recaptcha` or `too many requests` in docs/footers).
_STRONG_VERIFICATION_MARKERS_200 = (
    "verify you are human",
    "cf-turnstile",
    "checking your browser before accessing",
    "attention required! | cloudflare",
    "unusual traffic from your computer network",
    "our systems have detected unusual traffic",
    "please complete the captcha",
)


class WebPolicyError(PermissionError):
    """Raised when a URL fails scheme, SSRF, DNS-pinning, or domain-policy validation."""


def _parse_int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"Invalid integer parameter {name!r}: {value!r}") from exc


def _domain_matches(host: str, pattern: str) -> bool:
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p or h.endswith("." + p)


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """B7: Deny any non-global IP (including 100.64.0.0/10 Tailscale/CGNAT, mapped/tunneled IPv6, etc.)."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_forbidden_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and _is_forbidden_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_forbidden_ip(server_ip) or _is_forbidden_ip(client_ip):
                return True

    if not ip_obj.is_global:
        return True
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    for net in _EXTRA_FORBIDDEN_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


# Networks still hard-forbidden even for an operator-configured SearXNG exact origin
# (link-local / cloud metadata, unspecified, multicast, broadcast, TEST-NET, benchmarking, reserved).
_SEARXNG_ORIGIN_FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),     # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("192.88.99.0/24"),   # 6to4 relay anycast (deprecated)
    ipaddress.ip_network("198.18.0.0/15"),    # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("100::/64"),         # IPv6 discard-only
    ipaddress.ip_network("2001:2::/48"),      # IPv6 benchmarking
    ipaddress.ip_network("2001:db8::/32"),    # IPv6 documentation
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def _is_forbidden_origin_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """IP guard for operator-configured SearXNG exact origin.

    Allows global unicast, loopback (127/8, ::1), RFC1918, CGNAT/Tailscale (100.64/10),
    and IPv6 ULA (fc00::/7), while still denying link-local/metadata, unspecified,
    multicast, broadcast, TEST-NET/benchmarking, and other reserved ranges.
    """
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_forbidden_origin_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and _is_forbidden_origin_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_forbidden_origin_ip(server_ip) or _is_forbidden_origin_ip(client_ip):
                return True

    # B8-1: Allow loopback (127/8 and ::1) BEFORE checking `is_reserved` because
    # CPython's IPv6 `is_reserved` is True for `::/8` which includes `::1`.
    if ip_obj.is_loopback:
        return False

    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_reserved:
        return True
    for net in _SEARXNG_ORIGIN_FORBIDDEN_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


@dataclass(frozen=True)
class SearxngOrigin:
    """Operator-configured exact origin (scheme + host + port) for SearXNG search only."""

    scheme: str  # "http" | "https"
    host: str  # lowercase, trailing dot stripped; IPv6 without brackets
    port: int  # explicit or scheme default (80/443)

    @property
    def origin_str(self) -> str:
        host_fmt = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host_fmt}:{self.port}"

    def matches(self, raw_url: str) -> bool:
        if not isinstance(raw_url, str) or not raw_url.strip():
            return False
        parsed = urllib.parse.urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return False
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return False
        try:
            explicit_port = parsed.port
        except ValueError:
            return False
        eff_port = explicit_port if explicit_port is not None else (80 if scheme == "http" else 443)
        return (scheme, host, eff_port) == (self.scheme, self.host, self.port)


def validate_and_normalize_searxng_url(raw_url: str) -> tuple[str, SearxngOrigin]:
    """Validate and normalize an operator-configured `searxng_url` (Block 8 §3.3).

    Returns `(normalized_url, SearxngOrigin)`. Raises `ValueError` on invalid config.
    Does NOT perform DNS resolution at config time (offline-safe startup).
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"searxng_url must be a non-empty http(s) URL: {raw_url!r}")
    cleaned = raw_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"searxng_url must be a valid http(s) URL: {raw_url!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"searxng_url must not contain userinfo credentials: {raw_url!r}")
    if parsed.query or parsed.fragment or "?" in cleaned or "#" in cleaned:
        raise ValueError(f"searxng_url must not contain query or fragment: {raw_url!r}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"searxng_url must include a valid hostname: {raw_url!r}")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"searxng_url has an invalid port: {raw_url!r}") from exc
    port = explicit_port if explicit_port is not None else (80 if scheme == "http" else 443)
    if not (1 <= port <= 65535):
        raise ValueError(f"searxng_url port out of range: {port!r}")

    for denied in HARD_DENIED_WEB_DOMAINS:
        if _domain_matches(host, denied):
            raise ValueError(f"searxng_url host {host!r} is on the hard-denied list")

    raw_path = parsed.path or ""
    unquoted_path = urllib.parse.unquote(raw_path)
    if "\\" in raw_path or "\\" in unquoted_path:
        raise ValueError(f"searxng_url path contains forbidden backslash: {raw_url!r}")
    if any(seg == ".." for seg in raw_path.split("/")) or any(seg == ".." for seg in unquoted_path.split("/")):
        raise ValueError(f"searxng_url path must not contain '..' traversal segments: {raw_url!r}")
    norm_path = raw_path.rstrip("/")

    try:
        lit_ip = ipaddress.ip_address(host)
    except ValueError:
        lit_ip = None
    if lit_ip is not None and _is_forbidden_origin_ip(lit_ip):
        raise ValueError(
            f"searxng_url IP {host!r} is forbidden (link-local/metadata/unspecified/multicast/reserved)"
        )

    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if explicit_port is not None else host_fmt
    normalized = f"{scheme}://{netloc}{norm_path}"
    return normalized, SearxngOrigin(scheme=scheme, host=host, port=port)


def default_dns_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(str(sockaddr[0]))
    return ips


def resolve_and_validate_web_url(
    raw_url: str,
    *,
    allowed_domains: tuple[str, ...] = (),
    require_allowed_domains: bool = False,
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
    allowed_origin: Optional[SearxngOrigin] = None,
) -> tuple[str, str, str]:
    """Validate URL scheme, credentials, domain policy, and SSRF IP restrictions.

    Returns `(cleaned_url, normalized_host, pinned_ip)` so the caller can pin the TCP
    connection directly to `pinned_ip` without a second DNS lookup (B8 anti-rebinding).
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise WebPolicyError("url must be a non-empty string")
    cleaned = raw_url.strip()
    if len(cleaned) > 2048:
        raise WebPolicyError("url exceeds maximum length (2048)")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise WebPolicyError(f"only http/https URLs are permitted; got scheme {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise WebPolicyError("URLs containing embedded userinfo credentials are forbidden")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise WebPolicyError("url must include a valid hostname")
    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise WebPolicyError(f"url contains an invalid port: {exc}") from exc
    eff_port = explicit_port if explicit_port is not None else (80 if scheme == "http" else 443)

    for denied in HARD_DENIED_WEB_DOMAINS:
        if _domain_matches(host, denied):
            raise WebPolicyError(f"domain {host!r} is on the hard-denied sensitive list")

    # Block 8 §3.2: Exact origin allowlist (only passed by `web_research(action="search")`).
    # B8-6: Reuse `SearxngOrigin.matches` as the single source of truth for origin comparison.
    if allowed_origin is not None:
        if not allowed_origin.matches(cleaned):
            host_fmt = f"[{host}]" if ":" in host else host
            raise WebPolicyError(
                f"origin mismatch: {scheme}://{host_fmt}:{eff_port} does not match configured "
                f"SearXNG origin {allowed_origin.origin_str}"
            )
        try:
            origin_lit_ip = ipaddress.ip_address(host)
        except ValueError:
            origin_lit_ip = None
        if origin_lit_ip is not None:
            if _is_forbidden_origin_ip(origin_lit_ip):
                raise WebPolicyError(
                    f"configured SearXNG IP {host!r} is blocked (link-local/metadata/unspecified/multicast/reserved)"
                )
            return cleaned, host, str(origin_lit_ip)

        # DNS name for configured SearXNG origin: resolve once, validate EVERY returned IP.
        try:
            resolved_ips = dns_resolver(host)
        except Exception as exc:
            raise WebPolicyError(f"DNS resolution failed for configured SearXNG host {host!r}: {exc}") from exc
        if not resolved_ips:
            raise WebPolicyError(f"DNS resolution returned no addresses for configured SearXNG host {host!r}")
        validated_origin_ips: list[str] = []
        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise WebPolicyError(f"invalid resolved IP {ip_str!r}") from exc
            if _is_forbidden_origin_ip(ip_obj):
                raise WebPolicyError(
                    f"configured SearXNG host {host!r} resolved to blocked IP {ip_str!r} "
                    "(link-local/metadata/unspecified/multicast/reserved)"
                )
            validated_origin_ips.append(str(ip_obj))
        return cleaned, host, validated_origin_ips[0]

    if (
        host in ("localhost", "localhost.localdomain")
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        raise WebPolicyError(f"local/internal hostname is blocked by SSRF guard: {host!r}")

    # Literal IP check (always runs BEFORE allowed_domains so SSRF blocks report clearly)
    try:
        lit_ip = ipaddress.ip_address(host)
    except ValueError:
        lit_ip = None

    if lit_ip is not None:
        if _is_forbidden_ip(lit_ip):
            raise WebPolicyError(f"IP address {host!r} is blocked by SSRF guard")

    if require_allowed_domains and not allowed_domains:
        raise WebPolicyError(
            "web_fetch_allowed_domains is empty (fail-closed); "
            "configure --web-allow-domain / GATEWAY_WEB_FETCH_ALLOWED_DOMAINS first"
        )
    if allowed_domains:
        if not any(_domain_matches(host, pat) for pat in allowed_domains):
            raise WebPolicyError(f"domain {host!r} is not in configured allowed_domains")

    if lit_ip is not None:
        return cleaned, host, str(lit_ip)

    # DNS resolution check (fail-closed if resolution fails or resolves to any non-global/private IP).
    try:
        resolved_ips = dns_resolver(host)
    except Exception as exc:
        raise WebPolicyError(f"DNS resolution failed for {host!r}: {exc}") from exc
    if not resolved_ips:
        raise WebPolicyError(f"DNS resolution returned no addresses for {host!r}")
    validated_ips: list[str] = []
    for ip_str in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise WebPolicyError(f"invalid resolved IP {ip_str!r}") from exc
        if _is_forbidden_ip(ip_obj):
            raise WebPolicyError(
                f"hostname {host!r} resolved to blocked non-global/private/CGNAT/loopback IP {ip_str!r}"
            )
        validated_ips.append(str(ip_obj))
    return cleaned, host, validated_ips[0]


def validate_web_url(
    raw_url: str,
    *,
    allowed_domains: tuple[str, ...] = (),
    require_allowed_domains: bool = False,
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
    allowed_origin: Optional[SearxngOrigin] = None,
) -> str:
    """Validate URL scheme, credentials, domain policy, and SSRF IP restrictions."""
    cleaned, _host, _pinned = resolve_and_validate_web_url(
        raw_url,
        allowed_domains=allowed_domains,
        require_allowed_domains=require_allowed_domains,
        dns_resolver=dns_resolver,
        allowed_origin=allowed_origin,
    )
    return cleaned


class _PinnedDNSBackend(httpcore.SyncBackend):
    """B8: Custom httpcore SyncBackend that connects TCP ONLY to pre-validated pinned IPs.

    Eliminates DNS rebinding TOCTOU: `socket.getaddrinfo` is NEVER re-invoked during the
    HTTP request while TLS SNI, certificate hostname validation, and `Host` header remain
    bound to the original hostname.
    """

    def __init__(self, pinned_hosts: dict[str, str], lock: threading.Lock) -> None:
        super().__init__()
        self._pinned_hosts = pinned_hosts
        self._lock = lock

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Any] = None,
    ) -> Any:
        key = host.strip().lower().rstrip(".")
        with self._lock:
            pinned_ip = self._pinned_hosts.get(key)
        if not pinned_ip:
            raise WebPolicyError(
                f"Unpinned hostname {host!r} blocked by anti-DNS-rebinding transport"
            )
        return super().connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def _make_pinned_transport(
    pinned_hosts: dict[str, str],
    lock: threading.Lock,
) -> httpx.HTTPTransport:
    """Build an httpx.HTTPTransport wired to `_PinnedDNSBackend`."""
    transport = httpx.HTTPTransport(trust_env=False)
    transport._pool._network_backend = _PinnedDNSBackend(pinned_hosts, lock)
    return transport


def detect_verification_or_rate_limit(
    status_code: int,
    text_sample: str,
    headers: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Detect HTTP 429 or CAPTCHA / anti-bot verification gates; caller must stop immediately."""
    if status_code == 429:
        return "http_429_rate_limited"
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    if hdrs.get("cf-mitigated", "").lower() == "challenge":
        return "cloudflare_challenge_header"
    low = text_sample[:16384].lower()
    if status_code in (403, 503):
        for marker in _VERIFICATION_MARKERS_ERROR_PAGE:
            if marker in low:
                return f"verification_challenge:{marker}"
    for strong in _STRONG_VERIFICATION_MARKERS_200:
        if strong in low:
            return f"verification_challenge:{strong}"
    return None


class _ReadableHTMLParser(HTMLParser):
    """Lightweight stdlib HTML-to-text extractor skipping script/style/noscript tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg"):
            self._skip_depth += 1
        elif t == "title":
            self._in_title = True
        elif t in ("p", "br", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        self.text_parts.append(data)


def extract_readable_text(body: str, content_type: str) -> tuple[str, str]:
    """Return `(title, clean_text)` for HTML or plain/JSON text."""
    ct = (content_type or "").lower()
    if "html" in ct or "<html" in body[:512].lower() or "<body" in body[:512].lower():
        parser = _ReadableHTMLParser()
        parser.feed(body)
        title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip()[:200]
        raw_text = "".join(parser.text_parts)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw_text.splitlines()]
        clean = "\n".join(ln for ln in lines if ln)
        return title, clean
    return "", body.strip()


@dataclass
class WebResearchService:
    """Backing service for merged `web_research(action='search'|'fetch')`."""

    searxng_url: Optional[str] = None
    allowed_fetch_domains: tuple[str, ...] = ()
    redactor: Optional[SecretRedactor] = None
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver
    http_client_factory: Optional[Callable[[], httpx.Client]] = None
    audit: Optional[AuditLogger] = None
    searxng_origin: Optional[SearxngOrigin] = field(init=False, default=None)

    def __post_init__(self) -> None:
        if self.searxng_url is not None:
            normalized, origin = validate_and_normalize_searxng_url(self.searxng_url)
            self.searxng_url = normalized
            self.searxng_origin = origin

    def _make_client(
        self,
        pinned_hosts: dict[str, str],
        pin_lock: threading.Lock,
    ) -> httpx.Client:
        if self.http_client_factory is not None:
            return self.http_client_factory()
        transport = _make_pinned_transport(pinned_hosts, pin_lock)
        return httpx.Client(
            transport=transport,
            timeout=DEFAULT_HTTP_TIMEOUT_S,
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": "gemini-page-gateway/0.1 (read-only research; no cookies)",
                "Accept": "text/html,application/json,text/plain;q=0.9",
            },
        )

    def _safe_get(
        self,
        url: str,
        *,
        allowed_domains: tuple[str, ...],
        require_allowed_domains: bool = False,
        allowed_origin: Optional[SearxngOrigin] = None,
    ) -> tuple[str, int, Mapping[str, str], bytes, bool]:
        pinned_hosts: dict[str, str] = {}
        pin_lock = threading.Lock()
        current, host, pinned_ip = resolve_and_validate_web_url(
            url,
            allowed_domains=allowed_domains,
            require_allowed_domains=require_allowed_domains,
            dns_resolver=self.dns_resolver,
            allowed_origin=allowed_origin,
        )
        with pin_lock:
            pinned_hosts[host] = pinned_ip

        byte_budget = MAX_FETCH_BYTES + _REDACT_OVERLAP_BYTES
        with self._make_client(pinned_hosts, pin_lock) as client:
            for hop in range(MAX_REDIRECTS + 1):
                # S11: Stream response incrementally so huge bodies never enter RAM.
                with client.stream(
                    "GET",
                    current,
                    extensions={"pinned_ip": pinned_ip},
                ) as resp:
                    status_code = resp.status_code
                    headers = dict(resp.headers)
                    if status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location:
                            raise ToolError("Redirect response missing Location header")
                        if hop >= MAX_REDIRECTS:
                            raise ToolError(f"Too many redirects (max {MAX_REDIRECTS})")
                        next_url = urllib.parse.urljoin(current, location)
                        current, next_host, pinned_ip = resolve_and_validate_web_url(
                            next_url,
                            allowed_domains=allowed_domains,
                            require_allowed_domains=require_allowed_domains,
                            dns_resolver=self.dns_resolver,
                            allowed_origin=allowed_origin,
                        )
                        with pin_lock:
                            pinned_hosts[next_host] = pinned_ip
                        continue

                    buf = bytearray()
                    truncated = False
                    for chunk in resp.iter_bytes(chunk_size=16384):
                        if not chunk:
                            continue
                        if len(buf) + len(chunk) > byte_budget:
                            take = max(0, byte_budget - len(buf))
                            if take > 0:
                                buf.extend(chunk[:take])
                            truncated = True
                            break
                        buf.extend(chunk)
                    if len(buf) > MAX_FETCH_BYTES:
                        truncated = True
                    return current, status_code, headers, bytes(buf), truncated
        raise ToolError("Redirect limit exceeded")

    def web_research(
        self,
        action: str,
        query: Optional[str] = None,
        url: Optional[str] = None,
        max_results: int = 5,
        max_chars: int = 12000,
    ) -> dict[str, Any]:
        """Search the web via configured SearXNG or fetch & extract readable text from an http(s) URL."""
        act = str(action).strip().lower()
        if act not in ("search", "fetch"):
            raise ToolError(f"Unsupported web_research action {action!r}; expected 'search' or 'fetch'")

        if act == "search":
            q = (query or "").strip()
            if not q:
                raise ToolError("web_research(action='search') requires a non-empty 'query'")
            if len(q) > MAX_SEARCH_QUERY_LEN:
                raise ToolError(f"invalid_argument: query exceeds maximum length ({MAX_SEARCH_QUERY_LEN})")
            if not self.searxng_url or self.searxng_origin is None:
                return {
                    "ok": False,
                    "action": "search",
                    "status": "not_configured",
                    "reason": "searxng_url_not_configured",
                    "note": "Configure GATEWAY_SEARXNG_URL / --searxng-url to enable web search (no unauthorized fallback).",
                    "results": [],
                }
            q_sha8 = hashlib.sha256(q.encode("utf-8")).hexdigest()[:8]
            base = self.searxng_url.rstrip("/")
            search_url = f"{base}/search?{urllib.parse.urlencode({'q': q, 'format': 'json'})}"
            try:
                final_url, status_code, headers, raw, _ = self._safe_get(
                    search_url,
                    allowed_domains=(),
                    require_allowed_domains=False,
                    allowed_origin=self.searxng_origin,
                )
            except WebPolicyError as exc:
                if self.audit is not None:
                    self.audit.log(
                        "web.searxng_denied",
                        ok=False,
                        actor="mcp",
                        detail={"reason": str(exc)[:200]},
                    )
                raise ToolError(f"web_policy_denied: {exc}") from exc
            except httpx.HTTPError as exc:
                raise ToolError(f"searxng_request_failed: {type(exc).__name__}: {exc}") from exc

            body_text = raw[:MAX_FETCH_BYTES].decode("utf-8", errors="replace")
            stop_reason = detect_verification_or_rate_limit(status_code, body_text, headers)
            if stop_reason is not None:
                if self.audit is not None:
                    self.audit.log(
                        "web.searxng_search",
                        ok=False,
                        actor="mcp",
                        detail={
                            "origin": self.searxng_origin.origin_str,
                            "query_sha256_8": q_sha8,
                            "query_len": len(q),
                            "status_code": status_code,
                            "result_count": 0,
                            "stopped_reason": stop_reason,
                        },
                    )
                return {
                    "ok": False,
                    "action": "search",
                    "stopped": True,
                    "stopped_reason": "verification_or_rate_limit_detected",
                    "detail": stop_reason,
                    "status_code": status_code,
                    "results": [],
                }
            if status_code != 200:
                if self.audit is not None:
                    self.audit.log(
                        "web.searxng_search",
                        ok=False,
                        actor="mcp",
                        detail={
                            "origin": self.searxng_origin.origin_str,
                            "query_sha256_8": q_sha8,
                            "query_len": len(q),
                            "status_code": status_code,
                            "result_count": 0,
                            "stopped_reason": f"http_{status_code}",
                        },
                    )
                raise ToolError(f"SearXNG returned HTTP {status_code}")
            try:
                payload = json.loads(body_text)
            except json.JSONDecodeError as exc:
                raise ToolError(f"SearXNG returned invalid JSON: {exc}") from exc

            cap = max(1, min(_parse_int_arg(max_results, "max_results"), MAX_SEARCH_RESULTS))
            raw_items = payload.get("results", []) if isinstance(payload, dict) else []
            results: list[dict[str, Any]] = []
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                item_url = str(item.get("url") or "").strip()
                if not item_url:
                    continue
                results.append(
                    {
                        "title": redact_tool_output(str(item.get("title") or "")[:512], redactor=self.redactor)[:200],
                        "url": item_url[:1024],
                        "snippet": redact_tool_output(
                            str(item.get("content") or item.get("snippet") or "")[:1024],
                            redactor=self.redactor,
                        )[:400],
                        "engine": str(item.get("engine") or "")[:64],
                    }
                )
                if len(results) >= cap:
                    break
            if self.audit is not None:
                self.audit.log(
                    "web.searxng_search",
                    ok=True,
                    actor="mcp",
                    detail={
                        "origin": self.searxng_origin.origin_str,
                        "query_sha256_8": q_sha8,
                        "query_len": len(q),
                        "status_code": status_code,
                        "result_count": len(results),
                        "stopped_reason": None,
                    },
                )
            return {
                "ok": True,
                "action": "search",
                "query": q,
                "endpoint": urllib.parse.urlsplit(final_url).netloc,
                "count": len(results),
                "results": results,
            }

        # action == "fetch" (fail-closed if allowed_fetch_domains is empty — B8/S14; NEVER gets SearXNG origin)
        if not url or not str(url).strip():
            raise ToolError("web_research(action='fetch') requires 'url'")
        try:
            final_url, status_code, headers, raw, bytes_truncated = self._safe_get(
                str(url).strip(),
                allowed_domains=self.allowed_fetch_domains,
                require_allowed_domains=True,
                allowed_origin=None,
            )
        except WebPolicyError as exc:
            raise ToolError(f"web_policy_denied: {exc}") from exc
        except httpx.HTTPError as exc:
            raise ToolError(f"web_fetch_failed: {type(exc).__name__}: {exc}") from exc

        # O3: Decode including overlap window, redact BEFORE final truncation.
        body_text = raw.decode("utf-8", errors="replace")
        stop_reason = detect_verification_or_rate_limit(status_code, body_text, headers)
        if stop_reason is not None:
            return {
                "ok": False,
                "action": "fetch",
                "url": final_url,
                "status_code": status_code,
                "stopped": True,
                "stopped_reason": "verification_or_rate_limit_detected",
                "detail": stop_reason,
                "content": "",
            }
        if status_code >= 400:
            return {
                "ok": False,
                "action": "fetch",
                "url": final_url,
                "status_code": status_code,
                "error": f"http_error_{status_code}",
                "content": "",
            }

        content_type = headers.get("content-type", "")
        title, clean_text = extract_readable_text(body_text, content_type)
        char_cap = max(256, min(_parse_int_arg(max_chars, "max_chars"), MAX_TEXT_CHARS))
        text_truncated = bytes_truncated or (len(clean_text) > char_cap)
        # O3: Redact with extra margin before slicing to char_cap so boundary secrets are fully scrubbed.
        redacted_text = redact_tool_output(
            clean_text[: char_cap + _REDACT_OVERLAP_BYTES],
            redactor=self.redactor,
        )
        clean_text = redacted_text[:char_cap]
        title = redact_tool_output(title, redactor=self.redactor)
        return {
            "ok": True,
            "action": "fetch",
            "url": final_url,
            "status_code": status_code,
            "content_type": content_type.split(";", 1)[0].strip(),
            "title": title,
            "truncated": text_truncated,
            "content": clean_text,
        }
