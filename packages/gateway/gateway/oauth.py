"""OAuth 2.1 Authorization Server, RFC 9728 Protected Resource Metadata, and Bearer auth.

Design v0.2 & Block 7a requirements implemented here:
- OAuth metadata mounted at domain root:
  * GET /.well-known/oauth-authorization-server (RFC 8414)
  * GET /.well-known/oauth-protected-resource (root alias)
  * GET /.well-known/oauth-protected-resource/mcp (RFC 9728 §3.1)
- `resource` strictly equals `<public_base_url>/mcp` (RFC 8707 / RFC 9728).
- Mandatory PKCE S256 (rejects missing or plain code_challenge).
- Dynamic Client Registration (POST /oauth/register) with per-IP rate limit and exact redirect_uri check.
- Pairing code flow (XXXX-XXXX, 2 min TTL, single-use, local-only generation AFTER auth page opens).
- Refresh token does NOT rotate: returns the same refresh_token and extends its TTL in place.
- Token revocation endpoint: POST /oauth/revoke (RFC 7009); revoking a refresh token also revokes
  its linked access tokens.
- Master token discipline: constant-time comparison, failure lockout, never logged in plaintext.
"""
from __future__ import annotations

import base64
import html
import json
import re
import secrets
from typing import Any, Iterable, Optional
import urllib.parse

from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken, TokenVerifier
from starlette.authentication import AuthCredentials, AuthenticationBackend
from starlette.requests import HTTPConnection, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from .audit import AuditLogger
from .config import GatewayConfig
from .security import (
    AuthFailureLockout,
    SecretRedactor,
    SlidingWindowRateLimiter,
    client_ip_from_request,
    constant_time_equals,
    generate_opaque_secret,
    generate_pairing_code,
    hash_secret,
    is_direct_loopback_request,
    normalize_pairing_code,
    register_secret,
    token_fingerprint,
    verify_pkce_s256,
)
from .storage import (
    AccessTokenRecord,
    AuthCodeRecord,
    AuthRequestRecord,
    GatewayStorage,
    OAuthClientRecord,
    RefreshTokenRecord,
)

DEFAULT_SCOPE = "mcp:tools"
SUPPORTED_SCOPES = (DEFAULT_SCOPE,)
CONFIDENTIAL_AUTH_METHODS = ("client_secret_post", "client_secret_basic")
ALL_AUTH_METHODS = ("client_secret_post", "client_secret_basic", "none")
ALLOWED_DCR_REDIRECT_HOSTS = frozenset({"gemini.google.com", "127.0.0.1", "localhost", "::1"})


def _validate_scopes(
    raw_scope: Optional[str],
    *,
    allowed: Iterable[str] = SUPPORTED_SCOPES,
    default_if_empty: Optional[str] = DEFAULT_SCOPE,
) -> tuple[Optional[str], Optional[str]]:
    """Validate space-delimited scope string against supported and allowed scopes."""
    cleaned = (raw_scope or "").strip()
    if not cleaned:
        if default_if_empty is not None:
            cleaned = default_if_empty
        else:
            return None, "scope must be non-empty"
    if len(cleaned) > 256:
        return None, "scope exceeds maximum length"
    allowed_set = set(allowed) & set(SUPPORTED_SCOPES)
    parts = cleaned.split()
    deduped: list[str] = []
    for s in parts:
        if s not in allowed_set:
            return None, f"Unsupported or disallowed scope: {s!r}"
        if s not in deduped:
            deduped.append(s)
    if not deduped:
        return None, "scope must contain at least one valid scope"
    return " ".join(deduped), None


def _is_listed_dcr_host(uri: str) -> bool:
    host = (urllib.parse.urlsplit(uri).hostname or "").lower()
    if host in ALLOWED_DCR_REDIRECT_HOSTS:
        return True
    return host.endswith(".google.com")


def _oauth_error(
    error: str,
    description: str,
    *,
    status_code: int = 400,
    headers: Optional[dict[str, str]] = None,
) -> JSONResponse:
    hdrs = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    if headers:
        hdrs.update(headers)
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers=hdrs,
    )


def _validate_redirect_uri(uri: str) -> bool:
    if not isinstance(uri, str) or not uri.strip() or len(uri) > 2048:
        return False
    parsed = urllib.parse.urlsplit(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and parsed.netloc:
        return True
    if parsed.scheme == "http" and (parsed.hostname or "").lower() in (
        "127.0.0.1",
        "localhost",
        "::1",
    ):
        return True
    return False


_CSP_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_CSP_IPV6_RE = re.compile(r"^[0-9a-f:]+$")


def _extract_redirect_origin(redirect_uri: Optional[str]) -> Optional[str]:
    """Extract an exact, CSP-safe origin from a validated redirect_uri.

    Returns None when redirect_uri is missing, malformed, uses a disallowed
    scheme/host, contains userinfo/control characters, or has an invalid port,
    so callers fail closed to `form-action 'self'`.
    """
    if not isinstance(redirect_uri, str) or not redirect_uri or len(redirect_uri) > 2048:
        return None
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in redirect_uri):
        return None
    if not _validate_redirect_uri(redirect_uri):
        return None
    try:
        parsed = urllib.parse.urlsplit(redirect_uri)
        port = parsed.port
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if ":" in host:
        if not _CSP_IPV6_RE.fullmatch(host):
            return None
        formatted_host = f"[{host}]"
    else:
        if not _CSP_HOSTNAME_RE.fullmatch(host):
            return None
        formatted_host = host
    if port is not None:
        if not (1 <= port <= 65535):
            return None
        default_port = 443 if scheme == "https" else 80
        if port != default_port:
            return f"{scheme}://{formatted_host}:{port}"
    return f"{scheme}://{formatted_host}"


def _build_authorize_csp(redirect_uri: Optional[str]) -> str:
    """Build authorize-page CSP allowing form redirect to 'self' and exact redirect origin."""
    origin = _extract_redirect_origin(redirect_uri)
    form_action = f"'self' {origin}" if origin else "'self'"
    return f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}"


def _authorize_redirect_interstitial(url: str, *, title: str, message: str) -> HTMLResponse:
    """Return a 200 interstitial that navigates to the client redirect_uri.

    A bare 302 after the authorize form POST proved unreliable in the user's
    real Chrome window (approval succeeded server-side, navigation silently
    never happened, a second click then hit the consumed request). Meta
    refresh + a manual link are plain navigations, not form submissions, so
    they are not subject to form-action or form-intercepting extensions.
    """
    esc_url = html.escape(url, quote=True)
    page_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="0;url={esc_url}">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 520px; margin: 40px auto; padding: 0 16px; }}
    .box {{ border: 1px solid #d0d7de; border-radius: 8px; padding: 20px; }}
    a.btn {{ display: inline-block; padding: 10px 16px; margin-top: 12px; border: 1px solid #0969da; border-radius: 6px; color: #0969da; text-decoration: none; }}
  </style>
</head>
<body>
  <div class="box">
    <h2>{html.escape(title)}</h2>
    <p>{html.escape(message)}</p>
    <p>If you are not redirected automatically, click below to continue:</p>
    <a class="btn" href="{esc_url}">Continue</a>
  </div>
</body>
</html>
"""
    return HTMLResponse(
        page_html,
        status_code=200,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        },
    )

def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    merged = existing + [(k, v) for k, v in params.items() if v is not None]
    new_query = urllib.parse.urlencode(merged)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, new_query, "")
    )


def _parse_basic_auth(header_value: str) -> Optional[tuple[str, str]]:
    if not header_value.lower().startswith("basic "):
        return None
    raw_b64 = header_value[6:].strip()
    try:
        decoded = base64.b64decode(raw_b64).decode("utf-8")
    except Exception:
        return None
    if ":" not in decoded:
        return None
    cid, csec = decoded.split(":", 1)
    return urllib.parse.unquote_plus(cid), urllib.parse.unquote_plus(csec)


class GatewayOAuthService:
    """Complete OAuth 2.1 authorization server + metadata + pairing service."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        storage: GatewayStorage,
        master_token: str,
        audit: AuditLogger,
        dcr_limiter: SlidingWindowRateLimiter,
        lockout: AuthFailureLockout,
        authorize_ip_limiter: Optional[SlidingWindowRateLimiter] = None,
        authorize_client_limiter: Optional[SlidingWindowRateLimiter] = None,
        redactor: Optional[SecretRedactor] = None,
    ) -> None:
        self.config = config
        self.storage = storage
        self._master_token = master_token
        self.audit = audit
        self.dcr_limiter = dcr_limiter
        self.lockout = lockout
        self._redactor = redactor
        self.authorize_ip_limiter = authorize_ip_limiter or SlidingWindowRateLimiter(
            max_requests=config.authorize_rate_limit_per_min,
            window_s=60.0,
            clock=dcr_limiter._clock,
        )
        self.authorize_client_limiter = authorize_client_limiter or SlidingWindowRateLimiter(
            max_requests=config.authorize_rate_limit_per_min,
            window_s=60.0,
            clock=dcr_limiter._clock,
        )
        register_secret(master_token, pinned=True, redactor=self._redactor)

    def supported_auth_methods(self) -> list[str]:
        if self.config.allow_public_clients:
            return list(ALL_AUTH_METHODS)
        return list(CONFIDENTIAL_AUTH_METHODS)

    @property
    def issuer_url(self) -> str:
        return self.config.effective_base_url

    @property
    def resource_url(self) -> str:
        return self.config.resource_url

    @property
    def resource_metadata_url(self) -> str:
        return f"{self.issuer_url}/.well-known/oauth-protected-resource{self.config.mcp_path}"

    def authorization_server_metadata(self) -> dict[str, Any]:
        base = self.issuer_url
        methods = self.supported_auth_methods()
        return {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": methods,
            "revocation_endpoint_auth_methods_supported": methods,
            "scopes_supported": list(SUPPORTED_SCOPES),
        }

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource_url,
            "authorization_servers": [self.issuer_url],
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(SUPPORTED_SCOPES),
            "resource_name": self.config.server_name,
        }

    def mint_pairing_code(self, *, created_by: str = "cli") -> dict[str, Any]:
        """Generate a fresh single in-flight one-time pairing code (XXXX-XXXX, 2 min TTL).

        Only the SHA-256 hash is stored in SQLite; raw code is never logged.
        """
        code = generate_pairing_code()
        register_secret(code, redactor=self._redactor)
        register_secret(code.replace("-", ""), redactor=self._redactor)
        code_hash = hash_secret(code)
        expires_at = self.storage.create_pairing_code(
            code_hash=code_hash,
            ttl_s=self.config.pairing_code_ttl_s,
            created_by=created_by,
        )
        self.audit.log(
            "auth.pairing_created",
            ok=True,
            actor=created_by,
            detail={
                "ttl_s": self.config.pairing_code_ttl_s,
                "expires_at": int(expires_at),
            },
        )
        return {
            "code": code,
            "expires_in": self.config.pairing_code_ttl_s,
            "expires_at": int(expires_at),
        }

    # -- Metadata Endpoints --

    def _check_metadata_public_url(self, request: Request) -> Optional[Response]:
        """Refuse to emit loopback issuer/resource metadata to non-loopback or proxied callers (H-9)."""
        if self.config.public_base_url is not None:
            return None
        if is_direct_loopback_request(request):
            return None
        ip = client_ip_from_request(request)
        self.audit.log(
            "auth.metadata_misconfigured",
            ok=False,
            actor="system",
            ip=ip,
            detail={
                "path": request.url.path,
                "host": request.headers.get("host", ""),
                "reason": "public_base_url_not_configured",
            },
        )
        return _oauth_error(
            "misconfigured",
            "Gateway public_base_url (--public-url) is not configured for non-loopback or proxied metadata requests",
            status_code=503,
        )

    async def handle_as_metadata(self, request: Request) -> Response:
        misconf = self._check_metadata_public_url(request)
        if misconf is not None:
            return misconf
        return JSONResponse(
            self.authorization_server_metadata(),
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def handle_pr_metadata(self, request: Request) -> Response:
        misconf = self._check_metadata_public_url(request)
        if misconf is not None:
            return misconf
        return JSONResponse(
            self.protected_resource_metadata(),
            headers={"Cache-Control": "public, max-age=300"},
        )

    # -- Dynamic Client Registration (RFC 7591) --

    async def handle_register(self, request: Request) -> Response:
        ip = client_ip_from_request(request)
        if not self.dcr_limiter.allow(ip):
            self.audit.log("auth.dcr_rate_limited", ok=False, actor="dcr", ip=ip)
            return _oauth_error(
                "temporarily_unavailable",
                "Dynamic client registration rate limit exceeded",
                status_code=429,
                headers={"Retry-After": "60"},
            )

        try:
            payload = await request.json()
        except Exception:
            return _oauth_error("invalid_client_metadata", "Request body must be valid JSON")
        if not isinstance(payload, dict):
            return _oauth_error("invalid_client_metadata", "Request body must be a JSON object")

        raw_uris = payload.get("redirect_uris")
        if not isinstance(raw_uris, list) or not raw_uris or len(raw_uris) > 10:
            return _oauth_error(
                "invalid_redirect_uri",
                "redirect_uris must be a non-empty list (max 10)",
            )
        redirect_uris: list[str] = []
        for u in raw_uris:
            if not isinstance(u, str) or not _validate_redirect_uri(u):
                return _oauth_error(
                    "invalid_redirect_uri",
                    f"Invalid redirect_uri: {u!r}",
                )
            redirect_uris.append(u)

        auth_method = str(payload.get("token_endpoint_auth_method") or "client_secret_post")
        if auth_method not in self.supported_auth_methods():
            return _oauth_error(
                "invalid_client_metadata",
                f"Unsupported or disallowed token_endpoint_auth_method: {auth_method!r}",
            )

        grant_types = payload.get("grant_types") or ["authorization_code", "refresh_token"]
        if not isinstance(grant_types, list) or "authorization_code" not in grant_types:
            return _oauth_error("invalid_client_metadata", "grant_types must include authorization_code")

        response_types = payload.get("response_types") or ["code"]
        if not isinstance(response_types, list) or "code" not in response_types:
            return _oauth_error("invalid_client_metadata", "response_types must include code")

        client_name = str(payload.get("client_name") or "MCP Client")[:128]
        raw_scope = payload.get("scope")
        scope, scope_err = _validate_scopes(
            str(raw_scope) if raw_scope is not None else None,
            allowed=SUPPORTED_SCOPES,
            default_if_empty=DEFAULT_SCOPE,
        )
        if scope is None:
            return _oauth_error("invalid_scope", scope_err or "Unsupported scope")

        client_id = f"gw_cli_{secrets.token_hex(8)}"
        client_secret: Optional[str] = None
        client_secret_hash: Optional[str] = None
        if auth_method != "none":
            client_secret = generate_opaque_secret("gw_sec", 32)
            register_secret(client_secret, redactor=self._redactor)
            client_secret_hash = hash_secret(client_secret)

        now = self.storage.now()
        record = OAuthClientRecord(
            client_id=client_id,
            client_secret_hash=client_secret_hash,
            client_name=client_name,
            redirect_uris=tuple(redirect_uris),
            grant_types=tuple(str(g) for g in grant_types),
            response_types=tuple(str(r) for r in response_types),
            token_endpoint_auth_method=auth_method,
            scope=scope,
            created_at=now,
            created_ip=ip,
        )
        self.storage.create_client(record)
        unlisted_hosts = sorted(
            {
                (urllib.parse.urlsplit(u).hostname or "").lower()
                for u in redirect_uris
                if not _is_listed_dcr_host(u)
            }
        )
        if unlisted_hosts:
            self.audit.log(
                "auth.dcr_unlisted_redirect_domain",
                ok=True,
                actor=client_id,
                ip=ip,
                detail={"unlisted_hosts": unlisted_hosts},
            )
        self.audit.log(
            "auth.dcr_registered",
            ok=True,
            actor=client_id,
            ip=ip,
            detail={
                "client_id": client_id,
                "client_name": client_name,
                "auth_method": auth_method,
                "scope": scope,
                "redirect_uri_count": len(redirect_uris),
            },
        )

        body: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": int(now),
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": list(record.grant_types),
            "response_types": list(record.response_types),
            "token_endpoint_auth_method": auth_method,
            "scope": scope,
        }
        if client_secret is not None:
            body["client_secret"] = client_secret
            body["client_secret_expires_at"] = 0
        return JSONResponse(
            body,
            status_code=201,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    # -- Authorization Endpoint (GET consent page, POST approve/deny) --

    async def handle_authorize_get(self, request: Request) -> Response:
        ip = client_ip_from_request(request)
        if not self.authorize_ip_limiter.allow(ip):
            self.audit.log("auth.authorize_rate_limited", ok=False, actor="anonymous", ip=ip, detail={"scope": "ip"})
            return _oauth_error(
                "temporarily_unavailable",
                "Authorization page rate limit exceeded",
                status_code=429,
                headers={"Retry-After": "60"},
            )

        qp = request.query_params
        client_id = qp.get("client_id", "").strip()
        redirect_uri = qp.get("redirect_uri", "").strip()
        response_type = qp.get("response_type", "").strip()
        code_challenge = qp.get("code_challenge", "").strip()
        code_challenge_method = qp.get("code_challenge_method", "").strip()
        state = qp.get("state")
        raw_scope = qp.get("scope")
        resource = (qp.get("resource") or self.resource_url).strip()

        client = self.storage.get_client(client_id) if client_id else None
        if client is None:
            self.audit.log("auth.authorize_invalid", ok=False, actor=client_id or "unknown", ip=ip, detail={"reason": "unknown_client"})
            return _oauth_error("invalid_client", "Unknown client_id", status_code=400)

        if not self.authorize_client_limiter.allow(client.client_id):
            self.audit.log("auth.authorize_rate_limited", ok=False, actor=client.client_id, ip=ip, detail={"scope": "client"})
            return _oauth_error(
                "temporarily_unavailable",
                "Authorization page rate limit exceeded for client",
                status_code=429,
                headers={"Retry-After": "60"},
            )

        # Strict exact-match redirect_uri validation (OAuth 2.1)
        if not redirect_uri or redirect_uri not in client.redirect_uris:
            self.audit.log("auth.authorize_invalid", ok=False, actor=client_id, ip=ip, detail={"reason": "redirect_uri_mismatch"})
            return _oauth_error("invalid_request", "redirect_uri does not match registered URI", status_code=400)

        # From here on redirect_uri is trusted; errors may redirect to client
        if response_type != "code":
            return RedirectResponse(
                _append_query_params(
                    redirect_uri,
                    {"error": "unsupported_response_type", "state": state or ""},
                ),
                status_code=302,
            )

        if code_challenge_method != "S256" or len(code_challenge) < 43:
            return RedirectResponse(
                _append_query_params(
                    redirect_uri,
                    {
                        "error": "invalid_request",
                        "error_description": "PKCE S256 code_challenge is mandatory",
                        "state": state or "",
                    },
                ),
                status_code=302,
            )

        if resource != self.resource_url:
            return RedirectResponse(
                _append_query_params(
                    redirect_uri,
                    {
                        "error": "invalid_target",
                        "error_description": "resource must exactly match the /mcp URL",
                        "state": state or "",
                    },
                ),
                status_code=302,
            )

        # H-5: validate requested scope against SUPPORTED_SCOPES and client's registered scope
        client_allowed_scopes = client.scope.split() or list(SUPPORTED_SCOPES)
        scope, scope_err = _validate_scopes(
            raw_scope,
            allowed=client_allowed_scopes,
            default_if_empty=DEFAULT_SCOPE,
        )
        if scope is None:
            self.audit.log(
                "auth.authorize_invalid",
                ok=False,
                actor=client.client_id,
                ip=ip,
                detail={"reason": "invalid_scope", "requested_scope": raw_scope or ""},
            )
            err_params: dict[str, str] = {
                "error": "invalid_scope",
                "error_description": scope_err or "Unsupported scope",
            }
            if state is not None:
                err_params["state"] = state
            return RedirectResponse(_append_query_params(redirect_uri, err_params), status_code=302)

        now = self.storage.now()
        req_id = secrets.token_urlsafe(24)
        auth_req = AuthRequestRecord(
            req_id=req_id,
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            resource=resource,
            created_at=now,
            expires_at=now + self.config.auth_request_ttl_s,
            consumed_at=None,
        )
        self.storage.create_auth_request(auth_req)
        self.audit.log(
            "auth.authorize_page_opened",
            ok=True,
            actor=client.client_id,
            ip=ip,
            detail={"client_name": client.client_name, "scope": scope, "resource": resource},
        )

        page_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Authorize {html.escape(self.config.server_name)}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 520px; margin: 40px auto; padding: 0 16px; }}
    .box {{ border: 1px solid #d0d7de; border-radius: 8px; padding: 20px; }}
    .tip {{ background: #f6f8fa; border-left: 4px solid #0969da; padding: 10px 12px; margin: 14px 0; font-size: 14px; }}
    input[type=text] {{ width: 100%; padding: 10px; font-size: 18px; letter-spacing: 2px; box-sizing: border-box; }}
    button {{ padding: 10px 16px; margin-top: 12px; cursor: pointer; }}
  </style>
</head>
<body>
  <div class="box">
    <h2>{html.escape(self.config.server_name)}</h2>
    <p>Application <strong>{html.escape(client.client_name)}</strong> (<code>{html.escape(client.client_id)}</code>) requests MCP access to <code>{html.escape(resource)}</code>.</p>
    <p>Scope: <code>{html.escape(scope)}</code></p>
    <div class="tip">
      Generate a one-time pairing code <strong>now</strong> (valid for {self.config.pairing_code_ttl_s}s) on the host machine:<br>
      <code>gemini-gateway pair</code>
    </div>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="req_id" value="{html.escape(req_id)}">
      <label for="pairing_code">One-time Pairing Code (XXXX-XXXX)</label>
      <input id="pairing_code" name="pairing_code" type="text" autocomplete="one-time-code" placeholder="XXXX-XXXX" required>
      <div>
        <button type="submit" name="action" value="approve">Approve Access</button>
        <button type="submit" name="action" value="deny" formnovalidate>Deny</button>
      </div>
    </form>
  </div>
</body>
</html>
"""
        return HTMLResponse(
            page_html,
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": _build_authorize_csp(auth_req.redirect_uri),
                "X-Auth-Request-Id": req_id,
            },
        )

    async def handle_authorize_post(self, request: Request) -> Response:
        ip = client_ip_from_request(request)
        locked, retry_after = self.lockout.is_locked(ip, bucket="pairing")
        if locked:
            self.audit.log("auth.authorize_locked", ok=False, actor="anonymous", ip=ip, detail={"retry_after": retry_after})
            return _oauth_error(
                "temporarily_unavailable",
                "Too many failed authentication attempts; temporarily locked",
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        # H-14: audit warning if Origin header does not match expected origin
        origin = (request.headers.get("origin") or "").strip()
        if origin and origin != "null":
            expected_origins = {self.issuer_url}
            req_host = (request.headers.get("host") or "").strip()
            if req_host:
                expected_origins.add(f"{request.url.scheme}://{req_host}")
            if origin not in expected_origins:
                self.audit.log(
                    "auth.authorize_origin_mismatch",
                    ok=True,
                    actor="anonymous",
                    ip=ip,
                    detail={"origin": origin},
                )

        form = await request.form()
        req_id = str(form.get("req_id") or "").strip()
        action = str(form.get("action") or "approve").strip().lower()
        raw_pairing = str(form.get("pairing_code") or "").strip()
        raw_master = str(form.get("master_token") or "").strip()

        auth_req = self.storage.get_auth_request(req_id) if req_id else None
        if auth_req is None or auth_req.consumed_at is not None or auth_req.expires_at <= self.storage.now():
            return _oauth_error("invalid_request", "Authorization request is invalid or expired", status_code=400)

        if action == "deny":
            self.storage.consume_auth_request(req_id)
            self.audit.log("auth.authorize_denied", ok=True, actor=auth_req.client_id, ip=ip)
            params: dict[str, str] = {"error": "access_denied"}
            if auth_req.state is not None:
                params["state"] = auth_req.state
            return _authorize_redirect_interstitial(
                _append_query_params(auth_req.redirect_uri, params),
                title="Access denied",
                message="You denied the authorization request. Returning to the application...",
            )

        authorized_via: Optional[str] = None
        if raw_pairing:
            normalized = normalize_pairing_code(raw_pairing)
            if normalized and self.storage.consume_pairing_code(hash_secret(normalized)):
                register_secret(normalized, redactor=self._redactor)
                register_secret(normalized.replace("-", ""), redactor=self._redactor)
                authorized_via = "pairing_code"
        elif raw_master:
            if is_direct_loopback_request(request) and constant_time_equals(raw_master, self._master_token):
                authorized_via = "master_token"

        if authorized_via is None:
            triggered = self.lockout.record_failure(ip, bucket="pairing")
            self.audit.log(
                "auth.authorize_failed",
                ok=False,
                actor=auth_req.client_id,
                ip=ip,
                detail={"lockout_triggered": triggered},
            )
            return _oauth_error(
                "access_denied",
                "Invalid or expired pairing code",
                status_code=403,
            )

        consumed = self.storage.consume_auth_request(req_id)
        if consumed is None:
            return _oauth_error("invalid_request", "Authorization request already consumed or expired", status_code=400)

        self.lockout.record_success(ip, bucket="pairing")
        raw_code = generate_opaque_secret("gw_ac", 32)
        register_secret(raw_code, redactor=self._redactor)
        now = self.storage.now()
        self.storage.create_auth_code(
            AuthCodeRecord(
                code_hash=hash_secret(raw_code),
                client_id=consumed.client_id,
                redirect_uri=consumed.redirect_uri,
                scope=consumed.scope,
                code_challenge=consumed.code_challenge,
                code_challenge_method=consumed.code_challenge_method,
                resource=consumed.resource,
                created_at=now,
                expires_at=now + self.config.auth_code_ttl_s,
                used_at=None,
            )
        )
        self.audit.log(
            "auth.authorize_approved",
            ok=True,
            actor=consumed.client_id,
            ip=ip,
            detail={"via": authorized_via, "resource": consumed.resource},
        )
        redirect_params: dict[str, str] = {"code": raw_code}
        if consumed.state is not None:
            redirect_params["state"] = consumed.state
        return _authorize_redirect_interstitial(
            _append_query_params(consumed.redirect_uri, redirect_params),
            title="Approved",
            message="Authorization approved. Returning to the application...",
        )

    # -- Client Authentication Helper --

    async def _parse_form_only(self, request: Request) -> tuple[Optional[dict[str, str]], Optional[str]]:
        """Parse strictly application/x-www-form-urlencoded request bodies (RFC 6749 §4 / H-13)."""
        raw_ct = (request.headers.get("content-type") or "").strip()
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        if media_type != "application/x-www-form-urlencoded":
            return None, "Content-Type must be application/x-www-form-urlencoded"
        try:
            form = await request.form()
            return {str(k): str(v) for k, v in form.items()}, None
        except Exception:
            return None, "Malformed form-urlencoded request body"

    def _authenticate_client(
        self,
        request: Request,
        params: dict[str, str],
    ) -> tuple[Optional[OAuthClientRecord], Optional[str]]:
        basic = _parse_basic_auth(request.headers.get("authorization") or "")
        if basic is not None:
            client_id, client_secret = basic
        else:
            client_id = (params.get("client_id") or "").strip()
            client_secret = params.get("client_secret") or ""

        if not client_id:
            return None, "missing_client_id"
        client = self.storage.get_client(client_id)
        if client is None:
            return None, "unknown_client"

        if client.token_endpoint_auth_method == "none":
            if not self.config.allow_public_clients:
                return None, "public_clients_disabled"
            return client, None

        if not client_secret or not client.client_secret_hash:
            return None, "missing_client_secret"
        if not constant_time_equals(hash_secret(client_secret), client.client_secret_hash):
            return None, "invalid_client_secret"
        return client, None

    # -- Token Endpoint (POST /oauth/token) --

    async def handle_token(self, request: Request) -> Response:
        ip = client_ip_from_request(request)
        params, form_err = await self._parse_form_only(request)
        if params is None:
            return _oauth_error("invalid_request", form_err or "Form-urlencoded body required")

        grant_type = (params.get("grant_type") or "").strip()

        client, err = self._authenticate_client(request, params)
        if client is None:
            locked, retry_after = self.lockout.is_locked(ip, bucket="client_auth")
            if locked:
                return _oauth_error(
                    "temporarily_unavailable",
                    "Temporarily locked due to repeated authentication failures",
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
            self.lockout.record_failure(ip, bucket="client_auth")
            self.audit.log(
                "auth.token_client_rejected",
                ok=False,
                actor=params.get("client_id", "unknown"),
                ip=ip,
                detail={"reason": err},
            )
            return _oauth_error("invalid_client", "Client authentication failed", status_code=401)

        if grant_type == "authorization_code":
            locked_ip, retry_ip = self.lockout.is_locked(ip, bucket="client_auth")
            if locked_ip:
                return _oauth_error(
                    "temporarily_unavailable",
                    "Temporarily locked due to repeated authentication failures",
                    status_code=429,
                    headers={"Retry-After": str(retry_ip)},
                )
            locked_cli, retry_cli = self.lockout.is_locked(f"client:{client.client_id}", bucket="client_auth")
            if locked_cli:
                return _oauth_error(
                    "temporarily_unavailable",
                    "Temporarily locked due to repeated authentication failures",
                    status_code=429,
                    headers={"Retry-After": str(retry_cli)},
                )
            return self._handle_authorization_code_grant(client, params, ip)

        if grant_type == "refresh_token":
            # H-1: Refresh bucket is separated from /mcp bearer lockout.
            # Confidential authenticated clients also bypass IP-level client_auth lockout so a
            # tunnel-shared IP flood cannot block a legitimate authenticated client's refresh.
            if client.token_endpoint_auth_method == "none":
                locked_ip, retry_ip = self.lockout.is_locked(ip, bucket="client_auth")
                if locked_ip:
                    return _oauth_error(
                        "temporarily_unavailable",
                        "Temporarily locked due to repeated authentication failures",
                        status_code=429,
                        headers={"Retry-After": str(retry_ip)},
                    )
            locked_rt, retry_rt = self.lockout.is_locked(f"client:{client.client_id}", bucket="refresh")
            if locked_rt:
                return _oauth_error(
                    "temporarily_unavailable",
                    "Temporarily locked due to repeated refresh failures",
                    status_code=429,
                    headers={"Retry-After": str(retry_rt)},
                )
            return self._handle_refresh_token_grant(client, params, ip)

        return _oauth_error("unsupported_grant_type", f"Unsupported grant_type: {grant_type!r}")

    def _handle_authorization_code_grant(
        self,
        client: OAuthClientRecord,
        params: dict[str, str],
        ip: str,
    ) -> Response:
        raw_code = (params.get("code") or "").strip()
        redirect_uri = (params.get("redirect_uri") or "").strip()
        code_verifier = (params.get("code_verifier") or "").strip()
        resource = (params.get("resource") or "").strip()

        if not raw_code or not redirect_uri or not code_verifier:
            return _oauth_error("invalid_request", "code, redirect_uri, and code_verifier are required")

        # H-14: Validate BEFORE atomic consumption so wrong client/redirect/PKCE cannot burn a live code.
        code_hash = hash_secret(raw_code)
        code_rec = self.storage.get_auth_code(code_hash)
        now = self.storage.now()
        if code_rec is None or code_rec.used_at is not None or code_rec.expires_at <= now:
            self.lockout.record_failure(ip, bucket="client_auth")
            self.lockout.record_failure(f"client:{client.client_id}", bucket="client_auth")
            self.audit.log("auth.token_code_rejected", ok=False, actor=client.client_id, ip=ip, detail={"reason": "invalid_or_reused_code"})
            return _oauth_error("invalid_grant", "Authorization code is invalid, expired, or already used")

        if code_rec.client_id != client.client_id:
            self.lockout.record_failure(ip, bucket="client_auth")
            self.lockout.record_failure(f"client:{client.client_id}", bucket="client_auth")
            self.audit.log("auth.token_code_rejected", ok=False, actor=client.client_id, ip=ip, detail={"reason": "client_mismatch"})
            return _oauth_error("invalid_grant", "Authorization code does not belong to this client")

        if code_rec.redirect_uri != redirect_uri:
            self.lockout.record_failure(ip, bucket="client_auth")
            self.lockout.record_failure(f"client:{client.client_id}", bucket="client_auth")
            self.audit.log("auth.token_code_rejected", ok=False, actor=client.client_id, ip=ip, detail={"reason": "redirect_uri_mismatch"})
            return _oauth_error("invalid_grant", "redirect_uri mismatch")

        if resource and resource != code_rec.resource:
            self.audit.log("auth.token_code_rejected", ok=False, actor=client.client_id, ip=ip, detail={"reason": "resource_mismatch"})
            return _oauth_error("invalid_target", "resource does not match authorized resource")

        if not verify_pkce_s256(code_verifier, code_rec.code_challenge):
            self.lockout.record_failure(ip, bucket="client_auth")
            self.lockout.record_failure(f"client:{client.client_id}", bucket="client_auth")
            self.audit.log("auth.token_code_rejected", ok=False, actor=client.client_id, ip=ip, detail={"reason": "pkce_failed"})
            return _oauth_error("invalid_grant", "PKCE verification failed")

        validated_scope, scope_err = _validate_scopes(
            code_rec.scope,
            allowed=SUPPORTED_SCOPES,
            default_if_empty=None,
        )
        if validated_scope is None:
            return _oauth_error("invalid_scope", scope_err or "Invalid scope")

        # Atomic single-use consumption happens LAST (after all validations succeed)
        consumed = self.storage.consume_auth_code(code_hash)
        if consumed is None:
            self.lockout.record_failure(ip, bucket="client_auth")
            self.lockout.record_failure(f"client:{client.client_id}", bucket="client_auth")
            self.audit.log("auth.token_code_rejected", ok=False, actor=client.client_id, ip=ip, detail={"reason": "concurrent_or_reused_code"})
            return _oauth_error("invalid_grant", "Authorization code is invalid, expired, or already used")

        now = self.storage.now()
        raw_refresh = generate_opaque_secret("gw_rt", 32)
        register_secret(raw_refresh, redactor=self._redactor)
        refresh_hash = hash_secret(raw_refresh)
        refresh_id = f"rt_{secrets.token_hex(6)}"
        abs_expiry = now + self.config.refresh_token_absolute_ttl_s
        self.storage.create_refresh_token(
            RefreshTokenRecord(
                token_hash=refresh_hash,
                token_id=refresh_id,
                client_id=client.client_id,
                scope=validated_scope,
                resource=consumed.resource,
                created_at=now,
                last_used_at=None,
                expires_at=min(now + self.config.refresh_token_ttl_s, abs_expiry),
                revoked_at=None,
                absolute_expires_at=abs_expiry,
            ),
            max_active_per_client=self.config.max_active_refresh_tokens_per_client,
        )

        raw_access = generate_opaque_secret("gw_at", 32)
        register_secret(raw_access, redactor=self._redactor)
        access_id = f"at_{secrets.token_hex(6)}"
        self.storage.create_access_token(
            AccessTokenRecord(
                token_hash=hash_secret(raw_access),
                token_id=access_id,
                client_id=client.client_id,
                scope=validated_scope,
                resource=consumed.resource,
                refresh_token_hash=refresh_hash,
                created_at=now,
                expires_at=now + self.config.access_token_ttl_s,
                revoked_at=None,
            )
        )
        self.lockout.record_success(ip, bucket="client_auth")
        self.lockout.record_success(f"client:{client.client_id}", bucket="client_auth")
        self.audit.log(
            "auth.token_issued",
            ok=True,
            actor=client.client_id,
            ip=ip,
            detail={
                "grant_type": "authorization_code",
                "token_id": access_id,
                "refresh_token_id": refresh_id,
                "resource": consumed.resource,
                "scope": validated_scope,
                "refresh_absolute_expires_at": int(abs_expiry),
            },
        )
        return JSONResponse(
            {
                "access_token": raw_access,
                "token_type": "Bearer",
                "expires_in": self.config.access_token_ttl_s,
                "refresh_token": raw_refresh,
                "scope": validated_scope,
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    def _handle_refresh_token_grant(
        self,
        client: OAuthClientRecord,
        params: dict[str, str],
        ip: str,
    ) -> Response:
        raw_refresh = (params.get("refresh_token") or "").strip()
        resource = (params.get("resource") or "").strip()
        raw_scope = params.get("scope")
        if not raw_refresh:
            return _oauth_error("invalid_request", "refresh_token is required")

        refresh_hash = hash_secret(raw_refresh)
        rt = self.storage.get_refresh_token(refresh_hash)
        now = self.storage.now()
        if (
            rt is None
            or rt.revoked_at is not None
            or rt.expires_at <= now
            or (rt.absolute_expires_at > 0 and rt.absolute_expires_at <= now)
        ):
            self.lockout.record_failure(f"client:{client.client_id}", bucket="refresh")
            self.audit.log(
                "auth.token_refresh_rejected",
                ok=False,
                actor=client.client_id,
                ip=ip,
                detail={"reason": "invalid_revoked_or_expired"},
            )
            return _oauth_error("invalid_grant", "Refresh token is invalid, revoked, or expired")

        if rt.client_id != client.client_id:
            self.lockout.record_failure(f"client:{client.client_id}", bucket="refresh")
            self.audit.log(
                "auth.token_refresh_rejected",
                ok=False,
                actor=client.client_id,
                ip=ip,
                detail={"reason": "client_mismatch"},
            )
            return _oauth_error("invalid_grant", "Refresh token does not belong to this client")

        if resource and resource != rt.resource:
            return _oauth_error("invalid_target", "resource does not match token resource")

        # H-5: optional scope narrowing on refresh (never widening)
        rt_allowed_scopes = rt.scope.split() or list(SUPPORTED_SCOPES)
        if raw_scope is not None and raw_scope.strip():
            effective_scope, scope_err = _validate_scopes(
                raw_scope,
                allowed=rt_allowed_scopes,
                default_if_empty=None,
            )
            if effective_scope is None:
                return _oauth_error("invalid_scope", scope_err or "Requested scope exceeds granted scope")
        else:
            effective_scope, scope_err = _validate_scopes(
                rt.scope,
                allowed=SUPPORTED_SCOPES,
                default_if_empty=None,
            )
            if effective_scope is None:
                return _oauth_error("invalid_scope", scope_err or "Invalid scope")

        # Design v0.2 / Google Persistent Linking discipline + H-6 absolute ceiling:
        # DO NOT rotate refresh_token; extend its expiry in place, clamped to absolute_expires_at.
        new_rt_expiry = now + self.config.refresh_token_ttl_s
        effective_rt_expiry = self.storage.extend_refresh_token(refresh_hash, new_expires_at=new_rt_expiry)
        if effective_rt_expiry is None:
            return _oauth_error("invalid_grant", "Refresh token is no longer active")

        raw_access = generate_opaque_secret("gw_at", 32)
        register_secret(raw_access, redactor=self._redactor)
        register_secret(raw_refresh, redactor=self._redactor)
        access_id = f"at_{secrets.token_hex(6)}"
        self.storage.create_access_token(
            AccessTokenRecord(
                token_hash=hash_secret(raw_access),
                token_id=access_id,
                client_id=client.client_id,
                scope=effective_scope,
                resource=rt.resource,
                refresh_token_hash=refresh_hash,
                created_at=now,
                expires_at=now + self.config.access_token_ttl_s,
                revoked_at=None,
            )
        )
        self.lockout.record_success(f"client:{client.client_id}", bucket="refresh")
        self.audit.log(
            "auth.token_refreshed",
            ok=True,
            actor=client.client_id,
            ip=ip,
            detail={
                "token_id": access_id,
                "refresh_token_id": rt.token_id,
                "refresh_rotated": False,
                "refresh_expires_at": int(effective_rt_expiry),
                "refresh_absolute_expires_at": int(rt.absolute_expires_at),
                "scope": effective_scope,
                "resource": rt.resource,
            },
        )
        return JSONResponse(
            {
                "access_token": raw_access,
                "token_type": "Bearer",
                "expires_in": self.config.access_token_ttl_s,
                "refresh_token": raw_refresh,
                "scope": effective_scope,
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    # -- Revocation Endpoint (POST /oauth/revoke, RFC 7009) --

    async def handle_revoke(self, request: Request) -> Response:
        ip = client_ip_from_request(request)
        params, form_err = await self._parse_form_only(request)
        if params is None:
            return _oauth_error("invalid_request", form_err or "Form-urlencoded body required")
        raw_token = (params.get("token") or "").strip()
        if not raw_token:
            return _oauth_error("invalid_request", "token parameter is required")

        # Allow authentication as either the registered OAuth client OR the master operator token.
        actor = "anonymous"
        scope_client_id: Optional[str] = None
        auth_header = request.headers.get("authorization") or ""
        if auth_header.lower().startswith("bearer "):
            bearer = auth_header[7:].strip()
            if constant_time_equals(bearer, self._master_token):
                actor = "master"
                scope_client_id = None
            else:
                return _oauth_error("invalid_client", "Invalid bearer credential", status_code=401)
        else:
            client, err = self._authenticate_client(request, params)
            if client is None:
                self.lockout.record_failure(ip, bucket="client_auth")
                self.audit.log("auth.revoke_rejected", ok=False, actor=params.get("client_id", "unknown"), ip=ip, detail={"reason": err})
                return _oauth_error("invalid_client", "Client authentication failed", status_code=401)
            actor = client.client_id
            scope_client_id = client.client_id

        kind, token_id, revoked_access_count = self.storage.revoke_token(
            hash_secret(raw_token),
            client_id=scope_client_id,
        )
        self.audit.log(
            "auth.token_revoked",
            ok=True,
            actor=actor,
            ip=ip,
            detail={
                "revoked_kind": kind or "not_found",
                "token_id": token_id,
                "revoked_access_count": revoked_access_count,
                "token_fingerprint": token_fingerprint(raw_token),
            },
        )
        # RFC 7009 §2.2: always return 200 OK even if token was already invalid/unknown
        return JSONResponse(
            {"revoked": True},
            status_code=200,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    def routes(self) -> list[Route]:
        pr_mcp_path = f"/.well-known/oauth-protected-resource{self.config.mcp_path}"
        return [
            Route(
                "/.well-known/oauth-authorization-server",
                endpoint=self.handle_as_metadata,
                methods=["GET"],
            ),
            Route(
                "/.well-known/oauth-protected-resource",
                endpoint=self.handle_pr_metadata,
                methods=["GET"],
            ),
            Route(
                pr_mcp_path,
                endpoint=self.handle_pr_metadata,
                methods=["GET"],
            ),
            Route("/oauth/register", endpoint=self.handle_register, methods=["POST"]),
            Route("/oauth/authorize", endpoint=self.handle_authorize_get, methods=["GET"]),
            Route("/oauth/authorize", endpoint=self.handle_authorize_post, methods=["POST"]),
            Route("/oauth/token", endpoint=self.handle_token, methods=["POST"]),
            Route("/oauth/revoke", endpoint=self.handle_revoke, methods=["POST"]),
        ]


class GatewayTokenVerifier(TokenVerifier):
    """Official MCP SDK TokenVerifier backed by GatewayStorage + master token."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        storage: GatewayStorage,
        master_token: str,
    ) -> None:
        self.config = config
        self.storage = storage
        self._master_token = master_token

    async def verify_token_detailed(self, token: str) -> tuple[AccessToken | None, str]:
        """Verify bearer token and distinguish 'expired' from 'invalid'/'revoked' (H-1)."""
        if not token:
            return None, "invalid"
        if self.config.allow_master_token_bearer and constant_time_equals(token, self._master_token):
            return (
                AccessToken(
                    token=token,
                    client_id="master",
                    scopes=list(SUPPORTED_SCOPES),
                    expires_at=None,
                    resource=self.config.resource_url,
                ),
                "ok",
            )

        rec = self.storage.get_access_token(hash_secret(token))
        if rec is None:
            return None, "invalid"
        if rec.revoked_at is not None:
            return None, "revoked"
        now = self.storage.now()
        if rec.expires_at <= now:
            return None, "expired"
        if rec.resource != self.config.resource_url:
            return None, "resource_mismatch"
        scopes = [s for s in rec.scope.split() if s] or list(SUPPORTED_SCOPES)
        return (
            AccessToken(
                token=token,
                client_id=rec.client_id,
                scopes=scopes,
                expires_at=int(rec.expires_at),
                resource=rec.resource,
            ),
            "ok",
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        tok, _ = await self.verify_token_detailed(token)
        return tok


class AuditedBearerAuthBackend(AuthenticationBackend):
    """Starlette AuthenticationBackend with audit logging and separated bearer lockout."""

    def __init__(
        self,
        *,
        verifier: GatewayTokenVerifier,
        audit: AuditLogger,
        lockout: AuthFailureLockout,
        mcp_path: str = "/mcp",
    ) -> None:
        self.verifier = verifier
        self.audit = audit
        self.lockout = lockout
        self.mcp_path = mcp_path

    async def authenticate(self, conn: HTTPConnection):
        # Only verify Bearer tokens and enforce bearer lockout on the protected MCP endpoint
        if conn.url.path != self.mcp_path:
            return None

        ip = client_ip_from_request(conn)
        locked, retry_after = self.lockout.is_locked(ip, bucket="bearer")
        if locked:
            conn.scope["_gateway_locked_retry_after"] = retry_after
            return None

        auth_header = conn.headers.get("authorization")
        if not auth_header or not auth_header.lower().startswith("bearer "):
            return None

        raw_token = auth_header[7:].strip()
        auth_info, reason = await self.verifier.verify_token_detailed(raw_token)
        if auth_info is None:
            # H-1: Expired legitimate tokens MUST NOT count toward failure lockout!
            triggered = False
            if reason != "expired":
                triggered = self.lockout.record_failure(ip, bucket="bearer")
            self.audit.log(
                "auth.bearer_rejected",
                ok=False,
                actor="anonymous",
                ip=ip,
                detail={
                    "path": conn.url.path,
                    "reason": reason,
                    "token_fingerprint": token_fingerprint(raw_token),
                    "lockout_triggered": triggered,
                },
            )
            return None

        self.lockout.record_success(ip, bucket="bearer")
        return AuthCredentials(auth_info.scopes), AuthenticatedUser(auth_info)


class GatewayRequireAuthMiddleware:
    """ASGI wrapper around /mcp enforcing Bearer auth, RFC 9728 WWW-Authenticate, and IP lockout."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        required_scopes: list[str],
        resource_metadata_url: str,
        audit: AuditLogger,
        lockout: AuthFailureLockout,
    ) -> None:
        self.app = app
        self.required_scopes = required_scopes
        self.resource_metadata_url = resource_metadata_url
        self.audit = audit
        self.lockout = lockout

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        ip = str(client[0]) if client else "unknown"
        pre_locked_retry = scope.get("_gateway_locked_retry_after")
        if pre_locked_retry is not None:
            await self._send_json(
                send,
                status_code=429,
                payload={"error": "temporarily_unavailable", "error_description": "Temporarily locked due to auth failures"},
                extra_headers=[(b"retry-after", str(pre_locked_retry).encode("ascii"))],
            )
            return

        user = scope.get("user")
        if not isinstance(user, AuthenticatedUser):
            headers_dict = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            if not headers_dict.get("authorization"):
                self.audit.log(
                    "auth.unauthenticated_mcp_rejected",
                    ok=False,
                    actor="anonymous",
                    ip=ip,
                    detail={"path": scope.get("path", "/mcp")},
                )
            www_auth = (
                f'Bearer error="invalid_token", '
                f'error_description="Authentication required", '
                f'resource_metadata="{self.resource_metadata_url}"'
            )
            await self._send_json(
                send,
                status_code=401,
                payload={"error": "invalid_token", "error_description": "Authentication required"},
                extra_headers=[(b"www-authenticate", www_auth.encode("utf-8"))],
            )
            return

        creds = scope.get("auth")
        for req_scope in self.required_scopes:
            if creds is None or req_scope not in creds.scopes:
                www_auth = (
                    f'Bearer error="insufficient_scope", '
                    f'error_description="Required scope: {req_scope}", '
                    f'resource_metadata="{self.resource_metadata_url}"'
                )
                await self._send_json(
                    send,
                    status_code=403,
                    payload={"error": "insufficient_scope", "error_description": f"Required scope: {req_scope}"},
                    extra_headers=[(b"www-authenticate", www_auth.encode("utf-8"))],
                )
                return

        await self.app(scope, receive, send)

    async def _send_json(
        self,
        send: Send,
        *,
        status_code: int,
        payload: dict[str, Any],
        extra_headers: Optional[list[tuple[bytes, bytes]]] = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})
