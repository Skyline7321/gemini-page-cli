"""Read-only HTTP client for the local Block 7a native gateway (Spec 2.8-2.10, C15-C17).

Strict invariants:
- Loopback ONLY (127.0.0.1 / localhost / ::1); system HTTP proxies bypassed.
- Strictly read-only HTTP GET endpoints (`/health`, `/v1/catalog`, `/v1/perms`, `/v1/tasks/{id}/diff`).
- NEVER implements an MCP client and NEVER connects to `/mcp`.
- NEVER fabricates tool catalogs, permissions, or diffs when the gateway is unavailable
  or returns 501 `capability_unavailable`.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Dict, Optional
import urllib.error
import urllib.parse
import urllib.request


# Default local native gateway port (8787 is reserved for legacy GemBridge / rollback only).
DEFAULT_GATEWAY_BASE_URL = "http://127.0.0.1:8790"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@dataclass(frozen=True)
class GatewayHTTPResponse:
    ok: bool
    status_code: Optional[int]
    payload: Optional[Dict[str, Any]]
    error: Optional[str] = None
    network_error: bool = False


def resolve_gateway_base_url(configured_base_url: Optional[str]) -> str:
    """Resolve effective gateway base URL (defaults to local 7a gateway 127.0.0.1:8790)."""
    raw = (configured_base_url or "").strip() or DEFAULT_GATEWAY_BASE_URL
    return raw.rstrip("/")


def _assert_loopback_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
        raise ValueError(f"gateway URL must be loopback http(s), got {url!r}")


def http_get_json(url: str, *, timeout: float = 3.0) -> GatewayHTTPResponse:
    """Perform a direct loopback HTTP GET expecting a JSON object response."""
    try:
        _assert_loopback_url(url)
    except ValueError as exc:
        return GatewayHTTPResponse(
            ok=False,
            status_code=None,
            payload=None,
            error=str(exc),
            network_error=False,
        )

    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "application/json"},
    )
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read().decode("utf-8", "replace")
            try:
                data = json.loads(raw) if raw.strip() else {}
            except ValueError as exc:
                return GatewayHTTPResponse(
                    ok=False,
                    status_code=status,
                    payload=None,
                    error=f"invalid JSON from {url}: {exc}",
                    network_error=False,
                )
            if not isinstance(data, dict):
                return GatewayHTTPResponse(
                    ok=False,
                    status_code=status,
                    payload=None,
                    error=f"unexpected non-object JSON from {url}",
                    network_error=False,
                )
            return GatewayHTTPResponse(ok=True, status_code=status, payload=data)
    except urllib.error.HTTPError as exc:
        status = getattr(exc, "code", None)
        body_text = ""
        parsed: Optional[Dict[str, Any]] = None
        try:
            body_text = exc.read().decode("utf-8", "replace")
            if body_text.strip():
                candidate = json.loads(body_text)
                if isinstance(candidate, dict):
                    parsed = candidate
        except Exception:
            parsed = None
        err_msg = None
        if parsed and isinstance(parsed.get("error"), str):
            err_msg = parsed["error"]
        else:
            err_msg = f"HTTP {status}: {body_text[:200] or exc.reason}"
        return GatewayHTTPResponse(
            ok=False,
            status_code=status,
            payload=parsed,
            error=err_msg,
            network_error=False,
        )
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return GatewayHTTPResponse(
            ok=False,
            status_code=None,
            payload=None,
            error=str(exc),
            network_error=True,
        )


def fetch_health(health_url: str, *, timeout: float = 2.0) -> GatewayHTTPResponse:
    return http_get_json(health_url, timeout=timeout)


def fetch_catalog(base_url: Optional[str] = None, *, timeout: float = 3.0) -> GatewayHTTPResponse:
    root = resolve_gateway_base_url(base_url)
    return http_get_json(f"{root}/v1/catalog", timeout=timeout)


def fetch_perms(base_url: Optional[str] = None, *, timeout: float = 3.0) -> GatewayHTTPResponse:
    root = resolve_gateway_base_url(base_url)
    return http_get_json(f"{root}/v1/perms", timeout=timeout)


def fetch_task_diff(
    task_id: str,
    *,
    base_url: Optional[str] = None,
    path: Optional[str] = None,
    stat: bool = False,
    max_bytes: Optional[int] = None,
    cursor: Optional[str] = None,
    timeout: float = 5.0,
) -> GatewayHTTPResponse:
    root = resolve_gateway_base_url(base_url)
    encoded_task = urllib.parse.quote(task_id, safe="")
    params: Dict[str, str] = {}
    if path is not None:
        params["path"] = path
    if stat:
        params["stat"] = "true"
    if max_bytes is not None:
        params["max_bytes"] = str(int(max_bytes))
    if cursor is not None:
        params["cursor"] = cursor
    qs = urllib.parse.urlencode(params)
    url = f"{root}/v1/tasks/{encoded_task}/diff"
    if qs:
        url = f"{url}?{qs}"
    return http_get_json(url, timeout=timeout)
