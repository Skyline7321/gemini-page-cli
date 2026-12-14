"""Minimal CDP (Chrome DevTools Protocol) client (Windows-hardened).

Talks to a real Chrome/Chromium over its native DevTools endpoints:
- HTTP /json/* for version and target (tab) management (bypasses system proxies
  for 127.0.0.1 loopback so local proxies like Clash never break CDP)
- WebSocket per-target for page commands (Page/Runtime/DOM/Input/Fetch)
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request

import websocket


class CDPError(RuntimeError):
    pass


# Always bypass system/env HTTP proxies for local loopback CDP traffic.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

INTERNAL_URL_PREFIXES = ("devtools://", "chrome-extension://")
REGULAR_URL_PREFIXES = ("https://", "http://", "file://", "about:")


def _http(port, path, method="GET", host="127.0.0.1", timeout=10):
    url = f"http://{host}:{port}{path}"
    req = urllib.request.Request(url, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            if not raw:
                return {}
            try:
                return json.loads(raw)
            except ValueError:
                # /json/activate and /json/close answer in plain text.
                return {"text": raw}
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:200]
        except Exception:
            pass
        raise CDPError(f"CDP HTTP {e.code} on {url}: {body or e.reason}")
    except (urllib.error.URLError, OSError) as e:
        raise CDPError(
            f"cannot reach Chrome debug port {port} ({e}). "
            f"Is the browser running with --remote-debugging-port={port}?"
        )


def get_version(port, host="127.0.0.1"):
    data = _http(port, "/json/version", host=host)
    if not isinstance(data, dict):
        raise CDPError(f"unexpected /json/version payload from port {port}")
    return data


def get_browser_ws_url(port, host="127.0.0.1"):
    version = get_version(port, host=host)
    ws_url = version.get("webSocketDebuggerUrl")
    if not ws_url:
        raise CDPError(f"Chrome on port {port} did not expose browser webSocketDebuggerUrl")
    return ws_url


def _is_internal_target(target):
    url = target.get("url") or ""
    return url.startswith(INTERNAL_URL_PREFIXES)


def _is_regular_target(target):
    url = target.get("url") or ""
    return url.startswith(REGULAR_URL_PREFIXES)


def list_targets(port, include_internal=False, host="127.0.0.1"):
    """Return page targets from CDP /json/list (with /json fallback)."""
    try:
        raw = _http(port, "/json/list", host=host)
    except CDPError as first_err:
        # Older/custom Chromium builds sometimes only expose /json.
        if "HTTP 404" in str(first_err):
            raw = _http(port, "/json", host=host)
        else:
            raise
    if not isinstance(raw, list):
        raise CDPError(f"unexpected /json/list payload from port {port}: {type(raw).__name__}")
    pages = [t for t in raw if isinstance(t, dict) and t.get("type") == "page"]
    if include_internal:
        return pages
    return [
        t for t in pages
        if t.get("webSocketDebuggerUrl") and not _is_internal_target(t)
    ]


def find_target(
    port,
    target_id=None,
    url_contains=None,
    preferred_id=None,
    allow_fallback=True,
    host="127.0.0.1",
):
    """Resolve a page target with explicit, predictable fallback semantics.

    - Explicit target_id or url_contains NEVER silently falls back to another tab.
    - preferred_id (e.g. saved active_target) falls back only if allow_fallback=True,
      preferring regular http(s)/file/about pages over chrome:// internal pages.
    - Targets without webSocketDebuggerUrl are never selected.
    """
    targets = list_targets(port, include_internal=False, host=host)
    if not targets:
        raise CDPError(
            f"no attachable page targets on port {port}. "
            f"Open one with: tab new <url>"
        )

    if target_id:
        for t in targets:
            if t.get("id") == target_id:
                return t, False
        raise CDPError(f"target id not found (or not attachable): {target_id}")

    if url_contains:
        needle = url_contains.lower()
        for t in targets:
            if needle in (t.get("url") or "").lower():
                return t, False
        raise CDPError(f"no page target matching URL substring: {url_contains!r}")

    if preferred_id:
        for t in targets:
            if t.get("id") == preferred_id:
                return t, False
        if not allow_fallback:
            raise CDPError(
                f"saved active target {preferred_id} is no longer available "
                f"(use tab list / tab activate or omit --no-fallback)"
            )

    regular = [t for t in targets if _is_regular_target(t)]
    chosen = regular[0] if regular else targets[0]
    fell_back = bool(preferred_id and chosen.get("id") != preferred_id)
    return chosen, fell_back


def new_target(port, url="about:blank", host="127.0.0.1"):
    encoded = urllib.parse.quote(url, safe=":/?&=#%+-_.")
    # Newer Chrome/Chromium requires PUT for /json/new.
    try:
        return _http(port, f"/json/new?{encoded}", method="PUT", host=host)
    except CDPError:
        return _http(port, f"/json/new?{encoded}", method="GET", host=host)


def create_target_background(
    port,
    url="about:blank",
    *,
    host="127.0.0.1",
    new_window=False,
    left=None,
    top=None,
    width=None,
    height=None,
    window_state=None,
    timeout=15,
):
    """Create a page target via browser-level CDP Target.createTarget(background=true).

    Never calls /json/activate or Page.bringToFront, avoiding foreground focus steal.
    Returns the matching target dict from /json/list (with webSocketDebuggerUrl).
    """
    ws_url = get_browser_ws_url(port, host=host)
    params = {
        "url": url,
        "background": True,
        "newWindow": bool(new_window),
    }
    if left is not None:
        params["left"] = int(left)
    if top is not None:
        params["top"] = int(top)
    if width is not None:
        params["width"] = int(width)
    if height is not None:
        params["height"] = int(height)
    if window_state is not None:
        params["windowState"] = str(window_state)

    with PageSession(ws_url, timeout=timeout) as session:
        result = session.send("Target.createTarget", params, timeout=timeout)

    target_id = (result or {}).get("targetId")
    if not target_id:
        raise CDPError(f"Target.createTarget did not return targetId: {result!r}")

    deadline = time.time() + min(float(timeout), 5.0)
    while time.time() < deadline:
        targets = list_targets(port, include_internal=True, host=host)
        for t in targets:
            if t.get("id") == target_id and t.get("webSocketDebuggerUrl"):
                return t
        time.sleep(0.1)

    raise CDPError(f"created background target {target_id} did not appear in /json/list")


def close_target(port, target_id, host="127.0.0.1"):
    return _http(port, f"/json/close/{target_id}", host=host)


def activate_target(port, target_id, host="127.0.0.1"):
    return _http(port, f"/json/activate/{target_id}", host=host)


def close_browser(port, host="127.0.0.1", timeout=5):
    """Ask Chrome to shut down gracefully via browser-level CDP Browser.close."""
    ws_url = get_browser_ws_url(port, host=host)
    with PageSession(ws_url, timeout=timeout) as session:
        session.send("Browser.close", timeout=timeout)


def show_browser_window(
    port,
    *,
    host="127.0.0.1",
    url_contains="gemini.google.com",
    fallback_left=80,
    fallback_top=60,
    fallback_width=1280,
    fallback_height=900,
    timeout=5,
):
    """Bring an existing dedicated Chrome window cleanly onto the visible screen via CDP.

    Restores hidden/minimized windows and rescues off-screen (-32000,-32000) windows back to
    normal on-screen bounds without restarting Chrome or losing open tabs.
    Returns dict with target_id, window_id, and bounds.
    """
    try:
        ver = get_version(port, host=host)
        if "headlesschrome" in str((ver or {}).get("User-Agent") or "").lower():
            raise CDPError(f"Chrome on port {port} is running in headless mode and cannot be shown in-place")
    except CDPError as exc:
        if "headless mode" in str(exc):
            raise
    targets = list_targets(port, include_internal=False, host=host)
    if not targets:
        raise CDPError(f"no page targets available on port {port} to show")
    chosen = None
    if url_contains:
        needle = url_contains.lower()
        for t in targets:
            if needle in (t.get("url") or "").lower():
                chosen = t
                break
    if chosen is None:
        regular = [t for t in targets if _is_regular_target(t)]
        chosen = regular[0] if regular else targets[0]

    target_id = chosen["id"]
    ws_url = get_browser_ws_url(port, host=host)
    with PageSession(ws_url, timeout=timeout) as session:
        win_info = session.send("Browser.getWindowForTarget", {"targetId": target_id}, timeout=timeout)
        win_id = win_info.get("windowId")
        bounds = dict(win_info.get("bounds") or {})
        if win_id is None:
            raise CDPError(f"Browser.getWindowForTarget returned no windowId: {win_info!r}")
        if bounds.get("windowState") in ("minimized", "fullscreen"):
            session.send(
                "Browser.setWindowBounds",
                {"windowId": win_id, "bounds": {"windowState": "normal"}},
                timeout=timeout,
            )
            win_info = session.send("Browser.getWindowForTarget", {"targetId": target_id}, timeout=timeout)
            bounds = dict(win_info.get("bounds") or {})
        left = bounds.get("left")
        top = bounds.get("top")
        if (isinstance(left, (int, float)) and left < -1000) or (isinstance(top, (int, float)) and top < -1000):
            session.send(
                "Browser.setWindowBounds",
                {
                    "windowId": win_id,
                    "bounds": {
                        "windowState": "normal",
                        "left": int(fallback_left),
                        "top": int(fallback_top),
                        "width": int(bounds.get("width") or fallback_width),
                        "height": int(bounds.get("height") or fallback_height),
                    },
                },
                timeout=timeout,
            )
            win_info = session.send("Browser.getWindowForTarget", {"targetId": target_id}, timeout=timeout)
            bounds = dict(win_info.get("bounds") or {})
        session.send("Target.activateTarget", {"targetId": target_id}, timeout=timeout)
    return {"target_id": target_id, "window_id": win_id, "bounds": bounds}


class PageSession:
    """One WebSocket connection to a single page or browser CDP target."""

    def __init__(self, ws_url, timeout=30, on_event=None):
        # suppress_origin: Chrome 403s WebSocket handshakes carrying a
        # non-allowlisted Origin header; local DevTools clients send none.
        # http_no_proxy: bypass local HTTP/HTTPS proxies (e.g. Clash) for loopback.
        try:
            self.ws = websocket.create_connection(
                ws_url,
                timeout=timeout,
                suppress_origin=True,
                http_no_proxy=["127.0.0.1", "localhost", "::1"],
            )
        except Exception as e:
            raise CDPError(f"failed to open CDP WebSocket {ws_url}: {e}") from e
        self.ws_url = ws_url
        self.timeout = timeout
        self._next_id = 0
        self.fetch_block_types = None  # set of resourceTypes to fail (lite mode)
        self.event_handlers = [on_event] if on_event else []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass

    def send(self, method, params=None, timeout=None):
        self._next_id += 1
        msg_id = self._next_id
        payload = json.dumps({"id": msg_id, "method": method, "params": params or {}})
        try:
            self.ws.send(payload)
        except Exception as e:
            raise CDPError(f"failed to send {method}: {e}") from e
        deadline = time.time() + (timeout or self.timeout)
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise CDPError(f"timeout waiting for {method}")
            self.ws.settimeout(remaining)
            try:
                raw = self.ws.recv()
            except websocket.WebSocketTimeoutException:
                raise CDPError(f"timeout waiting for {method}")
            except (websocket.WebSocketException, OSError) as e:
                raise CDPError(f"CDP connection lost while waiting for {method}: {e}") from e
            msg = json.loads(raw)
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise CDPError(f"{method} failed: {msg['error']}")
                return msg.get("result", {})
            self._handle_event(msg)

    def poll_events(self, duration=0.1):
        """Drain incoming CDP events for up to duration seconds and return them."""
        events = []
        deadline = time.time() + duration
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            self.ws.settimeout(remaining)
            try:
                raw = self.ws.recv()
            except websocket.WebSocketTimeoutException:
                break
            except (websocket.WebSocketException, OSError) as e:
                raise CDPError(f"CDP connection lost while polling events: {e}") from e
            msg = json.loads(raw)
            if "method" in msg:
                events.append(msg)
                self._handle_event(msg)
        return events

    def _handle_event(self, msg):
        # Lite mode: fail blocked resource types, continue everything else.
        if msg.get("method") == "Fetch.requestPaused":
            p = msg["params"]
            rtype = p.get("resourceType", "")
            if self.fetch_block_types and rtype in self.fetch_block_types:
                self._notify(
                    "Fetch.failRequest",
                    {"requestId": p["requestId"], "errorReason": "BlockedByClient"},
                )
            else:
                self._notify("Fetch.continueRequest", {"requestId": p["requestId"]})
        for handler in self.event_handlers:
            handler(msg)

    def _notify(self, method, params):
        self._next_id += 1
        self.ws.send(json.dumps({"id": self._next_id, "method": method, "params": params}))

    def evaluate(self, expression, await_promise=False):
        result = self.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
        )
        if "exceptionDetails" in result:
            raise CDPError(f"page JS error: {result['exceptionDetails']}")
        return result.get("result", {}).get("value")

    def wait_for_load(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            state = self.evaluate("document.readyState")
            if state == "complete":
                return True
            time.sleep(0.25)
        return False
