"""E2E tests against real Chrome/Chromium via the installed cli-anything-chrome CLI."""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

FIXTURE_HTML = """<!DOCTYPE html>
<html><head><title>Fixture Page</title></head>
<body>
<h1>Chrome CLI Fixture</h1>
<p id="intro">The quick brown fox jumps over the lazy dog.</p>
<img id="pic" src="/pixel.png" width="8" height="8">
<a href="/other.html">Other page</a>
<a href="https://example.com">Example</a>
<form id="f">
  <input id="name" type="text" placeholder="Your name">
  <button id="go" type="button">Greet</button>
</form>
<p id="result"></p>
<script>
document.getElementById('go').addEventListener('click', () => {
  const v = document.getElementById('name').value;
  document.getElementById('result').textContent = 'Hello, ' + v + '!';
});
setTimeout(() => {
  const d = document.createElement('div');
  d.id = 'late'; d.textContent = 'late arrival';
  document.body.appendChild(d);
}, 500);
</script>
</body></html>"""

PIXEL_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000008000000080802000000"
    "4b6d29dc0000001349444154789c63f8cfcfd05f0313a30a460a465b01"
    "01559b3c8f0000000049454e44ae426082"
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/pixel.png"):
            body, ctype = PIXEL_PNG, "image/png"
        elif self.path.startswith("/other.html"):
            body, ctype = b"<html><head><title>Other</title></head><body>other</body></html>", "text/html"
        else:
            body, ctype = FIXTURE_HTML.encode(), "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _resolve_cli(name):
    path = shutil.which(name)
    if path:
        return [path]
    scripts_dir = os.path.dirname(sys.executable)
    for candidate in (f"{name}.exe", name):
        full = os.path.join(scripts_dir, candidate)
        if os.path.isfile(full):
            return [full]
    raise RuntimeError(f"{name} not found in PATH or {scripts_dir}. Install with: pip install -e packages/cli-anything-chrome")


CLI = _resolve_cli("cli-anything-chrome")


@pytest.fixture(scope="module")
def server():
    port = _pick_free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()


@pytest.fixture(scope="module")
def browser(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("chrome-e2e")
    port = _pick_free_port()
    env = dict(os.environ)
    env["CHROME_CLI_STATE"] = str(tmp / "state.json")
    env.pop("CHROME_CLI_PORT", None)
    run_cli(
        env,
        "browser",
        "start",
        "--headless",
        "--port",
        str(port),
        "--profile",
        str(tmp / "profile"),
    )
    yield env
    run_cli(env, "browser", "stop")


def run_cli(env, *args):
    result = subprocess.run(
        CLI + ["--json"] + list(args),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        env=env,
    )
    assert result.returncode == 0, f"CLI {args} failed: {result.stdout} {result.stderr}"
    return json.loads(result.stdout)


def test_browser_status(browser):
    data = run_cli(browser, "browser", "status")
    assert data["running"] is True
    assert "Chrome" in data["browser"] or "Chromium" in data["browser"]


def test_goto_title_and_text(browser, server):
    data = run_cli(browser, "goto", f"{server}/fixture.html")
    assert data["title"] == "Fixture Page"
    assert data["loaded"] is True
    body = run_cli(browser, "text")
    assert "quick brown fox" in body["text"]


def test_eval_and_tabs(browser, server):
    run_cli(browser, "goto", f"{server}/fixture.html")
    ev = run_cli(browser, "eval", "1 + 2 + 3")
    assert ev["value"] == 6
    run_cli(browser, "tab", "new", f"{server}/other.html")
    tabs = run_cli(browser, "tab", "list")
    assert len(tabs["tabs"]) == 2
    run_cli(browser, "tab", "activate", "0")
    run_cli(browser, "tab", "close", "1")
    tabs = run_cli(browser, "tab", "list")
    assert len(tabs["tabs"]) == 1


def test_fill_click_wait(browser, server):
    run_cli(browser, "goto", f"{server}/fixture.html")
    filled = run_cli(browser, "fill", "#name", "Sansheng")
    assert filled["value"] == "Sansheng"
    run_cli(browser, "click", "#go")
    run_cli(browser, "wait", "#result")
    result = run_cli(browser, "text", "--selector", "#result")
    assert result["text"] == "Hello, Sansheng!"
    late = run_cli(browser, "wait", "#late", "--timeout", "10")
    assert late["found"] == "#late"


def test_screenshot_and_pdf(browser, server, tmp_path):
    run_cli(browser, "goto", f"{server}/fixture.html")
    shot = str(tmp_path / "shot.png")
    data = run_cli(browser, "screenshot", shot)
    assert data["bytes"] > 1000
    with open(shot, "rb") as f:
        assert f.read(4) == b"\x89PNG"

    pdf_path = str(tmp_path / "page.pdf")
    pdata = run_cli(browser, "pdf", pdf_path)
    assert pdata["bytes"] > 500
    with open(pdf_path, "rb") as f:
        assert f.read(5) == b"%PDF-"
