# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The interface in a real browser: Chrome or Chromium without a window, with the files of novashield/web and invented
answers instead of the API. Waiting costs nothing: the page has a clock of its own that jumps to the next timer."""
import functools
import glob
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import novashield

WEB = Path(novashield.__file__).resolve().parent / "web"
TYPES = {".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".json": "application/json", ".png": "image/png"}
# api: "GET /hosts" -> the answer, or a function (body, query) that returns it. calls: what the page has asked for
PAGE = """
const calls = [], asked = (key) => calls.filter(([k]) => k === key).map(([, body]) => body);
const $ = (css) => document.querySelector(css), $$ = (css) => [...document.querySelectorAll(css)];
const text = (css) => $$(css).map((e) => e.innerText.replace(/\\s+/g, " ").trim());
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const go = async (hash) => { location.hash = hash; await wait(200); };
const set = (css, value) => { const e = $(css); e.focus(); if (e.type === "checkbox") e.checked = value; else e.value = value; for (const n of ["input", "change"]) e.dispatchEvent(new Event(n, { bubbles: true })); };
const sys = (id, name, more = {}) => ({ id, name, kind: "linux", address: "192.0.2." + id, port: 22, username: "novashield", sudo_mode: "nopasswd", status: "online",
  enabled: true, tags: [], options: { access: { mode: "gate", tier: "manage" } }, facts: {}, expected_ports: [], web_urls: [], categories: {}, credential_id: 1, notes: "", ...more });
const refuse = (status, detail) => { throw Object.assign(new Error(detail), { status }); };
const api = { "GET /status": { version: "0.0.1", source_url: "https://example.com", support_url: "https://example.com", admin_networks_set: true, update: {} },
  "GET /auth/me": { id: 1, username: "admin", role: "admin" }, "GET /ai/actions": [], "GET /dashboard": {}, "GET /credentials": [], "GET /integrations": {}, ...API };
window.fetch = async (url, init = {}) => {
  const u = new URL(url, location.href), key = `${init.method || "GET"} ${u.pathname.replace(/^\\/api/, "")}`, body = init.body ? JSON.parse(init.body) : null;
  calls.push([key, body]);
  let status = 200, data;
  try { data = typeof api[key] === "function" ? await api[key](body, u.searchParams) : key in api ? api[key] : refuse(404, `no answer for ${key}`); } catch (e) { status = e.status || 500; data = { detail: e.message }; }
  return new Response(JSON.stringify(data), { status });
};
const wide = () => document.documentElement.scrollWidth - innerWidth;
addEventListener("load", async () => {
  const problems = []; addEventListener("error", (e) => problems.push(e.message)); addEventListener("unhandledrejection", (e) => problems.push(String(e.reason)));
  let out;
  try { await wait(200); out = await (async () => { STEPS })(); } catch (e) { problems.push(String(e.stack || e)); }
  const pre = top.document.createElement("pre"); pre.id = "result"; pre.textContent = JSON.stringify({ out: out === undefined ? null : out, problems }); top.document.body.append(pre);
});
"""


@functools.cache
def browser() -> str:
    """A browser that starts here, or the tests that need one are skipped."""
    names = [os.environ.get("CHROME", ""), "google-chrome", "chromium", "chromium-browser"]
    cached = [p for d in ("/opt/pw-browsers", str(Path.home() / ".cache/ms-playwright")) for p in sorted(glob.glob(f"{d}/chromium-*/chrome-linux*/chrome"))]
    for exe in [p for p in (shutil.which(n) for n in names if n) if p] + cached:
        if "<p>ready</p>" in dump(exe, "data:text/html,<p>ready</p>"):
            return exe
    pytest.skip("no Chrome or Chromium that starts here")


def dump(exe: str, url: str, budget: int = 1000) -> str:
    """The page as it is after so many milliseconds of its own clock."""
    with tempfile.TemporaryDirectory(prefix="novashield-browser-", ignore_cleanup_errors=True) as profile:
        cmd = [exe, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-proxy-server", "--disable-extensions",
               "--disable-background-networking", "--disable-component-update", "--disable-sync",
               f"--user-data-dir={profile}", "--window-size=1440,900", f"--virtual-time-budget={budget}", "--dump-dom", url]
        try:
            return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, env={**os.environ, "HOME": profile}).stdout.decode()
        except (OSError, subprocess.TimeoutExpired):
            return ""


def page(api: str, steps: str, width: int = 1440, budget: int = 60_000):
    """Open the interface with these answers, take these steps (JavaScript) and return what they return."""
    exe = browser()
    script = PAGE.replace("...API", f"...{{ {api} }}").replace("STEPS", steps)
    index = (WEB / "index.html").read_text().replace("<head>", '<head><script src="/lab.js"></script>', 1)
    # in a frame: a window cannot be made as narrow as a phone
    frame = f'<!doctype html><body style="margin:0"><iframe src="/app" style="border:0;width:{width}px;height:844px"></iframe>'
    own = {"/": (frame, "text/html"), "/app": (index, "text/html"), "/lab.js": (script, "text/javascript")}

    class Files(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            data, kind = own.get(path, (None, ""))
            file = (WEB / path.lstrip("/")).resolve()
            if data is None and file.is_file() and file.is_relative_to(WEB):
                data, kind = file.read_bytes(), TYPES.get(file.suffix, "application/octet-stream")
            data = data.encode() if isinstance(data, str) else data or b""
            self.send_response(200 if kind else 404)
            self.send_header("Content-Type", f"{kind or 'text/plain'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Files)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        dom = dump(exe, f"http://127.0.0.1:{server.server_port}/", budget)
    finally:
        server.shutdown()
        server.server_close()
    found = re.search(r'<pre id="result">(.*?)</pre>', dom, re.S)
    assert found, "the steps did not come to an end: " + dom[-600:]
    result = json.loads(html.unescape(found.group(1)))
    assert not result["problems"], result["problems"]
    return result["out"]
