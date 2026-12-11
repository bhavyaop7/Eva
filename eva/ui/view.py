"""eva view: a local, read-only web viewer for runs.

    python -m eva view <program> [--port 0]

It binds to 127.0.0.1 only and prints one link with a random token. Without
the token every page answers 403. It only answers GET; it changes nothing,
starts nothing and sends nothing to a target or a provider. Pages: the
program's runs, one run's report (agent graph, findings, coverage) and a
live event feed that the page polls while a run is going.

The Host header must be 127.0.0.1 or localhost on this port, so a web page
on another site cannot reach the viewer through DNS rebinding. All target
and model text is escaped; the page's script writes text only (textContent).
"""

from __future__ import annotations

import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

RUN_ID = re.compile(r"^run_[0-9]{8}_[0-9]{6}_[0-9a-f]{4}$")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

LIVE_JS = """(function () {
  var box = document.getElementById('live');
  if (!box) { return; }
  var url = box.getAttribute('data-src');
  var after = 0;
  function line(ev) {
    var div = document.createElement('div');
    var t = new Date(ev.ts * 1000).toLocaleTimeString();
    var rest = Object.assign({}, ev); delete rest.ts; delete rest.kind;
    div.textContent = t + '  ' + ev.kind + '  ' + JSON.stringify(rest).slice(0, 400);
    div.className = 'ev ev-' + ev.kind;
    box.appendChild(div);
  }
  function poll() {
    fetch(url + '&after=' + after, {credentials: 'same-origin'}).then(function (r) { return r.json(); })
      .then(function (d) {
        (d.events || []).forEach(line);
        after = d.next;
        if (!d.finished) { setTimeout(poll, 1500); }
        else { var p = document.createElement('div'); p.textContent = 'run finished'; box.appendChild(p); }
      }).catch(function () { setTimeout(poll, 3000); });
  }
  poll();
})();
"""

PAGE_CSS = ("body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem}"
            "#live{font:12px/1.4 ui-monospace,monospace;background:#111;color:#ddd;padding:.5rem;max-height:28rem;"
            "overflow:auto;white-space:pre-wrap}.ev-gate,.ev-candidate{color:#f0c}.ev-agent_start,"
            ".ev-agent_done{color:#6cf}.ev-run_end{color:#6f6}table{border-collapse:collapse}td,th{border:1px "
            "solid #ccc;padding:.2rem .5rem}")


class ViewerRefused(Exception):
    pass


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


class Viewer:
    def __init__(self, root: str, program: str, host: str = "127.0.0.1", port: int = 0) -> None:
        if not _is_loopback(host):
            raise ViewerRefused("the viewer only binds to this machine (127.0.0.1)")
        self.root = os.path.abspath(root)
        self.program = program
        self.pdir = os.path.join(self.root, "programs", program)
        if not os.path.isdir(self.pdir):
            raise ViewerRefused(f"no program folder {self.pdir}")
        self.token = secrets.token_urlsafe(24)
        viewer = self

        class H(BaseHTTPRequestHandler):
            server_version = "eva-view"
            sys_version = ""

            def log_message(self, *a):
                pass

            def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(data)

            def _refuse_other(self):
                self._send(405, "read-only viewer: only GET", "text/plain; charset=utf-8")

            do_POST = do_PUT = do_DELETE = do_PATCH = _refuse_other

            def do_GET(self):
                host = (self.headers.get("Host") or "").rsplit(":", 1)
                port = str(self.server.server_address[1])
                if len(host) != 2 or host[0] not in ("127.0.0.1", "localhost") or host[1] != port:
                    return self._send(403, "wrong Host header", "text/plain; charset=utf-8")
                u = urlsplit(self.path)
                q = parse_qs(u.query)
                tok = (q.get("token") or [""])[0]
                if not hmac.compare_digest(tok.encode(), viewer.token.encode()):
                    return self._send(403, "token required: use the link eva view printed", "text/plain; charset=utf-8")
                try:
                    code, body, ctype = viewer.route(u.path, q)
                except Exception:  # noqa: BLE001 - never show a traceback
                    code, body, ctype = 500, "error", "text/plain; charset=utf-8"
                self._send(code, body, ctype)

        self.server = ThreadingHTTPServer((host, port), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/?token={self.token}"

    # ---- pages --------------------------------------------------------------
    def _db(self):
        from ..hunt.db import HuntDB
        path = os.path.join(self.pdir, "hunt.db")
        return HuntDB(path) if os.path.exists(path) else None

    def _q(self, extra: str = "") -> str:
        return "?token=" + self.token + extra

    def route(self, path: str, q: dict) -> tuple[int, str, str]:
        if path == "/static/live.js":
            return 200, LIVE_JS, "application/javascript; charset=utf-8"
        if path == "/":
            return 200, self.index(), "text/html; charset=utf-8"
        m = re.fullmatch(r"/run/([^/]+)", path)
        if m and RUN_ID.match(m.group(1)):
            return self.run_page(m.group(1))
        m = re.fullmatch(r"/api/run/([^/]+)/events", path)
        if m and RUN_ID.match(m.group(1)):
            after = int((q.get("after") or ["0"])[0] or 0)
            return 200, json.dumps(self.events(m.group(1), max(0, after))), "application/json"
        return 404, "not found", "text/plain; charset=utf-8"

    def index(self) -> str:
        db = self._db()
        rows = []
        if db:
            try:
                rows = db.rows("SELECT id, started, ended, status, reason, summary FROM runs ORDER BY started DESC")
            finally:
                db.close()
        out = [f"<!doctype html><html><head><meta charset='utf-8'><title>eva: {html.escape(self.program)}</title>"
               f"<style>{PAGE_CSS}</style></head><body><h1>{html.escape(self.program)}: runs</h1>",
               "<p>Read-only. Nothing here sends anything to a target, a provider or a bug bounty platform.</p>",
               "<table><tr><th>run</th><th>status</th><th>mode</th><th>promoted</th><th>candidates</th></tr>"]
        for r in rows:
            s = json.loads(r.get("summary") or "{}")
            m = s.get("measures") or {}
            out.append(f"<tr><td><a href='/run/{html.escape(r['id'])}{self._q()}'>{html.escape(r['id'])}</a></td>"
                       f"<td>{html.escape(str(r['status']))}</td><td>{html.escape(str(s.get('mode', '-')))}</td>"
                       f"<td>{html.escape(str(m.get('promoted', '-')))}</td>"
                       f"<td>{html.escape(str(m.get('candidates', '-')))}</td></tr>")
        out.append("</table></body></html>")
        return "\n".join(out)

    def run_page(self, run_id: str) -> tuple[int, str, str]:
        db = self._db()
        if db is None or db.one("SELECT id FROM runs WHERE id = ?", (run_id,)) is None:
            if db:
                db.close()
            return 404, "no such run", "text/plain; charset=utf-8"
        db.close()
        # The report file was written (and redacted with the run's own redactor,
        # which knows the session values) at the end of the run. While a run is
        # still going there is no report yet: the page shows only the live events,
        # which the event bus redacted when it wrote them.
        path = os.path.join(self.pdir, "runs", run_id, "report.html")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                page = fh.read()
        else:
            page = (f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(run_id)}</title>"
                    f"<style>{PAGE_CSS}</style></head><body><h1>{html.escape(run_id)}</h1>"
                    "<p>The report is written when the run ends. Live events below.</p></body></html>")
        live = (f"<h2>Live events</h2><div id='live' data-src='/api/run/{run_id}/events{self._q()}'></div>"
                f"<script src='/static/live.js{self._q()}'></script>"
                f"<p><a href='/{self._q()}'>all runs</a></p>")
        return 200, page.replace("</body></html>", live + "</body></html>"), "text/html; charset=utf-8"

    def events(self, run_id: str, after: int) -> dict:
        path = os.path.join(self.pdir, "runs", run_id, "events.jsonl")
        out, n, finished = [], 0, False
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    if n <= after:
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if ev.get("kind") in ("recon_fetch", "budget"):
                        continue
                    out.append(ev)
                    if len(out) >= 500:
                        break
        finished = any(e.get("kind") == "run_end" for e in out) or self._ended(run_id)
        return {"events": out, "next": max(n, after), "finished": finished}

    def _ended(self, run_id: str) -> bool:
        db = self._db()
        if not db:
            return True
        try:
            r = db.one("SELECT ended FROM runs WHERE id = ?", (run_id,))
        finally:
            db.close()
        return bool(r and r["ended"])

    def start(self) -> "Viewer":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
