"""eva dashboard: one web dashboard for every program in this EVA folder.

    python -m eva dashboard [--port 8765] [--read-only] [--allow-host NAME] [--link]

What it shows: each program's service (status, heartbeat, why it waits), the go
step, the scope in short, EVA's runs with a live event feed, agent runs, findings
with their validator verdict and evidence, report drafts waiting for you, test
accounts, requests the gateway refused, model spend against your caps, free disk
and the service log.

The one thing it changes: a request the gateway holds for your approval can be
approved or denied here, exactly as `eva approve` does (`--read-only` turns that
off). It never starts a run, gives a go, edits scope, sends a request to a target
or a provider, or submits anything to a platform.

Safety:
- Binds to 127.0.0.1 only. On a VPS you reach it through an SSH tunnel.
- Needs a token: EVA_DASHBOARD_TOKEN, or a random one kept in .dashboard/token
  (mode 600). The link with ?token= signs you in once and sets an HttpOnly,
  SameSite=Strict cookie; the token then leaves the address bar.
- Host header must be 127.0.0.1, localhost or ::1 (or a name you allow with
  --allow-host for your own reverse proxy), so a web page elsewhere cannot reach
  it through DNS rebinding.
- Forms carry a per-session CSRF token, and Origin, when the browser sends it,
  must be this dashboard.
- Everything from a target, EVA or a model is escaped; the page script writes
  text only (textContent). CSP allows scripts from this dashboard only.
- Databases are opened read only.
"""

from __future__ import annotations

import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

PROGRAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RUN_ID = re.compile(r"^run_[0-9]{8}_[0-9]{6}_[0-9a-f]{4}$")
CAND_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
EV_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
APR_ID = re.compile(r"^apr_[0-9a-f]{12}$")
DRAFT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.md$")
EVA_RUN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")

TOKEN_FILE = os.path.join(".dashboard", "token")
COOKIE = "eva_dash"
SESSION_S = 12 * 3600
MAX_BODY = 4096
MAX_SCOPE_BODY = 131072  # a scope.yaml sent from the scope editor
MAX_FAILS = 10
FAIL_WINDOW_S = 300

CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--mut:#6b6b70;--line:#d9d9de;--card:#f6f6f8;
--ok:#1a7f37;--warn:#9a6700;--bad:#cf222e;--acc:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#111214;--fg:#e8e8ea;--mut:#9a9aa2;--line:#2e2f33;
--card:#1a1b1e;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}}
*{box-sizing:border-box}body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;
background:var(--bg);color:var(--fg)}header{display:flex;gap:1rem;align-items:center;padding:.7rem 1.2rem;
border-bottom:1px solid var(--line)}header b{font-size:16px}header nav a{margin-right:.9rem}
main{max-width:1200px;margin:0 auto;padding:1rem 1.2rem 3rem}a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}h1{font-size:20px;margin:.4rem 0 1rem}h2{font-size:16px;margin:1.6rem 0 .5rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:.7rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.7rem .9rem}
.card .k{color:var(--mut);font-size:12px}.card .v{font-size:18px;font-weight:600}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:.35rem .5rem;
text-align:left;vertical-align:top}th{color:var(--mut);font-weight:500;font-size:12px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.mut{color:var(--mut)}
pre,.mono,#live{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.6rem;overflow:auto;
white-space:pre-wrap;word-break:break-word;max-height:32rem}
#live{background:#0d0d0f;color:#ddd;padding:.5rem;max-height:28rem;overflow:auto;white-space:pre-wrap;border-radius:6px}
.ev-gate,.ev-candidate{color:#f0c}.ev-agent_start,.ev-agent_done{color:#6cf}.ev-run_end{color:#6f6}
.note{border-left:3px solid var(--warn);padding:.3rem .7rem;background:var(--card);margin:.6rem 0}
form.inline{display:inline}button{font:inherit;padding:.25rem .7rem;border-radius:6px;border:1px solid var(--line);
background:var(--card);color:var(--fg);cursor:pointer}button.yes{border-color:var(--ok)}button.no{border-color:var(--bad)}
input[type=password]{font:inherit;padding:.4rem;width:22rem;max-width:100%}
"""

DASH_JS = """(function () {
  function setLive(data) {
    document.querySelectorAll('[data-live]').forEach(function (el) {
      var key = el.getAttribute('data-live');
      var v = key.split('.').reduce(function (o, k) { return o == null ? o : o[k]; }, data);
      if (v !== undefined && v !== null) { el.textContent = String(v); }
    });
  }
  var src = document.body.getAttribute('data-api');
  if (src) {
    (function tick() {
      fetch(src, {credentials: 'same-origin'}).then(function (r) { return r.json(); })
        .then(function (d) { setLive(d); setTimeout(tick, 5000); })
        .catch(function () { setTimeout(tick, 10000); });
    })();
  }
  var box = document.getElementById('live');
  if (box) {
    var url = box.getAttribute('data-src'), after = 0;
    var line = function (ev) {
      var div = document.createElement('div');
      var t = new Date(ev.ts * 1000).toLocaleTimeString();
      var rest = Object.assign({}, ev); delete rest.ts; delete rest.kind;
      div.textContent = t + '  ' + ev.kind + '  ' + JSON.stringify(rest).slice(0, 400);
      div.className = 'ev ev-' + ev.kind;
      box.appendChild(div);
    };
    (function poll() {
      fetch(url + '?after=' + after, {credentials: 'same-origin'}).then(function (r) { return r.json(); })
        .then(function (d) {
          (d.events || []).forEach(line);
          after = d.next;
          if (!d.finished) { setTimeout(poll, 1500); }
          else { var p = document.createElement('div'); p.textContent = 'run finished'; box.appendChild(p); }
        }).catch(function () { setTimeout(poll, 3000); });
    })();
  }
})();
"""


class DashboardRefused(Exception):
    pass


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _ago(ts, now: float) -> str:
    try:
        s = max(0, int(now - float(ts)))
    except (TypeError, ValueError):
        return "-"
    if s < 90:
        return f"{s} s ago"
    if s < 5400:
        return f"{s // 60} min ago"
    if s < 172800:
        return f"{s // 3600} h ago"
    return f"{s // 86400} days ago"


def _pct(v) -> str:
    return "-" if v is None else f"{round(v * 100)}%"


def _tok(v) -> str:
    if not v:
        return "-"
    return f"{v / 1_000_000:.2f}M" if v >= 1_000_000 else f"{v / 1000:.1f}k" if v >= 1000 else str(v)


def _agent_factory(run_dir: str) -> dict:
    from ..agentmeasure import measure
    try:
        if os.path.getsize(os.path.join(run_dir, "run.json")) > 20_000_000:
            return {}
        m = measure(run_dir)
    except (OSError, ValueError):
        return {}
    return {} if "error" in m else m


def _when(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(ts)))
    except (TypeError, ValueError):
        return "-"


def load_or_create_token(root: str) -> str:
    """EVA_DASHBOARD_TOKEN if set (24+ characters), else .dashboard/token, made once with mode 600."""
    env = os.environ.get("EVA_DASHBOARD_TOKEN", "").strip()
    if env:
        if len(env) < 24:
            raise DashboardRefused("EVA_DASHBOARD_TOKEN must be at least 24 characters")
        return env
    path = os.path.join(root, TOKEN_FILE)
    try:
        with open(path, encoding="utf-8") as fh:
            tok = fh.read().strip()
        if len(tok) >= 24:
            return tok
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tok = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(tok + "\n")
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return tok


def _ro(path: str) -> sqlite3.Connection | None:
    """Open a SQLite file read only; None if it is not there."""
    if not os.path.isfile(path):
        return None
    con = sqlite3.connect("file:" + quote(os.path.abspath(path)) + "?mode=ro", uri=True, timeout=2)
    con.row_factory = sqlite3.Row
    return con


def _rows(path: str, sql: str, args: tuple = ()) -> list[dict]:
    con = _ro(path)
    if con is None:
        return []
    try:
        return [dict(r) for r in con.execute(sql, args).fetchall()]
    except sqlite3.Error:
        return []
    finally:
        con.close()


def _json(v, default):
    if isinstance(v, (dict, list)):
        return v
    try:
        return json.loads(v) if v else default
    except (TypeError, ValueError):
        return default


class Dashboard:
    def __init__(self, root: str, host: str = "127.0.0.1", port: int = 8765, token: str | None = None,
                 allow_hosts=(), read_only: bool = False, clock=time.time) -> None:
        if not _is_loopback(host):
            raise DashboardRefused("the dashboard only binds to this machine (127.0.0.1); "
                                   "on a VPS reach it through an SSH tunnel")
        self.root = os.path.abspath(root)
        self.pbase = os.path.join(self.root, "programs")
        self.token = token or load_or_create_token(self.root)
        self.read_only = read_only
        self.flash: dict[str, str] = {}  # one-shot notes after a Live-panel action, per program
        self.clock = clock
        self.hosts = {"127.0.0.1", "localhost", "::1"} | {h.strip().lower() for h in allow_hosts if h.strip()}
        self.sessions: dict[str, dict] = {}
        self.fails: list[float] = []
        self._lock = threading.Lock()
        dash = self

        class H(BaseHTTPRequestHandler):
            server_version = "eva-dashboard"
            sys_version = ""

            def log_message(self, *a):
                pass

            def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8",
                      headers: list[tuple[str, str]] = ()) -> None:
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def _host_ok(self) -> bool:
                raw = (self.headers.get("Host") or "").strip().lower()
                if raw.startswith("["):
                    name = raw[1:].split("]", 1)[0]
                else:
                    name = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
                return bool(name) and name in dash.hosts

            def _session(self) -> dict | None:
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == COOKIE:
                        return dash.session(v)
                return None

            def _plain(self, code: int, msg: str) -> None:
                self._send(code, msg, "text/plain; charset=utf-8")

            def do_HEAD(self):
                self.do_GET()

            def do_GET(self):
                if not self._host_ok():
                    return self._plain(403, "wrong Host header")
                u = urlsplit(self.path)
                q = parse_qs(u.query)
                if u.path == "/static/dash.js":
                    return self._send(200, DASH_JS, "application/javascript; charset=utf-8")
                tok = (q.get("token") or [""])[0]
                if tok:
                    if dash.limited():
                        return self._plain(429, "too many wrong tokens; wait five minutes")
                    if not dash.check_token(tok):
                        return self._send(403, dash.login_page("That token is not right."))
                    sid = dash.new_session()
                    rest = {k: v for k, v in q.items() if k != "token"}
                    dest = u.path + ("?" + "&".join(f"{quote(k)}={quote(x)}" for k, vs in rest.items() for x in vs)
                                     if rest else "")
                    return self._send(303, "", headers=[("Location", dest or "/"), ("Set-Cookie", dash.cookie(sid))])
                sess = self._session()
                if u.path == "/login":
                    return self._send(200, dash.login_page())
                if sess is None:
                    if u.path.startswith("/api/"):
                        return self._send(401, json.dumps({"error": "sign in"}), "application/json")
                    return self._send(200, dash.login_page())
                try:
                    code, body, ctype = dash.route(u.path, q, sess)
                except Exception:  # noqa: BLE001 - never show a traceback
                    code, body, ctype = 500, "error", "text/plain; charset=utf-8"
                self._send(code, body, ctype)

            def do_POST(self):
                if not self._host_ok():
                    return self._plain(403, "wrong Host header")
                origin = self.headers.get("Origin")
                if origin and origin != "null":
                    o = urlsplit(origin)
                    if (o.netloc or "").lower() != (self.headers.get("Host") or "").lower():
                        return self._plain(403, "form from another site refused")
                elif origin == "null":
                    return self._plain(403, "form from another site refused")
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = -1
                p0 = urlsplit(self.path).path
                cap = MAX_SCOPE_BODY if p0 == "/new" or p0.endswith("/scope") else MAX_BODY
                if n < 0 or n > cap:
                    return self._plain(413, "form too large")
                ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if ctype != "application/x-www-form-urlencoded":
                    return self._plain(415, "form encoding only")
                form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
                path = urlsplit(self.path).path
                if path == "/login":
                    if dash.limited():
                        return self._plain(429, "too many wrong tokens; wait five minutes")
                    if not dash.check_token((form.get("token") or [""])[0]):
                        return self._send(403, dash.login_page("That token is not right."))
                    sid = dash.new_session()
                    return self._send(303, "", headers=[("Location", "/"), ("Set-Cookie", dash.cookie(sid))])
                sess = self._session()
                if sess is None:
                    return self._plain(403, "sign in first")
                if not hmac.compare_digest((form.get("csrf") or [""])[0].encode(), sess["csrf"].encode()):
                    return self._plain(403, "form check failed; reload the page and try again")
                if path == "/logout":
                    dash.end_session(sess)
                    return self._send(303, "", headers=[("Location", "/login"),
                                                        ("Set-Cookie", f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")])
                try:
                    code, loc, msg = dash.act(path, form)
                except Exception:  # noqa: BLE001
                    code, loc, msg = 500, "", "error"
                if code == 303:
                    return self._send(303, "", headers=[("Location", loc)])
                self._plain(code, msg)

            def _refuse(self):
                self._plain(405, "not allowed")

            do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

        self.server = ThreadingHTTPServer((host, port), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/?token={self.token}"

    # ---- sign in --------------------------------------------------------------
    def check_token(self, tok: str) -> bool:
        ok = hmac.compare_digest(tok.encode("utf-8", "replace"), self.token.encode())
        if not ok:
            with self._lock:
                self.fails.append(self.clock())
        return ok

    def limited(self) -> bool:
        now = self.clock()
        with self._lock:
            self.fails = [t for t in self.fails if now - t < FAIL_WINDOW_S]
            return len(self.fails) >= MAX_FAILS

    def new_session(self) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self.sessions[sid] = {"sid": sid, "exp": self.clock() + SESSION_S, "csrf": secrets.token_urlsafe(24)}
        return sid

    def session(self, sid: str) -> dict | None:
        with self._lock:
            s = self.sessions.get(sid)
            if s and s["exp"] > self.clock():
                return s
            self.sessions.pop(sid, None)
            return None

    def end_session(self, sess: dict) -> None:
        with self._lock:
            self.sessions.pop(sess["sid"], None)

    @staticmethod
    def cookie(sid: str) -> str:
        return f"{COOKIE}={sid}; Path=/; Max-Age={SESSION_S}; HttpOnly; SameSite=Strict"

    def login_page(self, error: str = "") -> str:
        err = f"<p class='bad'>{e(error)}</p>" if error else ""
        return ("<!doctype html><html><head><meta charset='utf-8'><title>EVA: sign in</title>"
                f"<style>{CSS}</style></head><body><main><h1>EVA dashboard</h1>{err}"
                "<p>Paste the dashboard token (<span class='mono'>eva dashboard --link</span> prints a link with it).</p>"
                "<form method='post' action='/login'><input type='password' name='token' autocomplete='off' "
                "autofocus> <button type='submit'>Sign in</button></form></main></body></html>")

    # ---- data -------------------------------------------------------------------
    def programs(self) -> list[str]:
        if not os.path.isdir(self.pbase):
            return []
        return sorted(p for p in os.listdir(self.pbase)
                      if PROGRAM.match(p) and os.path.isdir(os.path.join(self.pbase, p))
                      and not os.path.islink(os.path.join(self.pbase, p)))

    def pdir(self, program: str) -> str | None:
        if not PROGRAM.match(program or ""):
            return None
        d = os.path.join(self.pbase, program)
        return d if os.path.isdir(d) and not os.path.islink(d) else None

    def service(self, pdir: str) -> dict:
        from ..service import health, read_state
        st = read_state(pdir)
        alive, line = health(pdir, now=self.clock())
        status = st.get("status", "not running")
        tone = "ok" if status in ("running", "waiting", "starting") and alive else \
            ("warn" if status in ("waiting_for_you", "backing_off") else ("bad" if st else "mut"))
        return {"status": status, "reason": st.get("reason", ""), "alive": alive, "line": line, "tone": tone,
                "heartbeat": _ago(st.get("heartbeat"), self.clock()) if st.get("heartbeat") else "-",
                "next_run_at": st.get("next_run_at", ""), "last_run_id": st.get("last_run_id", ""),
                "last_status": st.get("last_status", ""), "failures": st.get("consecutive_failures", 0)}

    def go(self, pdir: str) -> tuple[bool, str]:
        from ..scope.golive import GoGate, scope_sha256
        sp = os.path.join(pdir, "scope.yaml")
        if not os.path.exists(sp):
            return False, "no scope.yaml"
        try:
            sc, _ = self.scope(pdir)
            auto = getattr(sc, "start", "go") == "auto"
            return GoGate(os.path.join(pdir, ".gateway"), scope_sha256(sp), auto=auto).live_allowed()
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)[:200]

    def scope(self, pdir: str):
        from ..scope.model import load_scope
        try:
            return load_scope(os.path.join(pdir, "scope.yaml")), ""
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)[:300]

    def approvals(self, pdir: str) -> list[dict]:
        folder = os.path.join(pdir, ".gateway", "approvals")
        if not os.path.isdir(folder):
            return []
        from ..core.redact import Redactor
        from ..scope.approvals import ApprovalBook
        book = ApprovalBook(folder, Redactor(), clock=self.clock)
        return book.pending()

    def runs(self, pdir: str) -> list[dict]:
        out = []
        for r in _rows(os.path.join(pdir, "hunt.db"),
                       "SELECT id, started, ended, status, reason, summary FROM runs ORDER BY started DESC LIMIT 100"):
            s = _json(r.get("summary"), {})
            r["mode"] = s.get("mode", "-")
            r["measures"] = s.get("measures") or {}
            out.append(r)
        return out

    def candidates(self, pdir: str) -> list[dict]:
        rows = _rows(os.path.join(pdir, "hunt.db"), "SELECT * FROM candidates ORDER BY seq DESC LIMIT 500")
        for r in rows:
            for k in ("evidence_ids", "poc", "validation", "triage"):
                r[k] = _json(r.get(k), r.get(k))
        return rows

    def drafts(self, pdir: str) -> list[tuple[str, str, float]]:
        d = os.path.join(pdir, "review")
        out = []
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if not DRAFT.match(f):
                continue
            p = os.path.join(d, f)
            title = f
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    title = next((ln[2:].strip() for ln in fh if ln.startswith("# ")), f)
                out.append((f, title, os.path.getmtime(p)))
            except OSError:
                continue
        return sorted(out, key=lambda t: -t[2])

    def accounts(self, pdir: str) -> list[dict]:
        return _rows(os.path.join(pdir, "evidence.db"),
                     "SELECT id, ts, mode, email, purpose, status, session_label FROM accounts ORDER BY ts DESC")

    def refused(self, pdir: str, limit: int = 40) -> list[dict]:
        return _rows(os.path.join(pdir, "evidence.db"),
                     "SELECT ts, method, url, verdict, reason FROM gate_log WHERE verdict != 'allow' "
                     "ORDER BY seq DESC LIMIT ?", (limit,))

    def gate_counts(self, pdir: str) -> dict:
        rows = _rows(os.path.join(pdir, "evidence.db"),
                     "SELECT verdict, COUNT(*) AS n FROM gate_log GROUP BY verdict")
        return {r["verdict"]: r["n"] for r in rows}

    def eva_runs(self, pdir: str) -> list[dict]:
        from ..housekeeping import eva_runs_dir
        base = eva_runs_dir(pdir)
        out = []
        for name in os.listdir(base) if os.path.isdir(base) else []:
            d = os.path.join(base, name)
            if not EVA_RUN.match(name) or os.path.islink(d) or not os.path.isdir(d):
                continue
            rec = self._read_json(os.path.join(d, "run.json"), {})
            vulns = self._read_json(os.path.join(d, "vulnerabilities.json"), [])
            out.append({"name": name, "status": str(rec.get("status") or "unknown") if isinstance(rec, dict) else "unknown",
                        "start": rec.get("start_time", "") if isinstance(rec, dict) else "",
                        "end": rec.get("end_time", "") if isinstance(rec, dict) else "",
                        "findings": len(vulns) if isinstance(vulns, list) else 0,
                        "factory": _agent_factory(d),
                        "mtime": os.path.getmtime(d)})
        return sorted(out, key=lambda r: -r["mtime"])

    @staticmethod
    def _read_json(path: str, default):
        try:
            if os.path.getsize(path) > 20_000_000:
                return default
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return default

    def spend(self) -> dict:
        """Model spend today (UTC) and over 7 days per provider, from every spend.db, with your caps."""
        from ..providers.spend import utc_day
        today = utc_day(self.clock())
        week = [utc_day(self.clock() - 86400 * i) for i in range(7)]
        paths = [os.path.join(self.root, "spend.db")] + [os.path.join(self.pbase, p, "spend.db") for p in self.programs()]
        totals: dict[str, dict] = {}
        for path in paths:
            for r in _rows(path, "SELECT provider, day, SUM(cost_usd) AS c, COUNT(*) AS n FROM spend "
                                 f"WHERE day IN ({','.join('?' * len(week))}) GROUP BY provider, day", tuple(week)):
                t = totals.setdefault(r["provider"], {"today": 0.0, "week": 0.0, "calls_today": 0, "cap": None})
                t["week"] += r["c"] or 0.0
                if r["day"] == today:
                    t["today"] += r["c"] or 0.0
                    t["calls_today"] += r["n"] or 0
        caps = {}
        try:
            from ..providers.config import load_providers
            pp = os.path.join(self.root, "providers.yaml")
            if os.path.exists(pp):
                caps = {k: v.daily_cap_usd for k, v in load_providers(pp).providers.items()}
        except Exception:  # noqa: BLE001 - a bad providers.yaml must not break the page
            caps = {}
        for name, cap in caps.items():
            totals.setdefault(name, {"today": 0.0, "week": 0.0, "calls_today": 0, "cap": None})["cap"] = cap
        return totals

    def disk(self) -> float | None:
        from ..housekeeping import free_gb
        try:
            return round(free_gb(self.root), 1)
        except OSError:
            return None

    def program_summary(self, program: str) -> dict:
        pdir = self.pdir(program)
        if pdir is None:
            return {}
        cands = self.candidates(pdir)
        by: dict[str, int] = {}
        for c in cands:
            by[c.get("status") or "?"] = by.get(c.get("status") or "?", 0) + 1
        go_ok, go_why = self.go(pdir)
        runs = self.runs(pdir)
        return {"program": program, "service": self.service(pdir), "go": go_ok, "go_why": go_why,
                "approvals": len(self.approvals(pdir)), "drafts": len(self.drafts(pdir)),
                "findings": by, "promoted": by.get("promoted", 0), "needs_human": by.get("needs_human", 0),
                "last_run": runs[0]["id"] if runs else "", "accounts": len(self.accounts(pdir))}

    def overview_data(self) -> dict:
        return {"programs": {p: self.program_summary(p) for p in self.programs()},
                "spend": self.spend(), "disk_free_gb": self.disk(), "now": _when(self.clock())}

    # ---- layout --------------------------------------------------------------
    def page(self, title: str, body: str, sess: dict, api: str = "") -> str:
        out = (f"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' "
               f"content='width=device-width,initial-scale=1'><title>{e(title)}</title><style>{CSS}</style></head>"
               f"<body data-api='{e(api)}'><header><b>EVA</b><nav><a href='/'>Programs</a>"
               "<a href='/spend'>Spend</a></nav><span class='mut' style='margin-left:auto'>"
               + ("read only" if self.read_only else "approvals on") +
               f"</span><form class='inline' method='post' action='/logout'><input type='hidden' name='csrf' "
               f"value='{e(sess['csrf'])}'><button type='submit'>Sign out</button></form></header><main>{body}</main>"
               "<script src='/static/dash.js'></script></body></html>")
        return out

    @staticmethod
    def card(k: str, v, tone: str = "", live: str = "") -> str:
        attr = f" data-live='{e(live)}'" if live else ""
        return f"<div class='card'><div class='k'>{e(k)}</div><div class='v {e(tone)}'{attr}>{e(v)}</div></div>"

    # ---- routes --------------------------------------------------------------
    def route(self, path: str, q: dict, sess: dict) -> tuple[int, str, str]:
        H = "text/html; charset=utf-8"
        J = "application/json"
        if path == "/":
            return 200, self.overview(sess), H
        if path == "/api/overview":
            return 200, json.dumps(self.overview_data()), J
        if path == "/spend":
            return 200, self.spend_page(sess), H
        if path == "/new":
            return 200, self.new_program_page(sess), H
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 2 and parts[0] in ("p", "api") and (parts[0] == "p" or parts[1] == "p"):
            if parts[0] == "api":
                parts = parts[1:]
                if len(parts) == 2:
                    pdir = self.pdir(parts[1])
                    if pdir is None:
                        return 404, json.dumps({"error": "no such program"}), J
                    return 200, json.dumps(self.program_summary(parts[1])), J
                if len(parts) == 5 and parts[2] == "run" and parts[4] == "events" and RUN_ID.match(parts[3]):
                    pdir = self.pdir(parts[1])
                    if pdir is None:
                        return 404, json.dumps({"error": "no such program"}), J
                    try:
                        after = max(0, int((q.get("after") or ["0"])[0] or 0))
                    except ValueError:
                        after = 0
                    return 200, json.dumps(self.events(pdir, parts[3], after)), J
                return 404, json.dumps({"error": "not found"}), J
            program = parts[1]
            pdir = self.pdir(program)
            if pdir is None:
                return 404, "no such program", "text/plain; charset=utf-8"
            if len(parts) == 2:
                return 200, self.program_page(program, pdir, sess), H
            kind, ident = (parts[2], parts[3]) if len(parts) == 4 else (parts[2], "")
            if kind == "run" and RUN_ID.match(ident):
                if (q.get("report") or [""])[0] == "1":
                    rep = self.report_html(pdir, ident)
                    if rep is None:
                        return 404, "no report for this run yet", "text/plain; charset=utf-8"
                    return 200, rep, H
                return self.run_page(program, pdir, ident, sess)
            if kind == "finding" and CAND_ID.match(ident):
                return self.finding_page(program, pdir, ident, sess)
            if kind == "evidence" and EV_ID.match(ident):
                return self.evidence_page(program, pdir, ident, sess)
            if kind == "review" and DRAFT.match(ident):
                return self.draft_page(program, pdir, ident, sess)
            if kind == "agents" and EVA_RUN.match(ident):
                return self.eva_page(program, pdir, ident, sess)
            if kind == "log" and not ident:
                return 200, self.log_page(program, pdir, sess), H
            if kind == "scope" and not ident:
                return 200, self.scope_page(program, pdir, sess, (q.get("saved") or [""])[0]), H
        return 404, "not found", "text/plain; charset=utf-8"

    def act(self, path: str, form: dict) -> tuple[int, str, str]:
        """POST /p/<program>/approval/<id> decision=approve|deny, POST /p/<program>/scope text=...,
        POST /new name=...&text=..."""
        parts = [p for p in path.split("/") if p]
        if parts == ["new"] or (len(parts) == 3 and parts[0] == "p" and parts[2] == "scope"):
            if self.read_only:
                return 403, "", "this dashboard runs read only (--read-only)"
            text = (form.get("text") or [""])[0].replace("\r\n", "\n")
            if parts == ["new"]:
                return self.create_program((form.get("name") or [""])[0].strip(), text)
            pdir = self.pdir(parts[1])
            if pdir is None:
                return 404, "", "no such program"
            return self.save_scope(parts[1], pdir, text)
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "p" and parts[2] in ("control", "start"):
            if self.read_only:
                return 403, "", "this dashboard runs read only (--read-only)"
            pdir = self.pdir(parts[1])
            if pdir is None:
                return 404, "", "no such program"
            if parts[2] == "start":
                from ..service import request_start
                self.flash[parts[1]] = request_start(pdir)
                return 303, f"/p/{quote(parts[1])}#live", ""
            from .. import live
            op = (form.get("op") or [""])[0]
            if op not in live.OPS:
                return 400, "", "op must be say, pause, resume or stop"
            try:
                r = live.send(pdir, op, text=(form.get("text") or [""])[0], agent=(form.get("agent") or [""])[0],
                              wait=5.0)
                self.flash[parts[1]] = r["detail"]
            except (live.NotRunning, ValueError) as exc:
                self.flash[parts[1]] = f"not sent: {exc}"
            return 303, f"/p/{quote(parts[1])}#live", ""
        if (len(parts) == 3 and parts[0] == "p" and parts[2] == "drafts") or \
                (len(parts) == 5 and parts[0] == "p" and parts[2] == "finding" and parts[4] == "draft"):
            if self.read_only:
                return 403, "", "this dashboard runs read only (--read-only)"
            pdir = self.pdir(parts[1])
            if pdir is None:
                return 404, "", "no such program"
            which = None
            if len(parts) == 5:
                if not CAND_ID.match(parts[3]):
                    return 404, "", "no such finding"
                which = [parts[3]]
            from .. import reportgen
            from ..scope.model import load_scope
            try:
                done = reportgen.write_many(pdir, load_scope(os.path.join(pdir, "scope.yaml")), which)
            except Exception as exc:  # noqa: BLE001
                return 500, "", f"draft not written: {type(exc).__name__}"
            if which and (not done or done[0][1].startswith("error:")):
                return 404, "", "no such finding"
            if which:
                return 303, f"/p/{quote(parts[1])}/review/{quote(which[0] + '.md')}", ""
            self.flash[parts[1]] = f"{len(done)} report drafts written"
            return 303, f"/p/{quote(parts[1])}#drafts", ""
        if len(parts) == 4 and parts[0] == "p" and parts[2] == "approval":
            if self.read_only:
                return 403, "", "this dashboard runs read only (--read-only)"
            pdir = self.pdir(parts[1])
            if pdir is None or not APR_ID.match(parts[3]):
                return 404, "", "no such approval"
            decision = (form.get("decision") or [""])[0]
            if decision not in ("approve", "deny"):
                return 400, "", "decision must be approve or deny"
            folder = os.path.join(pdir, ".gateway", "approvals")
            if not os.path.isdir(folder):
                return 404, "", "no such approval"
            from ..core.redact import Redactor
            from ..scope.approvals import ApprovalBook
            book = ApprovalBook(folder, Redactor(), clock=self.clock)
            if book.get(parts[3]) is None:
                return 404, "", "no such approval"
            try:
                book.decide(parts[3], decision == "approve", note="from the dashboard")
            except ValueError as exc:
                return 409, "", f"not recorded: {exc}"
            return 303, f"/p/{quote(parts[1])}#approvals", ""
        return 404, "", "not found"

    # ---- scopes -----------------------------------------------------------------
    @staticmethod
    def check_scope(text: str, program: str) -> str:
        """"" when the text is a scope.yaml EVA accepts for this program, else why not."""
        import yaml

        from ..scope.model import ScopeError, parse_scope
        if not text.strip():
            return "scope.yaml is empty"
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            return f"not valid YAML: {str(exc)[:300]}"
        try:
            sc = parse_scope(data)
        except ScopeError as exc:
            return str(exc)[:400]
        except Exception as exc:  # noqa: BLE001 - shown to you, never a traceback
            return f"scope.yaml refused: {str(exc)[:300]}"
        if sc.program != program:
            return f"program: in scope.yaml says {sc.program!r}, but this program is {program!r}"
        return ""

    @staticmethod
    def _write_scope(pdir: str, text: str) -> None:
        sp = os.path.join(pdir, "scope.yaml")
        if os.path.exists(sp):
            hist = os.path.join(pdir, "scope-history")
            os.makedirs(hist, exist_ok=True)
            with open(sp, encoding="utf-8") as fh:
                old = fh.read()
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            with open(os.path.join(hist, f"scope-{stamp}-{secrets.token_hex(3)}.yaml"), "w", encoding="utf-8") as fh:
                fh.write(old)
        tmp = sp + f".tmp-{secrets.token_hex(4)}"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        os.replace(tmp, sp)

    def save_scope(self, program: str, pdir: str, text: str) -> tuple[int, str, str]:
        why = self.check_scope(text, program)
        if why:
            return 400, "", f"not saved: {why}"
        sp = os.path.join(pdir, "scope.yaml")
        if os.path.exists(sp):
            with open(sp, encoding="utf-8") as fh:
                if fh.read().rstrip("\n") == text.rstrip("\n"):
                    return 303, f"/p/{quote(program)}/scope?saved=same", ""
        self._write_scope(pdir, text)
        return 303, f"/p/{quote(program)}/scope?saved=1", ""

    def create_program(self, name: str, text: str) -> tuple[int, str, str]:
        from ..workspace import NAME, init_program
        if not NAME.match(name):
            return 400, "", "program name: lowercase letters, digits, - and _ only (64 at most)"
        if os.path.lexists(os.path.join(self.pbase, name)):
            return 409, "", f"{name} already exists; edit its scope instead"
        why = self.check_scope(text, name)
        if why:
            return 400, "", f"not created: {why}"
        pdir = init_program(self.root, name)
        self._write_scope(pdir, text)
        return 303, f"/p/{quote(name)}/scope?saved=new", ""

    def _scope_form(self, action: str, text: str, sess: dict, name_field: str = "") -> str:
        dis = " disabled" if self.read_only else ""
        return (f"<form method='post' action='{e(action)}'><input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"
                + name_field +
                f"<textarea name='text' spellcheck='false' rows='34' style='width:100%;font-family:ui-monospace,"
                f"Menlo,Consolas,monospace;font-size:13px'{dis}>{e(text)}</textarea>"
                f"<p><button type='submit'{dis}>Check and save</button></p></form>")

    def scope_page(self, program: str, pdir: str, sess: dict, saved: str = "") -> str:
        from ..scope.golive import scope_sha256
        sp = os.path.join(pdir, "scope.yaml")
        text = ""
        if os.path.exists(sp):
            with open(sp, encoding="utf-8") as fh:
                text = fh.read()
        sc, err = self.scope(pdir)
        go, go_why = self.go(pdir)
        out = [f"<h1>{e(program)}: scope</h1>",
               f"<p><a href='/p/{quote(program)}'>Back to {e(program)}</a></p>"]
        msg = {"1": "Saved. The old copy is in scope-history/.", "same": "No change: the file was already this.",
               "new": "Program created with this scope."}.get(saved)
        if msg:
            out.append(f"<div class='note ok'>{e(msg)}</div>")
        if err:
            out.append(f"<div class='note bad'>The saved scope.yaml is refused: {e(err)}</div>")
        elif sc is not None:
            hosts = ", ".join(h.pattern + (f":{h.port}" if h.port else "") for h in sc.hosts)
            out.append(f"<p class='mut'>In scope now: {e(hosts[:600])}</p>")
        auto = sc is not None and getattr(sc, "start", "auto") == "auto"
        out.append("<div class='note'>Saving checks the file the same way <span class='mono'>eva prepare</span> "
                   "does and keeps the old copy in scope-history/. "
                   + ("With <span class='mono'>start: auto</span> the saved file is your go: the next hunt uses it "
                      "as soon as it starts. Hosts outside it are refused in code. "
                      if auto else
                      "With <span class='mono'>start: go</span> a go belongs to one scope.yaml: after a change runs "
                      f"wait until you give <span class='mono'>eva go {e(program)}</span> again in a terminal; the "
                      "dashboard never gives a go. ")
                   + "If a save is refused, go back in the browser to keep your edits.</div>")
        go_text = "scope.yaml is your go (start: auto)" if auto and go else ("given for this file" if go else "not given")
        out.append(f"<p>Go: <b class='{'ok' if go else 'warn'}'>{go_text}</b>"
                   + ("" if go else f" <span class='mut'>({e(go_why)})</span>")
                   + (f" <span class='mut mono'>sha256 {e(scope_sha256(sp)[:16])}</span>" if os.path.exists(sp) else "")
                   + "</p>")
        if self.read_only:
            out.append("<p class='mut'>This dashboard runs read only, so the editor is off.</p>")
        out.append(self._scope_form(f"/p/{quote(program)}/scope", text, sess))
        return self.page(f"EVA: {program} scope", "".join(out), sess)

    def new_program_page(self, sess: dict) -> str:
        from ..workspace import SCOPE_TEMPLATE
        name = ("<p><label>Program name <input name='name' pattern='[a-z0-9][a-z0-9_-]{0,63}' required "
                "placeholder='acme' autocomplete='off'></label> <span class='mut'>lowercase letters, digits, - and _"
                "</span></p>")
        body = ("<h1>New program</h1><p><a href='/'>Back to programs</a></p>"
                "<div class='note'>Copy the program's rules into the scope below: its hosts, what is out of scope, "
                "and whether it allows automated and AI-assisted testing. EVA refuses a scope.yaml whose "
                "<span class='mono'>program:</span> differs from the name, or that does not allow automation. "
                "Creating it gives no go: read <span class='mono'>eva prepare &lt;program&gt;</span> and give "
                "<span class='mono'>eva go &lt;program&gt;</span> in a terminal before any run.</div>"
                + ("<p class='mut'>This dashboard runs read only, so you cannot add a program here.</p>"
                   if self.read_only else "")
                + self._scope_form("/new", SCOPE_TEMPLATE.format(name="PROGRAM_NAME"), sess, name))
        return self.page("EVA: new program", body, sess)

    # ---- pages ----------------------------------------------------------------
    def overview(self, sess: dict) -> str:
        data = self.overview_data()
        rows = []
        for p, s in data["programs"].items():
            sv = s["service"]
            rows.append(
                f"<tr><td><a href='/p/{quote(p)}'>{e(p)}</a></td>"
                f"<td class='{e(sv['tone'])}'><span data-live='programs.{e(p)}.service.status'>{e(sv['status'])}</span></td>"
                f"<td class='mut'><span data-live='programs.{e(p)}.service.reason'>{e(sv['reason'][:120])}</span></td>"
                f"<td><span data-live='programs.{e(p)}.service.heartbeat'>{e(sv['heartbeat'])}</span></td>"
                f"<td class='{'ok' if s['go'] else 'warn'}'>{'given' if s['go'] else 'not given'}</td>"
                f"<td class='{'warn' if s['approvals'] else ''}'><span data-live='programs.{e(p)}.approvals'>{e(s['approvals'])}</span></td>"
                f"<td><span data-live='programs.{e(p)}.drafts'>{e(s['drafts'])}</span></td>"
                f"<td><span data-live='programs.{e(p)}.promoted'>{e(s['promoted'])}</span></td>"
                f"<td><span data-live='programs.{e(p)}.needs_human'>{e(s['needs_human'])}</span></td></tr>")
        waiting = sum(s["approvals"] for s in data["programs"].values())
        drafts = sum(s["drafts"] for s in data["programs"].values())
        spent = sum(v["today"] for v in data["spend"].values())
        disk = data["disk_free_gb"]
        cards = "".join([
            self.card("Programs", len(data["programs"])),
            self.card("Requests waiting for you", waiting, "warn" if waiting else ""),
            self.card("Report drafts to read", drafts),
            self.card("Model spend today (UTC)", f"${spent:.2f}"),
            self.card("Free disk", f"{disk} GB" if disk is not None else "-", "bad" if disk is not None and disk < 5 else "",
                      live="disk_free_gb"),
        ])
        table = ("<table><tr><th>program</th><th>service</th><th>why</th><th>heartbeat</th><th>go</th>"
                 "<th>waiting approvals</th><th>drafts</th><th>proven findings</th><th>need your call</th></tr>"
                 + "".join(rows) + "</table>") if rows else \
            "<p>No programs yet. Add one below, or with <span class='mono'>python -m eva init &lt;program&gt;</span>.</p>"
        add = "" if self.read_only else "<p><a href='/new'>Add a program</a></p>"
        body = (f"<h1>Programs</h1><div class='grid'>{cards}</div><h2>Each program</h2>{table}{add}"
                "<p class='mut'>EVA never submits anything. Drafts wait for you to read and submit yourself. "
                "This page refreshes by itself.</p>")
        return self.page("EVA: programs", body, sess, api="/api/overview")

    def program_page(self, program: str, pdir: str, sess: dict) -> str:
        P = quote(program)
        s = self.program_summary(program)
        sv = s["service"]
        sc, scope_err = self.scope(pdir)
        cards = "".join([
            self.card("Service", sv["status"], sv["tone"], live="service.status"),
            self.card("Heartbeat", sv["heartbeat"], live="service.heartbeat"),
            self.card("Go", "given for this scope.yaml" if s["go"] else "not given", "ok" if s["go"] else "warn"),
            self.card("Waiting approvals", s["approvals"], "warn" if s["approvals"] else "", live="approvals"),
            self.card("Report drafts", s["drafts"], live="drafts"),
            self.card("Proven findings", s["promoted"], live="promoted"),
            self.card("Need your call", s["needs_human"], live="needs_human"),
            self.card("Test accounts", s["accounts"], live="accounts"),
        ])
        out = [f"<h1>{e(program)}</h1><div class='grid'>{cards}</div>"]
        if sv["reason"]:
            out.append(f"<div class='note'>Service: <span data-live='service.reason'>{e(sv['reason'])}</span></div>")
        if not s["go"]:
            out.append(f"<div class='note'>Not started: {e(s['go_why'])}. With <span class='mono'>start: auto</span>"
                       f" in scope.yaml (the default) the scope file is the go; with <span class='mono'>start: go</span>"
                       f" give <span class='mono'>eva go {e(program)}</span> in a terminal.</div>")
        out.append(self.live_panel(program, pdir, sess))
        out.append(f"<p><a href='/p/{P}/log'>Service log</a> &middot; <a href='/p/{P}/scope'>"
                   + ("Scope" if self.read_only else "Edit scope") + "</a></p>")

        # approvals
        out.append("<h2 id='approvals'>Requests waiting for your approval</h2>")
        pend = self.approvals(pdir)
        if not pend:
            out.append("<p class='mut'>Nothing is waiting.</p>")
        for rec in pend:
            hdrs = "\n".join(f"{k}: {v}" for k, v in rec.get("headers") or [])
            body = rec.get("body_preview")
            buttons = "" if self.read_only else (
                f"<form class='inline' method='post' action='/p/{P}/approval/{e(rec['id'])}'>"
                f"<input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"
                "<button class='yes' name='decision' value='approve' type='submit'>Approve: send it once</button> "
                "<button class='no' name='decision' value='deny' type='submit'>Deny</button></form>")
            out.append(
                f"<div class='card' style='margin:.5rem 0'><div class='mono'><b>{e(rec.get('method'))}</b> "
                f"{e(rec.get('url'))}</div><div class='mut'>session: {e(rec.get('session') or 'none')}; asked because: "
                f"{e(rec.get('gate_reason'))}; expires {e(_ago(rec.get('expires'), self.clock()).replace(' ago', ''))} "
                f"from now{' (passed)' if float(rec.get('expires', 0)) < self.clock() else ''}</div>"
                + (f"<div>The agent says (untrusted): {e(rec.get('why'))}</div>" if rec.get("why") else "")
                + (f"<pre>{e(hdrs)}</pre>" if hdrs else "")
                + (f"<pre>{e(body)}</pre>" if body is not None else "")
                + buttons + "</div>")
        if pend and not self.read_only:
            out.append("<p class='mut'>Approve sends this exact request once; any change to it needs a new approval.</p>")

        # findings
        out.append("<h2>Findings</h2>")
        cands = self.candidates(pdir)
        if cands:
            out.append("<table><tr><th>id</th><th>status</th><th>class</th><th>endpoint</th><th>severity</th>"
                       "<th>validator</th><th>found</th></tr>")
            for c in cands[:200]:
                v = (c.get("validation") or {}).get("verdict", "-") if isinstance(c.get("validation"), dict) else "-"
                tone = {"promoted": "ok", "needs_human": "warn", "rejected": "mut"}.get(c.get("status"), "")
                out.append(f"<tr><td><a href='/p/{P}/finding/{quote(str(c['id']))}'>{e(c['id'])}</a></td>"
                           f"<td class='{tone}'>{e(c.get('status'))}</td><td>{e(c.get('bug_class'))}</td>"
                           f"<td class='mono'>{e(c.get('endpoint'))}</td><td>{e(c.get('severity'))}</td>"
                           f"<td>{e(v)}</td><td>{e(_when(c.get('created')))}</td></tr>")
            out.append("</table>")
        else:
            out.append("<p class='mut'>No findings yet.</p>")

        # chains (eva/chains.py): leads, not findings
        try:
            from .. import chains as _chains

            ch = _chains.load(pdir)
        except (OSError, ValueError):
            ch = []
        if ch:
            out.append(f"<h2>Possible chains ({len(ch)})</h2><table><tr><th>severity</th><th>chain</th><th>parts</th>"
                       "<th>proof still needed</th></tr>" + "".join(
                           f"<tr><td>{e(c.get('severity'))}</td><td>{e(c.get('title'))}<div class='mut'>{e(c.get('status'))}"
                           f"</div></td><td class='mono'>" + "<br>".join(
                               e(f"{p.get('candidate') or 'surface'}: {p.get('class')} {p.get('endpoint') or p.get('surface') or ''}")
                               for p in c.get("parts", [])[:6]) + f"</td><td>{e(c.get('proof'))}</td></tr>"
                           for c in ch[:30]) + "</table><p class='mut'>A chain is a lead until its end-to-end proof is "
                       "validated. The next run's agents get these as the first thing to prove.</p>")

        # drafts
        out.append("<h2 id='drafts'>Report drafts waiting for you</h2>")
        dr = self.drafts(pdir)
        if dr:
            out.append("<table><tr><th>draft</th><th>title</th><th>written</th></tr>" + "".join(
                f"<tr><td><a href='/p/{P}/review/{quote(f)}'>{e(f)}</a></td><td>{e(t)}</td><td>{e(_when(m))}</td></tr>"
                for f, t, m in dr) + "</table><p class='mut'>Read each one and submit it yourself. EVA never submits.</p>")
        else:
            out.append("<p class='mut'>No drafts.</p>")
        if not self.read_only and self.candidates(pdir):
            out.append(f"<form class='inline' method='post' action='/p/{P}/drafts'>"
                       f"<input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"
                       "<button type='submit'>Write report drafts for every finding</button></form>")

        # runs
        out.append("<h2>Hunt runs</h2>")
        runs = self.runs(pdir)
        if runs:
            out.append("<table><tr><th>run</th><th>status</th><th>mode</th><th>started</th><th>candidates</th>"
                       "<th>promoted</th><th>steps at target</th><th>tokens read</th><th>reason</th></tr>")
            for r in runs[:50]:
                m = r["measures"]
                f = m.get("factory") or {}
                out.append(f"<tr><td><a href='/p/{P}/run/{quote(r['id'])}'>{e(r['id'])}</a></td>"
                           f"<td>{e(r['status'])}{'' if r.get('ended') else ' (live)'}</td><td>{e(r['mode'])}</td>"
                           f"<td>{e(_when(r['started']))}</td><td>{e(m.get('candidates', '-'))}</td>"
                           f"<td>{e(m.get('promoted', '-'))}</td><td>{e(_pct(f.get('target_share')))}</td>"
                           f"<td>{e(_tok(f.get('context_tokens_read')))}</td>"
                           f"<td class='mut'>{e((r.get('reason') or '')[:120])}</td></tr>")
            out.append("</table>")
        else:
            out.append("<p class='mut'>No hunt runs yet.</p>")

        out.append("<h2>Agent runs</h2>")
        sr = self.eva_runs(pdir)
        if sr:
            out.append("<table><tr><th>run</th><th>status</th><th>started</th><th>ended</th><th>agent findings</th>"
                       "<th>steps at target</th><th>tokens read</th><th>cached</th></tr>"
                       + "".join(f"<tr><td><a href='/p/{P}/agents/{quote(r['name'])}'>{e(r['name'])}</a></td>"
                                 f"<td>{e(r['status'])}</td><td>{e(r['start'])}</td><td>{e(r['end'])}</td>"
                                 f"<td>{e(r['findings'])}</td><td>{e(_pct(r['factory'].get('target_share')))}</td>"
                                 f"<td>{e(_tok(r['factory'].get('context_tokens_read')))}</td>"
                                 f"<td>{e(_pct(r['factory'].get('cache_read_share')))}</td></tr>"
                                 for r in sr[:50]) + "</table>"
                       "<p class='mut'>The agents' findings are claims until EVA's validators check them; checked ones "
                       "appear under Findings.</p>")
        else:
            out.append("<p class='mut'>No agent runs yet.</p>")

        # scope
        out.append("<h2>Scope in short</h2>")
        if sc is None:
            out.append(f"<p class='bad'>scope.yaml does not load: {e(scope_err)}</p>")
        else:
            hosts = ", ".join(h.pattern + (f":{h.port}" if h.port else "") for h in sc.hosts)
            b, ta = sc.budget, sc.test_accounts
            out.append("<table>"
                       f"<tr><th>hosts in scope</th><td class='mono'>{e(hosts)}</td></tr>"
                       f"<tr><th>out of scope</th><td class='mono'>{e(', '.join(o.host.pattern for o in sc.out_of_scope) or '-')}</td></tr>"
                       f"<tr><th>methods</th><td>{e(', '.join(sorted(sc.allowed_methods)))}; "
                       + (f"{e(', '.join(sorted(sc.need_approval)) or '-')} only on EVA's own accounts and objects "
                          "(others held and logged)" if sc.approval.writes == "own_objects" else
                          f"waiting for you: {e(', '.join(sorted(sc.need_approval)) or '-')}")
                       + "</td></tr>"
                       f"<tr><th>start</th><td>{e('as soon as the scope file is ready' if sc.start == 'auto' else 'after your go')}</td></tr>"
                       f"<tr><th>rate</th><td>{e(sc.default_rps)} requests/second per host</td></tr>"
                       f"<tr><th>budget per run</th><td>{e(b.max_target_requests)} target requests, {e(b.max_model_calls)} "
                       f"model calls, ${e(b.max_cost_usd)}</td></tr>"
                       f"<tr><th>test accounts</th><td>{e('up to ' + str(ta.max_accounts) + ' (' + ta.email.mode + ')' if ta.create_allowed else 'EVA makes none')}</td></tr>"
                       "</table><p class='mut'>Change scope in scope.yaml, then run eva prepare again.</p>")
            gc = self.gate_counts(pdir)
            if gc:
                out.append("<p>Gateway decisions so far: " + ", ".join(f"{e(k)} {e(v)}" for k, v in sorted(gc.items())) + "</p>")

        out.append(self.assets_panel(pdir))

        # accounts and refusals
        acc = self.accounts(pdir)
        if acc:
            out.append("<h2>Test accounts EVA made</h2><table><tr><th>id</th><th>made</th><th>mail</th><th>address</th>"
                       "<th>status</th><th>session</th></tr>" + "".join(
                           f"<tr><td>{e(a['id'])}</td><td>{e(_when(a['ts']))}</td><td>{e(a['mode'])}</td>"
                           f"<td class='mono'>{e(a.get('email') or '-')}</td><td>{e(a['status'])}</td>"
                           f"<td>{e(a.get('session_label') or '-')}</td></tr>" for a in acc) + "</table>")
        ref = self.refused(pdir)
        if ref:
            out.append("<h2>Recent requests the gateway did not send</h2><table><tr><th>when</th><th>request</th>"
                       "<th>verdict</th><th>why</th></tr>" + "".join(
                           f"<tr><td>{e(_when(r['ts']))}</td><td class='mono'>{e(r['method'])} {e(r['url'][:160])}</td>"
                           f"<td>{e(r['verdict'])}</td><td class='mut'>{e(r['reason'][:160])}</td></tr>" for r in ref)
                       + "</table>")
        return self.page(f"EVA: {program}", "".join(out), sess, api=f"/api/p/{P}")

    def assets_panel(self, pdir: str) -> str:
        """Every in-scope host and whether a run has reached it (eva/assets.py)."""
        from .. import assets

        e = html.escape
        try:
            rows = assets.table(pdir)
        except (OSError, ValueError) as exc:
            return f"<h2>Asset checklist</h2><p class='bad'>assets.json does not load: {e(str(exc))}</p>"
        if not rows:
            return ("<h2>Asset checklist</h2><p class='mut'>No hosts listed yet. The next run lists every exact host "
                    "in scope.yaml; for wildcards run <span class='mono'>eva assets &lt;program&gt; --discover</span>.</p>")
        c = assets.counts({"assets": {r["host"]: r for r in rows}})
        tone = {"covered": "ok", "pending": "warn", "unreachable": "bad", "out_of_scope": "mut"}
        out = [f"<h2>Asset checklist ({len(rows)} hosts)</h2><p>"
               + ", ".join(f"<span class='{tone.get(k, '')}'>{e(k)} {v}</span>" for k, v in sorted(c.items()))
               + "</p><table><tr><th>host</th><th>state</th><th>from</th><th>requests</th><th>why</th></tr>"]
        for r in rows[:500]:
            st = r.get("status", "pending")
            out.append(f"<tr><td class='mono'>{e(r['host'])}</td><td class='{tone.get(st, '')}'>{e(st)}</td>"
                       f"<td>{e(', '.join(r.get('sources', [])))}</td><td>{e(r.get('answered', 0))}/{e(r.get('requests', 0))}"
                       f"</td><td class='mut'>{e(r.get('reason') or '')}</td></tr>")
        out.append("</table><p class='mut'>Covered means the gateway logged an answer from the host. Pending hosts go "
                   "first in the next run.</p>")
        return "".join(out)

    def live_panel(self, program: str, pdir: str, sess: dict) -> str:
        """Live scan: who is doing what, and a box to talk to the agents (eva/live.py)."""
        from .. import live
        P = quote(program)
        doc = live.live(pdir, now=self.clock())
        out = ["<h2 id='live'>Live scan</h2>"]
        note = self.flash.pop(program, "")
        if note:
            out.append(f"<div class='note'>{e(note)}</div>")
        if not doc:
            out.append("<p class='mut'>No scan has run with live control yet.</p>")
        else:
            state = "running" if doc.get("running") else "not running"
            if doc.get("running") and doc.get("paused"):
                state = "paused"
            out.append(f"<p>Scan <b>{e(state)}</b>, updated {e(_ago(doc.get('updated'), self.clock()))}.</p>")
            ag = doc.get("agents") or []
            if ag:
                out.append("<table><tr><th>agent</th><th>status</th><th>under</th><th>id</th></tr>" + "".join(
                    f"<tr><td>{e(a.get('name'))}</td><td>{e(a.get('status'))}</td>"
                    f"<td>{e(next((b.get('name') for b in ag if b.get('id') == a.get('parent')), '-'))}</td>"
                    f"<td class='mono'>{e(a.get('id'))}</td></tr>" for a in ag[:100]) + "</table>")
        res = live.results(pdir, 5)
        if res:
            out.append("<p class='mut'>Last answers: " + "; ".join(
                f"{e(r.get('op'))}: {e(r.get('detail'))}" for r in reversed(res)) + "</p>")
        if self.read_only:
            return "".join(out)
        csrf = f"<input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"
        running = bool(doc.get("running"))
        if running:
            opts = "<option value=''>root agent</option>" + "".join(
                f"<option value='{e(a.get('id'))}'>{e(a.get('name'))}</option>" for a in (doc.get("agents") or [])[:100])
            out.append(
                f"<form method='post' action='/p/{P}/control'>{csrf}<input type='hidden' name='op' value='say'>"
                f"<textarea name='text' rows='2' style='width:100%' placeholder='Tell the agents what to look at'>"
                f"</textarea><select name='agent'>{opts}</select> <button type='submit'>Send</button></form>"
                f"<form class='inline' method='post' action='/p/{P}/control'>{csrf}"
                "<button name='op' value='pause' type='submit'>Pause</button> "
                "<button name='op' value='resume' type='submit'>Resume</button> "
                "<button class='no' name='op' value='stop' type='submit'>Stop scan</button></form>")
        else:
            out.append(f"<form class='inline' method='post' action='/p/{P}/start'>{csrf}"
                       "<button class='yes' type='submit'>Start hunt now</button></form>"
                       " <span class='mut'>Asks this program's service (eva serve) to start a scan now.</span>")
        return "".join(out)

    def run_page(self, program: str, pdir: str, run_id: str, sess: dict) -> tuple[int, str, str]:
        if not _rows(os.path.join(pdir, "hunt.db"), "SELECT id FROM runs WHERE id = ?", (run_id,)):
            return 404, "no such run", "text/plain; charset=utf-8"
        P = quote(program)
        cands = [c for c in self.candidates(pdir) if c.get("run_id") == run_id]
        out = [f"<p><a href='/p/{P}'>{e(program)}</a></p><h1>{e(run_id)}</h1>"]
        report = os.path.join(pdir, "runs", run_id, "report.html")
        if os.path.exists(report):
            out.append(f"<p>The full report EVA wrote at the end of this run: <a href='/p/{P}/run/{quote(run_id)}?report=1'>"
                       "open it</a>.</p>")
        if cands:
            out.append("<h2>Findings from this run</h2><ul>" + "".join(
                f"<li><a href='/p/{P}/finding/{quote(str(c['id']))}'>{e(c['id'])}</a> {e(c.get('status'))} "
                f"{e(c.get('bug_class'))} <span class='mono'>{e(c.get('endpoint'))}</span></li>" for c in cands) + "</ul>")
        out.append(f"<h2>Live events</h2><div id='live' data-src='/api/p/{P}/run/{quote(run_id)}/events'></div>")
        return 200, self.page(run_id, "".join(out), sess), "text/html; charset=utf-8"

    def report_html(self, pdir: str, run_id: str) -> str | None:
        path = os.path.join(pdir, "runs", run_id, "report.html")
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return None

    def events(self, pdir: str, run_id: str, after: int) -> dict:
        path = os.path.join(pdir, "runs", run_id, "events.jsonl")
        out, n = [], after
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh, 1):
                    if i <= after:
                        continue
                    n = i
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(ev, dict) or ev.get("kind") in ("recon_fetch", "budget"):
                        continue
                    out.append(ev)
                    if len(out) >= 500:
                        break
        ended = _rows(os.path.join(pdir, "hunt.db"), "SELECT ended FROM runs WHERE id = ?", (run_id,))
        finished = any(ev.get("kind") == "run_end" for ev in out) or not ended or bool(ended[0].get("ended"))
        return {"events": out, "next": n, "finished": finished}

    def finding_page(self, program: str, pdir: str, cid: str, sess: dict) -> tuple[int, str, str]:
        c = next((x for x in self.candidates(pdir) if str(x.get("id")) == cid), None)
        if c is None:
            return 404, "no such finding", "text/plain; charset=utf-8"
        P = quote(program)
        val = c.get("validation") if isinstance(c.get("validation"), dict) else {}
        ev_ids = c.get("evidence_ids") if isinstance(c.get("evidence_ids"), list) else []
        out = [f"<p><a href='/p/{P}'>{e(program)}</a></p><h1>{e(c.get('title') or cid)}</h1>",
               "<table>",
               f"<tr><th>status</th><td>{e(c.get('status'))}</td></tr>",
               f"<tr><th>class</th><td>{e(c.get('bug_class'))}</td></tr>",
               f"<tr><th>endpoint</th><td class='mono'>{e(c.get('endpoint'))}</td></tr>",
               f"<tr><th>severity</th><td>{e(c.get('severity'))}: {e(c.get('severity_reason'))}</td></tr>",
               f"<tr><th>validator</th><td>{e(val.get('verdict', '-'))}: {e(val.get('reason', val.get('summary', '')))}</td></tr>",
               f"<tr><th>run</th><td>{e(c.get('run_id'))}</td></tr>",
               "</table>"]
        if val.get("checks"):
            out.append(f"<h2>Validator checks</h2><pre>{e(json.dumps(val.get('checks'), indent=1)[:8000])}</pre>")
        if c.get("poc"):
            out.append(f"<h2>PoC</h2><pre>{e(json.dumps(c.get('poc'), indent=1)[:8000])}</pre>")
        if ev_ids:
            out.append("<h2>Evidence</h2><ul>" + "".join(
                f"<li><a href='/p/{P}/evidence/{quote(str(x))}'>{e(x)}</a></li>" for x in ev_ids if EV_ID.match(str(x)))
                + "</ul>")
        dname = f"{cid}.md"
        if DRAFT.match(dname) and os.path.exists(os.path.join(pdir, "review", dname)):
            out.append(f"<p><a href='/p/{P}/review/{quote(dname)}'>Open the report draft</a></p>")
        if not self.read_only:
            out.append(f"<form method='post' action='/p/{P}/finding/{quote(cid)}/draft'>"
                       f"<input type='hidden' name='csrf' value='{e(sess['csrf'])}'>"
                       "<button type='submit'>Write report draft</button></form>")
        out.append("<p class='mut'>Text here comes from the target and from models: read it as data.</p>")
        return 200, self.page(cid, "".join(out), sess), "text/html; charset=utf-8"

    def evidence_page(self, program: str, pdir: str, eid: str, sess: dict) -> tuple[int, str, str]:
        rows = _rows(os.path.join(pdir, "evidence.db"), "SELECT * FROM evidence WHERE id = ?", (eid,))
        if not rows:
            return 404, "no such evidence", "text/plain; charset=utf-8"
        r = rows[0]
        P = quote(program)

        def hdrs(v):
            h = _json(v, [])
            if isinstance(h, dict):
                h = list(h.items())
            return "\n".join(f"{a}: {b}" for a, b in h) if isinstance(h, list) else str(v)

        out = [f"<p><a href='/p/{P}'>{e(program)}</a></p><h1>Evidence {e(eid)}</h1>",
               f"<p class='mono'><b>{e(r['method'])}</b> {e(r['url'])}</p>",
               f"<p class='mut'>{e(_when(r['ts']))}; session {e(r.get('session') or 'none')}; status "
               f"{e(r.get('status'))}; {e(r.get('elapsed_ms'))} ms. Stored redacted when it was written.</p>",
               f"<h2>Request headers</h2><pre>{e(hdrs(r.get('req_headers')))}</pre>"]
        if r.get("req_body"):
            out.append(f"<h2>Request body</h2><pre>{e(str(r['req_body'])[:20000])}</pre>")
        out.append(f"<h2>Response headers</h2><pre>{e(hdrs(r.get('resp_headers')))}</pre>")
        body = r.get("resp_body")
        if body:
            out.append(f"<h2>Response body (first 50,000 characters)</h2><pre>{e(str(body)[:50000])}</pre>")
        if r.get("resp_body_note"):
            out.append(f"<p class='mut'>{e(r['resp_body_note'])}</p>")
        return 200, self.page(eid, "".join(out), sess), "text/html; charset=utf-8"

    def draft_page(self, program: str, pdir: str, name: str, sess: dict) -> tuple[int, str, str]:
        path = os.path.join(pdir, "review", name)
        if os.path.islink(path) or not os.path.isfile(path):
            return 404, "no such draft", "text/plain; charset=utf-8"
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(400_000)
        P = quote(program)
        body = (f"<p><a href='/p/{P}'>{e(program)}</a></p><h1>{e(name)}</h1>"
                "<p class='mut'>The draft as EVA wrote it. Check it, edit it in your editor, and submit it yourself "
                f"on the platform. EVA never submits.</p><pre>{e(text)}</pre>")
        return 200, self.page(name, body, sess), "text/html; charset=utf-8"

    def eva_page(self, program: str, pdir: str, name: str, sess: dict) -> tuple[int, str, str]:
        from ..housekeeping import eva_runs_dir
        d = os.path.join(eva_runs_dir(pdir), name)
        if os.path.islink(d) or not os.path.isdir(d):
            return 404, "no such agent run", "text/plain; charset=utf-8"
        rec = self._read_json(os.path.join(d, "run.json"), {})
        vulns = self._read_json(os.path.join(d, "vulnerabilities.json"), [])
        rec = rec if isinstance(rec, dict) else {}
        vulns = [v for v in vulns if isinstance(v, dict)] if isinstance(vulns, list) else []
        P = quote(program)
        out = [f"<p><a href='/p/{P}'>{e(program)}</a></p><h1>agent run {e(name)}</h1>",
               f"<p>Status {e(rec.get('status', 'unknown'))}; started {e(rec.get('start_time', '-'))}; ended "
               f"{e(rec.get('end_time', '-'))}</p>",
               "<div class='note'>These are the agents' claims. EVA re-checks the classes it has validators for and "
               "puts confirmed ones under Findings; read the rest yourself before believing them.</div>"]
        if vulns:
            out.append("<table><tr><th>severity</th><th>title</th><th>where</th></tr>" + "".join(
                f"<tr><td>{e(v.get('severity'))}</td><td>{e(v.get('title'))}</td>"
                f"<td class='mono'>{e(v.get('endpoint') or v.get('target') or v.get('url') or '')}</td></tr>"
                for v in vulns[:300]) + "</table>")
        else:
            out.append("<p class='mut'>The agents filed no findings in this run.</p>")
        return 200, self.page(name, "".join(out), sess), "text/html; charset=utf-8"

    def log_page(self, program: str, pdir: str, sess: dict) -> str:
        from ..service import LOG_FILE, service_dir
        path = os.path.join(service_dir(pdir), LOG_FILE)
        lines: list[str] = []
        try:
            with open(path, "rb") as fh:
                fh.seek(0, 2)
                size = fh.tell()
                fh.seek(max(0, size - 200_000))
                lines = fh.read().decode("utf-8", "replace").splitlines()[-300:]
        except OSError:
            pass
        P = quote(program)
        body = (f"<p><a href='/p/{P}'>{e(program)}</a></p><h1>Service log</h1>"
                "<p class='mut'>Last 300 lines; the log is redacted when written.</p>"
                f"<pre>{e(chr(10).join(lines) or '(no log yet)')}</pre>")
        return self.page(f"{program}: log", body, sess)

    def spend_page(self, sess: dict) -> str:
        sp = self.spend()
        rows = []
        for name, t in sorted(sp.items()):
            cap = t["cap"]
            pct = (t["today"] / cap * 100) if cap else None
            tone = "bad" if pct is not None and pct >= 90 else ("warn" if pct is not None and pct >= 60 else "")
            rows.append(f"<tr><td>{e(name)}</td><td class='{tone}'>${t['today']:.2f}</td>"
                        f"<td>{'$' + format(cap, '.2f') if cap else 'no cap'}</td>"
                        f"<td>{e(f'{pct:.0f}%' if pct is not None else '-')}</td><td>{e(t['calls_today'])}</td>"
                        f"<td>${t['week']:.2f}</td></tr>")
        table = ("<table><tr><th>provider</th><th>today (UTC)</th><th>daily cap</th><th>used</th><th>calls today</th>"
                 "<th>last 7 days</th></tr>" + "".join(rows) + "</table>") if rows else "<p class='mut'>No model spend yet.</p>"
        body = ("<h1>Model spend</h1>" + table +
                "<p class='mut'>Caps come from providers.yaml and are enforced in code before every call; when a cap "
                "is reached the service waits for the next UTC day. Each program's scope.yaml also caps spend per run.</p>")
        return self.page("EVA: spend", body, sess)

    def start(self) -> "Dashboard":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
