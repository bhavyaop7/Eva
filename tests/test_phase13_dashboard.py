"""Phase 13: the web dashboard.

Promises checked here:
- it binds to this machine only and every page needs the token (link or form),
  then an HttpOnly SameSite=Strict cookie; wrong tokens are rate limited;
- a Host header that is not this machine is refused (DNS rebinding);
- approve and deny work, but only with the session's CSRF token and a same-site
  Origin; --read-only removes them; nothing else can be changed;
- target, Strix and model text is escaped on every page;
- the pages show programs, service state, findings, evidence, drafts, Strix runs,
  test accounts, refused requests, spend against caps and the log.
"""

import contextlib
import http.client
import io
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import time
import unittest
from urllib.parse import urlencode

import helpers  # noqa: F401
from eva.cli import main
from eva.core.redact import Redactor
from eva.evidence.store import EvidenceStore
from eva.hunt.db import HuntDB
from eva.providers.spend import SpendLedger
from eva.scope.approvals import ApprovalBook
from eva.ui.dashboard import Dashboard, DashboardRefused, load_or_create_token
from eva.workspace import init_program

XSS = "<script>alert(1)</script>"
TOKEN = "t" * 32


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def build_world(root: str) -> dict:
    pdir = init_program(root, "acme")
    db = HuntDB(os.path.join(pdir, "hunt.db"))
    db.start_run("run_20261213_101010_abcd", "claude")
    db.end_run("run_20261213_101010_abcd", "done", "finished", {"mode": "deep",
                                                                 "measures": {"candidates": 2, "promoted": 1}})
    store = EvidenceStore(os.path.join(pdir, "evidence.db"), "acme", Redactor())
    eid = store.record(session="attacker", method="GET", url="https://app.acme.test/api/orders/7?q=" + XSS,
                       req_headers=[("Accept", "application/json")], req_body=None, status=200,
                       resp_headers=[("Content-Type", "text/html")], resp_body=("<html>" + XSS + "</html>").encode(),
                       elapsed_ms=12)
    cid = db.add_candidate("run_20261213_101010_abcd", {
        "hypothesis_id": "hyp_1", "endpoint": "/api/orders/{id}", "bug_class": "idor", "title": "IDOR " + XSS,
        "evidence_ids": [eid], "poc": {"method": "GET", "path": "/api/orders/7"}, "severity": "high",
        "severity_reason": "other users' orders"})
    db.execute("UPDATE candidates SET status = 'promoted', validation = ? WHERE id = ?",
               (json.dumps({"verdict": "confirmed", "reason": "victim order read " + XSS}), cid))
    db.close()
    con = sqlite3.connect(os.path.join(pdir, "evidence.db"))
    con.execute("INSERT INTO gate_log (ts, program, method, url, verdict, reason) VALUES (?,?,?,?,?,?)",
                (time.time(), "acme", "GET", "https://evil.test/" + XSS, "deny", "host not in scope"))
    con.execute("CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, ts REAL, program TEXT, mode TEXT, "
                "email TEXT, purpose TEXT, status TEXT, session_label TEXT)")
    con.execute("INSERT INTO accounts VALUES ('acc_1', ?, 'acme', 'temp_mail', 'x@mail.test', 'attacker', "
                "'active', 'attacker')", (time.time(),))
    con.commit()
    con.close()
    os.makedirs(os.path.join(pdir, "review"), exist_ok=True)
    with open(os.path.join(pdir, "review", "cand_1.md"), "w", encoding="utf-8") as fh:
        fh.write("# IDOR on orders " + XSS + "\n\nbody " + XSS + "\n")
    book = ApprovalBook(os.path.join(pdir, ".gateway", "approvals"), Redactor())
    aid = book.ask({"method": "POST", "url": "https://app.acme.test/api/cart", "headers": {"X-A": "1"},
                    "body": "qty=1" + XSS}, "POST needs your approval", why="add to cart " + XSS)
    sdir = os.path.join(pdir, "service")
    os.makedirs(sdir, exist_ok=True)
    with open(os.path.join(sdir, "state.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "waiting_for_you", "reason": "re-login needed " + XSS, "heartbeat": time.time()}, fh)
    with open(os.path.join(sdir, "serve.log"), "w", encoding="utf-8") as fh:
        fh.write("2026-12-13 INFO serve started " + XSS + "\n")
    srun = os.path.join(pdir, "strix", "strix_runs", "acme-run-1")
    os.makedirs(srun)
    with open(os.path.join(srun, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "completed", "start_time": "2026-12-13T10:00:00Z"}, fh)
    with open(os.path.join(srun, "vulnerabilities.json"), "w", encoding="utf-8") as fh:
        json.dump([{"severity": "high", "title": "Stored XSS " + XSS, "endpoint": "/comments"}], fh)
    led = SpendLedger(os.path.join(root, "spend.db"))
    led.record("claude", "m", "hunter", 1000, 200, 0.42)
    led.close()
    with open(os.path.join(root, "providers.yaml"), "w", encoding="utf-8") as fh:
        fh.write("providers:\n  claude:\n    base_url: https://api.anthropic.com\n    key_env: ANTHROPIC_API_KEY\n"
                 "    price_in_per_mtok: 4\n    price_out_per_mtok: 20\n    daily_cap_usd: 5\n"
                 "roles:\n  hunter: [{provider: claude, model: claude-opus-5-5}]\n")
    return {"pdir": pdir, "aid": aid, "cid": cid, "eid": eid}


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie = ""

    def req(self, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if self.cookie:
            h["Cookie"] = self.cookie
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        out = (r.status, data, dict(r.getheaders()))
        c.close()
        sc = out[2].get("Set-Cookie", "")
        if sc.startswith("eva_dash=") and "Max-Age=0" not in sc:
            self.cookie = sc.split(";")[0]
        return out


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.w = build_world(self.root)
        self.d = Dashboard(self.root, port=0, token=TOKEN).start()
        self.c = Client(self.d.port)

    def tearDown(self):
        self.d.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def login(self):
        st, _, h = self.c.req("GET", "/?token=" + TOKEN)
        self.assertEqual(st, 303)
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn("SameSite=Strict", h["Set-Cookie"])
        self.assertEqual(h["Location"], "/")

    def csrf(self, page):
        import re
        return re.search(r"name='csrf' value='([^']+)'", page).group(1)

    def test_binds_to_this_machine_only(self):
        with self.assertRaises(DashboardRefused):
            Dashboard(self.root, host="0.0.0.0", port=0, token=TOKEN)
        print("\n    0.0.0.0 refused")

    def test_token_needed_and_rate_limited(self):
        st, body, _ = self.c.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("Sign in", body)
        self.assertNotIn("acme", body)
        st, _, _ = self.c.req("GET", "/api/overview")
        self.assertEqual(st, 401)
        st, _, _ = self.c.req("GET", "/p/acme")
        self.assertIn("Sign in", _ if False else self.c.req("GET", "/p/acme")[1])
        for _ in range(10):
            st, _, _ = self.c.req("POST", "/login", body=urlencode({"token": "wrong"}))
        st, body, _ = self.c.req("POST", "/login", body=urlencode({"token": TOKEN}))
        self.assertEqual(st, 429)
        print("\n    no token: sign-in page, api 401; 11th try after 10 wrong tokens:", st)
        self.d.fails.clear()
        st, _, h = self.c.req("POST", "/login", body=urlencode({"token": TOKEN}))
        self.assertEqual(st, 303)
        st, body, _ = self.c.req("GET", "/")
        self.assertIn("acme", body)

    def test_wrong_host_refused(self):
        self.login()
        for host in ("evil.example", "evil.example:%d" % self.d.port, "127.0.0.1.evil.example"):
            st, _, _ = self.c.req("GET", "/", host=host)
            self.assertEqual(st, 403, host)
        st, _, _ = self.c.req("GET", "/", host=f"localhost:{self.d.port}")
        self.assertEqual(st, 200)
        d2 = Dashboard(self.root, port=0, token=TOKEN, allow_hosts=["eva.internal"]).start()
        try:
            c2 = Client(d2.port)
            st, _, _ = c2.req("GET", "/?token=" + TOKEN, host="eva.internal")
            self.assertEqual(st, 303)
        finally:
            d2.close()
        print("\n    other Host names: 403; localhost and an allowed reverse-proxy name: ok")

    def test_pages_show_everything_and_escape_target_text(self):
        self.login()
        pages = ["/", "/p/acme", f"/p/acme/finding/{self.w['cid']}", f"/p/acme/evidence/{self.w['eid']}",
                 "/p/acme/review/cand_1.md", "/p/acme/strix/acme-run-1", "/p/acme/log", "/spend",
                 "/p/acme/run/run_20261213_101010_abcd"]
        for p in pages:
            st, body, h = self.c.req("GET", p)
            self.assertEqual(st, 200, p)
            self.assertNotIn(XSS, body, p)
            self.assertIn("script-src 'self'", h["Content-Security-Policy"])
            self.assertEqual(h["X-Frame-Options"], "DENY")
        _, prog, _ = self.c.req("GET", "/p/acme")
        for want in ("waiting_for_you", "re-login needed", "Approve: send it once", "/api/orders/{id}",
                     "confirmed", "cand_1.md", "acme-run-1", "x@mail.test", "host not in scope", "not given"):
            self.assertIn(want, prog)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", prog)
        _, spend, _ = self.c.req("GET", "/spend")
        self.assertIn("$0.42", spend)
        self.assertIn("$5.00", spend)
        st, data, _ = self.c.req("GET", "/api/overview")
        d = json.loads(data)
        self.assertEqual(d["programs"]["acme"]["approvals"], 1)
        self.assertEqual(d["programs"]["acme"]["promoted"], 1)
        self.assertEqual(d["programs"]["acme"]["drafts"], 1)
        print("\n    9 pages: 200, no raw script tag, CSP script-src 'self'; overview:",
              {k: d["programs"]["acme"][k] for k in ("approvals", "promoted", "drafts", "accounts")},
              "spend:", d["spend"])

    def test_bad_names_and_paths(self):
        self.login()
        for p in ("/p/../etc", "/p/acme/review/..%2f..%2fscope.yaml", "/p/acme/review/../scope.yaml",
                  "/p/nope", "/p/acme/evidence/'or'1", "/p/acme/strix/..", "/p/acme/run/run_x"):
            st, _, _ = self.c.req("GET", p)
            self.assertIn(st, (404,), p)
        st, _, _ = self.c.req("PUT", "/p/acme")
        self.assertEqual(st, 405)

    def test_approve_needs_csrf_and_same_origin(self):
        self.login()
        _, page, _ = self.c.req("GET", "/p/acme")
        tok = self.csrf(page)
        path = f"/p/acme/approval/{self.w['aid']}"
        st, _, _ = self.c.req("POST", path, body=urlencode({"decision": "approve"}))
        self.assertEqual(st, 403)
        st, _, _ = self.c.req("POST", path, body=urlencode({"decision": "approve", "csrf": "x" * 32}))
        self.assertEqual(st, 403)
        st, _, _ = self.c.req("POST", path, body=urlencode({"decision": "approve", "csrf": tok}),
                              headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _, _ = self.c.req("POST", path, body=urlencode({"decision": "approve", "csrf": tok}),
                              headers={"Origin": "null"})
        self.assertEqual(st, 403)
        anon = Client(self.d.port)
        st, _, _ = anon.req("POST", path, body=urlencode({"decision": "approve", "csrf": tok}))
        self.assertEqual(st, 403)
        book = ApprovalBook(os.path.join(self.w["pdir"], ".gateway", "approvals"), Redactor())
        self.assertEqual(book.status(self.w["aid"]), "pending")
        st, _, h = self.c.req("POST", path, body=urlencode({"decision": "approve", "csrf": tok}),
                              headers={"Origin": f"http://127.0.0.1:{self.d.port}"})
        self.assertEqual(st, 303)
        self.assertEqual(book.status(self.w["aid"]), "approved")
        st, msg, _ = self.c.req("POST", path, body=urlencode({"decision": "deny", "csrf": tok}))
        self.assertEqual(st, 409)
        print("\n    no csrf / wrong csrf / other Origin / null Origin / no cookie: 403; still pending;"
              " with all checks: approved; second decision:", st, msg)

    def test_read_only_has_no_buttons_and_refuses(self):
        d2 = Dashboard(self.root, port=0, token=TOKEN, read_only=True).start()
        try:
            c2 = Client(d2.port)
            c2.req("GET", "/?token=" + TOKEN)
            _, page, _ = c2.req("GET", "/p/acme")
            self.assertNotIn("Approve: send it once", page)
            tok = self.csrf(page)
            st, _, _ = c2.req("POST", f"/p/acme/approval/{self.w['aid']}",
                              body=urlencode({"decision": "approve", "csrf": tok}))
            self.assertEqual(st, 403)
        finally:
            d2.close()

    def test_logout(self):
        self.login()
        _, page, _ = self.c.req("GET", "/")
        st, _, h = self.c.req("POST", "/logout", body=urlencode({"csrf": self.csrf(page)}))
        self.assertEqual(st, 303)
        self.assertIn("Max-Age=0", h["Set-Cookie"])
        st, body, _ = self.c.req("GET", "/p/acme")
        self.assertIn("Sign in", body)


class TokenAndCli(unittest.TestCase):
    def test_token_file_is_private_and_reused(self):
        root = tempfile.mkdtemp()
        try:
            os.environ.pop("EVA_DASHBOARD_TOKEN", None)
            a = load_or_create_token(root)
            b = load_or_create_token(root)
            self.assertEqual(a, b)
            mode = stat.S_IMODE(os.stat(os.path.join(root, ".dashboard", "token")).st_mode)
            self.assertEqual(mode, 0o600)
            code, out, _ = run_cli("--root", root, "dashboard", "--link", "--port", "9999")
            self.assertEqual(code, 0)
            self.assertEqual(out.strip(), f"http://127.0.0.1:9999/?token={a}")
            os.environ["EVA_DASHBOARD_TOKEN"] = "short"
            with self.assertRaises(DashboardRefused):
                load_or_create_token(root)
            print("\n    token file mode", oct(mode), "; --link prints the link; short env token refused")
        finally:
            os.environ.pop("EVA_DASHBOARD_TOKEN", None)
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
