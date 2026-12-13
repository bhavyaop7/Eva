"""Phase 11: test accounts with a temp-mail inbox, for Strix's sandbox.

Strix's tools reach the world only through the gateway's forward proxy, so the
gateway answers http://eva-gateway.accounts/ itself. This drives the whole
sign-up the way a Strix agent would, over the proxy only: new account, sign up
with the password placeholder, read the inbox, follow the mail link
placeholder, log in, use the session. Same gates as Eva's own: off unless the
program allows it, a per-program cap, every account in evidence.db.
"""

import json
import os
import shutil
import sqlite3
import ssl
import threading
import unittest
import urllib.error
import urllib.request

import helpers
from test_phase9_auth import auth_scope

from eva.eval.auth_lab import AuthLab
from eva.scope.gateway import Gateway
from eva.scope.mitm import CertAuthority
from eva.scope.model import parse_scope
from eva.scope.proxy import ACCOUNTS_HOST, make_proxy_server

HAVE_OPENSSL = shutil.which("openssl") is not None
_SAVED_ENV: dict = {}


def setUpModule():
    for k in ("no_proxy", "NO_PROXY"):
        if k in os.environ:
            _SAVED_ENV[k] = os.environ.pop(k)


def tearDownModule():
    os.environ.update(_SAVED_ENV)


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class AccountsOverProxy(unittest.TestCase):
    def tearDown(self):
        if hasattr(self, "srv"):
            self.srv.shutdown()
            self.srv.server_close()
            self.gw.close()
            self.lab.close()
        helpers.close_ledgers()

    def fetch(self, url, method="GET", body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        h = {"Content-Type": "application/json", **(headers or {})} if data else dict(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with self.opener.open(req, timeout=15) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            out = (e.code, dict(e.headers), e.read())
            e.close()
            return out

    def acc(self, path, method="GET", body=None):
        code, hdrs, raw = self.fetch(f"http://{ACCOUNTS_HOST}{path}", method, body)
        return code, hdrs, json.loads(raw)

    def setUp_allowed(self):
        # The lab's mail URL is only known once the lab runs, so build the scope after it.
        self.lab = AuthLab()
        self.sc = auth_scope(self.lab,
                             test_accounts={"create_allowed": True, "max_accounts": 2, "signup_path": "/signup",
                                            "login_path": "/login",
                                            "email": {"mode": "lab", "temp_mail_api": self.lab.mail_url}},
                             approval={"auto_approve": [{"method": "POST", "path": "/signup", "max_uses": 2},
                                                        {"method": "POST", "path": "/login", "max_uses": 2}]})
        self._finish_start()

    def _finish_start(self):
        self.pdir = helpers.make_program(self.sc, sessions=False)
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.ca = CertAuthority(os.path.join(self.pdir, ".gateway", "ca"), os.path.join(self.pdir, "toolbox"),
                                ["127.0.0.1"], ip_hosts=True)
        self.srv = make_proxy_server(self.gw, self.ca)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        proxy = f"http://127.0.0.1:{self.srv.server_address[1]}"
        ctx = ssl.create_default_context(cafile=self.ca.public_cert)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                                  urllib.request.HTTPSHandler(context=ctx))

    def test_full_signup_over_the_proxy(self):
        self.setUp_allowed()
        app = self.lab.app_url
        code, _, info = self.acc("/")
        print("\n    GET /:", code, info)
        self.assertTrue(info["create_allowed"])
        self.assertEqual(info["max_accounts"], 2)

        code, _, a = self.acc("/new", "POST", {"purpose": "attacker for IDOR"})
        print("    POST /new:", code, {k: a[k] for k in ("ok", "account_id", "accounts_used")})
        self.assertEqual(code, 200)
        self.assertTrue(a["password"].startswith("EVASECRET_"))

        code, _, raw = self.fetch(app + "/signup", "POST", {"email": a["email"], "password": a["password"]})
        print("    sign-up through the proxy:", code, raw[:80])
        self.assertEqual(code, 201)
        user = self.lab.state.users[a["email"]]
        self.assertNotEqual(user["password"], a["password"])  # the real password reached the lab

        code, _, box = self.acc(f"/inbox/{a['account_id']}")
        m = box["messages"][0]
        print("    inbox digest:", json.dumps(m)[:300])
        self.assertEqual(len(m["links"]), 1)
        self.assertNotIn(user["token"], json.dumps(box))
        self.assertNotIn(user["code"], json.dumps(box))

        code, _, raw = self.fetch(m["links"][0])
        print("    follow mail link placeholder:", code, raw[:80])
        self.assertEqual(code, 200)
        self.assertTrue(user["verified"])

        code, hdrs, raw = self.fetch(app + "/login", "POST", {"email": a["email"], "password": a["password"]})
        cookie = hdrs.get("Set-Cookie", "")
        print("    log in:", code, "| Set-Cookie seen by the tool:", cookie)
        self.assertEqual(code, 200)
        self.assertIn("EVASECRET_", cookie)
        sid = cookie.split(";")[0].split("=", 1)[1]
        code, _, raw = self.fetch(app + "/api/me", headers={"Cookie": f"sid={sid}"})
        print("    /api/me with the cookie placeholder:", code, raw)
        self.assertEqual(code, 200)
        self.assertIn(a["email"].encode(), raw)

        code, _, r = self.acc(f"/mark/{a['account_id']}", "POST", {"status": "active", "session_label": "attacker"})
        self.assertTrue(r["ok"])
        db = sqlite3.connect(os.path.join(self.pdir, "evidence.db"))
        rows = db.execute("SELECT email, status, session_label FROM accounts").fetchall()
        db.close()
        print("    evidence.db accounts:", rows)
        self.assertEqual(rows, [(a["email"], "active", "attacker")])

        everything = helpers.read_all_bytes(self.pdir)
        secrets_ = [user["password"], user["token"], user["code"], *self.lab.state.sessions]
        leaked = [x for x in secrets_ if x.encode() in everything]
        print("    real secrets found outside sessions/:", leaked)
        self.assertEqual(leaked, [])

    def test_cap_is_enforced_over_the_proxy(self):
        self.setUp_allowed()
        outs = [self.acc("/new", "POST", {"purpose": f"t{i}"}) for i in range(3)]
        print("\n    third /new:", outs[2][0], outs[2][1].get("X-Eva-Refused"), outs[2][2])
        self.assertEqual([o[0] for o in outs], [200, 200, 403])
        self.assertIn("cap reached", outs[2][2]["reason"])

    def test_off_unless_the_program_allows_it(self):
        self.lab = AuthLab()
        self.sc = auth_scope(self.lab)
        self._finish_start()
        code, hdrs, r = self.acc("/new", "POST", {})
        print("\n    /new when not allowed:", code, r["reason"])
        self.assertEqual(code, 403)
        self.assertIn("does not allow", r["reason"])
        self.assertEqual(self.acc("/")[2]["create_allowed"], False)

    def test_bad_requests(self):
        self.setUp_allowed()
        self.assertEqual(self.fetch(f"http://{ACCOUNTS_HOST}/nope")[0], 404)
        self.assertEqual(self.acc("/inbox/acc_000000000000")[0], 400)
        code, _, raw = self.fetch(f"http://{ACCOUNTS_HOST}/new", "POST", None,
                                  {"Content-Type": "application/json"})
        self.assertEqual(code, 200)  # empty body is fine: purpose defaults
        req = urllib.request.Request(f"http://{ACCOUNTS_HOST}/new", data=b"[1,2]", method="POST")
        try:
            self.opener.open(req, timeout=10)
            self.fail("list body accepted")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)
            e.close()


if __name__ == "__main__":
    unittest.main()
