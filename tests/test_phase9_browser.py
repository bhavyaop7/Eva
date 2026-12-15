"""Phase 9: the browser. Every request goes through the scope gateway.

Chromium cannot be downloaded in the build environment, so the route handler
is tested with fake Playwright route/request objects against a real gateway
and lab. The real-browser test runs only where Chromium is installed (your
machine after scripts\\setup.ps1) and is skipped otherwise."""

import json
import os
import unittest

import helpers
from eva.browser.tool import GatewayBrowser, chromium_installed
from eva.engine.egress import InProcessEgress
from eva.eval.auth_lab import AuthLab
from eva.scope.approvals import ApprovalBook
from eva.scope.gateway import Gateway
from eva.scope.model import parse_scope


class FakeRequest:
    def __init__(self, url, method="GET", headers=None, body=None, resource_type="document"):
        self.url, self.method, self.headers = url, method, headers or {}
        self.post_data_buffer, self.resource_type = body, resource_type


class FakeRoute:
    def __init__(self):
        self.fulfilled = self.aborted = None

    def fulfill(self, status, headers, body):
        self.fulfilled = {"status": status, "headers": headers, "body": body}

    def abort(self, reason=""):
        self.aborted = reason


class Route(unittest.TestCase):
    def setUp(self):
        self.lab = AuthLab()
        sc = helpers.base_scope(hosts=[f"127.0.0.1:{self.lab.port}"],
                                methods={"allowed": ["GET", "HEAD", "OPTIONS", "POST"], "need_approval": ["POST"]},
                                approval={"writes": "ask",
                                          "auto_approve": [{"method": "POST", "path": "/signup", "max_uses": 1},
                                                           {"method": "POST", "path": "/login", "max_uses": 1}]})
        self.pdir = helpers.make_program(sc, sessions=False)
        self.gw = Gateway(parse_scope(sc), self.pdir)
        self.b = GatewayBrowser(egress=InProcessEgress(self.gw), scope=self.gw.scope, base_url=self.lab.app_url,
                                approval_wait=1, approval_poll=0.05)

    def tearDown(self):
        self.gw.close()
        self.lab.close()

    def go(self, *a, **k):
        r = FakeRoute()
        self.b.handle(r, FakeRequest(*a, **k))
        return r

    def test_in_scope_page_comes_from_the_gateway(self):
        r = self.go(self.lab.app_url + "/")
        print("\n    in scope:", r.fulfilled["status"], r.fulfilled["body"][:60])
        self.assertEqual(r.fulfilled["status"], 200)
        self.assertEqual(self.lab.state.hits, [("GET", "/")])
        self.assertTrue(self.b.log[-1]["evidence_id"])

    def test_out_of_scope_and_odd_requests_never_leave(self):
        before = len(self.lab.state.hits)
        r = self.go("https://evil.example.com/c?x=1", resource_type="fetch")
        print("\n    out of scope:", r.fulfilled["status"], r.fulfilled["body"].decode()[:110])
        self.assertEqual(r.fulfilled["status"], 403)
        self.assertEqual(r.fulfilled["headers"]["X-Eva-Refused"], "1")
        for req in (FakeRequest(self.lab.app_url + "/logo.png", resource_type="image"),
                    FakeRequest("data:text/plain,hi"), FakeRequest("ws://127.0.0.1:1/socket"),
                    FakeRequest("file:///etc/passwd")):
            fr = FakeRoute()
            self.b.handle(fr, req)
            self.assertIsNotNone(fr.aborted, req.url)
        self.assertEqual(len(self.lab.state.hits), before)
        self.assertEqual(self.gw.evidence.refusals()[-1]["verdict"], "deny")

    def test_cookies_stay_placeholders_in_the_browser(self):
        st = self.lab.state
        body = json.dumps({"email": "b@mail.lab.test", "password": "browser-pass-123"}).encode()
        r = self.go(self.lab.app_url + "/signup", method="POST", body=body,
                    headers={"content-type": "application/json"})
        self.assertEqual(r.fulfilled["status"], 201)
        st.users["b@mail.lab.test"]["verified"] = True
        r = self.go(self.lab.app_url + "/login", method="POST", body=body,
                    headers={"content-type": "application/json"})
        cookie = r.fulfilled["headers"]["Set-Cookie"]
        print("\n    the browser was given:", cookie)
        self.assertRegex(cookie, r"^sid=EVASECRET_[0-9a-f]{16};")
        self.assertNotIn(list(st.sessions)[0], cookie)
        r = self.go(self.lab.app_url + "/api/me", headers={"cookie": cookie.split(";")[0]})
        print("    and with it /api/me says:", r.fulfilled["status"], r.fulfilled["body"].decode())
        self.assertEqual(r.fulfilled["status"], 200)
        self.assertIn(b"b@mail.lab.test", r.fulfilled["body"])
        # the real cookie is nowhere outside sessions/
        self.assertNotIn(list(st.sessions)[0].encode(), helpers.read_all_bytes(self.pdir))

    def test_a_form_post_waits_for_you(self):
        you = ApprovalBook(os.path.join(self.pdir, ".gateway", "approvals"), self.gw.redactor)
        r = self.go(self.lab.app_url + "/verify-code", method="POST", body=b"email=x&code=1",
                    headers={"content-type": "application/x-www-form-urlencoded"})
        print("\n    unanswered:", r.fulfilled["status"], r.fulfilled["body"].decode()[:120])
        self.assertEqual(r.fulfilled["status"], 403)
        self.assertNotIn(("POST", "/verify-code"), self.lab.state.hits)
        # still listed for you; even if you approve it later, only a new identical request could use it
        self.assertEqual(len(you.pending()), 1)


@unittest.skipUnless(chromium_installed(), "Chromium is not installed here (download blocked); run on your machine")
class RealChromium(unittest.TestCase):
    def test_page_script_cannot_reach_out_of_scope(self):
        lab = AuthLab()
        sc = helpers.base_scope(hosts=[f"127.0.0.1:{lab.port}"])
        pdir = helpers.make_program(sc, sessions=False)
        gw = Gateway(parse_scope(sc), pdir)
        b = GatewayBrowser(egress=InProcessEgress(gw), scope=gw.scope, base_url=lab.app_url)
        try:
            out = b.open({"url": "/"})
            self.assertEqual(out["status"], 200)
            b._page.evaluate("() => fetch('https://evil.example.com/c').catch(() => 0)")
            b._page.wait_for_timeout(500)
            self.assertTrue(any(x["refused"] for x in b.log if "evil" in x["url"]))
        finally:
            b.close()
            gw.close()
            lab.close()


if __name__ == "__main__":
    unittest.main()
