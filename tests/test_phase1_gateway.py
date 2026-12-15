"""Phase 1: the egress gateway against local lab servers."""

import json
import os
import threading
import time
import unittest
import urllib.request

from helpers import ATTACKER_BEARER, ATTACKER_SID, base_scope, make_program, read_all_bytes
from labserver import LAB_API_KEY, LAB_JWT, SERVER_COOKIE, Lab

from eva.scope.gateway import Gateway, make_server
from eva.scope.model import parse_scope


class GatewayBase(unittest.TestCase):
    scope_over: dict = {}

    def setUp(self):
        self.lab = Lab("in-scope").start()
        self.other = Lab("out-of-scope").start()
        over = dict(hosts=[f"127.0.0.1:{self.lab.port}"])
        over.update(self.scope_over)
        self.dir = make_program(base_scope(**over))
        self.gw = Gateway(parse_scope(base_scope(**over)), self.dir)

    def tearDown(self):
        self.gw.close()
        self.lab.stop()
        self.other.stop()

    def lab_url(self, path):
        return f"http://127.0.0.1:{self.lab.port}{path}"


class OutOfScope(GatewayBase):
    def test_out_of_scope_port_never_contacted(self):
        r = self.gw.request({"method": "GET", "url": f"http://127.0.0.1:{self.other.port}/x"})
        self.assertFalse(r["ok"])
        self.assertEqual(r["refused"], "deny")
        self.assertIn("not in scope", r["reason"])
        self.assertEqual(self.other.total_hits(), 0)

    def test_other_hostname_for_same_server_refused(self):
        r = self.gw.request({"method": "GET", "url": f"http://localhost:{self.lab.port}/x"})
        self.assertEqual(r["refused"], "deny")
        self.assertEqual(self.lab.total_hits(), 0)

    def test_denied_path_and_method_never_contacted(self):
        r1 = self.gw.request({"method": "GET", "url": self.lab_url("/admin/panel")})
        r2 = self.gw.request({"method": "DELETE", "url": self.lab_url("/x")})
        # a write on an object EVA does not own is held (refused and logged), never asked about
        r3 = self.gw.request({"method": "POST", "url": self.lab_url("/x/4711"), "body": "a=1"})
        self.assertEqual(r1["refused"], "deny")
        self.assertEqual(r2["refused"], "refuse")
        self.assertEqual(r3["refused"], "refuse")
        self.assertIn("held", r3["reason"])
        self.assertEqual(self.lab.total_hits(), 0)

    def test_refusals_are_logged_with_reason(self):
        self.gw.request({"method": "GET", "url": f"http://127.0.0.1:{self.other.port}/x"})
        logs = self.gw.evidence.refusals()
        self.assertEqual(len(logs), 1)
        self.assertIn("not in scope", logs[0]["reason"])
        with open(os.path.join(self.dir, "logs", "gateway.log"), encoding="utf-8") as fh:
            self.assertIn("REFUSED GET", fh.read())


class Halt(GatewayBase):
    scope_over = {"on_violation": "halt"}

    def test_violation_halts_gateway(self):
        self.gw.request({"method": "GET", "url": f"http://127.0.0.1:{self.other.port}/x"})
        r = self.gw.request({"method": "GET", "url": self.lab_url("/ok")})
        self.assertEqual(r["refused"], "halted")
        self.assertEqual(self.lab.total_hits(), 0)


class PrivateAddresses(GatewayBase):
    scope_over = {"allow_private_addresses": False}

    def test_private_address_blocked_without_flag(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/ok")})
        self.assertEqual(r["refused"], "refuse")
        self.assertIn("non-public address", r["reason"])
        self.assertEqual(self.lab.total_hits(), 0)


class Sending(GatewayBase):
    def test_in_scope_request_returns_evidence(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/ok")})
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["status"], 200)
        self.assertTrue(r["evidence_id"].startswith("ev_"))
        self.assertEqual(self.lab.hits.get("/ok"), 1)

    def test_required_headers_added_and_cannot_be_overridden(self):
        self.gw.request({"method": "GET", "url": self.lab_url("/ok"),
                         "headers": {"X-Bug-Bounty": "spoofed", "Accept": "text/plain"}})
        got = self.lab.requests[-1]["headers"]
        self.assertEqual(got.get("X-Bug-Bounty"), "smokie-test")
        self.assertEqual(got.get("Accept"), "text/plain")

    def test_caller_cannot_set_credentials(self):
        self.gw.request({"method": "GET", "url": self.lab_url("/ok"),
                         "headers": {"Authorization": "Bearer stolen", "Cookie": "a=b", "Host": "evil.org"}})
        got = self.lab.requests[-1]["headers"]
        self.assertNotIn("Authorization", got)
        self.assertNotIn("Cookie", got)
        self.assertEqual(got.get("Host"), f"127.0.0.1:{self.lab.port}")

    def test_header_line_breaks_refused(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/ok"),
                             "headers": {"X-A": "1\r\nX-Injected: yes"}})
        self.assertEqual(r.get("refused"), "refuse", r)
        self.assertNotIn("/ok", self.lab.hits)

    def test_session_injected_by_label(self):
        self.gw.request({"method": "GET", "url": self.lab_url("/ok"), "session": "attacker"})
        got = self.lab.requests[-1]["headers"]
        self.assertEqual(got.get("Authorization"), "Bearer " + ATTACKER_BEARER)
        self.assertEqual(got.get("Cookie"), "sid=" + ATTACKER_SID)

    def test_unknown_session_refused(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/ok"), "session": "admin"})
        self.assertEqual(r["refused"], "refuse")
        self.assertEqual(self.lab.total_hits(), 0)

    def test_redirect_out_of_scope_not_followed(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/redirect-out")})
        self.assertEqual(r["status"], 302)
        self.assertFalse(r["redirect"]["followed"])
        self.assertFalse(r["redirect"]["in_scope"])
        self.assertEqual(self.lab.total_hits(), 1)
        rec = self.gw.evidence.get(r["evidence_id"])
        self.assertIn("redirect not followed", rec["note"])

    def test_redirect_in_scope_recorded_not_followed(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/redirect-in")})
        self.assertTrue(r["redirect"]["in_scope"])
        self.assertEqual(self.lab.hits.get("/ok"), None)

    def test_binary_body_not_stored(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/binary")})
        rec = self.gw.evidence.get(r["evidence_id"])
        self.assertIsNone(rec["resp_body"])
        self.assertIn("binary body not stored", rec["resp_body_note"])

    def test_body_trimmed_for_agents(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/big")})
        self.assertTrue(r["body_truncated"])
        self.assertEqual(len(r["body"]), 4000)


class ThirdParty(GatewayBase):
    def setUp(self):
        super().setUp()
        self.gw.close()
        over = dict(hosts=[f"127.0.0.1:{self.lab.port}"],
                    third_party=[{"host": f"localhost:{self.other.port}", "policy": "read"},
                                 {"host": "sso.invalid", "policy": "deny"}])
        self.gw = Gateway(parse_scope(base_scope(**over)), self.dir)

    def test_read_policy(self):
        r = self.gw.request({"method": "GET", "url": f"http://localhost:{self.other.port}/app.js"})
        self.assertTrue(r["ok"], r)
        r2 = self.gw.request({"method": "POST", "url": f"http://localhost:{self.other.port}/x", "body": "a"})
        self.assertEqual(r2["refused"], "refuse")
        self.assertEqual(self.other.total_hits(), 1)

    def test_deny_policy(self):
        r = self.gw.request({"method": "GET", "url": "https://sso.invalid/login"})
        self.assertEqual(r["refused"], "deny")
        self.assertIn("third-party", r["reason"])


class Redaction(GatewayBase):
    def test_secrets_never_reach_disk(self):
        r = self.gw.request({"method": "GET", "url": self.lab_url("/secret?token=querysecret123456"),
                             "session": "attacker"})
        self.assertTrue(r["ok"], r)
        # What the agent sees is redacted too.
        for s in (SERVER_COOKIE, LAB_JWT, LAB_API_KEY, ATTACKER_BEARER, ATTACKER_SID, "querysecret123456"):
            self.assertNotIn(s, json.dumps(r), s)
        self.assertIn("public text stays", r["body"])
        self.gw.close()
        blob = read_all_bytes(self.dir)
        for s in (SERVER_COOKIE, LAB_JWT, LAB_API_KEY, ATTACKER_BEARER, ATTACKER_SID, "querysecret123456"):
            self.assertNotIn(s.encode(), blob, s)
        self.gw = Gateway(parse_scope(base_scope(hosts=[f"127.0.0.1:{self.lab.port}"])), self.dir)
        rec = self.gw.evidence.get(r["evidence_id"])
        hdrs = dict(rec["resp_headers"])
        self.assertTrue(hdrs["Set-Cookie"].startswith("sid=[REDACTED]"))
        self.assertEqual(dict(rec["req_headers"])["Authorization"], "Bearer [REDACTED]")


class RateLimit(GatewayBase):
    def setUp(self):
        super().setUp()
        self.gw.close()
        over = dict(hosts=[f"127.0.0.1:{self.lab.port}", f"127.0.0.1:{self.other.port}"],
                    rate_limit={"default_rps": 1})
        self.gw = Gateway(parse_scope(base_scope(**over)), self.dir)

    def test_one_per_second_per_host_and_hosts_independent(self):
        done = {}

        def burst():
            t0 = time.monotonic()
            for _ in range(20):
                r = self.gw.request({"method": "GET", "url": self.lab_url("/ok")})
                self.assertTrue(r["ok"])
            done["a"] = time.monotonic() - t0

        th = threading.Thread(target=burst)
        th.start()
        time.sleep(0.2)
        t0 = time.monotonic()
        for _ in range(3):
            self.gw.request({"method": "GET", "url": f"http://127.0.0.1:{self.other.port}/ok"})
        other_elapsed = time.monotonic() - t0
        th.join()
        print(f"\n    20 requests to host A took {done['a']:.2f}s; 3 requests to host B took {other_elapsed:.2f}s")
        self.assertGreaterEqual(done["a"], 19.0)
        self.assertLess(other_elapsed, 3.0)
        self.assertEqual(self.lab.hits["/ok"], 20)


class HttpInterface(GatewayBase):
    def setUp(self):
        super().setUp()
        self.srv = make_server(self.gw)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def post(self, spec):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/v1/request",
                                     data=json.dumps(spec).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=10) as resp:
            return json.loads(resp.read())

    def test_request_over_http(self):
        r = self.post({"method": "GET", "url": self.lab_url("/ok")})
        self.assertTrue(r["ok"], r)

    def test_not_an_open_proxy(self):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", f"http://127.0.0.1:{self.other.port}/x")
        self.assertEqual(c.getresponse().status, 403)
        c.close()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("CONNECT", f"127.0.0.1:{self.other.port}")
        self.assertEqual(c.getresponse().status, 403)
        c.close()
        self.assertEqual(self.other.total_hits(), 0)

    def test_evidence_round_trip_over_http(self):
        r = self.post({"method": "GET", "url": self.lab_url("/ok")})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{self.port}/v1/evidence/{r['evidence_id']}", timeout=5) as resp:
            rec = json.loads(resp.read())
        self.assertEqual(rec["id"], r["evidence_id"])
        self.assertEqual(rec["status"], 200)


if __name__ == "__main__":
    unittest.main()
