"""Phase 3: deterministic recon through the gateway (scope gate + rate limit)."""

import json
import os
import time
import unittest

import helpers
from eva.engine.egress import InProcessEgress
from eva.recon.pipeline import run_recon, template
from eva.scope.gateway import Gateway
from eva.scope.model import parse_scope
from labs.idor_lab import Lab


class Recon(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().start()
        host = f"127.0.0.1:{self.lab.port}"
        self.scope_dict = helpers.base_scope(hosts=[host], paths={"allow": ["/*"], "deny": ["/internal/*"]},
                                             rate_limit={"default_rps": 50})
        self.pdir = helpers.make_program(self.scope_dict)
        self.gw = Gateway(parse_scope(self.scope_dict), self.pdir)
        self.out = os.path.join(self.pdir, "recon")

    def tearDown(self):
        self.gw.close()
        self.lab.close()

    def load(self, name):
        with open(os.path.join(self.out, name)) as fh:
            return json.load(fh)

    def test_recon_finds_endpoints_and_writes_clean_json(self):
        summary = run_recon(InProcessEgress(self.gw), self.gw.scope, self.out, [self.lab.base + "/"],
                            session="attacker")
        print("\n    recon summary:", json.dumps(summary, sort_keys=True))
        eps = {e["endpoint"]: e for e in self.load("endpoints.json")}
        for t in ("/api/orders/{id}", "/api/invoices/{id}", "/api/docs/{id}", "/api/admin/users",
                  "/api/admin/stats", "/api/me", "/api/orders"):
            self.assertIn(t, eps, f"missing {t}")
        self.assertTrue(eps["/api/orders/{id}"]["has_object_id"])
        self.assertEqual(eps["/api/orders/{id}"]["collection"], "/api/orders")
        for e in eps.values():
            for eid in e["evidence_ids"]:
                self.assertTrue(self.gw.evidence.exists(eid), eid)
        forms = self.load("forms.json")
        posts = [f for f in forms if f["method"] == "POST"]
        self.assertEqual(len(posts), 1, forms)
        self.assertIn("message", [i["name"] for i in posts[0]["inputs"]])
        gets = {f["action"].split("?")[0].rsplit("/", 1)[-1] for f in forms if f["method"] == "GET"}
        self.assertTrue({"search", "greet"} <= gets, forms)

    def test_out_of_scope_links_listed_not_fetched(self):
        run_recon(InProcessEgress(self.gw), self.gw.scope, self.out, [self.lab.base + "/"])
        oos = {o["url"] for o in self.load("out_of_scope.json")}
        self.assertIn("https://evil.example.com/steal", oos)
        self.assertIn("http://127.0.0.1:1/other", oos)
        self.assertEqual(self.gw.evidence.refusals(), [], "recon must not even ask the gateway for out-of-scope URLs")
        self.assertNotIn("/internal/", self.lab.hits)

    def test_recon_never_posts_forms(self):
        run_recon(InProcessEgress(self.gw), self.gw.scope, self.out, [self.lab.base + "/"])
        self.assertFalse([k for k in self.lab.hits if k.startswith(("POST", "DELETE"))], self.lab.hits)

    def test_recon_obeys_rate_limit(self):
        self.gw.close()
        slow = dict(self.scope_dict, rate_limit={"default_rps": 5})
        self.gw = Gateway(parse_scope(slow), self.pdir)
        t0 = time.monotonic()
        s = run_recon(InProcessEgress(self.gw), self.gw.scope, self.out, [self.lab.base + "/"], max_pages=11)
        took = time.monotonic() - t0
        print(f"\n    {s['requests']} recon requests at 5 rps took {took:.2f}s")
        self.assertEqual(s["requests"], 11)
        self.assertGreaterEqual(took, 1.9)

    def test_recon_is_deterministic(self):
        run_recon(InProcessEgress(self.gw), self.gw.scope, self.out, [self.lab.base + "/"])
        first = [(e["endpoint"], e["methods"]) for e in self.load("endpoints.json")]
        run_recon(InProcessEgress(self.gw), self.gw.scope, self.out, [self.lab.base + "/"])
        second = [(e["endpoint"], e["methods"]) for e in self.load("endpoints.json")]
        self.assertEqual(first, second)

    def test_template(self):
        self.assertEqual(template("/api/orders/102"), "/api/orders/{id}")
        self.assertEqual(template("/u/3f2b1c9e-1111-2222-3333-444455556666/x"), "/u/{uuid}/x")


if __name__ == "__main__":
    unittest.main()
