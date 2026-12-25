"""Coverage from traffic (eva/traffic_coverage.py) and its place in the next run's brief."""

import json
import os
import shutil
import tempfile
import unittest

import helpers  # noqa: F401
from eva import carryover, traffic_coverage as TC
from eva.core.redact import Redactor
from eva.evidence.store import EvidenceStore
from eva.hunt.db import HuntDB

H = "https://shop.example.test"


class Ledger(unittest.TestCase):
    def setUp(self):
        self.pdir = tempfile.mkdtemp(prefix="eva-tcov-")
        self.store = EvidenceStore(os.path.join(self.pdir, "evidence.db"), "shop", Redactor())

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def rec(self, url, session=None, method="GET", body=None, status=200):
        hdrs = [("Content-Type", "application/json")] if body and body.startswith("{") else []
        self.store.record(session=session, method=method, url=url, req_headers=hdrs,
                          req_body=body.encode() if body else None, status=status,
                          resp_headers=[("Content-Type", "application/json")], resp_body=b"{}", elapsed_ms=5)

    def test_classes_from_payloads_and_gaps_from_shape(self):
        self.rec(H + "/api/orders/101", session="victim")
        self.rec(H + "/api/orders/101", session="attacker")
        self.rec(H + "/api/invoices/7", session="victim")
        self.rec(H + "/api/search?q=shoes", session="victim")
        self.rec(H + "/api/search?q=%27%20OR%201%3D1--", session="victim")
        self.rec(H + "/go?next=https://evil.example/", session=None)
        self.rec(H + "/api/files?path=../../etc/passwd", session="victim", status=400)
        self.rec(H + "/static/app.js")
        led = TC.build(self.pdir)
        r = led["routes"]
        orders = r[f"GET {H}/api/orders/{{id}}"]
        self.assertIn("second_account", orders["tried"])
        self.assertEqual(orders["missing"], ["no_login"])
        inv = r[f"GET {H}/api/invoices/{{id}}"]
        self.assertEqual(sorted(inv["missing"]), ["no_login", "second_account"])
        search = r[f"GET {H}/api/search"]
        self.assertIn("sqli", search["tried"])
        self.assertIn("xss", search["missing"])
        self.assertIn("open_redirect", r[f"GET {H}/go"]["tried"])
        self.assertIn("traversal", r[f"GET {H}/api/files"]["tried"])
        self.assertNotIn(f"GET {H}/static/app.js", r)
        self.assertTrue(os.path.isfile(os.path.join(self.pdir, "coverage", "traffic.json")))
        lt = dict(TC.least_tested(led))
        self.assertEqual(list(lt)[0], f"GET {H}/go")  # url-like param: three checks never sent
        self.assertEqual(sorted(lt[f"GET {H}/go"]), ["sqli", "ssrf", "xss"])
        self.assertLess(list(lt).index(f"GET {H}/api/invoices/{{id}}"), list(lt).index(f"GET {H}/api/orders/{{id}}"))
        self.assertNotIn(f"GET {H}/api/files", lt)  # never answered 2xx: not offered

    def test_variant_leads_and_brief(self):
        self.rec(H + "/api/orders/101", session="victim")
        self.rec(H + "/api/orders/101", session="attacker")
        self.rec(H + "/api/invoices/7", session="victim")
        self.rec(H + "/api/addresses/3", session="victim")
        self.rec(H + "/blog/post/3", session="victim")
        led = TC.build(self.pdir)
        vl = TC.variant_leads(led, [(H + "/api/orders/{id}", "idor")])
        self.assertEqual(vl[0][1], "second_account")
        self.assertEqual(sorted(vl[0][2]), [f"GET {H}/api/addresses/{{id}}", f"GET {H}/api/invoices/{{id}}"])
        text = TC.brief(self.pdir, [(H + "/api/orders/{id}", "idor")])
        self.assertIn("Least tested so far", text)
        self.assertIn("as a second account", text)
        self.assertIn("Variants of earlier findings", text)

    def test_carryover_includes_it_within_the_cap(self):
        for i in range(60):
            self.rec(H + f"/api/thing{i}/5", session="victim")
        db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        try:
            db.start_run("r1", "agents")
            db.end_run("r1", "done", "ok", {})
        finally:
            db.close()
        text = carryover.section(self.pdir)
        self.assertIn("Least tested so far", text)
        self.assertLessEqual(len(text), carryover.MAX_CHARS + 200)
        self.assertLessEqual(len(carryover.section(self.pdir, max_chars=200)), 260)

    def test_no_evidence_means_no_section(self):
        os.remove(os.path.join(self.pdir, "evidence.db"))
        self.assertEqual(TC.brief(self.pdir), "")


if __name__ == "__main__":
    unittest.main()


class SourceMaps(unittest.TestCase):
    """Recon follows a bundle's sourceMappingURL and reads routes from the original sources."""

    def test_routes_from_a_source_map(self):
        from eva.recon.pipeline import run_recon
        from eva.scope.model import load_scope
        from eva.eval import run_eval as E
        from eva.agentrun import scope_targets
        root = tempfile.mkdtemp(prefix="eva-smap-")
        try:
            pdir = E.setup_lab_sandbox(root)
            scope = load_scope(os.path.join(pdir, "scope.yaml"))
            base = next(iter(scope_targets(scope))).rstrip("/")
            site = {
                "/": ("text/html", '<html><script src="/static/app.js"></script></html>'),
                "/static/app.js": ("application/javascript", 'var a=1;\n//# sourceMappingURL=app.js.map'),
                "/static/app.js.map": ("application/json", json.dumps({
                    "version": 3, "sources": ["webpack:///src/api/admin.ts"],
                    "sourcesContent": ['fetch("/api/internal/admin/users");\nconst x = `/api/v2/exports/${id}/download`;']})),
            }
            ev = {}

            class Egress:
                def request(self, spec):
                    path = spec["url"][len(base):] or "/"
                    path = path.split("?")[0]
                    ct, body = site.get(path, ("text/plain", "not found"))
                    eid = f"e{len(ev)}"
                    ev[eid] = {"resp_body": body}
                    return {"ok": True, "status": 200 if path in site else 404, "evidence_id": eid,
                            "headers": [("Content-Type", ct)]}

                def evidence(self, eid):
                    return ev[eid]
            out = os.path.join(root, "recon")
            os.makedirs(out)
            run_recon(Egress(), scope, out, [base + "/"])
            eps = [e["endpoint"] for e in json.load(open(os.path.join(out, "endpoints.json")))]
            self.assertIn("/api/internal/admin/users", eps)
            self.assertIn("/api/v2/exports/{id}/download", eps)
            maps = json.load(open(os.path.join(out, "source_maps.json")))
            self.assertEqual(maps[0]["sample_sources"], ["webpack:///src/api/admin.ts"])
        finally:
            shutil.rmtree(root, ignore_errors=True)
