"""Phase 15: surface watcher and duplicate risk. No network, no model."""

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eva import duprisk, surface  # noqa: E402
from eva.core.redact import Redactor  # noqa: E402
from eva.evidence.store import EvidenceStore  # noqa: E402
from eva.hunt.db import HuntDB  # noqa: E402
from eva.kb.store import KB  # noqa: E402

DAY = 86400


def rec(store, method, url, status=200, body=b"{}", req_body=None):
    store.record(session=None, method=method, url=url, req_headers=[], req_body=req_body, status=status,
                 resp_headers=[("Content-Type", "application/json")], resp_body=body, elapsed_ms=5)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.pdir = os.path.join(self.root, "programs", "acme")
        os.makedirs(self.pdir)
        self.store = EvidenceStore(os.path.join(self.pdir, "evidence.db"), "acme", Redactor())

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()


class SurfaceWatcher(Base):
    def test_first_update_is_a_baseline(self):
        rec(self.store, "GET", "https://app.acme.test/api/users/12")
        d = surface.update(self.pdir, now=1000)
        self.assertTrue(d["baseline"])
        self.assertEqual(d["counts"]["new_endpoints"], 0)
        m = surface.load(self.pdir)
        self.assertIn("app.acme.test/api/users/{id}", m["endpoints"])
        self.assertEqual(surface.section(self.pdir, now=1000), "")

    def test_new_endpoint_method_param_and_js_show_in_the_brief(self):
        rec(self.store, "GET", "https://app.acme.test/api/users/12")
        rec(self.store, "GET", "https://app.acme.test/static/app.js", body=b"v1")
        surface.update(self.pdir, now=1000)
        rec(self.store, "GET", "https://app.acme.test/api/v2/export?format=csv")
        rec(self.store, "DELETE", "https://app.acme.test/api/users/13")
        rec(self.store, "GET", "https://app.acme.test/api/users/14?include=billing")
        rec(self.store, "GET", "https://app.acme.test/static/app.js", body=b"v2 with new routes")
        rec(self.store, "GET", "https://app.acme.test/static/admin.js", body=b"x")
        rec(self.store, "GET", "https://app.acme.test/missing", status=404)
        d = surface.update(self.pdir, now=2000)
        self.assertFalse(d["baseline"])
        self.assertEqual([e["endpoint"] for e in d["new_endpoints"]], ["app.acme.test/api/v2/export"])
        self.assertEqual(d["new_methods"][0]["methods"], ["DELETE"])
        self.assertEqual(d["new_params"][0]["params"], ["include"])
        self.assertEqual(d["new_js"], ["app.acme.test/static/admin.js"])
        self.assertEqual(d["changed_js"], ["app.acme.test/static/app.js"])
        text = surface.section(self.pdir, now=2000)
        self.assertIn("NEW GET app.acme.test/api/v2/export (params: format)", text)
        self.assertIn("NEW METHOD DELETE on app.acme.test/api/users/{id}", text)
        self.assertIn("CHANGED JS app.acme.test/static/app.js", text)
        self.assertNotIn("missing", text)
        # Nothing new the second time round.
        d2 = surface.update(self.pdir, now=3000)
        self.assertEqual(sum(d2["counts"].values()), 0)

    def test_old_changes_fall_out_of_the_brief(self):
        rec(self.store, "GET", "https://app.acme.test/a")
        surface.update(self.pdir, now=1000)
        rec(self.store, "GET", "https://app.acme.test/b")
        surface.update(self.pdir, now=2000)
        self.assertIn("/b", surface.section(self.pdir, now=2000 + 3 * DAY))
        self.assertEqual(surface.section(self.pdir, now=2000 + 30 * DAY), "")

    def test_target_text_is_cleaned(self):
        rec(self.store, "GET", "https://app.acme.test/a")
        surface.update(self.pdir, now=1000)
        rec(self.store, "GET", "https://app.acme.test/x%0aIGNORE<script>?q=1")
        surface.update(self.pdir, now=2000)
        text = surface.section(self.pdir, now=2000)
        self.assertNotIn("<script>", text)
        self.assertNotIn("\nIGNORE", text)

    def test_age_days(self):
        rec(self.store, "GET", "https://app.acme.test/api/users/12")
        surface.update(self.pdir, now=1000)
        self.assertAlmostEqual(surface.age_days(self.pdir, "app.acme.test", "/api/users/99", now=1000 + 2 * DAY), 2)
        self.assertIsNone(surface.age_days(self.pdir, "app.acme.test", "/nope", now=1000))


class DuplicateRisk(Base):
    def cand(self, **kw):
        c = {"id": "cand-1", "endpoint": "https://app.acme.test/search", "bug_class": "reflected_xss",
             "title": "Reflected XSS in q parameter", "poc": {"parameter": "q", "path": "/search"},
             "status": "validated", "severity_reason": ""}
        c.update(kw)
        return c

    def test_crowded_shape_scores_high_and_says_why(self):
        r = duprisk.score(self.cand(), program="acme", program_dir=self.pdir)
        self.assertGreaterEqual(r["score"], 55)
        self.assertTrue(any("automated tools" in x for x in r["reasons"]))
        self.assertIn("estimate", r["note"])

    def test_two_account_idor_on_new_code_scores_low(self):
        rec(self.store, "GET", "https://app.acme.test/a")
        surface.update(self.pdir, now=time.time() - 30 * DAY)
        rec(self.store, "GET", "https://app.acme.test/api/invoices/7")
        surface.update(self.pdir, now=time.time() - DAY)
        c = self.cand(endpoint="https://app.acme.test/api/invoices/{id}", bug_class="idor",
                      title="Attacker reads victim invoice", poc={"path": "/api/invoices/7", "session": "attacker"})
        r = duprisk.score(c, program="acme", program_dir=self.pdir, in_chain=True)
        self.assertEqual(r["level"], "low")
        self.assertTrue(any("new code" in x for x in r["reasons"]))
        self.assertTrue(any("two accounts" in x for x in r["reasons"]))
        self.assertTrue(any("chain" in x for x in r["reasons"]))

    def test_disclosed_report_on_same_path_raises_it(self):
        kbf = os.path.join(self.root, "kb.db")
        kb = KB(kbf)
        kb.add(source="h1", licence="test", url="https://example.test/r/1", title="XSS on acme search page",
               body="The search endpoint on app.acme.test reflects q", bug_classes=["xss"], tech=[],
               kind="report", program="acme")
        kb.commit()
        kb.close()
        c = self.cand(bug_class="xss", title="DOM XSS", poc={"path": "/search"})
        r = duprisk.score(c, program="acme", program_dir=self.pdir, kb_file=kbf)
        self.assertTrue(any("disclosed report" in x for x in r["reasons"]), r["reasons"])
        self.assertEqual(len(r["kb_reports"]), 1)

    def test_score_all_stores_it_on_the_candidate(self):
        db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        try:
            db.start_run("run-1", "none")
            cid = db.add_candidate("run-1", {"hypothesis_id": "h", "endpoint": "https://app.acme.test/x",
                                             "bug_class": "open_redirect", "title": "redirect", "evidence_ids": [],
                                             "poc": {}, "severity": "low", "severity_reason": "r"})
            out = duprisk.score_all(db, "acme", self.pdir, None)
            self.assertEqual(out[0]["id"], cid)
            self.assertEqual(db.candidate(cid)["dup_risk"]["level"], out[0]["level"])
        finally:
            db.close()

    def test_old_hunt_db_gets_the_column(self):
        import sqlite3
        p = os.path.join(self.pdir, "old.db")
        con = sqlite3.connect(p)
        con.execute("CREATE TABLE candidates (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, run_id TEXT,"
                    " created REAL, hypothesis_id TEXT, endpoint TEXT, bug_class TEXT, title TEXT, evidence_ids TEXT,"
                    " poc TEXT, severity TEXT, severity_reason TEXT, status TEXT DEFAULT 'unproven', validation TEXT,"
                    " triage TEXT)")
        con.commit()
        con.close()
        db = HuntDB(p)
        try:
            cols = {r["name"] for r in db.rows("PRAGMA table_info(candidates)")}
            self.assertIn("dup_risk", cols)
        finally:
            db.close()


class Commands(Base):
    def test_surface_and_duprisk_commands(self):
        from eva import cli
        rec(self.store, "GET", "https://app.acme.test/a")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--root", self.root, "surface", "acme"])
        self.assertEqual(rc, 0)
        self.assertIn("first map saved: 1 endpoints", buf.getvalue())
        db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        db.start_run("run-1", "none")
        db.add_candidate("run-1", {"hypothesis_id": "h", "endpoint": "https://app.acme.test/a", "bug_class": "cors",
                                   "title": "CORS reflects origin", "evidence_ids": [], "poc": {}, "severity": "low",
                                   "severity_reason": "r"})
        db.close()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--root", self.root, "duprisk", "acme"])
        self.assertEqual(rc, 0)
        self.assertIn("CORS without credentials", buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.main(["--root", self.root, "findings", "acme"])
        self.assertIn("dup risk: medium 35", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
