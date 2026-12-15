"""Phase 15: chain builder. No network, no model."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eva import chains, duprisk  # noqa: E402
from eva.hunt.db import HuntDB  # noqa: E402


def add(db, endpoint, cls, status="unproven"):
    cid = db.add_candidate("run_1", {"hypothesis_id": None, "endpoint": endpoint, "bug_class": cls,
                                     "title": f"{cls} {endpoint}", "evidence_ids": [], "poc": {"method": "GET",
                                                                                                "path": endpoint},
                                     "severity": "low", "severity_reason": "t"})
    db.set_candidate(cid, status=status)
    return cid


class Chains(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.pdir = os.path.join(self.root, "programs", "acme")
        os.makedirs(os.path.join(self.pdir, "surface"))
        self.db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        self.db.start_run("run_1", "test")

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def surface(self, *keys):
        with open(os.path.join(self.pdir, "surface", "map.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "updated": 1, "endpoints": {k: {"methods": ["GET"], "params": []} for k in keys},
                       "js": {}}, fh)

    def test_nothing_without_a_pair(self):
        add(self.db, "/go", "open_redirect")
        self.assertEqual(chains.build(self.db, self.pdir), [])

    def test_open_redirect_and_oauth_make_token_theft(self):
        r = add(self.db, "/go", "open_redirect", "validated")
        self.surface("app.acme.test/oauth/authorize", "app.acme.test/api/me")
        found = chains.build(self.db, self.pdir)
        self.assertEqual(found[0]["title"], "OAuth token theft through the open redirect")
        self.assertEqual(found[0]["severity"], "high")
        self.assertEqual(found[0]["parts"][0]["candidate"], r)
        self.assertIn("redirect_uri", found[0]["proof"])

    def test_two_findings_and_ordering_and_rejected_left_out(self):
        leak = add(self.db, "/api/users/export", "info_disclosure")
        idor = add(self.db, "/api/orders/{id}", "idor", "validated")
        add(self.db, "/api/x", "cors", "rejected")
        found = chains.build(self.db, self.pdir)
        self.assertEqual([c["severity"] for c in found], ["critical"])
        self.assertEqual({p["candidate"] for p in found[0]["parts"]}, {leak, idor})
        self.assertEqual(found[0]["status"], "parts not all validated")
        self.assertEqual(chains.candidate_ids(found), {leak, idor})

    def test_brief_section_and_chain_lowers_duplicate_risk(self):
        leak = add(self.db, "/api/users/export", "info_disclosure")
        add(self.db, "/api/orders/{id}", "idor")
        found = chains.build(self.db, self.pdir)
        chains.save(self.pdir, found)
        text = chains.section(self.pdir)
        self.assertIn("## Possible chains to prove", text)
        self.assertIn("CRITICAL Mass data exposure", text)
        alone = {r["id"]: r for r in duprisk.score_all(self.db, "acme", self.pdir, None)}[leak]["score"]
        chained = {r["id"]: r for r in duprisk.score_all(self.db, "acme", self.pdir, None,
                                                          chain_ids=chains.candidate_ids(found))}[leak]["score"]
        self.assertEqual(alone - chained, 15)

    def test_eva_chains_command(self):
        from eva import cli

        add(self.db, "/api/users/export", "info_disclosure")
        add(self.db, "/api/orders/{id}", "idor")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["--root", self.root, "chains", "acme"])
        self.assertEqual(rc, 0)
        self.assertIn("CRITICAL", out.getvalue())
        self.assertIn("prove:", out.getvalue())
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "chains.json")))


if __name__ == "__main__":
    unittest.main()
