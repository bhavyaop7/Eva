"""Phase 15: the two-account permission matrix, against the seeded IDOR lab. No model."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import helpers  # noqa: E402
from eva import authz_matrix  # noqa: E402
from eva.engine.egress import InProcessEgress  # noqa: E402
from eva.hunt.db import HuntDB  # noqa: E402
from eva.hunt.validator import Validator  # noqa: E402
from eva.scope.gateway import Gateway  # noqa: E402
from eva.scope.model import parse_scope  # noqa: E402
from labs.idor_lab import Lab  # noqa: E402


class Matrix(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().start()
        self.pdir, self.sc = helpers.lab_program(self.lab)
        self.scope = parse_scope(self.sc)
        self.gw = Gateway(self.scope, self.pdir)
        self.eg = InProcessEgress(self.gw)
        self.db = HuntDB(os.path.join(self.pdir, "hunt.db"))

    def tearDown(self):
        self.db.close()
        self.gw.close()
        self.lab.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def browse_as_victim(self):
        """What a hunt leaves in the evidence log: the victim reading its own things."""
        me = self.eg.request({"method": "GET", "url": self.lab.base + "/api/me", "session": "victim"})
        vid = json.loads(self.gw.evidence.get(me["evidence_id"])["resp_body"])["id"] \
            if hasattr(self.gw.evidence, "get") else None
        if vid is None:
            vid = json.loads(self.eg.evidence(me["evidence_id"])["resp_body"])["id"]
        own = {name: [k for k, v in getattr(self.lab, name).items() if v["owner"] == vid]
               for name in ("orders", "invoices", "messages")}
        paths = ["/api/orders", f"/api/orders/{own['orders'][0]}", f"/api/invoices/{own['invoices'][0]}",
                 f"/api/messages/{own['messages'][0]}", "/api/profile/2", "/api/catalog"]
        for p in paths:
            r = self.eg.request({"method": "GET", "url": self.lab.base + p, "session": "victim"})
            self.assertTrue(r.get("ok"), (p, r))
        return own

    def test_finds_the_idor_and_leaves_the_traps(self):
        self.browse_as_victim()
        items = authz_matrix.victim_reads(self.pdir, self.scope)
        self.assertTrue(items[0]["has_id"])  # id-bearing shapes first
        said = []
        out = authz_matrix.run(self.pdir, self.scope, self.db, lambda base: Validator(self.eg, base),
                               egress=self.eg, say=said.append)
        verdicts = {r["endpoint"].split(str(self.lab.port), 1)[1]: r["verdict"] for r in out["rows"]}
        self.assertEqual(verdicts["/api/orders/{id}"], "confirmed")
        for trap in ("/api/invoices/{id}", "/api/messages/{id}", "/api/orders", "/api/me"):
            self.assertNotEqual(verdicts.get(trap), "confirmed", trap)
        self.assertNotEqual(verdicts.get("/api/profile/{id}"), "confirmed")  # public profile, not an IDOR
        self.assertEqual(len(out["confirmed"]), 1)
        cid = out["confirmed"][0]
        c = self.db.candidate(cid)
        self.assertEqual(c["status"], "validated")
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "review", cid + ".md")))
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "matrix", out["run_id"] + ".json")))
        # Every replay went through the gateway and is in the evidence log.
        self.assertTrue(c["evidence_ids"])
        # Second run: the confirmed one is a duplicate, nothing new is filed.
        out2 = authz_matrix.run(self.pdir, self.scope, self.db, lambda base: Validator(self.eg, base),
                                egress=self.eg, say=said.append, now=1e9)
        self.assertEqual(out2["confirmed"], [])
        self.assertTrue(any(r.get("duplicate_of") == cid for r in out2["rows"]))

    def test_nothing_to_do_without_victim_reads(self):
        said = []
        out = authz_matrix.run(self.pdir, self.scope, self.db, lambda base: Validator(self.eg, base), say=said.append)
        self.assertEqual(out["tested"], 0)
        self.assertIn("no victim reads", said[0])

    def test_excluded_class_is_respected(self):
        self.browse_as_victim()
        scope = parse_scope({**self.sc, "excluded_bug_classes": ["idor"]})
        said = []
        out = authz_matrix.run(self.pdir, scope, self.db, lambda base: Validator(self.eg, base), say=said.append)
        self.assertEqual(out["tested"], 0)
        self.assertIn("does not accept", said[0])

    def test_eva_matrix_command(self):
        from eva import cli

        self.browse_as_victim()
        self.gw.close()
        root = tempfile.mkdtemp(prefix="eva-root-")
        prog = os.path.basename(self.pdir)
        os.makedirs(os.path.join(root, "programs"), exist_ok=True)
        link = os.path.join(root, "programs", prog)
        if not os.path.exists(link):
            os.symlink(self.pdir, link)
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = cli.main(["--root", root, "matrix", prog, "--limit", "10"])
        finally:
            os.unlink(link)
            self.gw = Gateway(self.scope, self.pdir)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("1 confirmed and drafted in review/", out.getvalue())


if __name__ == "__main__":
    unittest.main()
