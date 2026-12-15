"""Phase 15: report drafts written from what EVA proved (eva/reportgen.py), the `eva draft`
command and the dashboard's draft buttons. Uses the seeded IDOR lab; no model."""

import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import helpers  # noqa: E402
from eva import authz_matrix, reportgen  # noqa: E402
from eva.engine.egress import InProcessEgress  # noqa: E402
from eva.hunt.db import HuntDB  # noqa: E402
from eva.hunt.validator import Validator  # noqa: E402
from eva.scope.gateway import Gateway  # noqa: E402
from eva.scope.model import parse_scope  # noqa: E402
from labs.idor_lab import ATTACKER_TOKEN, VICTIM_TOKEN, Lab  # noqa: E402
from test_phase13_dashboard import Client  # noqa: E402
from eva.ui.dashboard import Dashboard  # noqa: E402

TOKEN = "t" * 40


class Reports(unittest.TestCase):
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

    def confirmed(self):
        """A real validated IDOR, found by the permission matrix after the victim browsed."""
        me = self.eg.request({"method": "GET", "url": self.lab.base + "/api/me", "session": "victim"})
        vid = json.loads(self.eg.evidence(me["evidence_id"])["resp_body"])["id"]
        oid = next(k for k, v in self.lab.orders.items() if v["owner"] == vid)
        self.eg.request({"method": "GET", "url": f"{self.lab.base}/api/orders/{oid}", "session": "victim"})
        out = authz_matrix.run(self.pdir, self.scope, self.db, lambda base: Validator(self.eg, base),
                               egress=self.eg, say=lambda m: None)
        self.assertEqual(len(out["confirmed"]), 1)
        return out["confirmed"][0]

    def assert_no_secrets(self, text):
        for tok in (ATTACKER_TOKEN, VICTIM_TOKEN):
            self.assertNotIn(tok, text)

    def test_draft_from_a_validated_finding(self):
        cid = self.confirmed()
        text = open(os.path.join(self.pdir, "review", cid + ".md"), encoding="utf-8").read()
        print("\n" + "\n".join("    " + x for x in text.splitlines()[:40]))
        self.assertNotIn("NOT VALIDATED", text)
        first = text.splitlines()[0]
        self.assertTrue(first.startswith("# IDOR in /api/orders/{id} allows any logged-in user to read other users'"
                                         " orders"), first)
        for part in ("## Summary", "## Target Endpoint", "## Steps to Reproduce", "## Evidence", "## Impact",
                     "CVSS:3.1/", "CWE-639", "EVA never submits"):
            self.assertIn(part, text)
        self.assertIn("curl -i -X GET", text)
        self.assertIn("<attacker session", text)        # placeholder where the token was
        self.assertIn("**Actual:** HTTP 200", text)       # the attacker read the victim's order
        self.assertRegex(text, r"\*\*Actual:\*\* HTTP 40[134]")  # and a control was refused
        self.assert_no_secrets(text)

    def test_unvalidated_candidate_gets_a_banner(self):
        cid = self.db.add_candidate("run-x", {
            "hypothesis_id": None, "bug_class": "cors", "endpoint": "/api/me", "title": "maybe CORS",
            "severity": "medium", "severity_reason": "guess", "evidence_ids": [],
            "poc": {"method": "GET", "path": "/api/me", "session": "attacker"}})
        cand = self.db.candidate(cid)
        text = reportgen.render(self.pdir, self.scope, cand, lambda eid: None)
        self.assertTrue(text.startswith("> **NOT VALIDATED.**"))
        self.assertIn("EVA has no recorded replay", text)

    def test_curl_hides_session_values(self):
        ev = {"method": "POST", "url": "https://a.test/x", "session": "victim",
              "req_headers": [["Host", "a.test"], ["Cookie", "sid=EVASECRET-1"], ["X-Eva-Session", "victim"],
                              ["Accept", "application/json"]],
              "req_body": '{"a":1}'}
        c = reportgen.curl(ev)
        self.assertIn("<victim session Cookie>", c)
        self.assertNotIn("EVASECRET", c)
        self.assertNotIn("Host:", c)
        self.assertNotIn("X-Eva", c)
        self.assertIn("--data-raw", c)

    def _link(self):
        root = tempfile.mkdtemp(prefix="eva-root-")
        prog = os.path.basename(self.pdir)
        os.makedirs(os.path.join(root, "programs"), exist_ok=True)
        link = os.path.join(root, "programs", prog)
        if not os.path.exists(link):
            os.symlink(self.pdir, link)
        return root, prog, link

    def test_eva_draft_command(self):
        from eva import cli
        cid = self.confirmed()
        os.unlink(os.path.join(self.pdir, "review", cid + ".md"))
        root, prog, link = self._link()
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = cli.main(["--root", root, "draft", prog])
                rc2 = cli.main(["--root", root, "draft", prog, "nope"])
        finally:
            os.unlink(link)
        print("\n    " + out.getvalue().replace("\n", "\n    "))
        self.assertEqual(rc, 0)
        self.assertEqual(rc2, 1)
        self.assertIn(f"{cid}: review/{cid}.md", out.getvalue())
        self.assertIn("nope: no such candidate", out.getvalue())
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "review", cid + ".md")))

    def test_dashboard_draft_buttons(self):
        cid = self.confirmed()
        os.unlink(os.path.join(self.pdir, "review", cid + ".md"))
        # The dashboard refuses symlinked program folders, so move the program into a real root.
        self.db.close()
        self.gw.close()
        root = tempfile.mkdtemp(prefix="eva-root-")
        prog = os.path.basename(self.pdir)
        os.makedirs(os.path.join(root, "programs"))
        shutil.move(self.pdir, os.path.join(root, "programs", prog))
        self.pdir = os.path.join(root, "programs", prog)
        self.gw = Gateway(self.scope, self.pdir)
        self.db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        d = Dashboard(root, port=0, token=TOKEN).start()
        try:
            c = Client(d.port)
            c.req("GET", "/?token=" + TOKEN)
            st, page, _ = c.req("GET", f"/p/{prog}/finding/{cid}")
            self.assertEqual(st, 200)
            self.assertIn("Write report draft", page)
            tok = re.search(r"name='csrf' value='([^']+)'", page).group(1)
            st, _, _ = c.req("POST", f"/p/{prog}/finding/{cid}/draft", body=urlencode({"csrf": "x" * 32}))
            self.assertEqual(st, 403)
            self.assertFalse(os.path.exists(os.path.join(self.pdir, "review", cid + ".md")))
            st, _, h = c.req("POST", f"/p/{prog}/finding/{cid}/draft", body=urlencode({"csrf": tok}))
            self.assertEqual(st, 303)
            self.assertEqual(h["Location"], f"/p/{prog}/review/{cid}.md")
            st, body, _ = c.req("GET", h["Location"])
            self.assertEqual(st, 200)
            self.assertIn("allows any logged-in user", body)
            st, _, _ = c.req("POST", f"/p/{prog}/finding/nope/draft", body=urlencode({"csrf": tok}))
            self.assertEqual(st, 404)
            st, page, _ = c.req("GET", f"/p/{prog}")
            self.assertIn("Write report drafts for every finding", page)
            st, _, h = c.req("POST", f"/p/{prog}/drafts", body=urlencode({"csrf": tok}))
            self.assertEqual((st, h["Location"]), (303, f"/p/{prog}#drafts"))
        finally:
            d.close()
        ro = Dashboard(root, port=0, token=TOKEN, read_only=True)
        self.assertEqual(ro.act(f"/p/{prog}/drafts", {})[0], 403)


if __name__ == "__main__":
    unittest.main()
