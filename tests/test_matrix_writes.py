"""The permission matrix's write pass (eva/authz_matrix.py run_writes / check_write)."""

import json
import os
import shutil
import tempfile
import unittest

import helpers  # noqa: F401
from eva import authz_matrix as AM
from eva.core.redact import Redactor
from eva.evidence.store import EvidenceStore
from eva.hunt.db import HuntDB

H = "https://shop.example.test"


class FakeApp:
    """A tiny app behind a fake gateway: objects by id, owned by sessions."""

    def __init__(self, check_owner=True, allow_anon=False, hold=False):
        self.objs = {"5": {"owner": "victim", "note": "hello", "city": "Pune"}}
        self.check_owner, self.allow_anon, self.hold = check_owner, allow_anon, hold
        self.ev, self.n, self.log = {}, 0, []

    def request(self, spec):
        m, url, who = spec["method"], spec["url"], spec.get("session")
        self.log.append((m, who))
        oid = url.rstrip("/").split("/")[-1]
        o = self.objs.get(oid)
        if m in ("PUT", "PATCH", "DELETE") and who == "attacker" and self.hold:
            return {"ok": False, "refused": "hold", "reason": "held: write on an object EVA cannot tie to its accounts"}
        if o is None:
            status, body = 404, "{}"
        elif m == "GET":
            status, body = (200, json.dumps(o)) if who == o["owner"] else (403, "{}")
        else:
            allowed = (who == o["owner"]) or (who and not self.check_owner) or (who is None and self.allow_anon)
            if not allowed:
                status, body = (401 if who is None else 403), "{}"
            elif m == "DELETE":
                del self.objs[oid]
                status, body = 204, ""
            else:
                o.update({k: v for k, v in json.loads(spec["body"]).items() if k != "owner"})
                status, body = 200, json.dumps(o)
        self.n += 1
        eid = f"ev{self.n}"
        self.ev[eid] = {"resp_body": body, "status": status}
        return {"ok": True, "status": status, "evidence_id": eid}

    def evidence(self, eid):
        return self.ev.get(eid)


ITEM = {"method": "PATCH", "url": H + "/api/addresses/5", "path": "/api/addresses/5", "origin": H,
        "endpoint": H + "/api/addresses/{id}", "short": "/api/addresses/{id}", "body": {"note": "hello", "city": "Pune"}}


class CheckWrite(unittest.TestCase):
    def test_vulnerable_app_is_confirmed_and_restored(self):
        app = FakeApp(check_owner=False)
        row = AM.check_write(app, ITEM, nonce="abcd")
        self.assertEqual(row["verdict"], "confirmed", row)
        self.assertEqual(row["field"], "note")
        self.assertTrue(row["restored"])
        self.assertEqual(app.objs["5"]["note"], "hello")  # the victim's value is back
        self.assertIn(("PATCH", None), app.log)  # the no-login control ran

    def test_safe_app_is_not_reproduced(self):
        row = AM.check_write(FakeApp(check_owner=True), ITEM)
        self.assertEqual(row["verdict"], "not_reproduced")

    def test_no_login_write_is_reported_as_broken_auth(self):
        row = AM.check_write(FakeApp(check_owner=True, allow_anon=True), ITEM)
        self.assertEqual(row["verdict"], "unauthenticated")
        self.assertFalse(row["control_ok"])

    def test_held_write_is_not_retried(self):
        app = FakeApp(check_owner=False, hold=True)
        row = AM.check_write(app, ITEM)
        self.assertEqual(row["verdict"], "held")
        self.assertEqual(sum(1 for m, w in app.log if m == "PATCH" and w == "attacker"), 1)

    def test_delete(self):
        item = {**ITEM, "method": "DELETE", "body": {}}
        self.assertEqual(AM.check_write(FakeApp(check_owner=False), item)["verdict"], "confirmed")
        self.assertEqual(AM.check_write(FakeApp(check_owner=True), item)["verdict"], "not_reproduced")


class FromEvidence(unittest.TestCase):
    def setUp(self):
        from eva.eval import run_eval as E
        from eva.scope.model import load_scope
        from eva.agentrun import scope_targets
        self.root = tempfile.mkdtemp(prefix="eva-mw-")
        self.pdir = E.setup_lab_sandbox(self.root)
        sp = os.path.join(self.pdir, "scope.yaml")
        txt = open(sp).read()
        self.assertIn("  - HEAD\n", txt)
        open(sp, "w").write(txt.replace("  - HEAD\n", "  - HEAD\n  - PUT\n  - PATCH\n  - DELETE\n", 1))
        self.scope = load_scope(sp)
        self.base = next(iter(scope_targets(self.scope))).rstrip("/")
        st = EvidenceStore(os.path.join(self.pdir, "evidence.db"), self.scope.program, Redactor())
        try:
            for m, path, body in (("PATCH", "/api/addresses/5", '{"note":"hello","city":"Pune"}'),
                                  ("PUT", "/api/profile", '{"name":"v"}'),  # no id in the path: skipped
                                  ("DELETE", "/api/addresses/5", None),
                                  ("PATCH", "/api/cards/9", '{"id":"9","token":"x"}')):  # no safe text field
                st.record(session="victim", method=m, url=self.base + path,
                          req_headers=[("Content-Type", "application/json")],
                          req_body=body.encode() if body else None, status=200,
                          resp_headers=[], resp_body=b"{}", elapsed_ms=3)
        finally:
            st.close()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_picks_object_writes_only(self):
        items = AM.victim_writes(self.pdir, self.scope)
        self.assertEqual([(i["method"], i["short"]) for i in items], [("PATCH", "/api/addresses/{id}")])
        items = AM.victim_writes(self.pdir, self.scope, deletes=True)
        self.assertEqual(sorted(i["method"] for i in items), ["DELETE", "PATCH"])

    def test_run_writes_files_a_validated_candidate(self):
        app = FakeApp(check_owner=False)
        app.objs = {"5": {"owner": "victim", "note": "hello", "city": "Pune"}}
        db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        try:
            out = AM.run_writes(self.pdir, self.scope, db, app, say=lambda *a: None)
            self.assertEqual(out["tested"], 1)
            self.assertEqual(len(out["confirmed"]), 1, out)
            cid = out["confirmed"][0]
            self.assertTrue(os.path.isfile(os.path.join(self.pdir, "review", cid + ".md")))
            self.assertEqual(db.candidate(cid)["status"], "validated")
            again = AM.run_writes(self.pdir, self.scope, db, app, say=lambda *a: None)
            self.assertEqual(again["confirmed"], [])  # a duplicate is not filed twice
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
