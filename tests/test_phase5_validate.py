"""Phase 5: code-first validator with controls, cold triager on a different
provider, promotion gates, review drafts; nothing submits."""

import json
import os
import re
import unittest

import helpers
from eva.agents.triager import triage
from eva.engine.egress import InProcessEgress
from eva.hunt import promote
from eva.hunt.db import HuntDB
from eva.hunt.validator import Validator, control_path
from eva.providers.config import parse_providers
from eva.providers.router import Router
from eva.providers.spend import SpendLedger
from eva.recon.pipeline import run_recon
from eva.scope.gateway import Gateway
from eva.scope.model import parse_scope
from labs.idor_lab import ATTACKER_TOKEN, VICTIM_TOKEN, Lab


def cand(path, bug="idor", method="GET", cid="cand_t"):
    from eva.recon.pipeline import template
    return {"id": cid, "run_id": "run_v", "endpoint": template(path), "bug_class": bug, "title": f"{bug} {path}",
            "evidence_ids": [], "poc": {"method": method, "path": path, "session": "attacker"},
            "severity": "high", "severity_reason": "reads another user's private data by changing the id"}


class ValidatorOnLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab().start()
        cls.pdir, sc = helpers.lab_program(cls.lab)
        cls.gw = Gateway(parse_scope(sc), cls.pdir)
        cls.eg = InProcessEgress(cls.gw)
        run_recon(cls.eg, cls.gw.scope, os.path.join(cls.pdir, "recon"), [cls.lab.base + "/"], session="attacker")
        with open(os.path.join(cls.pdir, "recon", "endpoints.json")) as fh:
            cls.v = Validator(cls.eg, cls.lab.base, json.load(fh))

    @classmethod
    def tearDownClass(cls):
        cls.gw.close()
        cls.lab.close()

    def check(self, path, expected, bug="idor"):
        r = self.v.validate(cand(path, bug))
        print(f"\n    {bug} {path}: {r['verdict']} (control_ok={r['control_ok']}): {r['reason']}")
        for c in r["checks"]:
            print(f"      {c['name']:16} {c['session']:8} {c['path']:28} -> {c['status']}  {c['evidence_id']}")
        self.assertEqual(r["verdict"], expected)
        return r

    def test_real_idor_confirmed_with_working_controls(self):
        r = self.check("/api/orders/102", "confirmed")
        self.assertTrue(r["control_ok"])
        names = [c["name"] for c in r["checks"]]
        self.assertEqual(names, ["attacker", "victim", "nonexistent_id", "no_login", "attacker_listing"])

    def test_public_document_is_not_an_idor(self):
        self.check("/api/docs/302", "public_object")

    def test_profile_that_answers_any_id_is_not_reported(self):
        r = self.v.validate(cand("/api/profile/2"))
        self.assertNotEqual(r["verdict"], "confirmed")
        print(f"\n    /api/profile/2: {r['verdict']}: {r['reason']}")

    def test_owner_checked_objects_not_reproduced(self):
        self.check("/api/invoices/202", "not_reproduced")
        self.check("/api/messages/402", "not_reproduced")

    def test_attackers_own_object_is_not_reported(self):
        self.check("/api/orders/101", "shared_object")

    def test_bfla_confirmed_and_role_check_respected(self):
        self.check("/api/admin/users", "confirmed", "bfla")
        self.check("/api/admin/stats", "not_reproduced", "bfla")

    def test_destructive_poc_is_never_replayed(self):
        r = self.v.validate(cand("/api/orders/103", method="DELETE"))
        self.assertEqual(r["verdict"], "needs_approval")
        self.assertEqual(r["checks"], [])
        self.assertIn(103, self.lab.orders)
        self.assertFalse(any(k.startswith("DELETE") for k in self.lab.hits))

    def test_control_path(self):
        self.assertEqual(control_path("/api/orders/102"), "/api/orders/987654321")
        self.assertRegex(control_path("/a/3f2b8c1e-1111-4222-8333-444455556666"), r"^/a/[0-9a-f-]{36}$")


class FakeEgress:
    """Answers from a table, for control cases the lab does not have."""
    def __init__(self, table):
        self.table, self.store = table, {}

    def request(self, spec):
        path = spec["url"].split("//", 1)[1].split("/", 1)[1]
        status, body = self.table[("/" + path, spec.get("session"))]
        eid = f"ev_{len(self.store) + 1:06d}"
        self.store[eid] = {"resp_body": body}
        return {"ok": True, "status": status, "evidence_id": eid}

    def evidence(self, eid):
        return self.store.get(eid)


class ValidatorControls(unittest.TestCase):
    def test_endpoint_that_returns_data_for_any_id_is_inconclusive(self):
        obj = json.dumps({"id": 7, "owner": "bob", "note": "x"})
        eg = FakeEgress({("/n/7", "attacker"): (200, obj), ("/n/7", "victim"): (200, obj),
                         ("/n/987654321", "attacker"): (200, json.dumps({"id": 987654321, "owner": "?"})),
                         ("/n/7", None): (401, "{}")})
        r = Validator(eg, "http://h").validate(cand("/n/7"))
        self.assertEqual(r["verdict"], "inconclusive")
        self.assertFalse(r["control_ok"])

    def test_empty_payload_counts_as_a_working_control(self):
        obj = json.dumps({"status": "success", "data": {"id": 7, "items": [1]}})
        eg = FakeEgress({("/n/7", "attacker"): (200, obj), ("/n/7", "victim"): (200, obj),
                         ("/n/987654321", "attacker"): (200, json.dumps({"status": "success", "data": None})),
                         ("/n/7", None): (401, "{}")})
        self.assertEqual(Validator(eg, "http://h").validate(cand("/n/7"))["verdict"], "confirmed")

    def test_object_shared_with_attacker_is_not_an_idor(self):
        obj = json.dumps({"id": 7, "title": "team doc"})
        eg = FakeEgress({("/d/7", "attacker"): (200, obj), ("/d/7", "victim"): (200, obj),
                         ("/d/987654321", "attacker"): (404, "{}"), ("/d/7", None): (401, "{}"),
                         ("/d", "attacker"): (200, json.dumps([{"id": 7}, {"id": 9}]))})
        r = Validator(eg, "http://h", [{"endpoint": "/d/{id}", "collection": "/d"}]).validate(cand("/d/7"))
        self.assertEqual(r["verdict"], "shared_object")


def two_provider_router(d):
    cfg = parse_providers({"providers": {"demo": {"kind": "demo"}, "demo2": {"kind": "demo"}},
                           "roles": {"hunter": [{"provider": "demo"}],
                                     "triager": [{"provider": "demo"}, {"provider": "demo2"}]},
                           "triager_differs_from_hunter": True})
    ledger = SpendLedger(os.path.join(d, "s.db"))
    helpers.OPEN_LEDGERS.append(ledger)
    return Router(cfg, {}, ledger)


class TriagerAndGates(unittest.TestCase):
    def setUp(self):
        self.d = helpers.tempfile.mkdtemp()

    def test_triager_runs_cold_on_a_different_provider(self):
        router = two_provider_router(self.d)
        seen = []
        orig = router.call
        router.call = lambda role, **kw: seen.append(kw) or orig(role, **kw)
        v = {"verdict": "confirmed", "control_ok": True, "reason": "r", "checks": []}
        t = triage(router, cand("/api/orders/102"), v, avoid_provider="demo")
        print("\n    triage:", t)
        self.assertEqual(t["provider"], "demo2")
        self.assertFalse(t["same_provider_as_hunter"])
        self.assertEqual(t["verdict"], "report")
        self.assertEqual(len(seen[0]["messages"]), 1, "fresh context: one user message only")
        self.assertIn("untrusted_tool_output", seen[0]["messages"][0]["content"])
        t2 = triage(router, cand("/api/docs/302"), {"verdict": "public_object", "control_ok": True,
                                                     "reason": "public", "checks": []}, avoid_provider="demo")
        self.assertEqual(t2["verdict"], "reject")

    def test_gates(self):
        ok_v = {"verdict": "confirmed", "control_ok": True}
        self.assertEqual(promote.gate(ok_v, {"verdict": "report"})[0], "promoted")
        self.assertEqual(promote.gate(ok_v, {"verdict": "needs_human", "reason": "?"})[0], "needs_human")
        self.assertEqual(promote.gate(ok_v, {"verdict": "reject", "reason": "x"})[0], "rejected")
        self.assertEqual(promote.gate({"verdict": "confirmed", "control_ok": False}, {"verdict": "report"})[0],
                         "rejected")
        self.assertEqual(promote.gate({"verdict": "public_object"}, {"verdict": "report"})[0], "rejected")


class ReviewQueue(unittest.TestCase):
    def test_promoted_finding_gets_a_draft_in_my_format_and_rejected_stays_unproven(self):
        lab = Lab().start()
        pdir, sc = helpers.lab_program(lab)
        with open(os.path.join(pdir, "report_template.md"), "w") as fh:
            fh.write("MY FORMAT\nTitle: {title}\nSeverity: {severity} because {severity_reason}\n"
                     "Steps:\n{steps}\nEvidence:\n{evidence}\nUnknown stays: {nope}\n")
        gw = Gateway(parse_scope(sc), pdir)
        eg = InProcessEgress(gw)
        db = HuntDB(os.path.join(pdir, "hunt.db"))
        try:
            v = Validator(eg, lab.base)
            for path, cid in (("/api/orders/102", "cand_a"), ("/api/docs/302", "cand_b")):
                c = cand(path, cid=cid)
                os.makedirs(os.path.join(pdir, "unproven"), exist_ok=True)
                with open(os.path.join(pdir, "unproven", cid + ".json"), "w") as fh:
                    json.dump(c, fh)
                db.execute("INSERT INTO candidates (id, run_id, endpoint, bug_class, poc, evidence_ids)"
                           " VALUES (?, ?, ?, ?, ?, ?)", (cid, "run_v", c["endpoint"], "idor", json.dumps(c["poc"]),
                                                          "[]"))
                val = v.validate(c)
                t = {"verdict": "report" if val["verdict"] == "confirmed" else "reject", "severity": "high",
                     "reason": "test", "provider": "demo"}
                st = promote.apply(pdir, gw.scope, db, c, val, t, eg)
                print(f"\n    {cid} {path}: {st}")
            review = os.listdir(os.path.join(pdir, "review"))
            self.assertEqual(review, ["cand_a.md"])
            self.assertEqual(os.listdir(os.path.join(pdir, "findings")), ["cand_a.json"])
            self.assertEqual(os.listdir(os.path.join(pdir, "unproven")), ["cand_b.json"])
            with open(os.path.join(pdir, "review", "cand_a.md"), encoding="utf-8") as fh:
                draft = fh.read()
            print("    draft:\n      " + draft.replace("\n", "\n      "))
            self.assertTrue(draft.startswith("MY FORMAT"))
            self.assertIn("{nope}", draft)
            self.assertIn("GET /api/orders/102", draft)
            for tok in (ATTACKER_TOKEN, VICTIM_TOKEN):
                self.assertNotIn(tok, draft)
            with open(os.path.join(pdir, "unproven", "cand_b.json"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["status"], "rejected")
        finally:
            db.close()
            gw.close()
            lab.close()


class NothingSubmits(unittest.TestCase):
    def test_only_the_gateway_and_provider_client_open_network_connections(self):
        allowed = {os.path.join("eva", "scope", "gateway.py"), os.path.join("eva", "scope", "tunnel.py"),
                   os.path.join("eva", "providers", "client.py"), os.path.join("eva", "engine", "egress.py"),
                   os.path.join("eva", "scope", "gate.py"),
                   # app.py: reads GET /v1/providers from the scope gateway (never a target, never a provider).
                   os.path.join("eva", "app.py"),
                   # run_eval.py: creates the two lab accounts on a loopback-only lab (require_local refuses others).
                   os.path.join("eva", "eval", "run_eval.py"),
                   # mail/client.py: the mailbox API or IMAP host from scope.yaml; runs inside the gateway only.
                   os.path.join("eva", "mail", "client.py"),
                   # scope/proxy.py: the gateway's own forward proxy for EVA's sandbox; it accepts the
                   # sandbox's connections and sends every upstream request through gateway.request.
                   os.path.join("eva", "scope", "proxy.py"),
                   # kb/importer.py: `eva kb import` downloads one pinned file (Devox's knowledge base) from
                   # media.githubusercontent.com and checks its sha256; never a target, never at run time.
                   os.path.join("eva", "kb", "importer.py"),
                   # assets.py: `eva assets --discover` reads certificate-transparency names for a
                   # scope.yaml wildcard from crt.sh (a fixed https URL); never a target.
                   os.path.join("eva", "assets.py"),
                   # browser/cdp.py: talks DevTools to the local Chrome EVA started; WebSocket() refuses
                   # any host but 127.0.0.1, localhost or ::1, and every page request is answered by the gateway.
                   os.path.join("eva", "browser", "cdp.py"),
                   # alerts.py: posts a fixed-format message for a confirmed P1/P2 to the alert channels
                   # set in .env (api.telegram.org, a discord.com webhook, an https ntfy URL); never a target.
                   os.path.join("eva", "alerts.py"),
                   # source_review.py: opens no connection; its regexes name HTTP client calls
                   # (urlopen, requests.get, fetch) to find risky files in a source folder
                   os.path.join("eva", "source_review.py")}
        net = re.compile(r"urlopen|HTTPConnection|HTTPSConnection|socket\.|requests\.|http\.client|smtplib")
        offenders = []
        for base, _, files in os.walk(os.path.join(helpers.ROOT, "eva")):
            for f in files:
                if f.endswith(".py"):
                    rel = os.path.relpath(os.path.join(base, f), helpers.ROOT)
                    with open(os.path.join(base, f), encoding="utf-8") as fh:
                        text = fh.read()
                    if rel not in allowed and net.search(text):
                        offenders.append(rel)
        print("\n    modules that may open connections:", sorted(allowed))
        self.assertEqual(offenders, [])
        with open(os.path.join(helpers.ROOT, "eva", "kb", "importer.py"), encoding="utf-8") as fh:
            imp = fh.read()
        self.assertEqual(imp.count("urlopen("), 1, "importer.py should make exactly one download")
        self.assertIn("https://media.githubusercontent.com/media/", imp)
        with open(os.path.join(helpers.ROOT, "eva", "app.py"), encoding="utf-8") as fh:
            app_src = fh.read()
        self.assertEqual(app_src.count(".open("), 1, "app.py should make exactly one HTTP call")
        self.assertIn("/v1/providers", app_src)
        with open(os.path.join(helpers.ROOT, "eva", "eval", "run_eval.py"), encoding="utf-8") as fh:
            ev_src = fh.read()
        self.assertIn("def require_local", ev_src)
        nothing = re.compile(r"submit_report|hackerone|bugcrowd|intigriti", re.I)
        self.assertIsNone(nothing.search(app_src + ev_src))


def tearDownModule():
    helpers.close_ledgers()


if __name__ == "__main__":
    unittest.main()
