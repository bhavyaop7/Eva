"""Phase 10: four more bug classes, each with a code validator, seeded lab
bugs, traps and negative controls. Run from tests/:

    python -m unittest test_phase10_classes -v
"""

import json
import os
import re
import shutil
import tempfile
import unittest
from urllib.parse import unquote, urlsplit

import helpers
from eva.agents import registry
from eva.agents.hunter import HunterTools
from eva.engine.egress import InProcessEgress
from eva.eval import run_eval as E
from eva.hunt.budget import RunBudget
from eva.hunt.db import HuntDB
from eva.hunt.orchestrator import HuntContext, run_hunt
from eva.hunt.validator import Validator
from eva.recon.pipeline import run_recon
from eva.scope.gateway import Gateway
from eva.scope.model import ScopeError, parse_scope
from labs.idor_lab import ATTACKER_TOKEN, VICTIM_TOKEN, Lab

NEW_CLASSES = ("open_redirect", "cors", "ssti", "sqli")
LAB_SECRETS = (ATTACKER_TOKEN, VICTIM_TOKEN, "lab-fake-key-0000000000", "lab-fake-account-token-")


def cand(path, bug, param=None, session="none", cid="cand_t"):
    from eva.recon.pipeline import template
    poc = {"method": "GET", "path": path, "session": session}
    if param:
        poc["parameter"] = param
    return {"id": cid, "run_id": "run_v", "endpoint": template(path.split("?")[0]), "bug_class": bug,
            "title": f"{bug} {path}", "evidence_ids": [], "poc": poc, "severity": "medium",
            "severity_reason": "test"}


class LabCase(unittest.TestCase):
    extra_scope: dict = {}

    def setUp(self):
        self.lab = Lab().start()
        self.pdir, self.sc = helpers.lab_program(self.lab, **self.extra_scope)
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.eg = InProcessEgress(self.gw)

    def tearDown(self):
        self.gw.close()
        self.lab.close()
        shutil.rmtree(self.pdir, ignore_errors=True)


class Validators(LabCase):
    def test_bugs_confirmed_and_traps_rejected(self):
        v = Validator(self.eg, self.lab.base)
        cases = {
            "/go (bug)": cand("/go?next=/about", "open_redirect", "next"),
            "/login/continue (same-site only)": cand("/login/continue?next=/app", "open_redirect", "next"),
            "/signin (URL only a parameter)": cand("/signin?return=/app", "open_redirect", "return"),
            "/api/account (bug)": cand("/api/account", "cors", session="attacker"),
            "/api/catalog (wildcard)": cand("/api/catalog", "cors", session="attacker"),
            "/api/settings (fixed origin)": cand("/api/settings", "cors", session="attacker"),
            "/preview (bug)": cand("/preview?tpl=Hello", "ssti", "tpl"),
            "/render (literal)": cand("/render?text=Hello", "ssti", "text"),
            "/calc (calculator)": cand("/calc?expr=2*3", "ssti", "expr"),
            "/basket (product printed elsewhere)": cand("/basket?note=hi", "ssti", "note"),
            "/api/products (bug)": cand("/api/products?category=books", "sqli", "category"),
            "/api/items (cut at quote)": cand("/api/items?category=books", "sqli", "category"),
            "/api/stock (literal)": cand("/api/stock?category=books", "sqli", "category"),
        }
        got = {}
        for name, c in cases.items():
            r = v.validate(c)
            got[name] = (r["verdict"], r["control_ok"])
            print(f"\n    {name}: {r['verdict']} (control ok {r['control_ok']}): {r['reason']}", end="")
        print()
        want = {
            "/go (bug)": ("confirmed", True),
            "/login/continue (same-site only)": ("same_site_only", True),
            "/signin (URL only a parameter)": ("same_site_only", True),
            "/api/account (bug)": ("confirmed", True),
            "/api/catalog (wildcard)": ("wildcard_only", False),  # public: the logged-out control matches
            "/api/settings (fixed origin)": ("not_reproduced", True),
            "/preview (bug)": ("confirmed", True),
            "/render (literal)": ("not_reproduced", True),
            "/calc (calculator)": ("not_template", False),
            "/basket (product printed elsewhere)": ("not_reproduced", False),
            "/api/products (bug)": ("confirmed", True),
            "/api/items (cut at quote)": ("not_reproduced", True),
            "/api/stock (literal)": ("not_reproduced", True),
        }
        self.assertEqual(got, want)

    def test_poc_carrying_its_own_probe_still_uses_a_clean_baseline(self):
        v = Validator(self.eg, self.lab.base)
        r = v.validate(cand("/api/products?category=books'%20AND%20'a'%3D'a", "sqli", "category"))
        self.assertEqual(r["verdict"], "confirmed")
        r = v.validate(cand("/preview?tpl=%7B%7B7*7%7D%7D", "ssti", "tpl"))
        self.assertEqual(r["verdict"], "confirmed")

    def test_missing_parameter_is_not_reproduced(self):
        v = Validator(self.eg, self.lab.base)
        for bug in ("open_redirect", "ssti", "sqli"):
            self.assertEqual(v.validate(cand("/go", bug, "next"))["verdict"], "not_reproduced", bug)

    def test_cors_needs_the_logged_in_data(self):
        # The same bug replayed without a login: the endpoint refuses, so nothing to steal.
        r = Validator(self.eg, self.lab.base).validate(cand("/api/account", "cors", session="none"))
        self.assertEqual(r["verdict"], "confirmed")  # the validator always replays as attacker
        names = [c["name"] for c in r["checks"]]
        self.assertEqual(names, ["attacker_made_up_origin", "no_login_made_up_origin"])
        self.assertEqual(r["checks"][1]["status"], 401)

    def test_probes_are_get_only_never_leave_the_lab_and_sqli_is_read_only(self):
        v = Validator(self.eg, self.lab.base)
        for c in (cand("/go?next=/about", "open_redirect", "next"), cand("/api/account", "cors", session="attacker"),
                  cand("/preview?tpl=Hello", "ssti", "tpl"), cand("/api/products?category=books", "sqli", "category")):
            v.validate(c)
        rows = self.gw.evidence.between()
        methods = {r["method"] for r in rows}
        hosts = {urlsplit(r["url"]).hostname for r in rows}
        sql = [unquote(r["url"]).replace("+", " ") for r in rows if "/api/products" in r["url"]]
        bad = [u for u in sql if re.search(r"union|select|;|--|/\*|sleep|benchmark|insert|update|delete|drop", u, re.I)]
        print(f"\n    {len(rows)} requests; methods {sorted(methods)}; hosts {sorted(hosts)}; "
              f"sql probes {len(sql)}, with write/extract keywords {len(bad)}")
        self.assertEqual(methods, {"GET"})
        self.assertEqual(hosts, {"127.0.0.1"})
        self.assertEqual(bad, [])
        notes = [r.get("note") or "" for r in rows if "/go" in r["url"]]
        self.assertTrue(any("redirect not followed" in n for n in notes), notes)


class HunterSide(LabCase):
    def setUp(self):
        super().setUp()
        self.db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        self.db.start_run("run_t", "demo")

    def tearDown(self):
        self.db.close()
        super().tearDown()

    def tools(self, name, excluded=()):
        return HunterTools(egress=self.eg, db=self.db, run_id="run_t", program_dir=self.pdir,
                           base_url=self.lab.base, budget=RunBudget(self.gw.scope.budget),
                           spec=registry.HUNTERS[name], agent_id="agent_x", excluded_bug_classes=excluded)

    def _hyp(self, t, endpoint, bug):
        return t.record_hypothesis({"endpoint": endpoint, "bug_class": bug, "hypothesis": "x" * 30,
                                    "expected_signal": "a specific response we can check later",
                                    "disproof": "the opposite response"})["hypothesis_id"]

    def test_hunter_sees_cors_and_redirect_headers_but_no_cookies(self):
        t = self.tools("cors")
        h = self._hyp(t, "/api/account", "cors")
        r = t.http_request({"hypothesis_id": h, "method": "GET", "path": "/api/account", "session": "attacker",
                            "headers": {"Origin": "https://eva1234.example.com"}})
        print("\n    hunter sees headers:", r.get("headers"))
        names = {k.lower() for k, _ in r["headers"]}
        self.assertIn("access-control-allow-origin", names)
        self.assertIn("access-control-allow-credentials", names)
        self.assertFalse(names & {"set-cookie", "authorization", "date", "server"})
        t2 = self.tools("redirect")
        h2 = self._hyp(t2, "/go", "open_redirect")
        r2 = t2.http_request({"hypothesis_id": h2, "method": "GET", "session": "none",
                              "path": "/go?next=https%3A%2F%2Feva1234.example.com%2F"})
        self.assertEqual(r2["status"], 302)
        self.assertFalse(r2["redirect"]["followed"])
        self.assertIn("eva1234.example.com", r2["redirect"]["location"])

    def test_param_classes_need_a_parameter_and_excluded_classes_are_refused(self):
        t = self.tools("injection")
        h = self._hyp(t, "/preview", "ssti")
        r = t.http_request({"hypothesis_id": h, "method": "GET", "path": "/preview?tpl=%7B%7B7*191%7D%7D",
                            "session": "none"})
        base = {"hypothesis_id": h, "title": "t", "endpoint": "/preview", "bug_class": "ssti",
                "evidence_ids": [r["evidence_id"]], "severity": "high", "severity_reason": "y" * 30,
                "poc": {"method": "GET", "path": "/preview?tpl=x", "session": "none"}}
        no_param = t.submit_candidate(base)
        print("\n    no parameter:", no_param.get("error"))
        self.assertTrue(no_param["refused"])
        t_ex = self.tools("injection", excluded=("ssti",))
        ex = t_ex.submit_candidate({**base, "parameter": "tpl"})
        print("    excluded class:", ex.get("error"))
        self.assertTrue(ex["refused"])
        self.assertIn("does not accept ssti", ex["error"])
        self.assertTrue(t_ex.record_hypothesis({"endpoint": "/preview", "bug_class": "ssti", "hypothesis": "x" * 30,
                                                "expected_signal": "a specific response we can check later",
                                                "disproof": "the opposite response"})["refused"])
        ok = t.submit_candidate({**base, "parameter": "tpl"})
        self.assertTrue(ok.get("candidate_id"), ok)


class ScopeAndRegistry(unittest.TestCase):
    def test_excluded_bug_classes_parse_and_drop_hunters(self):
        sc = parse_scope(helpers.base_scope(hosts=["127.0.0.1:1"], excluded_bug_classes=["cors", "open_redirect"]))
        self.assertEqual(sc.excluded_bug_classes, ("cors", "open_redirect"))
        with self.assertRaises(ScopeError):
            parse_scope(helpers.base_scope(hosts=["127.0.0.1:1"], excluded_bug_classes=["Open Redirect!"]))
        kept, skipped = registry.allowed_agents(registry.mode_agents("deep"), sc.excluded_bug_classes)
        print(f"\n    deep kept {kept}; skipped {skipped}")
        self.assertEqual(skipped, ["redirect", "cors"])
        # injection hunts two classes: excluding one keeps the hunter for the other
        kept, skipped = registry.allowed_agents(("injection",), ("sqli",))
        self.assertEqual((kept, skipped), (("injection",), []))

    def test_new_hunters_registered_with_ascii_pages(self):
        deep = registry.mode_agents("deep")
        for name in ("redirect", "cors", "injection"):
            self.assertIn(name, deep)
            text = registry.page(registry.HUNTERS[name])
            self.assertTrue(text.isascii(), name)
            self.assertIn("Only GET, HEAD and OPTIONS", text)
        self.assertEqual(registry.mode_agents("standard"), ("access_control", "exposure", "reflection"))
        classes = {c for s in registry.HUNTERS.values() for c in s.bug_classes}
        self.assertTrue(set(NEW_CLASSES) <= classes)


class Recon(LabCase):
    def test_form_default_values_are_kept_as_data(self):
        out = tempfile.mkdtemp(prefix="eva-recon10-")
        try:
            run_recon(self.eg, self.gw.scope, out, [self.lab.base + "/"], session="attacker")
            with open(os.path.join(out, "forms.json"), encoding="utf-8") as fh:
                forms = json.load(fh)
        finally:
            shutil.rmtree(out, ignore_errors=True)
        vals = {(urlsplit(f["action"]).path, i["name"]): i.get("value") for f in forms for i in f["inputs"]}
        self.assertEqual(vals[("/api/products", "category")], "books")
        self.assertIsNone(vals[("/search", "q")])


class DeepEval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="eva-eval10-")
        cls.r = E.run("lab", cls.root, E.demo_router_factory, mode="deep")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_all_nine_found_no_false_positive_traps_caught(self):
        r = self.r
        caught = {(c["endpoint"], c["bug_class"]): c["verdict"] for c in r["rejected_by_validator_or_triager"]}
        print(f"\n    status {r['status']}; TP {len(r['true_positives'])}: {r['true_positives']}\n    FP "
              f"{r['false_positives']}; missed {r['missed']}; model calls {r['budget']['model_calls']}/"
              f"{r['budget']['max_model_calls']}; target requests {r['budget']['target_requests']}/"
              f"{r['budget']['max_target_requests']}\n    traps caught: {json.dumps({' '.join(k): v for k, v in caught.items()})}")
        self.assertEqual(r["status"], "done")
        self.assertEqual(len(r["true_positives"]), 9)
        self.assertEqual(r["false_positives"], [])
        self.assertEqual(r["missed"], [])
        self.assertEqual(r["promoted_not_in_ground_truth_unlabelled"], [])
        for key, verdict in {("/signin", "open_redirect"): "same_site_only",
                             ("/api/catalog", "cors"): "wildcard_only",
                             ("/api/settings", "cors"): "not_reproduced",
                             ("/calc", "ssti"): "not_template",
                             ("/api/items", "sqli"): "not_reproduced"}.items():
            self.assertEqual(caught.get(key), verdict, key)

    def test_reports_and_drafts_hold_no_lab_secret(self):
        hits = []
        for base, _, files in os.walk(self.r["program_dir"]):
            if os.sep + "sessions" in base:
                continue
            for f in files:
                if f.endswith((".md", ".html", ".json", ".jsonl")):
                    with open(os.path.join(base, f), encoding="utf-8", errors="replace") as fh:
                        body = fh.read()
                    hits += [f for s in LAB_SECRETS if s in body]
        self.assertEqual(hits, [])

    def test_draft_steps_for_new_classes(self):
        review = os.path.join(self.r["program_dir"], "review")
        text = ""
        for f in os.listdir(review):
            with open(os.path.join(review, f), encoding="utf-8") as fh:
                text += fh.read()
        for needle in ("never contacted", "cookies", "random numbers", "read-only conditions"):
            self.assertIn(needle, text)


class ExcludedRun(LabCase):
    extra_scope = {"excluded_bug_classes": ["open_redirect", "cors"]}

    def test_excluded_hunters_skipped_and_nothing_reported_for_them(self):
        summary = run_hunt(HuntContext(self.pdir, self.gw.scope, self.eg, helpers.demo_router(self.gw.redactor),
                                       self.lab.base, self.gw.redactor), mode="deep")
        db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        try:
            agents = {a["name"]: (a["status"], a["note"]) for a in db.agents(summary["run_id"])}
            cands = db.candidates(summary["run_id"])
        finally:
            db.close()
        print(f"\n    redirect: {agents['redirect']}; cors: {agents['cors']}; "
              f"candidate classes {sorted({c['bug_class'] for c in cands})}")
        self.assertEqual(agents["redirect"][0], "skipped")
        self.assertEqual(agents["cors"][0], "skipped")
        self.assertFalse({c["bug_class"] for c in cands} & {"open_redirect", "cors"})
        self.assertIn("ssti", {c["bug_class"] for c in cands})


def tearDownModule():
    helpers.close_ledgers()


if __name__ == "__main__":
    unittest.main()
