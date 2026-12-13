"""Phase 8: one-command scan, more hunters (exposure, reflection), coverage,
run report, read-only viewer, identity diff and HAR export.

Each test checks one promise: the new pieces add reach without loosening the
scope gate, the evidence store's redaction or human review."""

import contextlib
import http.client
import io
import json
import os
import re
import shutil
import tempfile
import unittest

import helpers
from eva.agents import registry
from eva.agents.hunter import HunterTools
from eva.cli import main
from eva.core.redact import Redactor
from eva.engine.egress import InProcessEgress
from eva.eval import run_eval as E
from eva.evidence.diff import diff_identity
from eva.evidence.har import har
from eva.hunt import report
from eva.hunt.budget import RunBudget
from eva.hunt.db import HuntDB
from eva.hunt.validator import Validator, sensitive_signals
from eva.recon.pipeline import _js_paths
from eva.scan import ScanRefused, exit_code, programs_for_target, resolve_program
from eva.scope.gateway import Gateway
from eva.scope.model import parse_scope
from eva.ui.view import Viewer, ViewerRefused
from labs.idor_lab import ATTACKER_TOKEN, VICTIM_TOKEN, Lab


def run_cli(*args) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def cand(path, bug, cid="cand_t", param=None):
    from eva.recon.pipeline import template
    poc = {"method": "GET", "path": path, "session": "none"}
    if param:
        poc["parameter"] = param
    return {"id": cid, "run_id": "run_v", "endpoint": template(path.split("?")[0]), "bug_class": bug,
            "title": f"{bug} {path}", "evidence_ids": [], "poc": poc, "severity": "medium",
            "severity_reason": "test"}


class JsExtraction(unittest.TestCase):
    def test_template_literals_and_concatenation(self):
        js = ('this.http.get(`${this.hostServer}/rest/basket/${t}/checkout`);'
              'fetch("/api/orders/" + id); a="/api/me"; b=`/api/x/${a.b}/y`; c="/main.js.map"; d="/"')
        paths = _js_paths(js)
        print("\n    paths:", sorted(paths))
        for p in ("/rest/basket/{id}/checkout", "/api/orders/{id}", "/api/me", "/api/x/{id}/y"):
            self.assertIn(p, paths)
        self.assertNotIn("/main.js.map", paths)
        self.assertNotIn("/", paths)


class SensitiveSignals(unittest.TestCase):
    def test_signals(self):
        self.assertTrue(sensitive_signals('[{"email":"a@x.io"},{"email":"b@y.io"}]'))
        self.assertEqual(sensitive_signals('{"support":"help@x.io"}'), [])
        self.assertTrue(sensitive_signals('{"api_key":"[REDACTED]"}'))
        self.assertEqual(sensitive_signals('{"token_count": 4, "user_id": 3}'), [])


class Redaction(unittest.TestCase):
    def test_usage_counters_shown_but_secret_numbers_masked(self):
        out = Redactor().text('{"input_tokens": 120, "output_tokens": 30, "refresh_token": 99887766, '
                              '"session_tokens": 5}')
        print("\n   ", out)
        self.assertIn('"input_tokens": 120', out)
        self.assertIn('"output_tokens": 30', out)
        self.assertNotIn("99887766", out)
        self.assertIn('"session_tokens": "[REDACTED]"', out)


class Registry(unittest.TestCase):
    def test_modes_scale_down_never_up(self):
        sc = parse_scope(helpers.base_scope(hosts=["127.0.0.1:1"],
                                            budget={"max_model_calls": 90, "max_target_requests": 300}))
        quick = registry.scaled_budget(sc.budget, "quick")
        deep = registry.scaled_budget(sc.budget, "deep")
        print(f"\n    quick {quick.max_model_calls}/{quick.max_target_requests}, "
              f"deep {deep.max_model_calls}/{deep.max_target_requests}")
        self.assertLess(quick.max_model_calls, 90)
        self.assertEqual(deep.max_model_calls, 90)
        self.assertEqual(registry.mode_agents("quick"), ("access_control",))
        with self.assertRaises(registry.UnknownMode):
            registry.mode_agents("insane")

    def test_every_hunter_has_a_page_and_its_skills_exist(self):
        for spec in registry.HUNTERS.values():
            self.assertTrue(registry.page(spec).strip(), spec.name)
            for s in spec.skills:
                self.assertTrue(registry.skill(s), s)


class LabCase(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().start()
        self.pdir, sc = helpers.lab_program(self.lab)
        self.gw = Gateway(parse_scope(sc), self.pdir)
        self.eg = InProcessEgress(self.gw)

    def tearDown(self):
        self.gw.close()
        self.lab.close()
        shutil.rmtree(self.pdir, ignore_errors=True)


class NewValidators(LabCase):
    def test_exposure_and_reflection_verdicts(self):
        v = Validator(self.eg, self.lab.base)
        got = {
            "users/export": v.validate(cand("/api/users/export", "info_disclosure"))["verdict"],
            "debug/config": v.validate(cand("/api/debug/config", "info_disclosure"))["verdict"],
            "status": v.validate(cand("/api/status", "info_disclosure"))["verdict"],
            "support/contact": v.validate(cand("/api/support/contact", "info_disclosure"))["verdict"],
            "me (needs login)": v.validate(cand("/api/me", "info_disclosure"))["verdict"],
            "search": v.validate(cand("/search?q=hi", "reflected_xss", param="q"))["verdict"],
            "greet (escaped)": v.validate(cand("/greet?name=hi", "reflected_xss", param="name"))["verdict"],
            "echo (json)": v.validate(cand("/api/echo?q=hi", "reflected_xss", param="q"))["verdict"],
        }
        print("\n   ", json.dumps(got))
        self.assertEqual(got, {"users/export": "confirmed", "debug/config": "confirmed",
                               "status": "not_sensitive", "support/contact": "not_sensitive",
                               "me (needs login)": "not_reproduced", "search": "confirmed",
                               "greet (escaped)": "not_reproduced", "echo (json)": "not_html"})

    def test_validators_only_send_safe_methods(self):
        Validator(self.eg, self.lab.base).validate(cand("/search?q=hi", "reflected_xss", param="q"))
        methods = {r["method"] for r in self.gw.evidence.between()}
        self.assertEqual(methods, {"GET"})


class EvidenceTools(LabCase):
    def test_diff_identity_and_har_hold_no_session_values(self):
        a = self.eg.request({"method": "GET", "url": self.lab.base + "/api/orders/102", "session": "victim"})
        b = self.eg.request({"method": "GET", "url": self.lab.base + "/api/orders/102", "session": "attacker"})
        d = diff_identity(self.eg.evidence(a["evidence_id"]), self.eg.evidence(b["evidence_id"]))
        print("\n    diff:", json.dumps({k: d[k] for k in ("same_path", "same_session", "body_equal")}))
        self.assertTrue(d["same_path"] and d["body_equal"])
        self.assertFalse(d["same_session"])
        self.assertNotIn("verdict", json.dumps(d))
        h = json.dumps(har(self.gw.evidence.between()))
        self.assertEqual(len(json.loads(h)["log"]["entries"]), 2)
        for secret in (ATTACKER_TOKEN, VICTIM_TOKEN):
            self.assertNotIn(secret, h)
            self.assertNotIn(secret, json.dumps(d))


class HunterToolsNew(LabCase):
    def setUp(self):
        super().setUp()
        self.db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        self.db.start_run("run_t", "demo")

    def tearDown(self):
        self.db.close()
        super().tearDown()

    def tools(self, name):
        return HunterTools(egress=self.eg, db=self.db, run_id="run_t", program_dir=self.pdir,
                           base_url=self.lab.base, budget=RunBudget(self.gw.scope.budget),
                           spec=registry.HUNTERS[name], agent_id="agent_x")

    def test_load_skill_and_coverage_rules(self):
        t = self.tools("access_control")
        self.assertIn("text", t.load_skill({"name": "idor"}))
        self.assertTrue(t.load_skill({"name": "../../etc/passwd"})["refused"])
        r = t.record_coverage({"surface": "/api/orders/7", "risk_area": "idor", "outcome": "reported"})
        print("\n    hunter tries 'reported':", r.get("error"))
        self.assertTrue(r["refused"])
        self.assertTrue(t.record_coverage({"surface": "/api/orders/7", "risk_area": "reflected_xss",
                                           "outcome": "no_issue_found"})["refused"])
        self.assertEqual(t.record_coverage({"surface": "/api/orders/7", "risk_area": "idor",
                                            "outcome": "no_issue_found"})["coverage"], "recorded")
        self.assertEqual(self.db.coverage("run_t")[0]["surface"], "/api/orders/{id}")

    def test_gate_report_is_never_downgraded_by_a_hunter(self):
        self.db.set_coverage("run_t", "gates", "/api/orders/{id}", "idor", "reported", source="gate")
        r = self.tools("access_control").record_coverage({"surface": "/api/orders/{id}", "risk_area": "idor",
                                                          "outcome": "ruled_out"})
        self.assertEqual(r["coverage"], "kept")
        self.assertEqual(self.db.coverage("run_t")[0]["outcome"], "reported")

    def test_hunter_stays_in_its_bug_classes(self):
        t = self.tools("reflection")
        r = t.record_hypothesis({"endpoint": "/api/orders/1", "bug_class": "idor", "hypothesis": "x" * 30,
                                 "expected_signal": "s", "disproof": "d"})
        self.assertTrue(r["refused"])
        names = {x.name for x in t.tool_defs()} if hasattr(t, "tool_defs") else None
        if names is not None:
            self.assertIn("record_coverage", names)


class DeepScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="eva-scan-")
        cls.r = E.run("lab", cls.root, E.demo_router_factory, mode="deep")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_deep_scan_finds_every_seeded_bug_with_no_false_positive(self):
        r = self.r
        print(f"\n    status {r['status']}; agents {r['agents']}; TP {r['true_positives']}; FP "
              f"{r['false_positives']}; missed {r['missed']}; model calls "
              f"{r['budget']['model_calls']}/{r['budget']['max_model_calls']}")
        self.assertEqual(r["status"], "done")
        self.assertEqual(len(r["true_positives"]), len(E.truth_for("lab", registry.mode_agents("deep"))))
        self.assertEqual(r["false_positives"], [])
        self.assertEqual(r["missed"], [])

    def test_report_is_written_escaped_and_clean(self):
        md, page = self.r["report"]["markdown"], self.r["report"]["html"]
        text = ""
        for f in (md, page):
            with open(f, encoding="utf-8") as fh:
                text += fh.read()
        for needle in ("Coverage", "access_control", "exposure", "reflection", "Nothing in this report was submitted"):
            self.assertIn(needle, text)
        for secret in (ATTACKER_TOKEN, VICTIM_TOKEN, "lab-fake-key-0000000000"):
            self.assertNotIn(secret, text)

    def test_agents_and_coverage_recorded(self):
        db = HuntDB(os.path.join(self.r["program_dir"], "hunt.db"))
        try:
            agents = db.agents(self.r["run_id"])
            cov = db.coverage(self.r["run_id"])
        finally:
            db.close()
        kinds = sorted({a["name"] for a in agents})
        print("\n    agents:", kinds, "; coverage rows:", len(cov))
        for n in ("coordinator", "recon", "access_control", "exposure", "reflection", "validator", "triager"):
            self.assertIn(n, kinds)
        self.assertTrue(all(a["status"] != "running" for a in agents))
        self.assertEqual(sum(1 for c in cov if c["outcome"] == "reported"),
                         len(E.truth_for("lab", registry.mode_agents("deep"))))

    def test_no_lab_secret_anywhere_outside_sessions(self):
        hits = []
        for base, _, files in os.walk(self.r["program_dir"]):
            if os.sep + "sessions" in base:
                continue
            for f in files:
                if f.endswith((".md", ".html", ".json", ".jsonl")):
                    body = open(os.path.join(base, f), encoding="utf-8", errors="replace").read()
                    if any(s in body for s in (ATTACKER_TOKEN, VICTIM_TOKEN, "lab-fake-key-0000000000")):
                        hits.append(f)
        self.assertEqual(hits, [])


class ReportEscapes(unittest.TestCase):
    def test_injected_markup_is_inert(self):
        pdir = tempfile.mkdtemp(prefix="eva-rep-")
        try:
            db = HuntDB(os.path.join(pdir, "hunt.db"))
            db.start_run("run_x", "demo")
            evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'
            db.add_candidate("run_x", {"hypothesis_id": "hyp_0001", "endpoint": "/a/" + evil, "bug_class": "idor", "title": evil,
                                       "evidence_ids": [], "poc": {}, "severity": "low", "severity_reason": evil})
            db.set_coverage("run_x", "agent_" + evil, "/a/" + evil, "idor", "needs_follow_up", note=evil)
            db.end_run("run_x", "done", "", {})
            out = report.write(pdir, "run_x", db)
            db.close()
            page = open(out["html"], encoding="utf-8").read()
            self.assertNotIn("<script>alert", page)
            self.assertNotIn("<img src=x", page)
            self.assertIn("&lt;script&gt;", page)
        finally:
            shutil.rmtree(pdir, ignore_errors=True)


class ScanCommand(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="eva-scan-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_quick_lab_scan_headless_exit_code_and_only_access_control(self):
        code, out, err = run_cli("--root", self.root, "scan", "--lab", "--mode", "quick", "-n",
                                 "--instruction", "look at admin first")
        print("\n    " + "\n    ".join(out.strip().splitlines()[-6:]))
        self.assertEqual(code, 1, err)  # findings promoted, waiting for review
        self.assertIn("hunters: access_control", out)
        self.assertNotIn("agent exposure", out)
        self.assertIn("eva never submits", out)
        self.assertNotIn(ATTACKER_TOKEN, out + err)
        with open(self._events(), encoding="utf-8") as fh:
            start = json.loads(fh.readline())
        self.assertEqual(start["kind"], "run_start")
        self.assertEqual(start["your_notes"], ["look at admin first"])

    def _events(self):
        runs = os.path.join(self.root, "programs", "eval-idor-lab", "runs")
        return os.path.join(runs, sorted(os.listdir(runs))[-1], "events.jsonl")

    def test_target_lookup_needs_exactly_one_program(self):
        with self.assertRaises(ScanRefused):
            resolve_program(self.root, None, "https://app.example.com")
        for name in ("p1", "p2"):
            d = os.path.join(self.root, "programs", name)
            os.makedirs(d)
            with open(os.path.join(d, "scope.yaml"), "w", encoding="utf-8") as fh:
                import yaml
                yaml.safe_dump(helpers.base_scope(program=name, hosts=["*.example.com" if name == "p1" else
                                                                       "other.test"]), fh)
        self.assertEqual(programs_for_target(self.root, "https://app.example.com"), ["p1"])
        self.assertEqual(resolve_program(self.root, None, "https://app.example.com"), "p1")
        with self.assertRaises(ScanRefused):
            resolve_program(self.root, None, "https://nothere.test")
        with self.assertRaises(ScanRefused):
            programs_for_target(self.root, "file:///etc/passwd")
        code, _, err = run_cli("--root", self.root, "scan", "--target", "https://nothere.test", "-n")
        self.assertEqual(code, 2)
        self.assertIn("does not guess a scope", err)
        self.assertFalse(os.path.exists(os.path.join(self.root, "programs", "nothere")))

    def test_scan_without_sandbox_or_lab_refuses(self):
        d = os.path.join(self.root, "programs", "p1")
        os.makedirs(os.path.join(d, "sessions"))
        import yaml
        with open(os.path.join(d, "scope.yaml"), "w", encoding="utf-8") as fh:
            yaml.safe_dump(helpers.base_scope(program="p1", hosts=["app.example.com"]), fh)
        env = os.environ.pop("EVA_GATEWAY", None)
        try:
            code, _, err = run_cli("--root", self.root, "scan", "p1", "-n")
        finally:
            if env is not None:
                os.environ["EVA_GATEWAY"] = env
        self.assertEqual(code, 2)
        self.assertIn("sandbox", err)

    def test_exit_codes(self):
        self.assertEqual(exit_code({"status": "done", "measures": {"promoted": 0}}), 0)
        self.assertEqual(exit_code({"status": "done", "measures": {"promoted": 2}}), 1)
        self.assertEqual(exit_code({"status": "budget", "measures": {"promoted": 2}}), 3)


class ViewerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="eva-view-")
        cls.r = E.run("lab", cls.root, E.demo_router_factory, mode="quick")
        cls.v = Viewer(cls.root, "eval-idor-lab").start()

    @classmethod
    def tearDownClass(cls):
        cls.v.close()
        shutil.rmtree(cls.root, ignore_errors=True)

    def get(self, path, host=None, method="GET"):
        c = http.client.HTTPConnection("127.0.0.1", self.v.port, timeout=5)
        c.request(method, path, headers={"Host": host or f"127.0.0.1:{self.v.port}"})
        r = c.getresponse()
        body = r.read().decode()
        headers = dict(r.getheaders())
        c.close()
        return r.status, headers, body

    def test_binds_loopback_only(self):
        for host in ("0.0.0.0", "192.168.1.5", "::"):
            with self.assertRaises(ViewerRefused):
                Viewer(self.root, "eval-idor-lab", host=host)
        self.assertEqual(self.v.server.server_address[0], "127.0.0.1")

    def test_token_host_and_method_checks(self):
        t = self.v.token
        got = {"no token": self.get("/")[0], "wrong token": self.get("/?token=" + "x" * len(t))[0],
               "other Host": self.get("/?token=" + t, host=f"attacker.example:{self.v.port}")[0],
               "POST": self.get("/?token=" + t, method="POST")[0],
               "DELETE": self.get("/?token=" + t, method="DELETE")[0],
               "good": self.get("/?token=" + t)[0]}
        print("\n   ", json.dumps(got))
        self.assertEqual(got, {"no token": 403, "wrong token": 403, "other Host": 403, "POST": 405, "DELETE": 405,
                               "good": 200})

    def test_pages_headers_and_paths(self):
        t = self.v.token
        st, h, body = self.get(f"/run/{self.r['run_id']}?token={t}")
        self.assertEqual(st, 200)
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertEqual(h["Referrer-Policy"], "no-referrer")
        self.assertNotIn(ATTACKER_TOKEN, body)
        st, _, js = self.get(f"/static/live.js?token={t}")
        self.assertIn("textContent", js)
        self.assertNotIn("innerHTML", js)
        st, _, ev = self.get(f"/api/run/{self.r['run_id']}/events?token={t}&after=0")
        self.assertTrue(json.loads(ev)["finished"])
        for bad in ("/run/..%2f..%2fetc", "/run/run_1", "/api/run/../events", "/etc/passwd"):
            self.assertEqual(self.get(bad + "?token=" + t)[0], 404, bad)

    def test_viewer_makes_no_outbound_connections(self):
        src = open(os.path.join(helpers.ROOT, "eva", "ui", "view.py"), encoding="utf-8").read()
        self.assertIsNone(re.search(r"urlopen|HTTPConnection|HTTPSConnection|requests\.|create_connection", src))


class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="eva-cli-")
        cls.r = E.run("lab", cls.root, E.demo_router_factory, mode="quick")
        os.makedirs(os.path.join(cls.root, "programs"), exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_report_diff_har(self):
        code, out, _ = run_cli("--root", self.root, "report", "eval-idor-lab")
        self.assertEqual(code, 0)
        self.assertTrue(out.strip().endswith("report.html"))
        code, out, _ = run_cli("--root", self.root, "evidence", "eval-idor-lab", "diff", "ev_000001", "ev_000002")
        self.assertEqual(code, 0)
        self.assertIn("same_session", out)
        harf = os.path.join(self.root, "x.har")
        code, out, _ = run_cli("--root", self.root, "evidence", "eval-idor-lab", "har", "--run", self.r["run_id"],
                               "--out", harf)
        self.assertEqual(code, 0)
        body = open(harf, encoding="utf-8").read()
        self.assertGreater(len(json.loads(body)["log"]["entries"]), 5)
        self.assertNotIn(ATTACKER_TOKEN, body)
        self.assertNotIn(VICTIM_TOKEN, body)
        code, _, err = run_cli("--root", self.root, "evidence", "eval-idor-lab", "diff", "ev_000001")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
