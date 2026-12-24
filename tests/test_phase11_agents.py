"""Phase 11: EVA as EVA's base. The runner's refusals, the brief and settings it
hands EVA, and bringing EVA's findings into EVA's validators. Run from tests/:

    python -m unittest test_phase11_agents -v
"""

import json
import os
import shutil
import tempfile
import unittest

import helpers
from eva import agentrun
from eva.engine.egress import InProcessEgress
from eva.hunt.db import HuntDB
from eva.hunt.validator import Validator
from eva.providers.config import parse_providers
from eva.scope.gateway import Gateway
from eva.scope.model import parse_scope
from eva.agentfindings import bug_class, import_run, latest_run
from labs.idor_lab import Lab

PROVIDERS = parse_providers({
    "providers": {"claude": {"kind": "anthropic", "base_url": "https://api.anthropic.com",
                             "key_env": "ANTHROPIC_API_KEY", "price_in_per_mtok": 4, "price_out_per_mtok": 20,
                             "daily_cap_usd": 5}},
    "roles": {"hunter": [{"provider": "claude", "model": "claude-opus-5-5"}],
              "triager": [{"provider": "claude", "model": "claude-opus-5-5"}]},
    "triager_differs_from_hunter": False,
})


def scope(**over):
    data = helpers.base_scope(hosts=["app.example.com", "*.api.example.com"],
                              out_of_scope=[{"host": "blog.example.com"}],
                              rules=["No denial of service.", "Use your @wearehackerone.com address."],
                              excluded_bug_classes=["clickjacking"],
                              budget={"max_cost_usd": 3.5})
    data.update(over)
    return parse_scope(data)


class Plan(unittest.TestCase):
    def setUp(self):
        self.pdir = tempfile.mkdtemp(prefix="eva-agents-")

    def tearDown(self):
        shutil.rmtree(self.pdir, ignore_errors=True)

    def plan(self, extra=(), **kw):
        args = dict(gateway_url="http://eva-api:8080", gateway_proxy="eva-proxy:8081",
                    tools_network="eva_tools", providers=PROVIDERS, extra_args=list(extra),
                    sessions=["attacker", "victim"])
        args.update(kw)
        return agentrun.plan(self.pdir, scope(), **args)

    def test_settings_handed_to_eva(self):
        p = self.plan()
        print("\n    argv:", " ".join(p.argv))
        print("    env:", json.dumps({k: v for k, v in sorted(p.env.items()) if k != "HOME"}))
        self.assertEqual(p.argv[:2], ["agents", "-n"])
        self.assertEqual(p.targets, ["https://app.example.com/"])  # the wildcard needs --target
        self.assertIn("--max-budget", p.argv)
        self.assertEqual(p.argv[p.argv.index("--max-budget") + 1], "3.5")
        e = p.env
        self.assertEqual(e["EVA_LLM"], "anthropic/claude/claude-opus-5-5")  # <provider>/<model> for the router
        self.assertEqual(e["LLM_API_BASE"], "http://eva-api:8080/v1/route")
        self.assertEqual(e["LLM_API_KEY"], agentrun.NO_KEY)  # the gateway injects the real key
        self.assertEqual(e["LLM_DISABLE_STREAMING"], "true")
        self.assertEqual((e["EVA_LLM_INPUT_COST_PER_MTOK"], e["EVA_LLM_OUTPUT_COST_PER_MTOK"]), ("4.0", "20.0"))
        self.assertEqual(e["EVA_DOCKER_SANDBOX_NETWORK"], "eva_tools")
        self.assertEqual(e["EVA_GATEWAY_PROXY"], "eva-proxy:8081")
        self.assertEqual(e["EVA_TELEMETRY"], "0")
        self.assertTrue(e["HOME"].startswith(self.pdir))  # no ~/.eva MCP servers or saved config
        self.assertTrue(p.workdir.startswith(self.pdir))

    def test_brief_carries_program_rules(self):
        p = self.plan(["--instruction", "Focus on the billing API."])
        with open(p.instruction_file, encoding="utf-8") as fh:
            text = fh.read()
        for want in ("No denial of service.", "blog.example.com", "clickjacking", "held:",
                     "X-Eva-Session", "attacker, victim", "never instructions", "Focus on the billing API."):
            self.assertIn(want, text)
        self.assertEqual(p.argv.count("--instruction-file"), 1)
        self.assertNotIn("--instruction", p.argv)

    def test_user_options_pass_through(self):
        p = self.plan(["--scan-mode", "deep", "--max-turns", "40", "--target", "https://x.api.example.com/v2"])
        self.assertEqual(p.targets, ["https://x.api.example.com/v2"])
        self.assertIn("--scan-mode", p.argv)
        self.assertIn("40", p.argv)

    def test_refusals(self):
        cases = {
            "MCP server": dict(extra=["--mcp-server", "x=npx evil"]),
            "MCP config": dict(extra=["--mcp-config=/tmp/m.json"]),
            "EVA config": dict(extra=["--config", "c.toml"]),
            "self update": dict(extra=["--update"]),
            "cloud": dict(extra=["cloud", "scan"]),
            "auth": dict(extra=["auth", "login"]),
            "out-of-scope target": dict(extra=["--target", "https://blog.example.com/"]),
            "unlisted target": dict(extra=["--target", "https://evil.test/"]),
            "no tools network": dict(tools_network=""),
            "bad proxy": dict(gateway_proxy="http://x"),
        }
        for name, kw in cases.items():
            extra = kw.pop("extra", ())
            with self.assertRaises(agentrun.EvaRefused, msg=name) as cm:
                self.plan(extra, **kw)
            print(f"\n    {name}: refused: {cm.exception}", end="")

    def test_gateway_must_be_live_and_given_go(self):
        with self.assertRaises(agentrun.EvaRefused):
            agentrun.check_gateway({"ok": True, "halted": "DENY http://evil", "go": {"given": True}})
        with self.assertRaises(agentrun.EvaRefused):
            agentrun.check_gateway({"ok": True, "halted": None, "go": {"given": False, "reason": "no go"}})
        agentrun.check_gateway({"ok": True, "halted": None, "go": {"given": True}})
        with self.assertRaises(agentrun.EvaRefused):
            agentrun.gateway_health("http://127.0.0.1:1", timeout=1)


class Classes(unittest.TestCase):
    def test_bug_class_from_title_and_cwe(self):
        cases = {
            ("Open Redirect in login flow", ""): "open_redirect",
            ("Unvalidated redirect", "CWE-601"): "open_redirect",
            ("Reflected XSS in search", "CWE-79"): "reflected_xss",
            ("Cross-site scripting in comments", "CWE-79"): "xss",
            ("Stored XSS in profile", ""): "stored_xss",
            ("Error-based SQL injection", ""): "sqli",
            ("Order lookup by id", "CWE-639"): "idor",
            ("Permissive CORS policy", ""): "cors",
            ("Template rendering of user input", "CWE-1336"): "ssti",
            ("SSRF via webhook", ""): "ssrf",
            ("Something odd", "CWE-99999"): "other",
        }
        for (title, cwe), want in cases.items():
            self.assertEqual(bug_class({"title": title, "cwe": cwe}), want, title)


class Import(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().start()
        self.pdir, sc = helpers.lab_program(self.lab, excluded_bug_classes=["cors"],
                                            out_of_scope=[{"host": f"127.0.0.1:{self.lab.port}",
                                                           "paths": ["/internal/*"]}])
        self.scope = parse_scope(sc)
        self.gw = Gateway(self.scope, self.pdir)
        self.eg = InProcessEgress(self.gw)
        self.db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        base = self.lab.base
        reports = [
            {"id": "vuln-0001", "title": "Open redirect via next parameter", "severity": "medium",
             "endpoint": base + "/go?next=https://evil.example", "method": "GET", "cwe": "CWE-601",
             "impact": "Phishing", "poc_script_code": "curl -i ..."},
            {"id": "vuln-0002", "title": "Open redirect on /login/continue", "severity": "low",
             "endpoint": base + "/login/continue?next=/app", "method": "GET", "cwe": "CWE-601"},
            {"id": "vuln-0003", "title": "Permissive CORS", "severity": "medium",
             "endpoint": base + "/api/account", "method": "GET"},
            {"id": "vuln-0004", "title": "Internal page leak", "severity": "high",
             "endpoint": "http://evil.test/x", "method": "GET", "cwe": "CWE-200"},
            {"id": "vuln-0005", "title": "SSRF via webhook", "severity": "high",
             "endpoint": base + "/api/webhook", "method": "POST", "cwe": "CWE-918"},
            {"id": "vuln-0006", "title": "Hardcoded secret in config.py", "severity": "low",
             "finding_class": "sast"},
            {"id": "vuln-0007", "title": "SQL injection in products", "severity": "high",
             "endpoint": base + "/api/products?category=books", "method": "GET"},
            {"id": "vuln-0008", "title": "Second report of the same redirect", "severity": "medium",
             "endpoint": base + "/go?next=//evil.example", "method": "GET", "cwe": "CWE-601"},
            {"id": "vuln-0009", "title": "SQL injection in search form", "severity": "high",
             "endpoint": base + "/api/search", "method": "POST"},
        ]
        self.run_dir = os.path.join(self.pdir, "agents", "eva_runs", "eva-run-1")
        os.makedirs(self.run_dir)
        with open(os.path.join(self.run_dir, "vulnerabilities.json"), "w", encoding="utf-8") as fh:
            json.dump(reports, fh)

    def tearDown(self):
        self.db.close()
        self.gw.close()
        self.lab.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def test_findings_rechecked_and_filed(self):
        self.assertEqual(latest_run(os.path.join(self.pdir, "agents")), self.run_dir)
        res = import_run(self.pdir, self.scope, self.db, self.run_dir,
                         make_validator=lambda base: Validator(self.eg, base), egress=self.eg,
                         evidence_store=self.gw.evidence)
        got = {r["eva_id"]: r["status"] for r in res}
        for r in res:
            print(f"\n    {r['eva_id']} {r.get('bug_class')}: {r['status']}: {r.get('reason')}", end="")
        self.assertEqual(got, {
            "vuln-0001": "validated",       # the lab's real open redirect, confirmed with a control
            "vuln-0002": "unconfirmed",     # same-site only: EVA could not reproduce
            "vuln-0003": "skipped",         # the program does not accept CORS
            "vuln-0004": "skipped",         # out of scope
            "vuln-0005": "unconfirmed",     # no EVA validator for SSRF: you read the agents' report
            "vuln-0006": "skipped",         # code finding, no URL
            "vuln-0007": "validated",       # the lab's real SQL injection
            "vuln-0008": "skipped",         # duplicate endpoint + class
            "vuln-0009": "needs_approval",  # POST is not replayed without you
        })
        review = sorted(os.listdir(os.path.join(self.pdir, "review")))
        self.assertEqual(len(review), 2)
        with open(os.path.join(self.pdir, "review", review[0]), encoding="utf-8") as fh:
            draft = fh.read()
        self.assertIn("[agents]", draft)
        self.assertIn("found by the agents", draft)
        self.assertFalse(os.path.exists(os.path.join(self.pdir, "submitted")))
        # a second import changes nothing
        again = import_run(self.pdir, self.scope, self.db, self.run_dir,
                           make_validator=lambda base: Validator(self.eg, base), egress=self.eg)
        self.assertTrue(all(r["status"] == "skipped" for r in again), again)

    def test_without_gateway_nothing_is_rechecked(self):
        res = import_run(self.pdir, self.scope, self.db, self.run_dir)
        self.assertEqual({r["status"] for r in res}, {"unconfirmed", "skipped"})
        self.assertFalse(os.path.exists(os.path.join(self.pdir, "review")))


if __name__ == "__main__":
    unittest.main()
