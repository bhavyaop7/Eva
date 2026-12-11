"""Phase 6: gated memory, run budgets, measures."""

import json
import os
import unittest

import helpers
from fakellm import FakeLLM
from hackbot.core.redact import Redactor
from hackbot.engine.egress import InProcessEgress
from hackbot.hunt.budget import BudgetExceeded, RunBudget
from hackbot.hunt.db import HuntDB
from hackbot.hunt.memory import Memory, MemoryRefused
from hackbot.hunt.orchestrator import HuntContext, run_hunt
from hackbot.providers.config import parse_providers
from hackbot.providers.router import Router
from hackbot.providers.spend import SpendLedger
from hackbot.scope.gateway import Gateway
from hackbot.scope.model import Budget, parse_scope
from labs.idor_lab import Lab

GOOD_V = {"verdict": "confirmed", "control_ok": True, "candidate_id": "cand_0001", "evidence_ids": ["ev_000001"]}


class MemoryGate(unittest.TestCase):
    def setUp(self):
        self.d = helpers.tempfile.mkdtemp()
        self.db = HuntDB(os.path.join(self.d, "hunt.db"))
        self.db.start_run("run_1", "demo")
        self.r = Redactor(["sk-secret-value-123456789"])
        self.m = Memory(self.db, self.d, self.r)

    def tearDown(self):
        self.db.close()

    def test_refusals(self):
        cases = [
            (lambda: self.m.add_positive("a\nb", "run_1", GOOD_V, "x"), "single line"),
            (lambda: self.m.add_positive("fact", "run_1", GOOD_V, ""), "death condition"),
            (lambda: self.m.add_positive("fact", "run_9", GOOD_V, "dies"), "not a saved run"),
            (lambda: self.m.add_positive("fact", "run_1", {**GOOD_V, "control_ok": False}, "dies"), "control"),
            (lambda: self.m.add_positive("fact", "run_1", {**GOOD_V, "verdict": "inconclusive"}, "dies"),
             "confirmed"),
            (lambda: self.m.add_positive("fact", "run_1", {**GOOD_V, "evidence_ids": []}, "dies"), "evidence"),
            (lambda: self.m.add_negative("fact", "run_1", "hyp_0001", "dies"), "closed hypothesis"),
            (lambda: self.m.add_positive("x" * 300, "run_1", GOOD_V, "dies"), "longer"),
        ]
        for fn, word in cases:
            with self.assertRaises(MemoryRefused) as cm:
                fn()
            print(f"\n    refused: {cm.exception}", end="")
            self.assertIn(word, str(cm.exception))
        print()
        self.assertEqual(self.m.entries(), [])

    def test_accepts_cited_facts_and_negative_results_and_redacts(self):
        self.m.add_positive("/a/{id} IDOR confirmed; key sk-secret-value-123456789 seen", "run_1", GOOD_V,
                            "/a/{id} returns 403 to non-owners")
        hid = self.db.add_hypothesis("run_1", "/b/{id}", "idor", "h" * 12, "s" * 12, "d" * 12)
        self.db.close_hypothesis(hid, "disproved", "403")
        self.m.add_negative("/b/{id} owner-checked (403)", "run_1", hid, "/b/{id} changes")
        with open(os.path.join(self.d, "memory.md"), encoding="utf-8") as fh:
            text = fh.read()
        print("\n    memory.md:\n      " + text.replace("\n", "\n      "))
        self.assertNotIn("sk-secret-value-123456789", text)
        self.assertIn("[negative] /b/{id} owner-checked", text)
        self.assertIn("stop trusting when:", text)
        self.assertEqual(sum(1 for line in text.splitlines() if line.startswith("[")), 2)

    def test_no_model_tool_writes_memory(self):
        from hackbot.agents.hunter import HunterTools
        names = [t.name for t in HunterTools(egress=None, db=self.db, run_id="run_1", program_dir=self.d,
                                             base_url="http://x", budget=RunBudget(Budget())).tools()]
        self.assertFalse([n for n in names if "memory" in n], names)


class Budgets(unittest.TestCase):
    def test_counters(self):
        b = RunBudget(Budget(max_model_calls=2, max_target_requests=1, max_cost_usd=0.01, calls_per_hypothesis=3))
        b.before_model_call()
        b.add_cost(0.02)
        with self.assertRaises(BudgetExceeded):
            b.before_model_call()
        b.before_target_request()
        with self.assertRaises(BudgetExceeded):
            b.before_target_request()


class LabRuns(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().start()

    def tearDown(self):
        self.lab.close()
        helpers.close_ledgers()

    def hunt(self, router_fn=None, **over):
        pdir, sc = helpers.lab_program(self.lab, **over)
        gw = Gateway(parse_scope(sc), pdir)
        try:
            router = router_fn(pdir) if router_fn else helpers.demo_router(gw.redactor)
            return pdir, run_hunt(HuntContext(pdir, gw.scope, InProcessEgress(gw), router, self.lab.base,
                                              gw.redactor))
        finally:
            gw.close()

    def test_model_call_budget_stops_the_run(self):
        _, s = self.hunt(budget={"max_model_calls": 3})
        print("\n    ", s["status"], s["reason"], s["budget"])
        self.assertEqual(s["status"], "budget")
        self.assertEqual(s["budget"]["model_calls"], 3)

    def test_target_request_budget_is_enforced(self):
        _, s = self.hunt(budget={"max_target_requests": 6})
        print("\n    ", s["status"], s["budget"])
        self.assertLessEqual(s["budget"]["target_requests"], 6)

    def test_cost_budget_with_a_priced_provider(self):
        script = [{"content": [{"type": "tool_use", "id": f"t{i}", "name": "read_recon",
                                "input": {"kind": "summary"}}], "stop_reason": "tool_use"} for i in range(20)]
        llm = FakeLLM(script=script)

        def router(pdir):
            cfg = parse_providers({"providers": {
                "p": {"base_url": llm.url, "key_env": "K", "price_in_per_mtok": 4, "price_out_per_mtok": 20,
                      "daily_cap_usd": 5}, "demo": {"kind": "demo"}},
                "roles": {"hunter": [{"provider": "p", "model": "m"}], "triager": [{"provider": "demo"}]}})
            return Router(cfg, {"K": "k-0123456789abcdef"}, SpendLedger(os.path.join(pdir, "s.db")))
        try:
            _, s = self.hunt(router, budget={"max_cost_usd": 0.05})
        finally:
            llm.close()
        print("\n    ", s["status"], s["reason"], s["budget"])
        # each call costs 1000*4/1e6 + 500*20/1e6 = $0.014; the 5th call would start above $0.05
        self.assertEqual(s["status"], "budget")
        self.assertEqual(s["budget"]["model_calls"], 4)
        self.assertAlmostEqual(s["budget"]["cost_usd"], 0.056, places=6)

    def test_measures_and_second_run_uses_memory_and_counts_duplicates(self):
        pdir, s1 = self.hunt()
        m1 = s1["measures"]
        print("\n    run 1 measures:", json.dumps(m1))
        self.assertEqual(m1["promoted"], 2)
        self.assertEqual(m1["rejected_by_gates"], 1)
        self.assertAlmostEqual(m1["candidate_false_positive_rate"], 0.333)
        self.assertEqual(m1["duplicates_refused"], 0)
        self.assertEqual(m1["cost_per_confirmed_usd"], 0.0)
        self.assertGreater(m1["steps"]["target"], 0)
        # second run in the same program folder
        sc = json.loads(json.dumps(helpers.lab_program(self.lab)[1]))
        gw = Gateway(parse_scope(sc), pdir)
        router = helpers.demo_router(gw.redactor)
        seen = []
        orig = router.call
        router.call = lambda role, **kw: seen.append(json.dumps(kw["messages"])) or orig(role, **kw)
        try:
            s2 = run_hunt(HuntContext(pdir, gw.scope, InProcessEgress(gw), router, self.lab.base, gw.redactor))
        finally:
            gw.close()
        m2 = s2["measures"]
        print("    run 2 measures:", json.dumps(m2))
        self.assertEqual(m2["duplicates_refused"], 2)
        self.assertTrue("IDOR confirmed" in "".join(seen), "the hunter did not see memory from run 1")
        with open(os.path.join(pdir, "memory.md"), encoding="utf-8") as fh:
            mem = fh.read()
        self.assertEqual(mem.count("/api/orders/{id} IDOR confirmed"), 1, "memory entries are not duplicated")


if __name__ == "__main__":
    unittest.main()
