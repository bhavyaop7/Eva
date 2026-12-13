"""Phase 13: the factory practices. Evidence-gated memory that expires,
cold readers with their own pages plus an independent replay, a cost model
that keeps context small, prompt caching, and per-run self-measurement."""

import io
import json
import os
import unittest
import urllib.request
from unittest import mock

import helpers
from eva.agentmeasure import kind_of, measure
from eva.agents import owner as owner_mod
from eva.agents.loop import AgentLoop, Tool, cut_body
from eva.core.redact import Redactor
from eva.core.steps import StepCounter
from eva.hunt import promote
from eva.hunt.db import HuntDB
from eva.hunt.measures import factory
from eva.hunt.memory import Memory
from eva.providers import client as client_mod
from eva.providers.config import parse_providers
from eva.providers.router import Router
from eva.providers.spend import SpendLedger

V_OK = {"verdict": "confirmed", "control_ok": True, "reason": "attacker read victim basket",
        "evidence_ids": ["ev_000001"], "candidate_id": "cand_0001", "checks": []}
V_NO = {"verdict": "not_reproduced", "control_ok": False, "reason": "403 for the attacker", "evidence_ids": ["ev_9"]}
POC = {"method": "GET", "path": "/api/basket/2", "session": "attacker"}


def cand(db, run, endpoint="/api/basket/{id}", cls="idor"):
    hid = db.add_hypothesis(run, endpoint, cls, "h", "s", "d")
    return db.add_candidate(run, {"hypothesis_id": hid, "endpoint": endpoint, "bug_class": cls, "title": "t",
                                  "evidence_ids": ["ev_000001"], "poc": POC, "severity": "high",
                                  "severity_reason": "r"})


class MemoryDeath(unittest.TestCase):
    def setUp(self):
        self.d = helpers.tempfile.mkdtemp()
        self.db = HuntDB(os.path.join(self.d, "hunt.db"))
        self.m = Memory(self.db, self.d, Redactor())

    def tearDown(self):
        self.db.close()

    def test_positive_dies_when_a_later_run_does_not_confirm(self):
        self.db.start_run("run_1", "demo")
        c1 = cand(self.db, "run_1")
        self.m.add_positive("/api/basket/{id} IDOR confirmed", "run_1", {**V_OK, "candidate_id": c1}, "dies if 403",
                            endpoint="/api/basket/{id}", bug_class="idor")
        self.db.start_run("run_2", "demo")
        c2 = cand(self.db, "run_2")
        self.db.set_candidate(c2, status="rejected", validation=V_NO)
        ended = self.m.expire_contradicted("run_2")
        print("\n    ended:", json.dumps(ended))
        self.assertEqual([e["kind"] for e in ended], ["positive"])
        self.assertIn("validator said not_reproduced", ended[0]["reason"])
        self.assertEqual(self.m.entries(), [])
        md = open(os.path.join(self.d, "memory.md"), encoding="utf-8").read()
        self.assertNotIn("IDOR confirmed", md)
        self.assertIn("1 line(s) ended", md)
        row = self.db.one("SELECT ended_run, active FROM memory")
        self.assertEqual((row["ended_run"], row["active"]), ("run_2", 0))

    def test_negative_dies_when_a_later_run_confirms(self):
        self.db.start_run("run_1", "demo")
        hid = self.db.add_hypothesis("run_1", "/api/basket/{id}", "idor", "h", "s", "d")
        self.db.close_hypothesis(hid, "disproved", "403")
        self.m.add_negative("/api/basket/{id} IDOR disproved", "run_1", hid, "dies when behaviour changes")
        self.db.start_run("run_2", "demo")
        c2 = cand(self.db, "run_2")
        self.db.set_candidate(c2, status="promoted", validation=V_OK)
        ended = self.m.expire_contradicted("run_2")
        self.assertEqual([e["kind"] for e in ended], ["negative"])
        self.assertIn("confirmed it with a working control", ended[0]["reason"])

    def test_agreeing_runs_and_other_endpoints_leave_lines_alone(self):
        self.db.start_run("run_1", "demo")
        c1 = cand(self.db, "run_1")
        self.m.add_positive("basket IDOR confirmed", "run_1", {**V_OK, "candidate_id": c1}, "dies",
                            endpoint="/api/basket/{id}", bug_class="idor")
        self.db.start_run("run_2", "demo")
        self.db.set_candidate(cand(self.db, "run_2"), status="promoted", validation=V_OK)
        self.db.set_candidate(cand(self.db, "run_2", "/api/other/{id}"), status="rejected", validation=V_NO)
        self.assertEqual(self.m.expire_contradicted("run_2"), [])
        self.assertEqual(len(self.m.entries()), 1)
        # the run that wrote a line never ends it
        self.db.set_candidate(cand(self.db, "run_1"), status="rejected", validation=V_NO)
        self.assertEqual(self.m.expire_contradicted("run_1"), [])

    def test_old_program_folder_gets_the_new_columns(self):
        import sqlite3
        path = os.path.join(self.d, "old.db")
        con = sqlite3.connect(path)
        con.executescript("CREATE TABLE memory (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT,"
                          " fact TEXT, run_id TEXT, source TEXT, death_condition TEXT, active INTEGER DEFAULT 1);"
                          "CREATE TABLE steps (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,"
                          " run_id TEXT NOT NULL, kind TEXT NOT NULL, role TEXT NOT NULL, tool TEXT, provider TEXT,"
                          " model TEXT, input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL"
                          " DEFAULT 0, cost_usd REAL NOT NULL DEFAULT 0);")
        con.close()
        db = HuntDB(path)
        try:
            cols = {r["name"] for r in db.rows("PRAGMA table_info(memory)")}
            self.assertTrue({"endpoint", "bug_class", "ended_run", "ended_reason"} <= cols)
            self.assertIn("target_share", factory(db))
            scols = {r["name"] for r in db.rows("PRAGMA table_info(steps)")}
            self.assertTrue({"cache_read_tokens", "cache_write_tokens"} <= scols)
        finally:
            db.close()


class Gates(unittest.TestCase):
    T_OK = {"verdict": "report", "reason": "ok"}

    def test_two_reader_gate(self):
        rows = [
            (V_OK, self.T_OK, None, None, "promoted"),  # older callers: same as before
            (V_OK, self.T_OK, {"verdict": "bug"}, {"verdict": "confirmed", "control_ok": True}, "promoted"),
            (V_OK, self.T_OK, {"verdict": "intended", "reason": "public"}, {"verdict": "confirmed",
                                                                            "control_ok": True}, "rejected"),
            (V_OK, self.T_OK, {"verdict": "needs_human"}, {"verdict": "confirmed", "control_ok": True},
             "needs_human"),
            (V_OK, self.T_OK, {"verdict": "bug"}, {"verdict": "not_reproduced", "control_ok": False}, "needs_human"),
            (V_OK, {"verdict": "reject", "reason": "x"}, {"verdict": "bug"},
             {"verdict": "confirmed", "control_ok": True}, "rejected"),
            (V_NO, self.T_OK, {"verdict": "bug"}, None, "rejected"),
        ]
        for v, t, o, r, want in rows:
            got, why = promote.gate(v, t, o, r)
            print(f"\n    owner={o and o['verdict']} replay={r and r['verdict']} triager={t['verdict']}"
                  f" -> {got}: {why}", end="")
            self.assertEqual(got, want, why)

    def test_owner_has_its_own_page_and_tool(self):
        from eva.agents import triager
        self.assertNotEqual(owner_mod.page(), triager.page())
        self.assertNotIn("triage_verdict", owner_mod.page())
        cfg = parse_providers({"providers": {"demo": {"kind": "demo"}},
                               "roles": {"hunter": [{"provider": "demo"}], "triager": [{"provider": "demo"}],
                                         "owner": [{"provider": "demo"}]}})
        d = helpers.tempfile.mkdtemp()
        router = Router(cfg, {}, SpendLedger(os.path.join(d, "spend.db")))
        seen = {}
        orig = router.call

        def spy(role, **kw):
            seen["role"], seen["system"] = role, kw["system"]
            seen["tools"] = [t["name"] for t in kw["tools"]]
            return orig(role, **kw)
        router.call = spy
        c = {"id": "cand_1", "title": "t", "endpoint": "/e", "bug_class": "idor", "poc": POC}
        out = owner_mod.review(router, c, V_OK)
        self.assertEqual((seen["role"], seen["tools"], out["verdict"]), ("owner", ["owner_verdict"], "bug"))
        self.assertEqual(seen["system"], owner_mod.page())


class Captured:
    def __init__(self):
        self.bodies = []

    def __call__(self, req, timeout=None):
        self.bodies.append(json.loads(req.data))
        body = json.dumps({"content": [{"type": "text", "text": "hi"}], "stop_reason": "end_turn",
                           "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 900,
                                     "cache_creation_input_tokens": 100}}).encode()
        return _Resp(body)


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class PromptCache(unittest.TestCase):
    def cfg(self, extra=None, base="https://api.anthropic.com"):
        p = {"base_url": base, "key_env": "K", "price_in_per_mtok": 4, "price_out_per_mtok": 20,
             "daily_cap_usd": 5, **(extra or {})}
        return parse_providers({"providers": {"c": p}, "roles": {"hunter": [{"provider": "c", "model": "m"}]}})

    def test_default_on_for_anthropic_only_and_switchable(self):
        self.assertTrue(self.cfg().providers["c"].prompt_cache)
        self.assertFalse(self.cfg(base="https://api.deepseek.com/anthropic").providers["c"].prompt_cache)
        self.assertTrue(self.cfg({"prompt_cache": True}, "https://api.z.ai/api/anthropic").providers["c"].prompt_cache)
        self.assertFalse(self.cfg({"prompt_cache": False}).providers["c"].prompt_cache)

    def test_breakpoints_marked_and_callers_list_untouched_and_cache_billed(self):
        d = helpers.tempfile.mkdtemp()
        router = Router(self.cfg(), {"K": "sk-test-key-123456789"}, SpendLedger(os.path.join(d, "spend.db")))
        cap = Captured()
        messages = [{"role": "user", "content": "first"}, {"role": "assistant", "content": [{"type": "text",
                                                                                            "text": "a"}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "x"}]}]
        before = json.dumps(messages)
        with mock.patch.object(urllib.request, "urlopen", cap):
            res = router.call("hunter", system="PAGE", messages=messages, tools=[])
        body = cap.bodies[0]
        print("\n    sent system:", json.dumps(body["system"]), "\n    last block:", json.dumps(body["messages"][-1]))
        self.assertEqual(body["system"], [{"type": "text", "text": "PAGE", "cache_control": {"type": "ephemeral"}}])
        self.assertEqual(body["messages"][-1]["content"][-1]["cache_control"], {"type": "ephemeral"})
        self.assertNotIn("cache_control", json.dumps(body["messages"][:-1]))
        self.assertEqual(json.dumps(messages), before)
        self.assertEqual((res.cache_read_tokens, res.cache_write_tokens), (900, 100))
        # 10 + 1.25*100 + 0.1*900 = 225 input-priced tokens, 5 output
        self.assertAlmostEqual(res.cost_usd, (225 * 4 + 5 * 20) / 1e6)

    def test_off_sends_plain_body(self):
        d = helpers.tempfile.mkdtemp()
        router = Router(self.cfg({"prompt_cache": False}), {"K": "sk-test-key-123456789"},
                        SpendLedger(os.path.join(d, "spend.db")))
        cap = Captured()
        with mock.patch.object(urllib.request, "urlopen", cap):
            router.call("hunter", system="PAGE", messages=[{"role": "user", "content": "q"}], tools=[])
        self.assertEqual(cap.bodies[0]["system"], "PAGE")
        self.assertNotIn("cache_control", json.dumps(cap.bodies[0]))


class FakeRouter:
    """Asks for one tool per turn for n turns; records the context it was sent."""

    def __init__(self, n):
        self.n, self.sent = n, []

    def call(self, role, *, system, messages, tools, max_tokens=None, avoid_provider=None):
        from eva.providers.router import CallResult
        self.sent.append(json.loads(json.dumps(messages)))
        i = len(self.sent)
        content = ([{"type": "tool_use", "id": f"tu{i}", "name": "fetch", "input": {}}] if i <= self.n
                   else [{"type": "text", "text": "done"}])
        return CallResult(role, "p", "m", {"content": content, "stop_reason": "tool_use" if i <= self.n else
                                           "end_turn"}, len(json.dumps(messages)) // 4, 5, 0.0)


class ContextCost(unittest.TestCase):
    def tool(self):
        state = {"i": 0}

        def fn(_):
            state["i"] += 1
            return {"status": 200, "evidence_id": f"ev_{state['i']:06d}", "body": "B" * 30000}
        return Tool("fetch", "get a page", {"type": "object", "properties": {}}, fn, "target")

    def test_cut_says_how_much_and_what_to_do(self):
        out = cut_body("x" * 50, 10)
        self.assertTrue(out.startswith("x" * 10))
        self.assertIn("showed 10 of 50 characters", out)
        self.assertEqual(cut_body("short", 10), "short")

    def test_trim_in_batches_keeps_ids_and_never_touches_unread_results(self):
        r = FakeRouter(12)
        loop = AgentLoop(r, "hunter", "page", [self.tool()], output_max=12000, keep_results=3)
        res = loop.run("go")
        sizes = [len(json.dumps(m)) for m in r.sent]
        print("\n    context chars per turn:", sizes, "\n    stubbed:", loop.trimmed, "cut:", loop.cut)
        self.assertEqual(loop.cut, 12)
        for sent in r.sent:  # the newest results (unread) are always whole
            last = sent[-1]["content"]
            if isinstance(last, list):
                self.assertIn("[output cut: showed 12000", last[0]["content"])
            for m in sent:  # only API fields go to the provider
                if isinstance(m["content"], list):
                    for b in m["content"]:
                        self.assertLessEqual(set(b), {"type", "tool_use_id", "content", "is_error", "id", "name",
                                                      "input", "text"})
        stubs = [b["content"] for m in res.transcript if m["role"] == "user" and isinstance(m["content"], list)
                 for b in m["content"] if b["content"].startswith("[fetch returned")]
        self.assertTrue(stubs)
        self.assertIn("ev_000001", stubs[0])
        # history changes only in batches: most turns only append (prefix unchanged, cache stays valid)
        appended_only = sum(1 for a, b in zip(r.sent, r.sent[1:]) if b[:len(a)] == a)
        print("    turns that only appended:", appended_only, "of", len(r.sent) - 1)
        self.assertGreaterEqual(appended_only, (len(r.sent) - 1) // 2)
        self.assertLess(max(sizes), 9 * 12500)

    def test_baseline_without_limits_grows_without_bound(self):
        r = FakeRouter(12)
        AgentLoop(r, "hunter", "page", [self.tool()], output_max=0, keep_results=0).run("go")
        self.assertGreater(len(json.dumps(r.sent[-1])), 12 * 30000)


class AgentRunMeasure(unittest.TestCase):
    def test_reads_run_json(self):
        d = helpers.tempfile.mkdtemp()
        rec = {"llm_usage": {"cost": 0.42},
               "llm_requests": [{"outcome": "success", "input_tokens": 1000, "cached_tokens": 800,
                                 "output_tokens": 50}, {"outcome": "success", "input_tokens": 3000,
                                                        "cached_tokens": 2500, "output_tokens": 70}],
               "tool_calls": [{"tool": t} for t in ("repeat_request", "exec_command", "create_note", "think",
                                                     "wait_for_agents", "list_requests")]}
        with open(os.path.join(d, "run.json"), "w") as fh:
            json.dump(rec, fh)
        m = measure(d)
        print("\n    agent run measure:", json.dumps({k: v for k, v in m.items() if k != "top_tools"}))
        self.assertEqual(m["steps"], {"target": 2, "analysis": 4, "paperwork": 1, "wait": 1})
        self.assertEqual((m["model_calls"], m["context_tokens_read"], m["cached_tokens"]), (2, 4000, 3300))
        self.assertEqual(m["target_share"], round(2 / 8, 3))
        self.assertEqual(m["cache_read_share"], 0.825)
        self.assertEqual(kind_of("browser_action"), "target")
        self.assertIn("error", measure(helpers.tempfile.mkdtemp()))

    def test_agent_runs_record_per_call(self):
        import inspect
        from eva import agentrun
        self.assertIn('"EVA_RUN_RECORD_TIMINGS": "1"', inspect.getsource(agentrun.plan))


class StepsCache(unittest.TestCase):
    def test_factory_numbers(self):
        d = helpers.tempfile.mkdtemp()
        path = os.path.join(d, "hunt.db")
        db = HuntDB(path)
        s = StepCounter(path, "run_1")
        for _ in range(3):
            s.record("target", "hunter", tool="http_request")
        s.record("paperwork", "hunter", tool="record_hypothesis")
        s.record("analysis", "hunter", provider="p", model="m", input_tokens=100, output_tokens=10,
                 cache_read_tokens=800, cache_write_tokens=100)
        s.close()
        f = factory(db, "run_1")
        db.close()
        print("\n    factory:", json.dumps({k: v for k, v in f.items() if k != "top_tools"}))
        self.assertEqual((f["steps_total"], f["target_share"], f["model_calls"]), (5, 0.6, 1))
        self.assertEqual((f["context_tokens_read"], f["cache_read_share"]), (1000, 0.8))


if __name__ == "__main__":
    unittest.main()
