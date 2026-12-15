"""Phase 9: real-program config, approvals for state-changing requests, the go
step, the secret vault, and test accounts with verification mail."""

import json
import os
import sqlite3
import threading
import time
import unittest

import helpers
from eva.engine.egress import InProcessEgress
from eva.eval.auth_lab import AuthLab
from eva.hunt.orchestrator import HuntContext, run_hunt
from eva.scope import gateway as gwmod
from eva.scope.approvals import ApprovalBook
from eva.scope.gate import APPROVAL, DENY, REFUSE, decide
from eva.scope.gateway import Gateway
from eva.scope.golive import GoGate, eval_passed, scope_sha256, write_go
from eva.scope.model import ScopeError, parse_scope


def auth_scope(lab, **over):
    s = helpers.base_scope(
        hosts=[f"127.0.0.1:{lab.port}"],
        methods={"allowed": ["GET", "HEAD", "OPTIONS", "POST", "DELETE"], "need_approval": ["POST", "DELETE"]},
        session_health={"path": "/api/me", "expect_status": 200, "must_contain": "email"},
        budget={"max_model_calls": 60, "max_target_requests": 150, "max_cost_usd": 1.0, "calls_per_hypothesis": 8})
    s.update(over)
    # These tests cover the ask-first mode; own_objects (the default) has its own tests in test_phase15.
    s["approval"] = {**s.get("approval", {}), "writes": "ask"}
    return s


class ProgramConfig(unittest.TestCase):
    def v(self, sc, method, url):
        return decide(parse_scope(sc), method, url)

    def test_out_of_scope_beats_a_wildcard(self):
        sc = helpers.base_scope(hosts=["*.example.com"], out_of_scope=["admin.example.com",
                                                                        {"host": "app.example.com",
                                                                         "paths": ["/billing/*"]}])
        for url in ("https://admin.example.com/", "https://app.example.com/billing/x"):
            d = self.v(sc, "GET", url)
            print(f"\n    {url}: {d.verdict}: {d.reason}", end="")
            self.assertEqual(d.verdict, DENY)
            self.assertIn("out of scope", d.reason)
        print()
        self.assertTrue(self.v(sc, "GET", "https://app.example.com/home").allowed)

    def test_user_agent_and_rules(self):
        sc = parse_scope(helpers.base_scope(hosts=["a.example.com"], user_agent="EVA (smokie, HackerOne)", rules=["No DoS", "No spam"]))
        self.assertEqual(sc.required_headers["User-Agent"], "EVA (smokie, HackerOne)")
        self.assertEqual(sc.rules, ["No DoS", "No spam"])
        with self.assertRaises(ScopeError):
            parse_scope(helpers.base_scope(hosts=["a.example.com"], rules="no list"))

    def test_test_accounts_are_off_by_default_and_checked(self):
        self.assertFalse(parse_scope(helpers.base_scope(hosts=["a.example.com"])).test_accounts.create_allowed)
        bad = [
            {"create_allowed": True},  # mode none
            {"create_allowed": True, "max_accounts": 50, "email": {"mode": "temp_mail",
                                                                   "temp_mail_api": "https://api.mail.tm"}},
            {"create_allowed": True, "email": {"mode": "platform_alias", "alias": "me@wearehackerone.com",
                                               "imap_host": "imap.example.com"}},  # no {tag}
            {"create_allowed": True, "email": {"mode": "temp_mail", "temp_mail_api": "http://api.mail.tm"}},
        ]
        for ta in bad:
            with self.subTest(ta=ta), self.assertRaises(ScopeError) as cm:
                parse_scope(helpers.base_scope(hosts=["a.example.com"], test_accounts=ta))
            print(f"\n    refused: {cm.exception}", end="")
        print()

    def test_delete_is_never_auto_approved(self):
        with self.assertRaises(ScopeError) as cm:
            parse_scope(helpers.base_scope(hosts=["a.example.com"],
                                           approval={"auto_approve": [{"method": "DELETE", "path": "/x"}]}))
        self.assertIn("never auto-approved", str(cm.exception))

    def test_state_changing_methods_need_approval(self):
        sc = helpers.base_scope(hosts=["app.example.com"], methods={"allowed": ["GET", "POST", "DELETE"],
                                                                    "need_approval": ["POST"]})
        self.assertEqual(self.v(sc, "POST", "https://app.example.com/x").verdict, APPROVAL)
        # DELETE is allowed here but not listed under need_approval: the parser adds it anyway
        self.assertEqual(self.v(sc, "DELETE", "https://app.example.com/x").verdict, APPROVAL)


class Approvals(unittest.TestCase):
    def setUp(self):
        self.lab = AuthLab()
        self.sc = auth_scope(self.lab)
        self.pdir = helpers.make_program(self.sc)
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        # Your side: eva approve reads and writes the same folder
        self.you = ApprovalBook(os.path.join(self.pdir, ".gateway", "approvals"), self.gw.redactor)

    def tearDown(self):
        self.gw.close()
        self.lab.close()

    def post(self, body='{"email": "a@b.c", "password": "xxxxxxxxxx"}', **extra):
        return self.gw.request({"method": "POST", "url": self.lab.app_url + "/signup", "body": body,
                                "headers": {"Content-Type": "application/json"}, **extra})

    def hits(self):
        return [h for h in self.lab.state.hits if h[0] == "POST"]

    def test_post_waits_then_goes_once_after_you_approve(self):
        r = self.post()
        print("\n    first try:", {k: r[k] for k in ("refused", "pending_approval", "reason")})
        self.assertEqual(r["refused"], "approval")
        self.assertEqual(self.hits(), [])
        aid = r["pending_approval"]
        self.assertEqual(self.post()["pending_approval"], aid, "same request, same pending approval")
        pend = self.you.pending()
        self.assertEqual([p["id"] for p in pend], [aid])
        self.you.decide(aid, True)
        r2 = self.post(approval_id=aid)
        print("    after approval:", r2.get("status"), r2.get("evidence_id"))
        self.assertEqual(r2["status"], 201)
        self.assertEqual(len(self.hits()), 1)
        r3 = self.post(approval_id=aid)
        print("    reused:", r3["reason"])
        self.assertIn("used", r3["reason"])
        self.assertEqual(len(self.hits()), 1)

    def test_approval_is_bound_to_the_exact_request(self):
        aid = self.post()["pending_approval"]
        self.you.decide(aid, True)
        r = self.post(body='{"email": "other@b.c", "password": "xxxxxxxxxx"}', approval_id=aid)
        print("\n    changed body:", r["reason"])
        self.assertIn("different request", r["reason"])
        self.assertEqual(self.hits(), [])

    def test_denied_and_expired(self):
        aid = self.post()["pending_approval"]
        self.you.decide(aid, False)
        self.assertIn("denied", self.post(approval_id=aid)["reason"])
        book = ApprovalBook(os.path.join(self.pdir, ".gateway", "x"), self.gw.redactor, clock=lambda: 1000.0)
        bid = book.ask({"method": "POST", "url": "http://x/"}, "r")
        book.clock = lambda: 1000.0 + 601
        self.assertEqual(book.status(bid), "expired")
        self.assertEqual(self.hits(), [])

    def test_engine_made_ids_and_paths_are_refused(self):
        for aid in ("../../etc/passwd", "apr_zzzz", "apr_000000000000"):
            self.assertIn(self.gw.approval_status(aid)["status"], ("unknown",))
            self.assertIn("unknown", self.post(approval_id=aid)["reason"])
        self.assertEqual(self.hits(), [])

    def test_auto_approve_rule_with_a_use_cap(self):
        self.gw.close()
        sc = auth_scope(self.lab, approval={"auto_approve": [{"method": "POST", "path": "/signup",
                                                              "max_uses": 1}]})
        self.gw = Gateway(parse_scope(sc), self.pdir)
        r1 = self.post()
        r2 = self.post(body='{"email": "z@b.c", "password": "xxxxxxxxxx"}')
        print("\n    rule use 1:", r1.get("status"), "| use 2:", r2.get("refused"))
        self.assertEqual(r1["status"], 201)
        self.assertEqual(r2["refused"], "approval")
        self.assertEqual(len(self.hits()), 1)
        ev = self.gw.evidence.get(r1["evidence_id"])
        self.assertIn("auto-approved", ev["note"])

    def test_delete_always_asks_and_out_of_scope_never_asks(self):
        r = self.gw.request({"method": "DELETE", "url": self.lab.app_url + "/api/notes/1"})
        self.assertEqual(r["refused"], "approval")
        r = self.gw.request({"method": "POST", "url": "http://127.0.0.1:1/x"})
        self.assertEqual(r["refused"], "deny")
        self.assertEqual(len(self.you.pending()), 1)


class GoStep(unittest.TestCase):
    def test_no_request_to_a_public_address_without_your_go(self):
        sc = helpers.base_scope(hosts=["shop.example.com"], allow_private_addresses=False, start="go")
        pdir = helpers.make_program(sc)
        gw = Gateway(parse_scope(sc), pdir)
        real = gwmod.resolve_checked
        gwmod.resolve_checked = lambda host, port, allow: ("93.184.215.14", "")
        sent = []
        orig = gwmod._PinnedHTTPS
        gwmod._PinnedHTTPS = lambda *a, **k: sent.append(a) or (_ for _ in ()).throw(OSError("blocked in test"))
        try:
            r = gw.request({"method": "GET", "url": "https://shop.example.com/"})
            print("\n    without go:", r["reason"])
            self.assertEqual(r["refused"], "refuse")
            self.assertIn("no go", r["reason"])
            self.assertEqual(sent, [])
            write_go(os.path.join(pdir, ".gateway"), os.path.join(pdir, "scope.yaml"))
            r = gw.request({"method": "GET", "url": "https://shop.example.com/"})
            print("    with go: the gateway tried to connect:", len(sent) == 1, "|", r.get("error"))
            self.assertEqual(len(sent), 1)
        finally:
            gwmod.resolve_checked = real
            gwmod._PinnedHTTPS = orig
            gw.close()

    def test_go_is_tied_to_the_scope_you_reviewed(self):
        pdir = helpers.make_program(helpers.base_scope(hosts=["a.example.com"]))
        scope = os.path.join(pdir, "scope.yaml")
        write_go(os.path.join(pdir, ".gateway"), scope)
        self.assertTrue(GoGate(os.path.join(pdir, ".gateway"), scope_sha256(scope)).live_allowed()[0])
        with open(scope, "a", encoding="utf-8") as fh:
            fh.write("\nnotes: widened\n")
        ok, why = GoGate(os.path.join(pdir, ".gateway"), scope_sha256(scope)).live_allowed()
        print("\n    after editing scope.yaml:", why)
        self.assertFalse(ok)

    def test_lab_eval_result_is_read(self):
        root = helpers.tempfile.mkdtemp()
        self.assertFalse(eval_passed(root)[0])
        os.makedirs(os.path.join(root, "programs", "eval-idor-lab"))
        p = os.path.join(root, "programs", "eval-idor-lab", "eval.json")
        for result, ok in (({"status": "done", "true_positives": [["/a", "idor"]], "false_positives": [],
                             "missed": []}, True),
                           ({"status": "done", "true_positives": [["/a", "idor"]], "false_positives": [["/b", "x"]],
                             "missed": []}, False),
                           ({"status": "stopped", "true_positives": [], "false_positives": [], "missed": []}, False)):
            with open(p, "w") as fh:
                json.dump(result, fh)
            self.assertEqual(eval_passed(root)[0], ok, result)


class Vault(unittest.TestCase):
    def setUp(self):
        self.lab = AuthLab()
        sc = auth_scope(self.lab, third_party=[{"host": "127.0.0.2", "policy": "read"}])
        self.pdir = helpers.make_program(sc)
        self.gw = Gateway(parse_scope(sc), self.pdir)

    def tearDown(self):
        self.gw.close()
        self.lab.close()

    def test_placeholders_only_open_on_the_issuing_in_scope_host(self):
        v = self.gw.vault
        ph = v.put("real-cookie-value-123456", "cookie", "127.0.0.1")
        self.assertEqual(v.restore(f"sid={ph}", "127.0.0.1")[0], "sid=real-cookie-value-123456")
        self.assertEqual(v.restore(f"sid={ph}", "evil.example.com")[0], f"sid={ph}")
        link = v.put_link(self.lab.app_url + "/verify?token=abc")
        self.assertIsNotNone(v.resolve_link(link))
        forged = link.replace("127.0.0.1", "127.0.0.2")
        self.assertIsNone(v.resolve_link(forged))
        r = self.gw.request({"method": "GET", "url": forged})
        print("\n    link moved to another host:", r.get("reason"))
        self.assertFalse(r.get("ok"))

    def test_secret_headers_from_the_agent_are_dropped_unless_placeholders(self):
        r = self.gw.request({"method": "GET", "url": self.lab.app_url + "/api/me",
                             "headers": {"Cookie": "sid=guessed"}})
        ev = self.gw.evidence.get(r["evidence_id"])
        self.assertIn("caller headers dropped: Cookie", ev["note"])


class TestAccounts(unittest.TestCase):
    def setUp(self):
        self.lab = AuthLab()
        self.sc = auth_scope(
            self.lab,
            test_accounts={"create_allowed": True, "max_accounts": 2, "signup_path": "/signup",
                           "login_path": "/login", "email": {"mode": "lab", "temp_mail_api": self.lab.mail_url}},
            approval={"auto_approve": [{"method": "POST", "path": "/signup", "max_uses": 2},
                                       {"method": "POST", "path": "/login", "max_uses": 2}]})
        self.pdir = helpers.make_program(self.sc, sessions=False)
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.egress = InProcessEgress(self.gw)

    def tearDown(self):
        self.gw.close()
        self.lab.close()
        helpers.close_ledgers()

    def test_eva_makes_both_accounts_then_hunts(self):
        ctx = HuntContext(self.pdir, self.gw.scope, self.egress, helpers.demo_router(self.gw.redactor),
                          self.lab.app_url, self.gw.redactor)
        s = run_hunt(ctx, agents=["access_control"])
        print("\n    run:", s["status"], "|", s["reason"])
        st = self.lab.state
        print("    lab users:", sorted(st.users), "| verified:", [u["verified"] for u in st.users.values()])
        self.assertEqual(len(st.users), 2)
        self.assertTrue(all(u["verified"] for u in st.users.values()))
        self.assertEqual(sorted(self.gw.session_labels()), ["attacker", "victim"])
        self.assertNotEqual(s["reason"][:20], "re-login needed")
        db = sqlite3.connect(os.path.join(self.pdir, "evidence.db"))
        rows = db.execute("SELECT email, status, session_label FROM accounts").fetchall()
        db.close()
        print("    accounts:", rows)
        self.assertEqual(sorted(r[2] for r in rows), ["attacker", "victim"])
        # No real password, cookie, token or code outside sessions/
        everything = helpers.read_all_bytes(self.pdir)
        secrets_ = [u["password"] for u in st.users.values()] + list(st.sessions) + \
            [u["token"] for u in st.users.values()] + [u["code"] for u in st.users.values()]
        leaked = [x for x in secrets_ if x.encode() in everything]
        print("    real secrets found outside sessions/:", leaked)
        self.assertEqual(leaked, [])
        # the mail's other links were dropped, never requested
        refused = [r["url"] for r in self.gw.evidence.refusals()]
        self.assertFalse(any("evil" in u or "tracker" in u for u in refused))

    def test_cap_is_enforced_and_every_account_is_logged(self):
        outs = [self.gw.mail({"op": "new_account", "purpose": f"t{i}"}) for i in range(3)]
        print("\n    third account:", outs[2])
        self.assertTrue(outs[0]["ok"] and outs[1]["ok"])
        self.assertIn("cap reached", outs[2]["reason"])
        self.assertTrue(outs[0]["password"].startswith("EVASECRET_"))
        self.assertEqual(len(self.gw.accounts.list()), 2)

    def test_off_unless_the_program_allows_it(self):
        sc = auth_scope(self.lab)
        pdir = helpers.make_program(sc, sessions=False)
        gw = Gateway(parse_scope(sc), pdir)
        r = gw.mail({"op": "new_account"})
        gw.close()
        self.assertIn("does not allow", r["reason"])

    def test_mail_is_digested_and_untrusted(self):
        acc = self.gw.mail({"op": "new_account"})
        self.gw.request({"method": "POST", "url": self.lab.app_url + "/signup", "vault": True,
                         "headers": {"Content-Type": "application/json"},
                         "body": json.dumps({"email": acc["email"], "password": acc["password"]})})
        box = self.gw.mail({"op": "inbox", "account_id": acc["account_id"]})
        m = box["messages"][0]
        print("\n    digest:", json.dumps(m)[:400])
        self.assertEqual(len(m["links"]), 1)
        self.assertIn("/__eva_link/EVALINK_", m["links"][0])
        self.assertEqual(m["links_omitted"], 2)
        self.assertEqual(len(m["codes"]), 1)
        user = self.lab.state.users[acc["email"]]
        self.assertNotIn(user["token"], json.dumps(m))
        self.assertNotIn(user["code"], json.dumps(m))
        self.assertIn("untrusted", m)
        # the real password went to the lab, the agent only saw the placeholder
        self.assertNotEqual(user["password"], acc["password"])
        self.assertGreaterEqual(len(user["password"]), 16)


class HunterApproval(unittest.TestCase):
    def test_hunter_waits_for_you_and_sends_after_approval(self):
        from eva.agents.hunter import HunterTools
        from eva.hunt.budget import RunBudget
        from eva.hunt.db import HuntDB
        lab = AuthLab()
        sc = auth_scope(lab)
        pdir = helpers.make_program(sc)
        gw = Gateway(parse_scope(sc), pdir)
        db = HuntDB(os.path.join(pdir, "hunt.db"))
        db.start_run("r", "demo")
        t = HunterTools(egress=InProcessEgress(gw), db=db, run_id="r", program_dir=pdir, base_url=lab.app_url,
                        budget=RunBudget(gw.scope.budget))
        t.approval_poll, t.approval_wait = 0.05, 5
        hid = t.record_hypothesis({"endpoint": "/signup", "bug_class": "idor", "hypothesis": "sign-up takes a role",
                                   "expected_signal": "role admin is stored", "disproof": "role ignored"})["hypothesis_id"]
        you = ApprovalBook(os.path.join(pdir, ".gateway", "approvals"), gw.redactor)

        def approve_when_asked(answer):
            for _ in range(100):
                p = you.pending()
                if p:
                    you.decide(p[0]["id"], answer)
                    return
                time.sleep(0.02)

        try:
            th = threading.Thread(target=approve_when_asked, args=(True,))
            th.start()
            r = t.http_request({"hypothesis_id": hid, "method": "POST", "path": "/signup", "session": "none",
                                "body": '{"email": "h@b.c", "password": "xxxxxxxxxx", "role": "admin"}'})
            th.join()
            print("\n    approved:", r.get("status"))
            self.assertEqual(r["status"], 201)
            th = threading.Thread(target=approve_when_asked, args=(False,))
            th.start()
            r = t.http_request({"hypothesis_id": hid, "method": "POST", "path": "/signup", "session": "none",
                                "body": '{"email": "i@b.c", "password": "xxxxxxxxxx"}'})
            th.join()
            print("    denied:", r.get("reason"))
            self.assertEqual(r["refused"], "approval")
            self.assertEqual(len([h for h in lab.state.hits if h[0] == "POST"]), 1)
        finally:
            db.close()
            gw.close()
            lab.close()


if __name__ == "__main__":
    unittest.main()
