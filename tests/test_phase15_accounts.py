"""Phase 15: EVA makes its own attacker and victim accounts (temp mail, sign-up,
verification, login, session), starts without a go when scope.yaml says
start: auto, and sends data-changing requests without asking only on its own
accounts and objects (everything else is held, never prompted)."""

import os
import unittest

import helpers
from eva.accountmaker import AccountMaker, ChromiumDriver
from eva.browser.forms import HttpBrowser, parse_page
from eva.browser.tool import GatewayBrowser, chromium_installed
from eva.engine.egress import InProcessEgress
from eva.eval.auth_lab import AuthLab
from eva.scope import gateway as gwmod
from eva.scope.gateway import Gateway, object_ids
from eva.scope.model import ScopeError, parse_scope


def acc_scope(lab, signup="/signup", **ta):
    t = {"create_allowed": True, "max_accounts": 4, "signup_path": signup, "login_path": "/login",
         "email": {"mode": "lab", "temp_mail_api": lab.mail_url}}
    t.update(ta)
    return helpers.base_scope(
        hosts=[f"127.0.0.1:{lab.port}"],
        methods={"allowed": ["GET", "HEAD", "OPTIONS", "POST", "DELETE"], "need_approval": ["POST", "DELETE"]},
        session_health={"path": "/api/me", "expect_status": 200, "must_contain": "email"},
        test_accounts=t)


class Base(unittest.TestCase):
    lab_kw: dict = {}
    ta: dict = {}
    signup = "/signup"

    def setUp(self):
        self.lab = AuthLab(**self.lab_kw)
        self.sc = acc_scope(self.lab, self.signup, **self.ta)
        self.pdir = helpers.make_program(self.sc, sessions=False)
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.egress = InProcessEgress(self.gw)

    def tearDown(self):
        self.gw.close()
        self.lab.close()

    def maker(self, driver=None, **kw):
        lines = []
        m = AccountMaker(egress=self.egress, scope=self.gw.scope, base_url=self.lab.app_url,
                         driver=driver or HttpBrowser(egress=self.egress, scope=self.gw.scope,
                                                      base_url=self.lab.app_url),
                         verify_wait=5, poll=0.05, log=lines.append, **kw)
        m.sleep = lambda s: None
        return m, lines

    def check_both_ready(self, out):
        print("\n    result:", {k: out[k] for k in ("ok", "made", "failed", "stopped", "driver")})
        self.assertTrue(out["ok"], out)
        self.assertEqual(sorted(out["made"]), ["attacker", "victim"])
        st = self.lab.state
        self.assertEqual(len(st.users), 2)
        self.assertTrue(all(u["verified"] for u in st.users.values()))
        self.assertEqual(sorted(self.gw.session_labels()), ["attacker", "victim"])
        me = {lab: self.gw.request({"method": "GET", "url": self.lab.app_url + "/api/me", "session": lab})
              for lab in ("attacker", "victim")}
        print("    /api/me:", {k: (v["status"], v["body"][:60]) for k, v in me.items()})
        self.assertTrue(all(v["status"] == 200 for v in me.values()))
        self.assertNotEqual(me["attacker"]["body"], me["victim"]["body"])
        # no real password, cookie, mail token or code outside sessions/
        everything = helpers.read_all_bytes(self.pdir)
        secrets_ = [u["password"] for u in st.users.values()] + list(st.sessions) + \
            [u["token"] for u in st.users.values()] + [u["code"] for u in st.users.values()]
        leaked = [x for x in secrets_ if x.encode() in everything]
        print("    real secrets outside sessions/:", leaked)
        self.assertEqual(leaked, [])
        # the mail's tracker and the injected link were never requested
        self.assertFalse(any(("tracker" in u or "evil" in u) for _, u in st.hits))


class HtmlSignupWithLink(Base):
    def test_both_accounts_made_from_the_html_form(self):
        m, lines = self.maker()
        out = m.run()
        print("    steps:", lines)
        self.check_both_ready(out)
        # the form's extra fields were filled, the newsletter box was not ticked
        posts = [h for h in self.lab.state.hits if h[0] == "POST"]
        self.assertIn(("POST", "/signup"), posts)
        self.assertIn(("GET", "/verify"), self.lab.state.hits)
        # no approval was asked for
        self.assertEqual(os.listdir(os.path.join(self.pdir, ".gateway", "approvals"))
                         if os.path.isdir(os.path.join(self.pdir, ".gateway", "approvals")) else [], [])

    def test_running_again_makes_nothing_new(self):
        self.maker()[0].run()
        out = self.maker()[0].run()
        self.assertEqual(out["made"], [])
        self.assertEqual(len(self.lab.state.users), 2)


class CodeOnlyMail(Base):
    lab_kw = {"mail_kind": "code"}
    ta = {"verify_path": "/verify-code"}

    def test_code_is_typed_into_the_code_form(self):
        out = self.maker()[0].run()
        self.check_both_ready(out)
        self.assertIn(("POST", "/verify-code"), self.lab.state.hits)


class JsonApiSignup(Base):
    lab_kw = {"html_pages": False}

    def test_json_sign_up_when_there_is_no_form(self):
        self.check_both_ready(self.maker()[0].run())


class Stops(Base):
    def test_captcha_stops_and_nothing_is_posted(self):
        self.gw.close()
        self.sc = acc_scope(self.lab, "/signup-captcha")
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.egress = InProcessEgress(self.gw)
        out = self.maker()[0].run()
        print("\n    stopped:", out["stopped"])
        self.assertFalse(out["ok"])
        self.assertIn("CAPTCHA", out["stopped"])
        self.assertNotIn(("POST", "/signup"), self.lab.state.hits)

    def test_terms_box_needs_your_word(self):
        self.gw.close()
        self.sc = acc_scope(self.lab, "/signup-terms")
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.egress = InProcessEgress(self.gw)
        out = self.maker()[0].run()
        print("\n    stopped:", out["stopped"])
        self.assertIn("terms box", out["stopped"])
        self.assertNotIn(("POST", "/signup"), self.lab.state.hits)

    def test_terms_box_ticked_when_scope_says_so(self):
        self.gw.close()
        self.sc = acc_scope(self.lab, "/signup-terms", accept_terms=True)
        self.gw = Gateway(parse_scope(self.sc), self.pdir)
        self.egress = InProcessEgress(self.gw)
        self.check_both_ready(self.maker()[0].run())

    def test_off_unless_scope_allows(self):
        self.gw.close()
        sc = acc_scope(self.lab)
        sc["test_accounts"] = {"create_allowed": False}
        self.gw = Gateway(parse_scope(sc), self.pdir)
        self.egress = InProcessEgress(self.gw)
        out = self.maker()[0].run()
        self.assertIn("does not let EVA create accounts", out["stopped"])
        self.assertEqual(self.lab.state.hits, [])


class Retries(Base):
    def test_a_flaky_step_is_retried(self):
        real = HttpBrowser(egress=self.egress, scope=self.gw.scope, base_url=self.lab.app_url)
        calls = {"n": 0}
        orig = real.open

        def flaky(target):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"error": "connection reset (test)", "forms": [], "text": ""}
            return orig(target)
        real.open = flaky
        m, lines = self.maker(driver=real)
        out = m.run()
        print("\n    steps:", lines[:4])
        self.assertTrue(any("failed" in x for x in lines))
        self.check_both_ready(out)


class FormParsing(unittest.TestCase):
    def test_labels_hidden_fields_and_captcha(self):
        from eva.eval.auth_lab import PAGES
        p = parse_page("<html><body>" + PAGES["/signup"][1] + "</body></html>")
        f = p["forms"][0]
        names = [x["name"] for x in f["fields"]]
        print("\n    fields:", [(x["name"], x["type"], x["label"]) for x in f["fields"]])
        self.assertEqual(names, ["csrf", "email", "display_name", "password", "password_confirm", "newsletter"])
        self.assertEqual(f["fields"][1]["label"], "Email address")
        self.assertFalse(p["captcha"])
        self.assertTrue(parse_page(PAGES["/signup-captcha"][1])["captcha"])


class WritesWithoutPrompts(Base):
    def test_own_objects_go_and_others_are_held(self):
        out = self.maker()[0].run()
        self.assertTrue(out["ok"], out)
        st = self.lab.state
        victim_uid = next(u["id"] for u in st.users.values() if u["email"] == out["accounts"]["victim"]["email"])
        # victim's note: EVA saw that id on its victim session's own page, so it is EVA's
        r = self.gw.request({"method": "DELETE", "url": f"{self.lab.app_url}/api/notes/{victim_uid}",
                             "session": "attacker"})
        print("\n    DELETE EVA's own victim note:", r.get("status"), r.get("reason"))
        self.assertTrue(r.get("ok"), r)
        self.assertIn("own", self.gw.evidence.get(r["evidence_id"])["note"])
        # the seed note (id 1) belongs to nobody EVA made: held, not asked, not sent
        r = self.gw.request({"method": "DELETE", "url": f"{self.lab.app_url}/api/notes/1", "session": "attacker"})
        print("    DELETE someone else's note:", r.get("refused"), r.get("reason"))
        self.assertEqual(r["refused"], "refuse")
        self.assertIn("held", r["reason"])
        self.assertNotIn(("DELETE", "/api/notes/1"), st.hits)
        # a write without a session and with an id is held too; DELETE without a session is held
        r = self.gw.request({"method": "DELETE", "url": f"{self.lab.app_url}/api/notes/{victim_uid}"})
        self.assertIn("held", r["reason"])
        r = self.gw.request({"method": "POST", "url": f"{self.lab.app_url}/api/notes/{victim_uid}", "body": "x"})
        self.assertIn("held", r["reason"])
        # nothing waits for you
        folder = os.path.join(self.pdir, ".gateway", "approvals")
        self.assertEqual(os.listdir(folder) if os.path.isdir(folder) else [], [])

    def test_session_less_form_posts_are_capped(self):
        sent = [self.gw.request({"method": "POST", "url": self.lab.app_url + "/contact", "body": "a=1"})
                for _ in range(gwmod.ANON_WRITES_PER_PATH + 2)]
        self.assertTrue(all(s.get("ok") for s in sent[:gwmod.ANON_WRITES_PER_PATH]))
        self.assertIn("held", sent[-1]["reason"])

    def test_object_ids(self):
        self.assertEqual(object_ids("/api/users/42/notes/9f1c2a3b4c5d6e7f", '{"note_id": 7, "x": {"ownerId": "55"}}'),
                         ["42", "9f1c2a3b4c5d6e7f", "7", "55"])
        self.assertEqual(object_ids("/api/v2/me", '{"name": "a"}'), [])
        self.assertEqual(object_ids("/x", '{"ids": [1, 2], "valid": true}'), ["1", "2"])

    def test_id_values_ignore_counts_and_flags(self):
        self.assertEqual(gwmod.json_id_values('{"count": 1, "ok": true, "note": {"id": 5, "userId": "77"}}'),
                         {"5", "77"})
        self.assertEqual(gwmod.json_id_values("not json 1"), set())

    def test_writes_with_someone_elses_email_are_held(self):
        out = self.maker()[0].run()
        self.assertTrue(out["ok"], out)
        mine = out["accounts"]["victim"]["email"]
        r = self.gw.request({"method": "POST", "url": self.lab.app_url + "/contact",
                             "body": "email=" + mine + "&msg=hi"})
        self.assertTrue(r.get("ok"), r)
        r = self.gw.request({"method": "POST", "url": self.lab.app_url + "/contact",
                             "body": "email=real.person@example.org&msg=hi"})
        print("\n    POST with a stranger's email:", r.get("refused"), r.get("reason"))
        self.assertIn("held", r["reason"])
        self.assertNotIn("real.person", r["reason"])
        r = self.gw.request({"method": "POST", "url": self.lab.app_url + "/contact", "session": "attacker",
                             "body": '{"to": "real.person@example.org"}'})
        self.assertIn("held", r["reason"])

    def test_ask_mode_still_asks(self):
        sc = acc_scope(self.lab)
        sc["approval"] = {"writes": "ask"}
        pdir = helpers.make_program(sc)
        gw = Gateway(parse_scope(sc), pdir)
        r = gw.request({"method": "POST", "url": self.lab.app_url + "/contact", "body": "a=1"})
        gw.close()
        self.assertEqual(r["refused"], "approval")

    def test_bad_values_are_refused(self):
        for bad in ({"approval": {"writes": "everything"}}, {"start": "now"}):
            with self.subTest(bad=bad), self.assertRaises(ScopeError):
                parse_scope(helpers.base_scope(hosts=["a.example.com"], **bad))


class StartAuto(unittest.TestCase):
    def test_scope_file_is_the_go(self):
        sc = helpers.base_scope(hosts=["shop.example.com"], allow_private_addresses=False)
        pdir = helpers.make_program(sc)
        gw = Gateway(parse_scope(sc), pdir)
        real, orig = gwmod.resolve_checked, gwmod._PinnedHTTPS
        sent = []
        gwmod.resolve_checked = lambda host, port, allow: ("93.184.215.14", "")
        gwmod._PinnedHTTPS = lambda *a, **k: sent.append(a) or (_ for _ in ()).throw(OSError("blocked in test"))
        try:
            r = gw.request({"method": "GET", "url": "https://shop.example.com/"})
            print("\n    start: auto, no eva go: the gateway tried to connect:", len(sent) == 1, "|", r.get("error"))
            self.assertEqual(len(sent), 1)
            # hosts outside scope.yaml are still refused
            r = gw.request({"method": "GET", "url": "https://other.example.com/"})
            self.assertEqual(r["refused"], "deny")
            self.assertEqual(len(sent), 1)
        finally:
            gwmod.resolve_checked, gwmod._PinnedHTTPS = real, orig
            gw.close()


@unittest.skipUnless(chromium_installed(), "Chromium is not available here; set EVA_CHROMIUM_PATH or run "
                     "playwright install chromium on your machine")
class RealChromiumAccounts(Base):
    def test_both_accounts_made_in_chromium(self):
        b = GatewayBrowser(egress=self.egress, scope=self.gw.scope, base_url=self.lab.app_url, agent_id="accounts")
        out = self.maker(driver=ChromiumDriver(b))[0].run()
        self.check_both_ready(out)
        self.assertEqual(out["driver"], "chromium")


if __name__ == "__main__":
    unittest.main()
