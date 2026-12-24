"""Dec 24 upgrade: a model per job, phone alerts, eva update, business logic focus, new skill
pages and knowledge-base sources. Run from tests/: python -m unittest test_upgrade_dec24
"""
import io
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout

import yaml

import helpers
from eva import agentrun, agentskills, alerts
from eva.cli import FOCUS, focus_args, main
from eva.kb import importer, taxonomy
from eva.kb.sources import SOURCES
from eva.providers.config import EXAMPLE, ProviderConfigError, parse_providers
from eva.scope.gateway import Gateway, make_server
from eva.scope.model import parse_scope
from eva.updater import Updater

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def prov(effort=None, models=None):
    claude = {"kind": "anthropic", "base_url": "https://api.anthropic.com", "key_env": "ANTHROPIC_API_KEY",
              "price_in_per_mtok": 4, "price_out_per_mtok": 20, "daily_cap_usd": 5}
    if models is not None:
        claude["models"] = models
    roles = {"hunter": [{"provider": "claude", "model": "claude-opus-5-5"}]}
    if effort is not None:
        roles["hunter_effort"] = effort
    return {"providers": {"claude": claude}, "roles": roles}


class ModelPerJob(unittest.TestCase):
    def test_example_has_three_levels_and_prices(self):
        cfg = parse_providers(yaml.safe_load(EXAMPLE))
        spec = cfg.providers["claude"]
        print("\n    hunter_effort:", [c.model for c in cfg.roles["hunter_effort"]],
              "prices:", {m: spec.prices(m) for m in sorted(cfg.allowed_models("claude"))})
        self.assertEqual(spec.prices("claude-sonnet-5-5"), (2.0, 10.0))
        self.assertEqual(spec.prices("claude-haiku-5-5-20261101"), (0.5, 2.5))  # dated id the API returns
        self.assertEqual(spec.prices("claude-opus-5-5"), (4.0, 20.0))  # the provider's own price
        self.assertAlmostEqual(spec.cost(1_000_000, 100_000, model="claude-sonnet-5-5"), 3.0)
        self.assertAlmostEqual(spec.cost(0, 0, cache_read=1_000_000, model="claude-opus-5-5"), 0.4)

    def test_effort_rules(self):
        for bad in ([{"provider": "claude", "model": "claude-haiku-5-5"}],
                    [{"provider": "claude", "model": "a"}, {"provider": "claude", "model": "a"}]):
            with self.assertRaises(ProviderConfigError):
                parse_providers(prov(effort=bad))
        with self.assertRaises(ProviderConfigError):
            parse_providers(prov(models={"claude-haiku-5-5": {"price_in_per_mtok": 0}}))

    def test_plan_sets_effort_models(self):
        cfg = parse_providers(prov(effort=[{"provider": "claude", "model": "claude-haiku-5-5"},
                                           {"provider": "claude", "model": "claude-opus-5-5"}],
                                   models={"claude-haiku-5-5": {"price_in_per_mtok": 0.5, "price_out_per_mtok": 2.5}}))
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        pdir = os.path.join(root, "programs", "acme")
        os.makedirs(pdir)
        sc = parse_scope(helpers.base_scope(hosts=["app.example.com"]))
        p = agentrun.plan(pdir, sc, gateway_url="http://eva-api:8080", gateway_proxy="eva-proxy:8081",
                          tools_network="t", providers=cfg, sessions=[])
        print("\n    EVA_LLM:", p.env["EVA_LLM"], " EVA_EFFORT_LLMS:", p.env["EVA_EFFORT_LLMS"])
        self.assertEqual(p.env["EVA_EFFORT_LLMS"], "anthropic/claude/claude-haiku-5-5,anthropic/claude/claude-opus-5-5")
        self.assertEqual(p.env["EVA_LLM_INPUT_COST_PER_MTOK"], "4.0")
        no_effort = agentrun.plan(pdir, sc, gateway_url="http://eva-api:8080", gateway_proxy="p:1",
                                  tools_network="t", providers=parse_providers(prov()), sessions=[])
        self.assertNotIn("EVA_EFFORT_LLMS", no_effort.env)


class FakeOpener:
    def __init__(self, status=200):
        self.status, self.calls = status, []

    def __call__(self, req, timeout=15):
        self.calls.append((req.full_url, req.data, dict(req.header_items())))
        status = self.status

        class R:
            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False
        R.status = status
        return R()


class Alerts(unittest.TestCase):
    TOKEN = "123456789:AAH-very-secret-telegram-token-xyz"

    def setUp(self):
        self.pdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.pdir, True)
        os.makedirs(os.path.join(self.pdir, "findings"))
        for cid, status, sev in (("c1", "validated", "critical"), ("c2", "validated", "medium"),
                                 ("c3", "unconfirmed", "high"), ("c4", "validated", "high")):
            with open(os.path.join(self.pdir, "findings", cid + ".json"), "w") as fh:
                json.dump({"id": cid, "status": status, "severity": sev,
                           "title": "[agents] IDOR in GET /api/invoices/{id}\nSECOND LINE " + "x" * 300}, fh)
        self.env = {"EVA_ALERT_TELEGRAM_TOKEN": self.TOKEN, "EVA_ALERT_TELEGRAM_CHAT": "987654321",
                    "EVA_ALERT_NTFY_URL": "https://ntfy.sh/eva-alerts-long-random-topic-7f3k"}

    def test_only_confirmed_p1_p2_once(self):
        op = FakeOpener()
        n = alerts.Notifier(self.pdir, "acme", self.env, opener=op)
        self.assertEqual(n.pending(), ["c1", "c4"])
        done = dict(n.notify_pending())
        print("\n    results:", done)
        self.assertTrue(done["c1"]["ok"] and done["c4"]["ok"])
        self.assertEqual(len(op.calls), 4)  # two findings x two channels
        self.assertNotIn(self.TOKEN, json.dumps(done))
        text = json.loads(op.calls[0][1])["text"]
        print("    message:\n      " + text.replace("\n", "\n      "))
        self.assertTrue(text.startswith("EVA confirmed a P1 (critical) on acme"))
        self.assertNotIn("[agents]", text)
        self.assertLess(max(len(x) for x in text.splitlines()), 160)
        self.assertEqual(n.pending(), [])
        self.assertEqual(n.notify("c1")["reason"], "already sent")
        self.assertFalse(n.notify("c2")["ok"])          # medium
        self.assertFalse(n.notify("c3")["ok"])          # not validated
        self.assertFalse(n.notify("../c1")["ok"])       # no path tricks

    def test_daily_cap_and_bad_channels(self):
        n = alerts.Notifier(self.pdir, "acme", dict(self.env, EVA_ALERT_MAX_PER_DAY="1"), opener=FakeOpener())
        res = dict(n.notify_pending())
        self.assertTrue(res["c1"]["ok"])
        self.assertIn("cap", res["c4"]["reason"])
        bad = alerts.channels({"EVA_ALERT_DISCORD_WEBHOOK": "https://evil.example/api/webhooks/1/x",
                               "EVA_ALERT_NTFY_URL": "http://ntfy.sh/short"})
        self.assertTrue(all(problem for _, problem in bad))
        failing = alerts.Notifier(self.pdir, "acme", self.env, opener=FakeOpener(status=500))
        r = failing.notify("c4")
        self.assertFalse(r["ok"])
        self.assertEqual(failing.pending(), ["c4"])  # not marked sent, tried again next time

    def test_gateway_route_builds_the_message_itself(self):
        scope = parse_scope(helpers.base_scope(hosts=["127.0.0.1:1"]))
        pdir = helpers.make_program(helpers.base_scope(hosts=["127.0.0.1:1"]))
        shutil.copytree(os.path.join(self.pdir, "findings"), os.path.join(pdir, "findings"), dirs_exist_ok=True)
        gw = Gateway(scope, pdir, alert_env=self.env)
        op = FakeOpener()
        orig = alerts.urllib.request.urlopen
        alerts.Notifier.__init__.__defaults__ = (alerts.time.time, op)
        srv = make_server(gw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            body = json.dumps({"op": "pending", "text": "ignored: callers can't write the message"}).encode()
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/alert", data=body,
                                         method="POST", headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                out = json.loads(r.read())
        finally:
            alerts.Notifier.__init__.__defaults__ = (alerts.time.time, orig)
            srv.shutdown()
            srv.server_close()
            gw.close()
        print("\n    gateway answered:", out)
        self.assertEqual(sorted(out["sent"]), ["c1", "c4"])
        self.assertNotIn("ignored", json.dumps([json.loads(c[1]) if c[1].startswith(b"{") else c[1].decode()
                                                for c in op.calls]))
        with open(os.path.join(pdir, "logs", "gateway.log")) as fh:
            self.assertNotIn(self.TOKEN, fh.read())
        self.assertTrue(os.path.isfile(os.path.join(pdir, ".gateway", "alerts.json")))


class Update(unittest.TestCase):
    def git(self, cwd, *a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cwd, check=True,
                       capture_output=True)

    def test_fast_forward_and_refusals(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        self.git(t, "init", "-q", "--bare", "origin.git")
        work, copy = os.path.join(t, "work"), os.path.join(t, "copy")
        self.git(t, "clone", "-q", "origin.git", "work")
        with open(os.path.join(work, "README.md"), "w") as fh:
            fh.write("v1\n")
        self.git(work, "add", "-A")
        self.git(work, "commit", "-qm", "v1")
        self.git(work, "push", "-q", "origin", "HEAD:master")
        self.git(t, "clone", "-q", "origin.git", "copy")
        os.makedirs(os.path.join(work, "eva"))
        with open(os.path.join(work, "eva", "x.py"), "w") as fh:
            fh.write("x = 1\n")
        self.git(work, "add", "-A")
        self.git(work, "commit", "-qm", "v2 changes eva")
        self.git(work, "push", "-q", "origin", "HEAD:master")
        said, ran = [], []
        real = __import__("eva.updater", fromlist=["_run"])._run

        def run(argv, cwd, timeout=1800):
            if argv[0] == "git":
                return real(argv, cwd, timeout)
            ran.append(argv)
            return 0, "doctor output" if "doctor" in argv else ""

        u = Updater(copy, say=said.append, run=run, python="python3")
        self.assertEqual(u.update(check_only=True), 0)
        self.assertTrue(any("1 new commit" in s for s in said))
        self.assertFalse(os.path.exists(os.path.join(copy, "eva", "x.py")))
        self.assertEqual(u.update(), 0)
        print("\n    " + "\n    ".join(said))
        self.assertTrue(os.path.exists(os.path.join(copy, "eva", "x.py")))
        self.assertIn(["docker", "image", "inspect", "eva:dev"], ran)  # eva/ changed: images checked for rebuild
        self.assertTrue(any("doctor" in a for a in ran))
        with open(os.path.join(copy, "README.md"), "a") as fh:
            fh.write("local edit\n")
        said.clear()
        self.assertEqual(u.update(), 1)
        self.assertTrue(any("changes to EVA's own files" in s for s in said))
        self.assertEqual(Updater(t, say=said.append, run=run).update(), 2)  # not a clone


class FocusAndSkills(unittest.TestCase):
    def test_focus_is_a_note(self):
        self.assertEqual(focus_args(None), [])
        a = focus_args("business_logic")
        self.assertEqual(a[0], "--instruction")
        self.assertIn("eva/business_logic", a[1])
        for name, (_, skill) in FOCUS.items():
            self.assertTrue(os.path.isfile(os.path.join(agentskills.EVA_SKILLS, skill + ".md")), skill)

    def test_new_pages_and_links(self):
        eva = os.path.join(agentskills.EVA_SKILLS, "eva")
        new = ("business_logic", "ssrf_proof", "oauth_ato", "graphql_deep", "cache_poison_deception",
               "upload_xxe", "subdomain_takeover")
        for n in new:
            with open(os.path.join(eva, n + ".md"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertTrue(text.startswith(f"---\nname: {n}\ndescription: "), n)
            self.assertIn("eva/report_quality", text, n)
            self.assertLess(len(text), agentskills.MAX_INLINE, n)
        linked = {r for refs in agentskills.RELATED.values() for r in refs}
        for n in new:
            self.assertIn("eva/" + n, linked, n)
        for c, refs in agentskills.RELATED.items():
            self.assertIn(c, taxonomy.BUG_CLASSES, c)
            for r in refs:
                self.assertTrue(os.path.isfile(os.path.join(agentskills.EVA_SKILLS, r + ".md")), r)
        with open(os.path.join(REPO, "eva", "agent_skills", "eva", "cache_poison_deception.md"), encoding="utf-8") as fh:
            self.assertIn("Always use a cache buster", fh.read())
        with open(os.path.join(REPO, "eva", "agent_skills", "eva", "ssrf_proof.md"), encoding="utf-8") as fh:
            self.assertIn("Never request credential paths", fh.read())

    def test_backup_matches_the_last_commit(self):
        b = os.path.join(REPO, "skills_backup", "2026-12-24", "eva")
        self.assertTrue(os.path.isfile(os.path.join(b, "hunter_playbook.md")))
        self.assertTrue(os.path.isfile(os.path.join(b, "agent_skills", "eva", "waf_bypass_encoding.md")))
        self.assertFalse(os.path.exists(os.path.join(b, "agent_skills", "eva", "business_logic.md")))


class KnowledgeBase(unittest.TestCase):
    def test_sources_pinned_and_licensed(self):
        by = {s.name: s for s in SOURCES}
        for n in ("awesome-waf", "owasp-api-top10"):
            self.assertTrue(by[n].licensed and len(by[n].commit) == 40 and by[n].licence_marker, n)
            self.assertIn(by[n].kind, importer.PARSERS)

    def test_mddoc_import_on_a_small_copy(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        os.makedirs(os.path.join(t, "editions", "2023", "en"))
        with open(os.path.join(t, "editions", "2023", "en", "0xa1-broken-object-level-authorization.md"), "w") as fh:
            fh.write("# API1:2023 Broken Object Level Authorization\n\n## Is the API Vulnerable?\n\n" + "ids " * 40 +
                     "\n\n## Example Attack Scenarios\n\n" + "swap the id " * 20 + "\n")
        with open(os.path.join(t, "editions", "2023", "en", "0x00-header.md"), "w") as fh:
            fh.write("# Header\n\n## Notice\n\n" + "front matter " * 20)
        from eva.kb.store import KB
        kb = KB(os.path.join(t, "i.db"))
        try:
            n = importer.import_mddoc(kb, next(s for s in SOURCES if s.name == "owasp-api-top10"), t)
            kb.commit()
            rows = kb.search("object level", bug_class="idor", limit=5)
        finally:
            kb.close()
        self.assertEqual(n, 2)  # the header file is skipped
        self.assertTrue(rows and all("API1:2023" in r["title"] for r in rows))
        self.assertIn("idor", taxonomy.classes_of("Broken Object Level Authorization"))


class Doctor(unittest.TestCase):
    def test_cli_alerts_without_channels(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        out = io.StringIO()
        with redirect_stdout(out):
            main(["--root", root, "init", "acme"])
            code = main(["--root", root, "alerts", "acme"])
        self.assertEqual(code, 1)
        self.assertIn("EVA_ALERT_NTFY_URL", out.getvalue())


if __name__ == "__main__":
    unittest.main()
