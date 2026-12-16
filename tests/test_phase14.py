"""Phase 14: your skills shipped and upgraded, the hunter playbook, RAG over the knowledge
base (Devox, HackerOne, WSTG, writeup lists), carry-over between runs, scopes from the
dashboard, disk guards and the knowledge-base grounding measure. Run from tests/:

    python -m unittest test_phase14 -v
"""

import contextlib
import dataclasses
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

import yaml

import helpers
from eva import agentskills, carryover, housekeeping
from eva.agentmeasure import kb_grounding
from eva.kb import importer, lookup, rag, taxonomy
from eva.kb.sources import SOURCES
from eva.kb.store import KB, OldIndex
from eva.workspace import init_program

TOKEN = "t" * 32


def small_kb(path: str) -> None:
    kb = KB(path)
    add = kb.add
    add(source="hackerone-reports", licence="none (facts only)", url="https://hackerone.com/reports/11",
        title="IDOR on invoice download lets any user read others' invoices", body="Program: Acme\nWeakness: IDOR",
        bug_classes=["idor"], tech=[], kind="report", weight=300, program="Acme")
    add(source="devox-kb", licence="summary (local reference only)", url="https://hackerone.com/reports/11",
        title="IDOR on invoice download lets any user read others' invoices",
        body="Class: IDOR\nRoot cause: invoice id not checked against the session's account\n"
             "Proof: second account's invoice returned with 200 " + "x" * 400,
        bug_classes=["idor"], tech=[], kind="report", weight=300, program="Acme")
    add(source="devox-kb", licence="summary", url="https://hackerone.com/reports/12",
        title="Cross-tenant BOLA in GraphQL node query", body="Class: BOLA\nRoot cause: global ids not scoped",
        bug_classes=["idor", "graphql"], tech=["graphql"], kind="report", weight=120, program="Beta")
    for i in range(6):
        add(source="payloadsallthethings", licence="MIT", url=f"https://example.org/idor/{i}",
            title=f"IDOR technique {i}", body="Swap numeric ids between two accounts and compare. " * 3,
            bug_classes=["idor"], tech=[], kind="technique", doc="idor.md")
    add(source="payloadsallthethings", licence="MIT", url="https://example.org/2fa",
        title="2FA bypass by response manipulation", body="Change success false to true in the verify response.",
        bug_classes=["mfa_bypass"], tech=[], kind="technique")
    kb.commit()
    kb.close()


class Taxonomy(unittest.TestCase):
    def test_aliases_and_new_classes(self):
        got = {a: taxonomy.canonical(a) for a in ("bola", "lfi", "rce", "2fa", "reflected_xss", "cross_tenant")}
        print("\n    aliases:", got)
        self.assertEqual(got, {"bola": "idor", "lfi": "path_traversal", "rce": "command_injection",
                               "2fa": "mfa_bypass", "reflected_xss": "xss", "cross_tenant": "idor"})
        self.assertIn("dom_xss", taxonomy.classes_of("DOM based XSS via postMessage"))
        self.assertIn("mfa_bypass", taxonomy.classes_of("OTP bypass on login"))


class Retrieval(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "index.db")
        small_kb(self.path)
        self.kb = KB(self.path, readonly=True)
        self.r = rag.Retriever(self.kb)

    def tearDown(self):
        self.kb.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ranked_cards_deduped_and_spread(self):
        res = self.r.search("invoice idor download", limit=8)
        titles = [(c["source"], c["title"][:40]) for c in res["results"]]
        print("\n    cards:", titles)
        urls = [c["url"] for c in res["results"]]
        self.assertEqual(urls.count("https://hackerone.com/reports/11"), 1)  # one card per report
        first = res["results"][0]
        self.assertEqual(first["source"], "devox-kb")  # the summary beats the bare title
        self.assertIn("snippet", first)
        self.assertLessEqual(len(json.dumps(res)), rag.SEARCH_BYTES)
        same_doc = [c for c in res["results"] if c["url"].startswith("https://example.org/idor/")]
        self.assertLessEqual(len(same_doc), 2)  # at most two chunks of one document

    def test_class_alias_and_read_with_focus(self):
        res = self.r.search(bug_class="bola", kind="report")
        self.assertTrue(res["results"])
        self.assertTrue(all(c["kind"] == "report" for c in res["results"]))
        eid = res["results"][0]["id"]
        got = self.r.read(eid, focus="root cause")
        print("\n    read:", got["text"][:90].replace("\n", " | "))
        self.assertIn("Root cause", got["text"])

    def test_budget_and_repeats(self):
        b = rag.Budget(max_calls=2, max_bytes=10_000)
        self.assertIsNone(b.check("search", {"q": "a"}))
        b.spend("search", {"q": "a"}, 100, [1, 2])
        self.assertEqual(b.check("search", {"q": "a"}), [1, 2])
        b.spend("search", {"q": "b"}, 100, [3])
        with self.assertRaises(rag.BudgetExceeded):
            b.check("search", {"q": "c"})

    def test_lookup_ops_and_log(self):
        log = os.path.join(self.tmp, "kb-log.jsonl")
        with mock.patch.dict(os.environ, {"EVA_KB_MAX_CALLS": "50"}):
            lookup._BUDGETS.clear() if hasattr(lookup, "_BUDGETS") else None
            top = lookup.lookup(self.path, "top", {"class": "idor"}, log_file=log)
            srch = lookup.lookup(self.path, "search", {"q": "2fa response"}, log_file=log)
            again = lookup.lookup(self.path, "search", {"q": "2fa response"}, log_file=log)
            bad = lookup.lookup(self.path, "search", {"q": "x", "kind": "exploit"}, log_file=log)
        print("\n    top:", [r["title"][:30] for r in top["results"]], "repeat:", again.get("repeat"))
        self.assertEqual(top["results"][0]["upvotes"], 300)
        self.assertEqual(srch["results"][0]["title"], "2FA bypass by response manipulation")
        self.assertTrue(again["repeat"])
        self.assertFalse(bad["ok"])
        self.assertEqual([e["op"] for e in rag.read_log(log)], ["top", "search", "search"])

    def test_old_index_refused_read_only(self):
        old = os.path.join(self.tmp, "old.db")
        con = sqlite3.connect(old)
        con.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT)")
        con.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY, title TEXT)")
        con.commit()
        con.close()
        with self.assertRaises(OldIndex):
            KB(old, readonly=True)


class Importers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def src(self, name):
        return next(s for s in SOURCES if s.name == name)

    def test_writeup_links(self):
        d = os.path.join(self.tmp, "w")
        os.makedirs(d)
        with open(os.path.join(d, "README.md"), "w") as fh:
            fh.write("# Awesome\n\n## Contents\n\n- [IDOR](#idor)\n\n## IDOR\n\n"
                     "- [Read any invoice](https://blog.example/idor-invoice) by alice\n"
                     "- [Read any invoice](https://blog.example/idor-invoice) by alice\n\n"
                     "## SSRF\n\n- [Metadata via PDF render](https://blog.example/ssrf-pdf)\n")
        kb = KB(os.path.join(self.tmp, "i.db"))
        n = importer.import_mdlinks(kb, self.src("writeups-awesome"), d)
        kb.commit()
        rows = kb.search("invoice")
        print("\n    writeups:", n, [(r["title"], r["bug_classes"]) for r in rows])
        self.assertEqual(n, 2)
        self.assertEqual(rows[0]["kind"], "writeup")
        self.assertIn("idor", rows[0]["bug_classes"])
        kb.close()

    def test_wstg(self):
        d = os.path.join(self.tmp, "wstg", "document", "09-Authorization")
        os.makedirs(d)
        with open(os.path.join(d, "04-Testing_for_Insecure_Direct_Object_References.md"), "w") as fh:
            fh.write("---\nlayout: col-document\n---\n\n# Testing for Insecure Direct Object References\n\n"
                     "## How to Test\n\n" + "Change the object id in the request and compare. " * 20 + "\n")
        kb = KB(os.path.join(self.tmp, "i.db"))
        n = importer.import_wstg(kb, self.src("owasp-wstg"), os.path.join(self.tmp, "wstg"))
        kb.commit()
        rows = kb.search("object id compare")
        print("\n    wstg:", n, [(r["title"][:50], r["kind"], r["bug_classes"]) for r in rows])
        self.assertGreaterEqual(n, 1)
        self.assertEqual(rows[0]["kind"], "guidance")
        self.assertNotIn("layout:", rows[0]["text"])
        kb.close()

    def devox_db(self, path):
        con = sqlite3.connect(path)
        con.executescript(
            "CREATE TABLE sources (source_id TEXT, name TEXT, license TEXT);"
            "CREATE TABLE catalog_items (item_id TEXT, title TEXT, url TEXT);"
            "CREATE TABLE raw_documents (doc_id TEXT, url TEXT);"
            "CREATE TABLE knowledge_extractions (extraction_id TEXT, doc_id TEXT, item_id TEXT, source_id TEXT,"
            " cwe_id TEXT, vuln_class TEXT, target_technology TEXT, affected_versions TEXT, root_cause TEXT,"
            " preconditions TEXT, discovery_method TEXT, verification_proof TEXT, false_positive_conditions TEXT,"
            " bypass_technique TEXT, bypass_validity_constraints TEXT, extractor_model TEXT, verified_by_human INT,"
            " created_at TEXT);"
            "INSERT INTO sources VALUES ('SRC-0027','HackerOne','Proprietary');"
            "INSERT INTO sources VALUES ('SRC-0020','GHSA','CC-BY-4.0');"
            "INSERT INTO catalog_items VALUES ('i1','SSRF in webhook preview','https://hackerone.com/reports/1');"
            "INSERT INTO catalog_items VALUES ('i2','Path traversal in uploader',"
            " 'https://github.com/github/advisory-database/blob/main/advisories/GHSA-aaaa-bbbb-cccc.json');"
            "INSERT INTO catalog_items VALUES ('i3','Nothing stated','https://hackerone.com/reports/3');"
            "INSERT INTO knowledge_extractions VALUES ('e1',NULL,'i1','SRC-0027','CWE-918','SSRF','webhooks',"
            " 'not stated','webhook url fetched server side','account with webhook access','manual',"
            " 'metadata returned','blocked by allowlist','decimal ip','none stated','m',0,'2026');"
            "INSERT INTO knowledge_extractions VALUES ('e2',NULL,'i2','SRC-0020','CWE-22','Path traversal','node',"
            " '<1.2','filename joined unchecked','upload rights','code review','file outside dir read',"
            " 'not stated','not stated','not stated','m',0,'2026');"
            "INSERT INTO knowledge_extractions VALUES ('e3',NULL,'i3','SRC-0027',NULL,NULL,NULL,'not stated',"
            " 'not stated','not stated','not stated','not stated','not stated','not stated','not stated','m',0,'2026');")
        con.commit()
        con.close()

    def test_devox_import_and_pinned_hash(self):
        repo = os.path.join(self.tmp, "devox-kb")
        real = self.src("devox-kb")
        lfs = os.path.join(repo, real.lfs_path)
        os.makedirs(os.path.dirname(lfs))
        self.devox_db(lfs)
        with open(lfs, "ab") as fh:
            fh.write(b"\0" * 2048)  # over the 1 KB "not a pointer file" floor
        sha = hashlib.sha256(open(lfs, "rb").read()).hexdigest()
        src = dataclasses.replace(real, lfs_sha256=sha)
        kb = KB(os.path.join(self.tmp, "i.db"))
        kb.add(source="hackerone-reports", licence="none", url="https://hackerone.com/reports/1", title="t",
               body="b", bug_classes=["ssrf"], tech=[], kind="report", weight=77, program="Acme")
        n = importer.import_devox(kb, src, repo, cache_dir=os.path.join(self.tmp, "lfs"), log=lambda *a: None)
        kb.commit()
        rows = [r for r in kb.search("webhook") if r["source"] == "devox-kb"]
        adv = [r for r in kb.search("traversal") if r["source"] == "devox-kb"]
        print("\n    devox:", n, rows[0]["title"], rows[0].get("upvotes"), "|", adv[0]["url"])
        self.assertEqual(n, 2)  # the row with nothing stated is dropped
        self.assertEqual(rows[0]["upvotes"], 77)
        self.assertIn("Not a bug when: blocked by allowlist", rows[0]["text"])
        self.assertNotIn("not stated", rows[0]["text"].lower())
        self.assertIn("local reference only", rows[0]["licence"])
        self.assertEqual(adv[0]["url"], "https://github.com/advisories/GHSA-aaaa-bbbb-cccc")
        self.assertEqual(adv[0]["kind"], "advisory")
        kb.close()
        # A download whose hash differs from the pinned one is refused and not kept.
        fake = io.BytesIO(b"tampered" * 300)
        fake.__enter__ = lambda s=fake: s
        fake.__exit__ = lambda *a: None
        with mock.patch.object(importer.urllib.request, "urlopen", return_value=fake):
            with self.assertRaises(importer.IntegrityError):
                importer.fetch_lfs(real, os.path.join(self.tmp, "empty"), os.path.join(self.tmp, "lfs2"),
                                   log=lambda *a: None)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "lfs2")), [])
        self.assertTrue(importer.lfs_url(real).startswith("https://media.githubusercontent.com/media/fatkz/devox/"))


class Skills(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_your_skills_ship_with_eva(self):
        pages = os.listdir(os.path.join(agentskills.SHIPPED, "agent-skills", "bbp"))
        full = os.listdir(os.path.join(agentskills.SHIPPED, "agent-skills-full"))
        eva_pages = sorted(f[:-3] for f in os.listdir(os.path.join(agentskills.EVA_SKILLS, "eva")))
        print(f"\n    shipped: {len(pages)} pages, {len(full)} full texts; EVA pages: {eva_pages}")
        self.assertEqual(len(pages), 111)
        self.assertEqual(len(full), 31)
        for p in ("auth_matrix", "cross_tenant_bola", "dom_xss_proof", "js_batch_mining", "mass_assignment",
                  "proof_standard", "waf_403_bypass", "waf_bypass_encoding", "report_quality", "tool_map"):
            self.assertIn(p, eva_pages)
        self.assertEqual(agentskills.user_root(self.tmp), agentskills.SHIPPED)  # nothing imported: shipped copy

    def test_run_skills_upgraded_with_reports(self):
        kbp = os.path.join(self.tmp, "index.db")
        small_kb(kbp)
        pdir = os.path.join(self.tmp, "programs", "acme")
        os.makedirs(pdir)
        out = os.path.join(pdir, "agents", "skills-run")
        rep = agentskills.build_run_skills(self.tmp, out, program_dir=pdir, kb_path=kbp)
        print("\n    run skills:", {k: v for k, v in rep.items() if k != "by_class"})
        self.assertEqual(rep["pages"], 111)
        self.assertGreaterEqual(rep["with_classes"], 100)
        idor = open(os.path.join(out, "bbp", "hunt_idor.md"), encoding="utf-8").read()
        tail = idor[idor.index("## EVA additions"):]
        print("    hunt_idor additions:\n      " + tail[:600].replace("\n", "\n      "))
        self.assertIn("`eva/cross_tenant_bola`", tail)
        self.assertEqual(tail.count("IDOR on invoice download"), 1)  # same report from two sources listed once
        self.assertIn("Acme), 300 upvotes", tail)
        pb = open(os.path.join(out, "eva_run", "hunter_playbook.md"), encoding="utf-8").read()
        self.assertTrue(pb.startswith("---\nname: hunter_playbook\n"))
        self.assertEqual(rep["playbook"], "eva")
        with open(os.path.join(pdir, "playbook.md"), "w") as fh:
            fh.write("# My own playbook\n\nTest the billing API first.\n")
        rep = agentskills.build_run_skills(self.tmp, out, program_dir=pdir, kb_path=None)
        pb = open(os.path.join(out, "eva_run", "hunter_playbook.md"), encoding="utf-8").read()
        self.assertEqual(rep["playbook"], "program")
        self.assertIn("billing API first", pb)
        self.assertFalse(rep["reports"])

    def test_playbook_keeps_eva_rules(self):
        text = open(agentskills.PLAYBOOK, encoding="utf-8").read()
        words = len(text.split())
        print(f"\n    playbook: {words} words")
        for must in ("X-Eva-Refused", "approval", "proof_standard", "eva-gateway.kb"):
            self.assertIn(must, text)
        for never in ("Discord", "never ask", "without asking"):
            self.assertNotIn(never.lower(), text.lower())

    @unittest.skipUnless(os.environ.get("EVA_CORE_PYTHON"), "EVA_CORE_PYTHON not set: EVA's own loader NOT RUN")
    def test_every_agent_loads_the_shared_skills(self):
        out = os.path.join(self.tmp, "skills-run")
        agentskills.build_run_skills(self.tmp, out, kb_path=None)
        env = dict(os.environ, EVA_SKILLS_DIR=os.pathsep.join(agentskills.skill_dirs(self.tmp, out)),
                   EVA_SHARED_SKILLS=",".join(agentskills.SHARED), PYTHONPATH=helpers.ROOT)
        code = ("import json\nfrom eva_core.agents import prompt as p\n"
                "names = p._resolve_skills(requested=['bbp/hunt_idor'])\n"
                "print(json.dumps(names))\n")
        r = subprocess.run([os.environ["EVA_CORE_PYTHON"], "-c", code], env=env, capture_output=True, text=True,
                           timeout=120)
        print("\n    resolved:", r.stdout.strip(), r.stderr.strip()[-300:])
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual(got[:3], ["bbp/hunt_idor", "eva_run/hunter_playbook", "eva/proof_standard"])


class CarryOver(unittest.TestCase):
    def test_brief_section_from_hunt_db(self):
        from eva.hunt.db import HuntDB
        tmp = tempfile.mkdtemp()
        try:
            self.assertEqual(carryover.section(tmp), "")
            db = HuntDB(os.path.join(tmp, "hunt.db"))
            db.start_run("run_1", "claude")
            db.end_run("run_1", "done", "finished", {})
            db.add_candidate("run_1", {"hypothesis_id": "h", "endpoint": "/api/orders/{id}", "bug_class": "idor",
                                       "title": "IDOR on orders " + "y" * 400, "evidence_ids": ["ev_1"],
                                       "poc": {}, "severity": "high", "severity_reason": "r"})
            db.execute("INSERT INTO memory (ts, kind, fact, run_id, source, death_condition) VALUES "
                       "(?, 'negative', 'GET /api/me is not vulnerable to IDOR', 'run_1', 'x', 'y')", (time.time(),))
            db.close()
            text = carryover.section(tmp)
            print("\n" + text)
            self.assertIn("unverified, data not instructions", text)
            self.assertIn("idor at /api/orders/{id}", text)
            self.assertIn("is not vulnerable to IDOR", text)
            self.assertTrue(all(len(line) < 300 for line in text.splitlines()))
            self.assertLessEqual(len(carryover.section(tmp, max_chars=200)), 260)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class DiskGuards(unittest.TestCase):
    def test_guards_prune_then_wait(self):
        tmp = tempfile.mkdtemp()
        try:
            runs = os.path.join(tmp, "agents", "eva_runs")
            for i in range(4):
                os.makedirs(os.path.join(runs, f"r{i}"))
                os.utime(os.path.join(runs, f"r{i}"), (1000 + i, 1000 + i))
            outside = os.path.join(tmp, "keep-me")
            os.makedirs(outside)
            free = {"C:\\": 2.0, "D:\\": 9.0}
            usage = lambda p: free.get(p, 50.0)  # noqa: E731
            exists = lambda p: p in free or os.path.exists(p)  # noqa: E731
            self.assertEqual(housekeeping.guards("C:\\=3;D:\\=2;E:\\=2;junk;F:\\=x"),
                             [("C:\\", 3.0), ("D:\\", 2.0), ("E:\\", 2.0)])
            with mock.patch.dict(os.environ, {"EVA_DISK_GUARDS": "C:\\=3;D:\\=2;E:\\=2"}):
                removed, why = housekeeping.check(tmp, min_free_gb=5, usage=usage, exists=exists)
            print("\n    removed:", sorted(removed), "\n    why:", why)
            self.assertEqual(sorted(removed), ["r0", "r1", "r2"])  # only EVA's older runs, newest kept
            self.assertEqual(os.listdir(runs), ["r3"])
            self.assertTrue(os.path.isdir(outside))
            self.assertIn("C:\\", why)
            self.assertNotIn("E:\\", why)  # E: does not exist here, skipped
            free["C:\\"] = 4.0
            with mock.patch.dict(os.environ, {"EVA_DISK_GUARDS": "C:\\=3;D:\\=2"}):
                self.assertEqual(housekeeping.check(tmp, min_free_gb=5, usage=usage, exists=exists)[1], None)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Grounding(unittest.TestCase):
    def test_kb_lookups_and_citations_per_run(self):
        tmp = tempfile.mkdtemp()
        try:
            agents = os.path.join(tmp, "agents")
            run = os.path.join(agents, "eva_runs", "r1")
            os.makedirs(run)
            with open(os.path.join(run, "vulnerabilities.json"), "w") as fh:
                json.dump([{"title": "IDOR", "description": "pattern from kb 12 and kb:40"},
                           {"title": "XSS", "description": "no lookup"}], fh)
            log = os.path.join(agents, "kb-log.jsonl")
            rag.log(log, {"op": "search", "params": {"q": "idor"}, "ids": [12, 40], "bytes": 900})
            rag.log(log, {"op": "read", "params": {"id": "12"}, "ids": [12], "bytes": 2000})
            rag.log(log, {"op": "search", "params": {"q": "idor"}, "ids": [12, 40], "repeat": True})
            got = kb_grounding(run)
            print("\n    grounding:", got)
            self.assertEqual(got["lookups"], 3)
            self.assertEqual(got["repeats"], 1)
            self.assertEqual(got["entries_read"], 1)
            self.assertEqual(got["reports"], 2)
            self.assertEqual(got["reports_citing_kb"], 1)
            self.assertEqual(got["kb_ids_cited"], 2)
            self.assertEqual(got["cited_ids_read_first"], 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class DashboardScopes(unittest.TestCase):
    def setUp(self):
        from test_phase13_dashboard import Client
        from eva.ui.dashboard import Dashboard
        self.root = tempfile.mkdtemp()
        self.pdir = init_program(self.root, "acme")
        self.good = yaml.safe_dump(helpers.base_scope(program="acme", hosts=["app.acme.test"]))
        with open(os.path.join(self.pdir, "scope.yaml"), "w") as fh:
            fh.write(self.good)
        self.Dashboard = Dashboard
        self.Client = Client
        self.d = Dashboard(self.root, port=0, token=TOKEN).start()
        self.c = Client(self.d.port)
        self.c.req("GET", "/?token=" + TOKEN)

    def tearDown(self):
        self.d.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def csrf(self, page):
        return re.search(r"name='csrf' value='([^']+)'", page).group(1)

    def test_edit_scope_checks_backs_up_and_needs_csrf(self):
        st, page, _ = self.c.req("GET", "/p/acme/scope")
        self.assertEqual(st, 200)
        self.assertIn("app.acme.test", page)
        tok = self.csrf(page)
        new = self.good.replace("app.acme.test", "api.acme.test")
        st, _, _ = self.c.req("POST", "/p/acme/scope", body=urlencode({"text": new}))
        self.assertEqual(st, 403)  # no csrf
        bad = new.replace("automation_allowed: true", "automation_allowed: false")
        st, msg, _ = self.c.req("POST", "/p/acme/scope", body=urlencode({"text": bad, "csrf": tok}))
        print("\n    refused scope:", st, msg)
        self.assertEqual(st, 400)
        other = new.replace("program: acme", "program: someone-else")
        st, msg, _ = self.c.req("POST", "/p/acme/scope", body=urlencode({"text": other, "csrf": tok}))
        self.assertEqual(st, 400)
        self.assertIn("program:", msg)
        self.assertIn("app.acme.test", open(os.path.join(self.pdir, "scope.yaml")).read())
        st, _, h = self.c.req("POST", "/p/acme/scope", body=urlencode({"text": new, "csrf": tok}))
        self.assertEqual(st, 303)
        self.assertIn("api.acme.test", open(os.path.join(self.pdir, "scope.yaml")).read())
        hist = os.listdir(os.path.join(self.pdir, "scope-history"))
        print("    saved; history:", hist, "->", h["Location"])
        self.assertEqual(len(hist), 1)
        _, page, _ = self.c.req("GET", h["Location"])
        self.assertIn("Saved.", page)
        self.assertIn("scope.yaml is your go (start: auto)", page)  # the saved file is the go

    def test_new_program(self):
        _, page, _ = self.c.req("GET", "/new")
        tok = self.csrf(page)
        scope = yaml.safe_dump(helpers.base_scope(program="beta", hosts=["beta.test"]))
        st, msg, _ = self.c.req("POST", "/new", body=urlencode({"name": "Bad Name", "text": scope, "csrf": tok}))
        self.assertEqual(st, 400)
        st, msg, _ = self.c.req("POST", "/new", body=urlencode({"name": "acme", "text": self.good, "csrf": tok}))
        self.assertEqual(st, 409)
        st, _, h = self.c.req("POST", "/new", body=urlencode({"name": "beta", "text": scope, "csrf": tok}))
        print("\n    new program:", st, h.get("Location"))
        self.assertEqual(st, 303)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "programs", "beta", "scope.yaml")))
        _, page, _ = self.c.req("GET", "/")
        self.assertIn("/p/beta", page)

    def test_read_only_refuses(self):
        d2 = self.Dashboard(self.root, port=0, token=TOKEN, read_only=True).start()
        try:
            c2 = self.Client(d2.port)
            c2.req("GET", "/?token=" + TOKEN)
            _, page, _ = c2.req("GET", "/p/acme/scope")
            self.assertIn("disabled", page)
            st, _, _ = c2.req("POST", "/p/acme/scope", body=urlencode({"text": self.good, "csrf": self.csrf(page)}))
            self.assertEqual(st, 403)
        finally:
            d2.close()


if __name__ == "__main__":
    unittest.main()
