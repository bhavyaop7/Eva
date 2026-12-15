"""Phase 15: the asset checklist. Every in-scope host is tracked until a run reaches it.

No network: certificate-log lookups use a fake fetch.
"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import helpers  # noqa: E402
from eva import assets  # noqa: E402
from eva.core.redact import Redactor  # noqa: E402
from eva.evidence.store import EvidenceStore  # noqa: E402
from eva.scope.model import parse_scope  # noqa: E402

CT = json.dumps([
    {"name_value": "api.acme.test\n*.acme.test"},
    {"name_value": "status.acme.test"},          # out of scope in scope.yaml
    {"name_value": "Shop.Acme.Test."},           # case and trailing dot
    {"name_value": "evil.com"},                  # not under the wildcard
    {"name_value": "bad_name!.acme.test"},       # not a host name
])


def rec(store, url, status=200):
    store.record(session=None, method="GET", url=url, req_headers=[], req_body=None, status=status,
                 resp_headers=[], resp_body=b"ok" if status else None, elapsed_ms=3)


class Assets(unittest.TestCase):
    def setUp(self):
        self.sc = helpers.base_scope(program="acme", allow_private_addresses=False,
                                     hosts=["app.acme.test", "*.acme.test", "admin.acme.test:8443"],
                                     out_of_scope=["status.acme.test"])
        self.pdir = helpers.make_program(self.sc, sessions=False)
        self.scope = parse_scope(self.sc)

    def tearDown(self):
        shutil.rmtree(self.pdir, ignore_errors=True)

    def test_exact_hosts_from_scope_go_on_the_list(self):
        added = assets.sync_scope(self.pdir, self.scope, now=1)
        self.assertEqual(sorted(added), ["admin.acme.test:8443", "app.acme.test"])
        self.assertEqual(assets.sync_scope(self.pdir, self.scope, now=2), [])  # nothing twice
        doc = assets.load(self.pdir)
        self.assertEqual(doc["assets"]["app.acme.test"]["status"], "pending")

    def test_certificate_log_names_are_kept_only_when_scope_allows_them(self):
        seen = []

        def fetch(url):
            seen.append(url)
            return CT

        assets.sync_scope(self.pdir, self.scope, now=1)
        rep = assets.discover(self.pdir, self.scope, fetch=fetch, now=2)
        self.assertEqual(seen, ["https://crt.sh/?q=%25.acme.test&output=json"])
        self.assertEqual(rep["acme.test"]["found"], 4)  # api, acme.test (from *.), status, shop
        hosts = set(assets.load(self.pdir)["assets"])
        self.assertIn("api.acme.test", hosts)
        self.assertIn("shop.acme.test", hosts)
        self.assertNotIn("status.acme.test", hosts)   # out_of_scope wins over the wildcard
        self.assertNotIn("acme.test", hosts)          # *.acme.test is subdomains only
        self.assertNotIn("evil.com", hosts)

    def test_a_broken_lookup_is_reported_not_raised(self):
        def fetch(url):
            raise OSError("crt.sh timed out")

        rep = assets.discover(self.pdir, self.scope, fetch=fetch)
        self.assertIn("timed out", rep["acme.test"]["error"])

    def test_your_own_list_is_filtered_by_scope(self):
        r = assets.add_names(self.pdir, self.scope, ["dev.acme.test\n", "status.acme.test", "x.other.test", "!!"],
                             "list")
        self.assertEqual(r["added"], ["dev.acme.test"])
        self.assertEqual([h for h, _ in r["refused"]], ["status.acme.test", "x.other.test"])
        self.assertEqual(r["invalid"], 1)

    def test_covered_only_from_the_evidence_log(self):
        assets.sync_scope(self.pdir, self.scope, now=1)
        assets.add_names(self.pdir, self.scope, ["api.acme.test", "dead.acme.test"], "ct")
        store = EvidenceStore(os.path.join(self.pdir, "evidence.db"), "acme", Redactor())
        try:
            rec(store, "https://app.acme.test/login")
            rec(store, "https://admin.acme.test:8443/")
            rec(store, "https://dead.acme.test/", status=None)  # no answer: DNS/TLS/connection
        finally:
            store.close()
        c = assets.refresh(self.pdir, now=5)
        self.assertEqual(c, {"covered": 2, "pending": 1, "unreachable": 1})
        doc = assets.load(self.pdir)["assets"]
        self.assertEqual(doc["admin.acme.test:8443"]["status"], "covered")
        self.assertEqual(doc["api.acme.test"]["reason"], "not reached yet: carried to the next run")
        self.assertIn("no answer", doc["dead.acme.test"]["reason"])

    def test_next_run_takes_uncovered_hosts_first_and_carries_the_rest(self):
        assets.sync_scope(self.pdir, self.scope, now=1)
        assets.add_names(self.pdir, self.scope, ["a.acme.test", "b.acme.test", "c.acme.test"], "ct")
        store = EvidenceStore(os.path.join(self.pdir, "evidence.db"), "acme", Redactor())
        try:
            rec(store, "https://app.acme.test/")
        finally:
            store.close()
        assets.refresh(self.pdir)
        first = assets.next_targets(self.pdir, limit=3)
        self.assertNotIn("https://app.acme.test/", first)          # covered goes last
        self.assertEqual(first[0], "https://admin.acme.test:8443/")  # from scope.yaml before CT names
        everything = assets.next_targets(self.pdir, limit=50)
        self.assertEqual(everything[-1], "https://app.acme.test/")
        self.assertEqual(len(everything), 5)

    def test_out_of_scope_after_a_scope_change_is_never_a_target(self):
        assets.add_names(self.pdir, self.scope, ["beta.acme.test"], "ct")
        self.sc["out_of_scope"] = ["status.acme.test", "beta.acme.test"]
        assets.sync_scope(self.pdir, parse_scope(self.sc))
        self.assertEqual(assets.load(self.pdir)["assets"]["beta.acme.test"]["status"], "out_of_scope")
        self.assertNotIn("https://beta.acme.test/", assets.next_targets(self.pdir))

    def test_brief_section_lists_this_runs_hosts(self):
        assets.sync_scope(self.pdir, self.scope)
        assets.add_names(self.pdir, self.scope, ["api.acme.test"], "ct")
        text = assets.section(self.pdir, assets.next_targets(self.pdir, limit=2))
        self.assertIn("## Asset checklist", text)
        self.assertEqual(text.count("- [ ] "), 2)
        self.assertIn("1 more in-scope hosts wait for later runs", text)

    def test_eva_assets_command(self):
        from eva import cli

        root = tempfile.mkdtemp(prefix="eva-root-")
        lst = os.path.join(self.pdir, "subs.txt")
        with open(lst, "w", encoding="utf-8") as fh:
            fh.write("# mine\nqa.acme.test\nnot.ours.test\n")
        out = io.StringIO()
        prog = os.path.basename(self.pdir)
        os.makedirs(os.path.join(root, "programs"), exist_ok=True)
        link = os.path.join(root, "programs", prog)
        if not os.path.exists(link):
            os.symlink(self.pdir, link)
        try:
            with redirect_stdout(out):
                rc = cli.main(["--root", root, "assets", prog, "--add-file", lst])
        finally:
            os.unlink(link)
        self.assertEqual(rc, 0, out.getvalue())
        text = out.getvalue()
        self.assertIn("1 new, 0 already listed, 1 out of scope", text)
        self.assertIn("qa.acme.test", text)
        self.assertIn("pending", text)


class AssetsInTheAgentPlan(unittest.TestCase):
    """The agents engine takes its targets from the checklist and writes it into the brief."""

    def test_plan_uses_the_checklist(self):
        from eva import agentrun

        sc = helpers.base_scope(program="acme", allow_private_addresses=False,
                                hosts=["app.acme.test", "*.acme.test"])
        pdir = helpers.make_program(sc, sessions=False)
        try:
            scope = parse_scope(sc)
            assets.add_names(pdir, scope, ["api.acme.test"], "ct")
            p = agentrun.plan(pdir, scope, gateway_url="http://gw:8080", gateway_proxy="gw:8081",
                              tools_network="eva-tools")
            argv = " ".join(p.targets)
            self.assertIn("https://app.acme.test/", argv)
            self.assertIn("https://api.acme.test/", argv)
            with open(os.path.join(pdir, "agents", "eva-brief.md"), encoding="utf-8") as fh:
                brief = fh.read()
            self.assertIn("- [ ] api.acme.test (pending)", brief)
        finally:
            shutil.rmtree(pdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
