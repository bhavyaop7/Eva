"""Phase 11: your skill zip and EVA's proof standard as EVA skills.

- `eva skills <zip>` picks the security skills (top level first, synced copies only
  for skills the top level lacks; trash, staging and non-security skills left out), writes
  them in EVA's layout with frontmatter, adds the gate note, cuts long pages and keeps
  their full text for the sandbox.
- `eva run` points EVA at them (EVA_SKILLS_DIR) and places the full texts in the
  sandbox (--workspace-file).
- With EVA_CORE_PYTHON set to EVA's interpreter, EVA itself lists the pages as the
  operator's, accepts them as agent skills and loads them.
"""

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

import helpers
from eva import agentrun, agentskills
from eva.cli import main
from eva.providers.config import parse_providers
from eva.scope.model import parse_scope

LONG = "## Payloads\n" + ("- a long line of payload notes for the cut test\n" * 900)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def make_zip(path):
    files = {
        "skills/hunt-idor/SKILL.md": "---\nname: hunt-idor\ndescription: >\n  IDOR hunting from\n  public reports.\n---\n# IDOR\nSwap ids.\n",
        "skills/apex-hunter/SKILL.md": "# APEX hunter v2\n\nNo frontmatter here.\n",
        "skills/sqli-hunter-agent/SKILL.md": "---\nname: sqli\ndescription: SQLi\n---\n" + LONG,
        "skills/gsap-core/SKILL.md": "---\nname: gsap\ndescription: animation\n---\nx\n",
        "skills/lens/SKILL.md": "---\nname: lens\ndescription: identity\n---\nx\n",
        "skills/.trash/123/hunt-idor/SKILL.md": "---\nname: old\ndescription: old\n---\nOLD\n",
        "skills/synced/org1/hunt-idor/SKILL.md": "---\nname: x\ndescription: synced copy\n---\nSYNCED\n",
        "skills/synced/org1/webapp-pentest/SKILL.md": "---\nname: webapp-pentest\ndescription: web pentest\n---\nweb\n",
        "skills/synced/org1/.staging/9/xss/SKILL.md": "---\nname: s\ndescription: s\n---\nstaging\n",
        "skills/synced/org1/docx/SKILL.md": "---\nname: docx\ndescription: word\n---\nx\n",
        "skills/hunt-idor/scripts/run.py": "print('never run')\n",
    }
    with zipfile.ZipFile(path, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)


class EvaSkills(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="eva-skills-")
        self.zip = os.path.join(self.root, "skills.zip")
        make_zip(self.zip)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cli(self, *argv):
        out = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(out):
            code = main(["--root", self.root, *argv])
        return code, out.getvalue()

    def test_import(self):
        code, out = self.run_cli("skills", self.zip)
        print("\n" + out)
        self.assertEqual(code, 0)
        pages = os.path.join(self.root, "kb", "agent-skills", "bbp")
        self.assertEqual(sorted(os.listdir(pages)),
                         ["apex_hunter.md", "hunt_idor.md", "sqli_hunter_agent.md", "webapp_pentest.md"])
        idor = read(os.path.join(pages, "hunt_idor.md"))
        print("    hunt_idor.md:\n" + "\n".join("      " + ln for ln in idor.splitlines()))
        self.assertTrue(idor.startswith("---\nname: hunt_idor\ndescription: IDOR hunting from public reports.\n---\n"))
        self.assertIn("follow the brief", idor)
        self.assertIn("Swap ids.", idor)
        self.assertNotIn("SYNCED", idor)
        self.assertNotIn("OLD", idor)
        apex = read(os.path.join(pages, "apex_hunter.md"))
        self.assertIn("description: APEX hunter v2\n", apex)
        sqli = read(os.path.join(pages, "sqli_hunter_agent.md"))
        self.assertLess(len(sqli), agentskills.MAX_INLINE + 1000)
        self.assertIn("/workspace/eva-skills/sqli_hunter_agent.md", sqli)
        full = os.path.join(self.root, "kb", "agent-skills-full")
        self.assertEqual(os.listdir(full), ["sqli_hunter_agent.md"])
        self.assertGreater(os.path.getsize(os.path.join(full, "sqli_hunter_agent.md")), len(LONG))
        # nothing but .md pages is written
        written = [f for _, _, fs in os.walk(os.path.join(self.root, "kb")) for f in fs]
        self.assertTrue(all(f.endswith(".md") for f in written), written)
        # re-import replaces, never piles up
        self.run_cli("skills", self.zip)
        self.assertEqual(len(os.listdir(pages)), 4)

    def test_bad_zip_refused(self):
        bad = os.path.join(self.root, "bad.zip")
        with open(bad, "w") as fh:
            fh.write("not a zip")
        code, out = self.run_cli("skills", bad)
        print("\n    " + out.strip())
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("refused:"))

    def test_plan_points_eva_at_skills(self):
        self.run_cli("skills", self.zip)
        pdir = os.path.join(self.root, "programs", "acme")
        os.makedirs(pdir)
        sc = parse_scope(helpers.base_scope(hosts=["app.example.com"]))
        prov = parse_providers({
            "providers": {"claude": {"kind": "anthropic", "base_url": "https://api.anthropic.com",
                                     "key_env": "ANTHROPIC_API_KEY", "price_in_per_mtok": 4,
                                     "price_out_per_mtok": 20, "daily_cap_usd": 5}},
            "roles": {"hunter": [{"provider": "claude", "model": "claude-opus-5-5"}],
                      "triager": [{"provider": "claude", "model": "claude-opus-5-5"}]},
            "triager_differs_from_hunter": False})
        p = agentrun.plan(pdir, sc, gateway_url="http://eva-api:8080", gateway_proxy="eva-proxy:8081",
                          tools_network="eva_tools", providers=prov, sessions=[])
        dirs = p.env["EVA_SKILLS_DIR"].split(os.pathsep)
        print("\n    EVA_SKILLS_DIR:", dirs)
        wf = [p.argv[i + 1] for i, a in enumerate(p.argv) if a == "--workspace-file"]
        print("    workspace files:", wf)
        run_dir = os.path.join(pdir, "agents", "skills-run")
        self.assertEqual(dirs, [agentskills.EVA_SKILLS, run_dir])
        self.assertEqual(p.env["EVA_SHARED_SKILLS"], "eva_run/hunter_playbook,eva/proof_standard")
        self.assertEqual(sorted(os.listdir(os.path.join(run_dir, "bbp"))),
                         ["apex_hunter.md", "hunt_idor.md", "sqli_hunter_agent.md", "webapp_pentest.md"])
        idor = read(os.path.join(run_dir, "bbp", "hunt_idor.md"))
        print("    upgraded hunt_idor ends:", idor[-260:].replace("\n", " | "))
        self.assertIn("## EVA additions", idor)
        self.assertIn("`eva/cross_tenant_bola`", idor)
        self.assertTrue(os.path.isfile(os.path.join(run_dir, "eva_run", "hunter_playbook.md")))
        kb = os.path.join(self.root, "kb")
        self.assertEqual(wf, [os.path.join(kb, "agent-skills-full", "sqli_hunter_agent.md")
                              + ":eva-skills/sqli_hunter_agent.md"]
                         + [os.path.join(kb, "agent-skills-original", f) + ":eva-skills/original/" + f
                            for f in ("apex_hunter.md", "hunt_idor.md", "sqli_hunter_agent.md",
                                      "webapp_pentest.md")])
        brief = read(p.instruction_file)
        self.assertIn("eva/proof_standard", brief)

    @unittest.skipUnless(os.environ.get("EVA_CORE_PYTHON"), "EVA_CORE_PYTHON not set: EVA's own loader NOT RUN")
    def test_eva_loads_them(self):
        self.run_cli("skills", self.zip)
        env = dict(os.environ, EVA_SKILLS_DIR=os.pathsep.join(agentskills.skill_dirs(self.root)),
                   PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        code = ("import json\n"
                "from eva_core.skills import get_available_skills, validate_requested_skills, load_skills\n"
                "g = get_available_skills()\n"
                "mine = sorted(f\"{c}/{s['name']}\" for c, v in g.items() for s in v if s['priority'])\n"
                "err = validate_requested_skills(['eva/proof_standard', 'hunt_idor', 'bbp/sqli_hunter_agent'])\n"
                "b = load_skills(['eva/proof_standard', 'hunt_idor'])\n"
                "print(json.dumps({'mine': mine, 'err': err, 'loaded': {k: len(v) for k, v in b.items()},\n"
                "                  'idor_body_start': b['hunt_idor'][:60]}))\n")
        r = subprocess.run([os.environ["EVA_CORE_PYTHON"], "-c", code], env=env, capture_output=True, text=True,
                           timeout=120)
        print("\n    eva:", r.stdout.strip(), r.stderr.strip()[-400:])
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual(got["mine"], ["bbp/apex_hunter", "bbp/hunt_idor", "bbp/sqli_hunter_agent",
                                       "bbp/webapp_pentest", "eva/auth_matrix", "eva/business_logic",
                                       "eva/cache_poison_deception", "eva/cross_tenant_bola",
                                       "eva/dom_xss_proof", "eva/graphql_deep", "eva/js_batch_mining",
                                       "eva/mass_assignment", "eva/oauth_ato", "eva/proof_standard",
                                       "eva/report_quality", "eva/ssrf_proof", "eva/subdomain_takeover",
                                       "eva/tool_map", "eva/upload_xxe", "eva/waf_403_bypass",
                                       "eva/waf_bypass_encoding"])
        self.assertIsNone(got["err"])
        self.assertTrue(got["idor_body_start"].startswith("> Operator's skill page"))


if __name__ == "__main__":
    unittest.main()
