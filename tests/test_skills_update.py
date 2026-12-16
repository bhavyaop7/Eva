"""Skills update for Claude Opus 5.5 (Dec 16): the shipped pack is tuned, nothing is lost.

Checks the pack shipped in eva/user_skills, which `eva skills <zip>` made from the operator's
skills zip with eva/skilltune.py. Run from tests/: python -m unittest test_skills_update
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eva import agentskills, skilltune as t  # noqa: E402

ROOT = agentskills.SHIPPED
PAGES = os.path.join(ROOT, "agent-skills", "bbp")
FULL = os.path.join(ROOT, "agent-skills-full")
KB = os.path.join(ROOT, "agent-skills-kb")
ORIG = os.path.join(ROOT, "agent-skills-original")
BACKUP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills_backup",
                      "2026-12-16")


def read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


class ShippedPack(unittest.TestCase):
    def test_layout(self):
        pages = sorted(f[:-3] for f in os.listdir(PAGES))
        kb = sorted(f[:-3] for f in os.listdir(KB))
        orig = os.listdir(ORIG)
        print(f"\n    pages {len(pages)}, cut {len(os.listdir(FULL))}, kb-only {len(kb)}, originals {len(orig)}")
        self.assertEqual(len(orig), 122)
        self.assertEqual(sorted(kb), sorted(t.KB_ONLY))
        for old, new in t.MERGES.items():
            self.assertNotIn(old, pages)
            self.assertIn(new, pages)
            self.assertIn(f"## Merged from {old}", read(os.path.join(FULL if os.path.exists(
                os.path.join(FULL, new + ".md")) else PAGES, new + ".md")))
        for shared in t.SHARED_PAGES:
            self.assertIn(shared, pages)
        # every original is either a page, a kb-only page or merged into a page
        names = {f[:-3] for f in orig}
        self.assertEqual(names, set(pages) - set(t.SHARED_PAGES) | set(kb) | set(t.MERGES))

    def test_nothing_lost(self):
        have = set()
        for d in (PAGES, FULL, KB):
            for f in os.listdir(d):
                for p in t.paragraphs(read(os.path.join(d, f))):
                    have.add(t.norm(p))
                    for line in p.split("\n"):
                        have.add(t.norm(line))
        total = lost = 0
        examples = []
        for f in sorted(os.listdir(ORIG)):
            for p in t.paragraphs(t.reword(read(os.path.join(ORIG, f)))):
                k = t.norm(p)
                if not k:
                    continue
                total += 1
                if k in have or all(not t.norm(ln) or t.norm(ln) in have for ln in p.split("\n")):
                    continue
                lost += 1
                examples.append((f, p[:120]))
        print(f"\n    paragraphs checked {total}, missing {lost}")
        self.assertGreater(total, 15000)
        self.assertEqual(lost, 0, examples[:5])

    def test_originals_match_backup(self):
        """The untouched originals equal the pages EVA shipped before the update (the backup), apart
        from the note line EVA adds at the top of every page."""
        old = os.path.join(BACKUP, "user_skills", "agent-skills", "bbp")
        old_full = os.path.join(BACKUP, "user_skills", "agent-skills-full")
        self.assertTrue(os.path.isdir(old), "backup folder missing")
        for f in sorted(os.listdir(old)):
            src = os.path.join(old_full, f) if os.path.exists(os.path.join(old_full, f)) else os.path.join(old, f)
            before = read(src)
            body = before.split("\n---\n", 1)[1] if before.startswith("---\n") else before
            body = body.split("\n", 2)[-1] if body.lstrip().startswith("> Operator's skill page") else body
            now = read(os.path.join(ORIG, f))
            self.assertIn(body.strip()[:2000], now, f)

    def test_reword_keeps_code(self):
        src = "Do this ALWAYS.\n\n```\nSELECT * FROM t WHERE a=1 -- MUST stay\n```\n\nUse `NEVER_CHANGE` too. ✅ ok\n"
        out = t.reword(src)
        self.assertIn("Do this always.", out)
        self.assertIn("-- MUST stay", out)
        self.assertIn("`NEVER_CHANGE`", out)
        self.assertIn("Yes ok", out)

    def test_pages_point_to_shared(self):
        hunt = read(os.path.join(PAGES, "hunt_idor.md"))
        self.assertIn("/workspace/eva-skills/original/hunt_idor.md", hunt)
        js = read(os.path.join(FULL, "js_recon.md")) if os.path.exists(os.path.join(FULL, "js_recon.md")) \
            else read(os.path.join(PAGES, "js_recon.md"))
        self.assertGreater(len(js), 5000)


class NewEvaPages(unittest.TestCase):
    def test_pages_and_links(self):
        eva = os.path.join(agentskills.EVA_SKILLS, "eva")
        for name in ("waf_bypass_encoding", "report_quality", "tool_map"):
            text = read(os.path.join(eva, name + ".md"))
            self.assertTrue(text.startswith(f"---\nname: {name}\ndescription: "), name)
        waf = read(os.path.join(eva, "waf_bypass_encoding.md"))
        for must in ("X-Eva-Refused", "held:", "Never rotate", "\\u0027", "%252e", "charset=ibm037"):
            self.assertIn(must, waf)
        self.assertIn("eva/waf_bypass_encoding", agentskills.RELATED["sqli"])
        self.assertIn("eva/waf_bypass_encoding", agentskills.RELATED["xss"])
        self.assertEqual(agentskills.MAX_REPORTS, 20)

    def test_write_rule_wording(self):
        """No EVA page still says every write waits for approval (the default is own_objects)."""
        bad = []
        for d in (os.path.join(agentskills.EVA_SKILLS, "eva"),
                  os.path.join(os.path.dirname(agentskills.EVA_SKILLS), "agents", "skills")):
            for f in os.listdir(d):
                text = read(os.path.join(d, f))
                for phrase in ("each waits for your approval", "each waits for approval",
                               "needs approval through the gateway", "with approval for every write",
                               "Only GET here"):
                    if phrase in text:
                        bad.append((f, phrase))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
