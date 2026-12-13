"""Phase 12: path traversal (file read) validator, with a seeded lab bug and
three traps. Run from tests/:

    python -m unittest test_phase12_traversal -v
"""

import unittest

from test_phase10_classes import LabCase, cand

from eva.hunt.validator import Validator
from eva.strixfindings import VALIDATED_CLASSES, bug_class


class Traversal(LabCase):
    def test_bug_confirmed_and_traps_rejected(self):
        v = Validator(self.eg, self.lab.base)
        cases = {
            "/download (bug)": cand("/download?file=report.txt", "path_traversal", "file"),
            "/view (base name only)": cand("/view?doc=readme.txt", "path_traversal", "doc"),
            "/attach (kept in its folder)": cand("/attach?name=report.txt", "path_traversal", "name"),
            "/manual (sample passwd always shown)": cand("/manual?page=1&file=intro", "path_traversal", "file"),
        }
        got = {}
        for name, c in cases.items():
            r = v.validate(c)
            got[name] = (r["verdict"], r["control_ok"])
            print(f"\n    {name}: {r['verdict']} (control ok {r['control_ok']}): {r['reason']}", end="")
            print(f"\n      checks: {[(x['name'], x['status']) for x in r['checks']]}", end="")
        print()
        self.assertEqual(got, {
            "/download (bug)": ("confirmed", True),
            "/view (base name only)": ("not_reproduced", True),
            "/attach (kept in its folder)": ("not_reproduced", True),
            "/manual (sample passwd always shown)": ("not_traversal", False),
        })

    def test_poc_with_its_own_payload_and_evidence(self):
        v = Validator(self.eg, self.lab.base)
        r = v.validate(cand("/download?file=../../../../etc/passwd", "path_traversal", "file"))
        print("\n    PoC with payload:", r["verdict"], "| evidence ids:", len(r["evidence_ids"]))
        self.assertEqual(r["verdict"], "confirmed")
        self.assertGreaterEqual(len(r["evidence_ids"]), 4)
        for eid in r["evidence_ids"]:
            self.assertEqual(self.gw.evidence.get(eid)["method"], "GET")

    def test_no_parameter_and_unsafe_method(self):
        v = Validator(self.eg, self.lab.base)
        self.assertEqual(v.validate(cand("/download", "path_traversal", "file"))["verdict"], "not_reproduced")
        c = cand("/download?file=x", "path_traversal", "file")
        c["poc"]["method"] = "POST"
        self.assertEqual(v.validate(c)["verdict"], "needs_approval")

    def test_strix_titles_map_to_the_class(self):
        self.assertIn("path_traversal", VALIDATED_CLASSES)
        for t in ("Path Traversal in download", "Local File Inclusion via page", "Arbitrary file read in export"):
            self.assertEqual(bug_class({"title": t}), "path_traversal", t)
        self.assertEqual(bug_class({"title": "Something", "cwe": "CWE-22"}), "path_traversal")


if __name__ == "__main__":
    unittest.main()
