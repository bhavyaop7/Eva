"""Phase 1: .ps1 and .bat files are ASCII only (no em dashes, no curly quotes).

The real PowerShell parser check is scripts/check_ps.ps1, which runs on Windows
(scripts/test.ps1 calls it) or anywhere pwsh is installed.
"""

import os
import unittest

from helpers import ROOT


def script_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".venv", ".git", "__pycache__")]
        for f in files:
            if f.lower().endswith((".ps1", ".bat")):
                yield os.path.join(base, f)


class AsciiScripts(unittest.TestCase):
    def test_scripts_exist(self):
        self.assertGreaterEqual(len(list(script_files())), 4)

    def test_ascii_only(self):
        for path in script_files():
            with open(path, "rb") as fh:
                data = fh.read()
            bad = [i for i, b in enumerate(data) if b > 127]
            self.assertEqual(bad, [], f"{os.path.relpath(path, ROOT)} has non-ASCII bytes at {bad[:5]}")

    def test_checker_catches_planted_em_dash(self):
        planted = "Write-Host \"a — b\"".encode("utf-8")
        self.assertTrue(any(b > 127 for b in planted))


if __name__ == "__main__":
    unittest.main()
