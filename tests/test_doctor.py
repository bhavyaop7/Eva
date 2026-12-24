"""`eva doctor` (Dec 24): checks this machine and says how to fix what is missing.

Run from tests/: python -m unittest test_doctor
"""
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eva import doctor  # noqa: E402
from eva.cli import main  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return fh.read()


class Doctor(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="eva-doctor-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cli(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--root", self.root, *argv])
        return code, out.getvalue()

    def test_empty_root_fails_with_fixes(self):
        code, out = self.run_cli("doctor", "--no-docker")
        print("\n" + out)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  .env", out)
        self.assertIn("fix: copy .env.example to .env", out)
        self.assertIn("Programs", out)

    def test_never_prints_a_key(self):
        shutil.copy(os.path.join(REPO, "providers.example.yaml"), os.path.join(self.root, "providers.yaml"))
        with open(os.path.join(self.root, "providers.yaml"), encoding="utf-8") as fh:
            text = fh.read()
        # keep only claude so the file loads without other providers' prices
        text = text.replace("{provider: claude, model: claude-opus-5-5}, {provider: deepseek, model: deepseek-chat}",
                            "{provider: claude, model: claude-opus-5-5}")
        text = text.replace("[{provider: glm, model: glm-4.6}, {provider: claude, model: claude-opus-5-5}]",
                            "[{provider: claude, model: claude-opus-5-5}]")
        start, end = text.index("  deepseek:"), text.index("  demo:")
        text = text[:start] + text[end:]
        with open(os.path.join(self.root, "providers.yaml"), "w", encoding="utf-8") as fh:
            fh.write(text)
        secret = "sk-ant-THIS-MUST-NOT-APPEAR-123456"
        with open(os.path.join(self.root, ".env"), "w", encoding="utf-8") as fh:
            fh.write(f"ANTHROPIC_API_KEY={secret}\n")
        code, out = self.run_cli("doctor", "--no-docker")
        print("\n" + out)
        self.assertNotIn(secret, out)
        self.assertIn("ok    key for claude", out)
        self.assertIn("ANTHROPIC_API_KEY set", out)

    def test_example_providers_hint(self):
        shutil.copy(os.path.join(REPO, "providers.example.yaml"), os.path.join(self.root, "providers.yaml"))
        checks = doctor.check_keys(self.root)
        self.assertEqual(checks[0].status, doctor.FAIL)
        self.assertIn("prices", checks[0].fix)

    def test_bad_scope_is_a_fail(self):
        self.run_cli("init", "acme")
        with open(os.path.join(self.root, "programs", "acme", "scope.yaml"), "a", encoding="utf-8") as fh:
            fh.write("\nstart: whenever\n")
        checks = doctor.check_programs(self.root)
        print("\n   ", checks)
        self.assertEqual(checks[0].status, doctor.FAIL)
        self.assertIn("check-scope acme", checks[0].fix)

    def test_wsl_detection_and_paths(self):
        self.assertTrue(doctor.in_wsl("Linux version 5.15.167.4-microsoft-standard-WSL2"))
        self.assertFalse(doctor.in_wsl("Linux version 6.8.0-49-generic (buildd@lcy02)"))
        self.assertIn("Windows drive E:", doctor.wsl_path_issue("/mnt/e/eva"))
        self.assertIn("Windows drive C:", doctor.wsl_path_issue("/mnt/c/Users/smokie/eva"))
        self.assertEqual(doctor.wsl_path_issue("/home/smokie/eva"), "")
        self.assertEqual(doctor.wsl_path_issue("/mnt/project-files/eva"), "")

    def test_docker_checks_with_fake_runner(self):
        answers = {
            ("docker", "info"): (0, "29.1.0|/var/lib/docker|8589934592|4"),
            ("docker", "compose"): (0, "2.40.0"),
            ("docker", "image"): (1, "no such image"),
        }

        def fake(argv, timeout=20.0):
            return answers[tuple(argv[:2])]

        real_which = doctor.shutil.which
        doctor.shutil.which = lambda name: "/usr/bin/docker" if name == "docker" else real_which(name)
        try:
            checks = doctor.check_docker(run=fake)
        finally:
            doctor.shutil.which = real_which
        by = {c.name: c for c in checks}
        self.assertEqual(by["Docker"].status, doctor.OK)
        self.assertEqual(by["Docker resources"].status, doctor.OK)
        self.assertEqual(by["image eva-sandbox:1.4.2"].status, doctor.WARN)

        answers[("docker", "info")] = (1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
        doctor.shutil.which = lambda name: "/usr/bin/docker"
        try:
            checks = doctor.check_docker(run=fake)
        finally:
            doctor.shutil.which = real_which
        self.assertEqual(checks[0].status, doctor.FAIL)
        self.assertIn("Cannot connect", checks[0].detail)


class SetupFiles(unittest.TestCase):
    def test_guide_and_scripts_exist(self):
        guide = read("docs", "SETUP-WSL-SSD.md")
        for must in ("--location E:\\WSL\\Ubuntu-24.04", "wsl --manage Ubuntu-24.04 --move", "wsl --export",
                     "swapFile=E:\\\\WSL\\\\swap.vhdx", "Disk image location", "bash scripts/wsl-setup.sh",
                     "eva doctor", "NTFS"):
            self.assertIn(must, guide)
        sh = read("scripts", "wsl-setup.sh")
        self.assertTrue(sh.startswith("#!/usr/bin/env bash"))
        self.assertIn("/mnt/[a-zA-Z]/*", sh)  # refuses Windows drives
        ps = read("scripts", "wsl-ssd.ps1")
        self.assertTrue(all(ord(c) < 128 for c in ps))


if __name__ == "__main__":
    unittest.main()
