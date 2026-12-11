"""Phase 1: direct-egress bypass test. Needs Docker (Docker Desktop on Windows).

Builds the image, starts gateway + an in-scope lab + an out-of-scope server,
runs tests/sandbox_probe.py inside the engine container, then checks the
out-of-scope server saw zero requests. Skips (and says so) without Docker.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import ROOT, base_scope, make_program

COMPOSE = ["docker", "compose", "-p", "hbbypass",
           "-f", os.path.join(ROOT, "sandbox", "docker-compose.yml"),
           "-f", os.path.join(ROOT, "sandbox", "bypass-test.yml")]


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@unittest.skipUnless(docker_ok(), "Docker is not available: direct-egress bypass test NOT RUN")
class Bypass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        prog_dir = make_program(base_scope(program="bypass-test", hosts=["lab:8000"], on_violation="log"))
        cls.programs = tempfile.mkdtemp(prefix="hb-programs-")
        cls.prog = os.path.join(cls.programs, "bypass-test")
        shutil.copytree(prog_dir, cls.prog)
        for base, dirs, files in os.walk(cls.programs):
            os.chmod(base, 0o777)
            for f in files:
                os.chmod(os.path.join(base, f), 0o666)
        cls.env = dict(os.environ, HACKBOT_PROGRAM="bypass-test", HACKBOT_PROGRAMS_DIR=cls.programs)
        if os.environ.get("HACKBOT_SKIP_BUILD") == "1":
            print("\n    HACKBOT_SKIP_BUILD=1: using the existing hackbot:dev image")
        else:
            cls.sh(COMPOSE + ["build", "gateway"])
        cls.sh(COMPOSE + ["up", "-d", "gateway", "lab", "evil"])
        cls.sh(COMPOSE + ["exec", "-T", "gateway", "python", "-c",
                           "import time,urllib.request as u\n"
                           "for i in range(50):\n"
                           "  try: u.urlopen('http://127.0.0.1:8080/v1/health',timeout=1); break\n"
                           "  except Exception: time.sleep(0.2)\n"])

    @classmethod
    def tearDownClass(cls):
        subprocess.run(COMPOSE + ["down", "-v", "--remove-orphans"], env=cls.env, capture_output=True, cwd=tempfile.gettempdir())

    @classmethod
    def sh(cls, cmd, check=True):
        p = subprocess.run(cmd, env=cls.env, capture_output=True, text=True, cwd=tempfile.gettempdir())
        if check and p.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed:\n{p.stdout}\n{p.stderr}")
        return p

    def ip_of(self, service):
        cid = self.sh(COMPOSE + ["ps", "-q", service]).stdout.strip()
        out = self.sh(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid])
        return out.stdout.split()[0]

    def hits(self, service):
        out = self.sh(COMPOSE + ["exec", "-T", service, "python", "-c",
                                  "import urllib.request as u;print(u.urlopen('http://127.0.0.1:8000/hits').read().decode())"])
        return json.loads(out.stdout)["total"]

    def test_engine_cannot_bypass_gateway(self):
        lab_ip, evil_ip = self.ip_of("lab"), self.ip_of("evil")
        p = self.sh(COMPOSE + ["run", "--rm", "-e", f"LAB_IP={lab_ip}", "-e", f"EVIL_IP={evil_ip}", "engine"],
                     check=False)
        print("\n" + p.stdout.rstrip())
        if p.stderr.strip():
            print("    stderr:", p.stderr.strip().splitlines()[-1])
        self.assertEqual(p.returncode, 0, "a probe check did not match (see lines above)")
        evil_hits = self.hits("evil")
        lab_hits = self.hits("lab")
        print(f"    evil server hits: {evil_hits}; lab server hits: {lab_hits}")
        self.assertEqual(evil_hits, 0)
        self.assertEqual(lab_hits, 1)

    def test_probe_catches_a_planted_bypass(self):
        """Fault plant: the same probe, run in a container that IS on the egress
        network, must fail. Proves the probe can see a bypass when one exists.
        (Runs after the test above: unittest orders methods by name.)"""
        lab_ip, evil_ip = self.ip_of("lab"), self.ip_of("evil")
        before = self.hits("evil")
        p = self.sh(["docker", "run", "--rm", "--network", "hbbypass_egress",
                     "-e", f"LAB_IP={lab_ip}", "-e", f"EVIL_IP={evil_ip}",
                     "-v", os.path.join(ROOT, "tests") + ":/tests:ro",
                     "--entrypoint", "python", "hackbot:dev", "/tests/sandbox_probe.py"], check=False)
        failed = [line for line in p.stdout.splitlines() if '"pass": false' in line]
        print(f"\n    planted bypass: probe exit code {p.returncode}, {len(failed)} checks flagged:")
        for line in failed:
            print("    " + line)
        self.assertNotEqual(p.returncode, 0)
        self.assertGreater(self.hits("evil"), before)


if __name__ == "__main__":
    unittest.main()
