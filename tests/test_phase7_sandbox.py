"""Phase 7 in the sandbox: the real engine runs a hunt inside the engine
container, against the seeded IDOR lab in its own container, with the gateway
container as its only way out. Needs Docker (Docker Desktop on Windows).

Run A: Demo provider. The eval must find both seeded bugs with no false
positive, and no token may appear outside sessions/.
Run B: a fake model provider that only the gateway can reach (it listens on the
gateway container's own loopback). The provider key is in .env, which only the
gateway mounts. The fake provider must see the real key; the engine container
must not have it anywhere.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT

sys.path.insert(0, ROOT)
from hackbot.eval import idor_lab  # noqa: E402
from hackbot.eval import run_eval as E  # noqa: E402

PROGRAM = "eval-idor-lab"
FAKE_KEY = "sk-fake-gateway-held-7d1c9e4b2a6f8035"


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def files_containing(folder: str, needle: str, skip: tuple = ()) -> list:
    hits = []
    for base, _dirs, files in os.walk(folder):
        if any(os.path.relpath(base, folder).split(os.sep)[0] == s for s in skip):
            continue
        for f in files:
            with open(os.path.join(base, f), "rb") as fh:
                if needle.encode() in fh.read():
                    hits.append(os.path.relpath(os.path.join(base, f), folder))
    return hits


@unittest.skipUnless(docker_ok(), "Docker is not available: sandbox end-to-end test NOT RUN")
class SandboxHunt(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="hb-sbx-")
        self.config = os.path.join(self.root, "config")
        os.makedirs(self.config)
        self.pdir = E.setup_lab_sandbox(self.root)
        for sub in ("sessions", ".gateway"):
            os.makedirs(os.path.join(self.pdir, sub), exist_ok=True)
        for base, _dirs, files in os.walk(self.root):
            os.chmod(base, 0o777)
            for f in files:
                os.chmod(os.path.join(base, f), 0o666)
        self.files = ["-f", os.path.join(ROOT, "sandbox", "docker-compose.yml"),
                      "-f", os.path.join(ROOT, "sandbox", "lab.yml")]
        self.env = dict(os.environ, HACKBOT_PROGRAM=PROGRAM,
                        HACKBOT_PROGRAMS_DIR=os.path.join(self.root, "programs"), HACKBOT_CONFIG_DIR=self.config)

    def tearDown(self):
        subprocess.run(self.compose(["down", "-v", "--remove-orphans"]), env=self.env, capture_output=True,
                       cwd=tempfile.gettempdir())

    def compose(self, args):
        return ["docker", "compose", "-p", "hbsbx"] + self.files + args

    def sh(self, args, check=True):
        p = subprocess.run(self.compose(args), env=self.env, capture_output=True, text=True,
                           cwd=tempfile.gettempdir())
        if check and p.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed:\n{p.stdout}\n{p.stderr}")
        return p

    def up(self):
        self.sh(["up", "-d", "gateway", "lab"])
        self.sh(["exec", "-T", "gateway", "python", "-c",
                 "import time,urllib.request as u\n"
                 "for i in range(100):\n"
                 "  try: u.urlopen('http://127.0.0.1:8080/v1/health',timeout=1); break\n"
                 "  except Exception: time.sleep(0.2)\n"])

    def hunt(self):
        p = self.sh(["run", "--rm", "-T", "engine", "hunt", PROGRAM], check=False)
        lines = p.stdout.splitlines()
        print("\n    engine container: " + (lines[0] if lines else "(no output)"))
        print(f"    engine exit code: {p.returncode}")
        if p.returncode != 0:
            print(p.stdout[-2000:], p.stderr[-2000:])
        return p

    def test_a_demo_hunt_in_sandbox_finds_seeded_bugs(self):
        self.up()
        p = self.hunt()
        self.assertEqual(p.returncode, 0)
        r = E.score_latest(self.pdir, "lab")
        print(f"    status {r['status']}; true positives {r['true_positives']}; false positives"
              f" {r['false_positives']}; missed {r['missed']}; candidates {r['candidates']};"
              f" steps {r['steps']}")
        self.assertEqual(r["status"], "done")
        self.assertEqual(sorted(map(tuple, r["true_positives"])),
                         sorted((t["endpoint"], t["bug_class"]) for t in idor_lab.GROUND_TRUTH))
        self.assertEqual(r["false_positives"], [])
        for token in (idor_lab.ATTACKER_TOKEN, idor_lab.VICTIM_TOKEN):
            leaks = files_containing(self.pdir, token, skip=("sessions",))
            print(f"    files outside sessions/ holding a lab token: {leaks}")
            self.assertEqual(leaks, [])

        # what the engine container can see
        p = self.sh(["run", "--rm", "-T", "--entrypoint", "sh", "engine", "-c",
                     f"echo sessions:; ls -A /data/programs/{PROGRAM}/sessions; echo gateway-dir:;"
                     f" ls -A /data/programs/{PROGRAM}/.gateway; echo config:; ls /config 2>&1; echo env:; env"])
        print("    engine view:\n      " + "\n      ".join(p.stdout.splitlines()[:8]))
        out = p.stdout
        self.assertIn("sessions:\ngateway-dir:\nconfig:\n", out)
        self.assertIn("No such file or directory", out)
        for token in (idor_lab.ATTACKER_TOKEN, idor_lab.VICTIM_TOKEN):
            self.assertNotIn(token, out)

    def test_b_provider_key_stays_in_gateway(self):
        with open(os.path.join(self.config, "providers.yaml"), "w", encoding="utf-8") as fh:
            fh.write("providers:\n"
                     "  fake:\n"
                     "    base_url: http://127.0.0.1:8001\n"
                     "    key_env: FAKE_LLM_KEY\n"
                     "    price_in_per_mtok: 4\n"
                     "    price_out_per_mtok: 20\n"
                     "    daily_cap_usd: 1\n"
                     "  demo:\n"
                     "    kind: demo\n"
                     "roles:\n"
                     "  planner: [{provider: demo}]\n"
                     "  hunter: [{provider: fake, model: fake-model}]\n"
                     "  validator: [{provider: demo}]\n"
                     "  triager: [{provider: demo}]\n")
        with open(os.path.join(self.config, ".env"), "w", encoding="utf-8") as fh:
            fh.write(f"FAKE_LLM_KEY={FAKE_KEY}\n")
        override = os.path.join(self.root, "fake-provider.yml")
        with open(override, "w", encoding="utf-8") as fh:
            fh.write("services:\n"
                     "  gateway:\n"
                     "    entrypoint: [\"sh\", \"-c\", \"python /tests/fakellm.py 8001 /tmp/fakellm.json &"
                     " exec python -m hackbot --root /data \\\"$$@\\\"\", \"sh\"]\n"
                     f"    volumes: [\"{os.path.join(ROOT, 'tests')}:/tests:ro\"]\n")
        self.files += ["-f", override]
        self.up()
        p = self.hunt()
        self.assertEqual(p.returncode, 0)
        seen = json.loads(self.sh(["exec", "-T", "gateway", "cat", "/tmp/fakellm.json"]).stdout)
        keys = {r["x-api-key"] for r in seen}
        print(f"    fake provider got {len(seen)} request(s); every x-api-key is the .env key:"
              f" {keys == {FAKE_KEY}}")
        self.assertGreaterEqual(len(seen), 1)
        self.assertEqual(keys, {FAKE_KEY})
        leaks = files_containing(self.pdir, FAKE_KEY)
        print(f"    files in the program folder holding the key: {leaks}")
        self.assertEqual(leaks, [])
        p = self.sh(["run", "--rm", "-T", "--entrypoint", "sh", "engine", "-c", "env; ls /config 2>&1"], check=False)
        self.assertNotIn(FAKE_KEY, p.stdout)
        print("    key in the engine container's environment: " + str(FAKE_KEY in p.stdout))
        spend = self.sh(["exec", "-T", "gateway", "python", "-c",
                         "import sqlite3;print(sqlite3.connect('/data/programs/eval-idor-lab/.gateway/"
                         "gateway-spend.db').execute('select count(*), sum(cost_usd) from spend').fetchone())"])
        print("    gateway's own spend ledger (calls, usd): " + spend.stdout.strip())
        self.assertNotIn("(0,", spend.stdout)


if __name__ == "__main__":
    unittest.main()
