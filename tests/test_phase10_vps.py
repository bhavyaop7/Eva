"""Phase 10 part 3: the VPS deployment (deploy/docker-compose.vps.yml) for real in Docker,
against the lab container: a scheduled scan, health checks, a hard crash of the engine
(SIGKILL from the host) that Docker's restart policy recovers, and a clean stop."""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

import helpers  # noqa: F401
from eva import service as SV
from eva.eval import idor_lab
from eva.eval import run_eval as E
from eva.scope.golive import write_go

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROGRAM = "eval-idor-lab"


def docker_ok() -> bool:
    if os.environ.get("EVA_SKIP_DOCKER") or not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@unittest.skipUnless(docker_ok(), "Docker is not available: VPS deployment test NOT RUN")
class VpsDeployment(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="hb-vps-")
        self.config = os.path.join(self.root, "config")
        os.makedirs(self.config)
        self.pdir = E.setup_lab_sandbox(self.root)
        for sub in ("sessions", ".gateway", "service"):
            os.makedirs(os.path.join(self.pdir, sub), exist_ok=True)
        write_go(os.path.join(self.pdir, ".gateway"), os.path.join(self.pdir, "scope.yaml"), "vps test")
        self.files = ["-f", os.path.join(ROOT, "deploy", "docker-compose.vps.yml"),
                      "-f", os.path.join(ROOT, "sandbox", "lab.yml")]
        self.env = dict(os.environ, EVA_PROGRAM=PROGRAM, EVA_PROGRAMS_DIR=os.path.join(self.root, "programs"),
                        EVA_CONFIG_DIR=self.config, EVA_KB_DIR=os.path.join(self.root, "kb"), EVA_EVERY="60s",
                        EVA_MODE="quick", EVA_UID=str(os.getuid()), EVA_GID=str(os.getgid()),
                        EVA_ENGINE_MEM="1g", EVA_ENGINE_CPUS="1")
        os.makedirs(os.path.join(self.root, "kb"))

    def tearDown(self):
        subprocess.run(self.compose(["down", "-v", "--remove-orphans", "-t", "5"]), env=self.env,
                       capture_output=True, cwd=tempfile.gettempdir())
        subprocess.run(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", self.root], capture_output=True)
        shutil.rmtree(self.root, ignore_errors=True)

    def compose(self, args):
        return ["docker", "compose", "-p", "hbvps"] + self.files + args

    def sh(self, args, check=True):
        p = subprocess.run(self.compose(args), env=self.env, capture_output=True, text=True,
                           cwd=tempfile.gettempdir())
        if check and p.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed:\n{p.stdout}\n{p.stderr}")
        return p

    def cid(self, service):
        return self.sh(["ps", "-q", service]).stdout.strip()

    def inspect(self, cid, fmt):
        return subprocess.run(["docker", "inspect", "--format", fmt, cid], capture_output=True,
                              text=True).stdout.strip()

    def wait_state(self, pred, timeout):
        end, st = time.time() + timeout, {}
        while time.time() < end:
            st = SV.read_state(self.pdir)
            if pred(st):
                return st
            time.sleep(1)
        return st

    def test_scheduled_scans_health_crash_recovery_and_clean_stop(self):
        self.sh(["up", "-d", "--wait", "gateway", "lab"])
        self.sh(["up", "-d", "engine"])
        st = self.wait_state(lambda s: s.get("last_status"), 240)
        print("\n    first scan:", {k: st.get(k) for k in ("status", "last_status", "last_promoted", "reason")})
        self.assertEqual(st.get("last_status"), "done")
        r = E.score_latest(self.pdir, "lab")
        print(f"    scored: tp {sorted(map(tuple, r['true_positives']))} fp {r['false_positives']}")
        self.assertEqual(r["false_positives"], [])
        self.assertTrue(r["true_positives"])

        engine = self.cid("engine")
        end = time.time() + 200
        health = ""
        while time.time() < end:
            health = self.inspect(engine, "{{.State.Health.Status}}")
            if health == "healthy":
                break
            time.sleep(3)
        gw_health = self.inspect(self.cid("gateway"), "{{.State.Health.Status}}")
        print(f"    docker health: engine {health}, gateway {gw_health}")
        self.assertEqual((health, gw_health), ("healthy", "healthy"))

        # a hard crash: SIGKILL the engine's process from the host (as the kernel OOM killer would)
        pid = self.inspect(engine, "{{.State.Pid}}")
        before = int(self.inspect(engine, "{{.RestartCount}}") or 0)
        k = subprocess.run(["sudo", "-n", "kill", "-9", pid], capture_output=True, text=True)
        if k.returncode != 0:
            k = subprocess.run(["kill", "-9", pid], capture_output=True, text=True)
        self.assertEqual(k.returncode, 0, k.stderr)
        t0 = time.time()
        end = time.time() + 90
        after = before
        while time.time() < end:
            after = int(self.inspect(engine, "{{.RestartCount}}") or 0)
            if after > before and self.inspect(engine, "{{.State.Running}}") == "true":
                break
            time.sleep(1)
        print(f"    after SIGKILL: restart count {before} -> {after} in {time.time() - t0:.1f} s")
        self.assertGreater(after, before)
        st2 = self.wait_state(lambda s: s.get("status") in ("running", "waiting") and
                              s.get("started_at") != st.get("started_at"), 60)
        print("    service after restart:", {k: st2.get(k) for k in ("status", "started_at", "interrupted_runs")})
        self.assertNotEqual(st2.get("started_at"), st.get("started_at"))
        h = self.sh(["exec", "-T", "engine", "python", "-m", "eva", "--root", "/data", "health", PROGRAM], check=False)
        print("    eva health inside the engine:", h.returncode, h.stdout.strip())
        self.assertEqual(h.returncode, 0)

        # clean stop (what systemctl stop eva@<program> does)
        t0 = time.time()
        self.sh(["stop", "-t", "60", "engine"])
        st3 = SV.read_state(self.pdir)
        print(f"    compose stop took {time.time() - t0:.1f} s; service status {st3.get('status')}: {st3.get('reason')}")
        self.assertEqual(st3.get("status"), "stopped")

        # nothing outside sessions/ holds a lab token; the log is capped by Docker
        leaks = []
        for base, _d, files in os.walk(self.pdir):
            if os.sep + "sessions" in base:
                continue
            for f in files:
                with open(os.path.join(base, f), "rb") as fh:
                    data = fh.read()
                if idor_lab.ATTACKER_TOKEN.encode() in data or idor_lab.VICTIM_TOKEN.encode() in data:
                    leaks.append(f)
        print("    files outside sessions/ holding a lab token:", leaks)
        self.assertEqual(leaks, [])
        logcfg = json.loads(self.inspect(engine, "{{json .HostConfig.LogConfig}}"))
        print("    engine log config:", logcfg)
        self.assertEqual(logcfg["Config"], {"max-file": "5", "max-size": "10m"})


if __name__ == "__main__":
    unittest.main()
