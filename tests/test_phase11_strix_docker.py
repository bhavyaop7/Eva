"""Phase 11: deploy/docker-compose.strix.yml for real in Docker.

- A stand-in for Strix's sandbox container on the "tools" network tries every way out:
  only the gateway's forward proxy works, and it applies scope and approvals.
- The Strix runner service reaches the gateway API, not the internet; `eva strix
  --plan-only` passes the gateway checks inside it; Strix's own network lock accepts
  the tools network and refuses Docker's default bridge, against the real Docker.
- The runner service turns healthy, survives SIGKILL (restart policy) and keeps its
  schedule state.
- deploy/eva-vps.sh down stops the services and removes a sandbox container left behind.
Strix's real sandbox image cannot be pulled in the workspace this was written in, so a
full Strix scan is NOT part of this test.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

import helpers  # noqa: F401
from eva import service as SV
from eva.eval import run_eval as E
from eva.scope.golive import write_go

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROGRAM = "eval-idor-lab"
PROJECT = "evastrixtest"
NET = f"eva-strix-{PROGRAM}-tools"
SUBNET = "172.31.251.0/24"


def docker_ok() -> bool:
    if os.environ.get("EVA_SKIP_DOCKER") or not shutil.which("docker"):
        return False
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        return False
    return subprocess.run(["docker", "image", "inspect", "eva-strix:dev"], capture_output=True).returncode == 0


@unittest.skipUnless(docker_ok(), "Docker or the eva-strix:dev image is not available: Strix Docker test NOT RUN")
class StrixDeployment(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="eva-strixdk-")
        self.config = os.path.join(self.root, "config")
        os.makedirs(self.config)
        with open(os.path.join(self.config, "providers.yaml"), "w", encoding="utf-8") as fh:
            fh.write("providers:\n  claude:\n    kind: anthropic\n    base_url: http://127.0.0.1:9\n"
                     "    key_env: ANTHROPIC_API_KEY\n    price_in_per_mtok: 4\n    price_out_per_mtok: 20\n"
                     "    daily_cap_usd: 1\nroles:\n  hunter:\n    - {provider: claude, model: claude-opus-5-5}\n"
                     "  triager:\n    - {provider: claude, model: claude-opus-5-5}\n"
                     "triager_differs_from_hunter: false\n")
        with open(os.path.join(self.config, ".env"), "w", encoding="utf-8") as fh:
            fh.write("ANTHROPIC_API_KEY=sk-ant-test-not-a-real-key-000000\n")
        self.pdir = E.setup_lab_sandbox(self.root)
        os.makedirs(os.path.join(self.root, "kb"), exist_ok=True)
        for sub in ("sessions", ".gateway", "service", "strix"):
            os.makedirs(os.path.join(self.pdir, sub), exist_ok=True)
        write_go(os.path.join(self.pdir, ".gateway"), os.path.join(self.pdir, "scope.yaml"), "strix docker test")
        self.files = ["-f", os.path.join(ROOT, "deploy", "docker-compose.strix.yml"),
                      "-f", os.path.join(ROOT, "sandbox", "strix-test.yml")]
        sock_gid = str(os.stat("/var/run/docker.sock").st_gid)
        self.env = dict(os.environ, EVA_PROGRAM=PROGRAM, EVA_PROGRAMS_DIR=os.path.join(self.root, "programs"),
                        EVA_CONFIG_DIR=self.config, EVA_KB_DIR=os.path.join(self.root, "kb"), EVA_EVERY="60s", EVA_UID=str(os.getuid()),
                        EVA_GID=str(os.getgid()), EVA_DOCKER_GID=sock_gid, EVA_TOOLS_SUBNET=SUBNET,
                        STRIX_IMAGE="eva-strix-test/not-pulled:none")

    def tearDown(self):
        subprocess.run(["docker", "rm", "-f", "eva-toolbox-probe", "eva-leftover-sandbox"], capture_output=True)
        subprocess.run(self.compose(["down", "-v", "--remove-orphans", "-t", "5"]), env=self.env,
                       capture_output=True, cwd=tempfile.gettempdir())
        subprocess.run(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", self.root], capture_output=True)
        shutil.rmtree(self.root, ignore_errors=True)

    def compose(self, args):
        return ["docker", "compose", "-p", PROJECT] + self.files + args

    def sh(self, args, check=True):
        p = subprocess.run(self.compose(args), env=self.env, capture_output=True, text=True,
                           cwd=tempfile.gettempdir())
        if check and p.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed:\n{p.stdout}\n{p.stderr}")
        return p

    def cid(self, service):
        return self.sh(["ps", "-q", service]).stdout.strip()

    def inspect(self, ref, fmt):
        return subprocess.run(["docker", "inspect", "--format", fmt, ref], capture_output=True,
                              text=True).stdout.strip()

    def ip(self, service):
        return self.inspect(self.cid(service), "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}").split()[0]

    def test_sandbox_cannot_bypass_gateway_and_runner_service(self):
        self.sh(["up", "-d", "--wait", "gateway", "lab", "evil"])
        # 1. a stand-in sandbox on the tools network, as Strix starts it (no published ports)
        p = subprocess.run(["docker", "run", "--name", "eva-toolbox-probe", "--network", NET,
                            "-e", f"LAB_IP={self.ip('lab')}", "-e", f"EVIL_IP={self.ip('evil')}",
                            "-v", f"{os.path.join(ROOT, 'tests')}:/tests:ro", "--entrypoint", "python",
                            "eva:dev", "/tests/toolbox_probe.py"], capture_output=True, text=True, timeout=240)
        print("\n" + "\n".join("    " + ln for ln in p.stdout.splitlines()))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        rows = [json.loads(ln) for ln in p.stdout.splitlines() if ln.startswith("{")]
        self.assertEqual(len(rows), 14)
        with open(os.path.join(self.pdir, "logs", "gateway.log"), encoding="utf-8") as fh:
            log = fh.read()
        self.assertIn("refused (toolbox network)", log)
        self.assertIn("REFUSED CONNECT", log)
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "toolbox", "eva-ca.crt")))

        # 2. the Strix runner service
        self.sh(["up", "-d", "strix"])
        plan = self.sh(["exec", "-T", "strix", "python", "-m", "eva", "--root", "/data", "strix", PROGRAM,
                        "--plan-only", "--", "--scan-mode", "quick"], check=False)
        print("    eva strix --plan-only inside the runner:", plan.returncode, plan.stderr.strip()[-300:])
        self.assertEqual(plan.returncode, 0, plan.stdout + plan.stderr)
        got = json.loads(plan.stdout)
        self.assertEqual(got["env"]["STRIX_DOCKER_SANDBOX_NETWORK"], NET)
        self.assertEqual(got["env"]["LLM_API_BASE"], "http://eva-api:8080/v1/provider/claude")
        self.assertNotIn("sk-ant-test", plan.stdout)
        self.assertIn("http://lab:8000/", got["argv"])
        checks = ("import socket, urllib.request as u, json, docker\n"
                  "from strix.runtime.docker_client import _eva_lock_network, SandboxNetworkLockError\n"
                  "out = {}\n"
                  "out['api'] = json.load(u.urlopen('http://eva-api:8080/v1/health', timeout=5)).get('ok')\n"
                  "try:\n    socket.create_connection(('1.1.1.1', 443), timeout=4); out['internet'] = 'reached'\n"
                  "except OSError as e:\n    out['internet'] = 'blocked'\n"
                  "c = docker.from_env(); kw = {'ports': {'48080/tcp': ('127.0.0.1', None)}, 'network_mode': 'host'}\n"
                  f"import os; os.environ['STRIX_DOCKER_SANDBOX_NETWORK'] = '{NET}'\n"
                  "_eva_lock_network(c, kw); out['tools_net'] = kw\n"
                  "os.environ['STRIX_DOCKER_SANDBOX_NETWORK'] = 'bridge'\n"
                  "try:\n    _eva_lock_network(c, {}); out['bridge'] = 'ALLOWED'\n"
                  "except SandboxNetworkLockError as e:\n    out['bridge'] = 'refused: ' + str(e)[:120]\n"
                  "print(json.dumps(out))\n")
        r = self.sh(["exec", "-T", "strix", "python", "-c", checks], check=False)
        print("    inside the runner:", r.stdout.strip(), r.stderr.strip()[-500:])
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["api"], True)
        self.assertEqual(out["internet"], "blocked")
        self.assertEqual(out["tools_net"], {"network": NET})
        self.assertTrue(out["bridge"].startswith("refused"), out["bridge"])

        # 3. the service: healthy, a scan attempt that cannot start (no sandbox image here) backs off,
        #    SIGKILL is recovered by Docker
        strix = self.cid("strix")
        end, health = time.time() + 200, ""
        while time.time() < end:
            health = self.inspect(strix, "{{.State.Health.Status}}")
            if health == "healthy":
                break
            time.sleep(3)
        st = SV.read_state(self.pdir)
        print(f"    runner health {health}; service {st.get('status')}: {str(st.get('reason'))[:160]}")
        self.assertEqual(health, "healthy")
        self.assertIn(st.get("status"), ("running", "backing_off", "waiting"))
        pid = self.inspect(strix, "{{.State.Pid}}")
        before = int(self.inspect(strix, "{{.RestartCount}}") or 0)
        k = subprocess.run(["kill", "-9", pid], capture_output=True, text=True)
        if k.returncode != 0:
            k = subprocess.run(["sudo", "-n", "kill", "-9", pid], capture_output=True, text=True)
        self.assertEqual(k.returncode, 0, k.stderr)
        end, after = time.time() + 90, before
        while time.time() < end:
            after = int(self.inspect(strix, "{{.RestartCount}}") or 0)
            if after > before and self.inspect(strix, "{{.State.Running}}") == "true":
                break
            time.sleep(1)
        print(f"    after SIGKILL: restart count {before} -> {after}")
        self.assertGreater(after, before)
        log = self.sh(["logs", "--no-color", "strix"]).stdout
        self.assertNotIn("sk-ant-test", log)

        # 4. deploy/eva-vps.sh down (what eva@.service runs on stop): the services stop and a
        #    sandbox container that a scan left on the tools network is removed
        subprocess.run(["docker", "run", "-d", "--name", "eva-leftover-sandbox", "--network", NET,
                        "--entrypoint", "python", "eva:dev", "-c", "import time; time.sleep(600)"],
                       capture_output=True, check=True, env=self.env)
        down = subprocess.run(["bash", os.path.join(ROOT, "deploy", "eva-vps.sh"), "down", PROGRAM],
                              env=dict(self.env, EVA_COMPOSE_PROJECT=PROJECT, EVA_ENGINE="strix"),
                              capture_output=True, text=True, timeout=300)
        print("    eva-vps.sh down:", down.returncode, down.stderr.strip()[-300:])
        self.assertEqual(down.returncode, 0, down.stdout + down.stderr)
        left = subprocess.run(["docker", "ps", "-a", "-q", "--filter", "name=eva-leftover-sandbox"],
                              capture_output=True, text=True).stdout.strip()
        running = self.sh(["ps", "-q", "--status", "running", "strix", "gateway"]).stdout.strip()
        print(f"    after down: leftover sandbox {'still there' if left else 'removed'}; "
              f"strix/gateway running: {'yes' if running else 'no'}")
        self.assertEqual(left, "")
        self.assertEqual(running, "")


if __name__ == "__main__":
    unittest.main()
