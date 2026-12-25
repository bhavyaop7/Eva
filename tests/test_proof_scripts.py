"""Proof scripts (eva/proof.py): attack run plus control run, decided by code.

Unit tests use a stand-in for `docker run`; ProofInDocker runs real containers: a throwaway
proof container of eva:dev on an internal network whose only other member is a stand-in for the
gateway's proxy, so the flags, the proxy settings and the two runs are checked for real.
"""

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest

import helpers  # noqa: F401
from eva import proof
from eva.agentfindings import import_run
from eva.hunt.db import HuntDB


def cp(code=0, out="", err=""):
    return subprocess.CompletedProcess([], code, out, err)


class Verdict(unittest.TestCase):
    def test_proven_only_when_attack_marks_and_control_does_not(self):
        self.assertEqual(proof.verdict({"exit": 0, "stdout": "EVA-PROOF-OK"}, {"exit": 1, "stdout": "no"})[0], "proven")
        self.assertEqual(proof.verdict({"exit": 0, "stdout": "EVA-PROOF-OK"}, {"exit": 0, "stdout": "x EVA-PROOF-OK"})[0],
                         "not_proven")
        self.assertEqual(proof.verdict({"exit": 1, "stdout": "EVA-PROOF-OK"}, {"exit": 1, "stdout": ""})[0], "not_proven")
        self.assertEqual(proof.verdict({"exit": 0, "stdout": ""}, {"exit": 0, "stdout": ""})[0], "not_proven")
        self.assertEqual(proof.verdict({"timed_out": True}, {"exit": 0, "stdout": ""})[0], "inconclusive")
        self.assertEqual(proof.verdict({"error": "boom"}, {"exit": 0})[0], "inconclusive")


class Runner(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.tmp = tempfile.mkdtemp()
        self.ca = os.path.join(self.tmp, "eva-ca.crt")
        open(self.ca, "w").write("-----BEGIN CERTIFICATE-----\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def runner(self, answers):
        def execute(cmd, timeout, data):
            self.calls.append((cmd, data))
            return answers["control" if cmd[-1] == "control" else "attack"]
        return proof.ProofRunner(network="eva-tools", proxy="gateway:8081", ca_file=self.ca, execute=execute)

    def test_two_locked_down_runs(self):
        r = self.runner({"attack": cp(0, "saw victim email\nEVA-PROOF-OK\n"), "control": cp(1, "own object only\n")})
        rec = r.run("print('x')\n")
        self.assertEqual(rec["outcome"], "proven")
        self.assertEqual(len(self.calls), 2)
        (attack, data), (control, _) = self.calls
        self.assertEqual(data, "print('x')\n")  # the script goes in on stdin
        self.assertEqual(control[-1], "control")
        self.assertEqual(attack[-1], "proof")
        for flag in ("--rm", "-i", "--read-only", "no-new-privileges"):
            self.assertIn(flag, attack)
        self.assertEqual(attack[attack.index("--network") + 1], "eva-tools")
        self.assertEqual(attack[attack.index("--cap-drop") + 1], "ALL")
        self.assertEqual(attack[attack.index("--user") + 1], "10001:10001")
        self.assertIn("HTTPS_PROXY=http://gateway:8081", attack)
        self.assertIn("SSL_CERT_FILE=/tmp/eva-ca.crt", attack)
        self.assertIn("EVA_CA_PEM", attack)  # passed by name: its value is not on the command line
        self.assertNotIn("--mount", attack)
        self.assertNotIn("-v", attack)
        self.assertIn('exec python3 -I - "$@"', attack[attack.index("-c") + 1])

    def test_control_that_also_marks_is_not_proof(self):
        r = self.runner({"attack": cp(0, "EVA-PROOF-OK"), "control": cp(0, "EVA-PROOF-OK")})
        rec = r.run("print('EVA-PROOF-OK')")
        self.assertEqual(rec["outcome"], "not_proven")
        self.assertIn("control run printed the marker", rec["reason"])

    def test_empty_and_huge_scripts_do_not_run(self):
        r = self.runner({})
        self.assertEqual(r.run("   ")["outcome"], "no_script")
        self.assertEqual(r.run("x" * (proof.MAX_SCRIPT + 1))["outcome"], "inconclusive")
        self.assertEqual(self.calls, [])

    def test_docker_failure_is_inconclusive(self):
        r = self.runner({"attack": cp(125, "", "Unable to find image"), "control": cp(125, "", "no")})
        self.assertEqual(r.run("print(1)")["outcome"], "inconclusive")

    def test_from_env_needs_the_tools_network(self):
        with self.assertRaises(proof.ProofUnavailable):
            proof.ProofRunner.from_env(self.tmp, {})
        with self.assertRaises(proof.ProofUnavailable):
            proof.ProofRunner.from_env(self.tmp, {"EVA_TOOLS_NETWORK": "n", "EVA_GATEWAY_PROXY": "nohostport"})
        r = proof.ProofRunner.from_env(self.tmp, {"EVA_TOOLS_NETWORK": "n", "EVA_GATEWAY_PROXY": "gw:8081",
                                                  "EVA_SANDBOX_CA": self.ca, "EVA_PROOF_TIMEOUT": "30"})
        self.assertEqual((r.network, r.proxy, r.ca_file, r.timeout, r.image), ("n", "gw:8081", self.ca, 30, "eva:dev"))

    def test_save_and_retest(self):
        pdir = os.path.join(self.tmp, "prog")
        r = self.runner({"attack": cp(0, "EVA-PROOF-OK"), "control": cp(0, "")})
        proof.save(pdir, "c-1", "print(1)\n", r.run("print(1)\n"))
        r2 = self.runner({"attack": cp(0, "gone"), "control": cp(0, "")})
        res = proof.retest(pdir, r2)
        self.assertEqual(res, [{"candidate_id": "c-1", "result": "not reproduced",
                                "reason": res[0]["reason"]}])
        hist = json.load(open(os.path.join(pdir, "proofs", "c-1", "runs.json")))
        self.assertEqual([h["outcome"] for h in hist], ["proven", "not_proven"])
        self.assertTrue(hist[1]["retest"])
        self.assertEqual(len(os.listdir(os.path.join(pdir, "retest"))), 1)


class FakeValidator:
    def validate(self, cand):
        return {"verdict": "not_reproduced", "control_ok": False, "reason": "the built-in check saw nothing"}


class ImportWithProof(unittest.TestCase):
    """An agent report of a class EVA has no validator for becomes validated only through its proof."""

    def setUp(self):
        from eva.eval import run_eval as E
        self.root = tempfile.mkdtemp(prefix="eva-proofimp-")
        self.pdir = E.setup_lab_sandbox(self.root)
        from eva.scope.model import load_scope
        self.scope = load_scope(os.path.join(self.pdir, "scope.yaml"))
        self.run_dir = os.path.join(self.pdir, "agents", "eva_runs", "run-1")
        os.makedirs(os.path.join(self.run_dir, "vulnerabilities"))
        from eva.agentrun import scope_targets
        self.base = next(iter(scope_targets(self.scope)))

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _report(self, rid, script, title="SSTI in the greeting"):
        rep = {"id": rid, "title": title, "severity": "high", "cwe": "CWE-1336",
               "endpoint": self.base.rstrip("/") + "/api/greet?name=x", "method": "GET",
               "impact": "code runs on the server", "poc_script_code": script}
        path = os.path.join(self.run_dir, "vulnerabilities.json")
        reps = json.load(open(path)) if os.path.exists(path) else []
        with open(path, "w") as fh:
            json.dump(reps + [rep], fh)

    def _import(self, answers):
        calls = []

        def execute(cmd, timeout, data):
            calls.append(cmd)
            return answers["control" if cmd[-1] == "control" else "attack"]
        runner = proof.ProofRunner(network="n", proxy="gw:8081", execute=execute)
        db = HuntDB(os.path.join(self.pdir, "hunt.db"))
        try:
            return import_run(self.pdir, self.scope, db, self.run_dir, make_validator=lambda b: FakeValidator(),
                              proof_runner=runner), calls
        finally:
            db.close()

    def test_proven_report_is_validated_and_drafted(self):
        self._report("v1", "import urllib.request\nprint('EVA-PROOF-OK')\n")
        res, calls = self._import({"attack": cp(0, "49 seen\nEVA-PROOF-OK"), "control": cp(1, "7*7 stays text")})
        if not res or res[0].get("status") == "skipped":
            self.skipTest(f"lab report not importable here: {res}")
        self.assertEqual(res[0]["status"], "validated", res)
        cid = res[0]["candidate_id"]
        self.assertEqual(len(calls), 2)
        self.assertTrue(os.path.isfile(os.path.join(self.pdir, "proofs", cid, "proof.py")))
        draft = open(os.path.join(self.pdir, "review", cid + ".md")).read()
        self.assertIn("EVA-PROOF-OK", draft)
        self.assertIn("python3 proof.py control", draft)
        rec = json.load(open(os.path.join(self.pdir, "findings", cid + ".json")))
        self.assertEqual(rec["validation"]["method"], "proof_script")

    def test_failed_control_stays_unproven(self):
        self._report("v2", "print('EVA-PROOF-OK')\n")
        res, _ = self._import({"attack": cp(0, "EVA-PROOF-OK"), "control": cp(0, "EVA-PROOF-OK")})
        if not res or res[0].get("status") == "skipped":
            self.skipTest(f"lab report not importable here: {res}")
        self.assertEqual(res[0]["status"], "unconfirmed")
        self.assertIn("proof script not proven", res[0]["reason"])
        self.assertFalse(os.path.exists(os.path.join(self.pdir, "review", res[0]["candidate_id"] + ".md")))


def docker_ok() -> bool:
    if os.environ.get("EVA_SKIP_DOCKER") or not shutil.which("docker"):
        return False
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        return False
    return subprocess.run(["docker", "image", "inspect", "eva:dev"], capture_output=True).returncode == 0


FAKE_PROXY = textwrap.dedent('''
    import http.server
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            who = self.headers.get("X-Eva-Session", "")
            body = b"victim@example.test" if self.path.endswith("/orders/2") and who == "attacker" else b"own data"
            if self.path.endswith("/orders/1"):
                body = b"attacker@example.test"
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass
    http.server.ThreadingHTTPServer(("0.0.0.0", 8081), H).serve_forever()
''')

SCRIPT = textwrap.dedent('''
    import sys, urllib.request
    control = len(sys.argv) > 1 and sys.argv[1] == "control"
    oid = "1" if control else "2"
    req = urllib.request.Request("http://shop.example.test/api/orders/" + oid, headers={"X-Eva-Session": "attacker"})
    body = urllib.request.urlopen(req, timeout=10).read().decode()
    print("got", body)
    if "victim@example.test" in body:
        print("EVA-PROOF-OK")
    # a write to the filesystem must fail: the container is read-only
    try:
        open("/usr/eva-x", "w")
        print("WROTE")
    except OSError:
        print("read-only ok")
    import os
    if open(os.environ["SSL_CERT_FILE"]).read().startswith("-----BEGIN CERTIFICATE-----"):
        print("ca ok")
''')


@unittest.skipUnless(docker_ok(), "Docker or the eva:dev image is not available: proof Docker test NOT RUN")
class ProofInDocker(unittest.TestCase):
    NET = "eva-prooftest-net"

    def setUp(self):
        subprocess.run(["docker", "rm", "-f", "eva-prooftest-gw"], capture_output=True)
        subprocess.run(["docker", "network", "rm", self.NET], capture_output=True)
        subprocess.run(["docker", "network", "create", "--internal", self.NET], check=True, capture_output=True)
        self.tmp = tempfile.mkdtemp()
        os.chmod(self.tmp, 0o755)
        p = os.path.join(self.tmp, "proxy.py")
        open(p, "w").write(FAKE_PROXY)
        os.chmod(p, 0o644)
        subprocess.run(["docker", "run", "-d", "--name", "eva-prooftest-gw", "--network", self.NET,
                        "--network-alias", "gateway", "-v", f"{self.tmp}:/s:ro", "--entrypoint", "python3",
                        "eva:dev", "/s/proxy.py"], check=True, capture_output=True)
        time.sleep(2)

    def tearDown(self):
        subprocess.run(["docker", "rm", "-f", "eva-prooftest-gw"], capture_output=True)
        subprocess.run(["docker", "network", "rm", self.NET], capture_output=True)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_real_containers(self):
        ca = os.path.join(self.tmp, "ca.crt")
        open(ca, "w").write("-----BEGIN CERTIFICATE-----\nnot a real one\n-----END CERTIFICATE-----\n")
        r = proof.ProofRunner(network=self.NET, proxy="gateway:8081", timeout=30, ca_file=ca)
        rec = r.run(SCRIPT)
        print("\n[proof attack run]", rec["attack_run"].get("stdout"), rec["attack_run"].get("stderr")[-300:])
        print("[proof control run]", rec["control_run"].get("stdout"))
        self.assertEqual(rec["outcome"], "proven", rec)
        self.assertIn("read-only ok", rec["attack_run"]["stdout"])
        self.assertIn("ca ok", rec["attack_run"]["stdout"])
        self.assertNotIn("WROTE", rec["attack_run"]["stdout"])
        # no route out except the proxy: a direct connection with the proxy unset fails
        direct = proof.ProofRunner(network=self.NET, proxy="gateway:8081", timeout=20)
        rec2 = direct.run("import urllib.request,os\nos.environ.pop('HTTP_PROXY',None);os.environ.pop('http_proxy',None)\n"
                          "try:\n urllib.request.urlopen('http://1.1.1.1/', timeout=5)\n print('EVA-PROOF-OK')\n"
                          "except Exception as e:\n print('blocked', type(e).__name__)\n")
        print("[direct]", rec2["attack_run"].get("stdout"))
        self.assertNotIn("EVA-PROOF-OK", rec2["attack_run"]["stdout"])


if __name__ == "__main__":
    unittest.main()
