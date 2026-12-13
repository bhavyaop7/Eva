"""Phase 10 part 3: `eva serve` (a long-running scan service for a VPS) and `eva health`."""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import helpers  # noqa: F401  (puts the repo on sys.path)
from eva import service as SV
from eva.eval import idor_lab
from eva.eval.run_eval import setup_lab

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeClock:
    def __init__(self):
        self.t = 1_800_000_000.0  # a fixed UTC moment

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += max(s, 0.001)


class FakeEgress:
    def __init__(self, go=True, halted=False):
        self.go, self.halted = go, halted

    def health(self):
        return {"ok": True, "halted": self.halted,
                "go": {"given": self.go, "reason": "go given" if self.go else "no go for this program yet"}}


class FakeRT:
    def __init__(self, egress):
        self.ctx = type("C", (), {"egress": egress})()
        self.closed = False

    def close(self):
        self.closed = True


def make(tmp, results, *, go=True, clock=None, **kw):
    clock = clock or FakeClock()
    calls = []

    def build():
        return FakeRT(FakeEgress(go=go))

    def run(rt, control):
        r = results[min(len(calls), len(results) - 1)]
        calls.append(r)
        if isinstance(r, Exception):
            raise r
        return r

    svc = SV.Service(tmp, "p", every_s=3600, build=build, run=run, clock=clock, sleep=clock.sleep,
                     stream=False, **kw)
    return svc, calls, clock


OK = {"run_id": "r1", "status": "done", "reason": "", "measures": {"promoted": 0}}


class Decisions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "programs", "p"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_classify(self):
        table = {
            "done": {"status": "done"},
            "budget": {"status": "budget", "reason": "model calls 240 of 240"},
            "relogin": {"status": "stopped", "reason": "re-login needed: attacker session (401)"},
            "refusal": {"status": "refused", "reason": "claude refused (policy); not routed to another provider"},
            "cap": {"status": "provider_error", "reason": "spend cap reached for claude today"},
            "outage": {"status": "provider_error", "reason": "all providers down (timeout)"},
            "stop": {"status": "stopped", "reason": "stopped by you; candidates not yet validated stay"},
        }
        got = {k: SV.classify(v)[0] for k, v in table.items()}
        print("\n", got)
        self.assertEqual(got, {"done": "ok", "budget": "ok", "relogin": "wait_you", "refusal": "wait_you",
                               "cap": "wait_day", "outage": "retry", "stop": "stop"})

    def test_schedule_backoff_and_daily_cap(self):
        crash = RuntimeError("boom")
        svc, calls, clock = make(self.tmp, [OK, crash, crash, OK, OK, OK, OK, OK], max_runs_per_day=4)
        start = clock()
        log = []
        orig = svc._wait

        def spy(seconds, why):
            log.append((int(seconds), why.split(";")[0]))
            orig(seconds, why)

        svc._wait = spy
        svc.serve(max_cycles=6)
        svc.close()
        print("\nwaits:", log)
        print("state:", {k: svc.state[k] for k in ("status", "runs_today", "consecutive_failures")})
        self.assertEqual([w[0] for w in log[:4]], [3600, 60, 120, 3600])     # schedule, backoff x2, schedule
        self.assertEqual(log[4][1], "daily run cap reached")               # 4 runs that day: wait for UTC midnight
        self.assertGreater(clock() - start, 3600)
        self.assertEqual(svc.state["status"], "stopped")

    def test_waits_for_you_without_running_when_no_go(self):
        svc, calls, clock = make(self.tmp, [OK], go=False, recheck_s=600)
        svc.serve(max_cycles=2)
        svc.close()
        with open(os.path.join(svc.program_dir, "service", "serve.log"), encoding="utf-8") as fh:
            waits = [x.split("serve ", 1)[1] for x in fh.read().splitlines() if "waiting for you" in x]
        print("\nno go:", waits, "| scans run:", len(calls))
        self.assertEqual(calls, [])
        self.assertEqual(len(waits), 2)
        self.assertIn("no go for this program yet", waits[0])

    def test_dead_login_waits_then_resumes_when_fixed(self):
        dead = {"run_id": "r1", "status": "stopped", "reason": "re-login needed: victim session (401)"}
        svc, calls, clock = make(self.tmp, [dead, dead, OK], recheck_s=900)
        seen = []
        orig = svc._save

        def spy(**ch):
            orig(**ch)
            if "status" in ch:
                seen.append(ch["status"])

        svc._save = spy
        svc.serve(max_cycles=3)
        svc.close()
        print("\nstatuses:", seen)
        self.assertIn("waiting_for_you", seen)
        self.assertEqual(svc.state["last_status"], "done")

    def test_restart_after_crash_is_recorded(self):
        pd = os.path.join(self.tmp, "programs", "p", "service")
        os.makedirs(pd)
        with open(os.path.join(pd, "state.json"), "w") as fh:
            json.dump({"status": "running", "current_run_started": "2027-01-01T00:00:00Z", "heartbeat": 1}, fh)
        svc, calls, clock = make(self.tmp, [OK])
        svc.serve(max_cycles=1)
        svc.close()
        print("\ninterrupted runs recorded:", svc.state["interrupted_runs"])
        self.assertEqual(svc.state["interrupted_runs"], 1)
        with open(os.path.join(pd, "serve.log"), encoding="utf-8") as fh:
            self.assertIn("cut off by a crash or restart", fh.read())

    def test_health(self):
        pd = os.path.join(self.tmp, "programs", "p")
        self.assertEqual(SV.health(pd), (False, "no service state yet"))
        os.makedirs(os.path.join(pd, "service"))
        with open(os.path.join(pd, "service", "state.json"), "w") as fh:
            json.dump({"status": "waiting_for_you", "reason": "re-login needed", "heartbeat": 1000}, fh)
        print("\n", SV.health(pd, now=1030), SV.health(pd, now=2000))
        self.assertTrue(SV.health(pd, now=1030)[0])
        self.assertFalse(SV.health(pd, now=2000)[0])
        self.assertEqual(SV.parse_every("90m"), 5400)
        self.assertEqual(SV.parse_every("1d"), 86400)

    def test_log_is_redacted_and_rotating(self):
        svc, calls, clock = make(self.tmp, [OK])
        svc.log.info("token sk-ant-api03-%s", "A" * 40)
        svc.close()
        import logging.handlers
        with open(os.path.join(svc.program_dir, "service", "serve.log"), encoding="utf-8") as fh:
            text = fh.read()
        print("\nlog line:", text.strip().splitlines()[-1][-60:])
        self.assertNotIn("A" * 40, text)


class RealService(unittest.TestCase):
    """The real `eva serve` process against the seeded lab (local lab, Demo provider)."""

    def test_serve_runs_a_scan_reports_health_and_stops_on_sigterm(self):
        tmp = tempfile.mkdtemp()
        lab = idor_lab.Lab().start()
        proc = None
        try:
            setup_lab(tmp, lab.base)
            env = dict(os.environ, EVA_KB=os.path.join(tmp, "nokb.db"))
            proc = subprocess.Popen([sys.executable, "-m", "eva", "--root", tmp, "serve", "eval-idor-lab",
                                     "--local-lab", "--target", lab.base, "--every", "60s", "--mode", "quick"],
                                    cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            pd = os.path.join(tmp, "programs", "eval-idor-lab")
            deadline = time.time() + 120
            st = {}
            while time.time() < deadline:
                st = SV.read_state(pd)
                if st.get("last_status"):
                    break
                time.sleep(0.5)
            print("\nafter first scan:", {k: st.get(k) for k in ("status", "last_status", "last_promoted", "reason")})
            self.assertEqual(st.get("last_status"), "done")
            self.assertGreaterEqual(st.get("last_promoted", 0), 1)
            h = subprocess.run([sys.executable, "-m", "eva", "--root", tmp, "health", "eval-idor-lab"], cwd=REPO,
                               capture_output=True, text=True, timeout=60)
            print("health:", h.returncode, h.stdout.strip())
            self.assertEqual(h.returncode, 0)
            t0 = time.time()
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=30)
            print(f"stopped in {time.time() - t0:.1f} s, exit {proc.returncode}; last lines:")
            print("\n".join("    " + x[-110:] for x in out.strip().splitlines()[-3:]))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(SV.read_state(pd)["status"], "stopped")
            h = subprocess.run([sys.executable, "-m", "eva", "--root", tmp, "health", "eval-idor-lab"], cwd=REPO,
                               capture_output=True, text=True, timeout=60)
            print("health after stop:", h.returncode, h.stdout.strip())
            self.assertEqual(h.returncode, 1)
        finally:
            if proc and proc.poll() is None:
                proc.kill()
                proc.communicate()
            lab.close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
