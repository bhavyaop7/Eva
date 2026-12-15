"""Phase 15: live control of a running scan from the terminal, the dashboard and the service.

The agents engine's side (eva_core/interface/control.py) is tested with the real
coordinator in tests_core/test_eva_control.py. Here a small fake plays the scan:
it reads control.jsonl and answers in control-log.jsonl, the way that file does.
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

import helpers  # noqa: F401
from eva import live
from eva.cli import main
from eva.hunt.budget import HuntControl
from eva.service import START_FILE, Service, request_start, service_dir
from eva.ui.dashboard import Dashboard
from eva.workspace import init_program
from test_phase13_dashboard import TOKEN, Client


class FakeScan:
    """Answers control.jsonl like eva_core/interface/control.py, without a model."""

    def __init__(self, pdir):
        self.dir = live.folder(pdir)
        os.makedirs(self.dir, exist_ok=True)
        self.got = []
        self.stop = threading.Event()
        self.paused = False
        self.t = threading.Thread(target=self.loop, daemon=True)

    def write_live(self, ended=False):
        doc = {"updated": time.time(), "paused": self.paused, "root": "agent_root",
               "agents": [{"id": "agent_root", "name": "Root Agent", "parent": None, "status": "running"},
                          {"id": "agent_idor", "name": "IDOR hunter", "parent": "agent_root", "status": "waiting"}]}
        if ended:
            doc["ended"] = time.time()
        tmp = os.path.join(self.dir, "live.json.tmp")  # atomic, like the real scan
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        os.replace(tmp, os.path.join(self.dir, "live.json"))

    def loop(self):
        p = os.path.join(self.dir, "control.jsonl")
        off = os.path.getsize(p) if os.path.exists(p) else 0
        while not self.stop.is_set():
            self.write_live()
            if os.path.exists(p) and os.path.getsize(p) > off:
                with open(p, encoding="utf-8") as fh:
                    fh.seek(off)
                    data = fh.read()
                off += len(data.encode())
                for ln in data.splitlines():
                    cmd = json.loads(ln)
                    self.got.append(cmd)
                    self.paused = {"pause": True, "resume": False}.get(cmd["op"], self.paused)
                    with open(os.path.join(self.dir, "control-log.jsonl"), "a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"id": cmd["id"], "op": cmd["op"], "ok": True,
                                             "detail": f"{cmd['op']} done"}) + "\n")
            time.sleep(0.05)
        self.write_live(ended=True)

    def __enter__(self):
        self.write_live()
        self.t.start()
        return self

    def __exit__(self, *a):
        self.stop.set()
        self.t.join(2)


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.pdir = init_program(self.root, "acme")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--root", self.root, *argv])
        return rc, out.getvalue(), err.getvalue()


class TerminalControl(Base):
    def test_nothing_running_is_refused(self):
        rc, _, err = self.cli("say", "acme", "look", "at", "export")
        self.assertEqual(rc, 1)
        self.assertIn("no scan is running", err)
        rc, out, _ = self.cli("live", "acme")
        self.assertEqual(rc, 1)
        self.assertIn("no scan has run", out)

    def test_say_pause_resume_stop_reach_the_scan(self):
        with FakeScan(self.pdir) as scan:
            rc, out, _ = self.cli("say", "acme", "--agent", "IDOR hunter", "try", "the", "victim's", "invoices")
            self.assertEqual(rc, 0, out)
            self.assertIn("say done", out)
            for op in ("pause", "resume", "stop"):
                rc, out, _ = self.cli(op, "acme")
                self.assertEqual(rc, 0)
            rc, out, _ = self.cli("live", "acme")
            self.assertIn("scan running", out)
            self.assertIn("- Root Agent [running]", out)
            self.assertIn("  - IDOR hunter [waiting]", out)
        self.assertEqual([c["op"] for c in scan.got], ["say", "pause", "resume", "stop"])
        self.assertEqual(scan.got[0]["agent"], "IDOR hunter")
        self.assertEqual(scan.got[0]["text"], "try the victim's invoices")
        self.assertFalse(live.live(self.pdir)["running"])

    def test_stale_live_file_is_not_running(self):
        os.makedirs(live.folder(self.pdir))
        with open(os.path.join(live.folder(self.pdir), "live.json"), "w") as fh:
            json.dump({"updated": time.time() - 60, "agents": []}, fh)
        self.assertFalse(live.live(self.pdir)["running"])
        with self.assertRaises(live.NotRunning):
            live.send(self.pdir, "pause")

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            live.send(self.pdir, "rm", require_running=False)
        with self.assertRaises(ValueError):
            live.send(self.pdir, "say", text="  ", require_running=False)


class ClassicEngine(Base):
    def test_pause_resume_stop_map_onto_the_hunt_control(self):
        ctl = HuntControl()
        w = live.ClassicWatcher(self.pdir, ctl, poll=0.05).start()
        try:
            r = live.send(self.pdir, "pause", wait=3)
            self.assertTrue(r["ok"])
            self.assertTrue(ctl.paused)
            r = live.send(self.pdir, "say", text="hello", wait=3)
            self.assertFalse(r["ok"])
            self.assertIn("agents engine", r["detail"])
            live.send(self.pdir, "resume", wait=3)
            self.assertFalse(ctl.paused)
            live.send(self.pdir, "stop", wait=3)
            self.assertTrue(ctl.stop_requested)
        finally:
            w.close()
        self.assertFalse(live.live(self.pdir)["running"])


class StartNow(Base):
    def test_start_request_ends_the_wait(self):
        clock = [1000.0]
        svc = Service(self.root, "acme", every_s=3600, clock=lambda: clock[0],
                      sleep=lambda s: clock.__setitem__(0, clock[0] + s))
        try:
            self.assertIn("no service is running", request_start(self.pdir))
            self.assertTrue(os.path.exists(os.path.join(service_dir(self.pdir), START_FILE)))
            svc._wait(3600, "test")
            self.assertLess(clock[0], 1010)  # woke at once
            self.assertFalse(os.path.exists(os.path.join(service_dir(self.pdir), START_FILE)))
            svc._wait(5, "test")
            self.assertGreaterEqual(clock[0], 1005)
        finally:
            svc.close()


class DashboardLive(Base):
    def setUp(self):
        super().setUp()
        self.d = Dashboard(self.root, port=0, token=TOKEN).start()
        self.c = Client(self.d.port)
        self.c.req("GET", "/?token=" + TOKEN)

    def tearDown(self):
        self.d.close()
        super().tearDown()

    def csrf(self, page):
        import re
        return re.search(r"name='csrf' value='([^']+)'", page).group(1)

    def test_live_panel_and_controls(self):
        st, page, _ = self.c.req("GET", "/p/acme")
        self.assertEqual(st, 200)
        self.assertIn("Live scan", page)
        self.assertIn("Start hunt now", page)
        tok = self.csrf(page)
        st, _, h = self.c.req("POST", "/p/acme/start", body=urlencode({"csrf": tok}))
        self.assertEqual(st, 303)
        _, page, _ = self.c.req("GET", "/p/acme")
        self.assertIn("no service is running", page)
        with FakeScan(self.pdir) as scan:
            _, page, _ = self.c.req("GET", "/p/acme")
            self.assertIn("IDOR hunter", page)
            self.assertIn("Stop scan", page)
            st, _, _ = self.c.req("POST", "/p/acme/control",
                                  body=urlencode({"csrf": tok, "op": "say", "text": "look at <b>export</b>",
                                                  "agent": "agent_idor"}))
            self.assertEqual(st, 303)
            st, _, _ = self.c.req("POST", "/p/acme/control", body=urlencode({"csrf": "x" * 30, "op": "stop"}))
            self.assertEqual(st, 403)
            st, _, _ = self.c.req("POST", "/p/acme/control", body=urlencode({"csrf": tok, "op": "nuke"}))
            self.assertEqual(st, 400)
            _, page, _ = self.c.req("GET", "/p/acme")
            self.assertIn("say done", page)
        self.assertEqual([(c["op"], c.get("agent")) for c in scan.got], [("say", "agent_idor")])
        self.assertEqual(scan.got[0]["text"], "look at <b>export</b>")

    def test_read_only_has_no_controls(self):
        d2 = Dashboard(self.root, port=0, token=TOKEN, read_only=True).start()
        try:
            c = Client(d2.port)
            c.req("GET", "/?token=" + TOKEN)
            _, page, _ = c.req("GET", "/p/acme")
            self.assertNotIn("Start hunt now", page)
            st, _, _ = c.req("POST", "/p/acme/start", body=urlencode({"csrf": self.csrf(page)}))
            self.assertEqual(st, 403)
        finally:
            d2.close()


if __name__ == "__main__":
    unittest.main()
