"""Phase 15: EVA's browser drives your own Chrome over the DevTools Protocol
(eva/browser/cdp.py), with no Playwright.

No Chrome can be installed in this build environment, so these tests start
fake_chrome.py in its place: a separate process that speaks the DevTools
Protocol over a real local WebSocket, pauses every request for EVA to answer,
keeps a cookie jar and reports an iframe. The tests check EVA's side for real:
the launcher, the WebSocket client, the scope lock on every request through
a real gateway and lab, cookies as placeholders, and shutdown. Chrome's own
behaviour is tested by the RealChrome classes, which run only where a Chrome
is installed (your machine or the engine image)."""

import json
import os
import stat
import sys
import tempfile
import unittest

import helpers
from eva.browser import cdp
from eva.browser.tool import GatewayBrowser, chrome_installed
from eva.engine.egress import InProcessEgress
from eva.eval.auth_lab import AuthLab
from eva.scope.gateway import Gateway
from eva.scope.model import parse_scope

HERE = os.path.dirname(os.path.abspath(__file__))


def fake_chrome(tmp: str) -> str:
    path = os.path.join(tmp, "chrome")
    with open(path, "w") as f:
        f.write(f'#!/bin/sh\nexec "{sys.executable}" "{os.path.join(HERE, "fake_chrome.py")}" "$@"\n')
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


@unittest.skipIf(os.name == "nt", "the stand-in browser is started by a shell script")
class StandIn(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eva-fakechrome-")
        self.logf = os.path.join(self.tmp, "cmds.jsonl")
        os.environ["FAKE_CHROME_LOG"] = self.logf
        self.lab = AuthLab()
        sc = helpers.base_scope(hosts=[f"127.0.0.1:{self.lab.port}"],
                                methods={"allowed": ["GET", "HEAD", "OPTIONS", "POST"], "need_approval": ["POST"]},
                                approval={"writes": "ask",
                                          "auto_approve": [{"method": "POST", "path": "/signup", "max_uses": 1},
                                                           {"method": "POST", "path": "/login", "max_uses": 1}]})
        self.pdir = helpers.make_program(sc, sessions=False)
        self.gw = Gateway(parse_scope(sc), self.pdir)
        self.b = GatewayBrowser(egress=InProcessEgress(self.gw), scope=self.gw.scope, base_url=self.lab.app_url,
                                chrome=fake_chrome(self.tmp), approval_wait=1, approval_poll=0.05)

    def tearDown(self):
        self.b.close()
        self.gw.close()
        self.lab.close()
        os.environ.pop("FAKE_CHROME_LOG", None)

    def cmds(self):
        with open(self.logf) as f:
            return [json.loads(l) for l in f]

    def test_started_like_a_person_with_no_way_out(self):
        out = self.b.open({"url": "/"})
        self.assertEqual(out["status"], 200, out)
        argv = self.cmds()[0]["argv"]
        print("\n    browser started with:", " ".join(a for a in argv if "proxy" in a or "headless" in a))
        self.assertIn("--proxy-server=http://127.0.0.1:9", argv)
        self.assertIn("--proxy-bypass-list=<-loopback>", argv)
        self.assertIn("--remote-debugging-port=0", argv)
        self.assertIn("--headless=new", argv)
        self.assertFalse(any("enable-automation" in a for a in argv))
        prof = next(a.split("=", 1)[1] for a in argv if a.startswith("--user-data-dir="))
        self.assertTrue(os.path.basename(prof).startswith("eva-chrome-"))
        ua = [c for c in self.cmds()[1:] if c["method"] == "Emulation.setUserAgentOverride"][0]["params"]["userAgent"]
        print("    user agent:", ua)
        self.assertNotIn("Headless", ua)
        fetch_on = [c["session"] for c in self.cmds()[1:] if c["method"] == "Fetch.enable"]
        print("    requests held in for:", fetch_on)
        self.assertEqual(fetch_on, ["S1", "S2"])  # the page and the iframe it reported
        proc = self.b._proc.proc
        self.b.close()
        self.assertIsNotNone(proc.poll())
        self.assertFalse(os.path.exists(prof), "the throwaway profile was removed")

    def test_pages_come_from_the_gateway_and_out_of_scope_never_leaves(self):
        out = self.b.open({"url": "/"})
        print("\n    in scope:", out["status"], out["text"][:60].strip())
        self.assertEqual(self.lab.state.hits, [("GET", "/")])
        self.assertTrue(self.b.log[-1]["evidence_id"])
        out = self.b.open({"url": "https://evil.example.com/c?x=1"})
        print("    out of scope:", out["status"], out["text"][:90].strip())
        self.assertEqual(out["status"], 403)
        self.assertIn("Refused by EVA's scope gateway", out["text"])
        self.assertEqual(self.b.call("(u) => fetch(u).then(r => r.status)", "https://evil.example.com/steal"), 403)
        self.assertTrue(all(h == ("GET", "/") for h in self.lab.state.hits))
        self.assertEqual(self.gw.evidence.refusals()[-1]["verdict"], "deny")
        self.assertEqual(self.b.open({"url": "file:///etc/passwd"})["refused"], True)
        for kind in ("image", "font", "stylesheet", "media"):
            self.assertEqual(self.b.answer(url=self.lab.app_url + "/x", resource_type=kind)["action"], "fail")

    def test_login_cookie_is_a_placeholder_and_is_sent_back(self):
        st = self.lab.state
        self.b.open({"url": "/"})
        cred = {"email": "c@mail.lab.test", "password": "chrome-pass-123"}
        self.assertEqual(self.b.post_json("/signup", cred)["status"], 201)
        st.users["c@mail.lab.test"]["verified"] = True
        self.assertEqual(self.b.post_json("/login", cred)["status"], 200)
        cookie = self.b.cookie_header("127.0.0.1")
        print("\n    the browser holds:", cookie)
        self.assertRegex(cookie, r"^sid=EVASECRET_[0-9a-f]{16}$")
        out = self.b.open({"url": "/api/me"})
        print("    and /api/me says:", out["status"], out["text"].strip()[:80])
        self.assertEqual(out["status"], 200)
        self.assertIn("c@mail.lab.test", out["text"])
        self.assertNotIn(list(st.sessions)[0].encode(), helpers.read_all_bytes(self.pdir))

    def test_large_messages_and_page_errors(self):
        self.b.open({"url": "/"})
        self.assertEqual(len(self.b.evaluate("BIG")), 200000)
        with self.assertRaises(cdp.ChromeError) as cm:
            self.b.evaluate("throw new Error('boom')")
        self.assertIn("boom", str(cm.exception))


class Finding(unittest.TestCase):
    def test_env_path_wins_and_ubuntu_snap_stub_is_skipped(self):
        tmp = tempfile.mkdtemp(prefix="eva-find-")
        stub = os.path.join(tmp, "chromium-browser")
        with open(stub, "w") as f:
            f.write("#!/bin/sh\necho 'Command requires the chromium snap'\necho 'snap install chromium'\n")
        real = os.path.join(tmp, "chrome")
        with open(real, "wb") as f:
            f.write(b"\x7fELF fake")
        old = os.environ.get("EVA_CHROME_PATH")
        try:
            os.environ["EVA_CHROME_PATH"] = stub
            self.assertNotEqual(cdp.find_chrome(), stub)
            os.environ["EVA_CHROME_PATH"] = real
            self.assertEqual(cdp.find_chrome(), real)
        finally:
            if old is None:
                os.environ.pop("EVA_CHROME_PATH", None)
            else:
                os.environ["EVA_CHROME_PATH"] = old

    def test_websocket_only_on_this_computer(self):
        with self.assertRaises(cdp.ChromeError):
            cdp.WebSocket("example.com", 9222, "/devtools/browser/x")

    def test_masking(self):
        data, mask = os.urandom(5000), b"\x01\x02\x03\x04"
        self.assertEqual(cdp._mask_fast(data, mask), bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


@unittest.skipUnless(chrome_installed(), "no Chrome here; runs on your machine or in the engine image")
class RealChrome(unittest.TestCase):
    def test_page_script_cannot_reach_out_of_scope(self):
        lab = AuthLab()
        sc = helpers.base_scope(hosts=[f"127.0.0.1:{lab.port}"])
        pdir = helpers.make_program(sc, sessions=False)
        gw = Gateway(parse_scope(sc), pdir)
        b = GatewayBrowser(egress=InProcessEgress(gw), scope=gw.scope, base_url=lab.app_url)
        try:
            out = b.open({"url": "/"})
            self.assertEqual(out["status"], 200)
            self.assertFalse(b.evaluate("navigator.webdriver"))
            self.assertNotIn("Headless", b.evaluate("navigator.userAgent"))
            self.assertEqual(b.call("(u) => fetch(u).then(r => r.status)", "https://evil.example.com/c"), 403)
            self.assertTrue(any(x["refused"] for x in b.log if "evil" in x["url"]))
        finally:
            b.close()
            gw.close()
            lab.close()


if __name__ == "__main__":
    unittest.main()
