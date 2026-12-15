"""Phase 11: the gateway's forward-proxy mode, the toolbox's only exit.

Real TLS on both sides: a tool (urllib here, curl in the toolbox) trusts only
EVA's CA; the gateway trusts only the lab's own CA upstream.
"""

import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from helpers import ATTACKER_BEARER, base_scope, make_program
from labserver import LAB_JWT, SERVER_COOKIE, Lab

from eva.scope.gateway import Gateway
from eva.scope.mitm import CertAuthority, CertError
from eva.scope.model import parse_scope
from eva.scope.proxy import make_proxy_server

HAVE_OPENSSL = shutil.which("openssl") is not None
_SAVED_ENV: dict = {}


def setUpModule():
    # urllib skips a proxy for hosts in no_proxy (127.0.0.1 on many machines); the
    # toolbox has no such list, so take it out here to test the real path.
    for k in ("no_proxy", "NO_PROXY"):
        if k in os.environ:
            _SAVED_ENV[k] = os.environ.pop(k)


def tearDownModule():
    os.environ.update(_SAVED_ENV)


def _lab_tls(folder: str) -> tuple[str, str, str]:
    """A CA of the lab's own, and a server certificate for 127.0.0.1 signed by it."""
    def run(*a):
        subprocess.run(["openssl", *a], cwd=folder, check=True, capture_output=True)
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", "labca.key", "-out", "labca.crt", "-days", "2", "-subj", "/CN=lab ca",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=127.0.0.1")
    with open(os.path.join(folder, "ext.cnf"), "w") as f:
        f.write("subjectAltName=IP:127.0.0.1\n")
    run("x509", "-req", "-in", "srv.csr", "-CA", "labca.crt", "-CAkey", "labca.key", "-CAcreateserial",
        "-days", "2", "-extfile", "ext.cnf", "-out", "srv.crt")
    return (os.path.join(folder, "labca.crt"), os.path.join(folder, "srv.crt"), os.path.join(folder, "srv.key"))


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class ProxyMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eva-tls-")
        labca, crt, key = _lab_tls(self.tmp)
        self.lab = Lab("https-lab")
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(crt, key)
        self.lab.server.socket = sctx.wrap_socket(self.lab.server.socket, server_side=True)
        self.lab.start()
        self.plain = Lab("plain-lab").start()
        self.other = Lab("out-of-scope").start()
        scope = base_scope(hosts=[f"127.0.0.1:{self.lab.port}", f"127.0.0.1:{self.plain.port}"],
                           approval={"writes": "ask"})  # these tests cover the ask path
        self.dir = make_program(scope)
        self.gw = Gateway(parse_scope(scope), self.dir, upstream_cafile=labca)
        self.ca = CertAuthority(os.path.join(self.dir, ".gateway", "ca"), os.path.join(self.dir, "toolbox"),
                                ["127.0.0.1"], ip_hosts=True)
        self.srv = make_proxy_server(self.gw, self.ca)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        proxy = f"http://127.0.0.1:{self.srv.server_address[1]}"
        tool_ctx = ssl.create_default_context(cafile=self.ca.public_cert)  # the tool trusts EVA's CA only
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                                  urllib.request.HTTPSHandler(context=tool_ctx))

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        for lab in (self.lab, self.plain, self.other):
            lab.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fetch(self, url, method="GET", data=None, headers=None):
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with self.opener.open(req, timeout=15) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def https(self, path):
        return f"https://127.0.0.1:{self.lab.port}{path}"

    def test_https_in_scope_goes_through_with_evidence_and_required_headers(self):
        code, hdrs, body = self.fetch(self.https("/hello"))
        self.assertEqual(code, 200, body)
        self.assertEqual(body, b"ok from https-lab /hello")
        eid = hdrs.get("X-Eva-Evidence")
        self.assertTrue(eid)
        rec = self.gw.evidence.get(eid)
        self.assertEqual(rec["method"], "GET")
        self.assertIn(f"127.0.0.1:{self.lab.port}/hello", rec["url"])
        self.assertEqual(self.lab.requests[-1]["headers"].get("X-Bug-Bounty"), "smokie-test")
        self.assertNotIn("Accept-Encoding", self.lab.requests[-1]["headers"])

    def test_connect_to_out_of_scope_port_refused_and_never_contacted(self):
        with self.assertRaises(urllib.error.URLError):
            self.fetch(f"https://127.0.0.1:{self.other.port}/x")
        self.assertEqual(self.other.total_hits(), 0)
        refusals = self.gw.evidence.refusals() if hasattr(self.gw.evidence, "refusals") else None
        log = open(os.path.join(self.dir, "logs", "gateway.log"), encoding="utf-8").read()
        self.assertIn("REFUSED CONNECT", log)
        del refusals

    def test_denied_path_inside_tunnel_refused(self):
        code, hdrs, body = self.fetch(self.https("/admin/panel"))
        self.assertEqual(code, 403)
        self.assertEqual(hdrs.get("X-Eva-Refused"), "deny")
        self.assertNotIn("/admin/panel", self.lab.hits)

    def test_post_waits_for_approval_then_goes_once(self):
        code, hdrs, body = self.fetch(self.https("/api/change"), "POST", b"a=1",
                                      {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(code, 403)
        aid = hdrs.get("X-Eva-Approval-Needed")
        self.assertRegex(aid or "", r"^apr_[0-9a-f]{12}$")
        self.assertNotIn("/api/change", self.lab.hits)
        self.gw.approvals.decide(aid, True)
        again = {"Content-Type": "application/x-www-form-urlencoded", "X-Eva-Approval": aid}
        code, _, body = self.fetch(self.https("/api/change"), "POST", b"a=1", again)
        self.assertEqual(code, 200, body)
        self.assertEqual(self.lab.hits.get("/api/change"), 1)
        self.assertNotIn("X-Eva-Approval", self.lab.requests[-1]["headers"])
        code, hdrs, _ = self.fetch(self.https("/api/change"), "POST", b"a=1", again)  # used up
        self.assertEqual(code, 403)
        self.assertEqual(self.lab.hits.get("/api/change"), 1)

    def test_changed_body_does_not_ride_on_an_approval(self):
        _, hdrs, _ = self.fetch(self.https("/api/change"), "POST", b"a=1")
        aid = hdrs["X-Eva-Approval-Needed"]
        self.gw.approvals.decide(aid, True)
        code, _, body = self.fetch(self.https("/api/change"), "POST", b"a=2", {"X-Eva-Approval": aid})
        self.assertEqual(code, 403)
        self.assertIn(b"different request", body)
        self.assertNotIn("/api/change", self.lab.hits)

    def test_session_by_label_and_credentials_come_back_as_placeholders(self):
        code, hdrs, body = self.fetch(self.https("/secret"), headers={"X-Eva-Session": "attacker"})
        self.assertEqual(code, 200)
        self.assertIn("Bearer " + ATTACKER_BEARER, self.lab.requests[-1]["headers"].get("Authorization", ""))
        text = body.decode()
        self.assertNotIn(LAB_JWT, text)
        self.assertNotIn(ATTACKER_BEARER, text)
        self.assertNotIn(SERVER_COOKIE, json.dumps(hdrs))
        self.assertIn("EVASECRET_", text)

    def test_plain_http_absolute_form_checked_too(self):
        code, _, body = self.fetch(f"http://127.0.0.1:{self.plain.port}/ok")
        self.assertEqual((code, body), (200, b"ok from plain-lab /ok"))
        code, hdrs, _ = self.fetch(f"http://127.0.0.1:{self.other.port}/ok")
        self.assertEqual(code, 403)
        self.assertEqual(self.other.total_hits(), 0)

    def test_tool_that_does_not_trust_eva_ca_fails_closed(self):
        proxy = f"http://127.0.0.1:{self.srv.server_address[1]}"
        strict = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy}),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        with self.assertRaises(urllib.error.URLError):
            strict.open(self.https("/hello"), timeout=10)
        self.assertNotIn("/hello", self.lab.hits)

    def test_probe_answered_by_gateway_without_contact(self):
        before = self.lab.total_hits() + self.plain.total_hits() + self.other.total_hits()
        code, _, body = self.fetch("http://eva-gateway.probe/")
        self.assertEqual((code, body), (200, b"eva-proxy-ok"))
        self.assertEqual(self.lab.total_hits() + self.plain.total_hits() + self.other.total_hits(), before)

    def test_halted_gateway_refuses_proxy_traffic(self):
        self.gw.halted = "test halt"
        code, hdrs, _ = self.fetch(self.https("/hello"))
        self.assertEqual(code, 403)
        self.assertEqual(hdrs.get("X-Eva-Refused"), "halted")


class ApiDenyFrom(unittest.TestCase):
    def test_toolbox_network_cannot_use_the_api(self):
        from eva.scope.gateway import make_server
        scope = base_scope(hosts=["127.0.0.1:1"])
        d = make_program(scope)
        gw = Gateway(parse_scope(scope), d)
        srv = make_server(gw, deny_from=["127.0.0.0/8"])
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            body = json.dumps({"method": "GET", "url": "http://127.0.0.1:1/"}).encode()
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/request", data=body)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with self.assertRaises(urllib.error.HTTPError) as cm:
                opener.open(req, timeout=10)
            self.assertEqual(cm.exception.code, 403)
            cm.exception.close()
            self.assertIn("toolbox network", open(os.path.join(d, "logs", "gateway.log")).read())
        finally:
            srv.shutdown()
            srv.server_close()
            gw.close()


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class CaLimits(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eva-ca-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ca_is_name_constrained_to_scope_domains(self):
        ca = CertAuthority(os.path.join(self.tmp, "ca"), os.path.join(self.tmp, "pub"),
                           ["app.acme.test", "*.api.acme.test", "*.auth0.com"])
        out = subprocess.run(["openssl", "x509", "-in", ca.public_cert, "-noout", "-text"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("Name Constraints: critical", out)
        for name in ("DNS:app.acme.test", "DNS:api.acme.test", "DNS:auth0.com"):
            self.assertIn(name, out)
        self.assertIn("pathlen:0", out)
        key_mode = os.stat(os.path.join(self.tmp, "ca", "ca.key")).st_mode & 0o777
        self.assertEqual(key_mode, 0o600)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "pub", "ca.key")))

    def test_leaf_for_host_outside_constraint_is_rejected_by_clients(self):
        ca = CertAuthority(os.path.join(self.tmp, "ca"), os.path.join(self.tmp, "pub"), ["app.acme.test"])
        ca.context_for("evil.example")  # the proxy never does this (scope check first); prove clients refuse
        crt = os.path.join(self.tmp, "ca", "hosts", "evil.example.crt")
        res = subprocess.run(["openssl", "verify", "-CAfile", ca.public_cert, crt], capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("permitted subtree violation", (res.stdout + res.stderr).lower())
        good = ca.context_for("app.acme.test") and os.path.join(self.tmp, "ca", "hosts", "app.acme.test.crt")
        res = subprocess.run(["openssl", "verify", "-CAfile", ca.public_cert, good], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_wildcard_and_odd_names_refused(self):
        ca = CertAuthority(os.path.join(self.tmp, "ca"), os.path.join(self.tmp, "pub"), ["a.test"])
        for bad in ("*.a.test", "a.test/../x", "a b"):
            with self.assertRaises(CertError):
                ca.context_for(bad)


if __name__ == "__main__":
    unittest.main()
