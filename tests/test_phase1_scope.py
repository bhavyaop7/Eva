"""Phase 1: scope.yaml loading and the scope gate."""

import os
import unittest

from helpers import base_scope, make_program

from eva.scope.gate import APPROVAL, ALLOW, DENY, REFUSE, decide
from eva.scope.model import ScopeError, load_scope, parse_scope


class ProgramRules(unittest.TestCase):
    def test_refuses_when_automation_not_allowed(self):
        with self.assertRaisesRegex(ScopeError, "automation_allowed is not true"):
            parse_scope(base_scope(hosts=["a.example.com"], automation_allowed=False))

    def test_refuses_when_ai_testing_not_allowed(self):
        with self.assertRaisesRegex(ScopeError, "ai_testing_allowed is not true"):
            parse_scope(base_scope(hosts=["a.example.com"], ai_testing_allowed=False))

    def test_refuses_when_policy_fields_missing(self):
        for key in ("automation_allowed", "ai_testing_allowed"):
            data = base_scope(hosts=["a.example.com"])
            del data[key]
            with self.assertRaisesRegex(ScopeError, key + " is missing"):
                parse_scope(data)

    def test_refuses_unknown_keys(self):
        with self.assertRaisesRegex(ScopeError, "unknown keys"):
            parse_scope(base_scope(hosts=["a.example.com"], hostz=["typo"]))

    def test_refuses_url_as_host(self):
        with self.assertRaisesRegex(ScopeError, "not a URL"):
            parse_scope(base_scope(hosts=["https://a.example.com/"]))

    def test_refuses_follow_redirects(self):
        with self.assertRaisesRegex(ScopeError, "never followed"):
            parse_scope(base_scope(hosts=["a.example.com"], redirects={"follow": True}))

    def test_destructive_methods_always_need_approval(self):
        sc = parse_scope(base_scope(hosts=["a.example.com"],
                                    methods={"allowed": ["GET", "DELETE"], "need_approval": []}))
        self.assertIn("DELETE", sc.need_approval)

    def test_template_from_init_refuses_to_load(self):
        import tempfile
        from eva.workspace import init_program
        root = tempfile.mkdtemp()
        path = init_program(root, "newprog")
        with self.assertRaisesRegex(ScopeError, "automation_allowed is not true"):
            load_scope(os.path.join(path, "scope.yaml"))

    def test_loads_from_file(self):
        d = make_program(base_scope(hosts=["a.example.com"]), sessions=False)
        sc = load_scope(os.path.join(d, "scope.yaml"))
        self.assertEqual(sc.program, "test-program")
        self.assertEqual(sc.required_headers, {"X-Bug-Bounty": "smokie-test"})


class Gate(unittest.TestCase):
    def setUp(self):
        self.sc = parse_scope(base_scope(
            hosts=["app.example.com", "*.api.example.com", "lab.local:8080",
                   {"host": "files.example.com", "paths": {"allow": ["/public/*"], "deny": []}}],
            third_party=[{"host": "*.s3.amazonaws.com", "policy": "deny"},
                         {"host": "cdn.example.net", "policy": "read"}],
        ))

    def v(self, method, url):
        return decide(self.sc, method, url)

    def test_in_scope_get(self):
        self.assertEqual(self.v("GET", "https://app.example.com/x").verdict, ALLOW)

    def test_out_of_scope_host(self):
        d = self.v("GET", "https://evil.example.org/")
        self.assertEqual(d.verdict, DENY)
        self.assertIn("not in scope", d.reason)

    def test_lookalike_hosts(self):
        for url in ("https://app.example.com.evil.org/", "https://xapp.example.com/",
                    "https://api.example.com/", "https://app.example.com@evil.org/"):
            self.assertNotEqual(self.v("GET", url).verdict, ALLOW, url)

    def test_wildcard_subdomain(self):
        self.assertEqual(self.v("GET", "https://v2.api.example.com/").verdict, ALLOW)

    def test_ports(self):
        self.assertEqual(self.v("GET", "http://lab.local:8080/").verdict, ALLOW)
        self.assertEqual(self.v("GET", "http://lab.local:8081/").verdict, DENY)
        self.assertEqual(self.v("GET", "https://app.example.com:8443/").verdict, DENY)

    def test_path_deny_and_per_host_paths(self):
        self.assertEqual(self.v("GET", "https://app.example.com/admin/users").verdict, DENY)
        self.assertEqual(self.v("GET", "https://files.example.com/public/a.txt").verdict, ALLOW)
        self.assertEqual(self.v("GET", "https://files.example.com/private/a.txt").verdict, DENY)

    def test_path_traversal(self):
        self.assertEqual(self.v("GET", "https://app.example.com/a/../admin").verdict, DENY)

    def test_encoded_and_disguised_paths_cannot_dodge_deny_rules(self):
        for path in ["/%61dmin/users", "/%2561dmin", "//admin", "/./admin", "/ADMIN/users",
                     "/a/%2e%2e/admin", "/a/%252e%252e/admin", "/a%5c..%5cadmin", "/admin%00.png"]:
            with self.subTest(path=path):
                self.assertEqual(self.v("GET", "https://app.example.com" + path).verdict, DENY)

    def test_encoded_paths_cannot_escape_allow_list(self):
        for path in ["/public/%2e%2e/private/a.txt", "/public/..%2fprivate/a.txt"]:
            with self.subTest(path=path):
                self.assertEqual(self.v("GET", "https://files.example.com" + path).verdict, DENY)
        self.assertEqual(self.v("GET", "https://files.example.com//public/a.txt").verdict, ALLOW)

    def test_methods(self):
        self.assertEqual(self.v("DELETE", "https://app.example.com/x").verdict, REFUSE)
        d = self.v("POST", "https://app.example.com/x")
        self.assertEqual(d.verdict, APPROVAL)
        self.assertIn("needs your approval", d.reason)

    def test_schemes(self):
        for url in ("ftp://app.example.com/", "file:///etc/passwd", "gopher://app.example.com/"):
            self.assertEqual(self.v("GET", url).verdict, DENY, url)

    def test_third_party(self):
        self.assertEqual(self.v("GET", "https://bucket.s3.amazonaws.com/a").verdict, DENY)
        self.assertEqual(self.v("GET", "https://cdn.example.net/app.js").verdict, ALLOW)
        self.assertEqual(self.v("POST", "https://cdn.example.net/app.js").verdict, REFUSE)


if __name__ == "__main__":
    unittest.main()
