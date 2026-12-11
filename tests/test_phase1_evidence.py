"""Phase 1: redaction, evidence IDs, step counter, logger masking."""

import os
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)

from hackbot.core.log import get_logger
from hackbot.core.redact import Redactor
from hackbot.core.steps import StepCounter
from hackbot.evidence.store import EvidenceStore

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcdefghijklmnop"


class RedactorRules(unittest.TestCase):
    def setUp(self):
        self.r = Redactor(["known-session-value-123"])

    def test_headers(self):
        h = dict(self.r.headers([
            ("Cookie", "sid=abc123456; theme=dark"),
            ("Set-Cookie", "sid=abc123456; Path=/; HttpOnly"),
            ("Authorization", "Bearer abcdefghijkl"),
            ("X-Api-Key", "whatever"),
            ("X-Session-Token", "whatever"),
            ("X-Bug-Bounty", "smokie"),
            ("Content-Type", "application/json"),
        ]))
        self.assertEqual(h["Cookie"], "sid=[REDACTED]; theme=[REDACTED]")
        self.assertEqual(h["Set-Cookie"], "sid=[REDACTED]; Path=/; HttpOnly")
        self.assertEqual(h["Authorization"], "Bearer [REDACTED]")
        self.assertEqual(h["X-Api-Key"], "[REDACTED]")
        self.assertEqual(h["X-Session-Token"], "[REDACTED]")
        self.assertEqual(h["X-Bug-Bounty"], "smokie")
        self.assertEqual(h["Content-Type"], "application/json")

    def test_bodies(self):
        cases = {
            '{"access_token": "abc", "user": "bob"}': '{"access_token": "[REDACTED]", "user": "bob"}',
            '{"refreshToken":"x.y"}': '{"refreshToken":"[REDACTED]"}',
            '{"password": "hunter2", "pin": 1}': '{"password": "[REDACTED]", "pin": 1}',
            '{"apiKey": 123456}': '{"apiKey": "[REDACTED]"}',
            "user=bob&password=hunter2&x=1": "user=bob&password=[REDACTED]&x=1",
            "/cb?code=1&access_token=zzz": "/cb?code=1&access_token=[REDACTED]",
            "jwt " + JWT + " end": "jwt [REDACTED] end",
            "key sk-ant-api03-ABCDEFGHIJKLMNOP end": "key [REDACTED] end",
            "aws AKIAABCDEFGHIJKLMNOP end": "aws [REDACTED] end",
            "echo known-session-value-123 here": "echo [REDACTED] here",
            "Authorization: Bearer abcdefghijklmn": "Authorization: Bearer [REDACTED]",
        }
        for src, want in cases.items():
            self.assertEqual(self.r.text(src), want, src)

    def test_plain_text_untouched(self):
        s = '{"order_id": 18822, "email": "a@b.test", "items": ["x"]}'
        self.assertEqual(self.r.text(s), s)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "evidence.db")
        self.store = EvidenceStore(self.path, "p", Redactor(["sess-secret-abcdef"]))

    def tearDown(self):
        self.store.close()

    def _record(self, path="/api/orders/1"):
        return self.store.record(
            session="attacker", method="GET", url="https://app.example.com" + path,
            req_headers=[("Authorization", "Bearer sess-secret-abcdef")], req_body=None,
            status=200, resp_headers=[("Content-Type", "application/json")],
            resp_body=b'{"id": 1, "owner": "victim", "token": "sess-secret-abcdef"}', elapsed_ms=5,
        )

    def test_ids_sequential_and_round_trip(self):
        a = self._record()
        b = self._record("/api/orders/2")
        self.assertEqual((a, b), ("ev_000001", "ev_000002"))
        rec = self.store.get(a)
        self.assertEqual(rec["id"], a)
        self.assertEqual(rec["url"], "https://app.example.com/api/orders/1")
        self.assertEqual(rec["resp_body"], '{"id": 1, "owner": "victim", "token": "[REDACTED]"}')
        self.assertEqual(rec["req_headers"], [["Authorization", "Bearer [REDACTED]"]])
        self.assertTrue(self.store.exists(a))
        self.assertFalse(self.store.exists("ev_999999"))

    def test_survives_reopen(self):
        a = self._record()
        self.store.close()
        self.store = EvidenceStore(self.path, "p", Redactor())
        self.assertEqual(self.store.get(a)["status"], 200)

    def test_search(self):
        self._record("/api/orders/1")
        self._record("/api/users/9")
        hits = self.store.search("/api/users")
        self.assertEqual([h["id"] for h in hits], ["ev_000002"])

    def test_secret_not_in_db_file(self):
        self._record()
        self.store.close()
        with open(self.path, "rb") as fh:
            self.assertNotIn(b"sess-secret-abcdef", fh.read())
        self.store = EvidenceStore(self.path, "p", Redactor())


class Steps(unittest.TestCase):
    def test_counts_by_kind_and_provider(self):
        d = tempfile.mkdtemp()
        sc = StepCounter(os.path.join(d, "steps.db"), "run-1")
        sc.record("target", "hunter", tool="http_request")
        sc.record("analysis", "hunter", provider="deepseek", model="m1", input_tokens=1000, output_tokens=200, cost_usd=0.002)
        sc.record("analysis", "validator", provider="anthropic", model="m2", input_tokens=500, output_tokens=100, cost_usd=0.01)
        sc.record("paperwork", "hunter", tool="record_hypothesis")
        s = sc.summary()
        self.assertEqual(s["steps"], {"target": 1, "analysis": 2, "paperwork": 1})
        self.assertEqual(s["by_provider"]["deepseek"]["input_tokens"], 1000)
        self.assertEqual(s["by_provider"]["anthropic"]["cost_usd"], 0.01)
        with self.assertRaises(ValueError):
            sc.record("browsing", "hunter")
        sc.close()


class Logger(unittest.TestCase):
    def test_logger_masks_key_shaped_strings(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "x.log")
        log = get_logger("t", Redactor(), path)
        log.info("calling with key sk-ant-api03-SECRETSECRETSECRET and header Bearer abcdefghijklmnop")
        for h in log.handlers:
            h.close()
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("SECRETSECRETSECRET", text)
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertIn("[REDACTED]", text)


if __name__ == "__main__":
    unittest.main()
