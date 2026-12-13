"""Phase 12: test-account mail falls back to a second mail.tm-style service when
the first cannot make an inbox; the account keeps reading from the service that
made it. Run from tests/:

    python -m unittest test_phase12_mail_fallback -v
"""

import json
import socket
import unittest

import helpers
from test_phase9_auth import auth_scope

from eva.eval.auth_lab import AuthLab
from eva.scope.gateway import Gateway
from eva.scope.model import ScopeError, parse_scope


def closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class MailFallback(unittest.TestCase):
    def setUp(self):
        self.lab = AuthLab()
        self.dead = f"http://127.0.0.1:{closed_port()}"

    def tearDown(self):
        if hasattr(self, "gw"):
            self.gw.close()
        self.lab.close()
        helpers.close_ledgers()

    def make(self, primary, fallback):
        sc = auth_scope(self.lab, test_accounts={
            "create_allowed": True, "max_accounts": 2, "signup_path": "/signup", "login_path": "/login",
            "email": {"mode": "lab", "temp_mail_api": primary, "temp_mail_fallback": fallback}},
            approval={"auto_approve": [{"method": "POST", "path": "/signup", "max_uses": 2}]})
        self.gw = Gateway(parse_scope(sc), helpers.make_program(sc, sessions=False))

    def test_first_service_down_second_used(self):
        self.make(self.dead, [self.lab.mail_url])
        acc = self.gw.mail({"op": "new_account", "purpose": "fallback"})
        print("\n    new account with the first service down:", {k: acc.get(k) for k in ("ok", "mail_service", "accounts_used")})
        self.assertTrue(acc["ok"], acc)
        r = self.gw.request({"method": "POST", "url": self.lab.app_url + "/signup", "vault": True,
                         "headers": {"Content-Type": "application/json"},
                         "body": json.dumps({"email": acc["email"], "password": acc["password"]})})
        self.assertEqual(r.get("status"), 201, r)
        box = self.gw.mail({"op": "inbox", "account_id": acc["account_id"]})
        print("    inbox read from the service that made it:", box["ok"], len(box["messages"]), "message(s)")
        self.assertTrue(box["ok"])
        self.assertEqual(len(box["messages"]), 1)

    def test_all_services_down(self):
        self.make(self.dead, [f"http://127.0.0.1:{closed_port()}"])
        acc = self.gw.mail({"op": "new_account"})
        print("\n    all down:", acc)
        self.assertFalse(acc["ok"])
        self.assertIn("no mail service made an inbox", acc["error"])
        self.assertEqual(acc["error"].count("127.0.0.1"), 2)
        # the attempt still used a slot, as before
        self.assertEqual(self.gw.accounts.count(), 1)

    def test_scope_checks(self):
        base = {"create_allowed": True, "max_accounts": 2,
                "email": {"mode": "temp_mail", "temp_mail_api": "https://api.mail.tm",
                          "temp_mail_fallback": ["http://api.mail.gw"]}}
        with self.assertRaises(ScopeError):
            parse_scope(auth_scope(self.lab, test_accounts=base))
        base["email"]["temp_mail_fallback"] = ["https://a", "https://b", "https://c", "https://d"]
        with self.assertRaises(ScopeError):
            parse_scope(auth_scope(self.lab, test_accounts=base))
        base["email"]["temp_mail_fallback"] = "https://api.mail.gw"
        sc = parse_scope(auth_scope(self.lab, test_accounts=base))
        self.assertEqual(sc.test_accounts.email.temp_mail_fallback, ["https://api.mail.gw"])


if __name__ == "__main__":
    unittest.main()
