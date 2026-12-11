"""Shared test helpers."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import warnings

import yaml

# sqlite handles left to the garbage collector in tests are not a finding
warnings.simplefilter("ignore", ResourceWarning)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Fake session secrets for the attacker and victim test accounts.
ATTACKER_BEARER = "atk-bearer-5d1c0e9a8b7f6e5d4c3b"
ATTACKER_SID = "atk-sid-11223344556677889900"
VICTIM_BEARER = "vic-bearer-a1b2c3d4e5f60718293a"


def base_scope(**over) -> dict:
    data = {
        "program": "test-program",
        "automation_allowed": True,
        "ai_testing_allowed": True,
        "report_channel": "local test",
        "rewards": {"high": 0},
        "allow_private_addresses": True,
        "hosts": [],
        "paths": {"allow": ["/*"], "deny": ["/admin*"]},
        "methods": {"allowed": ["GET", "HEAD", "OPTIONS", "POST"], "need_approval": ["POST"]},
        "rate_limit": {"default_rps": 50},
        "required_headers": {"X-Bug-Bounty": "smokie-test"},
        "redirects": {"follow": False},
        "third_party": [],
        "on_violation": "log",
    }
    data.update(over)
    return data


def make_program(scope: dict, sessions: bool = True) -> str:
    """Create a throwaway program folder; returns its path."""
    d = tempfile.mkdtemp(prefix="hackbot-test-")
    for sub in ("sessions", "logs"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    with open(os.path.join(d, "scope.yaml"), "w", encoding="utf-8") as fh:
        yaml.safe_dump(scope, fh)
    if sessions:
        with open(os.path.join(d, "sessions", "attacker.json"), "w", encoding="utf-8") as fh:
            json.dump({"headers": {"Authorization": "Bearer " + ATTACKER_BEARER,
                                   "Cookie": "sid=" + ATTACKER_SID}}, fh)
        with open(os.path.join(d, "sessions", "victim.json"), "w", encoding="utf-8") as fh:
            json.dump({"headers": {"Authorization": "Bearer " + VICTIM_BEARER}}, fh)
    return d


def read_all_bytes(folder: str) -> bytes:
    """Every byte of every file under folder except sessions/ (where you keep tokens)."""
    out = b""
    for base, dirs, files in os.walk(folder):
        if os.path.basename(base) == "sessions":
            continue
        for f in files:
            with open(os.path.join(base, f), "rb") as fh:
                out += fh.read()
    return out


def lab_program(lab, **over) -> tuple[str, dict]:
    """A program folder for the seeded IDOR lab, with its lab tokens saved as the
    attacker and victim sessions (what you would do after logging in)."""
    from labs.idor_lab import ATTACKER_TOKEN, VICTIM_TOKEN
    scope = base_scope(hosts=[f"127.0.0.1:{lab.port}"], paths={"allow": ["/*"], "deny": ["/internal/*"]},
                       methods={"allowed": ["GET", "HEAD", "OPTIONS"]},
                       session_health={"path": "/api/me", "expect_status": 200, "must_contain": "email"},
                       budget={"max_model_calls": 80, "max_target_requests": 200, "max_cost_usd": 1.0,
                               "calls_per_hypothesis": 8})
    scope.update(over)
    d = make_program(scope, sessions=False)
    for label, tok in (("attacker", ATTACKER_TOKEN), ("victim", VICTIM_TOKEN)):
        with open(os.path.join(d, "sessions", label + ".json"), "w", encoding="utf-8") as fh:
            json.dump({"headers": {"Authorization": "Bearer " + tok}}, fh)
    return d, scope


def demo_router(redactor=None, ledger_dir=None):
    from hackbot.providers.config import DEMO_ONLY, parse_providers
    from hackbot.providers.router import Router
    from hackbot.providers.spend import SpendLedger
    ledger = SpendLedger(os.path.join(ledger_dir or tempfile.mkdtemp(), "spend.db"))
    OPEN_LEDGERS.append(ledger)
    return Router(parse_providers(DEMO_ONLY), {}, ledger, redactor)


OPEN_LEDGERS = []


def close_ledgers():
    """Close every ledger demo_router opened (tests call this in tearDown)."""
    while OPEN_LEDGERS:
        OPEN_LEDGERS.pop().close()
