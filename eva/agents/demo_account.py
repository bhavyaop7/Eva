"""Scripted account setup for the Demo provider and the auth lab. It follows
the page's steps literally (sign up with JSON, open the first mail link, log
in, save the cookie). It is not a model."""

from __future__ import annotations

from ..providers import demo
from . import demo_hunter
from .account_setup import cookie_from, json_body

NEEDED_LINE = "Make these test accounts and save their sessions: "


def _one(results):
    return results[0]["data"] if results else {}


def _setup(system, messages):
    call = demo.tool_use
    first = messages[0]["content"] if messages and isinstance(messages[0].get("content"), str) else ""
    needed = [x.strip() for x in first.split(NEEDED_LINE, 1)[-1].split("\n", 1)[0].rstrip(".").split(",")]
    signup = first.split("Sign-up path: ", 1)[-1].split("\n", 1)[0].strip()
    login = first.split("Login path: ", 1)[-1].split("\n", 1)[0].strip()
    lines = []
    for label in needed:
        acc = _one((yield [call("new_account", {"label": label})]))
        if not acc.get("ok"):
            lines.append(f"{label}: not made ({acc.get('reason') or acc.get('error')})")
            continue
        body = json_body(email=acc["email"], password=acc["password"])
        r = _one((yield [call("http_request", {"method": "POST", "url": signup, "body": body,
                                               "why": f"sign up the {label} test account"})]))
        if r.get("status") not in (200, 201):
            lines.append(f"{label}: sign-up failed ({r.get('status') or r.get('reason')})")
            continue
        box = _one((yield [call("read_inbox", {"account_id": acc["account_id"], "wait_seconds": 30})]))
        links = [ln for m in box.get("messages") or [] for ln in m.get("links") or []]
        if not links:
            lines.append(f"{label}: no verification link arrived")
            continue
        yield [call("http_request", {"method": "GET", "url": links[0], "why": "open the verification link"})]
        r = _one((yield [call("http_request", {"method": "POST", "url": login, "body": body,
                                               "why": f"log in the {label} test account"})]))
        cookie = cookie_from(r.get("headers"))
        if r.get("status") != 200 or not cookie:
            lines.append(f"{label}: login failed ({r.get('status') or r.get('reason')})")
            continue
        s = _one((yield [call("save_session", {"label": label, "headers": {"Cookie": cookie},
                                               "account_id": acc["account_id"]})]))
        lines.append(f"{label}: {acc['email']} {'saved' if s.get('ok') else 'not saved: ' + str(s.get('error'))}")
    return [demo.text("\n".join(lines))]


demo_hunter.SCRIPTS["account_setup"] = _setup
