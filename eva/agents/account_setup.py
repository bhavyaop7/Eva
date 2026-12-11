"""Account setup agent: makes the attacker and victim test accounts when the
program allows it (scope.yaml test_accounts.create_allowed) and the sessions
are missing. One agent, one job, one page (pages/account_setup.md).

Everything secret stays in the gateway: the agent sees the test address, a
password placeholder, mail with links and codes replaced by placeholders, and
cookies as placeholders. The gateway puts the real values back only on
in-scope requests. Sign-up and login are POSTs, so they wait for your
approval (or an auto_approve rule you wrote in scope.yaml).
"""

from __future__ import annotations

import json
import os
import re
import time

from ..hunt.budget import BudgetExceeded
from .loop import Tool

PAGE = os.path.join(os.path.dirname(__file__), "pages", "account_setup.md")
LABELS = ("attacker", "victim")
SAFE = {"GET", "HEAD", "OPTIONS"}


def page() -> str:
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read()


class AccountSetupTools:
    def __init__(self, *, egress, scope, base_url: str, budget, events=None, agent_id: str = "account_setup",
                 needed: tuple[str, ...] = LABELS) -> None:
        self.egress = egress
        self.scope = scope
        self.base_url = base_url.rstrip("/")
        self.host = re.sub(r"^https?://", "", self.base_url).split("/")[0]  # host[:port]
        self.budget = budget
        self.events = events
        self.agent_id = agent_id
        self.needed = needed
        self.saved: list[str] = []
        self.approval_wait = 600.0
        self.approval_poll = 2.0
        self.sleep = time.sleep

    def new_account(self, inp: dict) -> dict:
        r = self.egress.mail({"op": "new_account", "purpose": f"{inp['label']} test account"})
        if self.events and r.get("ok"):
            self.events.emit("account_created", account_id=r["account_id"], email=r["email"], label=inp["label"])
        return r

    def read_inbox(self, inp: dict) -> dict:
        r = {}
        for _ in range(int(inp.get("wait_seconds", 0) // 3) + 1):
            r = self.egress.mail({"op": "inbox", "account_id": inp["account_id"]})
            if not r.get("ok") or r.get("messages"):
                return r
            self.sleep(3)
        return r

    def http_request(self, inp: dict) -> dict:
        method = inp["method"].upper()
        url = inp["url"]
        if url.startswith("/"):
            url = self.base_url + url
        if not re.match(r"^https?://", url) or re.search(r"[\s]", url):
            return {"refused": True, "error": "url must be a path or an http(s) URL"}
        try:
            self.budget.before_target_request()
        except BudgetExceeded as exc:
            return {"refused": True, "error": str(exc)}
        headers = dict(inp.get("headers") or {})
        spec = {"method": method, "url": url, "headers": headers, "vault": True, "session": None,
                "why": f"account setup: {inp.get('why', '')[:300]}"}
        if inp.get("body") is not None:
            if method in SAFE:
                return {"refused": True, "error": f"{method} takes no body"}
            headers.setdefault("Content-Type", inp.get("content_type") or "application/json")
            spec["body"] = inp["body"]
        r = self.egress.request(spec)
        if r.get("pending_approval"):
            r = self._wait(spec, r)
        keep = ("ok", "evidence_id", "status", "headers", "body", "redirect", "refused", "reason", "error")
        return {k: r[k] for k in keep if r.get(k) is not None}

    def _wait(self, spec: dict, pending: dict) -> dict:
        aid = pending["pending_approval"]
        if self.events:
            self.events.emit("approval_needed", approval_id=aid, method=spec["method"], url=spec["url"],
                             agent=self.agent_id, command=pending.get("reason", ""))
        deadline = time.monotonic() + min(self.approval_wait, float(pending.get("timeout_seconds") or 600))
        status = "pending"
        while time.monotonic() < deadline:
            status = self.egress.approval_status(aid).get("status", "unknown")
            if status != "pending":
                break
            self.sleep(self.approval_poll)
        if self.events:
            self.events.emit("approval_answer", approval_id=aid, status=status, agent=self.agent_id)
        if status != "approved":
            return {"ok": False, "refused": "approval", "reason": f"approval {aid} is {status}; not sent"}
        return self.egress.request({**spec, "approval_id": aid})

    def save_session(self, inp: dict) -> dict:
        label = inp["label"]
        if label not in self.needed:
            return {"refused": True, "error": f"label must be one of {list(self.needed)}"}
        r = self.egress.save_session({"label": label, "host": inp.get("host") or self.host,
                                      "headers": inp["headers"]})
        if r.get("ok"):
            self.saved.append(label)
            if inp.get("account_id"):
                self.egress.mail({"op": "mark", "account_id": inp["account_id"], "status": "logged in",
                                  "session_label": label})
            if self.events:
                self.events.emit("session_saved", label=label, agent=self.agent_id)
        return r

    def tools(self) -> list[Tool]:
        s = {"type": "string"}
        return [
            Tool("new_account", "Make a test inbox and a password placeholder for one test account.",
                 {"type": "object", "properties": {"label": {"type": "string", "enum": list(self.needed)}},
                  "required": ["label"], "additionalProperties": False}, self.new_account, "paperwork"),
            Tool("read_inbox", "Read the test inbox. Links and codes come back as placeholders you can use.",
                 {"type": "object", "properties": {"account_id": s,
                                                   "wait_seconds": {"type": "integer", "maximum": 120}},
                  "required": ["account_id"], "additionalProperties": False}, self.read_inbox, "analysis"),
            Tool("http_request", "One request through the scope gateway, with no session. Placeholders in the "
                 "URL, headers or body are filled in by the gateway on in-scope hosts. POST waits for the human.",
                 {"type": "object", "properties": {
                     "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH"]},
                     "url": {"type": "string", "maxLength": 2000}, "headers": {"type": "object"},
                     "body": {"type": "string", "maxLength": 20000},
                     "content_type": {"type": "string", "maxLength": 100}, "why": {"type": "string", "maxLength": 300}},
                  "required": ["method", "url"], "additionalProperties": False}, self.http_request, "target"),
            Tool("save_session", "Save the login headers (placeholders) as the attacker or victim session.",
                 {"type": "object", "properties": {
                     "label": {"type": "string", "enum": list(self.needed)}, "headers": {"type": "object"},
                     "account_id": s, "host": s},
                  "required": ["label", "headers"], "additionalProperties": False}, self.save_session, "paperwork"),
        ]


def brief(scope, base_url: str, needed) -> str:
    ta = scope.test_accounts
    return (f"Agent: account_setup\nProgram: {scope.program}. Target base: {base_url}.\n"
            f"Make these test accounts and save their sessions: {', '.join(needed)}.\n"
            f"Sign-up path: {ta.signup_path or '(find it)'}\n"
            f"Login path: {ta.login_path or '(find it)'}\n"
            f"You may make at most {ta.max_accounts} accounts for this program in total.\n"
            "Program rules:\n" + "\n".join("- " + r for r in scope.rules[:20]))


def cookie_from(headers) -> str:
    """Cookie header value built from Set-Cookie headers (placeholders)."""
    parts = []
    for k, v in headers or []:
        if str(k).lower() == "set-cookie":
            parts.append(str(v).split(";", 1)[0].strip())
    return "; ".join(p for p in parts if "=" in p)


def json_body(**kw) -> str:
    return json.dumps(kw)
