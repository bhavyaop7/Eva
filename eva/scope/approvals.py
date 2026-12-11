"""Approval of state-changing requests (POST, PUT, PATCH, DELETE).

The gateway never sends such a request on an agent's word. It either matches
an auto_approve rule that you wrote in scope.yaml (never DELETE), or it waits
for you to approve that exact request:

    python -m eva approve <program>        (scripts\\approve.ps1 on Windows)

Files live in programs/<program>/.gateway/approvals/, which the engine
container cannot see or write (it is an empty in-memory folder there). So an
agent can ask for approval but can never grant it.

    <id>.json           the request, redacted, written by the gateway
    <id>.decision.json  your answer, written by `eva approve` on your machine
    <id>.used           the gateway sent it; an approval is good for one send

An approval is bound to a hash of the exact request (method, URL, session,
headers and body). If anything changes, it is a new request and needs a new
approval.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from ..core.redact import Redactor

ID = re.compile(r"^apr_[0-9a-f]{12}$")
PREVIEW = 2000


def request_key(spec: dict) -> str:
    """Hash of everything that decides what the request does."""
    norm = {
        "method": str(spec.get("method", "GET")).upper(),
        "url": str(spec.get("url", "")),
        "session": spec.get("session"),
        "headers": sorted((str(k).lower(), str(v)) for k, v in (spec.get("headers") or {}).items())
        if isinstance(spec.get("headers"), dict) else [],
        "body": spec.get("body"),
        "body_b64": spec.get("body_b64"),
    }
    return hashlib.sha256(json.dumps(norm, sort_keys=True).encode("utf-8")).hexdigest()


class ApprovalBook:
    def __init__(self, folder: str, redactor: Redactor, policy=None, clock=time.time) -> None:
        self.folder = folder
        self.redactor = redactor
        self.policy = policy  # scope.ApprovalPolicy
        self.clock = clock
        self._lock = threading.Lock()
        self._auto_used: dict[int, int] = {}
        os.makedirs(folder, exist_ok=True)

    # ---- gateway side ----------------------------------------------------
    def auto_rule(self, method: str, url: str):
        """The scope.yaml auto_approve rule that covers this request and has uses left."""
        if self.policy is None:
            return None
        path = urlsplit(url).path or "/"
        with self._lock:
            for i, rule in enumerate(self.policy.auto_approve):
                if rule.method == method.upper() and fnmatch.fnmatchcase(path, rule.path):
                    if self._auto_used.get(i, 0) < rule.max_uses:
                        self._auto_used[i] = self._auto_used.get(i, 0) + 1
                        return rule
        return None

    def ask(self, spec: dict, reason: str, why: str = "") -> str:
        """Record a pending approval for this exact request. Returns its id.
        Asking twice for the same request while it is pending returns the same id."""
        key = request_key(spec)
        with self._lock:
            for rec in self._all():
                if rec.get("key") == key and self.status(rec["id"]) == "pending":
                    return rec["id"]
            aid = "apr_" + secrets.token_hex(6)
            body = spec.get("body")
            if body is None and spec.get("body_b64") is not None:
                body = f"(binary body, {len(str(spec.get('body_b64')))} base64 characters)"
            rec = {
                "id": aid, "key": key, "created": self.clock(),
                "expires": self.clock() + (self.policy.timeout_seconds if self.policy else 600),
                "method": str(spec.get("method", "")).upper(),
                "url": self.redactor.text(str(spec.get("url", ""))),
                "session": spec.get("session"),
                "headers": self.redactor.headers([(str(k), str(v)) for k, v in
                                                  (spec.get("headers") or {}).items()])
                if isinstance(spec.get("headers"), dict) else [],
                "body_preview": self.redactor.text(str(body))[:PREVIEW] if body is not None else None,
                "gate_reason": reason,
                "why": self.redactor.text(str(why))[:500],
            }
            self._write(aid + ".json", rec)
            return aid

    def status(self, aid: str) -> str:
        """pending, approved, denied, expired, used or unknown."""
        if not ID.match(str(aid)):
            return "unknown"
        rec = self._read(aid + ".json")
        if rec is None:
            return "unknown"
        if os.path.exists(os.path.join(self.folder, aid + ".used")):
            return "used"
        dec = self._read(aid + ".decision.json")
        if dec is not None:
            return "approved" if dec.get("decision") == "approve" else "denied"
        if self.clock() > float(rec.get("expires", 0)):
            return "expired"
        return "pending"

    def consume(self, aid: str, spec: dict) -> tuple[bool, str]:
        """Use an approval for one send. The request must be the one approved."""
        with self._lock:
            st = self.status(aid)
            if st != "approved":
                return False, f"approval {aid} is {st}"
            rec = self._read(aid + ".json") or {}
            if rec.get("key") != request_key(spec):
                return False, f"approval {aid} was for a different request; nothing changed may be sent"
            with open(os.path.join(self.folder, aid + ".used"), "w", encoding="utf-8") as fh:
                fh.write(str(self.clock()))
            return True, "approved by you"

    # ---- your side (eva approve) -------------------------------------------
    def pending(self) -> list[dict]:
        return [r for r in self._all() if self.status(r["id"]) == "pending"]

    def decide(self, aid: str, approve: bool, note: str = "") -> None:
        if self.status(aid) != "pending":
            raise ValueError(f"{aid} is {self.status(aid)}, not pending")
        self._write(aid + ".decision.json", {"decision": "approve" if approve else "deny",
                                              "at": self.clock(), "note": note[:200]})

    def get(self, aid: str) -> dict | None:
        return self._read(aid + ".json") if ID.match(str(aid)) else None

    # ---- files -------------------------------------------------------------
    def _all(self) -> list[dict]:
        out = []
        for name in sorted(os.listdir(self.folder)) if os.path.isdir(self.folder) else []:
            if name.endswith(".json") and not name.endswith(".decision.json") and ID.match(name[:-5]):
                rec = self._read(name)
                if rec:
                    out.append(rec)
        return sorted(out, key=lambda r: r.get("created", 0))

    def _read(self, name: str) -> dict | None:
        try:
            with open(os.path.join(self.folder, name), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def _write(self, name: str, obj: dict) -> None:
        tmp = os.path.join(self.folder, name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2)
        os.replace(tmp, os.path.join(self.folder, name))


def describe(rec: dict) -> list[str]:
    lines = [f"{rec['id']}  {rec['method']} {rec['url']}",
             f"  session: {rec.get('session') or 'none'}   asked because: {rec.get('gate_reason')}"]
    if rec.get("why"):
        lines.append(f"  the agent says (untrusted): {rec['why']}")
    for k, v in rec.get("headers") or []:
        lines.append(f"  header {k}: {v}")
    if rec.get("body_preview") is not None:
        lines.append("  body: " + rec["body_preview"].replace("\n", "\\n")[:600])
    return lines
