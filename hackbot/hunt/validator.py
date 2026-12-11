"""Validator, code first. Fresh context: it reads only the candidate's PoC and
the recon output, never the hunter's conversation, and replays through the
same scope gateway.

IDOR/BOLA: replay as the attacker, fetch the victim's own response, then two
controls: a nonexistent id (the endpoint must not hand out data for any id)
and no login at all (a public object is not an IDOR). If recon knows the
collection endpoint, the attacker's own listing is checked too, so an object
shared with the attacker is not reported.
BFLA: replay as the attacker, control with no login.

Only GET, HEAD and OPTIONS are replayed. Anything else is not sent and comes
back as needs_approval.
"""

from __future__ import annotations

import json
import re
import uuid

from ..recon.pipeline import template

SAFE = {"GET", "HEAD", "OPTIONS"}
NONEXISTENT_INT = "987654321"


def _json(body):
    try:
        return json.loads(body or "")
    except ValueError:
        return None


def same_body(a: str | None, b: str | None) -> bool:
    ja, jb = _json(a), _json(b)
    if ja is not None or jb is not None:
        return ja == jb
    return (a or "").strip() == (b or "").strip()


def payload_empty(body: str | None) -> bool:
    data = _json(body)
    if isinstance(data, dict) and "data" in data and set(data) <= {"data", "status", "message", "error"}:
        data = data["data"]
    return data in (None, {}, [], "")


def ids_in(body: str | None) -> list[str]:
    data = _json(body)
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        data = data["data"]
    if isinstance(data, list):
        return [str(d["id"]) for d in data if isinstance(d, dict) and "id" in d]
    return []


def control_path(path: str) -> str:
    head, _, last = path.rstrip("/").rpartition("/")
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", last):
        return f"{head}/{uuid.uuid4()}"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", last) and not last.isdigit():
        return f"{head}/{uuid.uuid4().hex[:len(last)]}"
    return f"{head}/{NONEXISTENT_INT}"


class Validator:
    def __init__(self, egress, base_url: str, recon_endpoints: list[dict] | None = None,
                 events=None) -> None:
        self.egress = egress
        self.base = base_url.rstrip("/")
        self.recon = {e["endpoint"]: e for e in (recon_endpoints or [])}
        self.events = events

    def _get(self, method: str, path: str, session: str | None) -> dict:
        r = self.egress.request({"method": method, "url": self.base + path, "session": session})
        out = {"path": path, "session": session or "none", "status": r.get("status"),
               "evidence_id": r.get("evidence_id"), "ok": bool(r.get("ok"))}
        if not r.get("ok"):
            out["refused"] = r.get("reason") or r.get("error")
            out["body"] = None
        else:
            ev = self.egress.evidence(r["evidence_id"]) or {}
            out["body"] = ev.get("resp_body")
        return out

    @staticmethod
    def _2xx(r: dict) -> bool:
        return r.get("ok") and r.get("status") is not None and 200 <= r["status"] < 300

    def validate(self, cand: dict) -> dict:
        poc = cand.get("poc") or {}
        method = str(poc.get("method", "")).upper()
        path = str(poc.get("path", ""))
        if method not in SAFE:
            return self._done(cand, "needs_approval", False, [], f"{method} is not replayed without your approval")
        if not path.startswith("/"):
            return self._done(cand, "not_reproduced", False, [], "PoC has no usable path")
        if cand["bug_class"] in ("idor", "bola"):
            return self._idor(cand, method, path)
        return self._bfla(cand, method, path)

    def _idor(self, cand, method, path):
        a = self._get(method, path, "attacker")
        v = self._get(method, path, "victim")
        n = self._get(method, control_path(path), "attacker")
        p = self._get(method, path, None)
        checks = [("attacker", a), ("victim", v), ("nonexistent_id", n), ("no_login", p)]
        coll = (self.recon.get(template(path)) or {}).get("collection")
        shared = False
        if coll:
            listing = self._get("GET", coll, "attacker")
            checks.append(("attacker_listing", listing))
            shared = path.rstrip("/").rsplit("/", 1)[1] in ids_in(listing.get("body"))
        control_ok = (n.get("status") or 0) >= 400 or (self._2xx(n) and payload_empty(n.get("body")))
        if not self._2xx(a):
            return self._done(cand, "not_reproduced", control_ok, checks, f"attacker got {a.get('status')}")
        if not self._2xx(v):
            return self._done(cand, "not_reproduced", control_ok, checks,
                              f"the victim gets {v.get('status')} for this object, so it is not the victim's")
        if payload_empty(a.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks, "the attacker's response holds no data")
        if not same_body(a.get("body"), v.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks,
                              "the attacker's response differs from the victim's own")
        if self._2xx(p) and same_body(p.get("body"), a.get("body")):
            return self._done(cand, "public_object", control_ok, checks,
                              "the object is served without a login; it is public, not an IDOR")
        if shared:
            return self._done(cand, "shared_object", control_ok, checks,
                              "the object is in the attacker's own listing: it is the attacker's own or shared with them")
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks,
                              f"a nonexistent id also gets {n.get('status')} with data; the control did not work")
        return self._done(cand, "confirmed", True, checks,
                          "attacker gets the victim's own object; nonexistent id and no-login controls refused")

    def _bfla(self, cand, method, path):
        a = self._get(method, path, "attacker")
        p = self._get(method, path, None)
        checks = [("attacker", a), ("no_login", p)]
        control_ok = (p.get("status") or 0) in (401, 403) or ((p.get("status") or 0) >= 400)
        if not self._2xx(a) or payload_empty(a.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks, f"attacker got {a.get('status')}")
        if self._2xx(p):
            return self._done(cand, "public_object", control_ok, checks, "the function answers without a login")
        return self._done(cand, "confirmed", control_ok, checks,
                          "a normal user gets 2xx with data; without a login the same request is refused")

    def _done(self, cand, verdict, control_ok, checks, reason) -> dict:
        res = {"candidate_id": cand.get("id"), "verdict": verdict, "control_ok": bool(control_ok),
               "reason": reason,
               "checks": [{"name": name, "path": r["path"], "session": r["session"], "status": r["status"],
                           "evidence_id": r.get("evidence_id"), "refused": r.get("refused")}
                          for name, r in checks],
               "evidence_ids": [r["evidence_id"] for _, r in checks if r.get("evidence_id")]}
        if self.events:
            self.events.emit("validation", candidate_id=cand.get("id"), verdict=verdict, reason=reason)
        return res
