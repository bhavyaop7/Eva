"""Validator, code first. Fresh context: it reads only the candidate's PoC and
the recon output, never the hunter's conversation, and replays through the
same scope gateway.

IDOR/BOLA: replay as the attacker, fetch the victim's own response, then two
controls: a nonexistent id (the endpoint must not hand out data for any id)
and no login at all (a public object is not an IDOR). If recon knows the
collection endpoint, the attacker's own listing is checked too, so an object
shared with the attacker is not reported.
BFLA: replay as the attacker, control with no login.
Information disclosure: replay with no login; code looks for private data
(secret-shaped values masked by the evidence store, private field names, a
list of email addresses); control: a made-up sibling path must not answer
with the same data (a catch-all page is not a finding).
Reflected input: send a fresh marker with a harmless <b> tag in the named
parameter; confirmed only if it comes back raw in an HTML response; control:
the same request without the parameter must not contain the marker.

Only GET, HEAD and OPTIONS are replayed. Anything else is not sent and comes
back as needs_approval.
"""

from __future__ import annotations

import json
import re
import secrets
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..recon.pipeline import template

SAFE = {"GET", "HEAD", "OPTIONS"}
NONEXISTENT_INT = "987654321"
MASK = "[REDACTED]"
PRIVATE_KEYS = re.compile(r"pass(word)?(_?hash)?|hash|secret|api_?key|token|ssn|card_?number|cvv|private|"
                          r"dsn|connection_?string|db_?url|database_?url", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _keys(obj, out: set, depth: int = 0) -> set:
    if depth > 8:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k))
            _keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:200]:
            _keys(v, out, depth + 1)
    return out


def sensitive_signals(body: str | None) -> list[str]:
    """What in a response looks private. Code rules, no model. Empty: nothing."""
    body = body or ""
    out = []
    if MASK in body:
        out.append("secret-shaped value (masked as [REDACTED] in evidence)")
    data = _json(body)
    if data is not None:
        hits = sorted(k for k in _keys(data, set()) if PRIVATE_KEYS.fullmatch(k) or PRIVATE_KEYS.search(k)
                      and not k.lower().endswith(("_count", "_at", "_id")))
        if hits:
            out.append("private field names: " + ", ".join(hits[:10]))
    emails = set(EMAIL.findall(body))
    if len(emails) >= 2:
        out.append(f"{len(emails)} distinct email addresses")
    return out


def _ctype(egress, eid) -> str:
    ev = egress.evidence(eid) or {} if eid else {}
    return next((v for k, v in ev.get("resp_headers") or [] if k.lower() == "content-type"), "")


def with_param(path: str, name: str, value: str | None) -> str:
    """path with query parameter `name` set to value (None: removed)."""
    p = urlsplit(path)
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != name]
    if value is not None:
        q.append((name, value))
    return urlunsplit(("", "", p.path, urlencode(q), ""))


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
        if cand["bug_class"] == "info_disclosure":
            return self._exposure(cand, method, path)
        if cand["bug_class"] == "reflected_xss":
            return self._reflection(cand, method, path, str(poc.get("parameter") or ""))
        if cand["bug_class"] == "bfla":
            return self._bfla(cand, method, path)
        return self._done(cand, "not_reproduced", False, [], f"no validator for {cand['bug_class']}")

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

    def _exposure(self, cand, method, path):
        p = self._get(method, path, None)
        head, _, last = urlsplit(path).path.rstrip("/").rpartition("/")
        sibling = f"{head}/{last}-eva-missing-{secrets.token_hex(3)}"
        n = self._get(method, sibling, None)
        checks = [("no_login", p), ("made_up_sibling", n)]
        signals = sensitive_signals(p.get("body"))
        control_ok = (n.get("status") or 0) >= 400 or not (self._2xx(n) and same_body(n.get("body"), p.get("body")))
        if not self._2xx(p) or payload_empty(p.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks,
                              f"without a login the endpoint answered {p.get('status')} with no data")
        if not signals:
            return self._done(cand, "not_sensitive", control_ok, checks,
                              "answers without a login, but code found nothing private in the response")
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks,
                              "a made-up sibling path answers with the same data; it may be a catch-all")
        return self._done(cand, "confirmed", True, checks,
                          "private data without a login: " + "; ".join(signals))

    def _reflection(self, cand, method, path, param):
        names = [k for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)]
        if not param or param not in names:
            return self._done(cand, "not_reproduced", False, [], "PoC names no query parameter to test")
        marker = "eva" + secrets.token_hex(4)
        probe = self._get(method, with_param(path, param, marker + "<b>"), cand["poc"].get("session")
                          if cand["poc"].get("session") in ("attacker",) else None)
        bare = self._get(method, with_param(path, param, None), None)
        checks = [("marker", probe), ("without_parameter", bare)]
        body = probe.get("body") or ""
        ctype = _ctype(self.egress, probe.get("evidence_id")).lower()
        control_ok = marker not in (bare.get("body") or "")
        if not self._2xx(probe):
            return self._done(cand, "not_reproduced", control_ok, checks, f"the probe got {probe.get('status')}")
        if marker + "<b>" not in body:
            why = "the marker comes back escaped" if marker in body else "the marker is not reflected"
            return self._done(cand, "not_reproduced", control_ok, checks, why)
        if "html" not in ctype:
            return self._done(cand, "not_html", control_ok, checks,
                              f"reflected raw, but the response is {ctype or 'not typed'}, not an HTML page")
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks, "the marker shows up without the parameter too")
        return self._done(cand, "confirmed", True, checks,
                          f"a fresh marker with a raw <b> tag in {param} comes back unescaped in an HTML page")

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
