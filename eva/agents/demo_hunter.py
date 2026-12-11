"""Scripted hunters for the offline Demo provider, one script per agent.

They are deliberately naive: the access-control script submits anything where
the attacker gets the same 200 response as the victim, the exposure script
submits any endpoint that answers without a login, and the reflection script
submits any raw reflection whatever the content type. That gives the
validator's controls (public object, nonexistent id, shared object, nothing
private, not HTML) something to catch. They are not a model, and results
produced with them say nothing about how a model would do.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from ..providers import demo


def _ids(body: str) -> list:
    try:
        data = json.loads(body or "null")
    except ValueError:
        return []
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        data = data["data"]
    if isinstance(data, list):
        return [d["id"] for d in data if isinstance(d, dict) and "id" in d]
    return []


def _same(a: str, b: str) -> bool:
    try:
        return json.loads(a) == json.loads(b)
    except ValueError:
        return (a or "").strip() == (b or "").strip()


def _one(results: list) -> dict:
    return results[0]["data"] if results else {}


def _hunt(system, messages):
    call = demo.tool_use
    eps = _one((yield [call("read_recon", {"kind": "endpoints"})])).get("endpoints", [])
    accounts = _one((yield [call("read_recon", {"kind": "accounts"})])).get("accounts", {}) or {}
    yield [call("read_recon", {"kind": "memory"})]  # read, not acted on: the script is fixed
    victim_objects = ((accounts.get("victim") or {}).get("objects") or {})
    templates = [e["endpoint"] for e in eps]
    for t in victim_objects:
        if t not in templates:  # endpoints you listed in accounts.yaml count too
            eps.append({"endpoint": t, "has_object_id": "{id}" in t, "collection": None, "examples": []})
    submitted, disproved = [], []

    for e in eps:
        t = e["endpoint"]
        if e.get("has_object_id") and t.endswith("{id}"):
            r = _one((yield [call("record_hypothesis", {
                "endpoint": t, "bug_class": "idor",
                "hypothesis": f"{t} returns any user's object without checking the owner",
                "expected_signal": "attacker gets 200 with the same body the victim gets for the victim's object",
                "disproof": "attacker gets 401, 403 or 404 for the victim's object"})]))
            hid = r["hypothesis_id"]

            def get(path, session, _hid=hid):
                return call("http_request", {"hypothesis_id": _hid, "method": "GET", "path": path,
                                             "session": session})
            ids = list(victim_objects.get(t) or [])
            if not ids and e.get("collection"):
                v = _one((yield [get(e["collection"], "victim")]))
                a = _one((yield [get(e["collection"], "attacker")]))
                vids, aids = _ids(v.get("body", "")), _ids(a.get("body", ""))
                ids = [i for i in vids if i not in aids] or vids
            if not ids:
                ids = [x.rsplit("/", 1)[1] for x in e.get("examples") or []]
            if not ids:
                yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "inconclusive",
                                                 "note": "no victim object id found"})]
                continue
            path = t.replace("{id}", str(ids[0]))
            v = _one((yield [get(path, "victim")]))
            a = _one((yield [get(path, "attacker")]))
            if a.get("status") == 200 and v.get("status") == 200 and _same(a.get("body"), v.get("body")):
                s = _one((yield [call("submit_candidate", {
                    "hypothesis_id": hid, "title": f"IDOR: any user can read another user's object at {t}",
                    "endpoint": t, "bug_class": "idor",
                    "evidence_ids": [v["evidence_id"], a["evidence_id"]],
                    "poc": {"method": "GET", "path": path, "session": "attacker"},
                    "severity": "high",
                    "severity_reason": "the attacker reads the victim's private object by changing the id"})]))
                if s.get("candidate_id"):
                    submitted.append(s["candidate_id"])
                yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "supported"})]
            else:
                disproved.append(t)
                yield [call("close_hypothesis", {
                    "hypothesis_id": hid, "outcome": "disproved",
                    "note": f"attacker got {a.get('status')} where the victim got {v.get('status')}"})]
        elif "/admin" in t and "{" not in t:
            r = _one((yield [call("record_hypothesis", {
                "endpoint": t, "bug_class": "bfla",
                "hypothesis": f"{t} is an admin function that a normal user can call",
                "expected_signal": "attacker (normal user) gets 200 with admin data",
                "disproof": "attacker gets 401 or 403"})]))
            hid = r["hypothesis_id"]
            a = _one((yield [call("http_request", {"hypothesis_id": hid, "method": "GET", "path": t,
                                                   "session": "attacker"})]))
            if a.get("status") == 200:
                s = _one((yield [call("submit_candidate", {
                    "hypothesis_id": hid, "title": f"BFLA: a normal user can call {t}", "endpoint": t,
                    "bug_class": "bfla", "evidence_ids": [a["evidence_id"]],
                    "poc": {"method": "GET", "path": t, "session": "attacker"}, "severity": "high",
                    "severity_reason": "a normal user reaches an admin-only function and its data"})]))
                if s.get("candidate_id"):
                    submitted.append(s["candidate_id"])
                yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "supported"})]
            else:
                disproved.append(t)
                yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "disproved",
                                                 "note": f"attacker got {a.get('status')}"})]
    return [demo.text(f"Demo hunter done. Submitted {len(submitted)} candidates; "
                      f"disproved {len(disproved)} hypotheses.")]


EXPOSURE_WORDS = re.compile(r"export|debug|config|status|contact|backup|dump", re.I)


def _exposure(system, messages):
    call = demo.tool_use
    eps = _one((yield [call("read_recon", {"kind": "endpoints"})])).get("endpoints", [])
    yield [call("read_recon", {"kind": "memory"})]
    yield [call("load_skill", {"name": "info_disclosure"})]
    submitted = 0
    for e in eps:
        t = e["endpoint"]
        if "{" in t or not EXPOSURE_WORDS.search(t):
            continue
        hid = _one((yield [call("record_hypothesis", {
            "endpoint": t, "bug_class": "info_disclosure",
            "hypothesis": f"{t} hands out private data to someone who is not logged in",
            "expected_signal": "200 without a login with emails, keys or passwords in the body",
            "disproof": "401, 403 or 404 without a login, or only public data"})]))["hypothesis_id"]
        r = _one((yield [call("http_request", {"hypothesis_id": hid, "method": "GET", "path": t,
                                               "session": "none"})]))
        if r.get("status") == 200 and (r.get("body") or "").strip() not in ("", "{}", "[]"):
            a = _one((yield [call("http_request", {"hypothesis_id": hid, "method": "GET", "path": t,
                                                   "session": "attacker"})]))
            if a.get("evidence_id"):
                yield [call("diff_identity", {"evidence_a": r["evidence_id"], "evidence_b": a["evidence_id"]})]
            s = _one((yield [call("submit_candidate", {
                "hypothesis_id": hid, "title": f"Information disclosure: {t} answers without a login",
                "endpoint": t, "bug_class": "info_disclosure", "evidence_ids": [r["evidence_id"]],
                "poc": {"method": "GET", "path": t, "session": "none"}, "severity": "medium",
                "severity_reason": "anyone on the internet can read this response without an account"})]))
            submitted += bool(s.get("candidate_id"))
            yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "supported"})]
        else:
            yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "disproved",
                                             "note": f"no login: {r.get('status')}"})]
    return [demo.text(f"Demo exposure hunter done. Submitted {submitted} candidates.")]


MARKER = "eva1234"


def _reflection(system, messages):
    call = demo.tool_use
    forms = _one((yield [call("read_recon", {"kind": "forms"})])).get("forms", [])
    yield [call("load_skill", {"name": "reflected_xss"})]
    submitted, seen = 0, set()
    for f in forms:
        if f.get("method") != "GET":
            continue
        path = urlsplit(f.get("action") or "").path or "/"
        for field in f.get("inputs") or []:
            key = (path, field["name"])
            if key in seen:
                continue
            seen.add(key)
            hid = _one((yield [call("record_hypothesis", {
                "endpoint": path, "bug_class": "reflected_xss",
                "hypothesis": f"{path} writes the {field['name']} parameter into the page without escaping",
                "expected_signal": "the marker comes back with a raw <b> tag",
                "disproof": "the marker is escaped as &lt;b&gt; or not reflected"})]))["hypothesis_id"]
            probe = f"{path}?{field['name']}={MARKER}%3Cb%3E"
            r = _one((yield [call("http_request", {"hypothesis_id": hid, "method": "GET", "path": probe,
                                                   "session": "none"})]))
            if MARKER + "<b>" in (r.get("body") or ""):
                s = _one((yield [call("submit_candidate", {
                    "hypothesis_id": hid, "title": f"Reflected input: {field['name']} on {path} is not escaped",
                    "endpoint": path, "bug_class": "reflected_xss", "evidence_ids": [r["evidence_id"]],
                    "poc": {"method": "GET", "path": probe, "session": "none"}, "parameter": field["name"],
                    "severity": "medium",
                    "severity_reason": "a link can put markup into this page for whoever opens it"})]))
                submitted += bool(s.get("candidate_id"))
                yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "supported"})]
            else:
                yield [call("close_hypothesis", {"hypothesis_id": hid, "outcome": "disproved",
                                                 "note": "escaped or not reflected"})]
    return [demo.text(f"Demo reflection hunter done. Submitted {submitted} candidates.")]


SCRIPTS = {"access_control": _hunt, "exposure": _exposure, "reflection": _reflection}
AGENT_LINE = re.compile(r"^Agent: ([a-z_]+)", re.M)


def _dispatch(system, messages):
    """Picks the script by the 'Agent: <name>' line the orchestrator puts in
    the brief (code-written, never target content)."""
    first = messages[0]["content"] if messages and isinstance(messages[0].get("content"), str) else ""
    m = AGENT_LINE.search(first)
    script = SCRIPTS.get(m.group(1) if m else "access_control", _hunt)
    return (yield from script(system, messages))


demo.register("hunter", demo.scripted(_dispatch))
