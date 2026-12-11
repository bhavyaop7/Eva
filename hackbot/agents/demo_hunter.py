"""Scripted hunter for the offline Demo provider.

It is deliberately naive: it submits anything where the attacker gets the same
200 response as the victim, so the validator's controls (public object,
nonexistent id, shared object) have something to catch. It is not a model,
and results produced with it say nothing about how a model would do.
"""

from __future__ import annotations

import json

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


demo.register("hunter", demo.scripted(_hunt))
