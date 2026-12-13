"""Scripted hunters for the offline Demo provider, one script per agent.

They are deliberately naive: the access-control script submits anything where
the attacker gets the same 200 response as the victim, the exposure script
submits any endpoint that answers without a login, and the reflection script
submits any raw reflection whatever the content type, the redirect script
submits any redirect whose address mentions its marker, the CORS script
submits any response with an Access-Control-Allow-Origin header, and the
injection script submits any computed product and any "true" probe that
matches the baseline (ignoring the false one). That gives the validator's
controls (public object, nonexistent id, shared object, nothing private, not
HTML, same site, wildcard, calculator, no true/false split) something to
catch. They are not a model, and results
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


def _all(results: list) -> list:
    return [r["data"] for r in results]


def _get_inputs(forms: list, wanted=None) -> list:
    """(path, name, default value) for each GET form input, once."""
    out, seen = [], set()
    for f in forms:
        if f.get("method") != "GET":
            continue
        path = urlsplit(f.get("action") or "").path or "/"
        for field in f.get("inputs") or []:
            key = (path, field["name"])
            if key in seen or (wanted is not None and not wanted(field)):
                continue
            seen.add(key)
            out.append((path, field["name"], field.get("value", "")))
    return out


def _batch(hyps, call):
    """record_hypothesis for each spec in one turn; returns the hypothesis ids."""
    return [call("record_hypothesis", h) for h in hyps]


REDIRECT_NAMES = re.compile(r"next|url|return|redirect|continue|dest|goto|target", re.I)


def _redirect(system, messages):
    call = demo.tool_use
    forms = _one((yield [call("read_recon", {"kind": "forms"})])).get("forms", [])
    yield [call("load_skill", {"name": "open_redirect"})]
    inputs = _get_inputs(forms, lambda f: REDIRECT_NAMES.search(f["name"]))
    if not inputs:
        return [demo.text("Demo redirect hunter done. No redirect-looking parameters.")]
    hids = [d["hypothesis_id"] for d in _all((yield _batch([{
        "endpoint": path, "bug_class": "open_redirect",
        "hypothesis": f"{path} redirects to whatever URL is in {name}",
        "expected_signal": "a 3xx whose Location is the marker site",
        "disproof": "no redirect, or a redirect that stays on the same site"} for path, name, _ in inputs], call)))]
    probes = [f"{path}?{name}=https%3A%2F%2F{MARKER}.example.com%2F" for path, name, _ in inputs]
    rs = _all((yield [call("http_request", {"hypothesis_id": h, "method": "GET", "path": pr, "session": "none"})
                      for h, pr in zip(hids, probes)]))
    out, submitted = [], 0
    for (path, name, _), h, pr, r in zip(inputs, hids, probes, rs):
        loc = (r.get("redirect") or {}).get("location", "")
        if MARKER in loc:  # naive: the marker anywhere in the address
            out.append(call("submit_candidate", {
                "hypothesis_id": h, "title": f"Open redirect: {name} on {path} sends users to any site",
                "endpoint": path, "bug_class": "open_redirect", "evidence_ids": [r["evidence_id"]],
                "poc": {"method": "GET", "path": pr, "session": "none"}, "parameter": name, "severity": "low",
                "severity_reason": "a link on the real site can send its users to a site of the attacker's choice"}))
            out.append(call("close_hypothesis", {"hypothesis_id": h, "outcome": "supported"}))
            submitted += 1
        else:
            out.append(call("close_hypothesis", {"hypothesis_id": h, "outcome": "disproved",
                                                 "note": f"redirect went to {loc or 'nowhere'}"}))
    yield out
    return [demo.text(f"Demo redirect hunter done. Submitted {submitted} candidates.")]


def _cors(system, messages):
    call = demo.tool_use
    eps = _one((yield [call("read_recon", {"kind": "endpoints"})])).get("endpoints", [])
    yield [call("load_skill", {"name": "cors"})]
    targets = [e["endpoint"] for e in eps if e["endpoint"].startswith("/api/") and "{" not in e["endpoint"]
               and "/admin" not in e["endpoint"]]
    if not targets:
        return [demo.text("Demo CORS hunter done. No API endpoints.")]
    hids = [d["hypothesis_id"] for d in _all((yield _batch([{
        "endpoint": t, "bug_class": "cors",
        "hypothesis": f"{t} lets any website read the logged-in user's response",
        "expected_signal": "Access-Control-Allow-Origin echoes a made-up origin, with credentials",
        "disproof": "no CORS header, a fixed trusted origin, or * without credentials"} for t in targets], call)))]
    origin = f"https://{MARKER}.example.com"
    rs = _all((yield [call("http_request", {"hypothesis_id": h, "method": "GET", "path": t, "session": "attacker",
                                            "headers": {"Origin": origin}}) for h, t in zip(hids, targets)]))
    out, submitted = [], 0
    for t, h, r in zip(targets, hids, rs):
        acao = next((v for k, v in r.get("headers") or [] if k.lower() == "access-control-allow-origin"), "")
        if acao and r.get("status") == 200:  # naive: any CORS header at all
            out.append(call("submit_candidate", {
                "hypothesis_id": h, "title": f"CORS: {t} can be read by other websites", "endpoint": t,
                "bug_class": "cors", "evidence_ids": [r["evidence_id"]],
                "poc": {"method": "GET", "path": t, "session": "attacker"}, "severity": "medium",
                "severity_reason": "another website could read this response with the user's login"}))
            out.append(call("close_hypothesis", {"hypothesis_id": h, "outcome": "supported"}))
            submitted += 1
        else:
            out.append(call("close_hypothesis", {"hypothesis_id": h, "outcome": "disproved",
                                                 "note": f"Access-Control-Allow-Origin: {acao or 'absent'}"}))
    yield out
    return [demo.text(f"Demo CORS hunter done. Submitted {submitted} candidates.")]


def _injection(system, messages):
    call = demo.tool_use
    forms = _one((yield [call("read_recon", {"kind": "forms"})])).get("forms", [])
    yield [call("load_skill", {"name": "ssti"}), call("load_skill", {"name": "sqli"})]
    inputs = _get_inputs(forms)
    if not inputs:
        return [demo.text("Demo injection hunter done. No GET parameters.")]
    specs = []
    for path, name, value in inputs:
        specs.append(("ssti", path, name, value))
        if value:
            specs.append(("sqli", path, name, value))
    hids = [d["hypothesis_id"] for d in _all((yield _batch([{
        "endpoint": path, "bug_class": kind,
        "hypothesis": (f"{path} evaluates template syntax in {name}" if kind == "ssti"
                       else f"{path} puts {name} into a SQL query unescaped"),
        "expected_signal": ("{{7*191}} comes back as 1337" if kind == "ssti"
                            else "a true condition gives the same response as the plain value"),
        "disproof": "the probe comes back literally" if kind == "ssti" else "the true condition changes the response"}
        for kind, path, name, value in specs], call)))]
    reqs = []
    for (kind, path, name, value), h in zip(specs, hids):
        if kind == "ssti":
            reqs.append(call("http_request", {"hypothesis_id": h, "method": "GET", "session": "none",
                                              "path": f"{path}?{name}=%7B%7B7*191%7D%7D"}))
        else:
            reqs.append(call("http_request", {"hypothesis_id": h, "method": "GET", "session": "none",
                                              "path": f"{path}?{name}={value}"}))
            reqs.append(call("http_request", {"hypothesis_id": h, "method": "GET", "session": "none",
                                              "path": f"{path}?{name}={value}'%20AND%20'a'%3D'a"}))
    rs = iter(_all((yield reqs)))
    out, submitted = [], 0
    for (kind, path, name, value), h in zip(specs, hids):
        if kind == "ssti":
            r = next(rs)
            hit = "1337" in (r.get("body") or "")
            ev, poc = [r.get("evidence_id")], f"{path}?{name}=%7B%7B7*191%7D%7D"
            title = f"Template injection: {name} on {path} is evaluated"
            reason = "template syntax in a link is evaluated on the server; code execution may follow"
        else:
            base, true = next(rs), next(rs)
            hit = base.get("status") == 200 and _same(base.get("body"), true.get("body"))  # naive: no false check
            ev, poc = [base.get("evidence_id"), true.get("evidence_id")], f"{path}?{name}={value}"
            title = f"SQL injection: {name} on {path} changes the query"
            reason = "a link can change the database query behind this page and read other data"
        if hit and all(ev):
            out.append(call("submit_candidate", {
                "hypothesis_id": h, "title": title, "endpoint": path, "bug_class": kind, "evidence_ids": ev,
                "poc": {"method": "GET", "path": poc, "session": "none"}, "parameter": name, "severity": "high",
                "severity_reason": reason}))
            out.append(call("close_hypothesis", {"hypothesis_id": h, "outcome": "supported"}))
            submitted += 1
        else:
            out.append(call("close_hypothesis", {"hypothesis_id": h, "outcome": "disproved",
                                                 "note": "probe not evaluated" if kind == "ssti"
                                                 else "true condition changed the response"}))
    yield out
    return [demo.text(f"Demo injection hunter done. Submitted {submitted} candidates.")]


SCRIPTS = {"access_control": _hunt, "exposure": _exposure, "reflection": _reflection, "redirect": _redirect,
           "cors": _cors, "injection": _injection}
AGENT_LINE = re.compile(r"^Agent: ([a-z_]+)", re.M)


def _dispatch(system, messages):
    """Picks the script by the 'Agent: <name>' line the orchestrator puts in
    the brief (code-written, never target content)."""
    first = messages[0]["content"] if messages and isinstance(messages[0].get("content"), str) else ""
    m = AGENT_LINE.search(first)
    script = SCRIPTS.get(m.group(1) if m else "access_control", _hunt)
    return (yield from script(system, messages))


demo.register("hunter", demo.scripted(_dispatch))
