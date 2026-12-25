"""Bring the findings an agent run filed into EVA's review queue.

The agents write eva_runs/<run>/vulnerabilities.json. For each report EVA:
1. works out the bug class from the CWE and the title (the agents' finding_class only
   says dynamic, sast or dependency),
2. drops it, with the reason recorded, when the endpoint is out of scope, the class
   is one the program does not accept, or EVA already has the same endpoint and class,
3. links the requests EVA's gateway logged for that endpoint during the run (every
   sandbox request went through the gateway, so the evidence is EVA's own, redacted),
4. re-checks it with EVA's validator where EVA has one for the class (GET/HEAD only,
   with controls; anything else waits for your approval),
5. files it: "validated" (validator confirmed with a working control; a draft goes
   to review/), "unconfirmed" (the agents say yes, EVA could not reproduce it: read both),
   "needs_approval" (state-changing replay), or "rejected" with the reason.
Nothing is ever submitted. Text in the agents' reports came partly from target pages,
so it is data for you to read, never instructions to Eva.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.parse

from . import proof
from .hunt import promote
from .scope.gate import decide
from .agentrun import scope_targets

VALIDATED_CLASSES = ("idor", "bola", "bfla", "info_disclosure", "reflected_xss", "open_redirect", "cors",
                     "ssti", "sqli", "path_traversal")

CWE_CLASS = {
    "601": "open_redirect",
    "942": "cors", "346": "cors",
    "1336": "ssti",
    "89": "sqli", "564": "sqli",
    "79": "xss", "80": "xss",
    "639": "idor",
    "862": "bfla", "863": "bfla", "285": "bfla", "269": "bfla",
    "200": "info_disclosure", "209": "info_disclosure", "538": "info_disclosure", "532": "info_disclosure",
    "548": "info_disclosure", "552": "info_disclosure", "215": "info_disclosure", "312": "info_disclosure",
    "918": "ssrf", "611": "xxe", "22": "path_traversal", "23": "path_traversal", "78": "command_injection",
    "77": "command_injection", "94": "code_injection", "352": "csrf", "1021": "clickjacking",
    "287": "auth_bypass", "306": "auth_bypass", "384": "session_fixation", "613": "session_expiry",
    "434": "file_upload", "502": "deserialization", "1321": "prototype_pollution", "444": "request_smuggling",
    "525": "cache", "524": "cache", "915": "mass_assignment", "770": "rate_limit", "307": "rate_limit",
    "347": "jwt", "345": "jwt",
}

TITLE_CLASS = [
    (r"open redirect", "open_redirect"),
    (r"\bcors\b|cross-origin resource", "cors"),
    (r"template injection|\bssti\b", "ssti"),
    (r"sql injection|\bsqli\b", "sqli"),
    (r"reflected (cross-site scripting|xss)", "reflected_xss"),
    (r"stored (cross-site scripting|xss)", "stored_xss"),
    (r"dom[- ]based (cross-site scripting|xss)|dom xss", "dom_xss"),
    (r"cross-site scripting|\bxss\b", "xss"),
    (r"\bidor\b|insecure direct object|\bbola\b|broken object", "idor"),
    (r"\bbfla\b|function level|privilege escalation|admin (function|endpoint)", "bfla"),
    (r"\bssrf\b|server-side request forgery", "ssrf"),
    (r"path traversal|directory traversal|local file (inclusion|read)|\blfi\b|arbitrary file read", "path_traversal"),
    (r"information disclosure|exposure of|leak|exposed", "info_disclosure"),
]


def bug_class(report: dict) -> str:
    title = str(report.get("title") or "").lower()
    for pat, cls in TITLE_CLASS:
        if re.search(pat, title):
            if cls == "xss":
                break
            return cls
    cwe = re.sub(r"\D", "", str(report.get("cwe") or ""))
    cls = CWE_CLASS.get(cwe)
    if cls == "xss" or (cls is None and re.search(r"cross-site scripting|\bxss\b", title)):
        return "xss"
    if cls:
        return cls
    return "other"


def _url(report: dict, base: str) -> str:
    ep = str(report.get("endpoint") or report.get("target") or "").strip()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)", ep, re.I)
    if m:
        ep = m.group(2)
    if not ep:
        return ""
    if ep.startswith("/"):
        return base.rstrip("/") + ep
    if not re.match(r"^https?://", ep):
        return ""
    return ep


def _method(report: dict) -> str:
    m = str(report.get("method") or "").strip().upper()
    if not m:
        ep = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s", str(report.get("endpoint") or ""), re.I)
        m = ep.group(1).upper() if ep else "GET"
    return m


def _parameter(url: str, report: dict) -> str:
    names = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)]
    if len(names) == 1:
        return names[0]
    text = " ".join(str(report.get(k) or "") for k in ("title", "description", "poc_description"))
    for n in names:
        if re.search(rf"[`'\"\s]{re.escape(n)}[`'\"\s]", f" {text} "):
            return n
    return ""


def _path(url: str) -> str:
    sp = urllib.parse.urlsplit(url)
    return (sp.path or "/") + (f"?{sp.query}" if sp.query else "")


def _endpoint(url: str) -> str:
    sp = urllib.parse.urlsplit(url)
    return f"{sp.scheme}://{sp.netloc}{sp.path or '/'}"


def load_reports(run_dir: str) -> list[dict]:
    path = os.path.join(run_dir, "vulnerabilities.json")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError(f"{path} is not a list of reports")
    return [r for r in data if isinstance(r, dict)]


def latest_run(eva_dir: str) -> str | None:
    root = os.path.join(eva_dir, "eva_runs")
    if not os.path.isdir(root):
        return None
    runs = [os.path.join(root, d) for d in os.listdir(root)
            if os.path.isfile(os.path.join(root, d, "vulnerabilities.json"))]
    return max(runs, key=os.path.getmtime) if runs else None


def _linked_evidence(store, url: str, method: str, start: float | None, end: float | None) -> list[str]:
    if store is None:
        return []
    want = _endpoint(url)
    out = []
    for rec in store.between(start, end):
        if rec and rec.get("method") == method and _endpoint(rec.get("url") or "") == want:
            out.append(rec["id"])
    return out[-5:]


def import_run(program_dir: str, scope, db, run_dir: str, *, make_validator=None, egress=None, evidence_store=None,
               since: float | None = None, until: float | None = None, proof_runner=None) -> list[dict]:
    """Import one agent run. Returns one dict per report with what happened to it."""
    reports = load_reports(run_dir)
    run_name = os.path.basename(os.path.normpath(run_dir))
    run_id = f"eva-{run_name}"
    if not db.one("SELECT id FROM runs WHERE id = ?", (run_id,)):
        db.start_run(run_id, "agents")
    base = next(iter(scope_targets(scope)), "")
    os.makedirs(os.path.join(program_dir, "unproven"), exist_ok=True)
    out = []
    for rep in reports:
        rid = str(rep.get("id") or "")
        res = {"eva_id": rid, "title": str(rep.get("title") or "")[:200]}
        out.append(res)
        if db.one("SELECT id FROM candidates WHERE run_id = ? AND hypothesis_id = ?", (run_id, f"eva:{rid}")):
            res.update(status="skipped", reason="already imported")
            continue
        cls = bug_class(rep)
        url = _url(rep, base)
        method = _method(rep)
        res["bug_class"] = cls
        if not url:
            res.update(status="skipped", reason="the report names no URL (code or dependency finding); read it in the agent run")
            continue
        d = decide(scope, "GET", url)
        if not d.allowed and d.verdict != "approval":
            res.update(status="skipped", reason=f"endpoint out of scope: {d.reason}")
            continue
        if cls in scope.excluded_bug_classes:
            res.update(status="skipped", reason=f"the program does not accept {cls}")
            continue
        endpoint = _endpoint(url)
        dup = db.find_duplicate(endpoint, cls)
        if dup:
            res.update(status="skipped", reason=f"EVA already has {dup['id']} for this endpoint and class")
            continue
        sev = str(rep.get("severity") or "info").lower()
        why = str(rep.get("impact") or rep.get("description") or "")[:600] or "the agents gave no reason"
        poc = {"method": method, "path": _path(url), "parameter": _parameter(url, rep), "session": None,
               "eva_report": os.path.join(run_dir, "vulnerabilities", f"{rid}.md"),
               "eva_poc": str(rep.get("poc_script_code") or "")[:4000]}
        ev = _linked_evidence(evidence_store, url, method, since, until)
        cid = db.add_candidate(run_id, {
            "hypothesis_id": f"eva:{rid}", "endpoint": endpoint, "bug_class": cls,
            "title": f"[agents] {res['title']}", "evidence_ids": ev, "poc": poc, "severity": sev,
            "severity_reason": f"agents: {why}"})
        res["candidate_id"] = cid
        cand = db.candidate(cid)
        sp = urllib.parse.urlsplit(url)
        validator = make_validator(f"{sp.scheme}://{sp.netloc}") if make_validator else None
        if validator is None or cls not in VALIDATED_CLASSES + ("xss",):
            status, reason, v = "unconfirmed", (
                "EVA has no validator for this class; read the agents' report and reproduce it yourself"
                if validator is not None else "not re-checked (no gateway)"), None
        else:
            if cls == "xss":
                cand["bug_class"] = "reflected_xss"
            v = validator.validate(cand)
            verdict = v.get("verdict")
            if verdict == "confirmed" and v.get("control_ok"):
                status, reason = "validated", f"EVA's validator confirmed it with a working control: {v.get('reason')}"
            elif verdict == "needs_approval":
                status, reason = "needs_approval", v.get("reason")
            elif verdict in ("public_object", "shared_object"):
                status, reason = "rejected", f"EVA's validator: {v.get('reason')}"
            else:
                status, reason = "unconfirmed", f"EVA could not reproduce it ({verdict}): {v.get('reason')}"
        script = str(rep.get("poc_script_code") or "")
        if status == "unconfirmed" and proof_runner is not None and script.strip():
            # no built-in validator proved it, so run the agents' own proof script as attack and control
            pr = proof_runner.run(script)
            proof.save(program_dir, cid, script, pr)
            v = {**(v or {}), "proof_script": {k: pr.get(k) for k in ("outcome", "reason", "sha256", "ran_at")}}
            if pr["outcome"] == "proven":
                status = "validated"
                v.update(verdict="confirmed", control_ok=True, method="proof_script", reason=pr["reason"])
                reason = f"EVA ran the agents' proof script: {pr['reason']} (proofs/{cid}/)"
            else:
                reason = f"{reason}; proof script {pr['outcome'].replace('_', ' ')}: {pr['reason']}"
        triage = {"verdict": "needs_human", "provider": "none (found by the agents)", "reason": reason}
        db.set_candidate(cid, status=status, validation=v or {}, triage=triage)
        record = {**cand, "status": status, "gate_reason": reason, "validation": v, "triage": triage}
        if status == "validated":
            for sub in ("findings", "review"):
                os.makedirs(os.path.join(program_dir, sub), exist_ok=True)
            with open(os.path.join(program_dir, "findings", cid + ".json"), "w", encoding="utf-8") as fh:
                json.dump(record, fh, indent=2)
            with open(os.path.join(program_dir, "review", cid + ".md"), "w", encoding="utf-8") as fh:
                fh.write(promote.draft(program_dir, scope, cand, v, triage, egress))
        else:
            with open(os.path.join(program_dir, "unproven", cid + ".json"), "w", encoding="utf-8") as fh:
                json.dump(record, fh, indent=2)
        res.update(status=status, reason=reason)
    db.end_run(run_id, "imported", f"{len(reports)} agent reports", {"imported_at": time.time()})
    _score_dup_risk(program_dir, scope, db, out)
    try:  # the asset checklist: which hosts this run reached (eva/assets.py)
        from . import assets

        assets.refresh(program_dir)
    except (OSError, ValueError) as exc:
        print(f"asset list not updated: {exc}", file=sys.stderr)
    return out


def _score_dup_risk(program_dir: str, scope, db, out: list[dict]) -> None:
    """Phase 15: put a duplicate-risk estimate on every candidate (eva/duprisk.py)."""
    from . import duprisk
    from .kb.lookup import kb_path

    try:
        from . import chains

        found = chains.build(db, program_dir)
        chains.save(program_dir, found)
        scores = {r["id"]: r for r in duprisk.score_all(db, scope.program, program_dir, kb_path(program_dir),
                                                        chain_ids=chains.candidate_ids(found))}
    except (OSError, ValueError) as exc:  # an estimate never blocks an import
        print(f"duplicate risk not scored: {exc}", file=sys.stderr)
        return
    for res in out:
        r = scores.get(res.get("candidate_id"))
        if r:
            res["dup_risk"] = f"{r['level']} ({r['score']})"
