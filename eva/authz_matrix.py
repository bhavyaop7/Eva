"""Two-account permission matrix: every object the victim account can read, tried as
the attacker and with no login. Code only, no model spend.

Why: access-control bugs (IDOR/BOLA, broken auth on private APIs) are the most common
P1/P2s, and scanners cannot find them because they need two real accounts. Other AI
hunters mostly test the few endpoints they happen to look at; this tries every one the
victim session has touched.

How:
1. Read the evidence log: GET requests sent as the victim session that came back 2xx
   with data, on in-scope hosts. One per endpoint shape (`/api/orders/{id}`), preferring
   shapes with an object id; at most `limit`.
2. For each, EVA's IDOR validator replays it as the attacker, as the victim, with a
   made-up id (negative control) and with no login, all through the gateway (scope,
   rate limit and evidence log apply). Reads only: GET.
3. A row the validator confirms with a working control becomes a candidate, is saved in
   findings/ with a report draft in review/, and waits for you. Everything else is in the
   matrix file with the reason.

Results: programs/<p>/matrix/<timestamp>.json and the printed table.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import urllib.parse

from .recon.pipeline import template
from .scope.gate import decide

DEFAULT_LIMIT = 40
ID_SLOTS = ("{id}", "{uuid}", "{hex}")


def victim_reads(program_dir: str, scope, limit: int = DEFAULT_LIMIT, victim: str = "victim") -> list[dict]:
    """Distinct victim GETs with data, id-bearing shapes first. Each: url, origin, path, endpoint."""
    ev = os.path.join(program_dir, "evidence.db")
    if not os.path.exists(ev):
        return []
    db = sqlite3.connect(f"file:{ev}?mode=ro", uri=True)
    try:
        rows = db.execute(
            "SELECT url, ts FROM evidence WHERE session = ? AND method = 'GET' AND status BETWEEN 200 AND 299 "
            "AND resp_body IS NOT NULL AND length(resp_body) > 2 ORDER BY ts DESC LIMIT 5000", (victim,)).fetchall()
    except sqlite3.Error:
        rows = []
    finally:
        db.close()
    seen: dict[str, dict] = {}
    for url, _ts in rows:
        sp = urllib.parse.urlsplit(url)
        if sp.scheme not in ("http", "https") or not sp.netloc:
            continue
        shape = f"{sp.scheme}://{sp.netloc}{template(sp.path or '/')}"
        if shape in seen:
            continue
        if not decide(scope, "GET", url).allowed:
            continue
        path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
        seen[shape] = {"url": url, "origin": f"{sp.scheme}://{sp.netloc}", "path": path, "endpoint": shape,
                       "short": template(sp.path or "/"),
                       "has_id": any(s in shape for s in ID_SLOTS) or bool(sp.query)}
    items = sorted(seen.values(), key=lambda x: (not x["has_id"], x["endpoint"]))
    return items[:limit]


def _cand(it: dict, run_id: str) -> dict:
    return {"id": "matrix", "run_id": run_id, "endpoint": it["endpoint"], "bug_class": "idor",
            "title": f"IDOR: attacker reads the victim's {it['endpoint']}", "evidence_ids": [],
            "poc": {"method": "GET", "path": it["path"], "session": "attacker"},
            "severity": "high", "severity_reason": "matrix"}


def screen(program_dir: str, scope, make_validator, *, limit: int = DEFAULT_LIMIT, db=None) -> list[dict]:
    """For a hunt: the victim reads EVA's validator confirms, as candidates for the run's
    full gates (validator again, independent replay, triage). Skips known duplicates."""
    if not enabled() or "idor" in scope.excluded_bug_classes or "bola" in scope.excluded_bug_classes:
        return []
    out, validators = [], {}
    for it in victim_reads(program_dir, scope, limit):
        if db is not None and _dup(db, it):
            continue
        v = validators.get(it["origin"]) or validators.setdefault(it["origin"], make_validator(it["origin"]))
        cand = _cand(it, "")
        res = v.validate(cand)
        if res.get("verdict") == "confirmed" and res.get("control_ok"):
            cand.update(hypothesis_id=None, evidence_ids=[e for e in res.get("evidence_ids") or [] if e],
                        severity_reason="the permission matrix found the attacker reading the victim's object")
            cand["origin"], cand["short"] = it["origin"], it["short"]
            out.append(cand)
    return out


def _dup(db, it: dict):
    """A candidate EVA already has for this endpoint, written either way (full URL or path)."""
    for ep in (it["endpoint"], it["short"]):
        for cls in ("idor", "bola"):
            d = db.find_duplicate(ep, cls)
            if d:
                return d
    return None


def enabled() -> bool:
    return os.environ.get("EVA_MATRIX", "1") != "0"


def run(program_dir: str, scope, db, make_validator, *, limit: int = DEFAULT_LIMIT, egress=None,
        say=print, now: float | None = None) -> dict:
    """Replay every victim read as the attacker. make_validator(origin) -> Validator."""
    from .hunt import promote

    now = time.time() if now is None else now
    items = victim_reads(program_dir, scope, limit)
    run_id = time.strftime("matrix-%Y%m%d-%H%M%S", time.gmtime(now))
    out = {"run_id": run_id, "tested": 0, "confirmed": [], "rows": []}
    if not items:
        say("no victim reads in the evidence log yet: log in the victim session (or let EVA make the accounts) "
            "and run a hunt first, so EVA knows which objects belong to the victim")
        return out
    if "idor" in scope.excluded_bug_classes or "bola" in scope.excluded_bug_classes:
        say("the program does not accept IDOR/BOLA (scope.yaml excluded_bug_classes); nothing to do")
        return out
    db.start_run(run_id, "matrix (code)")
    validators: dict = {}
    for it in items:
        v = validators.get(it["origin"])
        if v is None:
            v = validators[it["origin"]] = make_validator(it["origin"])
        cand = _cand(it, run_id)
        res = v.validate(cand)
        out["tested"] += 1
        checks = {c.get("name"): c.get("status") for c in res.get("checks") or [] if isinstance(c, dict)}
        row = {"endpoint": it["endpoint"], "path": it["path"], "verdict": res.get("verdict"),
               "control_ok": bool(res.get("control_ok")), "reason": res.get("reason"), "statuses": checks}
        out["rows"].append(row)
        say(f"  {str(res.get('verdict')):16} {it['endpoint']}  {res.get('reason', '')}"[:220])
        if res.get("verdict") != "confirmed" or not res.get("control_ok"):
            continue
        dup = _dup(db, it)
        if dup:
            row["duplicate_of"] = dup["id"]
            continue
        cand.update(hypothesis_id=f"matrix:{it['endpoint']}",
                    evidence_ids=[c for c in (res.get("evidence_ids") or []) if c],
                    severity_reason="the attacker account reads another account's private object; "
                                    "EVA's validator confirmed it with a made-up-id and a no-login control")
        cid = db.add_candidate(run_id, cand)
        triage = {"verdict": "needs_human", "provider": "none (permission matrix, code)",
                  "reason": f"EVA's validator confirmed it with a working control: {res.get('reason')}"}
        db.set_candidate(cid, status="validated", validation=res, triage=triage)
        stored = db.candidate(cid)
        for sub in ("findings", "review"):
            os.makedirs(os.path.join(program_dir, sub), exist_ok=True)
        with open(os.path.join(program_dir, "findings", cid + ".json"), "w", encoding="utf-8") as fh:
            json.dump({**stored, "validation": res, "triage": triage}, fh, indent=2, default=str)
        with open(os.path.join(program_dir, "review", cid + ".md"), "w", encoding="utf-8") as fh:
            fh.write(promote.draft(program_dir, scope, stored, res, triage, egress))
        row["candidate_id"] = cid
        out["confirmed"].append(cid)
    db.end_run(run_id, "done", f"{out['tested']} endpoints, {len(out['confirmed'])} confirmed",
               {"matrix": {"tested": out["tested"], "confirmed": out["confirmed"]}})
    mdir = os.path.join(program_dir, "matrix")
    os.makedirs(mdir, exist_ok=True)
    with open(os.path.join(mdir, run_id + ".json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, default=str)
    return out
