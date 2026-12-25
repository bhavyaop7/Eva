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


# ---------------------------------------------------------------------------------------------
# Writes: the same two-account pass for PUT and PATCH (and DELETE only when asked).
#
# OpenHack's fixed authorization pass tries every route that takes an object id with every
# method, as the other account and with no login (design idea only; no OpenHack code is used).
# EVA's GET matrix covered reads; this covers writes, on EVA's own test accounts only:
#   1. take a write the victim session made (PUT/PATCH with a JSON body, on a path with an id)
#      and the victim's read of the same object;
#   2. send the same write as the attacker with one text field set to a fresh marker;
#   3. read the object as the victim: the marker there means the attacker changed the victim's
#      object;
#   4. control: the same write with no login and a second marker must not land;
#   5. put the victim's original value back (the victim's own write, as the victim).
# Every request goes through the gateway: scope, your go, the write policy (writes on EVA's own
# test accounts' objects pass under approval.writes: own_objects; anything held is reported as
# held, never retried), rate limits and the evidence log. DELETE removes the victim's object, so
# it runs only with --deletes, and its effect is the victim's read turning 404/410.
# ---------------------------------------------------------------------------------------------

WRITE_METHODS = ("PUT", "PATCH")
SKIP_FIELDS = ("id", "uuid", "password", "pass", "email", "token", "secret", "role", "owner", "user_id",
               "userid", "account", "created", "updated", "csrf")


def victim_writes(program_dir: str, scope, limit: int = DEFAULT_LIMIT, victim: str = "victim",
                  deletes: bool = False) -> list[dict]:
    ev = os.path.join(program_dir, "evidence.db")
    if not os.path.exists(ev):
        return []
    methods = WRITE_METHODS + (("DELETE",) if deletes else ())
    db = sqlite3.connect(f"file:{ev}?mode=ro", uri=True)
    try:
        rows = db.execute(
            f"SELECT method, url, req_headers, req_body FROM evidence WHERE session = ? AND status BETWEEN 200 AND 299 "
            f"AND method IN ({','.join('?' * len(methods))}) ORDER BY ts DESC LIMIT 2000",
            (victim, *methods)).fetchall()
    except sqlite3.Error:
        rows = []
    finally:
        db.close()
    seen: dict[str, dict] = {}
    for method, url, hdrs, body in rows:
        sp = urllib.parse.urlsplit(url)
        shape = f"{sp.scheme}://{sp.netloc}{template(sp.path or '/')}"
        key = f"{method} {shape}"
        if key in seen or not any(s in shape for s in ID_SLOTS):
            continue
        if not decide(scope, method, url).allowed and decide(scope, method, url).verdict != "approval":
            continue
        fields = {}
        if method != "DELETE":
            try:
                data = json.loads(body or "")
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            fields = data
            if not _marker_field(fields):
                continue
        path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
        seen[key] = {"method": method, "url": url, "origin": f"{sp.scheme}://{sp.netloc}", "path": path,
                     "endpoint": shape, "short": template(sp.path or "/"), "body": fields}
    return list(seen.values())[:limit]


def _marker_field(data: dict) -> str | None:
    for k, v in data.items():
        if isinstance(v, str) and not any(s in k.lower() for s in SKIP_FIELDS) and len(v) < 500:
            return k
    return None


def _send(egress, method, url, session, body=None) -> dict:
    spec = {"method": method, "url": url, "session": session}
    if body is not None:
        spec["body"] = json.dumps(body)
        spec["headers"] = {"Content-Type": "application/json"}
    r = egress.request(spec)
    out = {"ok": bool(r.get("ok")), "status": r.get("status"), "evidence_id": r.get("evidence_id"),
           "refused": None if r.get("ok") else (r.get("reason") or r.get("error") or r.get("refused"))}
    if r.get("ok") and r.get("evidence_id"):
        ev = egress.evidence(r["evidence_id"]) or {}
        out["body"] = ev.get("resp_body") or ""
    return out


def check_write(egress, it: dict, *, attacker: str = "attacker", victim: str = "victim", nonce: str | None = None) -> dict:
    """One victim write tried as the attacker, with a no-login control. Returns a matrix row."""
    nonce = nonce or os.urandom(4).hex()
    url, method = it["url"], it["method"]
    row = {"endpoint": it["endpoint"], "method": method, "path": it["path"], "evidence_ids": []}

    def ok(r):
        return r["ok"] and r["status"] is not None and 200 <= r["status"] < 300

    before = _send(egress, "GET", url, victim)
    row["evidence_ids"].append(before.get("evidence_id"))
    if not ok(before):
        return {**row, "verdict": "no_read", "reason": "the victim cannot read this object by its URL, so the "
                f"effect cannot be checked ({before.get('status') or before.get('refused')})"}
    if method == "DELETE":
        nol = _send(egress, "DELETE", url, None)
        mid = _send(egress, "GET", url, victim)
        row["evidence_ids"] += [nol.get("evidence_id"), mid.get("evidence_id")]
        if mid["status"] in (404, 410):
            return {**row, "verdict": "unauthenticated", "control_ok": False,
                    "reason": "the object was deleted with no login at all (report as broken authentication)"}
        att = _send(egress, "DELETE", url, attacker)
        after = _send(egress, "GET", url, victim)
        row["evidence_ids"] += [att.get("evidence_id"), after.get("evidence_id")]
        if att.get("refused"):
            return {**row, "verdict": "held" if "held" in str(att["refused"]) else "refused", "reason": str(att["refused"])}
        if after["status"] in (404, 410):
            return {**row, "verdict": "confirmed", "control_ok": True,
                    "reason": "the attacker deleted the victim's object (the victim's read turned "
                              f"{after['status']}); the no-login delete did not"}
        return {**row, "verdict": "not_reproduced", "control_ok": True,
                "reason": f"the victim's object is still there after the attacker's delete ({att.get('status')})"}
    field = _marker_field(it["body"])
    m_att, m_nol = f"eva-matrix-{nonce}-a", f"eva-matrix-{nonce}-n"
    nol = _send(egress, method, url, None, {**it["body"], field: m_nol})
    mid = _send(egress, "GET", url, victim)
    row["evidence_ids"] += [nol.get("evidence_id"), mid.get("evidence_id")]
    unauth = m_nol in (mid.get("body") or "")
    att = _send(egress, method, url, attacker, {**it["body"], field: m_att})
    after = _send(egress, "GET", url, victim)
    row["evidence_ids"] += [att.get("evidence_id"), after.get("evidence_id")]
    restore = _send(egress, method, url, victim, it["body"])
    row["restored"] = ok(restore)
    row["field"] = field
    if unauth:
        return {**row, "verdict": "unauthenticated", "control_ok": False,
                "reason": f"a write with no login changed the victim's {field} (report as broken authentication)"}
    if att.get("refused"):
        return {**row, "verdict": "held" if "held" in str(att["refused"]) else "refused", "reason": str(att["refused"])}
    if m_att in (after.get("body") or ""):
        return {**row, "verdict": "confirmed", "control_ok": True,
                "reason": f"the attacker's {method} set the victim's {field} to a fresh marker, seen in the victim's "
                          "own read; the same write with no login did not land"}
    return {**row, "verdict": "not_reproduced", "control_ok": True,
            "reason": f"the attacker's {method} answered {att.get('status')} but the victim's object did not change"}


def run_writes(program_dir: str, scope, db, egress, *, limit: int = DEFAULT_LIMIT, deletes: bool = False,
               say=print, now: float | None = None) -> dict:
    """The write pass. Confirmed rows become validated candidates with a draft in review/."""
    from .hunt import promote

    now = time.time() if now is None else now
    run_id = time.strftime("matrix-writes-%Y%m%d-%H%M%S", time.gmtime(now))
    out = {"run_id": run_id, "tested": 0, "confirmed": [], "rows": []}
    if "idor" in scope.excluded_bug_classes or "bola" in scope.excluded_bug_classes:
        say("the program does not accept IDOR/BOLA (scope.yaml excluded_bug_classes); nothing to do")
        return out
    items = victim_writes(program_dir, scope, limit, deletes=deletes)
    if not items:
        say("no victim writes with a JSON body on an object URL in the evidence log yet: have the victim "
            "account edit something (profile, address, order note) during a hunt first")
        return out
    db.start_run(run_id, "matrix writes (code)")
    for it in items:
        row = check_write(egress, it)
        out["tested"] += 1
        out["rows"].append(row)
        say(f"  {row['verdict']:16} {it['method']} {it['endpoint']}  {row['reason']}"[:240])
        if row["verdict"] != "confirmed":
            continue
        cand = {"id": "matrix", "run_id": run_id, "endpoint": it["endpoint"], "bug_class": "idor",
                "title": f"IDOR (write): attacker changes the victim's {it['endpoint']} with {it['method']}",
                "evidence_ids": [e for e in row["evidence_ids"] if e],
                "poc": {"method": it["method"], "path": it["path"], "session": "attacker"},
                "severity": "high", "hypothesis_id": f"matrix-write:{it['method']}:{it['endpoint']}",
                "severity_reason": "the attacker account changes another account's private object; "
                                   "a no-login control did not land"}
        dup = db.find_duplicate(it["endpoint"], "idor")
        if dup and str(dup.get("title", "")).startswith("IDOR (write)"):
            row["duplicate_of"] = dup["id"]
            continue
        cid = db.add_candidate(run_id, cand)
        validation = {"verdict": "confirmed", "control_ok": True, "reason": row["reason"], "checks": [],
                      "evidence_ids": cand["evidence_ids"], "method": "matrix_write"}
        triage = {"verdict": "needs_human", "provider": "none (permission matrix, code)", "reason": row["reason"]}
        db.set_candidate(cid, status="validated", validation=validation, triage=triage)
        stored = db.candidate(cid)
        for sub in ("findings", "review"):
            os.makedirs(os.path.join(program_dir, sub), exist_ok=True)
        with open(os.path.join(program_dir, "findings", cid + ".json"), "w", encoding="utf-8") as fh:
            json.dump({**stored, "validation": validation, "triage": triage, "matrix_row": row}, fh, indent=2, default=str)
        with open(os.path.join(program_dir, "review", cid + ".md"), "w", encoding="utf-8") as fh:
            fh.write(promote.draft(program_dir, scope, stored, validation, triage, egress))
        row["candidate_id"] = cid
        out["confirmed"].append(cid)
    db.end_run(run_id, "done", f"{out['tested']} writes, {len(out['confirmed'])} confirmed",
               {"matrix_writes": {"tested": out["tested"], "confirmed": out["confirmed"]}})
    mdir = os.path.join(program_dir, "matrix")
    os.makedirs(mdir, exist_ok=True)
    with open(os.path.join(mdir, run_id + ".json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, default=str)
    return out
