"""Duplicate risk: how likely a finding is to come back as a duplicate.

This is an estimate, not a check. Nobody outside a program can see the reports
other hunters sent privately. What EVA can see, it weighs:

- crowded findings: bug shapes every scanner and every AI hunter reports first
  (a lone reflected XSS in a query parameter, an open redirect on its own,
  CORS without credentials, missing headers, version banners ...);
- the program's own disclosed reports in the knowledge base, same class, and
  the same host or endpoint when the report names it;
- EVA's own earlier candidates on the same host and class;
- how long the endpoint has been there (surface map): new code lowers the risk;
- proof that needs two accounts, or a chain, lowers it: scanners can't do either.

The score is 0 to 100; 60 and up is high, 35 to 59 medium, the rest low.
Every point comes with a reason, so you can disagree with it.
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
from urllib.parse import urlsplit

from . import surface

HIGH, MEDIUM = 60, 35

# Bug shapes that scanners and other AI hunters find first. (class, words in the title or
# PoC that mark the crowded shape or None for the whole class, points, reason)
CROWDED = [
    ("clickjacking", None, 40, "clickjacking is found by every scanner and most programs reject it"),
    ("misconfiguration", r"header|hsts|csp|x-frame|banner|version|server:", 40,
     "missing headers and version banners are what every scanner reports"),
    ("cors", r"(?i)^(?!.*credential)", 30, "CORS without credentials is a common scanner finding"),
    ("open_redirect", None, 30, "a lone open redirect is reported often and usually rated low or N/A"),
    ("xss", r"(?i)reflect|query|param|search|\?", 25, "reflected XSS in a query parameter is what automated tools try first"),
    ("info_disclosure", r"(?i)stack|trace|debug|version|phpinfo|\.git|\.env|swagger|robots", 25,
     "exposed files and debug pages are found by wordlists everyone runs"),
    ("subdomain_takeover", None, 25, "dangling DNS is watched by many automated tools"),
    ("dos", None, 20, "denial of service is often out of scope and widely tried"),
    ("csrf", r"(?i)logout|login", 30, "CSRF on login or logout is a common low-value report"),
    ("auth_session", r"(?i)rate.?limit|brute|enumerat", 30, "missing rate limits and user enumeration are common low reports"),
]


def _host(endpoint: str, poc: dict | None) -> str:
    url = (poc or {}).get("url") or ""
    h = urlsplit(url).hostname if url else ""
    if h:
        return h.lower()
    if "://" in (endpoint or ""):
        return (urlsplit(endpoint).hostname or "").lower()
    m = re.match(r"^([A-Za-z0-9.-]+\.[A-Za-z]{2,})(/|$)", endpoint or "")
    return m.group(1).lower() if m else ""


def _path(endpoint: str) -> str:
    """Endpoints come as a full URL (agent runs), host/path, or a bare path."""
    if "://" in (endpoint or ""):
        return urlsplit(endpoint).path or "/"
    i = (endpoint or "").find("/")
    return endpoint[i:] if i >= 0 else (endpoint or "/")


def _names(program: str, host: str) -> list[str]:
    out = {program.lower()}
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        out.add(parts[-2].lower())
    return [n for n in out if len(n) >= 3]


def kb_matches(kb_file: str, names: list[str], bug_class: str, host: str, path: str) -> list[dict]:
    """The program's disclosed reports and writeups in the knowledge base for this class."""
    if not kb_file or not os.path.exists(kb_file) or not names:
        return []
    db = sqlite3.connect(f"file:{kb_file}?mode=ro", uri=True)
    try:
        q = ("SELECT id, title, url, body FROM entries WHERE kind IN ('report','writeup') AND bug_classes LIKE ?"
             " AND (" + " OR ".join("lower(program) = ?" for _ in names) + ") LIMIT 200")
        rows = db.execute(q, (f"% {bug_class} %", *names)).fetchall()
    except sqlite3.Error:
        return []
    finally:
        db.close()
    seg = [s for s in path.split("/") if s and not s.startswith("{") and len(s) > 2]
    out = []
    for rid, title, url, body in rows:
        text = f"{title} {body}".lower()
        out.append({"id": rid, "title": title[:120], "url": url,
                    "same_host": bool(host) and host in text,
                    "same_path": bool(seg) and all(s.lower() in text for s in seg[-2:])})
    return out


def score(cand: dict, *, program: str, program_dir: str, kb_file: str | None = None,
          own: list[dict] | None = None, in_chain: bool = False, now: float | None = None,
          surface_map: dict | None = None) -> dict:
    cls = (cand.get("bug_class") or "").lower()
    cls = "xss" if cls in ("reflected_xss", "stored_xss") else cls
    endpoint = cand.get("endpoint") or ""
    poc = cand.get("poc") if isinstance(cand.get("poc"), dict) else {}
    host, path = _host(endpoint, poc), _path(endpoint)
    text = f"{cand.get('title', '')} {endpoint} {poc.get('parameter', '')} {poc.get('path', '')}"
    pts, reasons = 0, []

    def add(n: int, why: str) -> None:
        nonlocal pts
        pts += n
        reasons.append(f"{'+' if n >= 0 else ''}{n}: {why}")

    for c, pat, n, why in CROWDED:
        if c == cls and (pat is None or re.search(pat, text, re.I)):
            add(n, why)
            break

    reps = kb_matches(kb_file or "", _names(program, host), cls, host, path)
    if any(r["same_path"] for r in reps):
        r = next(r for r in reps if r["same_path"])
        add(35, f"a disclosed report for this program names the same path (kb {r['id']}: {r['title']})")
    elif any(r["same_host"] for r in reps):
        r = next(r for r in reps if r["same_host"])
        add(20, f"a disclosed report for this program hits the same host and class (kb {r['id']})")
    elif reps:
        add(min(15, 5 + len(reps)), f"{len(reps)} disclosed {cls} report(s) for this program: hunters look here")

    same = [o for o in (own or []) if o.get("id") != cand.get("id") and o.get("bug_class") == cand.get("bug_class")
            and _host(o.get("endpoint", ""), o.get("poc") if isinstance(o.get("poc"), dict) else {}) == host
            and o.get("status") != "rejected"]
    if same:
        add(10, f"EVA already has {len(same)} {cls} candidate(s) on this host")

    age = surface.age_days(program_dir, host, path, now=now, surface_map=surface_map) if host else None
    if age is not None and age <= surface.BRIEF_DAYS:
        add(-25, f"EVA first saw this endpoint {age:.0f} day(s) ago: new code, least tested")
    elif age is not None and age >= 90:
        add(10, f"this endpoint has been there {age:.0f}+ days")

    if cls in ("idor", "bfla", "account_takeover", "mass_assignment", "business_logic", "race_condition") and (
            (poc.get("session") or "") or "victim" in str(cand.get("severity_reason", "")).lower()):
        add(-15, "the proof needs two accounts or a multi-step flow: scanners can't do that")
    if in_chain:
        add(-15, "part of a chain: the combined bug is rarer than either part")

    s = max(0, min(100, 30 + pts))
    level = "high" if s >= HIGH else "medium" if s >= MEDIUM else "low"
    return {"score": s, "level": level, "reasons": reasons or ["no signal either way (base 30)"],
            "kb_reports": [r["id"] for r in reps[:5]], "scored_at": time.time() if now is None else now,
            "note": "an estimate: private duplicates can't be seen by anyone outside the program"}


def score_all(db, program: str, program_dir: str, kb_file: str | None, chain_ids: set[str] | None = None,
              now: float | None = None) -> list[dict]:
    """Score every candidate and store it on the candidate (dup_risk)."""
    cands = db.candidates()
    smap = surface.load(program_dir)
    out = []
    for c in cands:
        r = score(c, program=program, program_dir=program_dir, kb_file=kb_file, own=cands,
                  in_chain=c["id"] in (chain_ids or set()), now=now, surface_map=smap)
        db.set_candidate(c["id"], dup_risk=r)
        out.append({"id": c["id"], "endpoint": c["endpoint"], "bug_class": c["bug_class"], "status": c["status"], **r})
    return sorted(out, key=lambda x: x["score"])
