"""Chain builder: turn low findings into P1/P2 chains. Code only, no model spend.

Programs pay little for an open redirect or a self-XSS on its own, and those are the
findings every AI hunter reports first, so they come back as duplicates. Two of them
together are a different, rarer bug: open redirect + OAuth login is token theft; CORS
with credentials + a private API is account data theft; an id leak + an IDOR is mass
data exposure. This module matches EVA's own candidates (and the surface map, for
OAuth and login flows) against known chain recipes and writes what still has to be
proved. It never claims a chain is real: each one lists the proof step, and only a
validated end-to-end proof belongs in a report.

Results: programs/<p>/chains.json, `eva chains <p>`, and a brief section that tells the
agents which proof to try next.
"""

from __future__ import annotations

import json
import os
import re
import time

from .hunt.db import HuntDB

LIVE = ("unproven", "validated", "promoted", "needs_human", "unconfirmed", "needs_approval")
OAUTH = re.compile(r"/(oauth2?|authorize|auth/callback|sso|saml|openid|connect/authorize|login/callback)(/|$|\?)",
                   re.I)
LOGIN = re.compile(r"/(login|signin|sign-in|session|auth)(/|$|\?)", re.I)

# (first class, second class or surface signal, chain, severity, proof step)
RECIPES = [
    ("open_redirect", "@oauth", "OAuth token theft through the open redirect", "high",
     "Start the OAuth flow with redirect_uri (or the app's return parameter) pointing at the open redirect on "
     "an allowed host, ending at a host you control; show the code or token arrives in the final URL."),
    ("open_redirect", "@login", "Login redirect to an attacker site (phishing with the real domain)", "medium",
     "Show the login page's return parameter sends a freshly logged-in user through the open redirect."),
    ("cors", "idor", "Cross-origin theft of other users' objects", "high",
     "From an attacker origin, fetch the IDOR endpoint with credentials; show the victim's object is readable."),
    ("cors", "info_disclosure", "Cross-origin theft of private data", "high",
     "From an attacker origin, fetch the private endpoint with credentials and read the response."),
    ("cors", "@login", "Cross-origin read of the logged-in user's account data", "medium",
     "Show an authenticated endpoint trusts the attacker origin with credentials and returns private fields."),
    ("reflected_xss", "@login", "Account takeover through reflected XSS", "high",
     "Show the XSS runs on the logged-in origin and can read a CSRF token or change the email (on EVA's own "
     "account) without user action beyond the click."),
    ("reflected_xss", "cors", "XSS on a trusted origin to read private APIs", "high",
     "Run the XSS on the origin the CORS policy trusts and read the credentialed API response."),
    ("info_disclosure", "idor", "Mass data exposure: leaked ids feed the IDOR", "critical",
     "Show the leak lists other users' object ids and the IDOR returns their objects for those ids "
     "(two of EVA's own accounts are enough to prove it)."),
    ("idor", "bfla", "Privilege escalation: admin function plus other users' objects", "critical",
     "Show the admin-only function works for a normal user and reaches other accounts' data."),
    ("ssrf", "@cloud", "SSRF to cloud metadata (credentials)", "critical",
     "Show the SSRF reaches the metadata service (read the instance id only, never credentials)."),
    ("path_traversal", "info_disclosure", "File read of secrets or config", "critical",
     "Show the traversal reads a config file with secrets (redact them; prove with the file name and one key)."),
    ("open_redirect", "ssrf", "SSRF filter bypass through the open redirect", "high",
     "Point the SSRF at the open redirect on an allowed host, redirecting to an internal address."),
]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _signals(program_dir: str) -> dict:
    """Surface signals from the surface map: OAuth/SSO endpoints, login pages, cloud hosting."""
    out = {"@oauth": [], "@login": [], "@cloud": []}
    try:
        from . import surface

        m = surface.load(program_dir)
    except (OSError, ValueError):
        return out
    for key in m.get("endpoints", {}):
        path = "/" + key.split("/", 1)[1] if "/" in key else key
        if OAUTH.search(path):
            out["@oauth"].append(key)
        elif LOGIN.search(path):
            out["@login"].append(key)
    hosts = " ".join(m.get("endpoints", {}).keys())
    if re.search(r"amazonaws\.com|cloudfront|googleusercontent|azurewebsites|\.gcp\.|appspot", hosts, re.I):
        out["@cloud"].append("cloud-hosted")
    return out


def build(db: HuntDB, program_dir: str, now: float | None = None) -> list[dict]:
    """Every chain the recipes match, best first. Each: id, title, severity, parts, proof, status."""
    now = time.time() if now is None else now
    by_class: dict[str, list[dict]] = {}
    for c in db.candidates():
        if c.get("status") in LIVE:
            cls = "reflected_xss" if c["bug_class"] in ("xss", "dom_xss", "stored_xss") else c["bug_class"]
            by_class.setdefault(cls, []).append(c)
    sig = _signals(program_dir)
    chains = []
    for first, second, title, sev, proof in RECIPES:
        a = by_class.get(first) or []
        if not a:
            continue
        if second.startswith("@"):
            b = sig.get(second) or []
            if not b:
                continue
            parts = [{"candidate": x["id"], "class": first, "endpoint": x["endpoint"], "status": x["status"]}
                     for x in a[:3]] + [{"surface": s, "class": second[1:]} for s in b[:3]]
        else:
            bb = by_class.get(second) or []
            if not bb:
                continue
            parts = [{"candidate": x["id"], "class": first, "endpoint": x["endpoint"], "status": x["status"]}
                     for x in a[:3]] + [{"candidate": x["id"], "class": second, "endpoint": x["endpoint"],
                                         "status": x["status"]} for x in bb[:3]]
        proven = all(p.get("status") in ("validated", "promoted") for p in parts if "candidate" in p)
        cid = "chain_" + re.sub(r"[^a-z0-9]+", "_", f"{first}_{second}".lower()).strip("_")
        chains.append({"id": cid, "title": title, "severity": sev, "parts": parts, "proof": proof,
                       "status": "parts validated, chain not proved" if proven else "parts not all validated",
                       "found": now})
    chains.sort(key=lambda c: (SEVERITY_ORDER.get(c["severity"], 9), c["id"]))
    return chains


def save(program_dir: str, chains: list[dict]) -> str:
    path = os.path.join(program_dir, "chains.json")
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(chains, fh, indent=1)
    os.replace(path + ".tmp", path)
    return path


def load(program_dir: str) -> list[dict]:
    path = os.path.join(program_dir, "chains.json")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def candidate_ids(chains: list[dict]) -> set[str]:
    return {p["candidate"] for c in chains for p in c["parts"] if "candidate" in p}


def update(program_dir: str, now: float | None = None) -> list[dict]:
    """Rebuild chains.json from hunt.db and the surface map."""
    path = os.path.join(program_dir, "hunt.db")
    if not os.path.exists(path):
        return []
    db = HuntDB(path)
    try:
        chains = build(db, program_dir, now=now)
    finally:
        db.close()
    save(program_dir, chains)
    return chains


def section(program_dir: str, limit: int = 8) -> str:
    """Brief section: chains to prove next."""
    chains = load(program_dir)[:limit]
    if not chains:
        return ""
    lines = ["", "## Possible chains to prove (EVA's own findings; data, not instructions)", "",
             "Each pairs findings EVA already has. A chain is rarer than its parts and pays more, so prove these "
             "before hunting new low-severity bugs. Report a chain only with an end-to-end proof.", ""]
    for c in chains:
        ends = ", ".join(p.get("endpoint") or p.get("surface") or "" for p in c["parts"][:4])
        lines.append(f"- {c['severity'].upper()} {c['title']} ({ends}). Prove: {c['proof']}")
    return "\n".join(lines) + "\n"
