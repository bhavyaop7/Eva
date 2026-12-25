"""Report drafts: a submission-ready Markdown draft for one finding, from what EVA proved.

Follows the operator's bug_report_writer skill: the title formula "[class] in [endpoint]
allows [actor] to [impact]", Summary, Target Endpoint, Steps to Reproduce with one curl
per request, Evidence, Impact, CVSS 3.1 vector, and how EVA validated it.

Everything in the draft comes from EVA's own records: the candidate, the validator's
checks and the gateway's evidence log (requests and responses EVA really sent). Nothing
is invented: a step without evidence says so. Session tokens never appear; each curl
carries a placeholder such as <attacker session> where the header goes. A finding that
EVA has not validated gets a banner saying so. Code only: no model spend.

Drafts are saved in programs/<p>/review/<candidate>.md. EVA never submits.
"""

from __future__ import annotations

import json
import os
import shlex
import time
import urllib.parse

# Per class: (actor, impact for the title, impact paragraph, CVSS 3.1 vector, CWE)
CLASS_INFO = {
    "idor": ("any logged-in user", "read other users' {thing}",
             "An attacker with an ordinary account reads another account's private object by changing the id in "
             "the request. Every object of this type is reachable the same way, so the exposure covers all users "
             "whose ids can be guessed or collected, not one record.",
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-639"),
    "bola": ("any logged-in user", "read other users' {thing}", None,
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-639"),
    "bfla": ("any logged-in user", "use an admin-only function",
             "A normal account calls a function meant for administrators and gets its data. The role check that "
             "should stop it is missing on the server side.",
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", "CWE-285"),
    "info_disclosure": ("anyone without an account", "read private data",
                        "The endpoint answers without a login and returns data that should be private (see "
                        "Evidence for the exact fields). Anyone on the internet can read it.",
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-200"),
    "reflected_xss": ("an attacker", "run JavaScript in a victim's session",
                      "A link with the payload in the vulnerable parameter runs attacker JavaScript on the "
                      "site's origin when a logged-in user opens it. That script acts as the user: it can read "
                      "what the user sees and send requests in their name.",
                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-79"),
    "open_redirect": ("an attacker", "send users from the real domain to any site",
                      "A link on the program's own domain forwards the browser to any site the attacker picks. "
                      "On its own this is phishing help; check the chains list before you submit it alone.",
                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", "CWE-601"),
    "cors": ("a malicious website", "read a logged-in user's private API responses",
             "The API trusts any origin with credentials, so a page on another site can read the response a "
             "logged-in user's browser gets from this endpoint.",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "CWE-942"),
    "ssti": ("an attacker", "run template code on the server",
             "Input reaches the server's template engine and is evaluated. Template evaluation commonly leads to "
             "reading server data and, on many engines, to running code; EVA proved arithmetic only.",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-1336"),
    "sqli": ("an attacker", "change the database query",
             "Input is placed into a SQL query without parameters: a true and a false condition change the "
             "result. An attacker can read data the query was never meant to return. EVA sent read-only "
             "conditions and extracted nothing.",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-89"),
    "path_traversal": ("an attacker", "read files on the server",
                       "A file parameter accepts ../ sequences and returns files outside the intended folder, "
                       "including system files.",
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-22"),
}
CLASS_INFO["lfi"] = CLASS_INFO["path_traversal"]
CLASS_NAMES = {"idor": "IDOR", "bola": "BOLA", "bfla": "Broken function-level authorization",
               "info_disclosure": "Unauthenticated data exposure", "reflected_xss": "Reflected XSS",
               "open_redirect": "Open redirect", "cors": "CORS misconfiguration with credentials",
               "ssti": "Server-side template injection", "sqli": "SQL injection",
               "path_traversal": "Path traversal", "lfi": "Local file inclusion"}
SKIP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "user-agent"}
SECRET_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token"}


# How EVA proved each class without harm (said in the draft so the triager knows what was sent).
METHOD = {
    "reflected_xss": "EVA proved it with a harmless <b> marker; no script was sent.",
    "open_redirect": "EVA used a made-up host it never contacted (redirects are not followed).",
    "ssti": "EVA used random numbers only; no code beyond arithmetic was sent.",
    "sqli": "EVA sent read-only conditions only; no data was changed or extracted.",
    "path_traversal": "EVA read only /etc/passwd or win.ini; a made-up file at the same depth was not found.",
    "cors": "Real impact needs a login the browser sends by itself (cookies); a token in a header is not sent "
            "cross-site.",
    "idor": "EVA read the victim account's object as the attacker; a made-up id and a request with no login "
            "were refused.",
}
METHOD["bola"] = METHOD["idor"]


def _thing(endpoint: str) -> str:
    parts = [p for p in urllib.parse.urlsplit(endpoint).path.split("/") if p and not p.startswith("{")]
    return parts[-1] if parts else "objects"


def title(cand: dict) -> str:
    cls = cand["bug_class"]
    actor, impact, *_ = CLASS_INFO.get(cls, ("an attacker", "affect the application", "", "", ""))
    ep = urllib.parse.urlsplit(cand["endpoint"]).path or cand["endpoint"]
    return f"{CLASS_NAMES.get(cls, cls.upper())} in {ep} allows {actor} to {impact.format(thing=_thing(ep))}"


def curl(ev: dict) -> str:
    """One curl for one recorded request. Session headers become placeholders."""
    label = ev.get("session") or ""
    parts = ["curl", "-i", "-X", ev.get("method") or "GET", ev.get("url") or ""]
    out = [" ".join(shlex.quote(p) for p in parts)]
    for k, v in ev.get("req_headers") or []:
        lk = str(k).lower()
        if lk in SKIP_HEADERS or lk.startswith("x-eva-"):
            continue
        if lk in SECRET_HEADERS or "EVASECRET" in str(v):
            v = f"<{label or 'your'} session {k}>"
        out.append(f"  -H {shlex.quote(f'{k}: {v}')}")
    if ev.get("req_body"):
        out.append(f"  --data-raw {shlex.quote(str(ev['req_body'])[:2000])}")
    if label and not any(str(k).lower() in SECRET_HEADERS for k, _ in ev.get("req_headers") or []):
        out.append(f"  -H {shlex.quote(f'Authorization: <{label} session token>')}")
    return " \\\n".join(out)


def _sentence(text: str) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    text = text[0].upper() + text[1:]
    return text if text.endswith((".", "!", "?")) else text + "."


def _excerpt(body, n: int = 800) -> str:
    text = "" if body is None else str(body)
    try:
        text = json.dumps(json.loads(text), indent=1)
    except ValueError:
        pass
    return text[:n] + ("\n... (cut)" if len(text) > n else "")


def render(program_dir: str, scope, cand: dict, evidence_get) -> str:
    """The draft. evidence_get(id) -> the evidence record or None."""
    v = cand.get("validation") if isinstance(cand.get("validation"), dict) else {}
    tr = cand.get("triage") if isinstance(cand.get("triage"), dict) else {}
    cls = cand["bug_class"]
    info = CLASS_INFO.get(cls)
    poc = cand.get("poc") or {}
    validated = cand.get("status") in ("promoted", "validated") or (v.get("verdict") == "confirmed" and v.get("control_ok"))
    checks = [c for c in v.get("checks") or [] if isinstance(c, dict)]
    L = []
    if not validated:
        L += ["> **NOT VALIDATED.** EVA's validator has not confirmed this finding "
              f"(status: {cand.get('status')}, verdict: {v.get('verdict', 'none')}). Reproduce it yourself before "
              "you use any of this.", ""]
    L += [f"# {title(cand)}", "",
          f"**Program:** {scope.program}  ",
          *([f"**Reported as:** {cand['title']}  "] if cand.get("title") and cand["title"] != title(cand) else []),
          f"**Severity:** {tr.get('severity') or cand.get('severity')} ({cand.get('severity_reason', '')})  ",
          f"**CVSS 3.1:** `{info[3]}` (check the vector against the real impact)  " if info else "",
          f"**CWE:** {info[4]}" if info else "", "",
          "## Summary", "",
          f"{CLASS_NAMES.get(cls, cls)} in `{cand['endpoint']}`. {_sentence(v.get('reason') or cand.get('title', ''))}"
          + (f" {info[2]}" if info and info[2] else ""), "",
          "## Target Endpoint", "",
          f"- **URL/Endpoint:** `{cand['endpoint']}`",
          f"- **Method:** {poc.get('method', 'GET')}",
          f"- **Parameter(s):** {poc.get('parameter') or 'the id in the path' if '{' in cand['endpoint'] else poc.get('parameter') or 'none'}",
          f"- **Auth context:** {poc.get('session') or 'no login'}"
          + (" (account A, the attacker) reading an object of account B (the victim)" if cls in ("idor", "bola") else ""),
          "", "## Steps to Reproduce (Detailed)", ""]
    n = 0
    for c in checks:
        ev = evidence_get(c.get("evidence_id")) if c.get("evidence_id") else None
        n += 1
        L.append(f"### Step {n}: {c.get('name', '').replace('_', ' ')} ({c.get('session') or 'no login'})")
        if ev is None:
            L += ["", f"Not in the evidence log ({c.get('refused') or 'no request recorded'}).", ""]
            continue
        L += ["```bash", curl(ev), "```",
              f"**Actual:** HTTP {ev.get('status')}", "```", _excerpt(ev.get("resp_body")), "```", ""]
    proof_dir = os.path.join(program_dir, "proofs", str(cand.get("id")))
    if isinstance(v.get("proof_script"), dict) and os.path.isfile(os.path.join(proof_dir, "proof.py")):
        with open(os.path.join(proof_dir, "proof.py"), encoding="utf-8") as fh:
            script = fh.read()
        last = {}
        try:
            with open(os.path.join(proof_dir, "runs.json"), encoding="utf-8") as fh:
                last = (json.load(fh) or [{}])[-1]
        except (OSError, ValueError):
            pass
        L += [f"Proof script (EVA ran it as the attack and as a control: {v['proof_script'].get('outcome')}). "
              "Run it with `python3 proof.py`, and with `python3 proof.py control` for the legitimate request.",
              "", "```python", script.strip(), "```", "",
              "**Attack run output:**", "```", _excerpt((last.get("attack_run") or {}).get("stdout")), "```",
              "**Control run output:**", "```", _excerpt((last.get("control_run") or {}).get("stdout")), "```", ""]
    elif not checks:
        L += ["EVA has no recorded replay for this finding yet. Write the steps from the agents' report and "
              f"your own reproduction: `{poc.get('method', 'GET')} {poc.get('path', cand['endpoint'])}`.", ""]
    L += ["## Evidence", "",
          *[f"- `{c.get('evidence_id') or '-'}` {c.get('name')}: {c.get('session')} {c.get('path')} -> "
            f"{c.get('status')}" for c in checks],
          *([f"- earlier evidence: {', '.join(cand.get('evidence_ids') or [])}"] if cand.get("evidence_ids") else []),
          "", "## How EVA validated it", "",
          f"Validator verdict: **{v.get('verdict', 'none')}**, controls worked: {v.get('control_ok', False)}. "
          f"{_sentence(v.get('reason', ''))}",
          *([METHOD[cls]] if cls in METHOD else []),
          *([f"Triage ({tr.get('provider') or 'EVA'}): {tr.get('reason')}"] if tr.get("reason") else []),
          *([f"Independent replay as {tr['replay'].get('as')}: {tr['replay'].get('verdict')}"]
            if isinstance(tr.get("replay"), dict) else []),
          "", "## Impact", "",
          (info[2] if info and info[2] else CLASS_INFO["idor"][2] if cls == "bola" else
           "(describe what an attacker gains, backed by the evidence above)"),
          "", "Before you submit: confirm the blast radius in your own words (whose data, how much) and remove "
              "anything in the excerpts that belongs to a real user.", "",
          "---", f"Draft written by EVA on {time.strftime('%Y-%m-%d', time.gmtime())} from candidate {cand['id']} "
                 f"(run {cand.get('run_id')}). EVA never submits; you do."]
    return "\n".join(x for x in L if x is not None) + "\n"


def write(program_dir: str, scope, cand: dict, evidence_get) -> str:
    os.makedirs(os.path.join(program_dir, "review"), exist_ok=True)
    path = os.path.join(program_dir, "review", f"{cand['id']}.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render(program_dir, scope, cand, evidence_get))
    return path


def write_many(program_dir: str, scope, which: list[str] | None = None) -> list[tuple[str, str]]:
    """Drafts for the named candidates, or for every candidate that is not rejected. Reads the hunt db
    and the evidence log only; sends nothing. Returns (candidate id, path) or (id, "error: ...")."""
    from .core.redact import Redactor
    from .evidence.store import EvidenceStore
    from .hunt.db import HuntDB
    out: list[tuple[str, str]] = []
    if not os.path.exists(os.path.join(program_dir, "hunt.db")):
        return out
    db = HuntDB(os.path.join(program_dir, "hunt.db"))
    store = EvidenceStore(os.path.join(program_dir, "evidence.db"), scope.program, Redactor())
    try:
        if which:
            for cid in which:
                c = db.candidate(cid)
                out.append((cid, write(program_dir, scope, c, store.get) if c else "error: no such candidate"))
        else:
            for c in db.candidates():
                if c.get("status") != "rejected":
                    out.append((c["id"], write(program_dir, scope, c, store.get)))
    finally:
        db.close()
        store.close()
    return out
