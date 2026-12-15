"""Run report: what one run did, written by code from hunt.db at the end of
the run, as runs/<run_id>/report.md and runs/<run_id>/report.html.

It lists promoted findings (with their drafts in review/), candidates waiting
for your call, rejected candidates and why, the run's agent graph, coverage
(including endpoints nobody looked at), the budget and the measures. Nothing
in it is submitted anywhere.

Target and model text in it (endpoints, reasons, a hunter's last message) is
untrusted: the HTML escapes all of it and the Markdown keeps it inside code
spans, so it cannot add links, markup or scripts.
"""

from __future__ import annotations

import html
import json
import os
import sqlite3
import time

from .measures import measures

TITLE = "EVA run report"


def _md(value, limit: int = 300) -> str:
    """Untrusted text as one inert Markdown code span."""
    text = " ".join(str(value if value is not None else "-").split())[:limit].replace("`", "'")
    return f"`{text}`" if text else "`-`"


def _h(value, limit: int = 600) -> str:
    return html.escape(" ".join(str(value if value is not None else "-").split())[:limit], quote=True)


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


def _refusals(program_dir: str, start, end) -> int | None:
    path = os.path.join(program_dir, "evidence.db")
    if not os.path.exists(path) or not start:
        return None
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return con.execute("SELECT COUNT(*) FROM gate_log WHERE ts >= ? AND ts <= ?",
                           (start, end or time.time())).fetchone()[0]
    except sqlite3.Error:
        return None
    finally:
        con.close()


def collect(program_dir: str, run_id: str, db) -> dict:
    run = db.one("SELECT * FROM runs WHERE id = ?", (run_id,)) or {}
    summary = json.loads(run.get("summary") or "{}")
    cands = db.candidates(run_id)
    agents = db.agents(run_id)
    coverage = db.coverage(run_id)
    endpoints = []
    ep_path = os.path.join(program_dir, "recon", "endpoints.json")
    if os.path.exists(ep_path):
        with open(ep_path, encoding="utf-8") as fh:
            endpoints = [e["endpoint"] for e in json.load(fh)]
    covered = {c["surface"] for c in coverage}
    return {
        "program": os.path.basename(program_dir.rstrip("/\\")), "run_id": run_id, "run": run,
        "mode": summary.get("mode", "custom"), "hunters": summary.get("agents", []),
        "budget": summary.get("budget", {}), "measures": measures(db, run_id),
        "promoted": [c for c in cands if c["status"] == "promoted"],
        "needs_human": [c for c in cands if c["status"] == "needs_human"],
        "rejected": [c for c in cands if c["status"] == "rejected"],
        "unproven": [c for c in cands if c["status"] == "unproven"],
        "agents": agents, "coverage": coverage,
        "not_covered": [e for e in endpoints if e not in covered],
        "assets": _assets(program_dir),
        "hypotheses": db.hypotheses(run_id),
        "refusals": _refusals(program_dir, run.get("started"), run.get("ended")),
    }


def _tree(agents: list[dict]) -> list[tuple[int, dict]]:
    kids: dict = {}
    for a in agents:
        kids.setdefault(a["parent"], []).append(a)
    out: list[tuple[int, dict]] = []

    def walk(parent, depth):
        for a in kids.get(parent, []):
            out.append((depth, a))
            walk(a["id"], depth + 1)
    walk(None, 0)
    return out


def markdown(d: dict) -> str:
    run = d["run"]
    L = [f"# {TITLE}: {d['program']}", "",
         f"Run `{d['run_id']}`, mode `{d['mode']}`, hunters: {', '.join(d['hunters']) or '-'}.",
         f"Status: **{run.get('status', '-')}**" + (f" ({_md(run.get('reason'))})" if run.get("reason") else "") + ".",
         f"Started {_when(run.get('started'))}, ended {_when(run.get('ended'))}.", "",
         "Nothing in this report was submitted. Promoted findings have a draft in `review/` for you to read,",
         "edit and submit yourself.", ""]
    L += [f"## Findings promoted ({len(d['promoted'])})", ""]
    for c in d["promoted"]:
        v = c.get("validation") or {}
        L.append(f"- **{c['id']}** {c['bug_class'].upper()} {_md(c['endpoint'])}, severity "
                 f"{(c.get('triage') or {}).get('severity') or c['severity']}: {_md(v.get('reason'))}. "
                 f"Draft: `review/{c['id']}.md`. Evidence: {', '.join(v.get('evidence_ids') or c['evidence_ids'])}")
    if not d["promoted"]:
        L.append("- none")
    L += ["", f"## Waiting for your call ({len(d['needs_human'])})", ""]
    for c in d["needs_human"]:
        L.append(f"- {c['id']} {c['bug_class']} {_md(c['endpoint'])}: {_md((c.get('triage') or {}).get('reason'))}")
    if not d["needs_human"]:
        L.append("- none")
    L += ["", f"## Rejected by the validator or triager ({len(d['rejected'])})", ""]
    for c in d["rejected"]:
        v = c.get("validation") or {}
        L.append(f"- {c['id']} {c['bug_class']} {_md(c['endpoint'])}: {v.get('verdict', '-')}: {_md(v.get('reason'))}")
    if not d["rejected"]:
        L.append("- none")
    if d["unproven"]:
        L += ["", f"## Not validated yet ({len(d['unproven'])})", "",
              *[f"- {c['id']} {c['bug_class']} {_md(c['endpoint'])} (stays in unproven/)" for c in d["unproven"]]]
    L += ["", "## Agent graph", "", "The coordinator is code. Hunters run one after another with a share of the "
          "budget; the validator is code; the triager is one model call per candidate.", ""]
    for depth, a in _tree(d["agents"]):
        L.append(f"{'  ' * depth}- {a['name']} ({a['kind']}, {a['id']}): {a['status']}"
                 + (f", {a['turns']} turns, stop {a['stop']}" if a["kind"] == "model" and a["turns"] else "")
                 + (f": {_md(a['note'], 160)}" if a.get("note") else ""))
    L += ["", f"## Coverage ({len(d['coverage'])} entries)", "",
          "| surface | risk area | outcome | by | note |", "|---|---|---|---|---|"]
    for c in d["coverage"]:
        L.append(f"| {_md(c['surface'], 120)} | {c['risk_area']} | {c['outcome']} | {c['source']} | "
                 f"{_md(c['note'], 160).replace('|', '/')} |")
    L += ["", f"Endpoints from recon that no hunter looked at ({len(d['not_covered'])}): "
          + (", ".join(_md(e, 120) for e in d["not_covered"][:60]) or "none")
          + (" ..." if len(d["not_covered"]) > 60 else ""), ""]
    if d.get("assets"):
        L += [f"## Asset checklist ({len(d['assets'])} hosts)", "",
              "Covered means the gateway's evidence log has an answer from the host. Pending hosts go first next run.",
              "", "| host | state | from | why |", "|---|---|---|---|"]
        L += ["| " + " | ".join(_md(x, 160).replace("|", "/") for x in _asset_row(a)) + " |" for a in d["assets"]]
        L.append("")
    b, m = d["budget"], d["measures"]
    L += ["## Budget and measures", "",
          f"- model calls {b.get('model_calls')}/{b.get('max_model_calls')}, target requests "
          f"{b.get('target_requests')}/{b.get('max_target_requests')}, cost ${b.get('cost_usd', 0)}"
          f"/${b.get('max_cost_usd', 0)}",
          f"- candidates {m['candidates']}, promoted {m['promoted']}, rejected {m['rejected_by_gates']}, "
          f"false-positive rate {m['candidate_false_positive_rate']}, duplicates refused {m['duplicates_refused']}",
          f"- hypotheses {m['hypotheses']} ({m['hypotheses_disproved']} disproved), steps {m['steps']}, "
          f"tokens {m['input_tokens']} in / {m['output_tokens']} out",
          f"- requests the scope gateway refused during this run: "
          f"{d['refusals'] if d['refusals'] is not None else 'not readable here (sandbox gateway holds the log)'}",
          ""]
    return "\n".join(L)


CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1d1d1f}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #ddd}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:.25rem .5rem;text-align:left;
vertical-align:top}code{background:#f3f3f3;padding:0 .2rem}.ok{color:#1a7f37}.bad{color:#b42318}
.tree li{list-style:none}.muted{color:#666}"""


def html_page(d: dict) -> str:
    run = d["run"]
    P = [f"<!doctype html><html><head><meta charset='utf-8'><title>{_h(TITLE)}: {_h(d['program'])}</title>"
         f"<style>{CSS}</style></head><body>",
         f"<h1>{_h(TITLE)}: {_h(d['program'])}</h1>",
         f"<p>Run <code>{_h(d['run_id'])}</code>, mode <code>{_h(d['mode'])}</code>, hunters: "
         f"{_h(', '.join(d['hunters']) or '-')}.<br>Status: <b>{_h(run.get('status'))}</b>"
         + (f" ({_h(run.get('reason'))})" if run.get("reason") else "")
         + f". Started {_h(_when(run.get('started')))}, ended {_h(_when(run.get('ended')))}.</p>",
         "<p class='muted'>Nothing in this report was submitted. Promoted findings have a draft in review/ for you "
         "to read, edit and submit yourself.</p>"]

    def table(title, rows, cols):
        P.append(f"<h2>{_h(title)}</h2>")
        if not rows:
            P.append("<p>none</p>")
            return
        P.append("<table><tr>" + "".join(f"<th>{_h(c)}</th>" for c in cols) + "</tr>")
        for r in rows:
            P.append("<tr>" + "".join(f"<td>{_h(x)}</td>" for x in r) + "</tr>")
        P.append("</table>")

    table(f"Findings promoted ({len(d['promoted'])})",
          [(c["id"], c["bug_class"].upper(), c["endpoint"], (c.get("triage") or {}).get("severity") or c["severity"],
            (c.get("validation") or {}).get("reason"), f"review/{c['id']}.md") for c in d["promoted"]],
          ("id", "class", "endpoint", "severity", "validator", "draft"))
    table(f"Waiting for your call ({len(d['needs_human'])})",
          [(c["id"], c["bug_class"], c["endpoint"], (c.get("triage") or {}).get("reason")) for c in d["needs_human"]],
          ("id", "class", "endpoint", "why"))
    table(f"Rejected by the validator or triager ({len(d['rejected'])})",
          [(c["id"], c["bug_class"], c["endpoint"], (c.get("validation") or {}).get("verdict"),
            (c.get("validation") or {}).get("reason")) for c in d["rejected"]],
          ("id", "class", "endpoint", "verdict", "reason"))
    P.append("<h2>Agent graph</h2><p class='muted'>The coordinator is code. Hunters run one after another with a "
             "share of the budget; the validator is code; the triager is one model call per candidate.</p>"
             "<ul class='tree'>")
    for depth, a in _tree(d["agents"]):
        cls = "ok" if a["status"] == "done" else "bad"
        P.append(f"<li style='margin-left:{depth * 1.5}rem'>{'&#8627; ' if depth else ''}<b>{_h(a['name'])}</b> "
                 f"<span class='muted'>({_h(a['kind'])}, {_h(a['id'])})</span> <span class='{cls}'>"
                 f"{_h(a['status'])}</span>"
                 + (f", {a['turns']} turns, stop {_h(a['stop'])}" if a["kind"] == "model" and a["turns"] else "")
                 + (f" <span class='muted'>{_h(a['note'], 200)}</span>" if a.get("note") else "") + "</li>")
    P.append("</ul>")
    table(f"Coverage ({len(d['coverage'])} entries)",
          [(c["surface"], c["risk_area"], c["outcome"], c["source"], c["note"]) for c in d["coverage"]],
          ("surface", "risk area", "outcome", "by", "note"))
    P.append(f"<p>Endpoints from recon that no hunter looked at ({len(d['not_covered'])}): "
             + (", ".join(f"<code>{_h(e, 120)}</code>" for e in d["not_covered"][:60]) or "none") + "</p>")
    if d.get("assets"):
        table(f"Asset checklist ({len(d['assets'])} hosts)",
              [_asset_row(a) for a in d["assets"]], ("host", "state", "from", "why"))
    b, m = d["budget"], d["measures"]
    P.append("<h2>Budget and measures</h2><ul>"
             f"<li>model calls {_h(b.get('model_calls'))}/{_h(b.get('max_model_calls'))}, target requests "
             f"{_h(b.get('target_requests'))}/{_h(b.get('max_target_requests'))}, cost ${_h(b.get('cost_usd', 0))}"
             f"/${_h(b.get('max_cost_usd', 0))}</li>"
             f"<li>candidates {m['candidates']}, promoted {m['promoted']}, rejected {m['rejected_by_gates']}, "
             f"false-positive rate {_h(m['candidate_false_positive_rate'])}, duplicates refused "
             f"{m['duplicates_refused']}</li>"
             f"<li>hypotheses {m['hypotheses']} ({m['hypotheses_disproved']} disproved), tokens "
             f"{m['input_tokens']} in / {m['output_tokens']} out</li>"
             f"<li>requests the scope gateway refused during this run: "
             f"{_h(d['refusals'] if d['refusals'] is not None else 'not readable here')}</li></ul>")
    P.append("</body></html>")
    return "\n".join(P)


def _assets(program_dir: str) -> list[dict]:
    """Every host on the asset checklist with its state (eva/assets.py)."""
    try:
        from .. import assets

        return assets.table(program_dir)
    except (OSError, ValueError):
        return []


def _asset_row(a: dict) -> tuple:
    why = a.get("reason") or (f"{a.get('answered', 0)} answered request(s)" if a.get("status") == "covered" else "")
    return (a["host"], a.get("status", "pending"), ", ".join(a.get("sources", [])), why)


def write(program_dir: str, run_id: str, db, redactor=None) -> dict:
    d = collect(program_dir, run_id, db)
    run_dir = os.path.join(program_dir, "runs", run_id)
    os.makedirs(run_dir, exist_ok=True)
    out = {}
    for name, text in (("report.md", markdown(d)), ("report.html", html_page(d))):
        if redactor is not None:
            text = redactor.text(text)
        path = os.path.join(run_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        out["markdown" if name.endswith(".md") else "html"] = path
    return out
