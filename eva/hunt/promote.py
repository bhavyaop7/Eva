"""Promotion gates. A candidate starts in unproven/. It moves to findings/
and gets a draft in review/ only when the validator confirmed it with a
working control, an independent replay agrees, the cold triager says
report AND the cold component owner does not call it intended behaviour. Nothing here submits
anything anywhere: review/ holds drafts for you to read and send yourself."""

from __future__ import annotations

import json
import os

DEFAULT_TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "review", "default_template.md")


STEPS = {
    "idor": "1. Log in as the attacker account (account A).\n2. Send `{method} {path}` with account A's session.\n"
            "3. The response holds data that belongs to another account (account B).",
    "bfla": "1. Log in as a normal user.\n2. Send `{method} {path}`.\n3. The admin-only function answers with data.",
    "info_disclosure": "1. Do not log in.\n2. Send `{method} {path}`.\n"
                       "3. The response holds private data (see the validation below).",
    "reflected_xss": "1. Open `{path}` in a browser (no login needed unless noted).\n"
                     "2. The value of `{param}` is written into the HTML page without escaping.\n"
                     "3. The validator proved it with a harmless <b> marker; no script was sent.",
    "open_redirect": "1. Open `{path}` in a browser, with `{param}` set to a site you control.\n"
                     "2. The site redirects the browser to that other site.\n"
                     "3. The validator proved it with a made-up host it never contacted (redirects are not followed).",
    "cors": "1. Log in as the attacker account in a browser.\n"
            "2. From a page on another origin, fetch `{method} {path}` with credentials included.\n"
            "3. The response trusts that origin with credentials and holds the user's private data.\n"
            "4. Check the site logs users in with cookies; a token in a header is not sent cross-site.",
    "ssti": "1. Send `{method} {path}` with `{param}` set to arithmetic in template syntax.\n"
            "2. The page shows the computed result instead of the text.\n"
            "3. The validator used random numbers only; no code beyond arithmetic was sent.",
    "sqli": "1. Send `{method} {path}` with `{param}` at its normal value, then with a true and a false "
            "condition appended.\n"
            "2. The true condition gives the normal page and the false one does not.\n"
            "3. The validator sent read-only conditions only; no data was changed or extracted.",
}
STEPS["path_traversal"] = ("1. Send `{method} {path}` with `{param}` set to ../ sequences ending at /etc/passwd "
                           "(or win.ini on Windows).\n"
                           "2. The response holds that file's content, which the normal value does not.\n"
                           "3. The validator read only those two well-known files; a made-up file at the same "
                           "depth was not found.")
STEPS["bola"] = STEPS["idor"]


class _Safe(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def gate(validation: dict, triage: dict, owner: dict | None = None, replay: dict | None = None
         ) -> tuple[str, str]:
    """Code decides; the readers only give verdicts. owner and replay are None
    where they were not run (older callers); the hunt always runs both."""
    if validation.get("verdict") != "confirmed":
        return "rejected", f"validator: {validation.get('verdict')}: {validation.get('reason')}"
    if not validation.get("control_ok"):
        return "rejected", "validator confirmed but no control worked"
    if replay is not None and not (replay.get("verdict") == "confirmed" and replay.get("control_ok")):
        return "needs_human", (f"the independent replay ({replay.get('as', 'attacker')}) did not agree:"
                               f" {replay.get('verdict')}: {replay.get('reason')}")
    if triage.get("verdict") == "reject":
        return "rejected", f"triager: {triage.get('reason')}"
    if owner is not None and owner.get("verdict") == "intended":
        return "rejected", f"component owner calls it intended: {owner.get('reason')}"
    if triage.get("verdict") == "needs_human":
        return "needs_human", f"triager could not decide: {triage.get('reason')}"
    if owner is not None and owner.get("verdict") != "bug":
        return "needs_human", f"component owner could not decide: {owner.get('reason')}"
    if triage.get("verdict") == "report":
        extra = "; replay agrees" if replay is not None else ""
        extra += "; owner says bug" if owner is not None else ""
        return "promoted", "validator confirmed with controls; triager says report" + extra
    return "rejected", f"triager: {triage.get('reason')}"


def _evidence_lines(egress, ids: list[str]) -> str:
    out = []
    for eid in ids:
        ev = egress.evidence(eid) or {}
        if ev:
            out.append(f"- {eid}: {ev.get('method')} {ev.get('url')} as {ev.get('session') or 'no login'}"
                       f" -> {ev.get('status')}")
    return "\n".join(out) or "- (none)"


def draft(program_dir: str, scope, cand: dict, validation: dict, triage: dict, egress) -> str:
    """Your programs/<p>/report_template.md if you saved one; otherwise EVA's full draft
    in the bug_report_writer format (eva/reportgen.py)."""
    tpl_path = os.path.join(program_dir, "report_template.md")
    if not os.path.exists(tpl_path):
        from .. import reportgen

        full = {**cand, "validation": validation, "triage": triage,
                "status": cand.get("status") if cand.get("status") not in (None, "unproven") else "validated"}
        get = (lambda eid: egress.evidence(eid)) if egress is not None else (lambda eid: None)
        return reportgen.render(program_dir, scope, full, get)
    with open(tpl_path, encoding="utf-8") as fh:
        tpl = fh.read()
    poc = cand["poc"]
    steps = STEPS.get(cand["bug_class"], STEPS["idor"]).format(method=poc["method"], path=poc["path"],
                                                                param=poc.get("parameter", ""))
    checks = "\n".join(f"- {c['name']}: {c['session']} {c['path']} -> {c['status']} ({c.get('evidence_id')})"
                       for c in validation.get("checks", []))
    fields = _Safe(
        title=cand["title"], program=scope.program, report_channel=scope.report_channel,
        severity=triage.get("severity") or cand["severity"], severity_reason=cand["severity_reason"],
        bug_class=cand["bug_class"].upper(), endpoint=cand["endpoint"],
        summary=f"{cand['title']}. {validation.get('reason', '')}",
        steps=steps, evidence=_evidence_lines(egress, cand["evidence_ids"] + validation.get("evidence_ids", [])),
        validation=f"Validator verdict: {validation['verdict']} (controls worked: {validation['control_ok']}).\n"
                   f"{checks}\nTriager ({triage.get('provider')}): {triage.get('reason')}"
                   + (f"\nComponent owner ({triage.get('owner', {}).get('provider')}):"
                      f" {triage['owner'].get('verdict')}: {triage['owner'].get('reason')}"
                      if isinstance(triage.get("owner"), dict) else "")
                   + (f"\nIndependent replay as {triage['replay'].get('as')}: {triage['replay'].get('verdict')}"
                      f" (controls worked: {triage['replay'].get('control_ok')})"
                      if isinstance(triage.get("replay"), dict) else ""),
        impact="(write the business impact in your own words before you submit)",
        candidate_id=cand["id"], run_id=cand["run_id"])
    return tpl.format_map(fields)


def apply(program_dir: str, scope, db, cand: dict, validation: dict, triage: dict, egress,
          owner: dict | None = None, replay: dict | None = None) -> str:
    status, why = gate(validation, triage, owner, replay)
    if owner is not None or replay is not None:
        # Kept with the triage record, so the draft and the dashboard show all readers.
        triage = {**triage, **({"owner": owner} if owner is not None else {}),
                  **({"replay": replay} if replay is not None else {})}
    db.set_candidate(cand["id"], status=status, validation=validation, triage=triage)
    record = {**cand, "status": status, "gate_reason": why, "validation": validation, "triage": triage}
    unproven = os.path.join(program_dir, "unproven", cand["id"] + ".json")
    if status == "promoted":
        os.makedirs(os.path.join(program_dir, "findings"), exist_ok=True)
        os.makedirs(os.path.join(program_dir, "review"), exist_ok=True)
        with open(os.path.join(program_dir, "findings", cand["id"] + ".json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
        with open(os.path.join(program_dir, "review", cand["id"] + ".md"), "w", encoding="utf-8") as fh:
            fh.write(draft(program_dir, scope, cand, validation, triage, egress))
        if os.path.exists(unproven):
            os.remove(unproven)
    else:
        with open(unproven, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
    return status
