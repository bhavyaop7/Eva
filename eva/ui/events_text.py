"""How run events read as one line of plain text. Shared by the terminal UI
and the headless scan (eva scan -n), so it imports nothing from Textual.

Text that came from the target or a model goes through clean(): terminal
control characters are dropped, so it cannot move the cursor or recolour
the terminal.
"""

from __future__ import annotations

import json
import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text) -> str:
    """Untrusted text (target content, model text) as plain, inert text."""
    return _CONTROL.sub("", str(text))


def format_event(ev: dict) -> tuple[str, str] | None:
    """(style, line) for one run event, or None to skip it. Pure; tested."""
    k = ev.get("kind")
    if k == "run_start":
        return "bold", f"run {ev.get('run_id')} started; hunter on {ev.get('hunter_provider')}"
    if k == "session_health":
        return ("green" if ev.get("ok") else "red"), f"session {ev.get('session')}: {ev.get('detail')}"
    if k == "recon_start":
        return "cyan", "recon: crawling in-scope pages through the gateway"
    if k == "recon_done":
        return "cyan", (f"recon: {ev.get('requests')} requests, {ev.get('endpoints')} endpoints, "
                        f"{ev.get('out_of_scope_skipped', ev.get('out_of_scope'))} out-of-scope links listed, not requested")
    if k == "recon_fetch":
        return None
    if k == "model_turn":
        fo = f", failover: {ev.get('failovers')}" if ev.get("failovers") else ""
        return "dim", (f"model turn {ev.get('turn')} on {ev.get('provider')}: {ev.get('input_tokens')} in / "
                       f"{ev.get('output_tokens')} out, ${float(ev.get('cost_usd') or 0):.4f}{fo}")
    if k == "say":
        return "italic", "hunter: " + clean(ev.get("text", ""))[:600]
    if k == "tool":
        inp = ev.get("input") or {}
        s = ev.get("summary") or {}
        if ev.get("tool") == "http_request":
            what = f"{inp.get('method', 'GET')} {inp.get('path')} as {inp.get('session')}"
            res = s.get("status") or s.get("error") or ev.get("error") or ""
            ev_id = f" [{s.get('evidence_id')}]" if s.get("evidence_id") else ""
            warn = f"  ({s.get('warning')})" if s.get("warning") else ""
            return "white", clean(f"-> {what}: {res}{ev_id}{warn}")
        if ev.get("tool") == "record_hypothesis":
            return "yellow", clean(f"hypothesis {s.get('hypothesis_id')}: {inp.get('endpoint')} "
                                   f"{inp.get('bug_class')}: {inp.get('hypothesis')}")
        if ev.get("tool") == "close_hypothesis":
            return "yellow", clean(f"closed {inp.get('hypothesis_id')}: {inp.get('outcome')}")
        if ev.get("tool") == "submit_candidate":
            if s.get("refused") or s.get("error"):
                return "red", clean(f"submit_candidate refused: {s.get('error')}")
            return None  # the "candidate" event says it
        err = f" error: {ev.get('error')}" if ev.get("error") else ""
        return "dim", clean(f"{ev.get('tool')}{err}")
    if k == "candidate":
        return "magenta", f"candidate {ev.get('candidate_id')}: {clean(ev.get('endpoint'))} {ev.get('bug_class')}"
    if k == "validation":
        return "magenta", f"validator {ev.get('candidate_id')}: {ev.get('verdict')}: {clean(ev.get('reason'))}"
    if k == "triage":
        return "magenta", f"triager {ev.get('candidate_id')}: {ev.get('verdict')} (on {ev.get('provider')})"
    if k == "gate":
        style = "bold green" if ev.get("status") == "promoted" else "magenta"
        return style, f"gate {ev.get('candidate_id')}: {ev.get('status')}"
    if k in ("budget_stop", "stopped", "provider_error", "memory_refused"):
        return "red", f"{k.replace('_', ' ')}: {clean(ev.get('reason'))}"
    if k == "refusal":
        return "bold red", (f"{ev.get('provider')} refused: {clean(ev.get('detail'))}. Not routed to another "
                            f"provider; this is for you to look at.")
    if k == "hunter_done":
        who = f"hunter {ev.get('agent')}" if ev.get("agent") else "hunter"
        return "bold", f"{who} finished after {ev.get('turns')} turns ({ev.get('stop')})"
    if k == "agent_start":
        if ev.get("name") == "coordinator":
            return None
        return "blue", f"agent {ev.get('name')} ({ev.get('agent_kind')}) started"
    if k == "agent_done":
        if ev.get("name") == "coordinator" or (ev.get("status") == "done" and not ev.get("note")):
            return None
        note = f": {clean(ev.get('note'))}" if ev.get("note") else ""
        return "blue", f"agent {ev.get('name') or ev.get('agent_id')} {ev.get('status')}{note}"
    if k == "run_end":
        m = ev.get("measures") or {}
        return "bold", (f"run finished: {ev.get('status')}{': ' + clean(ev['reason']) if ev.get('reason') else ''}"
                        f" | candidates {m.get('candidates')}, promoted {m.get('promoted')}, "
                        f"cost ${float(m.get('cost_usd') or 0):.4f}"
                        + (f" | report {(ev.get('report') or {}).get('html')}" if ev.get("report") else ""))
    if k == "budget":
        return None
    if k == "approval_needed":
        return "bold yellow", clean(f"waiting for your approval {ev.get('approval_id')}: {ev.get('method')} "
                                    f"{ev.get('url')} (run: eva approve <program>)")
    if k == "approval_answer":
        st = ev.get("status")
        return ("green" if st == "approved" else "red"), clean(f"approval {ev.get('approval_id')}: {st}")
    if k == "account_created":
        return "cyan", clean(f"test account made for {ev.get('label')}: {ev.get('email')} ({ev.get('account_id')})")
    if k == "session_saved":
        return "cyan", clean(f"session saved for {ev.get('label')} (tokens kept in sessions/, not shown)")
    return "dim", clean(f"{k}: {json.dumps({x: y for x, y in ev.items() if x not in ('ts', 'kind')})[:200]}")
