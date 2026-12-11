"""eva scan: one command from target to report.

    python -m eva scan <program> [--mode quick|standard|deep] [-n]
    python -m eva scan --target https://app.example.com [--mode ...] [-n]
    python -m eva scan --lab [--mode deep] -n          (the seeded lab, on this machine)

It runs the same pipeline as `eva hunt` (session check, recon, hunters,
validator, triager, gates, report). It adds nothing that can widen what a hunt
may do:
  * a program comes from its own scope.yaml. With --target and no program,
    the one program whose scope.yaml allows that host is used; if none or
    several do, it refuses. It never writes a scope.yaml for you.
  * the mode only picks hunters and a SHARE of the scope.yaml budget.
  * --instruction text goes into each hunter's brief as your note, the same
    as typing in the terminal UI. It cannot change scope, budgets or gates.
  * nothing is submitted anywhere. Promoted findings wait in review/.

Exit codes (for -n, the headless mode): 0 finished, nothing promoted;
1 finished, findings waiting for your review; 2 refused before starting;
3 the run did not finish (stopped, budget, provider error, dead login).
"""

from __future__ import annotations

import os
import sys
from urllib.parse import urlsplit

from .scope.model import ScopeError, load_scope

EXIT_CLEAN, EXIT_FINDINGS, EXIT_REFUSED, EXIT_UNFINISHED = 0, 1, 2, 3


class ScanRefused(Exception):
    pass


def programs_for_target(root: str, target: str) -> list[str]:
    """Programs whose scope.yaml allows the target's host and port."""
    u = urlsplit(target)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ScanRefused(f"--target must be an http(s) URL, got {target!r}")
    port = u.port or (443 if u.scheme == "https" else 80)
    found = []
    pdir = os.path.join(root, "programs")
    for name in sorted(os.listdir(pdir)) if os.path.isdir(pdir) else []:
        path = os.path.join(pdir, name, "scope.yaml")
        if not os.path.exists(path):
            continue
        try:
            sc = load_scope(path)
        except ScopeError:
            continue
        if any(h.matches(u.hostname, port) for h in sc.hosts):
            found.append(name)
    return found


def resolve_program(root: str, program: str | None, target: str | None) -> str:
    if program:
        return program
    if not target:
        raise ScanRefused("name a program, or give --target (or --lab for the seeded lab)")
    found = programs_for_target(root, target)
    if not found:
        raise ScanRefused(f"no program's scope.yaml allows {target}. Create one with  python -m eva init <program>"
                          f"  and fill in its scope from the program's rules; eva does not guess a scope.")
    if len(found) > 1:
        raise ScanRefused(f"several programs allow {target}: {', '.join(found)}. Name the one you mean.")
    return found[0]


def read_instructions(texts: list[str] | None, files: list[str] | None) -> list[str]:
    notes = [t.strip() for t in (texts or []) if t and t.strip()]
    for f in files or []:
        with open(f, encoding="utf-8") as fh:
            body = fh.read().strip()
        if body:
            notes.append(body[:4000])
    return notes


def exit_code(summary: dict) -> int:
    if summary.get("status") != "done":
        return EXIT_UNFINISHED
    promoted = (summary.get("measures") or {}).get("promoted") or 0
    return EXIT_FINDINGS if promoted else EXIT_CLEAN


def headless(rt, *, mode: str | None, notes: list[str], out=None) -> dict:
    """Run one hunt and stream its events as plain lines. Returns the summary."""
    from .core.events import EventBus
    from .hunt.orchestrator import run_hunt
    from .ui.events_text import format_event
    out = out or sys.stdout
    bus = EventBus(None, rt.ctx.redactor)

    def show(ev: dict) -> None:
        line = format_event(ev)
        if line:
            print(line[1], file=out, flush=True)

    bus.subscribe(show)
    return run_hunt(rt.ctx, events=bus, mode=mode, notes=notes)


def final_lines(summary: dict, program: str) -> list[str]:
    m = summary.get("measures") or {}
    rep = summary.get("report") or {}
    lines = [f"status: {summary.get('status')}{(': ' + str(summary.get('reason'))) if summary.get('reason') else ''}",
             f"mode: {summary.get('mode') or 'default'}; hunters: {', '.join(summary.get('agents') or [])}",
             f"candidates {m.get('candidates')}, promoted {m.get('promoted')}, rejected by gates "
             f"{m.get('rejected_by_gates')}"]
    if rep:
        lines.append(f"report: {rep.get('html')}")
        lines.append(f"        {rep.get('markdown')}")
    if m.get("promoted"):
        lines.append(f"drafts waiting for you: python -m eva review {program}  (eva never submits)")
    lines.append(f"browse runs: python -m eva view {program}")
    return lines
