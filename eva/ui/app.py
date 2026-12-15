"""Terminal UI: a chat-style front end in the style of the Claude Code, opencode
and Codex command lines, on top of the same engine the command line uses.

    python -m eva                 (or: python -m eva tui <program>)

What you type:
  /commands  run harness actions (see /help)
  plain text a note for the hunter. It goes into the hunter's brief on the next
             /hunt, marked as yours. It never changes scope, budgets or gates.

Modes (shift+tab): PLAN shows what /hunt would do and sends nothing to the
target or a provider. HUNT runs it. The UI starts in PLAN.

Everything shown from a run is redacted by the event bus first, and text that
came from the target or a model is shown as plain text: markup and terminal
control characters in it are not interpreted.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import Input, RichLog, Static

from ..scope.model import ScopeError, load_scope
from .events_text import clean, format_event  # noqa: F401 - also used by the tests

TITLE = "EVA"

HELP = [
    ("/program [name]", "pick a program (no name: list them)"),
    ("/scope", "program rules from scope.yaml"),
    ("/target <url>", "override the base URL for this program"),
    ("/session", "check that both test logins are alive"),
    ("/hunt", "PLAN: show the plan. HUNT: run session check, recon, hunters, validator, triager, gates"),
    ("/mode [quick|standard|deep|default]", "which hunters run and what share of the scope.yaml budget"),
    ("/agents", "the hunters, their bug classes and the agents of the last run"),
    ("/coverage", "what the last run looked at, per endpoint and risk area"),
    ("/report", "where the last run's report is; eva view <program> shows it in a browser"),
    ("/pause  /resume  /stop", "control a running hunt (takes effect at the next step)"),
    ("/hypotheses", "the hypothesis registry"),
    ("/evidence <id|text>", "one evidence record, or search evidence"),
    ("/replay <cand_id>", "run the code validator again on a candidate (safe methods only)"),
    ("/review [cand_id]", "report drafts waiting for you; eva never submits"),
    ("/findings", "all candidates and their status"),
    ("/budget", "this program's budget and the running hunt's use of it"),
    ("/cost", "false-positive rate, duplicates, tokens, cost per confirmed finding"),
    ("/providers", "providers, roles, keys set or not, spend today"),
    ("/memory", "the program's gated memory"),
    ("/notes [clear]", "your notes for the hunter"),
    ("/export", "write a markdown summary of this program's findings"),
    ("/clear  /help  /quit", ""),
    ("shift+tab", "switch PLAN / HUNT"),
]


class EvaApp(App):
    CSS = """
    Screen { background: $background; }
    #banner { height: auto; border: round $accent; padding: 0 1; margin: 0 1; }
    #log { margin: 0 1; padding: 0 1; scrollbar-size-vertical: 1; }
    #prompt { margin: 0 1; border: round $primary; }
    #prompt:focus { border: round $accent; }
    #status { height: 1; margin: 0 2; color: $text-muted; }
    """
    BINDINGS = [
        Binding("shift+tab", "toggle_mode", "PLAN/HUNT", priority=True, show=False),
        Binding("ctrl+c", "quit", "quit", show=False),
        Binding("up", "history(-1)", show=False),
        Binding("down", "history(1)", show=False),
    ]

    def __init__(self, root: str = ".", program: str | None = None, *, target: str | None = None,
                 gateway: str | None = None, local_lab: bool = False, autostart: bool = False,
                 scan_mode: str | None = None) -> None:
        super().__init__()
        self.autostart = autostart
        self.scan_mode = scan_mode
        self.root = os.path.abspath(root)
        self.program = None
        self.scope = None
        self.target = target
        self.gateway = gateway or os.environ.get("EVA_GATEWAY")
        self.local_lab = local_lab
        self.mode = "PLAN"
        self.notes: list[str] = []
        self.transcript: list[str] = []
        self.history: list[str] = []
        self._hpos = 0
        self.control = None
        self.running = False
        self.live_budget: dict = {}
        self.last_summary: dict | None = None
        self._initial_program = program

    # ---- layout ------------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(id="banner")
            yield RichLog(id="log", wrap=True, markup=False, highlight=False, auto_scroll=True)
            yield Input(placeholder="/help for commands; plain text is a note for the hunter", id="prompt")
            yield Static(id="status")

    def on_mount(self) -> None:
        self.title = TITLE
        self.say("bold", "EVA: you review and submit everything; the harness never submits.")
        where = f"sandbox, gateway {self.gateway}" if self.gateway else (
            "EVA test lab (gateway in this process)" if self.local_lab else
            "no gateway set: /hunt needs the sandbox (scripts\\hunt.ps1) or the VPS service (eva serve)")
        self.say("dim", f"runtime: {where}")
        if self._initial_program:
            self.cmd_program([self._initial_program])
        else:
            self.cmd_program([])
        self.refresh_chrome()
        self.query_one("#prompt", Input).focus()
        if self.autostart and self.program:
            self.mode = "HUNT"
            self.say("bold green", "mode: HUNT (started by eva scan)")
            self.cmd_hunt([])
            self.refresh_chrome()

    def refresh_chrome(self) -> None:
        prog = self.program or "none"
        tgt = self.target or (self._default_target() or "-")
        self.query_one("#banner", Static).update(Text.assemble(
            ("EVA", "bold"), "  ", ("program ", "dim"), (prog, "bold"), "  ", ("target ", "dim"), tgt, "  ",
            ("mode ", "dim"), (self.mode, "bold green" if self.mode == "HUNT" else "bold yellow"), "  ",
            ("scan ", "dim"), (self.scan_mode or "default", "bold")))
        b = self.live_budget
        bits = [f"{self.mode} mode (shift+tab)"]
        if self.running:
            bits.append("PAUSED" if self.control and self.control.paused else "hunting")
        if b:
            bits.append(f"model calls {b.get('model_calls')}/{b.get('max_model_calls')}")
            bits.append(f"target requests {b.get('target_requests')}/{b.get('max_target_requests')}")
            bits.append(f"${b.get('cost_usd', 0):.4f}/${b.get('max_cost_usd', 0):.2f}")
        if self.notes:
            bits.append(f"{len(self.notes)} note(s) for the hunter")
        self.query_one("#status", Static).update(" | ".join(bits))

    def say(self, style: str, line: str) -> None:
        self.transcript.append(line)
        self.query_one("#log", RichLog).write(Text(line, style=style), expand=True)

    # ---- input ---------------------------------------------------------------
    def action_toggle_mode(self) -> None:
        self.mode = "HUNT" if self.mode == "PLAN" else "PLAN"
        self.say("bold green" if self.mode == "HUNT" else "bold yellow",
                 f"mode: {self.mode}" + (" (/hunt now sends requests to the target)" if self.mode == "HUNT"
                                         else " (/hunt only shows the plan)"))
        self.refresh_chrome()

    def action_history(self, step: int) -> None:
        if not self.history:
            return
        self._hpos = max(0, min(len(self.history), self._hpos + step))
        box = self.query_one("#prompt", Input)
        box.value = self.history[self._hpos] if self._hpos < len(self.history) else ""
        box.cursor_position = len(box.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        self.history.append(text)
        self._hpos = len(self.history)
        self.say("bold cyan", "> " + text)
        if text.startswith("/"):
            name, *args = text[1:].split()
            fn = getattr(self, "cmd_" + name.lower().replace("-", "_"), None)
            if fn is None:
                self.say("red", f"unknown command /{name}; /help lists them")
            else:
                try:
                    fn(args)
                except Exception as exc:  # noqa: BLE001 - shown, never fatal
                    self.say("red", f"/{name} failed: {clean(exc)}")
        else:
            self.notes.append(text)
            self.say("dim", "noted for the hunter's next brief (scope, budgets and gates still apply)")
        self.refresh_chrome()

    # ---- helpers -------------------------------------------------------------
    def _pdir(self) -> str:
        return os.path.join(self.root, "programs", self.program)

    def _need_program(self) -> bool:
        if not self.program:
            self.say("red", "no program yet: /program <name>")
            return False
        return True

    def _default_target(self) -> str | None:
        if not self.scope:
            return None
        from ..app import AppError, default_target
        try:
            return default_target(self.scope)
        except AppError:
            return None

    def _db(self):
        from ..hunt.db import HuntDB
        path = os.path.join(self._pdir(), "hunt.db")
        if not os.path.exists(path):
            self.say("dim", "no hunts yet for this program")
            return None
        return HuntDB(path)

    def _runtime(self):
        from ..app import build
        return build(self.root, self.program, target=self.target, gateway_url=self.gateway,
                     local_lab=self.local_lab)

    # ---- commands ------------------------------------------------------------
    def cmd_help(self, args) -> None:
        for cmd, what in HELP:
            self.say("white", f"{cmd:<26} {what}")

    def cmd_clear(self, args) -> None:
        self.query_one("#log", RichLog).clear()

    def cmd_quit(self, args) -> None:
        if self.running and self.control:
            self.control.stop()
        self.exit()

    cmd_exit = cmd_quit

    def cmd_program(self, args) -> None:
        pdir = os.path.join(self.root, "programs")
        if not args:
            names = sorted(d for d in os.listdir(pdir) if os.path.exists(os.path.join(pdir, d, "scope.yaml"))) \
                if os.path.isdir(pdir) else []
            if names:
                self.say("white", "programs: " + ", ".join(names) + "   (/program <name>)")
            else:
                self.say("white", "no programs yet. Create one: python -m eva init <name>, then edit its scope.yaml")
            return
        if self.running:
            self.say("red", "a hunt is running; /stop it first")
            return
        name = args[0]
        try:
            scope = load_scope(os.path.join(pdir, name, "scope.yaml"))
        except (ScopeError, OSError) as exc:
            self.say("red", f"REFUSED: {clean(exc)}")
            return
        self.program, self.scope, self.live_budget = name, scope, {}
        self.say("green", f"program {name}: automation allowed, AI testing allowed; report channel: "
                          f"{scope.report_channel}")
        self.refresh_chrome()

    def cmd_target(self, args) -> None:
        if not args:
            self.say("white", f"target: {self.target or self._default_target()}")
            return
        self.target = args[0].rstrip("/")
        self.say("white", f"target set to {self.target}; the gateway still checks it against scope.yaml")

    def cmd_scope(self, args) -> None:
        if not self._need_program():
            return
        s = self.scope
        hosts = ", ".join(h.pattern + (f":{h.port}" if h.port else "") for h in s.hosts)
        b = s.budget
        for line in (f"hosts: {hosts}",
                     f"methods allowed: {sorted(s.allowed_methods)}; need your approval: {sorted(s.need_approval)}",
                     f"rate limit: {s.default_rps} requests/second by default",
                     f"required headers: {', '.join(s.required_headers) or 'none'}",
                     f"redirects followed: {'yes' if s.follow_redirects else 'no'}; "
                     f"third-party hosts listed: {len(s.third_party)}; on violation: {s.on_violation}",
                     f"session health: {s.session_health.path if s.session_health else 'NOT SET (hunts will stop)'}",
                     f"budget: {b.max_model_calls} model calls, {b.max_target_requests} target requests, "
                     f"${b.max_cost_usd:.2f}, {b.calls_per_hypothesis} calls per hypothesis",
                     f"report channel: {s.report_channel}"):
            self.say("white", line)

    def cmd_session(self, args) -> None:
        if not self._need_program() or self._busy():
            return
        self.say("dim", "checking the attacker and victim logins...")
        self.run_worker(self._session_worker, thread=True, exclusive=True, group="session")

    def _session_worker(self) -> None:
        from ..app import AppError
        from ..hunt.orchestrator import SessionDead, check_sessions
        try:
            rt = self._runtime()
        except (AppError, ScopeError) as exc:
            self.call_from_thread(self.say, "red", f"REFUSED: {clean(exc)}")
            return
        try:
            check_sessions(rt.ctx)
            self.call_from_thread(self.say, "green", "both logins are alive")
        except SessionDead as exc:
            self.call_from_thread(self.say, "red", clean(exc))
        finally:
            rt.close()

    def _busy(self) -> bool:
        if self.running:
            self.say("red", "a hunt is running")
            return True
        return False

    def cmd_hunt(self, args) -> None:
        if not self._need_program() or self._busy():
            return
        if self.mode == "PLAN":
            from ..agents import registry
            agents = registry.mode_agents(self.scan_mode) if self.scan_mode else registry.DEFAULT_AGENTS
            b = registry.scaled_budget(self.scope.budget, self.scan_mode)
            recon = os.path.exists(os.path.join(self._pdir(), "recon", "endpoints.json"))
            hunters = "; ".join(f"{a} ({', '.join(registry.HUNTERS[a].bug_classes)})" for a in agents)
            for line in ("plan (nothing is sent in PLAN mode):",
                         "  1. session health check for attacker and victim; a dead login stops here",
                         "  2. " + ("recon: reuse recon/endpoints.json" if recon else
                                    "recon: crawl in-scope pages through the gateway"),
                         f"  3. hunters, one after another: {hunters}",
                         f"     together at most {b.max_model_calls} model calls, {b.max_target_requests} target"
                         f" requests, ${b.max_cost_usd:.2f} (scan mode {self.scan_mode or 'default'})",
                         "  4. code validator replays each candidate with controls, safe methods only",
                         "  5. cold triager reads each candidate on a different provider where one is set",
                         "  6. gates: only confirmed + triager 'report' reach review/; nothing is submitted",
                         "  7. report.md and report.html in runs/<run>/ (coverage, agents, findings)",
                         f"  notes for the hunter: {len(self.notes)}",
                         "switch to HUNT with shift+tab, then /hunt"):
                self.say("yellow" if line.startswith("plan") else "white", line)
            return
        from ..hunt.budget import HuntControl
        self.control = HuntControl()
        self.running = True
        self.live_budget = {}
        self.refresh_chrome()
        self.run_worker(self._hunt_worker, thread=True, exclusive=True, group="hunt")

    def _hunt_worker(self) -> None:
        from ..app import AppError
        from ..core.events import EventBus
        from ..hunt.orchestrator import run_hunt
        try:
            try:
                rt = self._runtime()
            except (AppError, ScopeError) as exc:
                self.call_from_thread(self.say, "red", f"REFUSED: {clean(exc)}")
                return
            self.call_from_thread(self.say, "dim", f"mode {rt.mode}; {rt.providers_note}")
            bus = EventBus(None, rt.ctx.redactor)
            bus.subscribe(lambda ev: self.call_from_thread(self._on_event, ev))
            try:
                self.last_summary = run_hunt(rt.ctx, events=bus, control=self.control, notes=list(self.notes),
                                             mode=self.scan_mode)
            finally:
                rt.close()
            if self.last_summary.get("candidates"):
                self.call_from_thread(self.say, "white", "/review lists drafts; /findings lists every candidate")
        finally:
            self.running = False
            self.call_from_thread(self.refresh_chrome)

    def _on_event(self, ev: dict) -> None:
        if ev.get("kind") == "budget":
            self.live_budget = {k: v for k, v in ev.items() if k not in ("ts", "kind")}
            self.refresh_chrome()
            return
        out = format_event(ev)
        if out:
            self.say(*out)

    def cmd_mode(self, args) -> None:
        from ..agents import registry
        if not args:
            self.say("white", f"scan mode: {self.scan_mode or 'default'}; choices: "
                     f"{', '.join(sorted(registry.MODES))}, default")
            return
        if self._busy():
            return
        m = args[0].lower()
        if m == "default":
            self.scan_mode = None
        elif m in registry.MODES:
            self.scan_mode = m
        else:
            self.say("red", f"unknown mode {clean(m)}; choices: {', '.join(sorted(registry.MODES))}, default")
            return
        self.say("green", f"scan mode: {self.scan_mode or 'default'} (scope.yaml stays the ceiling)")

    def _last_run(self) -> str | None:
        if self.last_summary:
            return self.last_summary.get("run_id")
        db = self._db()
        if db is None:
            return None
        try:
            r = db.one("SELECT id FROM runs ORDER BY started DESC LIMIT 1")
        finally:
            db.close()
        return r["id"] if r else None

    def cmd_agents(self, args) -> None:
        from ..agents import registry
        for name, spec in registry.HUNTERS.items():
            self.say("white", f"{name}: {spec.title}; bug classes {', '.join(spec.bug_classes)}; "
                     f"skills {', '.join(spec.skills)}")
        for m, (names, share) in sorted(registry.MODES.items()):
            self.say("dim", f"mode {m}: {', '.join(names)} at {int(share * 100)}% of the scope.yaml budget")
        if not self._need_program():
            return
        run = self._last_run()
        db = self._db()
        if not run or db is None:
            return
        try:
            rows = db.agents(run)
        finally:
            db.close()
        self.say("bold", f"agents of {run}:")
        for a in rows:
            self.say("white", clean(f"  {a['id']} {a['name']} ({a['kind']}) {a['status']} turns {a['turns']}"
                                    f"{' ' + a['stop'] if a['stop'] else ''}"))

    def cmd_coverage(self, args) -> None:
        if not self._need_program():
            return
        run = self._last_run()
        db = self._db()
        if not run or db is None:
            self.say("dim", "no runs yet")
            return
        try:
            rows = db.coverage(run)
        finally:
            db.close()
        if not rows:
            self.say("dim", f"no coverage recorded for {run}")
        for c in rows:
            self.say("green" if c["outcome"] == "reported" else "white",
                     clean(f"{c['surface']}  {c['risk_area']}: {c['outcome']} ({c['agent']})"))

    def cmd_report(self, args) -> None:
        if not self._need_program():
            return
        run = self._last_run()
        if not run:
            self.say("dim", "no runs yet")
            return
        d = os.path.join(self._pdir(), "runs", run)
        for name in ("report.md", "report.html"):
            p = os.path.join(d, name)
            self.say("white" if os.path.exists(p) else "dim", p if os.path.exists(p) else f"{name}: not written")
        self.say("dim", f"in a browser: python -m eva view {self.program}")

    def cmd_pause(self, args) -> None:
        if self.running and self.control:
            self.control.pause()
            self.say("yellow", "paused: nothing new goes to the target or a provider until /resume")
        else:
            self.say("dim", "no hunt is running")

    def cmd_resume(self, args) -> None:
        if self.running and self.control:
            self.control.resume()
            self.say("green", "resumed")
        else:
            self.say("dim", "no hunt is running")

    def cmd_stop(self, args) -> None:
        if self.running and self.control:
            self.control.stop()
            self.say("yellow", "stopping at the next step")
        else:
            self.say("dim", "no hunt is running")

    def cmd_hypotheses(self, args) -> None:
        if not self._need_program():
            return
        db = self._db()
        if not db:
            return
        try:
            for h in db.hypotheses():
                self.say("white", clean(f"{h['id']} {h['status']}/{h['outcome'] or '-'} calls {h['calls']} "
                                        f"{h['bug_class']} {h['endpoint']}: {h['hypothesis']}"))
                self.say("dim", clean(f"    expect: {h['expected_signal']} | disproved by: {h['disproof']}"))
        finally:
            db.close()

    def cmd_findings(self, args) -> None:
        if not self._need_program():
            return
        db = self._db()
        if not db:
            return
        try:
            cands = db.candidates()
            if not cands:
                self.say("dim", "no candidates yet")
            for c in cands:
                v = (c.get("validation") or {}).get("verdict", "-")
                t = (c.get("triage") or {}).get("verdict", "-")
                style = "bold green" if c["status"] == "promoted" else "white"
                self.say(style, clean(f"{c['id']} {c['status']:<11} {c['bug_class']:<5} {c['endpoint']}  "
                                      f"validator: {v}  triager: {t}"))
        finally:
            db.close()

    def cmd_review(self, args) -> None:
        if not self._need_program():
            return
        d = os.path.join(self._pdir(), "review")
        files = sorted(f for f in os.listdir(d) if f.endswith(".md")) if os.path.isdir(d) else []
        if args:
            path = os.path.join(d, os.path.basename(args[0]).removesuffix(".md") + ".md")
            if not os.path.exists(path):
                self.say("red", f"no draft {args[0]}")
                return
            with open(path, encoding="utf-8") as fh:
                for line in fh.read().splitlines():
                    self.say("white", clean(line))
            self.say("yellow", "read it, check it, write the impact yourself and submit it yourself. "
                               "EVA never submits.")
            return
        self.say("white", f"{len(files)} draft(s) waiting for you in {d}")
        for f in files:
            self.say("white", "  " + f + "   (/review " + f[:-3] + ")")

    def cmd_evidence(self, args) -> None:
        if not self._need_program():
            return
        if not args:
            self.say("red", "/evidence <ev_id> or /evidence <text to search>")
            return
        from ..core.redact import Redactor
        from ..evidence.store import EvidenceStore
        path = os.path.join(self._pdir(), "evidence.db")
        if not os.path.exists(path):
            self.say("dim", "no evidence yet")
            return
        store = EvidenceStore(path, self.program, Redactor())
        try:
            if re.fullmatch(r"ev_\d{6}", args[0]):
                rec = store.get(args[0])
                if not rec:
                    self.say("red", f"no evidence {args[0]}")
                    return
                self.say("white", clean(f"{rec.get('id')} {rec.get('method')} {rec.get('url')} "
                                        f"session {rec.get('session') or '-'} -> {rec.get('status')}"))
                body = clean(rec.get("resp_body") or "")
                for line in body[:1500].splitlines() or [""]:
                    self.say("dim", "  " + line)
            else:
                hits = store.search(" ".join(args)[:200])
                self.say("white", f"{len(hits)} match(es)")
                for h in hits[:20]:
                    self.say("white", clean(f"  {h.get('id')} {h.get('method')} {h.get('url')} -> {h.get('status')}"))
        finally:
            store.close()

    def cmd_replay(self, args) -> None:
        if not self._need_program() or self._busy():
            return
        if not args:
            self.say("red", "/replay <cand_id>")
            return
        self.run_worker(lambda: self._replay_worker(args[0]), thread=True, exclusive=True, group="replay")

    def _replay_worker(self, cid: str) -> None:
        from ..app import AppError
        from ..hunt.db import HuntDB
        from ..hunt.validator import Validator
        db = HuntDB(os.path.join(self._pdir(), "hunt.db"))
        try:
            cand = db.candidate(cid)
        finally:
            db.close()
        if not cand:
            self.call_from_thread(self.say, "red", f"no candidate {cid}")
            return
        try:
            rt = self._runtime()
        except (AppError, ScopeError) as exc:
            self.call_from_thread(self.say, "red", f"REFUSED: {clean(exc)}")
            return
        try:
            ep = os.path.join(self._pdir(), "recon", "endpoints.json")
            endpoints = json.load(open(ep, encoding="utf-8")) if os.path.exists(ep) else []
            v = Validator(rt.ctx.egress, rt.ctx.base_url, endpoints).validate(cand)
        finally:
            rt.close()
        self.call_from_thread(self.say, "magenta", clean(f"replay {cid}: {v['verdict']}: {v['reason']}"))
        for c in v.get("checks", []):
            self.call_from_thread(self.say, "dim", clean(
                f"  {c.get('name')}: {c.get('path')} as {c.get('session')}"
                f" -> {c.get('status')} [{c.get('evidence_id')}]"))
        self.call_from_thread(self.say, "dim", "replay only shows the result; the candidate's status is unchanged")

    def cmd_budget(self, args) -> None:
        if not self._need_program():
            return
        b = self.scope.budget
        self.say("white", f"limits: {b.max_model_calls} model calls, {b.max_target_requests} target requests, "
                          f"${b.max_cost_usd:.2f}, {b.calls_per_hypothesis} calls per hypothesis "
                          f"(warning at 80%)")
        src = self.live_budget or (self.last_summary or {}).get("budget")
        if src:
            self.say("white", f"{'running hunt' if self.running else 'last hunt'}: {src.get('model_calls')} model "
                              f"calls, {src.get('target_requests')} target requests, ${src.get('cost_usd', 0):.4f}")

    def cmd_cost(self, args) -> None:
        if not self._need_program():
            return
        from ..hunt.measures import measures
        db = self._db()
        if not db:
            return
        try:
            m = measures(db, None)
        finally:
            db.close()
        fp = m.get("candidate_false_positive_rate")
        cpc = m.get("cost_per_confirmed_usd")
        for line in (f"candidates {m['candidates']}, promoted {m['promoted']}, rejected by gates "
                     f"{m['rejected_by_gates']}, waiting for you {m['needs_human']}",
                     f"candidate false-positive rate: {'-' if fp is None else f'{fp:.0%}'} "
                     f"(share of candidates the gates rejected)",
                     f"duplicates refused {m['duplicates_refused']}; submissions refused {m['submissions_refused']}",
                     f"hypotheses {m['hypotheses']}, disproved {m['hypotheses_disproved']}",
                     f"tokens {m['input_tokens']} in / {m['output_tokens']} out; cost ${m['cost_usd']:.4f}; "
                     f"cost per confirmed finding: {'-' if cpc is None else f'${cpc:.4f}'}",
                     f"steps: {m['steps']}"):
            self.say("white", line)

    def cmd_providers(self, args) -> None:
        from ..app import provider_lines
        for line in provider_lines(self.root, self.gateway):
            self.say("white", line)

    def cmd_memory(self, args) -> None:
        if not self._need_program():
            return
        path = os.path.join(self._pdir(), "memory.md")
        if not os.path.exists(path):
            self.say("dim", "no memory yet")
            return
        with open(path, encoding="utf-8") as fh:
            for line in fh.read().splitlines():
                if line.strip():
                    self.say("white", clean(line))

    def cmd_notes(self, args) -> None:
        if args and args[0] == "clear":
            self.notes.clear()
            self.say("dim", "notes cleared")
            return
        if not self.notes:
            self.say("dim", "no notes. Type plain text to leave one for the hunter.")
        for i, n in enumerate(self.notes, 1):
            self.say("white", f"{i}. {n}")

    def cmd_export(self, args) -> None:
        if not self._need_program():
            return
        from ..hunt.measures import measures
        db = self._db()
        if not db:
            return
        try:
            cands, m = db.candidates(), measures(db, None)
        finally:
            db.close()
        out_dir = os.path.join(self._pdir(), "export")
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, _dt.datetime.now().strftime("findings_%Y%m%d_%H%M%S.md"))
        lines = [f"# {self.program}: findings export", "",
                 "Nothing here was submitted. Each promoted finding has a draft in review/.", "",
                 "| id | status | class | endpoint | validator | triager |", "|---|---|---|---|---|---|"]
        for c in cands:
            lines.append(f"| {c['id']} | {c['status']} | {c['bug_class']} | {clean(c['endpoint'])} | "
                         f"{(c.get('validation') or {}).get('verdict', '-')} | "
                         f"{(c.get('triage') or {}).get('verdict', '-')} |")
        lines += ["", "## Measures", "", "```", json.dumps(m, indent=2), "```", ""]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.say("green", f"wrote {path}")


def run_tui(root: str, program: str | None = None, *, target: str | None = None, gateway: str | None = None,
            local_lab: bool = False, autostart: bool = False, scan_mode: str | None = None) -> int:
    EvaApp(root, program, target=target, gateway=gateway, local_lab=local_lab, autostart=autostart,
           scan_mode=scan_mode).run()
    return 0
