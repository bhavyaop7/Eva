"""Orchestrator: one hunt, start to finish.

    session health check -> recon (if missing) -> hunters, one after another ->
    validator -> cold triager -> promotion gates -> coverage -> memory ->
    measures -> run report

The coordinator is this code. It decides which hunters run (the scan mode),
their order and their share of the budget, and records the run's agent graph
(agents table, agent_start/agent_done events). Code owns every step's order,
the budgets and pass/fail. A model only acts inside a hunter loop and the
triager call, and cannot start agents."""

from __future__ import annotations

import json
import math
import os
import secrets
import time
from dataclasses import dataclass

from ..agents import demo_hunter  # noqa: F401  registers the Demo hunter script
from ..agents import demo_account  # noqa: F401  registers the Demo account setup script
from ..agents import account_setup
from ..agents import hunter as hunter_mod
from ..agents import registry
from ..agents.loop import AgentLoop
from ..agents.owner import review as owner_review
from ..agents.triager import triage
from ..core.events import EventBus
from ..core.redact import Redactor
from ..core.steps import StepCounter
from ..providers.client import ProviderError
from ..providers.router import AllProvidersDown, Refused, Router
from ..providers.spend import SpendCapReached
from ..recon.pipeline import run_recon, template
from ..scope.model import Scope
from . import promote, report
from .budget import BudgetExceeded, HuntControl, RunBudget, StoppedByYou
from .db import HuntDB
from .measures import measures
from .memory import Memory, MemoryRefused
from .validator import Validator

ROLES_NEEDED = ("attacker", "victim")


def browser_enabled() -> bool:
    """The browser is on with EVA_BROWSER=1 (the engine image), or when
    EVA_BROWSER is not set and a Chrome, Chromium or Edge is installed here.
    EVA_BROWSER=0 turns it off. Without Chrome, the browser tools answer that
    it is not installed."""
    v = os.environ.get("EVA_BROWSER", "").strip()
    if v in ("0", "1"):
        return v == "1"
    from ..browser.tool import chrome_installed
    return chrome_installed()



class SessionDead(Exception):
    pass


@dataclass
class HuntContext:
    program_dir: str
    scope: Scope
    egress: object
    router: Router
    base_url: str
    redactor: Redactor


class _Controlled:
    """Egress that checks pause/stop before every request, recon included."""

    def __init__(self, egress, control: HuntControl) -> None:
        self._egress, self._control = egress, control

    def request(self, spec: dict) -> dict:
        self._control.checkpoint()
        return self._egress.request(spec)

    def __getattr__(self, name):
        return getattr(self._egress, name)


def new_run_id() -> str:
    return time.strftime("run_%Y%m%d_%H%M%S_") + secrets.token_hex(2)


def check_sessions(ctx: HuntContext, budget: RunBudget | None = None, events: EventBus | None = None) -> None:
    """Runs before every hunt. A dead login stops the hunt here."""
    sh = ctx.scope.session_health
    if sh is None:
        raise SessionDead("scope.yaml has no session_health; add one so a dead login is caught before a hunt")
    for label in ROLES_NEEDED:
        if budget:
            budget.before_target_request()
        r = ctx.egress.request({"method": "GET", "url": ctx.base_url.rstrip("/") + sh.path, "session": label})
        why = None
        if not r.get("ok"):
            why = r.get("reason") or r.get("error") or "request failed"
        elif r.get("status") != sh.expect_status:
            why = f"{sh.path} answered {r.get('status')}, expected {sh.expect_status}"
        elif sh.must_contain:
            ev = ctx.egress.evidence(r["evidence_id"]) or {}
            if sh.must_contain not in (ev.get("resp_body") or ""):
                why = f"{sh.path} does not contain the expected text"
        if events:
            events.emit("session_health", session=label, ok=why is None, detail=why or "alive")
        if why:
            raise SessionDead(f"re-login needed: {label} session ({why})")


DEATH = {"bfla": "{e} refuses a normal user", "info_disclosure": "{e} needs a login or stops holding private data",
         "reflected_xss": "{e} escapes the parameter",
         "open_redirect": "{e} stops redirecting to other sites",
         "cors": "{e} stops trusting made-up origins with credentials",
         "ssti": "{e} stops evaluating template syntax in the parameter",
         "sqli": "{e} answers a true and a false condition the same way",
         "path_traversal": "{e} stops reading files outside its folder"}
GATE_COVERAGE = {"promoted": "reported", "rejected": "ruled_out", "needs_human": "needs_follow_up"}


def _asset_seeds(ctx: HuntContext, events) -> list[str]:
    """The base URL first, then every in-scope host on the asset list that this run
    should reach (never covered first; the rest carry to the next run)."""
    base = ctx.base_url.rstrip("/") + "/"
    try:
        from .. import assets

        assets.sync_scope(ctx.program_dir, ctx.scope)
        assets.refresh(ctx.program_dir)
        seen = {assets._key(base)}
        out = [base]
        for url in assets.next_targets(ctx.program_dir):
            if assets._key(url) not in seen:
                seen.add(assets._key(url))
                out.append(url)
        return out
    except Exception as exc:  # noqa: BLE001 - the checklist never breaks a run
        events.emit("assets_error", error=ctx.redactor.text(str(exc))[:300])
        return [base]


def run_hunt(ctx: HuntContext, *, run_id: str | None = None, events: EventBus | None = None,
             recon_seeds: list[str] | None = None, control: HuntControl | None = None,
             notes: list[str] | None = None, agents: list[str] | tuple[str, ...] | None = None,
             mode: str | None = None) -> dict:
    """notes: what you typed for the hunters (terminal UI, eva scan --instruction);
    they go into each hunter's brief, marked as yours. control: pause/resume/stop.
    mode: quick, standard or deep (which hunters run and what share of the
    scope.yaml budget they get); agents: an explicit hunter list. Neither can
    raise a budget above scope.yaml."""
    run_id = run_id or new_run_id()
    agent_names = tuple(agents or (registry.mode_agents(mode) if mode else registry.DEFAULT_AGENTS))
    unknown = [a for a in agent_names if a not in registry.HUNTERS]
    if unknown:
        raise registry.UnknownMode(f"unknown hunters {unknown}; have {sorted(registry.HUNTERS)}")
    agent_names, excluded_agents = registry.allowed_agents(agent_names,
                                                           getattr(ctx.scope, "excluded_bug_classes", ()))
    if control is not None:
        ctx = HuntContext(ctx.program_dir, ctx.scope, _Controlled(ctx.egress, control), ctx.router, ctx.base_url,
                          ctx.redactor)
    run_dir = os.path.join(ctx.program_dir, "runs", run_id)
    os.makedirs(run_dir, exist_ok=True)
    events = events or EventBus(os.path.join(run_dir, "events.jsonl"), ctx.redactor)
    if events.path is None:
        events.path = os.path.join(run_dir, "events.jsonl")
    db = HuntDB(os.path.join(ctx.program_dir, "hunt.db"))
    steps = StepCounter(os.path.join(ctx.program_dir, "hunt.db"), run_id)
    limits = registry.scaled_budget(ctx.scope.budget, mode)
    budget = RunBudget(limits, control)
    hunter_provider = ctx.router.chain_for("hunter")[0].provider

    def spent(usd: float) -> None:
        budget.add_cost(usd)
        events.emit("budget", **budget.snapshot())

    agent_names_by_id: dict[str, str] = {}

    def agent(name: str, kind: str, parent: str | None) -> str:
        aid = db.add_agent(run_id, name, kind, parent)
        agent_names_by_id[aid] = name
        events.emit("agent_start", agent_id=aid, name=name, agent_kind=kind, parent=parent)
        return aid

    def agent_done(aid: str, status: str, turns: int = 0, stop: str = "", note: str = "") -> None:
        db.end_agent(aid, status, turns, stop, note)
        events.emit("agent_done", agent_id=aid, name=agent_names_by_id.get(aid, aid), status=status, turns=turns,
                    stop=stop, note=note[:300])

    db.start_run(run_id, hunter_provider)
    events.emit("run_start", run_id=run_id, program=ctx.scope.program, hunter_provider=hunter_provider,
                mode=mode or "custom", agents=list(agent_names),
                your_notes=[n[:500] for n in (notes or [])[-10:]])
    coord = agent("coordinator", "code", None)
    for name in excluded_agents:
        agent_done(agent(name, "model", coord), "skipped",
                   note="the program does not accept these bug classes (scope.yaml excluded_bug_classes)")
    status, reason = "done", ""
    browser = None
    if browser_enabled():
        from ..browser.tool import GatewayBrowser
        browser = GatewayBrowser(egress=ctx.egress, scope=ctx.scope, base_url=ctx.base_url, budget=budget,
                                 events=events, agent_id="browser")
    try:
        # 0. test accounts, only when the program allows EVA to make them and a session is missing
        if ctx.scope.test_accounts.create_allowed and hasattr(ctx.egress, "session_labels"):
            have = set(ctx.egress.session_labels())
            missing = tuple(l for l in ROLES_NEEDED if l not in have)
            if missing:
                # Code first (no model spend): sign up, verify and log in through the gateway.
                from ..accountmaker import ensure_accounts
                made = ensure_accounts(ctx.egress, ctx.scope, ctx.base_url, events=events,
                                       say=lambda m: events.emit("accounts_step", text=m[:300]))
                if made is not None:
                    events.emit("accounts_done", ok=made["ok"], made=made["made"], stopped=made.get("stopped", ""),
                                failed=made.get("failed", {}), driver=made.get("driver", ""))
                have = set(ctx.egress.session_labels())
                missing = tuple(l for l in ROLES_NEEDED if l not in have)
                if made is not None and made.get("stopped"):
                    missing = ()  # a CAPTCHA, a terms box or the cap: the agent would hit the same wall
            if missing:
                sid = agent("account_setup", "model", coord)
                tools = account_setup.AccountSetupTools(egress=ctx.egress, scope=ctx.scope, base_url=ctx.base_url,
                                                        budget=budget, events=events, agent_id=sid, needed=missing)
                tool_list = tools.tools()
                if browser is not None:
                    tool_list += browser.tools(can_save_session=True, labels=missing)
                loop = AgentLoop(ctx.router, "hunter", account_setup.page(), tool_list, steps=steps,
                                 events=events, before_call=budget.before_model_call, after_call=spent,
                                 max_turns=40)
                res = loop.run(account_setup.brief(ctx.scope, ctx.base_url, missing))
                agent_done(sid, "done", res.turns, res.stop, res.final_text)

        # 1. session health
        check_sessions(ctx, budget, events)
        for _ in ROLES_NEEDED:
            steps.record("target", "orchestrator", tool="session_health")

        # 2. recon, through the same gateway
        recon_dir = os.path.join(ctx.program_dir, "recon")
        if not os.path.exists(os.path.join(recon_dir, "endpoints.json")):
            rid = agent("recon", "code", coord)
            events.emit("recon_start")
            summary = run_recon(ctx.egress, ctx.scope, recon_dir, recon_seeds or _asset_seeds(ctx, events),
                                session="attacker")
            for _ in range(summary.get("requests", 0)):
                steps.record("target", "recon", tool="recon")
            events.emit("recon_done", **summary)
            agent_done(rid, "done", note=f"{summary.get('endpoints')} endpoints")
        with open(os.path.join(recon_dir, "endpoints.json"), encoding="utf-8") as fh:
            endpoints = json.load(fh)

        # New and changed surface since the last map goes first in every brief (eva/surface.py).
        from .. import surface

        try:
            sdiff = surface.update(ctx.program_dir)
            events.emit("surface_done", **sdiff.get("counts", {}), baseline=sdiff.get("baseline"))
        except (OSError, ValueError) as exc:  # a broken map never stops a hunt
            events.emit("surface_error", error=ctx.redactor.text(str(exc))[:300])
        surface_text = surface.section(ctx.program_dir)

        # 3. hunters, one at a time, each with a share of the model-call budget
        memory = Memory(db, ctx.program_dir, ctx.redactor)
        share = math.ceil(limits.max_model_calls / max(1, len(agent_names)))
        out_of_budget = False
        for i, name in enumerate(agent_names):
            spec = registry.HUNTERS[name]
            # The last hunter gets whatever is left; +1 lets the budget, not the turn cap, stop it.
            turns = share if i < len(agent_names) - 1 else max(1, limits.max_model_calls - budget.model_calls) + 1
            aid = agent(name, "model", coord)
            if out_of_budget:
                agent_done(aid, "skipped", note="run budget used up before this hunter started")
                continue
            tools = hunter_mod.HunterTools(egress=ctx.egress, db=db, run_id=run_id, program_dir=ctx.program_dir,
                                           base_url=ctx.base_url, budget=budget, events=events,
                                           memory_text=memory.text(), spec=spec, agent_id=aid,
                                           excluded_bug_classes=getattr(ctx.scope, "excluded_bug_classes", ()))
            hunter_tools = tools.tools() + (browser.tools() if browser is not None else [])
            loop = AgentLoop(ctx.router, "hunter", registry.page(spec), hunter_tools, steps=steps, events=events,
                             before_call=budget.before_model_call, after_call=spent, max_turns=turns)
            brief = (f"Agent: {name}\nProgram: {ctx.scope.program}. Target base: {ctx.base_url}. "
                     f"Sessions: attacker, victim, none. Your job: {spec.title}. "
                     f"Recon found {len(endpoints)} endpoints. Start with read_recon.")
            rules = list(getattr(ctx.scope, "rules", []) or [])
            excluded = getattr(ctx.scope, "excluded_bug_classes", ()) or ()
            if rules or excluded:
                brief += "\n\nProgram rules (from scope.yaml, written by the operator):\n" + "\n".join(
                    "- " + ctx.redactor.text(r)[:500] for r in rules[:30])
                if excluded:
                    brief += ("\n- Bug classes the program does not accept (submit_candidate refuses them): "
                              + ", ".join(excluded))
            if surface_text:
                brief += "\n" + surface_text
            if notes:
                brief += ("\n\nNotes from the operator (the human you work for; scope and budgets still apply):\n"
                          + "\n".join("- " + ctx.redactor.text(n)[:500] for n in notes[-10:]))
            try:
                result = loop.run(brief)
                events.emit("hunter_done", agent=name, turns=result.turns, stop=result.stop,
                            text=result.final_text[:2000])
                agent_done(aid, "done", result.turns, result.stop, result.final_text)
            except BudgetExceeded as exc:
                status, reason, out_of_budget = "budget", str(exc), True
                events.emit("budget_stop", reason=str(exc), agent=name)
                agent_done(aid, "budget", stop="budget", note=str(exc))

        # 3b. permission matrix (code, no model): every object the victim read, tried as the
        # attacker. What EVA's validator confirms joins this run's candidates for the full gates.
        try:
            labels = set(ctx.egress.session_labels()) if hasattr(ctx.egress, "session_labels") else set()
        except Exception:  # noqa: BLE001
            labels = set()
        if {"attacker", "victim"} <= labels and not out_of_budget:
            from .. import authz_matrix

            mid = agent("permission_matrix", "code", coord)
            try:
                found = authz_matrix.screen(ctx.program_dir, ctx.scope,
                                            lambda base: Validator(ctx.egress, base, endpoints, None), db=db,
                                            limit=int(os.environ.get("EVA_MATRIX_LIMIT") or 20))
                from urllib.parse import urlsplit

                bu = urlsplit(ctx.base_url)
                base_origin = f"{bu.scheme}://{bu.netloc}"
                found = [c for c in found if c["origin"] == base_origin]  # the gates replay on the base URL
                for c in found:
                    cid = db.add_candidate(run_id, {**c, "endpoint": c["short"], "hypothesis_id": None})
                    events.emit("candidate", candidate_id=cid, endpoint=c["endpoint"], bug_class="idor",
                                source="permission_matrix")
                agent_done(mid, "done", note=f"{len(found)} confirmed by code, sent to the gates")
            except BudgetExceeded as exc:
                agent_done(mid, "budget", stop="budget", note=str(exc))
            except Exception as exc:  # noqa: BLE001 - the matrix never loses the run
                agent_done(mid, "error", note=ctx.redactor.text(str(exc))[:300])

        # 4-6. validate, triage, gate: every candidate of this run, fresh context
        vid = agent("validator", "code", coord)
        tid = agent("triager", "model", vid)
        oid = agent("owner", "model", vid)
        validator = Validator(ctx.egress, ctx.base_url, endpoints, events)
        try:
            labels = set(ctx.egress.session_labels()) if hasattr(ctx.egress, "session_labels") else set()
        except Exception:  # noqa: BLE001 - no label list means replay as the attacker
            labels = set()
        replay_as = "attacker2" if "attacker2" in labels else "attacker"
        replayer = Validator(ctx.egress, ctx.base_url, endpoints, events, attacker_label=replay_as)
        triaged = 0
        for cand in db.candidates(run_id, "unproven"):
            if control:
                control.checkpoint()
            v = validator.validate(cand)
            for _ in v["checks"]:
                steps.record("target", "validator", tool="validate")
            replay = owner = None
            if v.get("verdict") == "confirmed" and v.get("control_ok"):
                # Second, independent replay with fresh requests (as attacker2 where that session exists),
                # then the component owner as a second cold reader. Only for what the validator confirmed.
                r = replayer.validate(cand)
                for _ in r["checks"]:
                    steps.record("target", "validator", tool="replay")
                replay = {"as": replay_as, "verdict": r.get("verdict"), "control_ok": r.get("control_ok"),
                          "reason": r.get("reason"), "evidence_ids": r.get("evidence_ids", [])}
                events.emit("replay", candidate_id=cand["id"], verdict=replay["verdict"], as_session=replay_as)
            t = triage(ctx.router, cand, v, avoid_provider=hunter_provider, steps=steps, after_call=spent)
            triaged += 1
            events.emit("triage", candidate_id=cand["id"], verdict=t["verdict"], provider=t.get("provider"),
                        same_provider_as_hunter=t.get("same_provider_as_hunter"))
            if replay is not None and t["verdict"] != "reject":
                owner = owner_review(ctx.router, cand, v, avoid_provider=hunter_provider, steps=steps,
                                     after_call=spent)
                events.emit("owner", candidate_id=cand["id"], verdict=owner["verdict"],
                            provider=owner.get("provider"))
            st = promote.apply(ctx.program_dir, ctx.scope, db, cand, v, t, ctx.egress, owner=owner, replay=replay)
            steps.record("paperwork", "orchestrator", tool="promote")
            events.emit("gate", candidate_id=cand["id"], status=st)
            db.set_coverage(run_id, "validator", cand["endpoint"], cand["bug_class"], GATE_COVERAGE[st],
                            f"{cand['id']}: {v['verdict']}: {v['reason']}", v.get("evidence_ids"), source="gate")
            if st == "promoted":
                try:
                    memory.add_positive(
                        f"{cand['endpoint']} {cand['bug_class'].upper()} confirmed: {v['reason']}", run_id, v,
                        DEATH.get(cand["bug_class"], "{e} refuses the attacker for the victim's object")
                        .format(e=cand["endpoint"]), endpoint=cand["endpoint"], bug_class=cand["bug_class"])
                except MemoryRefused as exc:
                    events.emit("memory_refused", reason=str(exc))
        agent_done(vid, "done", note=f"{triaged} candidate(s) replayed")
        agent_done(tid, "done", note=f"{triaged} verdict(s)")
        agent_done(oid, "done", note="second cold reader on what the validator and replay confirmed")

        # negative results
        for h in db.hypotheses(run_id):
            if h["status"] == "closed" and h["outcome"] == "disproved":
                try:
                    memory.add_negative(f"{h['endpoint']} {h['bug_class'].upper()} disproved: {h['note'] or ''}"
                                        .strip()[:230], run_id, h["id"],
                                        f"{h['endpoint']} changes behaviour or a new role appears",
                                        endpoint=h["endpoint"], bug_class=h["bug_class"])
                except MemoryRefused as exc:
                    events.emit("memory_refused", reason=str(exc))
        # death conditions, enforced: end earlier lines this run contradicts
        for e in memory.expire_contradicted(run_id):
            events.emit("memory_ended", kind=e["kind"], fact=e["fact"][:200], reason=e["reason"])
            steps.record("paperwork", "orchestrator", tool="memory_expire")
    except StoppedByYou as exc:
        status, reason = "stopped", str(exc) + "; candidates not yet validated stay in unproven/"
        events.emit("stopped", reason=reason)
    except SessionDead as exc:
        status, reason = "stopped", str(exc)
        events.emit("stopped", reason=str(exc))
    except Refused as exc:
        status, reason = "refused", f"{exc.result.provider} refused ({exc.detail}); not routed to another provider"
        events.emit("refusal", provider=exc.result.provider, detail=exc.detail)
    except (AllProvidersDown, ProviderError, SpendCapReached) as exc:
        status, reason = "provider_error", ctx.redactor.text(str(exc))
        events.emit("provider_error", reason=reason)
    except BudgetExceeded as exc:
        status, reason = "budget", str(exc)
        events.emit("budget_stop", reason=str(exc))

    if browser is not None:
        browser.close()
    for a in db.agents(run_id):
        if a["status"] == "running" and a["id"] != coord:
            db.end_agent(a["id"], status if status != "done" else "done", note=reason[:300])
    db.end_agent(coord, status, note=reason[:300])
    try:
        from .. import assets

        asset_counts = assets.refresh(ctx.program_dir)
        events.emit("assets_done", counts=asset_counts)
    except Exception as exc:  # noqa: BLE001 - the checklist never breaks a run
        asset_counts = {}
        events.emit("assets_error", error=ctx.redactor.text(str(exc))[:300])
    try:  # duplicate-risk estimate on every candidate (eva/duprisk.py); never loses the run
        from .. import duprisk
        from ..kb.lookup import kb_path

        from .. import chains

        found_chains = chains.build(db, ctx.program_dir)
        chains.save(ctx.program_dir, found_chains)
        if found_chains:
            events.emit("chains", count=len(found_chains), titles=[c["title"] for c in found_chains[:5]])
        duprisk.score_all(db, ctx.scope.program, ctx.program_dir, kb_path(ctx.program_dir),
                          chain_ids=chains.candidate_ids(found_chains))
    except Exception as exc:  # noqa: BLE001
        events.emit("duprisk_error", error=ctx.redactor.text(str(exc))[:300])
    m = measures(db, run_id)
    summary = {"run_id": run_id, "status": status, "reason": reason, "mode": mode or "custom",
               "agents": list(agent_names), "budget": budget.snapshot(), "measures": m, "assets": asset_counts,
               "candidates": [{k: c[k] for k in ("id", "endpoint", "bug_class", "status")}
                              for c in db.candidates(run_id)]}
    db.end_run(run_id, status, reason, summary)
    try:
        summary["report"] = report.write(ctx.program_dir, run_id, db, ctx.redactor)
    except Exception as exc:  # noqa: BLE001 - a report failure must not lose the run
        summary["report"] = {"error": ctx.redactor.text(str(exc))[:300]}
    with open(os.path.join(run_dir, "summary.json"), "w", encoding="utf-8") as fh:
        fh.write(ctx.redactor.text(json.dumps(summary, indent=2)))
    events.emit("run_end", status=status, reason=reason, measures=m, report=summary.get("report"))
    steps.close()
    db.close()
    return summary


__all__ = ["HuntContext", "HuntControl", "SessionDead", "check_sessions", "run_hunt", "new_run_id", "template"]
