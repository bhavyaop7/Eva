"""Phase 7 eval: the full harness against local labs only.

    python -m eva eval lab                      # seeded IDOR lab, started in this process
    python -m eva eval lab --url URL            # the lab running elsewhere on this machine
    python -m eva eval juiceshop --url http://127.0.0.1:3000

Eval setup does what you do by hand on a real program: it creates the two
test accounts on the LOCAL lab, logs in and saves sessions/attacker.json and
sessions/victim.json. The harness itself never logs in. The eval refuses any
target that is not on this machine.

With the Demo provider the hunter and triager are scripts, so the numbers
measure the harness (scope, tools, validator, gates, memory, budgets), not a
model. Run it again with real providers in providers.yaml to measure a model.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import yaml

from ..agents import registry
from ..core.redact import Redactor
from ..engine.egress import HttpEgress, InProcessEgress
from ..hunt.db import HuntDB
from ..hunt.measures import factory
from ..hunt.orchestrator import HuntContext, run_hunt
from ..scope.gateway import Gateway
from ..scope.model import parse_scope
from . import idor_lab

JUICE_GROUND_TRUTH = [{"endpoint": "/rest/basket/{id}", "bug_class": "idor"}]
JUICE_PASSWORD = "Lab-pass-" + "12345"  # local lab accounts only


class EvalRefused(Exception):
    pass


def require_local(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        infos = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except OSError as exc:
        raise EvalRefused(f"cannot resolve {host}: {exc}") from exc
    if not infos or not all(ipaddress.ip_address(ip).is_loopback for ip in infos):
        raise EvalRefused(f"{url} is not on this machine; the eval only runs against local labs")
    return host, parts.port or (443 if parts.scheme == "https" else 80)


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))  # local lab: never via a proxy


def _json_call(base: str, method: str, path: str, body=None, token=None) -> tuple[int, dict]:
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers=h)
    try:
        with _opener().open(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {}


def _program(root: str, name: str, scope: dict, sessions: dict, accounts: dict | None) -> str:
    d = os.path.join(root, "programs", name)
    if os.path.exists(d):
        shutil.rmtree(d)
    for sub in ("sessions", "logs", "recon", "unproven", "findings", "review", "runs"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    with open(os.path.join(d, "scope.yaml"), "w", encoding="utf-8") as fh:
        yaml.safe_dump(scope, fh, sort_keys=False)
    for label, headers in sessions.items():
        with open(os.path.join(d, "sessions", label + ".json"), "w", encoding="utf-8") as fh:
            json.dump({"headers": headers}, fh)
    if accounts:
        with open(os.path.join(d, "accounts.yaml"), "w", encoding="utf-8") as fh:
            yaml.safe_dump(accounts, fh)
    return d


def _scope(name: str, host: str, port: int, health: dict, rps: float) -> dict:
    return {"program": name, "automation_allowed": True, "ai_testing_allowed": True,
            "report_channel": "local eval (nothing is submitted)", "rewards": {},
            "allow_private_addresses": True, "hosts": [f"{host}:{port}"],
            "paths": {"allow": ["/*"], "deny": ["/internal/*"]},
            "methods": {"allowed": ["GET", "HEAD", "OPTIONS"]},
            "rate_limit": {"default_rps": rps}, "required_headers": {"X-Bug-Bounty": "eva-eval"},
            "redirects": {"follow": False}, "third_party": [], "on_violation": "log",
            "session_health": health,
            "budget": {"max_model_calls": 240, "max_target_requests": 400, "max_cost_usd": 2.0,
                       "calls_per_hypothesis": 8}}


def truth_for(kind: str, agents) -> list[dict]:
    """Ground truth for the hunters that ran: a bug class nobody hunted is not 'missed'."""
    classes = {c for a in agents for c in registry.HUNTERS[a].bug_classes}
    full = idor_lab.GROUND_TRUTH + idor_lab.EXTRA_TRUTH if kind == "lab" else JUICE_GROUND_TRUTH
    return [t for t in full if t["bug_class"] in classes]


def setup_lab(root: str, base: str) -> str:
    host, port = require_local(base)
    return _program(root, "eval-idor-lab", _scope("eval-idor-lab", host, port,
                                                  {"path": "/api/me", "must_contain": "email"}, 20),
                    {"attacker": {"Authorization": "Bearer " + idor_lab.ATTACKER_TOKEN},
                     "victim": {"Authorization": "Bearer " + idor_lab.VICTIM_TOKEN}},
                    # what you would note about your own victim account: its profile id
                    {"victim": {"objects": {"/api/profile/{id}": [2]}}})


SANDBOX_LAB = ("lab", 8000)  # the "lab" service in sandbox/lab.yml, on the sandbox's egress network


def setup_lab_sandbox(root: str) -> str:
    """The same lab program, for the lab container in sandbox/lab.yml. Its only
    host is that container's service name, so it cannot point anywhere else."""
    host, port = SANDBOX_LAB
    return _program(root, "eval-idor-lab", _scope("eval-idor-lab", host, port,
                                                  {"path": "/api/me", "must_contain": "email"}, 20),
                    {"attacker": {"Authorization": "Bearer " + idor_lab.ATTACKER_TOKEN},
                     "victim": {"Authorization": "Bearer " + idor_lab.VICTIM_TOKEN}},
                    {"victim": {"objects": {"/api/profile/{id}": [2]}}})


def score_latest(program_dir: str, kind: str = "lab") -> dict:
    """Scores the newest run in a program folder (used after a sandbox run)."""
    db = HuntDB(os.path.join(program_dir, "hunt.db"))
    try:
        row = db.one("SELECT id, status, reason, summary FROM runs ORDER BY started DESC LIMIT 1")
    finally:
        db.close()
    if row is None:
        raise EvalRefused("no run found in " + program_dir)
    agents = (json.loads(row.get("summary") or "{}").get("agents")) or list(registry.DEFAULT_AGENTS)
    truth, traps = truth_for(kind, agents), (idor_lab.TRAPS if kind == "lab" else None)
    return {"eval": kind, "program_dir": program_dir, "run_id": row["id"], "status": row["status"],
            "reason": row["reason"], **score(program_dir, row["id"], truth, traps)}


def setup_juiceshop(root: str, base: str) -> str:
    host, port = require_local(base)
    tag = str(int(time.time()))[-6:]
    sessions, accounts = {}, {}
    for label in ("attacker", "victim"):
        email = f"hb-{label}-{tag}@lab.local"
        _json_call(base, "POST", "/api/Users", {"email": email, "password": JUICE_PASSWORD,
                                                "passwordRepeat": JUICE_PASSWORD,
                                                "securityQuestion": {"id": 1}, "securityAnswer": "lab"})
        st, data = _json_call(base, "POST", "/rest/user/login", {"email": email, "password": JUICE_PASSWORD})
        auth = data.get("authentication") or {}
        if st != 200 or not auth.get("token"):
            raise EvalRefused(f"could not log in to the local Juice Shop as {label} (status {st})")
        sessions[label] = {"Authorization": "Bearer " + auth["token"], "Cookie": "token=" + auth["token"]}
        accounts[label] = {"email": email, "basket_id": auth.get("bid")}
    accounts["victim"]["objects"] = {"/rest/basket/{id}": [accounts["victim"]["basket_id"]]}
    return _program(root, "eval-juice-shop", _scope("eval-juice-shop", host, port,
                                                    {"path": "/rest/user/whoami", "must_contain": "email"}, 20),
                    sessions, accounts)


def score(program_dir: str, run_id: str, truth: list[dict], traps: list[str] | None = None) -> dict:
    db = HuntDB(os.path.join(program_dir, "hunt.db"))
    try:
        cands = db.candidates(run_id)
        steps = db.rows("SELECT kind, COUNT(*) AS n, SUM(input_tokens) AS i, SUM(output_tokens) AS o,"
                        " SUM(cost_usd) AS c FROM steps WHERE run_id = ? GROUP BY kind", (run_id,))
        fac = factory(db, run_id)
    finally:
        db.close()
    truth_keys = {(t["endpoint"], t["bug_class"]) for t in truth}
    promoted = [c for c in cands if c["status"] == "promoted"]
    found = {(c["endpoint"], c["bug_class"]) for c in promoted}
    tp = sorted(found & truth_keys)
    labelled_fp = sorted(f for f in found - truth_keys if traps is None or f[0] in traps)
    unlabelled = sorted(f for f in found - truth_keys if traps is not None and f[0] not in traps)
    caught = [{"endpoint": c["endpoint"], "bug_class": c["bug_class"],
               "verdict": (c.get("validation") or {}).get("verdict"),
               "reason": (c.get("validation") or {}).get("reason")} for c in cands if c["status"] != "promoted"]
    return {
        "true_positives": [list(x) for x in tp], "false_positives": [list(x) for x in labelled_fp],
        "missed": [list(x) for x in sorted(truth_keys - found)],
        "promoted_not_in_ground_truth_unlabelled": [list(x) for x in unlabelled],
        "candidates": len(cands), "rejected_by_validator_or_triager": caught,
        "steps": {r["kind"]: r["n"] for r in steps}, "total_steps": sum(r["n"] for r in steps),
        "input_tokens": sum(r["i"] or 0 for r in steps), "output_tokens": sum(r["o"] or 0 for r in steps),
        "cost_usd": round(sum(r["c"] or 0 for r in steps), 6),
        "factory": fac,
    }


def run(kind: str, root: str, router_factory, *, url: str | None = None, gateway_url: str | None = None,
        mode: str = "deep") -> dict:
    lab = None
    if kind == "lab":
        if url is None:
            lab = idor_lab.Lab().start()
            url = lab.base
        pdir = setup_lab(root, url)
        traps = idor_lab.TRAPS
    elif kind == "juiceshop":
        if url is None:
            raise EvalRefused("give --url of your local Juice Shop (e.g. http://127.0.0.1:3000)")
        pdir = setup_juiceshop(root, url)
        traps = None
    else:
        raise EvalRefused(f"unknown eval {kind!r}")
    truth = truth_for(kind, registry.mode_agents(mode))
    try:
        with open(os.path.join(pdir, "scope.yaml"), encoding="utf-8") as fh:
            scope = parse_scope(yaml.safe_load(fh))
        if gateway_url:
            egress, redactor, gw = HttpEgress(gateway_url), Redactor(), None
        else:
            gw = Gateway(scope, pdir)
            egress, redactor = InProcessEgress(gw), gw.redactor
        router = router_factory(redactor, pdir)
        started = time.time()
        summary = run_hunt(HuntContext(pdir, scope, egress, router, url, redactor), mode=mode)
        if gw:
            gw.close()
        result = {"eval": kind, "mode": mode, "agents": summary["agents"], "target": url, "program_dir": pdir,
                  "run_id": summary["run_id"], "report": summary.get("report"),
                  "status": summary["status"], "reason": summary["reason"],
                  "providers": sorted({c.provider for r in ("hunter", "triager") for c in router.chain_for(r)}),
                  "seconds": round(time.time() - started, 1), "budget": summary["budget"],
                  **score(pdir, summary["run_id"], truth, traps)}
        with open(os.path.join(pdir, "eval.json"), "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        return result
    finally:
        if lab:
            lab.close()


def demo_router_factory(redactor, pdir):
    from ..providers.config import DEMO_ONLY, parse_providers
    from ..providers.router import Router
    from ..providers.spend import SpendLedger
    return Router(parse_providers(DEMO_ONLY), {}, SpendLedger(os.path.join(pdir, "spend.db")), redactor)


def default_root() -> str:
    return tempfile.mkdtemp(prefix="eva-eval-")
