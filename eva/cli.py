"""Command line.

    python -m eva                                  terminal UI (same as: tui)
    python -m eva tui [program] [--target URL] [--gateway URL] [--local-lab]
    python -m eva init <program>
    python -m eva check-scope <program>
    python -m eva session <program> attacker|victim   (hidden input)
    python -m eva providers
    python -m eva gateway <program> [--host 127.0.0.1] [--port 8080]
    python -m eva recon <program> [--target URL] [--gateway URL | --local-lab]
    python -m eva hunt <program> [--target URL] [--gateway URL | --local-lab]
    python -m eva scan [program] [--target URL] [--mode quick|standard|deep] [-n] [--instruction TEXT]
                       [--gateway URL | --local-lab | --lab]
    python -m eva report <program> [--run RUN_ID]     write report.md/.html again for a run
    python -m eva view <program> [--port N]           read-only browser view of runs, on 127.0.0.1
    python -m eva dashboard [--port 8765]  web dashboard for every program (127.0.0.1, token)
    python -m eva review <program>        drafts waiting for you (nothing is ever submitted)
    python -m eva findings <program>
    python -m eva hypotheses <program>
    python -m eva measures <program> [--run RUN_ID]
    python -m eva memory <program>
    python -m eva evidence <program> get <id> | search <text> | diff <id> <id> | har [--run RUN_ID] [--out F]
    python -m eva eval lab [--url URL] [--mode M] | juiceshop --url URL
    python -m eva approve <program> [--list | --watch]
    python -m eva prepare <program> | go <program> | accounts <program>
    python -m eva kb import [--from DIR] [--licensed-only] | search TEXT [--class C] [--tech T] | show ID | stats
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .core.redact import Redactor
from .evidence.store import EvidenceStore
from .sessions.store import SessionStore
from .scope.gateway import Gateway, make_server
from .scope.model import ScopeError, load_scope
from .workspace import init_program


def _root(args) -> str:
    return os.path.abspath(args.root)


def _program_dir(args) -> str:
    return os.path.join(_root(args), "programs", args.program)


HIDDEN_COMMANDS = ("eval",)


FOCUS = {
    "business_logic": ("business logic: map prices, quantities, coupons, credits, plan limits and workflow "
                       "steps in /workspace/flows.md, then test them with the two test accounts", "eva/business_logic"),
    "access_control": ("access control: IDOR, BOLA, BFLA and cross-tenant reads with the attacker and victim "
                       "accounts over every endpoint that takes an id", "eva/cross_tenant_bola"),
    "auth": ("authentication: sign-up, login, password reset, 2FA, OAuth and session handling",
             "eva/auth_matrix"),
    "injection": ("injection: SQL, NoSQL, SSTI, command injection, SSRF and path traversal, with the target's "
                  "filters studied first", "eva/waf_bypass_encoding"),
    "client_side": ("client side: DOM XSS, postMessage, prototype pollution and stored XSS proven in the browser",
                    "eva/dom_xss_proof"),
}


def focus_args(focus: str | None) -> list[str]:
    """A focus is a note for the agents, like eva say: it sets where they start, never scope or gates."""
    if not focus:
        return []
    what, skill = FOCUS[focus]
    return ["--instruction", f"Focus for this run: {what}. Load `{skill}` first. Spend most of the run "
                             "here; other classes only when this area is covered."]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="eva")
    p.add_argument("--root", default=os.environ.get("EVA_ROOT", "."), help="repo root holding programs/")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("init", help="create a program folder with a scope.yaml template")
    s.add_argument("program")

    s = sub.add_parser("check-scope", help="load and validate a program's scope.yaml")
    s.add_argument("program")

    s = sub.add_parser("gateway", help="run the egress gateway for a program")
    s.add_argument("program")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--config", help="folder with providers.yaml and .env (default: --root)")
    s.add_argument("--proxy-port", type=int, default=0,
                   help="also listen as the toolbox's forward proxy on this port (0: off)")
    s.add_argument("--api-deny-from", action="append", default=[], metavar="CIDR",
                   help="networks that may use only the proxy, never the API (the toolbox subnet)")

    s = sub.add_parser("approve", help="approve or deny the POST/PUT/PATCH/DELETE requests EVA is waiting on")
    s.add_argument("program")
    s.add_argument("--list", action="store_true", help="only list what is waiting")
    s.add_argument("--watch", action="store_true", help="keep asking as new requests arrive (Ctrl+C to stop)")

    s = sub.add_parser("prepare", help="show what a live run would do, without sending anything")
    s.add_argument("program")

    s = sub.add_parser("go", help="give your go, only for programs with start: go in scope.yaml")
    s.add_argument("program")

    s = sub.add_parser("accounts", help="list EVA's test accounts, or make the attacker and victim accounts")
    s.add_argument("program")
    s.add_argument("--create", action="store_true",
                   help="make the missing attacker/victim accounts now (temp mail, sign-up, verify, log in)")
    s.add_argument("--gateway", default=os.environ.get("EVA_GATEWAY"),
                   help="use a running gateway (the VPS service) instead of one in this process")

    s = sub.add_parser("kb", help="reference knowledge base: import sources, search, stats (reference only)")
    kbsub = s.add_subparsers(dest="kb_cmd")
    k = kbsub.add_parser("import", help="build kb/index.db from the pinned, licence-checked sources")
    k.add_argument("--from", dest="from_dir", help="folder that already holds the source checkouts")
    k.add_argument("--licensed-only", action="store_true",
                   help="leave out the facts-only sources (HackerOne report index, writeup indexes)")
    k.add_argument("--include-unlicensed", action="store_true",
                   help=argparse.SUPPRESS)  # facts-only sources are imported by default since Phase 14
    k.add_argument("--only", action="append", help="import only this source (repeatable)")
    k.add_argument("--skills-zip", dest="skills_zip",
                   help="also add the .md pages of your own skill zip (read from the zip, never extracted "
                        "or run) as source user_skills")
    k = kbsub.add_parser("search", help="search the knowledge base")
    k.add_argument("text", nargs="?", default="")
    k.add_argument("--class", dest="bug_class")
    k.add_argument("--tech")
    k.add_argument("--source")
    k.add_argument("-n", type=int, default=8)
    k = kbsub.add_parser("show", help="print one entry in full")
    k.add_argument("id", type=int)
    kbsub.add_parser("stats", help="entries per source and bug class, size, licences")
    kbsub.add_parser("sources", help="the pinned sources and their licences")

    def runtime_args(sp):
        sp.add_argument("program")
        sp.add_argument("--target", help="base URL; default: first host in scope.yaml")
        sp.add_argument("--gateway", help="gateway URL (sandbox mode); default: $EVA_GATEWAY")
        sp.add_argument("--local-lab", action="store_true", help=argparse.SUPPRESS)  # EVA test labs only

    runtime_args(sub.add_parser("recon", help="run deterministic recon through the gateway"))
    runtime_args(sub.add_parser("hunt", help="session check, recon, hunter, validator, triager, gates"))
    s = sub.add_parser("run", help="run EVA's agent team (browser, terminal, proxy, Python) inside the scope lock and gates",
                       description="Everything after the program name goes to the agent team (for example --scan-mode deep, "
                                   "--skills, --max-turns, --resume). MCP, --config, update and cloud options are "
                                   "refused; targets must pass scope.yaml.")
    s.add_argument("program")
    s.add_argument("--gateway", default=os.environ.get("EVA_GATEWAY"), help="gateway API URL; default $EVA_GATEWAY")
    s.add_argument("--proxy", default=os.environ.get("EVA_GATEWAY_PROXY"),
                   help="gateway proxy host:port the sandbox uses; default $EVA_GATEWAY_PROXY")
    s.add_argument("--tools-network", default=os.environ.get("EVA_TOOLS_NETWORK"),
                   help="internal Docker network for the sandbox; default $EVA_TOOLS_NETWORK")
    s.add_argument("--role", default="hunter", help="providers.yaml role whose model the agents use")
    s.add_argument("--interactive", action="store_true", help="the agents' terminal UI instead of headless")
    s.add_argument("--plan-only", action="store_true", help="print what would run, run nothing")
    s.add_argument("--focus", choices=sorted(FOCUS), help="spend this run on one area first "
                   "(business_logic, access_control, auth, injection, client_side)")
    s.add_argument("--source", action="append", default=[], metavar="FOLDER",
                   help="gray-box: a folder with the program's source code; its routes and risky files aim the "
                        "live test (the code is read, never run)")
    s.add_argument("agent_args", nargs="*", help="agent options, after -- (e.g. -- --scan-mode deep)")
    s = sub.add_parser("skills", help="turn the security skills in your skill zip into agent skill pages "
                       "(kb/agent-skills); read from the zip, never extracted or run")
    s.add_argument("zip", nargs="?", help="your skill zip; without it, list what the agents will load")
    s = sub.add_parser("import-findings", help="bring an agent run's findings into EVA's validators and review queue")
    s.add_argument("program")
    s.add_argument("run_dir", nargs="?", help="eva_runs/<run>; default: the newest run of this program")
    s.add_argument("--gateway", default=os.environ.get("EVA_GATEWAY"),
                   help="gateway API URL for re-checks; without it nothing is re-checked")
    for name, hlp in (("review", "list report drafts waiting for you"), ("findings", "list promoted findings"),
                      ("hypotheses", "list the hypothesis registry"), ("memory", "show program memory")):
        sub.add_parser(name, help=hlp).add_argument("program")
    s = sub.add_parser("live", help="what the running scan's agents are doing now")
    s.add_argument("program")
    s.add_argument("--watch", action="store_true", help="refresh every 2 seconds until Ctrl+C")
    s = sub.add_parser("start", help="ask this program's service (eva serve) to start a scan now")
    s.add_argument("program")
    s = sub.add_parser("say", help="send a message to the running scan (root agent, or --agent)")
    s.add_argument("program")
    s.add_argument("message", nargs="+")
    s.add_argument("--agent", default="", help="agent id or exact name from eva live")
    for name, hlp in (("pause", "pause the running scan before its next model call"),
                      ("resume", "resume a paused scan"),
                      ("stop", "stop the running scan, or one agent and those under it (--agent)")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("program")
        if name == "stop":
            s.add_argument("--agent", default="")
    s = sub.add_parser("surface", help="what is new or changed on the program since EVA last mapped it")
    s.add_argument("program")
    s.add_argument("--days", type=float, default=14.0, help="how far back to list changes (default 14)")
    s.add_argument("--no-update", action="store_true", help="show the saved map without updating it")
    s = sub.add_parser("matrix", help="try every object the victim account read as the attacker (IDOR/BOLA)")
    s.add_argument("program")
    s.add_argument("--limit", type=int, default=40, help="most endpoints to try (default 40; about 5 requests each)")
    s.add_argument("--gateway", help="URL of the running gateway (default: one in this process)")
    s.add_argument("--writes", action="store_true",
                   help="also try the victim's PUT/PATCH edits as the attacker (marker field, no-login control, restore)")
    s.add_argument("--deletes", action="store_true", help="with --writes: also try DELETE (removes the victim's object)")
    s = sub.add_parser("retest", help="run saved proof scripts again (attack and control): fixed or still there")
    s.add_argument("program")
    s.add_argument("ids", nargs="*", help="candidate ids (default: every saved proof)")
    s = sub.add_parser("chains", help="pairs of EVA's findings that make a higher-severity chain, with the proof left")
    s.add_argument("program")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("update", help="pull the latest EVA (fast-forward only), reinstall, rebuild images, run doctor")
    s.add_argument("--check", action="store_true", help="only show what's new")
    s.add_argument("--no-images", action="store_true", help="don't rebuild the Docker images")
    s.add_argument("--allow-dirty", action="store_true", help="pull even with changes to EVA's own files")
    s = sub.add_parser("alerts", help="phone alerts for confirmed P1/P2 findings: channels, pending, --test, --send")
    s.add_argument("program")
    s.add_argument("--test", action="store_true", help="send a test message to each channel")
    s.add_argument("--send", action="store_true", help="send the alerts that have not gone out yet")
    s = sub.add_parser("doctor", help="check this computer is ready to hunt (Python, Docker, images, disk, keys, "
                                      "Chrome, knowledge base, programs) and say how to fix what is not")
    s.add_argument("--no-docker", action="store_true", help="skip the Docker checks")
    s = sub.add_parser("draft", help="write full report drafts (curl steps, evidence, impact, CVSS) into review/")
    s.add_argument("program")
    s.add_argument("candidate", nargs="*", help="candidate ids; none means every finding that is not rejected")
    s = sub.add_parser("assets", help="every in-scope host and whether a run has reached it yet")
    s.add_argument("program")
    s.add_argument("--discover", action="store_true",
                   help="add subdomains of each *. wildcard from certificate logs (crt.sh, passive)")
    s.add_argument("--add-file", help="add hosts from your own list, one per line (kept only if in scope)")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("duprisk", help="score how likely each candidate is to come back as a duplicate")
    s.add_argument("program")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("measures", help="false positives, cost per finding, steps by kind, tokens re-read")
    s.add_argument("program")
    s.add_argument("--run")
    s.add_argument("--agents", action="store_true", help="the newest agent-team run (or --run eva_runs/<run>)")
    s = sub.add_parser("session", help="save a test account's login headers (hidden input, never printed)")
    s.add_argument("program")
    s.add_argument("label", choices=["attacker", "victim"])
    s = sub.add_parser("providers", help="show providers, roles, whether keys are set, spend today; "
                                         "`providers use <preset>` switches to a ready setup")
    s.add_argument("action", nargs="?", choices=["show", "presets", "use"], default="show")
    s.add_argument("preset", nargs="?", help="claude, deepseek, tokenharbor or mix (see providers/README.md)")
    s = sub.add_parser("scan", help="one command: session check, recon, hunters, validator, triager, gates, report")
    s.add_argument("program", nargs="?")
    s.add_argument("--target", help="base URL; with no program, the one program whose scope allows it")
    s.add_argument("--gateway", help="gateway URL (sandbox mode); default: $EVA_GATEWAY")
    s.add_argument("--local-lab", action="store_true", help=argparse.SUPPRESS)  # EVA test labs only
    s.add_argument("--lab", action="store_true", help=argparse.SUPPRESS)  # EVA test lab only
    s.add_argument("--mode", choices=["quick", "standard", "deep"], help="which hunters, what share of the budget")
    s.add_argument("--instruction", action="append", help="a note for the hunters (repeatable)")
    s.add_argument("--instruction-file", action="append", help="a text file of notes for the hunters")
    s.add_argument("-n", "--headless", action="store_true", help="no terminal UI: plain lines, exit code")
    s = sub.add_parser("serve", help="keep scanning one program on a schedule (VPS service); same gates")
    s.add_argument("program")
    s.add_argument("--every", default="24h", help="time between scans: 90m, 6h, 1d (default 24h, minimum 60s)")
    s.add_argument("--mode", choices=["quick", "standard", "deep"], help="which hunters, what share of the budget")
    s.add_argument("--max-runs-per-day", type=int, default=4, help="cap on scans per UTC day (default 4)")
    s.add_argument("--recheck", default="30m",
                   help="when it waits for you (no go, re-login needed, refusal): how often to look again")
    s.add_argument("--target", help="base URL; default: first host in scope.yaml")
    s.add_argument("--gateway", help="gateway URL (sandbox mode); default: $EVA_GATEWAY")
    s.add_argument("--local-lab", action="store_true", help=argparse.SUPPRESS)  # EVA test labs only
    s.add_argument("--engine", choices=["agents", "classic"], default=os.environ.get("EVA_ENGINE", "classic"),
                   help="agents: EVA's agent team inside the gates; classic: the code-first hunters "
                        "(default $EVA_ENGINE or classic)")
    s.add_argument("--agent-args", default=os.environ.get("EVA_AGENT_ARGS", ""),
                   help="options for each agent scan, for example \"--scan-mode deep --max-turns 200\"")
    s = sub.add_parser("health", help="is the service for a program alive? exit 0 yes, 1 no (Docker healthcheck)")
    s.add_argument("program")
    s.add_argument("--max-age", type=int, default=120, help="seconds since the last heartbeat (default 120)")
    s = sub.add_parser("report", help="write a run's report.md and report.html again")
    s.add_argument("program")
    s.add_argument("--run", help="run id (default: the newest run)")
    s = sub.add_parser("view", help="read-only browser view of runs, bound to 127.0.0.1")
    s.add_argument("program")
    s.add_argument("--port", type=int, default=0, help="default: a free port")
    s.add_argument("--host", default="127.0.0.1", help="must be a loopback address")
    s = sub.add_parser("dashboard", help="web dashboard for every program, on 127.0.0.1 with a token")
    s.add_argument("--port", type=int, default=int(os.environ.get("EVA_DASHBOARD_PORT", "8765")),
                   help="default 8765 (EVA_DASHBOARD_PORT)")
    s.add_argument("--host", default="127.0.0.1", help="must be a loopback address")
    s.add_argument("--allow-host", action="append", default=[],
                   help="extra Host name to accept, for your own reverse proxy with its own login")
    s.add_argument("--read-only", action="store_true", help="no approve or deny buttons")
    s.add_argument("--link", action="store_true", help="print the sign-in link and exit")
    s.add_argument("--quiet", action="store_true", help="do not print the link (for systemd: the token stays out of the journal)")
    s = sub.add_parser("eval", help="EVA's own self-test on its local labs (developers)")
    s.add_argument("kind", choices=["lab", "juiceshop"])
    s.add_argument("--mode", choices=["quick", "standard", "deep"], default="deep")
    s.add_argument("--url")
    s.add_argument("--out", help="folder for the eval programs (default: a new temp folder)")
    s.add_argument("--prepare-sandbox", action="store_true",
                   help="lab only: write programs/eval-idor-lab under --root for the lab container (sandbox/lab.yml)")
    s.add_argument("--score", action="store_true", help="score the newest run in programs/eval-<kind> under --root")
    s = sub.add_parser("tui", help="terminal UI")
    s.add_argument("program", nargs="?")
    s.add_argument("--target")
    s.add_argument("--gateway")
    s.add_argument("--local-lab", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("evidence", help="read the evidence store")
    s.add_argument("program")
    s.add_argument("action", choices=["get", "search", "diff", "har"])
    s.add_argument("value", nargs="*")
    s.add_argument("--run", help="har: only this run's time window (default: everything)")
    s.add_argument("--out", help="har: write to this file (default: stdout)")

    # EVA is for bug bounty programs: its self-test against local labs works but stays out of --help.
    sub._choices_actions = [a for a in sub._choices_actions if a.dest not in HIDDEN_COMMANDS]
    sub.metavar = "{" + ",".join(a.dest for a in sub._choices_actions) + "}"
    args = p.parse_args(argv)
    if args.cmd is None:
        args = p.parse_args(["--root", args.root, "tui"])
    handler = _COMMANDS.get(args.cmd)
    if handler:
        return handler(args)

    if args.cmd == "init":
        path = init_program(_root(args), args.program)
        print(f"created {path}; edit scope.yaml before running anything")
        return 0

    if args.cmd == "check-scope":
        try:
            sc = load_scope(os.path.join(_program_dir(args), "scope.yaml"))
        except ScopeError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        hosts = ", ".join(h.pattern + (f":{h.port}" if h.port else "") for h in sc.hosts)
        print(f"ok: {sc.program}; hosts: {hosts}; methods: {sorted(sc.allowed_methods)}; "
              f"need approval: {sorted(sc.need_approval)}; default rps {sc.default_rps}")
        return 0

    if args.cmd == "gateway":
        try:
            sc = load_scope(os.path.join(_program_dir(args), "scope.yaml"))
        except ScopeError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        from .app import load_gateway_providers
        cfg, raw, keys = load_gateway_providers(args.config or _root(args))
        # Only the variables scope.yaml names for the mail login are handed over, nothing else from .env.
        from .providers.envfile import read_env
        env_path = os.path.join(args.config or _root(args), ".env")
        dotenv = read_env(env_path) if os.path.exists(env_path) else {}
        mail = sc.test_accounts.email
        mail_env = {n: (dotenv.get(n) or os.environ.get(n, "")) for n in (mail.imap_user_env, mail.imap_password_env) if n}
        from .alerts import env_from as alert_env_from
        gw = Gateway(sc, _program_dir(args), providers=cfg, providers_raw=raw, keys=keys, env=mail_env,
                     alert_env=alert_env_from(dotenv))
        print(f"provider tunnel: {'on for ' + ', '.join(sorted(cfg.providers)) if cfg else 'off (no providers.yaml)'};"
              f" keys held: {len(keys)}", flush=True)
        srv = make_server(gw, args.host, args.port, deny_from=args.api_deny_from)
        print(f"gateway for {sc.program} on {args.host}:{srv.server_address[1]}", flush=True)
        psrv = None
        if args.proxy_port:
            import threading
            from .scope.proxy import authority_for, make_proxy_server
            ca = authority_for(gw)
            psrv = make_proxy_server(gw, ca, args.host, args.proxy_port)
            threading.Thread(target=psrv.serve_forever, daemon=True).start()
            print(f"toolbox proxy on {args.host}:{psrv.server_address[1]}; CA for the toolbox: {ca.public_cert}"
                  f" ({'limited to scope domains' if ca.constrained else 'not name-limited: scope lists IPs'})",
                  flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if psrv is not None:
                psrv.shutdown()
                psrv.server_close()
            srv.server_close()
            gw.close()
        return 0

    if args.cmd == "evidence":
        return cmd_evidence(args)
    return 1


# ---- Phase 2-7 commands ------------------------------------------------------

def _rt(args):
    from .app import AppError, build
    try:
        return build(_root(args), args.program, target=args.target, gateway_url=args.gateway,
                     local_lab=args.local_lab)
    except (AppError, ScopeError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return None


def cmd_recon(args) -> int:
    from .recon.pipeline import run_recon
    rt = _rt(args)
    if rt is None:
        return 2
    try:
        s = run_recon(rt.ctx.egress, rt.scope, os.path.join(rt.program_dir, "recon"), [rt.target + "/"],
                      session="attacker" if os.path.exists(os.path.join(rt.program_dir, "sessions",
                                                                         "attacker.json")) else None)
        print(json.dumps(s, indent=2))
    finally:
        rt.close()
    return 0


def cmd_hunt(args) -> int:
    from .hunt.orchestrator import run_hunt
    rt = _rt(args)
    if rt is None:
        return 2
    print(f"mode: {rt.mode}; {rt.providers_note}", flush=True)
    try:
        s = run_hunt(rt.ctx)
    finally:
        rt.close()
    print(json.dumps(s, indent=2))
    _send_alerts(args, rt.program_dir, rt.scope, getattr(args, "gateway", None) or os.environ.get("EVA_GATEWAY"))
    return 0 if s["status"] == "done" else 3


def _db(args):
    from .hunt.db import HuntDB
    path = os.path.join(_program_dir(args), "hunt.db")
    if not os.path.exists(path):
        print("no hunts yet for this program", file=sys.stderr)
        return None
    return HuntDB(path)


def cmd_review(args) -> int:
    d = os.path.join(_program_dir(args), "review")
    files = sorted(f for f in os.listdir(d) if f.endswith(".md")) if os.path.isdir(d) else []
    print(f"{len(files)} draft(s) in {d}. Read each one and submit it yourself; eva never submits.")
    for f in files:
        with open(os.path.join(d, f), encoding="utf-8") as fh:
            title = next((line[2:].strip() for line in fh if line.startswith("# ")), f)
        print(f"  {f}: {title}")
    db = _db(args)
    if db:
        for c in db.candidates(status="needs_human"):
            print(f"  needs your call: {c['id']} {c['endpoint']} {c['bug_class']} (see unproven/{c['id']}.json)")
        db.close()
    return 0


def cmd_findings(args) -> int:
    db = _db(args)
    if db is None:
        return 1
    for c in db.candidates():
        v = (c.get("validation") or {}).get("verdict", "-")
        d = c.get("dup_risk") if isinstance(c.get("dup_risk"), dict) else {}
        dr = f"{d['level']} {d['score']}" if d else "-"
        print(f"{c['id']}  {c['status']:<12} {c['bug_class']:<5} {c['endpoint']:<40} validator: {v}"
              f"  dup risk: {dr}")
    db.close()
    return 0


def cmd_hypotheses(args) -> int:
    db = _db(args)
    if db is None:
        return 1
    for h in db.hypotheses():
        print(f"{h['id']}  {h['status']:<6} {h['outcome'] or '-':<12} calls {h['calls']:<3} {h['bug_class']:<5}"
              f" {h['endpoint']}\n      hypothesis: {h['hypothesis']}\n      expect: {h['expected_signal']}"
              f"\n      disproved by: {h['disproof']}")
    db.close()
    return 0


def cmd_measures(args) -> int:
    from .hunt.measures import measures
    if args.agents:
        from .agentmeasure import latest_run, measure
        run_dir = args.run or latest_run(os.path.join(_program_dir(args), "agents"))
        if not run_dir:
            print("no agent run yet for this program", file=sys.stderr)
            return 1
        print(json.dumps({"run": os.path.basename(os.path.normpath(run_dir)), **measure(run_dir)}, indent=2))
        return 0
    db = _db(args)
    if db is None:
        return 1
    print(json.dumps(measures(db, args.run), indent=2))
    db.close()
    return 0


def cmd_memory(args) -> int:
    path = os.path.join(_program_dir(args), "memory.md")
    print(open(path, encoding="utf-8").read() if os.path.exists(path) else "(no memory yet)")
    return 0


def cmd_providers(args) -> int:
    from .app import provider_lines
    if getattr(args, "action", "show") in ("presets", "use"):
        return _provider_presets(args)
    try:
        lines = provider_lines(_root(args), os.environ.get("EVA_GATEWAY"))
    except Exception as exc:  # noqa: BLE001 - shown to you as is
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0


def _provider_presets(args) -> int:
    import shutil
    from .providers.config import ProviderConfigError, load_providers
    pdir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "providers")
    names = sorted(f[:-5] for f in os.listdir(pdir) if f.endswith(".yaml")) if os.path.isdir(pdir) else []
    if args.action == "presets" or not args.preset:
        for n in names:
            with open(os.path.join(pdir, n + ".yaml"), encoding="utf-8") as fh:
                first = fh.readline().strip("# \n")
            print(f"{n:12} {first}")
        print("Switch with: eva providers use <name>")
        return 0 if args.action == "presets" else 2
    if args.preset not in names:
        print(f"no preset {args.preset!r}; have: {', '.join(names)}", file=sys.stderr)
        return 2
    src = os.path.join(pdir, args.preset + ".yaml")
    try:
        cfg = load_providers(src)
    except ProviderConfigError as exc:
        print(f"REFUSED: the preset does not load: {exc}", file=sys.stderr)
        return 2
    dest = os.path.join(_root(args), "providers.yaml")
    if os.path.exists(dest):
        bak = f"{dest}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(dest, bak)
        print(f"kept your old providers.yaml as {os.path.basename(bak)}")
    shutil.copy2(src, dest)
    keys = sorted({cfg.providers[c.provider].key_env for ch in cfg.roles.values() for c in ch
                   if cfg.providers[c.provider].kind != "demo"})
    print(f"providers.yaml is now the {args.preset} preset. Keys it needs in .env: {', '.join(keys)}")
    print("Running services pick it up when they restart (deploy/eva-vps.sh stop/start <program>). "
          "Check with: eva doctor")
    return 0


def cmd_eval(args) -> int:
    from .eval import run_eval as E
    if args.prepare_sandbox:
        if args.kind != "lab":
            print("REFUSED: --prepare-sandbox is for the seeded lab only", file=sys.stderr)
            return 2
        print(E.setup_lab_sandbox(_root(args)))
        return 0
    if args.score:
        name = "eval-idor-lab" if args.kind == "lab" else "eval-juice-shop"
        try:
            r = E.score_latest(os.path.join(_root(args), "programs", name), args.kind)
        except E.EvalRefused as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(r, indent=2))
        return 0
    out = args.out or E.default_root()
    try:
        r = E.run(args.kind, out, E.demo_router_factory if not os.path.exists(
            os.path.join(_root(args), "providers.yaml")) else _real_router_factory(args), url=args.url,
            mode=args.mode)
    except E.EvalRefused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2))
    return 0


def cmd_evidence(args) -> int:
    need = {"get": 1, "search": None, "diff": 2, "har": 0}[args.action]
    if (need is None and not args.value) or (need is not None and len(args.value) != need):
        print(f"REFUSED: evidence {args.action} takes "
              f"{'some text' if need is None else str(need) + ' argument(s)'}", file=sys.stderr)
        return 2
    store = EvidenceStore(os.path.join(_program_dir(args), "evidence.db"), args.program, Redactor())
    try:
        if args.action == "get":
            rec = store.get(args.value[0])
            if rec is None:
                print("no such evidence", file=sys.stderr)
                return 1
            print(json.dumps(rec, indent=2))
        elif args.action == "search":
            for row in store.search(" ".join(args.value)):
                print(f"{row['id']}  {row['method']} {row['url']}  {row['status']}  {row['session'] or '-'}")
        elif args.action == "diff":
            from .evidence.diff import diff_identity
            a, b = store.get(args.value[0]), store.get(args.value[1])
            if a is None or b is None:
                print("no such evidence", file=sys.stderr)
                return 1
            print(json.dumps(diff_identity(a, b), indent=2))
        else:
            from .evidence.har import har
            start = end = None
            if args.run:
                db = _db(args)
                if db is None:
                    return 1
                r = db.one("SELECT started, ended FROM runs WHERE id = ?", (args.run,))
                db.close()
                if r is None:
                    print("no such run", file=sys.stderr)
                    return 1
                start, end = r["started"], r["ended"]
            text = json.dumps(har(store.between(start, end)), indent=2)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"wrote {args.out} (bodies and headers as stored: already redacted)")
            else:
                print(text)
    finally:
        store.close()
    return 0


def cmd_scan(args) -> int:
    from . import scan as S
    from .agents.registry import UnknownMode
    from .app import AppError, build
    lab = None
    try:
        try:
            notes = S.read_instructions(args.instruction, args.instruction_file)
        except OSError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return S.EXIT_REFUSED
        if args.lab:
            if args.program or args.target or args.gateway:
                print("REFUSED: --lab scans only the seeded lab; leave out program, --target and --gateway",
                      file=sys.stderr)
                return S.EXIT_REFUSED
            from .eval import idor_lab
            from .eval.run_eval import setup_lab
            lab = idor_lab.Lab().start()
            setup_lab(_root(args), lab.base)
            program, target, local_lab = "eval-idor-lab", lab.base, True
            print(f"seeded lab on {lab.base}; program eval-idor-lab (rewritten for this run)", flush=True)
        else:
            try:
                program = S.resolve_program(_root(args), args.program, args.target)
            except S.ScanRefused as exc:
                print(f"REFUSED: {exc}", file=sys.stderr)
                return S.EXIT_REFUSED
            target, local_lab = args.target, args.local_lab
        if not args.headless:
            from .ui.app import run_tui
            return run_tui(_root(args), program, target=target, gateway=args.gateway, local_lab=local_lab,
                           autostart=True, scan_mode=args.mode)
        try:
            rt = build(_root(args), program, target=target, gateway_url=args.gateway, local_lab=local_lab)
        except (AppError, ScopeError) as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return S.EXIT_REFUSED
        print(f"program {program}; target {rt.target}; runtime {rt.mode}; {rt.providers_note}", flush=True)
        try:
            summary = S.headless(rt, mode=args.mode, notes=notes)
        except UnknownMode as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return S.EXIT_REFUSED
        finally:
            rt.close()
        print("\n".join(S.final_lines(summary, program)))
        return S.exit_code(summary)
    finally:
        if lab:
            lab.close()


def cmd_live(args) -> int:
    from . import live
    pdir = _program_dir(args)
    while True:
        doc = live.live(pdir)
        print(live.describe(doc))
        for r in live.results(pdir, 5):
            print(f"  {'ok' if r.get('ok') else 'no'}: {r.get('op')}: {r.get('detail')}")
        if not args.watch or not doc.get("running"):
            return 0 if doc else 1
        try:
            time.sleep(2)
        except KeyboardInterrupt:
            return 0
        print()


def cmd_start(args) -> int:
    from .service import request_start
    print(request_start(_program_dir(args)))
    return 0


def cmd_control(args) -> int:
    from . import live
    op = args.cmd
    text = " ".join(getattr(args, "message", []) or [])
    try:
        r = live.send(_program_dir(args), op, text=text, agent=getattr(args, "agent", "") or "")
    except (live.NotRunning, ValueError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    print(r["detail"])
    return 0 if r.get("ok") or not r.get("answered") else 1


def cmd_surface(args) -> int:
    from . import surface
    pdir = _program_dir(args)
    if not os.path.isdir(pdir):
        print(f"no program {args.program}", file=sys.stderr)
        return 1
    if not args.no_update:
        d = surface.update(pdir)
        c = d["counts"]
        if d["baseline"]:
            m = surface.load(pdir)
            print(f"first map saved: {len(m['endpoints'])} endpoints, {len(m['js'])} JS files."
                  " Changes show from the next update on.")
        else:
            print(f"updated: {c['new_endpoints']} new endpoints, {c['new_methods']} new methods,"
                  f" {c['new_params']} new parameters, {c['new_js']} new JS, {c['changed_js']} changed JS")
    text = surface.section(pdir, limit=200) if args.days == surface.BRIEF_DAYS else ""
    if args.days != surface.BRIEF_DAYS:
        n = sum(len(x.get(k, [])) for x in surface.changes(pdir, days=args.days)
                for k in ("new_endpoints", "new_methods", "new_params", "new_js", "changed_js"))
        print(f"{n} changes in the last {args.days:g} days (surface/changes.jsonl)")
    print(text.strip() or "nothing new or changed in the last 14 days")
    return 0


def cmd_chains(args) -> int:
    from . import chains
    pdir = _program_dir(args)
    if not os.path.isdir(pdir):
        print(f"no program {args.program}", file=sys.stderr)
        return 1
    found = chains.update(pdir)
    if args.json:
        print(json.dumps(found, indent=1))
        return 0
    if not found:
        print("no chains yet: they need two findings that combine (for example an open redirect and an OAuth"
              " login, or CORS with credentials and a private API)")
        return 0
    for c in found:
        print(f"{c['severity'].upper():8} {c['title']}  [{c['status']}]")
        for p in c["parts"]:
            print(f"           {p.get('candidate') or 'surface'}: {p['class']} {p.get('endpoint') or p.get('surface')}")
        print(f"           prove: {c['proof']}")
    print("A chain is a lead until its end-to-end proof is validated. EVA never submits.")
    return 0


def cmd_assets(args) -> int:
    from . import assets
    pdir = _program_dir(args)
    path = os.path.join(pdir, "scope.yaml")
    if not os.path.exists(path):
        print(f"no program {args.program}", file=sys.stderr)
        return 1
    scope = load_scope(path)
    assets.sync_scope(pdir, scope)
    if args.discover:
        for dom, r in assets.discover(pdir, scope).items():
            if "error" in r:
                print(f"{dom}: certificate log lookup failed: {r['error']}")
            else:
                print(f"{dom}: {r['found']} names in certificate logs, {r['added']} new, "
                      f"{r['refused']} left out by scope.yaml")
    if args.add_file:
        with open(args.add_file, encoding="utf-8") as fh:
            r = assets.add_names(pdir, scope, [x for x in fh if x.strip() and not x.startswith("#")], "list")
        print(f"{args.add_file}: {len(r['added'])} new, {r['known']} already listed, {len(r['refused'])} out of scope,"
              f" {r['invalid']} not host names")
        for h, why in r["refused"][:20]:
            print(f"  left out {h}: {why}")
    c = assets.refresh(pdir)
    rows = assets.table(pdir)
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0
    if not rows:
        print("no hosts yet: scope.yaml has only wildcards. Run eva assets " + args.program + " --discover"
              " or --add-file your list.")
        return 0
    print(f"{len(rows)} hosts: " + ", ".join(f"{k} {v}" for k, v in sorted(c.items())))
    for a in rows:
        why = a.get("reason") or (f"{a.get('answered', 0)} answered" if a.get("status") == "covered" else "")
        print(f"  {a.get('status', 'pending'):12} {a['host']:45} {','.join(a.get('sources', [])):10} {why}")
    return 0


def cmd_duprisk(args) -> int:
    from . import duprisk
    from .kb.lookup import kb_path
    db = _db(args)
    if db is None:
        return 1
    try:
        pdir = _program_dir(args)
        out = duprisk.score_all(db, args.program, pdir, kb_path(pdir))
    finally:
        db.close()
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    if not out:
        print("no candidates yet")
    for r in sorted(out, key=lambda x: -x["score"]):
        print(f"{r['id']}  {r['level']:<6} {r['score']:>3}  {r['bug_class']:<14} {r['endpoint']}")
        for why in r["reasons"]:
            print(f"      {why}")
    return 0


def cmd_report(args) -> int:
    from .hunt import report
    db = _db(args)
    if db is None:
        return 1
    try:
        run = args.run
        if not run:
            r = db.one("SELECT id FROM runs ORDER BY started DESC LIMIT 1")
            run = r["id"] if r else None
        if not run or db.one("SELECT id FROM runs WHERE id = ?", (run,)) is None:
            print("no such run", file=sys.stderr)
            return 1
        red = Redactor()
        # Same secrets a run's redactor knows: every session value and its parts.
        SessionStore(os.path.join(_program_dir(args), "sessions"), red)
        out = report.write(_program_dir(args), run, db, red)
    finally:
        db.close()
    print(f"{out['markdown']}\n{out['html']}")
    return 0


def cmd_dashboard(args) -> int:
    from .ui.dashboard import Dashboard, DashboardRefused, load_or_create_token
    root = _root(args)
    if args.link:
        try:
            tok = load_or_create_token(root)
        except DashboardRefused as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(f"http://127.0.0.1:{args.port}/?token={tok}")
        return 0
    try:
        d = Dashboard(root, host=args.host, port=args.port, allow_hosts=args.allow_host, read_only=args.read_only)
    except (DashboardRefused, OSError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"EVA dashboard on 127.0.0.1:{d.port} ({'read only' if args.read_only else 'approvals on'})", flush=True)
    if not args.quiet:
        print("Open this link (it holds your dashboard token; keep it private):", flush=True)
        print(d.url, flush=True)
    else:
        print("link: python -m eva dashboard --link", flush=True)
    try:
        d.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        d.server.server_close()
    return 0


def cmd_view(args) -> int:
    from .ui.view import Viewer, ViewerRefused
    try:
        v = Viewer(_root(args), args.program, host=args.host, port=args.port)
    except (ViewerRefused, OSError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print("read-only viewer on this machine only. Open this link (it holds a one-time token):", flush=True)
    print(v.url, flush=True)
    print("ctrl+c to stop", flush=True)
    try:
        v.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        v.server.server_close()
    return 0


def _real_router_factory(args):
    def factory(redactor, pdir):
        from .app import load_provider_config
        from .providers.router import Router
        from .providers.spend import SpendLedger
        cfg, env, _ = load_provider_config(_root(args), None)
        return Router(cfg, env, SpendLedger(os.path.join(_root(args), "spend.db")), redactor)
    return factory


def cmd_tui(args) -> int:
    from .ui.app import run_tui
    return run_tui(_root(args), args.program, target=args.target, gateway=args.gateway, local_lab=args.local_lab)


def cmd_session(args) -> int:
    import getpass
    folder = os.path.join(_program_dir(args), "sessions")
    if not os.path.isdir(folder):
        print(f"no program folder: run  python -m eva init {args.program}  first", file=sys.stderr)
        return 2
    print(f"Log in to the {args.label} test account in your browser, then copy the request headers it sends.")
    print("Input is hidden. Leave a line empty to skip it.")
    headers = {}
    cookie = getpass.getpass("Cookie header value: ").strip()
    auth = getpass.getpass("Authorization header value (e.g. Bearer ...): ").strip()
    if cookie:
        headers["Cookie"] = cookie
    if auth:
        headers["Authorization"] = auth
    if not headers:
        print("nothing saved", file=sys.stderr)
        return 1
    path = os.path.join(folder, args.label + ".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"headers": headers}, fh)
    print(f"saved {', '.join(headers)} for {args.label} in sessions/ (gitignored; only the gateway reads it)")
    return 0


_COMMANDS = {"approve": None, "prepare": None, "go": None, "accounts": None, "session": cmd_session, "recon": cmd_recon, "hunt": cmd_hunt, "review": cmd_review, "findings": cmd_findings,
             "hypotheses": cmd_hypotheses, "measures": cmd_measures, "memory": cmd_memory,
             "providers": cmd_providers, "eval": cmd_eval, "tui": cmd_tui, "scan": cmd_scan,
             "report": cmd_report, "view": cmd_view, "surface": cmd_surface, "assets": cmd_assets, "chains": cmd_chains, "duprisk": cmd_duprisk,
             "live": cmd_live, "start": cmd_start, "say": cmd_control, "pause": cmd_control, "resume": cmd_control,
             "stop": cmd_control, "dashboard": cmd_dashboard}


if __name__ == "__main__":
    raise SystemExit(main())


# ---- Phase 9: approvals, the go step, accounts --------------------------------

def _load(args):
    try:
        return load_scope(os.path.join(_program_dir(args), "scope.yaml"))
    except (ScopeError, OSError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return None


def cmd_approve(args) -> int:
    import time
    from .core.redact import Redactor
    from .scope.approvals import ApprovalBook, describe
    sc = _load(args)
    if sc is None:
        return 2
    book = ApprovalBook(os.path.join(_program_dir(args), ".gateway", "approvals"), Redactor(), sc.approval)
    seen = set()
    while True:
        waiting = [r for r in book.pending() if r["id"] not in seen]
        if not waiting and not args.watch:
            print("nothing is waiting for your approval")
            return 0
        for rec in waiting:
            seen.add(rec["id"])
            print()
            print("\n".join(describe(rec)))
            if args.list:
                continue
            while True:
                try:
                    ans = input("Send this exact request? Type yes or no (Enter skips): ").strip().lower()
                except EOFError:
                    return 0
                if ans in ("yes", "no", ""):
                    break
            if ans == "":
                print("skipped; it stays pending until it expires")
                continue
            try:
                book.decide(rec["id"], ans == "yes")
            except ValueError as exc:
                print(f"not recorded: {exc}")
                continue
            print("approved: EVA may send it once" if ans == "yes" else "denied: EVA will not send it")
        if args.list or not args.watch:
            return 0
        try:
            time.sleep(2)
        except KeyboardInterrupt:
            return 0


def cmd_prepare(args) -> int:
    from .scope.golive import GoGate, scope_sha256
    sc = _load(args)
    if sc is None:
        return 2
    pdir = _program_dir(args)
    print(f"Program: {sc.program}")
    print("Hosts in scope:")
    for h in sc.hosts:
        pr = h.paths or sc.paths
        print(f"  {h.pattern}{':' + str(h.port) if h.port else ''}  allow {pr.allow}  deny {pr.deny}")
    if sc.out_of_scope:
        print("Out of scope (always refused):")
        for o in sc.out_of_scope:
            print(f"  {o.host.pattern}{':' + str(o.host.port) if o.host.port else ''} {list(o.paths) or ['(all)']}")
    if sc.approval.writes == "own_objects":
        print(f"Methods: {sorted(sc.allowed_methods)}; data-changing ones ({', '.join(sorted(sc.need_approval))}) "
              "run without asking on EVA's own test accounts and objects; others are held and logged")
    else:
        print(f"Methods: {sorted(sc.allowed_methods)}; waiting for your approval: {sorted(sc.need_approval)}")
    for r in sc.approval.auto_approve:
        print(f"  auto-approved by your rule: {r.method} {r.path} (at most {r.max_uses} per gateway run)")
    print(f"Rate: {sc.default_rps} requests/second per host, then any per-host limits")
    print(f"Headers added to every request: {', '.join(sc.required_headers) or '(none)'}")
    for rule in sc.rules:
        print(f"  rule: {rule}")
    ta = sc.test_accounts
    print(f"Test accounts: {'EVA may create up to ' + str(ta.max_accounts) + ' (' + ta.email.mode + ')' if ta.create_allowed else 'EVA creates none; you log in yourself'}")
    b = sc.budget
    print(f"Budget per run: {b.max_target_requests} target requests, {b.max_model_calls} model calls, "
          f"${b.max_cost_usd} model spend, {b.calls_per_hypothesis} calls per hypothesis")
    sessions = os.path.join(pdir, "sessions")
    labels = sorted(f[:-5] for f in os.listdir(sessions) if f.endswith(".json") and not f.startswith(".")) \
        if os.path.isdir(sessions) else []
    print(f"Sessions saved: {', '.join(labels) or '(none)'}")
    live, why = GoGate(os.path.join(pdir, ".gateway"), scope_sha256(os.path.join(pdir, "scope.yaml")),
                       auto=sc.start == "auto").live_allowed()
    print(f"Start: {why}" if live else f"Start: not yet ({why})")
    print("Nothing was sent. Start hunting with: python -m eva hunt " + sc.program
          + ("" if live else "  (after: python -m eva go " + sc.program + ")"))
    return 0


def cmd_go(args) -> int:
    from .scope.golive import write_go
    sc = _load(args)
    if sc is None:
        return 2
    if sc.start == "auto":
        print(f"{sc.program} has start: auto, so scope.yaml is already your go; nothing to do.")
        return 0
    cmd_prepare(args)
    try:
        ans = input(f"Type the program name ({sc.program}) to let EVA send requests to it: ").strip()
    except EOFError:
        ans = ""
    if ans != sc.program:
        print("no go given")
        return 1
    rec = write_go(os.path.join(_program_dir(args), ".gateway"), os.path.join(_program_dir(args), "scope.yaml"))
    print(f"go recorded for scope.yaml sha256 {rec['scope_sha256'][:16]}...; change scope.yaml and you must run go again")
    return 0


def _egress(args, sc):
    """(egress, gateway or None): the running gateway with --gateway, else one in this process."""
    if getattr(args, "gateway", None):
        from .engine.egress import HttpEgress
        return HttpEgress(args.gateway), None
    from .engine.egress import InProcessEgress
    from .providers.envfile import read_env
    from .scope.gateway import Gateway
    env_path = os.path.join(_root(args), ".env")
    dotenv = read_env(env_path) if os.path.exists(env_path) else {}
    mail = sc.test_accounts.email
    mail_env = {n: (dotenv.get(n) or os.environ.get(n, "")) for n in (mail.imap_user_env, mail.imap_password_env) if n}
    gw = Gateway(sc, _program_dir(args), env=mail_env)
    return InProcessEgress(gw), gw


def cmd_matrix(args) -> int:
    from . import authz_matrix
    from .hunt.db import HuntDB
    from .hunt.validator import Validator
    sc = _load(args)
    if sc is None:
        return 2
    egress, gw = _egress(args, sc)
    db = HuntDB(os.path.join(_program_dir(args), "hunt.db"))
    try:
        print(f"permission matrix for {sc.program}: every object the victim read, tried as the attacker and "
              "with no login (GET only, through the gateway)")
        out = authz_matrix.run(_program_dir(args), sc, db, lambda base: Validator(egress, base),
                               limit=args.limit, egress=egress)
        if getattr(args, "writes", False):
            print("write pass: the victim's PUT/PATCH edits" + (" and DELETEs" if args.deletes else "")
                  + " tried as the attacker, with a no-login control (EVA's own test accounts only)")
            w = authz_matrix.run_writes(_program_dir(args), sc, db, egress, limit=args.limit, deletes=args.deletes)
            out["tested"] += w["tested"]
            out["confirmed"] += w["confirmed"]
    finally:
        db.close()
        if gw is not None:
            gw.close()
    print(f"{out['tested']} endpoints tried; {len(out['confirmed'])} confirmed and drafted in review/"
          + (f": {', '.join(out['confirmed'])}" if out["confirmed"] else "") + ". EVA never submits.")
    return 0


def _send_alerts(args, pdir, scope, gateway: str | None = None) -> None:
    """After a scan or an import: phone alerts for newly confirmed P1/P2 findings, if set up."""
    from . import alerts
    try:
        if gateway:
            from .engine.egress import HttpEgress
            res = HttpEgress(gateway, timeout=60).alert({"op": "pending"}).get("sent") or {}
        else:
            from .providers.envfile import read_env
            env_path = os.path.join(_root(args), ".env")
            env = alerts.env_from(read_env(env_path) if os.path.exists(env_path) else {})
            if not alerts.channels(env):
                return
            res = dict(alerts.Notifier(pdir, scope.program, env).notify_pending())
    except (OSError, ValueError) as exc:
        print(f"alerts not sent: {exc}", file=sys.stderr)
        return
    for cid, r in res.items():
        print(f"alert {cid}: {r.get('channels') or r.get('reason')}")


def cmd_alerts(args) -> int:
    from . import alerts
    from .providers.envfile import read_env
    env_path = os.path.join(_root(args), ".env")
    env = alerts.env_from(read_env(env_path) if os.path.exists(env_path) else {})
    chans = alerts.channels(env)
    if not chans:
        print("No alert channel is set. Put one of these in .env: EVA_ALERT_NTFY_URL, "
              "EVA_ALERT_DISCORD_WEBHOOK, or EVA_ALERT_TELEGRAM_TOKEN with EVA_ALERT_TELEGRAM_CHAT "
              "(docs/ALERTS.md).")
        return 1
    for name, problem in chans:
        print(f"{name}: {'ready' if not problem else problem}")
    sc = _load(args)
    if sc is None:
        return 2
    n = alerts.Notifier(_program_dir(args), sc.program, env)
    if args.test:
        for name, r in n.test().items():
            print(f"test {name}: {r}")
        return 0
    pend = n.pending()
    print(f"{len(pend)} confirmed P1/P2 finding(s) not alerted yet" + (": " + ", ".join(pend) if pend else ""))
    if args.send:
        for cid, r in n.notify_pending():
            print(f"alert {cid}: {r.get('channels') or r.get('reason')}")
    return 0


def cmd_update(args) -> int:
    from .updater import Updater
    return Updater(args.root).update(check_only=args.check, images=not args.no_images,
                                     allow_dirty=args.allow_dirty)


def cmd_doctor(args) -> int:
    from . import doctor
    checks = doctor.run_all(args.root, docker=not args.no_docker)
    print("EVA doctor\n")
    print(doctor.render(checks))
    return 1 if any(c.status == doctor.FAIL for c in checks) else 0


def cmd_draft(args) -> int:
    sc = _load(args)
    if sc is None:
        return 2
    from . import reportgen
    done = reportgen.write_many(_program_dir(args), sc, args.candidate or None)
    if not done:
        print("no findings to draft yet: run a hunt first")
        return 0
    bad = 0
    for cid, res in done:
        if res.startswith("error:"):
            bad += 1
            print(f"{cid}: {res[7:]}")
        else:
            print(f"{cid}: {os.path.relpath(res, _program_dir(args))}")
    print("Drafts are for you to read, edit and submit yourself. EVA never submits.")
    return 1 if bad else 0


def _create_accounts(args) -> int:
    from .accountmaker import ensure_accounts
    sc = _load(args)
    if sc is None:
        return 2
    egress, gw = _egress(args, sc)
    try:
        out = ensure_accounts(egress, sc, say=lambda m: print("  " + m, flush=True))
    finally:
        if gw is not None:
            gw.close()
    if out is None:
        print("nothing to do: both sessions exist, or scope.yaml does not let EVA make accounts "
              "(test_accounts.create_allowed and signup_path)")
        return 0
    print(f"made: {', '.join(out['made']) or 'none'} (with {out.get('driver')})")
    for lab, why in (out.get("failed") or {}).items():
        print(f"failed: {lab}: {why}")
    if out.get("stopped"):
        print(f"stopped: {out['stopped']}")
    return 0 if out["ok"] else 1


def cmd_accounts(args) -> int:
    if getattr(args, "create", False):
        return _create_accounts(args)
    import sqlite3
    path = os.path.join(_program_dir(args), "evidence.db")
    if not os.path.exists(path):
        print("no evidence store yet")
        return 0
    db = sqlite3.connect(path)
    try:
        rows = db.execute("SELECT id, datetime(ts, 'unixepoch'), mode, email, purpose, status, session_label "
                          "FROM accounts ORDER BY ts").fetchall()
    except sqlite3.OperationalError:
        rows = []
    db.close()
    if not rows:
        print("EVA has made no test accounts for this program")
    for r in rows:
        print(f"{r[0]}  {r[1]}  {r[2]}  {r[3] or '-'}  {r[5]}  session={r[6] or '-'}  ({r[4]})")
    return 0


def cmd_kb(args) -> int:
    from .kb.sources import SOURCES
    from .kb.store import KB, default_path
    path = default_path(_root(args))
    if args.kb_cmd == "sources" or args.kb_cmd is None:
        for src in SOURCES:
            how = "full text" if src.licensed else "facts only (title, type, link; left out by --licensed-only)"
            print(f"{src.name}  licence={src.licence}  commit={src.commit[:12]}  {how}\n    {src.repo}\n    {src.note}")
        return 0
    if args.kb_cmd == "import":
        from .kb.importer import IntegrityError, LicenceMismatch, PackRefused, build, import_skill_pack
        try:
            if args.skills_zip and args.only == ["user_skills"]:
                rep = import_skill_pack(path, args.skills_zip)
            else:
                rep = build(path, from_dir=args.from_dir, include_unlicensed=not args.licensed_only,
                            only=args.only)
                if args.skills_zip:
                    rep = import_skill_pack(path, args.skills_zip)
        except (LicenceMismatch, PackRefused, IntegrityError) as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        st = rep["stats"]
        print(f"kb: {st['entries']} entries, {st['bytes'] / 1e6:.1f} MB at {path}")
        for name, n in sorted(st["by_source"].items(), key=lambda kv: -kv[1]):
            print(f"  {name}: {n}")
        return 0
    from .kb.store import OldIndex
    try:
        kb = KB(path, readonly=True)
    except FileNotFoundError:
        print("no knowledge base yet; run: eva kb import", file=sys.stderr)
        return 1
    except OldIndex as exc:
        print(str(exc), file=sys.stderr)
        return 1
    try:
        if args.kb_cmd == "stats":
            print(json.dumps({**kb.stats(), "meta": kb.meta()}, indent=2))
        elif args.kb_cmd == "show":
            e = kb.get(args.id)
            if not e:
                print("no such entry", file=sys.stderr)
                return 1
            print(f"# {e['title']}\n{e['source']} ({e['licence']}) {e['url']}\nclasses: {' '.join(e['bug_classes'])}"
                  f"  tech: {' '.join(e['tech'])}\n\n{e['text']}")
        else:
            from .kb.rag import Retriever
            res = Retriever(kb).search(args.text, bug_class=args.bug_class, tech=args.tech, source=args.source,
                                       limit=args.n)
            for e in res["results"]:
                ups = f"  {e['upvotes']} upvotes" if e.get("upvotes") else ""
                print(f"[{e['id']}] {e['title']}\n    {e['kind']}  {e['source']}{ups}  {e['url']}")
    finally:
        kb.close()
    return 0


def cmd_serve(args) -> int:
    from .service import Service, install_signal_handlers, parse_every
    try:
        every, recheck = parse_every(args.every), parse_every(args.recheck)
    except ValueError:
        print("REFUSED: --every and --recheck take 90m, 6h, 1d or seconds", file=sys.stderr)
        return 2
    svc = Service(_root(args), args.program, every_s=every, mode=args.mode, max_runs_per_day=args.max_runs_per_day,
                  recheck_s=recheck, gateway_url=args.gateway, local_lab=args.local_lab, target=args.target)
    if args.engine == "agents":
        import shlex
        from . import agentserve
        extra = shlex.split(args.agent_args or "")
        gw = args.gateway or os.environ.get("EVA_GATEWAY")
        svc._build = lambda: agentserve.build(svc.root, svc.program, gw)
        svc._run = lambda rt, control: agentserve.run(rt, control, svc.log, extra)
    install_signal_handlers(svc)
    try:
        return svc.serve()
    finally:
        svc.close()


def cmd_health(args) -> int:
    from .service import health
    ok, line = health(_program_dir(args), max_age_s=args.max_age)
    print(("ok: " if ok else "NOT OK: ") + line)
    return 0 if ok else 1


def _eva_import(args, pdir, scope, run_dir=None) -> int:
    from .hunt.db import HuntDB
    from .hunt.validator import Validator
    from .agentfindings import import_run, latest_run
    run_dir = run_dir or latest_run(os.path.join(pdir, "agents"))
    if not run_dir:
        print("no agent run with findings yet for this program", file=sys.stderr)
        return 2
    egress = make_validator = store = None
    if args.gateway:
        from .engine.egress import HttpEgress
        egress = HttpEgress(args.gateway)
        make_validator = lambda base: Validator(egress, base)  # noqa: E731
    ev_path = os.path.join(pdir, "evidence.db")
    if os.path.exists(ev_path):
        store = EvidenceStore(ev_path, scope.program, Redactor())
    runner = _proof_runner(pdir) if args.gateway else None
    db = HuntDB(os.path.join(pdir, "hunt.db"))
    try:
        res = import_run(pdir, scope, db, run_dir, make_validator=make_validator, egress=egress,
                         evidence_store=store, proof_runner=runner)
    finally:
        db.close()
        if store:
            store.close()
    for r in res:
        print(f"{r.get('eva_id')}: {r.get('status')}: {r.get('title')}\n    {r.get('reason')}")
    n = sum(1 for r in res if r.get("status") == "validated")
    print(f"{len(res)} agent report(s); {n} validated by EVA and drafted in review/. EVA never submits.")
    _send_alerts(args, pdir, scope, args.gateway)
    return 0


def _proof_runner(pdir: str):
    """The proof-script runner (eva/proof.py), or None with a printed reason when it can't run here."""
    from . import proof
    if os.environ.get("EVA_PROOF_SCRIPTS", "1").lower() in ("0", "off", "false", "no"):
        return None
    try:
        return proof.ProofRunner.from_env(pdir)
    except proof.ProofUnavailable as exc:
        print(f"proof scripts not run: {exc}", file=sys.stderr)
        return None


def cmd_retest(args) -> int:
    from . import proof
    pdir = _program_dir(args)
    runner = _proof_runner(pdir)
    if runner is None:
        print("REFUSED: retests run proof scripts in a container on the tools network; set EVA_TOOLS_NETWORK "
              "and EVA_GATEWAY_PROXY (see docs/PROOFS.md)", file=sys.stderr)
        return 2
    res = proof.retest(pdir, runner, args.ids or None)
    if not res:
        print("no saved proof scripts for this program yet (proofs/<candidate>/proof.py)")
        return 0
    for r in res:
        print(f"{r['candidate_id']}: {r['result']}: {r['reason']}")
    print(f"{len(res)} retested; results in retest/. A proof that no longer works usually means the issue is fixed.")
    return 0


def cmd_eva_import(args) -> int:
    pdir = _program_dir(args)
    return _eva_import(args, pdir, load_scope(os.path.join(pdir, "scope.yaml")), args.run_dir)


def cmd_eva(args) -> int:
    from . import agentrun
    from .app import load_provider_config
    args.root = os.path.abspath(_root(args))
    pdir = _program_dir(args)
    scope = load_scope(os.path.join(pdir, "scope.yaml"))
    if not args.gateway:
        print("refused: agent runs only behind the gateway; set EVA_GATEWAY (deploy/docker-compose.agents.yml"
              " sets it)", file=sys.stderr)
        return 2
    try:
        health = agentrun.gateway_health(args.gateway)
        agentrun.check_gateway(health)
        if health.get("program") not in (None, scope.program):
            raise agentrun.EvaRefused(f"the gateway serves {health.get('program')}, not {scope.program}")
        cfg, _env, _note = load_provider_config(_root(args), args.gateway)
        sessions = []
        try:
            from .engine.egress import HttpEgress
            from .accountmaker import ensure_accounts
            made = ensure_accounts(HttpEgress(args.gateway), scope, say=lambda m: print("  accounts: " + m, flush=True))
            if made is not None:
                print(f"test accounts: made {', '.join(made['made']) or 'none'}"
                      + (f"; stopped: {made['stopped']}" if made.get("stopped") else "")
                      + (f"; failed: {made['failed']}" if made.get("failed") else ""), flush=True)
            sessions = HttpEgress(args.gateway).session_labels()
        except Exception:  # noqa: BLE001 - sessions are optional for the brief
            sessions = []
        plan = agentrun.plan(pdir, scope, gateway_url=args.gateway, gateway_proxy=args.proxy or "",
                             tools_network=args.tools_network or "", providers=cfg, provider_role=args.role,
                             extra_args=[a for a in args.agent_args if a != "--"] + [x for src in getattr(args, "source", []) for x in ("--source", src)] + focus_args(args.focus or (os.environ.get("EVA_FOCUS") if os.environ.get("EVA_FOCUS") in FOCUS else None)),
                             sessions=sessions,
                             interactive=args.interactive)
    except (agentrun.EvaRefused, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    if args.plan_only:
        shown = {k: ("(held by the gateway)" if k == "LLM_API_KEY" else v) for k, v in plan.env.items()}
        print(json.dumps({"argv": plan.argv, "env": shown, "workdir": plan.workdir}, indent=2))
        return 0
    started = time.time()
    code = agentrun.run(plan)
    print(f"The agents finished with code {code}; bringing its findings into EVA", flush=True)
    os.chdir(_root(args))
    from .agentfindings import latest_run
    run_dir = latest_run(plan.workdir)
    if run_dir and os.path.getmtime(run_dir) >= started - 5:
        _eva_import(args, pdir, scope, run_dir)
    return code


def cmd_agent_skills(args) -> int:
    from . import agentskills
    root = _root(args)
    if args.zip:
        try:
            rows = agentskills.import_zip(args.zip, os.path.join(root, "kb"))
        except agentskills.SkillImportError as exc:
            print(f"refused: {exc}")
            return 1
        for r in rows:
            if r.get("merged_into"):
                print(f"  bbp/{r['name']:<32} merged into bbp/{r['merged_into']}")
                continue
            where = "kb-only" if r.get("kb_only") else "bbp"
            print(f"  {where}/{r['name']:<29} {r['chars']:>7} chars" + ("  (cut; full text goes to the sandbox)" if r["cut"] else ""))
        live = [r for r in rows if not r.get("kb_only") and not r.get("merged_into")]
        s = rows[0]["summary"] if rows else {}
        print(f"{len(live)} skill(s) written to kb/agent-skills/bbp; the agents list them as yours.")
        if s:
            print(f"Tuned: {s['originals']} pages read, {s['merged']} merged, {s['kb_only']} kept for the knowledge"
                  f" base only, {s['js_recon_copies']} JS recon copies kept once as bbp/js_recon,"
                  f" {s['lesson_sections']} lesson sections kept once each in bbp/field_lessons."
                  " Every original page is in kb/agent-skills-original.")
        return 0
    for d in agentskills.skill_dirs(root):
        n = sum(len([f for f in fs if f.endswith(".md")]) for _, _, fs in os.walk(d))
        print(f"{d}: {n} page(s)")
    src = "your import in kb/" if agentskills.user_root(root) != agentskills.SHIPPED else "shipped with EVA"
    print(f"Your pages: {src}. Each run adds EVA additions and disclosed reports to them and loads the"
          f" hunter playbook ({os.path.relpath(agentskills.PLAYBOOK, root) if agentskills.PLAYBOOK.startswith(root) else agentskills.PLAYBOOK};"
          " a programs/<p>/playbook.md replaces it for that program).")
    return 0


_COMMANDS.update({"serve": cmd_serve, "skills": cmd_agent_skills, "health": cmd_health, "run": cmd_eva,
                  "import-findings": cmd_eva_import})
_COMMANDS.update({"update": cmd_update, "alerts": cmd_alerts, "doctor": cmd_doctor, "draft": cmd_draft, "approve": cmd_approve, "prepare": cmd_prepare, "go": cmd_go, "accounts": cmd_accounts,
                  "kb": cmd_kb, "matrix": cmd_matrix, "retest": cmd_retest})
