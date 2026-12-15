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

    s = sub.add_parser("go", help="give your go for a live program (after the lab eval passed)")
    s.add_argument("program")

    s = sub.add_parser("accounts", help="list the test accounts EVA made for a program")
    s.add_argument("program")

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
        sp.add_argument("--local-lab", action="store_true", help="run the gateway in this process (labs only)")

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
    s = sub.add_parser("measures", help="false positives, cost per finding, steps by kind, tokens re-read")
    s.add_argument("program")
    s.add_argument("--run")
    s.add_argument("--agents", action="store_true", help="the newest agent-team run (or --run eva_runs/<run>)")
    s = sub.add_parser("session", help="save a test account's login headers (hidden input, never printed)")
    s.add_argument("program")
    s.add_argument("label", choices=["attacker", "victim"])
    sub.add_parser("providers", help="show providers, roles, whether keys are set, spend today")
    s = sub.add_parser("scan", help="one command: session check, recon, hunters, validator, triager, gates, report")
    s.add_argument("program", nargs="?")
    s.add_argument("--target", help="base URL; with no program, the one program whose scope allows it")
    s.add_argument("--gateway", help="gateway URL (sandbox mode); default: $EVA_GATEWAY")
    s.add_argument("--local-lab", action="store_true", help="run the gateway in this process (labs only)")
    s.add_argument("--lab", action="store_true", help="start the seeded lab on this machine and scan it")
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
    s.add_argument("--local-lab", action="store_true", help="run the gateway in this process (labs only)")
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
    s = sub.add_parser("eval", help="Phase 7 eval against local labs only")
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
    s.add_argument("--local-lab", action="store_true")

    s = sub.add_parser("evidence", help="read the evidence store")
    s.add_argument("program")
    s.add_argument("action", choices=["get", "search", "diff", "har"])
    s.add_argument("value", nargs="*")
    s.add_argument("--run", help="har: only this run's time window (default: everything)")
    s.add_argument("--out", help="har: write to this file (default: stdout)")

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
        gw = Gateway(sc, _program_dir(args), providers=cfg, providers_raw=raw, keys=keys, env=mail_env)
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
        print(f"{c['id']}  {c['status']:<12} {c['bug_class']:<5} {c['endpoint']:<40} validator: {v}")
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
    try:
        lines = provider_lines(_root(args), os.environ.get("EVA_GATEWAY"))
    except Exception as exc:  # noqa: BLE001 - shown to you as is
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines))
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
             "report": cmd_report, "view": cmd_view, "dashboard": cmd_dashboard}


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
    from .scope.golive import GoGate, eval_passed, scope_sha256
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
    ok, why = eval_passed(_root(args))
    print(f"Lab eval: {'passed' if ok else 'NOT passed'}: {why}")
    live, why = GoGate(os.path.join(pdir, ".gateway"), scope_sha256(os.path.join(pdir, "scope.yaml"))).live_allowed()
    print(f"Go: {'given for this scope.yaml' if live else 'not given'}" + ("" if live else f" ({why})"))
    print("Nothing was sent. When this looks right: python -m eva go " + sc.program)
    return 0


def cmd_go(args) -> int:
    from .scope.golive import eval_passed, eval_used_demo, write_go
    sc = _load(args)
    if sc is None:
        return 2
    ok, why = eval_passed(_root(args))
    if not ok:
        print(f"REFUSED: the lab eval has not passed here ({why}). Run it first: scripts\\eval.ps1 -Kind lab",
              file=sys.stderr)
        return 2
    print(why)
    if eval_used_demo(_root(args)):
        print("Note: that eval ran with the scripted demo provider. It proves the harness, not your model.")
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


def cmd_accounts(args) -> int:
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
    db = HuntDB(os.path.join(pdir, "hunt.db"))
    try:
        res = import_run(pdir, scope, db, run_dir, make_validator=make_validator, egress=egress,
                         evidence_store=store)
    finally:
        db.close()
        if store:
            store.close()
    for r in res:
        print(f"{r.get('eva_id')}: {r.get('status')}: {r.get('title')}\n    {r.get('reason')}")
    n = sum(1 for r in res if r.get("status") == "validated")
    print(f"{len(res)} agent report(s); {n} validated by EVA and drafted in review/. EVA never submits.")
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
            sessions = HttpEgress(args.gateway).session_labels()
        except Exception:  # noqa: BLE001 - sessions are optional for the brief
            sessions = []
        plan = agentrun.plan(pdir, scope, gateway_url=args.gateway, gateway_proxy=args.proxy or "",
                             tools_network=args.tools_network or "", providers=cfg, provider_role=args.role,
                             extra_args=[a for a in args.agent_args if a != "--"], sessions=sessions,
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
            print(f"  bbp/{r['name']:<32} {r['chars']:>7} chars" + ("  (cut; full text goes to the sandbox)" if r["cut"] else ""))
        print(f"{len(rows)} skill(s) written to kb/agent-skills/bbp; the agents list them as yours.")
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
_COMMANDS.update({"approve": cmd_approve, "prepare": cmd_prepare, "go": cmd_go, "accounts": cmd_accounts,
                  "kb": cmd_kb})
