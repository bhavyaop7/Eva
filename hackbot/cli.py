"""Command line.

    python -m hackbot                                  terminal UI (same as: tui)
    python -m hackbot tui [program] [--target URL] [--gateway URL] [--local-lab]
    python -m hackbot init <program>
    python -m hackbot check-scope <program>
    python -m hackbot session <program> attacker|victim   (hidden input)
    python -m hackbot providers
    python -m hackbot gateway <program> [--host 127.0.0.1] [--port 8080]
    python -m hackbot recon <program> [--target URL] [--gateway URL | --local-lab]
    python -m hackbot hunt <program> [--target URL] [--gateway URL | --local-lab]
    python -m hackbot review <program>        drafts waiting for you (nothing is ever submitted)
    python -m hackbot findings <program>
    python -m hackbot hypotheses <program>
    python -m hackbot measures <program> [--run RUN_ID]
    python -m hackbot memory <program>
    python -m hackbot evidence <program> get <id> | search <text>
    python -m hackbot eval lab [--url URL] | juiceshop --url URL
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .core.redact import Redactor
from .evidence.store import EvidenceStore
from .scope.gateway import Gateway, make_server
from .scope.model import ScopeError, load_scope
from .workspace import init_program


def _root(args) -> str:
    return os.path.abspath(args.root)


def _program_dir(args) -> str:
    return os.path.join(_root(args), "programs", args.program)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hackbot")
    p.add_argument("--root", default=os.environ.get("HACKBOT_ROOT", "."), help="repo root holding programs/")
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

    def runtime_args(sp):
        sp.add_argument("program")
        sp.add_argument("--target", help="base URL; default: first host in scope.yaml")
        sp.add_argument("--gateway", help="gateway URL (sandbox mode); default: $HACKBOT_GATEWAY")
        sp.add_argument("--local-lab", action="store_true", help="run the gateway in this process (labs only)")

    runtime_args(sub.add_parser("recon", help="run deterministic recon through the gateway"))
    runtime_args(sub.add_parser("hunt", help="session check, recon, hunter, validator, triager, gates"))
    for name, hlp in (("review", "list report drafts waiting for you"), ("findings", "list promoted findings"),
                      ("hypotheses", "list the hypothesis registry"), ("memory", "show program memory")):
        sub.add_parser(name, help=hlp).add_argument("program")
    s = sub.add_parser("measures", help="false positives, duplicates, cost per confirmed finding")
    s.add_argument("program")
    s.add_argument("--run")
    s = sub.add_parser("session", help="save a test account's login headers (hidden input, never printed)")
    s.add_argument("program")
    s.add_argument("label", choices=["attacker", "victim"])
    sub.add_parser("providers", help="show providers, roles, whether keys are set, spend today")
    s = sub.add_parser("eval", help="Phase 7 eval against local labs only")
    s.add_argument("kind", choices=["lab", "juiceshop"])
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
    s.add_argument("action", choices=["get", "search"])
    s.add_argument("value")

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
        gw = Gateway(sc, _program_dir(args), providers=cfg, providers_raw=raw, keys=keys)
        print(f"provider tunnel: {'on for ' + ', '.join(sorted(cfg.providers)) if cfg else 'off (no providers.yaml)'};"
              f" keys held: {len(keys)}", flush=True)
        srv = make_server(gw, args.host, args.port)
        print(f"gateway for {sc.program} on {args.host}:{srv.server_address[1]}", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            gw.close()
        return 0

    if args.cmd == "evidence":
        store = EvidenceStore(os.path.join(_program_dir(args), "evidence.db"), args.program, Redactor())
        try:
            if args.action == "get":
                rec = store.get(args.value)
                if rec is None:
                    print("no such evidence", file=sys.stderr)
                    return 1
                print(json.dumps(rec, indent=2))
            else:
                for row in store.search(args.value):
                    print(f"{row['id']}  {row['method']} {row['url']}  {row['status']}  {row['session'] or '-'}")
        finally:
            store.close()
        return 0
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
    print(f"{len(files)} draft(s) in {d}. Read each one and submit it yourself; hackbot never submits.")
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
        lines = provider_lines(_root(args), os.environ.get("HACKBOT_GATEWAY"))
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
            os.path.join(_root(args), "providers.yaml")) else _real_router_factory(args), url=args.url)
    except E.EvalRefused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2))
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
        print(f"no program folder: run  python -m hackbot init {args.program}  first", file=sys.stderr)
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


_COMMANDS = {"session": cmd_session, "recon": cmd_recon, "hunt": cmd_hunt, "review": cmd_review, "findings": cmd_findings,
             "hypotheses": cmd_hypotheses, "measures": cmd_measures, "memory": cmd_memory,
             "providers": cmd_providers, "eval": cmd_eval, "tui": cmd_tui}


if __name__ == "__main__":
    raise SystemExit(main())
