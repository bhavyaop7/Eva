"""Command line for Phase 1.

    python -m hackbot init <program>
    python -m hackbot check-scope <program>
    python -m hackbot gateway <program> [--host 127.0.0.1] [--port 8080]
    python -m hackbot evidence <program> get <id>
    python -m hackbot evidence <program> search <text>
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
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create a program folder with a scope.yaml template")
    s.add_argument("program")

    s = sub.add_parser("check-scope", help="load and validate a program's scope.yaml")
    s.add_argument("program")

    s = sub.add_parser("gateway", help="run the egress gateway for a program")
    s.add_argument("program")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)

    s = sub.add_parser("evidence", help="read the evidence store")
    s.add_argument("program")
    s.add_argument("action", choices=["get", "search"])
    s.add_argument("value")

    args = p.parse_args(argv)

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
        gw = Gateway(sc, _program_dir(args))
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


if __name__ == "__main__":
    raise SystemExit(main())
