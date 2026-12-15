"""The go step before the first live request.

Since Phase 15 the default is `start: auto` in scope.yaml: the scope file you
wrote is your go, and a hunt starts as soon as you start it (no `eva go`, no
lab eval first). Hosts outside scope.yaml are still refused in code. With
`start: go` the older two-step flow below applies.

`eva prepare <program>` shows the scope, rules, budgets and approval policy
without touching the target. `eva go <program>` (run by you, on your machine)
writes programs/<program>/.gateway/go.json with the SHA-256 of the scope.yaml
you reviewed. The gateway refuses every request to a public address until that
file exists and matches the scope.yaml it loaded. Change scope.yaml and you
must run `eva go` again. The engine container cannot see or write .gateway/.

"""

from __future__ import annotations

import hashlib
import json
import os
import time

GO_FILE = "go.json"


def scope_sha256(scope_path: str) -> str:
    with open(scope_path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class GoGate:
    def __init__(self, private_dir: str, scope_hash: str, auto: bool = False) -> None:
        self.path = os.path.join(private_dir, GO_FILE)
        self.scope_hash = scope_hash
        self.auto = auto
        self._cache: tuple[float, bool] | None = None

    def live_allowed(self) -> tuple[bool, str]:
        if self.auto:
            return True, "scope.yaml is your go (start: auto)"
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            return False, ("no go for this program yet: review `python -m eva prepare <program>`, then run "
                           "`python -m eva go <program>` on your machine")
        if self._cache and self._cache[0] == mtime:
            ok = self._cache[1]
        else:
            try:
                with open(self.path, encoding="utf-8") as fh:
                    ok = json.load(fh).get("scope_sha256") == self.scope_hash
            except (OSError, ValueError):
                ok = False
            self._cache = (mtime, ok)
        if not ok:
            return False, "scope.yaml changed since your go; review it and run `python -m eva go <program>` again"
        return True, "go given"


def write_go(private_dir: str, scope_path: str, note: str = "") -> dict:
    os.makedirs(private_dir, exist_ok=True)
    rec = {"scope_sha256": scope_sha256(scope_path), "at": time.strftime("%Y-%m-%d %H:%M:%S"), "note": note[:200]}
    tmp = os.path.join(private_dir, GO_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
    os.replace(tmp, os.path.join(private_dir, GO_FILE))
    return rec


def eval_passed(root: str) -> tuple[bool, str]:
    """The lab eval's last result in this folder: all seeded bugs found, no false positives."""
    path = os.path.join(root, "programs", "eval-idor-lab", "eval.json")
    if not os.path.exists(path):
        return False, "no lab eval has run here yet: scripts\\eval.ps1 -Kind lab"
    with open(path, encoding="utf-8") as fh:
        r = json.load(fh)
    tp, fp, missed = r.get("true_positives") or [], r.get("false_positives") or [], r.get("missed") or []
    ok = r.get("status") == "done" and bool(tp) and not fp and not missed
    provs = ", ".join(r.get("providers") or []) or "?"
    return ok, (f"last lab eval (hunters {r.get('mode', '?')}, providers {provs}): {len(tp)} true positives, "
                f"{len(fp)} false positives, {len(missed)} missed, status {r.get('status')}")


def eval_used_demo(root: str) -> bool:
    path = os.path.join(root, "programs", "eval-idor-lab", "eval.json")
    try:
        with open(path, encoding="utf-8") as fh:
            return "demo" in (json.load(fh).get("providers") or [])
    except (OSError, ValueError):
        return False
