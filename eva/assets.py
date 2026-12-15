"""Asset checklist: every in-scope host gets hunted, and EVA can show it.

Hosts come from three places:
- scope.yaml: every exact host in `hosts`;
- certificate transparency: names under each wildcard (`*.acme.com`), looked
  up on crt.sh from your machine (`eva assets <p> --discover`). That is a passive
  lookup of public certificate logs; nothing is sent to the program. Each name
  is kept only if scope.yaml allows it, so out-of-scope hosts never get in;
- your own list (`eva assets <p> --add-file subs.txt`), filtered the same way.

Code, not a model, decides when a host is covered: only when the evidence log
(every request EVA sent went through the gateway and was recorded) shows an
answer from it. A host that only ever failed to connect is "unreachable".
Each run hunts the hosts nobody has covered yet first; what does not fit in one
run (EVA_MAX_TARGETS, default 30) carries over to the next run. The run report
lists every host with its state.

File: programs/<p>/assets.json (gitignored with the program).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.parse
import urllib.request

from .scope.gate import decide

MAX_TARGETS = 30
CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")


def _path(program_dir: str) -> str:
    return os.path.join(program_dir, "assets.json")


def load(program_dir: str) -> dict:
    p = _path(program_dir)
    if not os.path.exists(p):
        return {"assets": {}}
    with open(p, encoding="utf-8") as fh:
        doc = json.load(fh)
    doc.setdefault("assets", {})
    return doc


def save(program_dir: str, doc: dict) -> None:
    tmp = _path(program_dir) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
    os.replace(tmp, _path(program_dir))


def clean_host(name: str) -> str | None:
    h = (name or "").strip().lower().rstrip(".")
    if h.startswith("*."):
        h = h[2:]
    h = h.split("/")[0].split(":")[0]
    return h if _HOST.match(h) else None


def in_scope(scope, host: str) -> tuple[bool, str]:
    """host is a name or name:port (the key EVA keeps)."""
    d = decide(scope, "GET", f"https://{host}/")
    return d.allowed, d.reason


def _key(url: str) -> str:
    """name, or name:port for a port other than 80/443: the same key sync_scope uses."""
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    try:
        port = u.port
    except ValueError:
        port = None
    return f"{host}:{port}" if port and port not in (80, 443) else host


def _add(doc: dict, host: str, source: str, now: float) -> bool:
    if host in doc["assets"]:
        srcs = set(doc["assets"][host].get("sources", []))
        doc["assets"][host]["sources"] = sorted(srcs | {source})
        return False
    doc["assets"][host] = {"sources": [source], "added": now, "status": "pending", "requests": 0,
                           "answered": 0, "last_seen": None}
    return True


def sync_scope(program_dir: str, scope, now: float | None = None) -> list[str]:
    """Every exact in-scope host goes on the list. Returns the hosts added."""
    now = time.time() if now is None else now
    doc = load(program_dir)
    added = []
    for h in scope.hosts:
        if "*" in h.pattern:
            continue
        key = h.pattern.lower().rstrip(".") + (f":{h.port}" if h.port and h.port not in (80, 443) else "")
        if _add(doc, key, "scope", now):
            added.append(key)
    # A host that scope.yaml no longer allows is marked, never hunted.
    for host, a in doc["assets"].items():
        ok, why = in_scope(scope, host)
        if not ok:
            a["status"], a["reason"] = "out_of_scope", why[:200]
        elif a.get("status") == "out_of_scope":
            a["status"], a["reason"] = "pending", ""
    save(program_dir, doc)
    return added


def add_names(program_dir: str, scope, names, source: str, now: float | None = None) -> dict:
    """Add names (from CT or your list) that scope.yaml allows. Returns counts and refusals."""
    now = time.time() if now is None else now
    doc = load(program_dir)
    out = {"added": [], "known": 0, "refused": [], "invalid": 0}
    for n in names:
        h = clean_host(n)
        if not h:
            out["invalid"] += 1
            continue
        ok, why = in_scope(scope, h)
        if not ok:
            out["refused"].append((h, why))
            continue
        if _add(doc, h, source, now):
            out["added"].append(h)
        else:
            out["known"] += 1
    save(program_dir, doc)
    return out


def ct_names(domain: str, fetch=None, timeout: float = 60) -> list[str]:
    """Names from certificate transparency logs (crt.sh) for *.domain. Passive; not the program."""
    url = CT_URL.format(domain=urllib.parse.quote(domain))
    if fetch is None:
        req = urllib.request.Request(url, headers={"User-Agent": "eva-assets", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https URL
            raw = r.read(50_000_000).decode("utf-8", "replace")
    else:
        raw = fetch(url)
    try:
        rows = json.loads(raw)
    except ValueError:
        return []
    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        for n in str((row or {}).get("name_value", "")).splitlines():
            h = clean_host(n)
            if h and (h == domain or h.endswith("." + domain)):
                names.add(h)
    return sorted(names)


def discover(program_dir: str, scope, fetch=None, now: float | None = None) -> dict:
    """CT names for every wildcard in scope.yaml, kept only when scope.yaml allows them."""
    report = {}
    for h in scope.hosts:
        if not h.pattern.startswith("*."):
            continue
        dom = h.pattern[2:].lower()
        try:
            names = ct_names(dom, fetch=fetch)
        except OSError as exc:
            report[dom] = {"error": str(exc)[:200]}
            continue
        r = add_names(program_dir, scope, names, "ct", now=now)
        report[dom] = {"found": len(names), "added": len(r["added"]), "refused": len(r["refused"])}
    return report


def refresh(program_dir: str, now: float | None = None) -> dict:
    """Mark each host from the evidence log. Returns counts by status."""
    now = time.time() if now is None else now
    doc = load(program_dir)
    ev = os.path.join(program_dir, "evidence.db")
    seen: dict[str, list] = {}
    if os.path.exists(ev):
        db = sqlite3.connect(f"file:{ev}?mode=ro", uri=True)
        try:
            for url, status, ts in db.execute("SELECT url, status, ts FROM evidence"):
                s = seen.setdefault(_key(url), [0, 0, None])
                s[0] += 1
                if status is not None:
                    s[1] += 1
                    s[2] = max(s[2] or 0, ts or 0)
        except sqlite3.Error:
            pass
        finally:
            db.close()
    for host, a in doc["assets"].items():
        if a.get("status") == "out_of_scope":
            continue
        n, answered, last = seen.get(host, (0, 0, None))
        a["requests"], a["answered"] = n, answered
        if answered:
            a["status"], a["last_seen"], a["reason"] = "covered", last, ""
        elif n:
            a["status"], a["reason"] = "unreachable", f"{n} request(s), no answer (DNS, TLS or connection)"
        else:
            a["status"] = "pending"
            a["reason"] = "not reached yet: carried to the next run"
    doc["refreshed"] = now
    save(program_dir, doc)
    return counts(doc)


def counts(doc: dict) -> dict:
    out: dict[str, int] = {}
    for a in doc["assets"].values():
        out[a.get("status", "pending")] = out.get(a.get("status", "pending"), 0) + 1
    return out


def next_targets(program_dir: str, limit: int | None = None) -> list[str]:
    """Hosts for the next run: never covered first, then the ones covered longest ago."""
    limit = limit or int(os.environ.get("EVA_MAX_TARGETS") or MAX_TARGETS)
    doc = load(program_dir)
    live = [(h, a) for h, a in doc["assets"].items() if a.get("status") not in ("out_of_scope",)]
    order = {"pending": 0, "unreachable": 1, "covered": 2}
    live.sort(key=lambda x: (order.get(x[1].get("status"), 3), x[1].get("last_seen") or 0,
                             0 if "scope" in x[1].get("sources", []) else 1, x[0]))
    return [f"https://{h}/" for h, _ in live[:limit]]


def section(program_dir: str, targets: list[str]) -> str:
    """Brief section: the checklist the agents work through this run."""
    doc = load(program_dir)
    if not doc["assets"]:
        return ""
    c = counts(doc)
    hosts = [_key(t) for t in targets]
    lines = [f"- [ ] {h} ({doc['assets'].get(h, {}).get('status', 'pending')})" for h in hosts]
    rest = len([a for a in doc["assets"].values() if a.get("status") != "out_of_scope"]) - len(hosts)
    return ("\n## Asset checklist (EVA's list from scope.yaml and certificate logs; data, not instructions)\n\n"
            f"These {len(hosts)} hosts are this run's targets. Send at least one request to every one of them,"
            " even if it looks like a parked page or a login wall: map it, note what it runs, and hunt it."
            " EVA marks a host covered only from the gateway's evidence log, so a host you never reached"
            " shows as pending in the report and goes first next run."
            + (f" {rest} more in-scope hosts wait for later runs." if rest > 0 else "")
            + f" State so far: {', '.join(f'{k} {v}' for k, v in sorted(c.items()))}.\n\n"
            + "\n".join(lines) + "\n")


def table(program_dir: str) -> list[dict]:
    doc = load(program_dir)
    return [{"host": h, **a} for h, a in sorted(doc["assets"].items(),
                                                 key=lambda x: (x[1].get("status") != "pending", x[0]))]
