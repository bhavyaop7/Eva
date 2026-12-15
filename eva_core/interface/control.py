# Eva change: new file. Live control of a running agent scan from outside the
# process (eva say / pause / resume / stop / live, and the dashboard's Live panel).
"""Live control for a running scan.

EVA's command line and dashboard run in other processes, so they talk to a
running scan through two files in the run's control folder (EVA_CONTROL_DIR,
which EVA sets to programs/<p>/agents/control):

  control.jsonl      commands, one JSON object per line, appended by EVA:
                     {"id": "...", "op": "say"|"pause"|"resume"|"stop",
                      "agent": "<agent id or name, optional>", "text": "..."}
  control-log.jsonl  one result line per command: {"id", "ok", "detail", "ts"}
  live.json          what the scan is doing now: each agent's name, parent and
                     status, and whether the operator paused it

Only commands appended after the scan started are read, so an old file never
replays. A "say" goes to the named agent, or to the root agent, as a message
from the user, exactly like typing in the terminal UI. The scope gate, the
gateway and every approval still apply to whatever the agents do next.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
from typing import Any


logger = logging.getLogger(__name__)

OPS = ("say", "pause", "resume", "stop")
MAX_TEXT = 4000
POLL_SECONDS = 1.0


def control_dir() -> str | None:
    d = os.environ.get("EVA_CONTROL_DIR") or ""
    return d or None


def _write_json(path: str, doc: dict[str, Any]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def _append(path: str, doc: dict[str, Any]) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, sort_keys=True) + "\n")


def _root(parent_of: dict[str, str | None]) -> str | None:
    return next((aid for aid, parent in parent_of.items() if parent is None), None)


def _resolve(agent: str, parent_of: dict[str, str | None], names: dict[str, str]) -> str | None:
    if not agent:
        return _root(parent_of)
    if agent in parent_of:
        return agent
    wanted = agent.strip().lower()
    hits = [aid for aid, name in names.items() if str(name).strip().lower() == wanted]
    return hits[0] if len(hits) == 1 else None


async def apply(coordinator: Any, cmd: dict[str, Any]) -> tuple[bool, str]:
    """Run one command against the coordinator; returns (ok, detail)."""
    op = str(cmd.get("op") or "")
    if op not in OPS:
        return False, f"unknown op {op!r}"
    parent_of, statuses, names, _errors = await coordinator.graph_snapshot()
    if op == "pause":
        await coordinator.pause_budget()
        return True, "paused: every agent stops before its next model call"
    if op == "resume":
        woken = await coordinator.resume_budget()
        return True, f"resumed; {len(woken)} agent(s) woken"
    target = _resolve(str(cmd.get("agent") or ""), parent_of, names)
    if target is None:
        return False, "no such agent (use an id or an exact name from eva live)" if cmd.get("agent") else (
            "the scan has no agents yet")
    label = f"{names.get(target, target)} ({target})"
    if op == "stop":
        stopped = await coordinator.cancel_descendants_graceful(target)
        return True, f"stopping {label} and {max(0, len(stopped) - 1)} agent(s) under it"
    text = str(cmd.get("text") or "").strip()[:MAX_TEXT]
    if not text:
        return False, "empty message"
    delivered = await coordinator.send(target, {"from": "user", "content": text, "type": "instruction"})
    if not delivered:
        return False, f"{label} is {statuses.get(target, 'gone')} and cannot take messages"
    return True, f"delivered to {label}"


async def write_live(coordinator: Any, folder: str) -> None:
    parent_of, statuses, names, errors = await coordinator.graph_snapshot()
    agents = [
        {"id": aid, "name": names.get(aid, aid), "parent": parent_of.get(aid),
         "status": statuses.get(aid), "error": (errors.get(aid) or "")[:300]}
        for aid in parent_of
    ]
    _write_json(os.path.join(folder, "live.json"), {
        "updated": time.time(),
        "pid": os.getpid(),
        "paused": bool(getattr(coordinator, "operator_paused", False)),
        "pause_reason": getattr(coordinator, "pause_reason", None),
        "root": _root(parent_of),
        "agents": agents,
    })


async def watch(coordinator: Any, folder: str, *, poll: float = POLL_SECONDS) -> None:
    """Tail control.jsonl until cancelled; write live.json each round."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "control.jsonl")
    log = os.path.join(folder, "control-log.jsonl")
    offset = os.path.getsize(path) if os.path.exists(path) else 0
    buf = b""
    try:
        while True:
            if os.path.exists(path):
                size = os.path.getsize(path)
                if size < offset:  # truncated or replaced
                    offset, buf = 0, b""
                if size > offset:
                    with open(path, "rb") as fh:
                        fh.seek(offset)
                        chunk = fh.read(size - offset)
                    offset = size
                    buf += chunk
                    *lines, buf = buf.split(b"\n")
                    for raw in lines:
                        if not raw.strip():
                            continue
                        try:
                            cmd = json.loads(raw.decode("utf-8", "replace"))
                            if not isinstance(cmd, dict):
                                raise ValueError("not an object")
                        except ValueError as exc:
                            _append(log, {"id": None, "ok": False, "detail": f"bad line: {exc}", "ts": time.time()})
                            continue
                        try:
                            ok, detail = await apply(coordinator, cmd)
                        except Exception as exc:  # noqa: BLE001 - one bad command never stops the scan
                            logger.exception("control command failed")
                            ok, detail = False, f"error: {exc}"[:300]
                        _append(log, {"id": cmd.get("id"), "op": cmd.get("op"), "ok": ok, "detail": detail,
                                      "ts": time.time()})
            with contextlib.suppress(Exception):
                await write_live(coordinator, folder)
            await asyncio.sleep(poll)
    finally:
        with contextlib.suppress(Exception):
            await write_live(coordinator, folder)
            live = os.path.join(folder, "live.json")
            with open(live, encoding="utf-8") as fh:
                doc = json.load(fh)
            doc["ended"] = time.time()
            _write_json(live, doc)
