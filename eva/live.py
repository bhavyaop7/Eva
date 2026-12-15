"""Talk to a running agent scan: eva say / pause / resume / stop / live.

The scan reads programs/<p>/agents/control/control.jsonl and answers in
control-log.jsonl; it keeps live.json up to date (eva_core/interface/control.py).
This side only appends commands and reads answers, so it works from another
terminal, from the dashboard, or over SSH on the VPS.
"""

from __future__ import annotations

import json
import os
import secrets
import time

OPS = ("say", "pause", "resume", "stop")
STALE_SECONDS = 15
MAX_TEXT = 4000


class NotRunning(RuntimeError):
    pass


def folder(program_dir: str) -> str:
    return os.path.join(program_dir, "agents", "control")


def live(program_dir: str, now: float | None = None) -> dict:
    """live.json with running=True/False added; {} when no scan ever wrote one."""
    p = os.path.join(folder(program_dir), "live.json")
    if not os.path.exists(p):
        return {}
    doc = None
    for attempt in range(3):  # a writer replacing the file (Windows) can make one read fail
        try:
            with open(p, encoding="utf-8") as fh:
                doc = json.load(fh)
            break
        except (OSError, ValueError):
            time.sleep(0.05)
    if not isinstance(doc, dict):
        return {}
    now = time.time() if now is None else now
    doc["running"] = not doc.get("ended") and now - float(doc.get("updated") or 0) <= STALE_SECONDS
    return doc


def results(program_dir: str, limit: int = 20) -> list[dict]:
    p = os.path.join(folder(program_dir), "control-log.jsonl")
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as fh:
        lines = fh.readlines()[-limit:]
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def send(program_dir: str, op: str, *, text: str = "", agent: str = "", wait: float = 10.0,
         require_running: bool = True) -> dict:
    """Append one command; wait up to `wait` seconds for the scan's answer."""
    if op not in OPS:
        raise ValueError(f"op must be one of {OPS}")
    if op == "say" and not text.strip():
        raise ValueError("say needs a message")
    if require_running and not live(program_dir).get("running"):
        raise NotRunning("no scan is running for this program (start one with eva hunt)")
    os.makedirs(folder(program_dir), exist_ok=True)
    cid = f"c{int(time.time())}-{secrets.token_hex(3)}"
    cmd = {"id": cid, "op": op, "ts": time.time()}
    if text:
        cmd["text"] = text.strip()[:MAX_TEXT]
    if agent:
        cmd["agent"] = agent.strip()[:120]
    with open(os.path.join(folder(program_dir), "control.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(cmd) + "\n")
    end = time.time() + wait
    while True:
        for r in reversed(results(program_dir, 200)):
            if r.get("id") == cid:
                return {"id": cid, "answered": True, **r}
        if time.time() >= end:
            return {"id": cid, "answered": False, "ok": None,
                    "detail": "sent; the scan has not answered yet (it reads commands about once a second)"}
        time.sleep(0.3)


def describe(doc: dict) -> str:
    if not doc:
        return "no scan has run with live control yet"
    state = "running" if doc.get("running") else "not running"
    if doc.get("running") and doc.get("paused"):
        state = "paused"
    lines = [f"scan {state}; updated {time.strftime('%H:%M:%S', time.localtime(doc.get('updated') or 0))}"]
    kids: dict = {}
    for a in doc.get("agents", []):
        kids.setdefault(a.get("parent"), []).append(a)

    def walk(parent, depth):
        for a in kids.get(parent, []):
            err = f"  error: {a['error']}" if a.get("error") else ""
            lines.append(f"{'  ' * depth}- {a.get('name')} [{a.get('status')}] id {a.get('id')}{err}")
            walk(a.get("id"), depth + 1)

    walk(None, 0)
    return "\n".join(lines)


class ClassicWatcher:
    """The same control files for the classic engine (eva serve --engine classic).

    pause / resume / stop map onto the hunt's HuntControl; a message can't be
    delivered mid-run because the classic hunters read your notes when they start.
    """

    def __init__(self, program_dir: str, control, poll: float = 1.0) -> None:
        import threading
        self.dir = folder(program_dir)
        self.control = control
        self.poll = poll
        os.makedirs(self.dir, exist_ok=True)
        p = os.path.join(self.dir, "control.jsonl")
        self.offset = os.path.getsize(p) if os.path.exists(p) else 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, name="eva-live", daemon=True)

    def start(self) -> "ClassicWatcher":
        self._live()
        self._t.start()
        return self

    def close(self) -> None:
        self._stop.set()
        self._t.join(timeout=5)
        self._live(ended=True)

    def _live(self, ended: bool = False) -> None:
        doc = {"updated": time.time(), "pid": os.getpid(), "paused": bool(self.control.paused), "engine": "classic",
               "root": "hunt", "agents": [{"id": "hunt", "name": "EVA hunt (classic engine)", "parent": None,
                                          "status": "stopping" if self.control.stop_requested else
                                          ("paused" if self.control.paused else "running"), "error": ""}]}
        if ended:
            doc["ended"] = time.time()
        tmp = os.path.join(self.dir, "live.json.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        os.replace(tmp, os.path.join(self.dir, "live.json"))

    def handle(self, cmd: dict) -> tuple[bool, str]:
        op = cmd.get("op")
        if op == "pause":
            self.control.pause()
            return True, "paused: the hunt stops before its next model call or target request"
        if op == "resume":
            self.control.resume()
            return True, "resumed"
        if op == "stop":
            self.control.stop()
            return True, "stopping at the next checkpoint"
        if op == "say":
            return False, ("the classic engine reads your notes when a hunt starts (eva hunt --instruction);"
                           " messages mid-run need the agents engine")
        return False, f"unknown op {op!r}"

    def _loop(self) -> None:
        p = os.path.join(self.dir, "control.jsonl")
        log = os.path.join(self.dir, "control-log.jsonl")
        while not self._stop.is_set():
            try:
                if os.path.exists(p) and os.path.getsize(p) > self.offset:
                    with open(p, "rb") as fh:
                        fh.seek(self.offset)
                        data = fh.read()
                    cut = data.rfind(b"\n") + 1
                    self.offset += cut
                    for raw in data[:cut].splitlines():
                        if not raw.strip():
                            continue
                        try:
                            cmd = json.loads(raw)
                            ok, detail = self.handle(cmd if isinstance(cmd, dict) else {})
                            cid = cmd.get("id") if isinstance(cmd, dict) else None
                        except ValueError as exc:
                            ok, detail, cid, cmd = False, f"bad line: {exc}", None, {}
                        with open(log, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps({"id": cid, "op": cmd.get("op"), "ok": ok, "detail": detail,
                                                 "ts": time.time()}) + "\n")
                self._live()
            except OSError:
                pass
            self._stop.wait(self.poll)
