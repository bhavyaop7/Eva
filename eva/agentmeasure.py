"""Factory numbers for an agent-team run (the `eva run` engine), in the same
shape as the classic hunt's measures: steps by kind, the share that touched
the target, model calls, and how much input was the model re-reading context.

The agents write eva_runs/<run>/run.json. EVA turns on its per-call record
(EVA_RUN_RECORD_TIMINGS=1, see agentrun.py), which lists every model request
with its input, cached and output tokens, and every tool call by name. This
module only reads that file; it never estimates.

Kinds, by tool name: target = anything that sends traffic (proxy replays, the
sandbox shell, which also drives the browser); paperwork = notes, todos,
reports, coverage, threat model, finishing; waits = waiting on other agents
or on you (one step each, they should cost nothing); analysis = the rest
(reading captured traffic, skills, search, thinking, agent management)."""

from __future__ import annotations

import calendar
import json
import os
import re
import time
from collections import Counter

TARGET = {"repeat_request", "exec_command", "write_stdin", "send_request", "browser"}
PAPERWORK_PREFIX = ("create_note", "update_note", "delete_note", "get_note", "list_notes", "create_todo",
                    "update_todo", "delete_todo", "mark_todo", "list_todos", "create_vulnerability_report",
                    "update_vulnerability_report", "delete_vulnerability_report", "get_report", "list_reports",
                    "create_dependency_report", "record_coverage", "update_coverage", "list_coverage",
                    "save_threat_model", "amend_threat_model", "get_threat_model", "register_test_object",
                    "agent_finish", "finish_scan")
WAITS = {"wait_for_agents", "wait_for_user"}


def kind_of(tool: str) -> str:
    t = (tool or "").lower()
    if t in TARGET or t.startswith("browser"):
        return "target"
    if t in WAITS:
        return "wait"
    if t.startswith(PAPERWORK_PREFIX):
        return "paperwork"
    return "analysis"


def latest_run(agents_dir: str) -> str | None:
    root = os.path.join(agents_dir, "eva_runs")
    if not os.path.isdir(root):
        return None
    runs = [os.path.join(root, d) for d in os.listdir(root) if os.path.isfile(os.path.join(root, d, "run.json"))]
    return max(runs, key=os.path.getmtime) if runs else None


def _num(v) -> int:
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else 0


KB_CITE = re.compile(r"\bkb[ :#-]?(\d{1,7})\b|eva-gateway\.kb/(?:read|entry)/(\d{1,7})", re.I)


def _ts(v: str) -> float | None:
    try:
        return calendar.timegm(time.strptime(v, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def kb_grounding(run_dir: str) -> dict:
    """How much the knowledge base shaped a run, like Devox's grounding measure: lookups in the
    gateway's kb-log.jsonl during the run, entries read, and kb ids the reports name."""
    from .kb.rag import read_log

    log = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(run_dir))), "kb-log.jsonl")
    files = [os.path.join(dp, f) for dp, _, fs in os.walk(run_dir) for f in fs]
    if files:
        start = min(os.path.getmtime(f) for f in files) - 120
        end = max(os.path.getmtime(f) for f in files) + 120
    else:
        start, end = 0, float("inf")
    entries = [e for e in read_log(log) if (t := _ts(e.get("ts"))) is not None and start <= t <= end]
    by_op = Counter(str(e.get("op")) for e in entries)
    read_ids = {str(e["params"].get("id")) for e in entries
                if e.get("op") in ("read", "entry") and isinstance(e.get("params"), dict)}
    reports, cited, citing = 0, set(), 0
    vpath = os.path.join(run_dir, "vulnerabilities.json")
    if os.path.isfile(vpath):
        try:
            with open(vpath, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            data = []
        items = data if isinstance(data, list) else (data.get("vulnerabilities") or []) if isinstance(data, dict) else []
        for rep in items:
            reports += 1
            ids = {a or b for a, b in KB_CITE.findall(json.dumps(rep))}
            cited |= ids
            citing += bool(ids)
    return {"lookups": len(entries), "by_op": dict(by_op), "repeats": sum(1 for e in entries if e.get("repeat")),
            "entries_read": len(read_ids), "reports": reports, "reports_citing_kb": citing,
            "kb_ids_cited": len(cited), "cited_ids_read_first": len(cited & read_ids)}


def measure(run_dir: str) -> dict:
    path = os.path.join(run_dir, "run.json")
    if not os.path.exists(path):
        return {"error": "no run.json in this run"}
    with open(path, encoding="utf-8") as fh:
        rec = json.load(fh)
    reqs = [r for r in rec.get("llm_requests") or [] if isinstance(r, dict)]
    tools = [t for t in rec.get("tool_calls") or [] if isinstance(t, dict)]
    usage = rec.get("llm_usage") or {}
    if not reqs and not tools:
        return {"error": "run.json has no per-call record (the run predates EVA_RUN_RECORD_TIMINGS)",
                "llm_usage": {k: usage.get(k) for k in ("requests", "input_tokens", "output_tokens", "cost")}}
    by_kind = Counter(kind_of(str(t.get("tool"))) for t in tools)
    calls = [r for r in reqs if r.get("outcome") in (None, "success", "ok")] or reqs
    inp = sum(_num(r.get("input_tokens")) for r in calls)
    cached = sum(_num(r.get("cached_tokens")) for r in calls)
    out = sum(_num(r.get("output_tokens")) for r in calls)
    n = len(calls)
    steps_total = sum(by_kind.values()) + n
    return {
        "steps": {"target": by_kind["target"], "analysis": by_kind["analysis"] + n,
                  "paperwork": by_kind["paperwork"], "wait": by_kind["wait"]},
        "steps_total": steps_total,
        "target_share": round(by_kind["target"] / steps_total, 3) if steps_total else None,
        "model_calls": n,
        "context_tokens_read": inp,
        "cached_tokens": cached,
        "cache_read_share": round(cached / inp, 3) if inp else None,
        "output_tokens": out,
        "reread_share": round(inp / (inp + out), 3) if inp + out else None,
        "avg_context_per_call": round(inp / n) if n else None,
        "max_context_per_call": max((_num(r.get("input_tokens")) for r in calls), default=0) or None,
        "cost_usd": usage.get("cost"),
        "top_tools": [{"tool": k, "kind": kind_of(k), "steps": v}
                      for k, v in Counter(str(t.get("tool")) for t in tools).most_common(8)],
        "kb": kb_grounding(run_dir),
    }
