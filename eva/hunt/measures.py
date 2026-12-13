"""Measures: false-positive rate, duplicates, cost per confirmed finding,
steps and tokens. Read from hunt.db; nothing here is estimated."""

from __future__ import annotations

from ..core.steps import ensure_cache_columns
from .db import HuntDB


def measures(db: HuntDB, run_id: str | None = None) -> dict:
    where, args = ("WHERE run_id = ?", (run_id,)) if run_id else ("", ())
    cands = db.rows(f"SELECT status FROM candidates {where}", args)
    total = len(cands)
    promoted = sum(1 for c in cands if c["status"] == "promoted")
    rejected = sum(1 for c in cands if c["status"] == "rejected")
    needs_human = sum(1 for c in cands if c["status"] == "needs_human")
    dups = db.one(f"SELECT COUNT(*) AS n FROM refused_submissions {where + (' AND' if where else 'WHERE')}"
                  " reason = 'duplicate'", args)["n"]
    refused = db.one(f"SELECT COUNT(*) AS n FROM refused_submissions {where}", args)["n"]
    has = _has_steps(db)
    steps = {r["kind"]: r["n"] for r in db.rows(f"SELECT kind, COUNT(*) AS n FROM steps {where} GROUP BY kind",
                                                 args)} if has else {}
    tok = db.one(f"SELECT COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,"
                 f" COALESCE(SUM(cost_usd),0) AS c FROM steps {where}", args) if has else \
        {"i": 0, "o": 0, "c": 0.0}
    hyps = db.rows(f"SELECT outcome FROM hypotheses {where}", args)
    return {
        "candidates": total, "promoted": promoted, "rejected_by_gates": rejected, "needs_human": needs_human,
        "candidate_false_positive_rate": round(rejected / total, 3) if total else None,
        "duplicates_refused": dups, "submissions_refused": refused,
        "hypotheses": len(hyps), "hypotheses_disproved": sum(1 for h in hyps if h["outcome"] == "disproved"),
        "steps": {k: steps.get(k, 0) for k in ("target", "analysis", "paperwork")},
        "input_tokens": tok["i"], "output_tokens": tok["o"], "cost_usd": round(tok["c"], 6),
        "cost_per_confirmed_usd": round(tok["c"] / promoted, 6) if promoted else None,
        "factory": factory(db, run_id) if has else {},
    }


def factory(db: HuntDB, run_id: str | None = None) -> dict:
    """How the run spent itself: the share of steps that touched the target,
    model calls, and how much of the input was the model re-reading context.
    Cost is steps x context, so these are the numbers to push down."""
    with db._lock:  # noqa: SLF001 - same connection, one-off migration
        ensure_cache_columns(db._db)  # noqa: SLF001
        db._db.commit()  # noqa: SLF001
    where, args = ("WHERE run_id = ?", (run_id,)) if run_id else ("", ())
    by_kind = {r["kind"]: r["n"] for r in db.rows(f"SELECT kind, COUNT(*) AS n FROM steps {where} GROUP BY kind",
                                                   args)}
    total = sum(by_kind.values())
    and_model = (where + " AND" if where else "WHERE") + " provider IS NOT NULL"
    calls = db.one(f"SELECT COUNT(*) AS n, COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,"
                   f" COALESCE(SUM(cache_read_tokens),0) AS cr, COALESCE(SUM(cache_write_tokens),0) AS cw,"
                   f" COALESCE(MAX(input_tokens + cache_read_tokens + cache_write_tokens),0) AS mx"
                   f" FROM steps {and_model}", args)
    n = calls["n"]
    context = calls["i"] + calls["cr"] + calls["cw"]
    tools = db.rows(f"SELECT tool, kind, COUNT(*) AS n FROM steps {(where + ' AND' if where else 'WHERE')}"
                    f" tool IS NOT NULL GROUP BY tool, kind ORDER BY n DESC LIMIT 8", args)
    return {
        "steps_total": total,
        "target_share": round(by_kind.get("target", 0) / total, 3) if total else None,
        "model_calls": n,
        "context_tokens_read": context,
        "output_tokens": calls["o"],
        "reread_share": round(context / (context + calls["o"]), 3) if context + calls["o"] else None,
        "avg_context_per_call": round(context / n) if n else None,
        "max_context_per_call": calls["mx"] or None,
        "cache_read_share": round(calls["cr"] / context, 3) if context else None,
        "top_tools": [{"tool": t["tool"], "kind": t["kind"], "steps": t["n"]} for t in tools],
    }


def _has_steps(db: HuntDB) -> bool:
    return bool(db.one("SELECT name FROM sqlite_master WHERE type='table' AND name='steps'"))
