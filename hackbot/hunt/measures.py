"""Measures: false-positive rate, duplicates, cost per confirmed finding,
steps and tokens. Read from hunt.db; nothing here is estimated."""

from __future__ import annotations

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
    steps = {r["kind"]: r["n"] for r in db.rows(f"SELECT kind, COUNT(*) AS n FROM steps {where} GROUP BY kind",
                                                 args)} if _has_steps(db) else {}
    tok = db.one(f"SELECT COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,"
                 f" COALESCE(SUM(cost_usd),0) AS c FROM steps {where}", args) if _has_steps(db) else \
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
    }


def _has_steps(db: HuntDB) -> bool:
    return bool(db.one("SELECT name FROM sqlite_master WHERE type='table' AND name='steps'"))
