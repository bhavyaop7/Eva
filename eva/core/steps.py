"""Step counter: every step is target, analysis or paperwork, with tokens and cost
per provider. Stored in the program's evidence.db so runs can be compared later.

Phase 1 records what it is given. Phase 2 supplies tokens and prices from the
provider layer; Phase 6 builds the measures on top of this table.
"""

from __future__ import annotations

import sqlite3
import threading
import time

KINDS = ("target", "analysis", "paperwork")

SCHEMA = """
CREATE TABLE IF NOT EXISTS steps (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    role TEXT NOT NULL,
    tool TEXT,
    provider TEXT,
    model TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0
);
"""


CACHE_COLUMNS = ("cache_read_tokens", "cache_write_tokens")


def ensure_cache_columns(db: sqlite3.Connection) -> None:
    """Older program folders have a steps table without the cache columns."""
    have = {r[1] for r in db.execute("PRAGMA table_info(steps)")}
    for col in CACHE_COLUMNS:
        if col not in have:
            db.execute(f"ALTER TABLE steps ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")


class StepCounter:
    def __init__(self, path: str, run_id: str) -> None:
        self.run_id = run_id
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript(SCHEMA)
        ensure_cache_columns(self._db)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def record(
        self,
        kind: str,
        role: str,
        *,
        tool: str | None = None,
        provider: str | None = None,
        model: str | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
    ) -> None:
        if kind not in KINDS:
            raise ValueError(f"step kind must be one of {KINDS}, got {kind!r}")
        if min(input_tokens, output_tokens, cache_read_tokens, cache_write_tokens) < 0 or cost_usd < 0:
            raise ValueError("tokens and cost cannot be negative")
        with self._lock:
            self._db.execute(
                "INSERT INTO steps (ts, run_id, kind, role, tool, provider, model, input_tokens, output_tokens,"
                " cost_usd, cache_read_tokens, cache_write_tokens) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (time.time(), self.run_id, kind, role, tool, provider, model, input_tokens, output_tokens, cost_usd,
                 cache_read_tokens, cache_write_tokens),
            )
            self._db.commit()

    def summary(self) -> dict:
        with self._lock:
            by_kind = {
                k: n
                for k, n in self._db.execute(
                    "SELECT kind, COUNT(*) FROM steps WHERE run_id = ? GROUP BY kind", (self.run_id,)
                )
            }
            by_provider = {
                (p or "none"): {"steps": n, "input_tokens": i, "output_tokens": o, "cost_usd": round(c, 6)}
                for p, n, i, o, c in self._db.execute(
                    "SELECT provider, COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cost_usd)"
                    " FROM steps WHERE run_id = ? GROUP BY provider",
                    (self.run_id,),
                )
            }
        return {
            "run_id": self.run_id,
            "steps": {k: by_kind.get(k, 0) for k in KINDS},
            "total_steps": sum(by_kind.values()),
            "by_provider": by_provider,
        }
