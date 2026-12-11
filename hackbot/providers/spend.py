"""Per-provider daily spend ledger and cap, enforced before every model call.

The check is conservative: before a call it adds the most the call could cost
(estimated input plus max_tokens of output) to what was already spent today,
and refuses if that would pass the cap.
"""

from __future__ import annotations

import datetime as _dt
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS spend (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    day TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    role TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS provider_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    provider TEXT NOT NULL,
    role TEXT NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


class SpendCapReached(Exception):
    pass


def utc_day(ts: float | None = None) -> str:
    return _dt.datetime.fromtimestamp(ts if ts is not None else time.time(), _dt.timezone.utc).strftime("%Y-%m-%d")


class SpendLedger:
    def __init__(self, path: str, clock=time.time) -> None:
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript(SCHEMA)
        self._lock = threading.Lock()
        self.clock = clock

    def spent_today(self, provider: str) -> float:
        with self._lock:
            row = self._db.execute("SELECT COALESCE(SUM(cost_usd), 0) FROM spend WHERE provider = ? AND day = ?",
                                   (provider, utc_day(self.clock()))).fetchone()
        return float(row[0])

    def check(self, provider: str, cap: float, worst_case: float) -> None:
        spent = self.spent_today(provider)
        if spent + worst_case > cap:
            raise SpendCapReached(
                f"{provider}: daily cap ${cap:.2f} would be passed (spent ${spent:.4f}, "
                f"this call could cost up to ${worst_case:.4f})")

    def record(self, provider: str, model: str, role: str, input_tokens: int, output_tokens: int,
               cost: float) -> None:
        now = self.clock()
        with self._lock:
            self._db.execute(
                "INSERT INTO spend (ts, day, provider, model, role, input_tokens, output_tokens, cost_usd)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (now, utc_day(now), provider, model, role, input_tokens, output_tokens, cost))
            self._db.commit()

    def event(self, provider: str, role: str, kind: str, detail: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO provider_events (ts, provider, role, kind, detail) VALUES (?, ?, ?, ?, ?)",
                             (self.clock(), provider, role, kind, detail))
            self._db.commit()

    def events(self, kind: str | None = None) -> list[dict]:
        with self._lock:
            cur = self._db.execute("SELECT * FROM provider_events" + (" WHERE kind = ?" if kind else "")
                                   + " ORDER BY seq", (kind,) if kind else ())
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def today(self) -> dict[str, float]:
        with self._lock:
            rows = self._db.execute("SELECT provider, SUM(cost_usd) FROM spend WHERE day = ? GROUP BY provider",
                                    (utc_day(self.clock()),)).fetchall()
        return {p: round(c, 6) for p, c in rows}

    def close(self) -> None:
        with self._lock:
            self._db.close()
