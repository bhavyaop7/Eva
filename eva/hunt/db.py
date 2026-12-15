"""Hunt state: runs, hypotheses, candidates, validations, memory and
refused submissions. One sqlite file per program (hunt.db, gitignored).
Everything here is written by code; the model only reaches it through tools
that check their input."""

from __future__ import annotations

import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, started REAL, ended REAL, status TEXT, reason TEXT,
    hunter_provider TEXT, summary TEXT
);
CREATE TABLE IF NOT EXISTS hypotheses (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, run_id TEXT, created REAL,
    endpoint TEXT, bug_class TEXT, hypothesis TEXT, expected_signal TEXT, disproof TEXT,
    status TEXT DEFAULT 'open', outcome TEXT, note TEXT, calls INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS candidates (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, run_id TEXT, created REAL,
    hypothesis_id TEXT, endpoint TEXT, bug_class TEXT, title TEXT, evidence_ids TEXT,
    poc TEXT, severity TEXT, severity_reason TEXT, status TEXT DEFAULT 'unproven',
    validation TEXT, triage TEXT
);
CREATE TABLE IF NOT EXISTS refused_submissions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, ts REAL, reason TEXT, duplicate_of TEXT
);
CREATE TABLE IF NOT EXISTS agents (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, run_id TEXT, parent TEXT, name TEXT, kind TEXT,
    status TEXT DEFAULT 'running', started REAL, ended REAL, turns INTEGER DEFAULT 0, stop TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS coverage (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, agent TEXT, surface TEXT, risk_area TEXT,
    outcome TEXT, note TEXT, evidence_ids TEXT, source TEXT, updated REAL,
    UNIQUE (run_id, surface, risk_area)
);
CREATE TABLE IF NOT EXISTS memory (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, fact TEXT, run_id TEXT,
    source TEXT, death_condition TEXT, active INTEGER DEFAULT 1
);
"""


class HuntDB:
    def __init__(self, path: str) -> None:
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        have = {r[1] for r in self._db.execute("PRAGMA table_info(memory)")}
        for col, decl in (("endpoint", "TEXT"), ("bug_class", "TEXT"), ("ended_ts", "REAL"),
                          ("ended_run", "TEXT"), ("ended_reason", "TEXT")):
            if col not in have:  # program folders made before these columns
                self._db.execute(f"ALTER TABLE memory ADD COLUMN {col} {decl}")
        have = {r[1] for r in self._db.execute("PRAGMA table_info(candidates)")}
        if "dup_risk" not in have:  # Phase 15: duplicate-risk estimate (eva/duprisk.py)
            self._db.execute("ALTER TABLE candidates ADD COLUMN dup_risk TEXT")
        self._db.commit()
        self._lock = threading.Lock()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def execute(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._db.execute(sql, args)
            self._db.commit()
            return cur

    def rows(self, sql: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple = ()) -> dict | None:
        r = self.rows(sql, args)
        return r[0] if r else None

    def _new_id(self, table: str, prefix: str, cols: str, vals: tuple) -> str:
        with self._lock:
            qs = ",".join("?" * len(vals))
            cur = self._db.execute(f"INSERT INTO {table} (id, {cols}) VALUES ('pending', {qs})", vals)
            new = f"{prefix}_{cur.lastrowid:04d}"
            self._db.execute(f"UPDATE {table} SET id = ? WHERE seq = ?", (new, cur.lastrowid))
            self._db.commit()
            return new

    # runs
    def start_run(self, run_id: str, provider: str) -> None:
        self.execute("INSERT OR REPLACE INTO runs (id, started, status, hunter_provider) VALUES (?, ?, 'running', ?)",
                     (run_id, time.time(), provider))

    def end_run(self, run_id: str, status: str, reason: str, summary: dict) -> None:
        self.execute("UPDATE runs SET ended = ?, status = ?, reason = ?, summary = ? WHERE id = ?",
                     (time.time(), status, reason, json.dumps(summary), run_id))

    # hypotheses
    def add_hypothesis(self, run_id: str, endpoint: str, bug_class: str, hypothesis: str,
                       expected_signal: str, disproof: str) -> str:
        return self._new_id("hypotheses", "hyp", "run_id, created, endpoint, bug_class, hypothesis,"
                            " expected_signal, disproof",
                            (run_id, time.time(), endpoint, bug_class, hypothesis, expected_signal, disproof))

    def hypothesis(self, hid: str) -> dict | None:
        return self.one("SELECT * FROM hypotheses WHERE id = ?", (hid,))

    def bump_calls(self, hid: str) -> int:
        self.execute("UPDATE hypotheses SET calls = calls + 1 WHERE id = ?", (hid,))
        return self.hypothesis(hid)["calls"]

    def close_hypothesis(self, hid: str, outcome: str, note: str) -> None:
        self.execute("UPDATE hypotheses SET status = 'closed', outcome = ?, note = ? WHERE id = ?",
                     (outcome, note, hid))

    def hypotheses(self, run_id: str | None = None) -> list[dict]:
        if run_id:
            return self.rows("SELECT * FROM hypotheses WHERE run_id = ? ORDER BY seq", (run_id,))
        return self.rows("SELECT * FROM hypotheses ORDER BY seq")

    # candidates
    def add_candidate(self, run_id: str, c: dict) -> str:
        return self._new_id(
            "candidates", "cand",
            "run_id, created, hypothesis_id, endpoint, bug_class, title, evidence_ids, poc, severity, severity_reason",
            (run_id, time.time(), c["hypothesis_id"], c["endpoint"], c["bug_class"], c["title"],
             json.dumps(c["evidence_ids"]), json.dumps(c["poc"]), c["severity"], c["severity_reason"]))

    def candidate(self, cid: str) -> dict | None:
        row = self.one("SELECT * FROM candidates WHERE id = ?", (cid,))
        return _decode(row) if row else None

    def candidates(self, run_id: str | None = None, status: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM candidates WHERE 1=1", []
        if run_id:
            sql += " AND run_id = ?"
            args.append(run_id)
        if status:
            sql += " AND status = ?"
            args.append(status)
        return [_decode(r) for r in self.rows(sql + " ORDER BY seq", tuple(args))]

    def find_duplicate(self, endpoint: str, bug_class: str) -> dict | None:
        row = self.one("SELECT * FROM candidates WHERE endpoint = ? AND bug_class = ? AND status != 'rejected'"
                       " ORDER BY seq LIMIT 1", (endpoint, bug_class))
        return _decode(row) if row else None

    def set_candidate(self, cid: str, **fields) -> None:
        for k, v in fields.items():
            if k not in ("status", "validation", "triage", "dup_risk"):
                raise ValueError(k)
            self.execute(f"UPDATE candidates SET {k} = ? WHERE id = ?",
                         (json.dumps(v) if not isinstance(v, str) else v, cid))

    # agents (the run's agent graph; written by the orchestrator only)
    def add_agent(self, run_id: str, name: str, kind: str, parent: str | None) -> str:
        return self._new_id("agents", "agent", "run_id, parent, name, kind, started",
                            (run_id, parent, name, kind, time.time()))

    def end_agent(self, aid: str, status: str, turns: int = 0, stop: str = "", note: str = "") -> None:
        self.execute("UPDATE agents SET status = ?, ended = ?, turns = ?, stop = ?, note = ? WHERE id = ?",
                     (status, time.time(), turns, stop, note, aid))

    def agents(self, run_id: str) -> list[dict]:
        return self.rows("SELECT * FROM agents WHERE run_id = ? ORDER BY seq", (run_id,))

    # coverage: what was looked at, per surface and risk area, and what came of it
    def set_coverage(self, run_id: str, agent: str, surface: str, risk_area: str, outcome: str, note: str = "",
                     evidence_ids: list | None = None, source: str = "code") -> str:
        """Insert or update; returns 'recorded' or 'updated'. A 'reported' row
        (set by the gates) is never downgraded by a later hunter call."""
        old = self.one("SELECT * FROM coverage WHERE run_id = ? AND surface = ? AND risk_area = ?",
                       (run_id, surface, risk_area))
        if old is None:
            self.execute("INSERT INTO coverage (run_id, agent, surface, risk_area, outcome, note, evidence_ids,"
                         " source, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (run_id, agent, surface, risk_area, outcome, note[:500], json.dumps(evidence_ids or []),
                          source, time.time()))
            return "recorded"
        if old["outcome"] == "reported" and source != "gate":
            return "kept"
        ids = sorted(set(json.loads(old["evidence_ids"] or "[]")) | set(evidence_ids or []))
        self.execute("UPDATE coverage SET agent = ?, outcome = ?, note = ?, evidence_ids = ?, source = ?,"
                     " updated = ? WHERE seq = ?",
                     (agent, outcome, (note or old["note"] or "")[:500], json.dumps(ids), source, time.time(),
                      old["seq"]))
        return "updated"

    def coverage(self, run_id: str) -> list[dict]:
        out = []
        for r in self.rows("SELECT * FROM coverage WHERE run_id = ? ORDER BY surface, risk_area", (run_id,)):
            r.pop("seq", None)
            r["evidence_ids"] = json.loads(r["evidence_ids"] or "[]")
            out.append(r)
        return out

    def refuse_submission(self, run_id: str, reason: str, duplicate_of: str | None = None) -> None:
        self.execute("INSERT INTO refused_submissions (run_id, ts, reason, duplicate_of) VALUES (?, ?, ?, ?)",
                     (run_id, time.time(), reason, duplicate_of))


def _decode(row: dict) -> dict:
    d = dict(row)
    d.pop("seq", None)
    for k in ("evidence_ids", "poc", "validation", "triage", "dup_risk"):
        if d.get(k):
            try:
                d[k] = json.loads(d[k])
            except ValueError:
                pass
    return d
