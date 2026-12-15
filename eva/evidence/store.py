"""Evidence store: every request and response the gateway sends, redacted on write.

IDs look like ev_000001. Refused requests go to gate_log (nothing was sent).
Binary bodies are not stored, only their size and SHA-256, because redaction
cannot be guaranteed on bytes it cannot read.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time

from ..core.redact import Redactor

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE NOT NULL,
    ts REAL NOT NULL,
    program TEXT NOT NULL,
    session TEXT,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    req_headers TEXT NOT NULL,
    req_body TEXT,
    status INTEGER,
    resp_headers TEXT,
    resp_body TEXT,
    resp_body_note TEXT,
    elapsed_ms INTEGER,
    note TEXT
);
CREATE INDEX IF NOT EXISTS evidence_url ON evidence(url);
CREATE TABLE IF NOT EXISTS gate_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    program TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL
);
"""

TEXT_TYPES = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "html")


def _is_text(content_type: str, body: bytes) -> bool:
    ct = (content_type or "").lower()
    if any(t in ct for t in TEXT_TYPES):
        return True
    if not ct:
        try:
            body.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


class EvidenceStore:
    def __init__(self, path: str, program: str, redactor: Redactor) -> None:
        self.path = path
        self.program = program
        self.redactor = redactor
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _body(self, headers: list[tuple[str, str]], body: bytes | None) -> tuple[str | None, str | None]:
        if not body:
            return None, None
        ct = next((v for k, v in headers if k.lower() == "content-type"), "")
        if _is_text(ct, body):
            return self.redactor.text(body.decode("utf-8", errors="replace")), None
        digest = hashlib.sha256(body).hexdigest()
        return None, f"binary body not stored: {len(body)} bytes, sha256 {digest}"

    def record(
        self,
        *,
        session: str | None,
        method: str,
        url: str,
        req_headers: list[tuple[str, str]],
        req_body: bytes | None,
        status: int | None,
        resp_headers: list[tuple[str, str]],
        resp_body: bytes | None,
        elapsed_ms: int,
        note: str = "",
    ) -> str:
        r = self.redactor
        req_text, req_note = self._body(req_headers, req_body)
        resp_text, resp_note = self._body(resp_headers, resp_body)
        notes = [n for n in (note, req_note and "request " + req_note) if n]
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO evidence (id, ts, program, session, method, url, req_headers, req_body,"
                " status, resp_headers, resp_body, resp_body_note, elapsed_ms, note)"
                " VALUES ('pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    time.time(),
                    self.program,
                    session,
                    method,
                    r.text(url),
                    json.dumps(r.headers(req_headers)),
                    req_text,
                    status,
                    json.dumps(r.headers(resp_headers)),
                    resp_text,
                    resp_note,
                    elapsed_ms,
                    r.text("; ".join(notes)),
                ),
            )
            eid = f"ev_{cur.lastrowid:06d}"
            self._db.execute("UPDATE evidence SET id = ? WHERE seq = ?", (eid, cur.lastrowid))
            self._db.commit()
        return eid

    def log_refusal(self, method: str, url: str, verdict: str, reason: str) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO gate_log (ts, program, method, url, verdict, reason) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), self.program, method, self.redactor.text(url), verdict, self.redactor.text(reason)),
            )
            self._db.commit()
            return cur.lastrowid

    def get(self, eid: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM evidence WHERE id = ?", (eid,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["req_headers"] = json.loads(d["req_headers"])
        d["resp_headers"] = json.loads(d["resp_headers"] or "[]")
        d.pop("seq", None)
        return d

    def exists(self, eid: str) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1 FROM evidence WHERE id = ?", (eid,)).fetchone() is not None

    def between(self, start: float | None = None, end: float | None = None, limit: int = 5000) -> list[dict]:
        """Full records sent between two times (for HAR export of one run)."""
        sql, args = "SELECT id FROM evidence WHERE 1=1", []
        if start is not None:
            sql += " AND ts >= ?"
            args.append(start)
        if end is not None:
            sql += " AND ts <= ?"
            args.append(end)
        with self._lock:
            ids = [r[0] for r in self._db.execute(sql + " ORDER BY seq LIMIT ?", (*args, limit)).fetchall()]
        return [self.get(i) for i in ids]

    def search(self, text: str, limit: int = 20) -> list[dict]:
        like = f"%{text}%"
        with self._lock:
            rows = self._db.execute(
                "SELECT id, method, url, status, session FROM evidence"
                " WHERE url LIKE ? OR resp_body LIKE ? OR req_body LIKE ? ORDER BY seq LIMIT ?",
                (like, like, like, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def query(self, sql: str, args) -> list[tuple]:
        """A read-only SELECT on this store (for the gateway's own checks)."""
        if not sql.lstrip().upper().startswith("SELECT"):
            raise ValueError("query takes a SELECT")
        with self._lock:
            return [tuple(r) for r in self._db.execute(sql, list(args)).fetchall()]

    def refusals(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM gate_log ORDER BY seq").fetchall()
        return [dict(r) for r in rows]
