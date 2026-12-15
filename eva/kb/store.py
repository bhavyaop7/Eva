"""The knowledge-base index: one SQLite file with an FTS5 table.

Every entry keeps its source, licence and a link to where it came from.
Search returns short snippets; the full entry is read by id.

Schema 2 (Phase 14) adds, per entry: `doc` (the document a chunk belongs to, so
search can return at most a few chunks of one document), `weight` (a prior: the
upvotes of a disclosed report, 0 otherwise), `program`, and `tags` (bug class and
tech names with their synonyms, indexed as their own FTS column so a class word in
a query finds entries tagged with it even when the text uses another word).
An index built by an older EVA is rebuilt by `eva kb import`."""

from __future__ import annotations

import json
import os
import re
import sqlite3

from . import taxonomy

SNIPPET = 700
BODY_MAX = 6000
SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    licence TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    bug_classes TEXT NOT NULL,   -- space separated, padded: " xss waf_bypass "
    tech TEXT NOT NULL,          -- same format
    kind TEXT NOT NULL,          -- technique | payloads | guidance | report | advisory | writeup
    doc TEXT NOT NULL DEFAULT '',
    weight REAL NOT NULL DEFAULT 0,
    program TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS entries_source ON entries(source);
CREATE INDEX IF NOT EXISTS entries_doc ON entries(doc);
CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(title, tags, body, content='entries', content_rowid='id');
"""


class OldIndex(RuntimeError):
    """The index was built by an older EVA; `eva kb import` rebuilds it."""


def default_path(root: str) -> str:
    return os.path.join(root, "kb", "index.db")


def _pad(tags) -> str:
    return " " + " ".join(sorted(set(tags))) + " " if tags else " "


def _columns(db: sqlite3.Connection) -> set[str]:
    return {r[1] for r in db.execute("PRAGMA table_info(entries)")}


class KB:
    def __init__(self, path: str, *, readonly: bool = False) -> None:
        self.path = path
        if readonly:
            if not os.path.exists(path):
                raise FileNotFoundError(path)
            self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            cols = _columns(self.db)
            if cols and "tags" not in cols:
                self.db.close()
                raise OldIndex("the knowledge base was built by an older EVA: run eva kb import to rebuild it")
        else:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            self.db = sqlite3.connect(path)
            cols = _columns(self.db)
            if cols and "tags" not in cols:
                # Built by an older EVA: start over (the index is rebuilt from its sources).
                self.db.executescript("DROP TABLE IF EXISTS entries_fts; DROP TABLE IF EXISTS entries;"
                                      "DROP TABLE IF EXISTS meta;")
            self.db.executescript(SCHEMA)
            self.db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('schema', ?)",
                            (json.dumps(SCHEMA_VERSION),))
        self.db.row_factory = sqlite3.Row

    def close(self) -> None:
        self.db.close()

    # ---- writing -----------------------------------------------------------
    def clear_source(self, source: str) -> None:
        for r in self.db.execute("SELECT id, title, tags, body FROM entries WHERE source=?", (source,)).fetchall():
            self.db.execute("INSERT INTO entries_fts(entries_fts, rowid, title, tags, body) VALUES('delete', ?, ?, ?, ?)",
                            (r[0], r[1], r[2], r[3]))
        self.db.execute("DELETE FROM entries WHERE source=?", (source,))

    def add(self, *, source: str, licence: str, url: str, title: str, body: str, bug_classes, tech,
            kind: str, doc: str = "", weight: float = 0.0, program: str = "") -> int:
        body = body[:BODY_MAX]
        title = title[:300]
        classes = sorted(set(bug_classes or []))
        techs = sorted(set(tech or []))
        tags = taxonomy.tag_text(classes, techs)
        cur = self.db.execute(
            "INSERT INTO entries(source, licence, url, title, body, bug_classes, tech, kind, doc, weight, program, tags)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (source, licence, url, title, body, _pad(classes), _pad(techs), kind, doc or url, float(weight or 0),
             (program or "")[:120], tags))
        self.db.execute("INSERT INTO entries_fts(rowid, title, tags, body) VALUES (?,?,?,?)",
                        (cur.lastrowid, title, tags, body))
        return cur.lastrowid

    def set_meta(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?,?)", (key, json.dumps(value)))

    def commit(self) -> None:
        self.db.commit()

    def optimize(self) -> None:
        self.db.execute("INSERT INTO entries_fts(entries_fts) VALUES('optimize')")
        self.db.commit()

    # ---- reading -----------------------------------------------------------
    def meta(self) -> dict:
        return {r["key"]: json.loads(r["value"]) for r in self.db.execute("SELECT key, value FROM meta")}

    def stats(self) -> dict:
        by_source = {r[0]: r[1] for r in self.db.execute("SELECT source, COUNT(*) FROM entries GROUP BY source")}
        by_kind = {r[0]: r[1] for r in self.db.execute("SELECT kind, COUNT(*) FROM entries GROUP BY kind")}
        classes: dict[str, int] = {}
        for (tags,) in self.db.execute("SELECT bug_classes FROM entries"):
            for t in tags.split():
                classes[t] = classes.get(t, 0) + 1
        return {"entries": sum(by_source.values()), "by_source": by_source, "by_kind": by_kind,
                "by_bug_class": dict(sorted(classes.items(), key=lambda kv: -kv[1])),
                "bytes": os.path.getsize(self.path) if os.path.exists(self.path) else 0}

    @staticmethod
    def _fts_query(text: str) -> str:
        words = re.findall(r"[A-Za-z0-9_]{2,}", text)[:12]
        return " OR ".join(f'"{w}"' for w in words)

    @staticmethod
    def filters(*, bug_class=None, tech=None, source=None, kind=None) -> tuple[list[str], list]:
        where, args = [], []
        if bug_class:
            where.append("e.bug_classes LIKE ?")
            args.append(f"% {bug_class} %")
        if tech:
            where.append("e.tech LIKE ?")
            args.append(f"% {tech} %")
        if source:
            where.append("e.source = ?")
            args.append(source)
        if kind:
            where.append("e.kind = ?")
            args.append(kind)
        return where, args

    def search(self, text: str = "", *, bug_class: str | None = None, tech: str | None = None,
               source: str | None = None, kind: str | None = None, limit: int = 8) -> list[dict]:
        """Plain BM25 search (kept for callers that want it); agents use rag.Retriever."""
        limit = max(1, min(int(limit), 25))
        where, args = self.filters(bug_class=bug_class, tech=tech, source=source, kind=kind)
        q = self._fts_query(text)
        if q:
            sql = ("SELECT e.*, bm25(entries_fts, 4.0, 3.0, 1.0) AS rank FROM entries_fts "
                   "JOIN entries e ON e.id = entries_fts.rowid "
                   "WHERE entries_fts MATCH ?" + "".join(" AND " + w for w in where) + " ORDER BY rank LIMIT ?")
            rows = self.db.execute(sql, [q, *args, limit]).fetchall()
        else:
            sql = "SELECT e.* FROM entries e" + (" WHERE " + " AND ".join(where) if where else "") + \
                  " ORDER BY e.weight DESC, e.id LIMIT ?"
            rows = self.db.execute(sql, [*args, limit]).fetchall()
        return [self.row(r, snippet=True) for r in rows]

    def get(self, entry_id: int) -> dict | None:
        r = self.db.execute("SELECT * FROM entries WHERE id=?", (int(entry_id),)).fetchone()
        return self.row(r, snippet=False) if r else None

    def top_reports(self, bug_class: str, limit: int = 15) -> list[dict]:
        """Disclosed reports and writeups for a class, most upvoted first."""
        rows = self.db.execute(
            "SELECT e.* FROM entries e WHERE e.bug_classes LIKE ? AND e.kind IN ('report','writeup') "
            "ORDER BY e.weight DESC, e.id LIMIT ?", (f"% {bug_class} %", max(1, min(int(limit), 50)))).fetchall()
        return [self.row(r, snippet=True) for r in rows]

    @staticmethod
    def row(r, *, snippet: bool) -> dict:
        body = r["body"]
        if snippet and len(body) > SNIPPET:
            body = body[:SNIPPET].rstrip() + " ..."
        out = {"id": r["id"], "title": r["title"], "text": body, "bug_classes": r["bug_classes"].split(),
               "tech": r["tech"].split(), "kind": r["kind"], "source": r["source"], "licence": r["licence"],
               "url": r["url"]}
        keys = r.keys()
        if "weight" in keys and r["weight"]:
            out["upvotes"] = int(r["weight"])
        if "program" in keys and r["program"]:
            out["program"] = r["program"]
        return out

    # kept for older callers
    _row = row
