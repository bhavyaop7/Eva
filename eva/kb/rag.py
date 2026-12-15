"""Retrieval for the agents (RAG): ranked search that returns small cards, and a
bounded read of one entry. Standard library only (SQLite FTS5 + rules), no model,
no embeddings.

How a search is ranked:

1. The query is cut into words; bug classes and tech named in it (or passed as
   `class` / `tech`) are recognised with the taxonomy, and each class adds its
   synonyms ("bola" also finds "insecure direct object reference").
2. SQLite FTS5 BM25 over title (x4), tags (x3) and body (x1) picks candidates.
3. Each candidate is re-scored: BM25 (normalised), plus a bonus when its tags
   match the classes and tech of the query, when its title holds the query words,
   when its kind fits what the query asks for (payloads for "bypass", disclosed
   reports for "report"), and a small one for well-upvoted disclosed reports.
4. Results are spread out: at most two chunks of one document, and no single
   source fills more than 60% of the list unless you asked for that source.

Every answer is reference text, never evidence. `Budget` caps how many lookups and
bytes one gateway hands out and spots repeated queries; `log` records each lookup
so a run's measures can count them."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time

from . import taxonomy
from .store import KB

CARD_SNIPPET = 280
SEARCH_BYTES = 8192
READ_CHARS = 4000
STOP = {"the", "and", "for", "with", "how", "what", "via", "from", "that", "this", "into", "when", "are", "can",
        "use", "using", "find", "test", "testing", "bug", "bugs", "on", "in", "of", "to", "a", "an", "is", "or"}
PAYLOAD_INTENT = re.compile(r"payload|bypass|waf|filter|encod|polyglot|cheat", re.I)
REPORT_INTENT = re.compile(r"report|writeup|write-up|disclosed|hackerone|h1|bounty|example|case", re.I)


def words(text: str) -> list[str]:
    out = []
    for w in re.findall(r"[A-Za-z0-9_]{2,}", (text or "").lower()):
        if w not in STOP and w not in out:
            out.append(w)
    return out[:16]


class Retriever:
    def __init__(self, kb: KB) -> None:
        self.kb = kb

    # ---- search ---------------------------------------------------------------------------
    def search(self, q: str = "", *, bug_class: str | None = None, tech: str | None = None,
               source: str | None = None, kind: str | None = None, limit: int = 8) -> dict:
        limit = max(1, min(int(limit), 25))
        bug_class = taxonomy.canonical(bug_class)
        tech = (tech or "").strip().lower() or None
        q = (q or "")[:300]
        qwords = words(q)
        classes = set(taxonomy.classes_of(q)) | ({bug_class} if bug_class else set())
        classes |= {taxonomy.canonical(w) for w in qwords if taxonomy.canonical(w) in taxonomy.SYNONYMS}
        techs = set(taxonomy.tech_of(q)) | ({tech} if tech else set())
        terms = list(qwords)
        for c in sorted(classes):
            for w in words(taxonomy.SYNONYMS.get(c, "")):
                if w not in terms:
                    terms.append(w)
        terms = terms[:30]
        where, args = self.kb.filters(bug_class=bug_class, tech=tech, source=source, kind=kind)
        pool = min(200, limit * 10)
        rows: list = []
        if terms:
            match = " OR ".join(f'"{t}"' for t in terms)
            sql = ("SELECT e.*, bm25(entries_fts, 4.0, 3.0, 1.0) AS rank FROM entries_fts "
                   "JOIN entries e ON e.id = entries_fts.rowid WHERE entries_fts MATCH ?"
                   + "".join(" AND " + w for w in where) + " ORDER BY rank LIMIT ?")
            rows = self.kb.db.execute(sql, [match, *args, pool]).fetchall()
        if not rows and where:
            sql = ("SELECT e.*, 0.0 AS rank FROM entries e WHERE " + " AND ".join(where)
                   + " ORDER BY e.weight DESC, e.id LIMIT ?")
            rows = self.kb.db.execute(sql, [*args, pool]).fetchall()
        scored = self._score(rows, qwords, classes, techs, q)
        picked = self._spread(scored, limit, source_given=bool(source))
        cards = [self._card(r, s, qwords) for r, s in picked]
        out = {"query": {"q": q, "classes": sorted(classes), "tech": sorted(techs), "kind": kind, "source": source},
               "results": cards}
        # keep the answer small
        while len(json.dumps(out)) > SEARCH_BYTES and len(out["results"]) > 1:
            out["results"].pop()
        return out

    @staticmethod
    def _score(rows, qwords, classes, techs, q) -> list[tuple]:
        if not rows:
            return []
        bm = [-(r["rank"] or 0.0) for r in rows]
        top = max(bm) or 1.0
        maxw = max((r["weight"] or 0.0) for r in rows) or 1.0
        want_payloads = bool(PAYLOAD_INTENT.search(q))
        want_reports = bool(REPORT_INTENT.search(q))
        out = []
        for r, b in zip(rows, bm):
            s = (b / top) if top > 0 else 0.0
            rc = set(r["bug_classes"].split())
            rt = set(r["tech"].split())
            if classes and rc & classes:
                s += 0.35
            if techs and rt & techs:
                s += 0.15
            title = r["title"].lower()
            if qwords:
                s += 0.2 * sum(1 for w in qwords if w in title) / len(qwords)
            if want_payloads and r["kind"] in ("payloads", "technique"):
                s += 0.15
            if want_reports and r["kind"] in ("report", "writeup", "advisory"):
                s += 0.2
            if r["weight"]:
                s += 0.1 * math.log1p(r["weight"]) / math.log1p(maxw)
            if r["licence"].startswith("none"):  # a bare title loses to a summary of the same report
                s -= 0.08
            out.append((r, s))
        out.sort(key=lambda x: -x[1])
        return out

    @staticmethod
    def _spread(scored, limit, *, source_given: bool) -> list[tuple]:
        per_doc: dict[str, int] = {}
        per_src: dict[str, int] = {}
        urls: set[str] = set()
        cap = limit if source_given else max(1, math.ceil(limit * 0.6))
        picked, spill = [], []
        for r, s in scored:
            doc = r["doc"] or r["url"]
            if per_doc.get(doc, 0) >= 2:
                continue
            if r["kind"] in ("report", "advisory", "writeup"):
                if r["url"] in urls:  # the same report from two sources: keep the better one
                    continue
                urls.add(r["url"])
            if per_src.get(r["source"], 0) >= cap:
                spill.append((r, s))
                continue
            per_doc[doc] = per_doc.get(doc, 0) + 1
            per_src[r["source"]] = per_src.get(r["source"], 0) + 1
            picked.append((r, s))
            if len(picked) >= limit:
                return picked
        for item in spill:  # not enough variety: fill up
            if len(picked) >= limit:
                break
            picked.append(item)
        return picked

    @staticmethod
    def _card(r, score, qwords) -> dict:
        body = r["body"]
        start = 0
        low = body.lower()
        for w in qwords:
            i = low.find(w)
            if i >= 0:
                start = max(0, i - 60)
                break
        snip = " ".join(body[start:start + CARD_SNIPPET].split())
        if start + CARD_SNIPPET < len(body):
            snip += " ..."
        card = {"id": r["id"], "title": r["title"], "kind": r["kind"], "source": r["source"],
                "classes": r["bug_classes"].split(), "url": r["url"], "snippet": snip, "score": round(score, 3)}
        if r["weight"]:
            card["upvotes"] = int(r["weight"])
        if r["program"]:
            card["program"] = r["program"]
        return card

    # ---- read -----------------------------------------------------------------------------
    def read(self, entry_id: int, *, focus: str | None = None, offset: int = 0, max_chars: int = READ_CHARS) -> dict | None:
        r = self.kb.db.execute("SELECT * FROM entries WHERE id=?", (int(entry_id),)).fetchone()
        if not r:
            return None
        body = r["body"]
        max_chars = max(200, min(int(max_chars), READ_CHARS))
        start = max(0, int(offset or 0))
        if focus and not offset:
            low, f = body.lower(), focus.lower().strip()
            i = low.find(f)
            if i < 0:
                for w in words(f):
                    i = low.find(w)
                    if i >= 0:
                        break
            if i > 0:
                para = low.rfind("\n\n", 0, i)
                start = para + 2 if para >= 0 and i - para < 1500 else max(0, i - 200)
        text = body[start:start + max_chars]
        siblings = [x[0] for x in self.kb.db.execute(
            "SELECT id FROM entries WHERE doc=? AND id<>? ORDER BY id LIMIT 12", (r["doc"], r["id"]))] if r["doc"] else []
        out = {"id": r["id"], "title": r["title"], "kind": r["kind"], "source": r["source"], "licence": r["licence"],
               "url": r["url"], "classes": r["bug_classes"].split(), "tech": r["tech"].split(),
               "offset": start, "text": text, "length": len(body)}
        if start + max_chars < len(body):
            out["next_offset"] = start + max_chars
        if siblings:
            out["same_document"] = siblings
        if r["weight"]:
            out["upvotes"] = int(r["weight"])
        if r["program"]:
            out["program"] = r["program"]
        return out


class BudgetExceeded(Exception):
    pass


class Budget:
    """Caps lookups and bytes per gateway process and spots repeats. Limits come from
    EVA_KB_MAX_CALLS (default 600) and EVA_KB_MAX_BYTES (default 3,000,000)."""

    def __init__(self, max_calls: int | None = None, max_bytes: int | None = None) -> None:
        self.max_calls = max_calls or int(os.environ.get("EVA_KB_MAX_CALLS", "600"))
        self.max_bytes = max_bytes or int(os.environ.get("EVA_KB_MAX_BYTES", "3000000"))
        self.calls = 0
        self.bytes = 0
        self.seen: dict[str, list] = {}
        self.lock = threading.Lock()

    @staticmethod
    def key(op: str, params: dict) -> str:
        return hashlib.sha256(json.dumps([op, sorted(params.items())], default=str).encode()).hexdigest()[:16]

    def check(self, op: str, params: dict) -> list | None:
        """Raises BudgetExceeded; returns the earlier ids when this exact lookup was made before."""
        with self.lock:
            if self.calls >= self.max_calls or self.bytes >= self.max_bytes:
                raise BudgetExceeded(f"knowledge-base budget used up ({self.calls} lookups, {self.bytes} bytes); "
                                     "work from what you already read")
            return self.seen.get(self.key(op, params))

    def spend(self, op: str, params: dict, size: int, ids: list) -> None:
        with self.lock:
            self.calls += 1
            self.bytes += size
            self.seen[self.key(op, params)] = ids

    def state(self) -> dict:
        return {"calls": self.calls, "max_calls": self.max_calls, "bytes": self.bytes, "max_bytes": self.max_bytes}


def log(path: str | None, entry: dict) -> None:
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}) + "\n")
    except OSError:
        pass


def read_log(path: str) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return out
