"""Gated memory. Only code writes it, never a model tool. Each entry is one
line that cites a saved run and has a death condition (when to stop trusting
it). A positive fact also needs a validation whose control worked. Negative
results are kept too, so the next run does not repeat them. Entries are
redacted before they are saved.

Death conditions are enforced by code, not left as text: after each run,
expire_contradicted() ends every line that run contradicts. A positive line
(endpoint + bug class confirmed) dies when a later validation of the same
endpoint and class is not confirmed or its control fails. A negative line
(disproved) dies when a later run confirms it. An ended line stays in the
table with the run and reason that ended it, and leaves memory.md. Memory
that cannot expire turns into stale belief."""

from __future__ import annotations

import os
import time

from ..core.redact import Redactor
from .db import HuntDB

MAX_LEN = 240


class MemoryRefused(Exception):
    pass


class Memory:
    def __init__(self, db: HuntDB, program_dir: str, redactor: Redactor) -> None:
        self.db = db
        self.program_dir = program_dir
        self.redactor = redactor

    def _check(self, fact: str, run_id: str, death: str) -> str:
        for name, value in (("fact", fact), ("death condition", death)):
            if not value or not value.strip():
                raise MemoryRefused(f"{name} is empty")
            if "\n" in value or "\r" in value:
                raise MemoryRefused(f"{name} must be a single line")
            if len(value) > MAX_LEN:
                raise MemoryRefused(f"{name} is longer than {MAX_LEN} characters")
        if not self.db.one("SELECT id FROM runs WHERE id = ?", (run_id,)):
            raise MemoryRefused(f"run {run_id} is not a saved run")
        return self.redactor.text(fact.strip())

    def add_positive(self, fact: str, run_id: str, validation: dict, death: str,
                     endpoint: str | None = None, bug_class: str | None = None) -> None:
        clean = self._check(fact, run_id, death)
        if validation.get("verdict") != "confirmed" or not validation.get("control_ok"):
            raise MemoryRefused("a positive fact needs a confirmed validation with a working control")
        if not validation.get("evidence_ids"):
            raise MemoryRefused("the validation cites no evidence")
        src = f"{validation.get('candidate_id')}: " + ",".join(validation["evidence_ids"])
        self._insert("positive", clean, run_id, src, death, endpoint, bug_class)

    def add_negative(self, fact: str, run_id: str, hypothesis_id: str, death: str,
                     endpoint: str | None = None, bug_class: str | None = None) -> None:
        clean = self._check(fact, run_id, death)
        hyp = self.db.hypothesis(hypothesis_id)
        if not hyp or hyp["run_id"] != run_id or hyp["status"] != "closed":
            raise MemoryRefused("a negative result must cite a closed hypothesis of that run")
        self._insert("negative", clean, run_id, hypothesis_id, death,
                     endpoint or hyp.get("endpoint"), bug_class or hyp.get("bug_class"))

    def _insert(self, kind, fact, run_id, source, death, endpoint=None, bug_class=None) -> None:
        dup = self.db.one("SELECT seq FROM memory WHERE fact = ? AND active = 1", (fact,))
        if dup:
            self.db.execute("UPDATE memory SET run_id = ?, source = ?, ts = ? WHERE seq = ?",
                            (run_id, source, time.time(), dup["seq"]))
        else:
            self.db.execute("INSERT INTO memory (ts, kind, fact, run_id, source, death_condition, endpoint, bug_class)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (time.time(), kind, fact, run_id, source, self.redactor.text(death), endpoint,
                             (bug_class or "").lower() or None))
        self.render()

    def _end(self, seq: int, run_id: str, reason: str) -> None:
        self.db.execute("UPDATE memory SET active = 0, ended_ts = ?, ended_run = ?, ended_reason = ? WHERE seq = ?",
                        (time.time(), run_id, self.redactor.text(reason)[:300], seq))

    def expire_contradicted(self, run_id: str) -> list[dict]:
        """End every active line from an earlier run that this run contradicts.
        Returns what was ended. Only code calls this; the model has no tool for it."""
        ended = []
        lines = self.db.rows("SELECT * FROM memory WHERE active = 1 AND run_id != ? AND endpoint IS NOT NULL",
                             (run_id,))
        if not lines:
            return ended
        seen: dict[tuple, str] = {}  # (endpoint, class) -> "confirmed" | "not_confirmed"
        why: dict[tuple, str] = {}
        for c in self.db.candidates(run_id):
            v = c.get("validation") or {}
            if not v or c["status"] == "unproven":
                continue
            key = (c["endpoint"], (c["bug_class"] or "").lower())
            if v.get("verdict") == "confirmed" and v.get("control_ok"):
                seen[key], why[key] = "confirmed", f"{c['id']} confirmed it with a working control"
            elif seen.get(key) != "confirmed":
                seen[key] = "not_confirmed"
                why[key] = (f"{c['id']}: control failed" if v.get("verdict") == "confirmed"
                            else f"{c['id']}: validator said {v.get('verdict')}")
        for h in self.db.hypotheses(run_id):
            key = (h["endpoint"], (h["bug_class"] or "").lower())
            if h["status"] == "closed" and h["outcome"] == "disproved" and key not in seen:
                seen[key], why[key] = "not_confirmed", f"hypothesis {h['id']} disproved it"
        for line in lines:
            key = (line["endpoint"], (line["bug_class"] or "").lower())
            state = seen.get(key)
            if (line["kind"] == "positive" and state == "not_confirmed") or \
               (line["kind"] == "negative" and state == "confirmed"):
                reason = f"run {run_id}: {why[key]}"
                self._end(line["seq"], run_id, reason)
                ended.append({"seq": line["seq"], "kind": line["kind"], "fact": line["fact"], "reason": reason})
        if ended:
            self.render()
        return ended

    def ended(self) -> list[dict]:
        return self.db.rows("SELECT * FROM memory WHERE active = 0 ORDER BY seq")

    def entries(self) -> list[dict]:
        return self.db.rows("SELECT * FROM memory WHERE active = 1 ORDER BY seq")

    def text(self) -> str:
        return "\n".join(f"[{e['kind']}] {e['fact']} (run {e['run_id']}, {e['source']};"
                         f" stop trusting when: {e['death_condition']})" for e in self.entries())

    def render(self) -> None:
        with open(os.path.join(self.program_dir, "memory.md"), "w", encoding="utf-8") as fh:
            n = len(self.ended())
            fh.write("# memory (written by code; one fact per line)\n\n" + self.text() + "\n"
                     + (f"\n{n} line(s) ended because a later run contradicted them (kept in hunt.db).\n"
                        if n else ""))
