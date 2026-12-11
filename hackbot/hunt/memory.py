"""Gated memory. Only code writes it, never a model tool. Each entry is one
line that cites a saved run and has a death condition (when to stop trusting
it). A positive fact also needs a validation whose control worked. Negative
results are kept too, so the next run does not repeat them. Entries are
redacted before they are saved."""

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

    def add_positive(self, fact: str, run_id: str, validation: dict, death: str) -> None:
        clean = self._check(fact, run_id, death)
        if validation.get("verdict") != "confirmed" or not validation.get("control_ok"):
            raise MemoryRefused("a positive fact needs a confirmed validation with a working control")
        if not validation.get("evidence_ids"):
            raise MemoryRefused("the validation cites no evidence")
        src = f"{validation.get('candidate_id')}: " + ",".join(validation["evidence_ids"])
        self._insert("positive", clean, run_id, src, death)

    def add_negative(self, fact: str, run_id: str, hypothesis_id: str, death: str) -> None:
        clean = self._check(fact, run_id, death)
        hyp = self.db.hypothesis(hypothesis_id)
        if not hyp or hyp["run_id"] != run_id or hyp["status"] != "closed":
            raise MemoryRefused("a negative result must cite a closed hypothesis of that run")
        self._insert("negative", clean, run_id, hypothesis_id, death)

    def _insert(self, kind, fact, run_id, source, death) -> None:
        dup = self.db.one("SELECT seq FROM memory WHERE fact = ? AND active = 1", (fact,))
        if dup:
            self.db.execute("UPDATE memory SET run_id = ?, source = ?, ts = ? WHERE seq = ?",
                            (run_id, source, time.time(), dup["seq"]))
        else:
            self.db.execute("INSERT INTO memory (ts, kind, fact, run_id, source, death_condition)"
                            " VALUES (?, ?, ?, ?, ?, ?)",
                            (time.time(), kind, fact, run_id, source, self.redactor.text(death)))
        self.render()

    def entries(self) -> list[dict]:
        return self.db.rows("SELECT * FROM memory WHERE active = 1 ORDER BY seq")

    def text(self) -> str:
        return "\n".join(f"[{e['kind']}] {e['fact']} (run {e['run_id']}, {e['source']};"
                         f" stop trusting when: {e['death_condition']})" for e in self.entries())

    def render(self) -> None:
        with open(os.path.join(self.program_dir, "memory.md"), "w", encoding="utf-8") as fh:
            fh.write("# memory (written by code; one fact per line)\n\n" + self.text() + "\n")
