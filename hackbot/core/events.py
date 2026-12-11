"""Event bus: everything a run does, as redacted JSON lines in
runs/<run_id>/events.jsonl, plus in-process listeners (the terminal UI)."""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Callable

from .redact import Redactor


class EventBus:
    def __init__(self, path: str | None, redactor: Redactor) -> None:
        self.path = path
        self.redactor = redactor
        self._listeners: list[Callable[[dict], None]] = []
        self._lock = threading.Lock()
        if path:
            os.makedirs(os.path.dirname(path), exist_ok=True)

    def subscribe(self, fn: Callable[[dict], None]) -> None:
        self._listeners.append(fn)

    def emit(self, kind: str, **data) -> dict:
        event = {"ts": round(time.time(), 3), "kind": kind, **data}
        # Redact the whole serialised event, so no field can carry a secret out.
        line = self.redactor.text(json.dumps(event, default=str))
        clean = json.loads(line)
        with self._lock:
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
        for fn in list(self._listeners):
            try:
                fn(clean)
            except Exception:  # a broken listener must not stop a run
                pass
        return clean


class NullBus(EventBus):
    def __init__(self) -> None:
        super().__init__(None, Redactor())
