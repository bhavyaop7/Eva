"""Session tokens for the two test accounts, written by you into
programs/<program>/sessions/<label>.json. Only the gateway reads them.

Format:
    {"headers": {"Authorization": "Bearer ...", "Cookie": "sid=..."}}

The harness never logs in. You write these files, by hand or with
`python -m eva session <program> <label>`, which reads the values from
you with hidden input and never prints them.
"""

from __future__ import annotations

import json
import os
import re

from ..core.redact import Redactor

LABEL = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


class SessionError(Exception):
    pass


class SessionStore:
    def __init__(self, folder: str, redactor: Redactor) -> None:
        self.folder = folder
        self.redactor = redactor
        self._sessions: dict[str, dict[str, str]] = {}
        if os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                if name.endswith(".json") and not name.startswith("."):
                    self._load(name[:-5])

    def _load(self, label: str) -> None:
        if not LABEL.match(label):
            raise SessionError(f"bad session label {label!r}")
        path = os.path.join(self.folder, label + ".json")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        headers = data.get("headers")
        if not isinstance(headers, dict) or not headers:
            raise SessionError(f"session {label}: 'headers' must be a non-empty mapping")
        clean: dict[str, str] = {}
        for k, v in headers.items():
            clean[str(k)] = str(v)
            # Register every value and every cookie value as a known secret.
            self.redactor.add_secret(str(v))
            if str(k).lower() == "cookie":
                for part in str(v).split(";"):
                    if "=" in part:
                        self.redactor.add_secret(part.split("=", 1)[1].strip())
            if str(k).lower() == "authorization" and " " in str(v):
                self.redactor.add_secret(str(v).split(" ", 1)[1].strip())
        self._sessions[label] = clean

    def save(self, label: str, headers: dict[str, str]) -> str:
        """Write sessions/<label>.json for a test account Eva created. Never
        overwrites a session that exists (yours stay yours)."""
        if not LABEL.match(label):
            raise SessionError(f"bad session label {label!r}")
        if not headers or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
            raise SessionError("headers must be a non-empty mapping of strings")
        os.makedirs(self.folder, exist_ok=True)
        path = os.path.join(self.folder, label + ".json")
        if label in self._sessions or os.path.exists(path):
            raise SessionError(f"session {label!r} exists already; Eva never replaces a session")
        with open(path, "x", encoding="utf-8") as fh:
            json.dump({"headers": headers, "created_by": "eva"}, fh)
        self._load(label)
        return path

    def labels(self) -> list[str]:
        return sorted(self._sessions)

    def headers_for(self, label: str) -> dict[str, str]:
        if label not in self._sessions:
            raise SessionError(f"no session named {label!r}; log in and save sessions/{label}.json")
        return dict(self._sessions[label])
