"""Test accounts EVA makes for auth testing, inside the gateway.

Off unless scope.yaml says test_accounts.create_allowed: true, and never more
than test_accounts.max_accounts per program (every inbox counts, used or
not). Every account is logged in the evidence database (table accounts) with
its address, purpose and when it was made. Mailbox logins and the site
passwords EVA picks are kept in sessions/.accounts.json and the vault, which
only the gateway can read; agents only ever see placeholders.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlsplit

from .client import ImapAlias, MailError, MailTmApi, alias_address, random_password
from .digest import digest

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY, ts REAL, program TEXT, mode TEXT, email TEXT,
    purpose TEXT, status TEXT, session_label TEXT
);
"""


class AccountBook:
    def __init__(self, *, scope, evidence_path: str, sessions_dir: str, vault, redactor, env: dict,
                 in_scope) -> None:
        self.scope = scope
        self.cfg = scope.test_accounts
        self.vault = vault
        self.redactor = redactor
        self.env = env
        self.in_scope = in_scope
        self.creds_path = os.path.join(sessions_dir, ".accounts.json")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(evidence_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._db.commit()
        self._creds = {}
        if os.path.exists(self.creds_path):
            with open(self.creds_path, encoding="utf-8") as fh:
                self._creds = json.load(fh)
        for c in self._creds.values():
            for k in ("mailbox_password", "mailbox_token"):
                if c.get(k):
                    redactor.add_secret(c[k])

    # ---- helpers ---------------------------------------------------------

    def close(self) -> None:
        self._db.close()

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.creds_path), exist_ok=True)
        tmp = self.creds_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._creds, fh)
        os.replace(tmp, self.creds_path)

    def _backend(self):
        mail = self.cfg.email
        if mail.mode in ("temp_mail", "lab"):
            return MailTmApi(mail.temp_mail_api, mail.mode)
        if mail.mode == "platform_alias":
            return ImapAlias(mail.imap_host, mail.imap_port, self.env.get(mail.imap_user_env, ""),
                             self.env.get(mail.imap_password_env, ""), mail.imap_folder or "INBOX")
        raise MailError("test_accounts.email.mode is none")

    def _new_temp_inbox(self) -> dict:
        """The first mail service that makes an inbox: temp_mail_api, then each fallback.
        The account remembers which one, so its inbox is read from the same place."""
        mail = self.cfg.email
        errors = []
        for base in [mail.temp_mail_api, *mail.temp_mail_fallback]:
            try:
                creds = MailTmApi(base, mail.mode).new_inbox()
            except MailError as exc:
                errors.append(f"{urlsplit(base).hostname}: {exc}")
                continue
            creds["api_base"] = base
            return creds
        raise MailError("no mail service made an inbox (" + "; ".join(errors) + ")")

    def _inbox_backend(self, creds: dict):
        mail = self.cfg.email
        base = creds.get("api_base")
        if mail.mode in ("temp_mail", "lab") and base in [mail.temp_mail_api, *mail.temp_mail_fallback]:
            return MailTmApi(base, mail.mode)
        return self._backend()

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM accounts WHERE program = ?",
                                    (self.scope.program,)).fetchone()[0]

    def list(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM accounts WHERE program = ? ORDER BY ts",
                                    (self.scope.program,)).fetchall()
        return [dict(r) for r in rows]

    # ---- tools -----------------------------------------------------------
    def new_account(self, purpose: str) -> dict:
        if not self.cfg.create_allowed:
            return {"ok": False, "refused": "refuse",
                    "reason": "this program does not allow EVA to create accounts (test_accounts.create_allowed)"}
        with self._lock:
            used = self._db.execute("SELECT COUNT(*) FROM accounts WHERE program = ?",
                                    (self.scope.program,)).fetchone()[0]
            if used >= self.cfg.max_accounts:
                return {"ok": False, "refused": "refuse",
                        "reason": f"account cap reached: {used} of {self.cfg.max_accounts} for this program"}
            # Count the attempt before talking to anyone, so a failure still uses a slot.
            aid = "acc_" + secrets.token_hex(6)
            self._db.execute("INSERT INTO accounts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                             (aid, time.time(), self.scope.program, self.cfg.email.mode, "", purpose[:200],
                              "creating", None))
            self._db.commit()
        try:
            if self.cfg.email.mode == "platform_alias":
                creds = {"address": alias_address(self.cfg.email.alias)}
            elif self.cfg.email.mode in ("temp_mail", "lab"):
                creds = self._new_temp_inbox()
            else:
                creds = self._backend().new_inbox()
        except MailError as exc:
            self._status(aid, "failed: " + str(exc)[:200])
            return {"ok": False, "error": str(exc), "account_id": aid}
        site_password = random_password()
        self.redactor.add_secret(site_password)
        for k in ("mailbox_password", "mailbox_token"):
            if creds.get(k):
                self.redactor.add_secret(creds[k])
        ph = self.vault.put(site_password, "password")
        creds["site_password_placeholder"] = ph
        with self._lock:
            self._creds[aid] = creds
            self._save()
            self._db.execute("UPDATE accounts SET email = ?, status = ? WHERE id = ?",
                             (creds["address"], "inbox ready", aid))
            self._db.commit()
        return {"ok": True, "account_id": aid, "email": creds["address"], "password": ph,
                **({"mail_service": urlsplit(creds["api_base"]).hostname} if creds.get("api_base") else {}),
                "note": "password is a placeholder; the gateway fills in the real one on in-scope requests only",
                "accounts_used": f"{self.count()} of {self.cfg.max_accounts}"}

    def inbox(self, aid: str) -> dict:
        creds = self._creds.get(aid)
        if creds is None:
            return {"ok": False, "error": f"unknown account {aid!r}"}
        try:
            msgs = self._inbox_backend(creds).messages(creds)
        except MailError as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "account_id": aid, "messages": [digest(m, self.vault, self.in_scope) for m in msgs]}

    def _status(self, aid: str, status: str, label: str | None = None) -> None:
        with self._lock:
            if label is None:
                self._db.execute("UPDATE accounts SET status = ? WHERE id = ?", (status, aid))
            else:
                self._db.execute("UPDATE accounts SET status = ?, session_label = ? WHERE id = ?",
                                 (status, label, aid))
            self._db.commit()

    def mark(self, aid: str, status: str, label: str | None = None) -> dict:
        if aid not in self._creds:
            return {"ok": False, "error": f"unknown account {aid!r}"}
        self._status(aid, status[:100], label)
        return {"ok": True}
