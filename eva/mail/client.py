"""Mailbox backends. Each one talks to exactly one host, set in scope.yaml.

  temp_mail       a mail.tm-style API (GET /domains, POST /accounts,
                  POST /token, GET /messages, GET /messages/<id>), https only
  lab             the same API on a local fake (tests and the auth lab), loopback only
  platform_alias  your HackerOne or Bugcrowd alias (for example
                  you+{tag}@wearehackerone.com) that forwards to a mailbox you
                  own; Eva reads that mailbox over IMAP (SSL), with the login in
                  .env, and only reads mail sent to the exact alias it made.

Nothing here follows redirects or talks to any other host.
"""

from __future__ import annotations

import email
import email.policy
import imaplib
import ipaddress
import json
import secrets
import socket
import string
import urllib.error
import urllib.request
from urllib.parse import urlsplit

TIMEOUT = 20
MAX_BYTES = 1_000_000


class MailError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise MailError(f"mail API tried to redirect to {newurl}; refused")


def random_password(n: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    # Always one of each kind, so common password rules accept it.
    pw = [secrets.choice(string.ascii_lowercase), secrets.choice(string.ascii_uppercase),
          secrets.choice(string.digits), "!"]
    pw += [secrets.choice(alphabet) for _ in range(n - len(pw))]
    secrets.SystemRandom().shuffle(pw)
    return "".join(pw)


def random_local(n: int = 12) -> str:
    return "eva" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


class MailTmApi:
    """A mail.tm-style API. mode 'lab' accepts only a loopback http(s) base."""

    def __init__(self, base: str, mode: str = "temp_mail") -> None:
        parts = urlsplit(base)
        if mode == "lab":
            try:
                loop = ipaddress.ip_address(socket.gethostbyname(parts.hostname or "")).is_loopback
            except (OSError, ValueError):
                loop = False
            if not loop:
                raise MailError("lab mail API must be on a loopback address")
        elif parts.scheme != "https":
            raise MailError("temp_mail_api must be https")
        self.base = base.rstrip("/")
        self.host = parts.hostname
        self._open = urllib.request.build_opener(_NoRedirect).open

    def _call(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        url = self.base + path
        if urlsplit(url).hostname != self.host:
            raise MailError("mail API path left its host")
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._open(req, timeout=TIMEOUT) as r:
                raw = r.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise MailError(f"mail API {method} {path} answered {exc.code}") from None
        except (OSError, urllib.error.URLError) as exc:
            raise MailError(f"mail API {method} {path} failed: {exc}") from None
        if len(raw) > MAX_BYTES:
            raise MailError("mail API answer too large")
        return json.loads(raw) if raw.strip() else {}

    @staticmethod
    def _members(obj):
        if isinstance(obj, list):
            return obj
        if isinstance(obj, dict):
            return obj.get("hydra:member") or obj.get("member") or []
        return []

    def new_inbox(self) -> dict:
        domains = [d.get("domain") for d in self._members(self._call("GET", "/domains"))
                   if isinstance(d, dict) and d.get("domain") and d.get("isActive", True)]
        if not domains:
            raise MailError("mail API offered no domain")
        address = f"{random_local()}@{domains[0]}"
        password = random_password()
        self._call("POST", "/accounts", {"address": address, "password": password})
        tok = self._call("POST", "/token", {"address": address, "password": password})
        if not tok.get("token"):
            raise MailError("mail API gave no token")
        return {"address": address, "mailbox_password": password, "mailbox_token": tok["token"]}

    def messages(self, creds: dict) -> list[dict]:
        out = []
        for m in self._members(self._call("GET", "/messages", token=creds["mailbox_token"]))[:20]:
            mid = str(m.get("id", ""))
            if not mid or "/" in mid or "?" in mid:
                continue
            full = self._call("GET", f"/messages/{mid}", token=creds["mailbox_token"])
            html = full.get("html") or ""
            if isinstance(html, list):
                html = "\n".join(str(h) for h in html)
            frm = full.get("from") or {}
            out.append({"id": mid, "from": frm.get("address", "") if isinstance(frm, dict) else str(frm),
                        "to": creds["address"], "subject": str(full.get("subject", "")),
                        "date": str(full.get("createdAt", "")), "text": str(full.get("text") or ""),
                        "html": str(html)})
        return out


class ImapAlias:
    """Your platform alias, read from your own mailbox over IMAP SSL. Only
    messages whose To or Delivered-To is the exact alias Eva made are read."""

    def __init__(self, host: str, port: int, user: str, password: str, folder: str = "INBOX") -> None:
        if not user or not password:
            raise MailError("IMAP login missing: set the variables named in test_accounts.email in .env")
        self.host, self.port, self.user, self.password, self.folder = host, port, user, password, folder

    def messages(self, creds: dict) -> list[dict]:
        alias = creds["address"]
        if any(c in alias for c in '"\r\n\\'):
            raise MailError("bad alias")
        try:
            box = imaplib.IMAP4_SSL(self.host, self.port, timeout=TIMEOUT)
        except TypeError:  # Python before 3.9 had no timeout here
            box = imaplib.IMAP4_SSL(self.host, self.port)
        except OSError as exc:
            raise MailError(f"IMAP connect failed: {exc}") from None
        try:
            box.login(self.user, self.password)
            box.select(self.folder, readonly=True)
            typ, data = box.search(None, "TO", f'"{alias}"')
            if typ != "OK":
                raise MailError("IMAP search failed")
            ids = (data[0] or b"").split()[-20:]
            out = []
            for i in ids:
                typ, parts = box.fetch(i, "(RFC822)")
                if typ != "OK" or not parts or not isinstance(parts[0], tuple):
                    continue
                msg = email.message_from_bytes(parts[0][1][:MAX_BYTES], policy=email.policy.default)
                to = " ".join(str(msg.get_all(h) or "") for h in ("To", "Delivered-To", "X-Original-To")).lower()
                if alias.lower() not in to:
                    continue
                text = html = ""
                for part in msg.walk():
                    ct = part.get_content_type()
                    if ct == "text/plain" and not text:
                        text = part.get_content()
                    elif ct == "text/html" and not html:
                        html = part.get_content()
                out.append({"id": i.decode(), "from": str(msg.get("From", "")), "to": alias,
                            "subject": str(msg.get("Subject", "")), "date": str(msg.get("Date", "")),
                            "text": str(text), "html": str(html)})
            return out
        except imaplib.IMAP4.error as exc:
            raise MailError(f"IMAP error: {exc}") from None
        finally:
            try:
                box.logout()
            except Exception:  # noqa: BLE001 - closing only
                pass


def alias_address(template: str) -> str:
    return template.replace("{tag}", "eva" + secrets.token_hex(4))
