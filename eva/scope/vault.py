"""Placeholders for secrets, so agents and the browser never hold a real one.

When a response carries a credential (a Set-Cookie value, a token in JSON, a
JWT, a bearer token) and the caller asked for vault mode, the gateway stores
the real value here and hands back a placeholder such as
EVASECRET_3f2a9c0b1d4e5f60. When a later request through the gateway contains
that placeholder, the gateway puts the real value back, but only:

  * after the scope gate allowed the request,
  * for a host in scope.yaml's hosts (never a third-party host), and
  * for the host that issued the secret (secrets Eva made itself, such as a
    test account's password or a code from a verification mail, work on any
    in-scope host).

Links from verification mail become https://<host>/__eva_link/EVALINK_<hex>;
the gateway swaps in the real link before the scope check, so the real link
must be in scope too.

The file lives in sessions/.vault.json: only the gateway reads sessions/.
Every value is registered with the redactor, so evidence and logs show
[REDACTED], never the value.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
from urllib.parse import urlsplit

from ..core.redact import _BEARER, _FORM_KV, _JSON_KV, _JWT, MASK, Redactor

PLACEHOLDER = re.compile(r"EVASECRET_[0-9a-f]{16}")
LINK = re.compile(r"/__eva_link/(EVALINK_[0-9a-f]{16})")
ANY_HOST = ""


class Vault:
    def __init__(self, path: str, redactor: Redactor) -> None:
        self.path = path
        self.redactor = redactor
        self._lock = threading.Lock()
        self._items: dict[str, dict] = {}
        self._by_value: dict[tuple[str, str], str] = {}
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    self._items = json.load(fh)
            except (OSError, ValueError):
                self._items = {}
        for ph, it in self._items.items():
            self.redactor.add_secret(it["value"])
            self._by_value[(it["value"], it.get("host", ""))] = ph

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._items, fh)
        os.replace(tmp, self.path)

    # ---- storing ----------------------------------------------------------
    def put(self, value: str, kind: str, host: str = ANY_HOST) -> str:
        value = str(value)
        if PLACEHOLDER.fullmatch(value):
            return value
        host = host.lower()
        with self._lock:
            ph = self._by_value.get((value, host))
            if ph:
                return ph
            ph = "EVASECRET_" + secrets.token_hex(8)
            self._items[ph] = {"value": value, "kind": kind, "host": host}
            self._by_value[(value, host)] = ph
            self._save()
        self.redactor.add_secret(value)
        return ph

    def put_link(self, url: str) -> str:
        parts = urlsplit(url)
        with self._lock:
            ph = "EVALINK_" + secrets.token_hex(8)
            self._items[ph] = {"value": url, "kind": "link", "host": (parts.hostname or "").lower()}
            self._save()
        self.redactor.add_secret(url)
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{parts.hostname}{port}/__eva_link/{ph}"

    def kind(self, ph: str) -> str | None:
        it = self._items.get(ph)
        return it["kind"] if it else None

    # ---- restoring (gateway, after the scope gate) -----------------------------
    def resolve_link(self, url: str) -> str | None:
        m = LINK.search(urlsplit(url).path or "")
        if not m:
            return None
        it = self._items.get(m.group(1))
        if not it or it["kind"] != "link":
            return None
        if (urlsplit(url).hostname or "").lower() != it["host"]:
            return None
        return it["value"]

    def restore(self, text: str, host: str) -> tuple[str, int]:
        """Put real values back for placeholders this host may receive."""
        if not text or "EVASECRET_" not in text:
            return text, 0
        host = host.lower()
        used = 0

        def sub(m):
            nonlocal used
            it = self._items.get(m.group(0))
            if not it or it["kind"] == "link" or it["host"] not in (ANY_HOST, host):
                return m.group(0)
            used += 1
            return it["value"]

        return PLACEHOLDER.sub(sub, text), used

    def has_placeholder(self, text: str) -> bool:
        return any(m.group(0) in self._items for m in PLACEHOLDER.finditer(text or ""))

    # ---- protecting (responses in vault mode) ----------------------------------
    def protect_text(self, text: str, host: str) -> str:
        """Swap credentials in a response for placeholders; mask other known secrets."""
        if not text:
            return text

        def keep(v: str) -> bool:
            return bool(PLACEHOLDER.fullmatch(v)) or v == MASK or len(v) < 6

        def jwt(m):
            return m.group(0) if keep(m.group(0)) else self.put(m.group(0), "jwt", host)

        def json_kv(m):
            whole = m.group(0)
            prefix = m.group(1)
            val = whole[len(prefix) + 1:-1]
            if keep(val) or "\\" in val:
                return whole
            return prefix + '"' + self.put(val, "token", host) + '"'

        def bearer(m):
            scheme, _, val = m.group(0).partition(" ")
            val = val.strip()
            return m.group(0) if keep(val) else scheme + " " + self.put(val, "token", host)

        def form(m):
            val = m.group(2)
            return m.group(0) if keep(val) else m.group(1) + self.put(val, "token", host)

        out = _JWT.sub(jwt, text)
        out = _JSON_KV.sub(json_kv, out)
        out = _BEARER.sub(bearer, out)
        out = _FORM_KV.sub(form, out)
        # Secrets the gateway knows from elsewhere (your sessions, provider keys) stay masked.
        mine = {it["value"] for it in self._items.values()}
        for s in self.redactor._known():  # noqa: SLF001 - same package
            if s not in mine and s in out:
                out = out.replace(s, MASK)
        return out

    def protect_header(self, name: str, value: str, host: str) -> str:
        n = name.lower()
        if n == "set-cookie":
            first, sep, rest = value.partition(";")
            if "=" in first:
                k, v = first.split("=", 1)
                v = v.strip()
                if v and not PLACEHOLDER.fullmatch(v):
                    v = self.put(v, "cookie", host)
                return f"{k.strip()}={v}{sep}{rest}"
            return value
        if n in ("authorization", "proxy-authorization"):
            return self.redactor.header_value(name, value)
        return self.protect_text(value, host)
