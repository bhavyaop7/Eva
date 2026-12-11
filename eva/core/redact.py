"""Redaction applied before anything is written to evidence, logs or events.

Masks cookies, Authorization and other credential headers, token-like fields in
JSON, form and query strings, JWTs, common API key formats, and the exact values
of known secrets (session tokens registered by the gateway).
"""

from __future__ import annotations

import re
import threading

MASK = "[REDACTED]"

# Header names that always carry credentials.
_ALWAYS_SECRET_HEADERS = {
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
}

# Any header whose name contains one of these words is treated as secret.
_SECRET_HEADER_WORDS = ("token", "secret", "apikey", "api-key", "api_key", "session", "auth", "password")

_KEYWORDS = (
    r"token|secret|password|passwd|pwd|api[_-]?key|apikey|session[_-]?id|sessionid|"
    r"private[_-]?key|client[_-]?secret|authorization|cookie|credential|sid"
)

# "access_token": "value"  ->  "access_token": "[REDACTED]"
_JSON_KV = re.compile(
    r'("(?:[^"\\]{0,64}?(?:' + _KEYWORDS + r')[^"\\]{0,64}?)"\s*:\s*)"(?:[^"\\]|\\.)*"',
    re.IGNORECASE,
)
# "access_token": 12345 (non-string scalar)
_JSON_KV_SCALAR = re.compile(
    r'("(?:[^"\\]{0,64}?(?:' + _KEYWORDS + r')[^"\\]{0,64}?)"\s*:\s*)(-?\d[\d.eE+-]*)',
    re.IGNORECASE,
)
# Model usage counters are numbers, not credentials; their names only contain
# the word "token". Exact names only, and only for numeric values.
_USAGE_COUNTERS = re.compile(
    r'^"(?:input|output|total|max|cache_creation_input|cache_read_input)_tokens"\s*:\s*$', re.IGNORECASE)
# token=value in query strings and form bodies
_FORM_KV = re.compile(
    r"((?:^|[?&;\s])[\w.\-\[\]]*?(?:" + _KEYWORDS + r")[\w.\-\[\]]*=)([^&;\s\"']+)",
    re.IGNORECASE,
)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_BEARER = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_KEY_SHAPES = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]


def header_is_secret(name: str) -> bool:
    n = name.strip().lower()
    if n in _ALWAYS_SECRET_HEADERS:
        return True
    return any(w in n for w in _SECRET_HEADER_WORDS)


class Redactor:
    """Thread-safe redactor. Register exact secret values with add_secret()."""

    def __init__(self, secrets: list[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        for s in secrets or []:
            self.add_secret(s)

    def add_secret(self, value: str) -> None:
        if value is None:
            return
        value = str(value)
        if len(value) < 6:
            # Too short to replace safely everywhere; header/field rules still apply.
            return
        with self._lock:
            self._secrets.add(value)

    def _known(self) -> list[str]:
        with self._lock:
            return sorted(self._secrets, key=len, reverse=True)

    def text(self, value: str) -> str:
        """Redact free text: bodies, URLs, log lines."""
        if not value:
            return value
        out = value
        for s in self._known():
            if s in out:
                out = out.replace(s, MASK)
        out = _JWT.sub(MASK, out)
        for pat in _KEY_SHAPES:
            out = pat.sub(MASK, out)
        out = _BEARER.sub(lambda m: m.group(1) + " " + MASK, out)
        out = _JSON_KV.sub(lambda m: m.group(1) + '"' + MASK + '"', out)
        out = _JSON_KV_SCALAR.sub(
            lambda m: m.group(0) if _USAGE_COUNTERS.match(m.group(1)) else m.group(1) + '"' + MASK + '"', out)
        out = _FORM_KV.sub(lambda m: m.group(1) + MASK, out)
        return out

    def header_value(self, name: str, value: str) -> str:
        n = name.strip().lower()
        if n == "cookie":
            parts = []
            for p in value.split(";"):
                if "=" in p:
                    k = p.split("=", 1)[0].strip()
                    parts.append(k + "=" + MASK)
                elif p.strip():
                    parts.append(MASK)
            return "; ".join(parts)
        if n == "set-cookie":
            first, _, rest = value.partition(";")
            k = first.split("=", 1)[0].strip() if "=" in first else ""
            attrs = self.text(rest)
            return (k + "=" if k else "") + MASK + (";" + attrs if rest else "")
        if n in ("authorization", "proxy-authorization"):
            scheme = value.split(" ", 1)[0] if " " in value else ""
            return (scheme + " " if scheme else "") + MASK
        if header_is_secret(name):
            return MASK
        return self.text(value)

    def headers(self, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
        return [(k, self.header_value(k, v)) for k, v in headers]
