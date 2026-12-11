"""Pure scope decisions. No network access happens here except the DNS check,
which is a separate function so the gateway can pin the address it checked."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from .model import Scope, normalize_path

ALLOW = "allow"
DENY = "deny"  # out of scope: a violation
REFUSE = "refuse"  # in scope but not allowed this way (method, address)
APPROVAL = "approval"  # in scope, method allowed, but a human must approve this one request


@dataclass
class Decision:
    verdict: str
    reason: str
    host: str = ""
    port: int = 0
    scheme: str = ""
    path: str = ""
    third_party: bool = False

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW

    @property
    def violation(self) -> bool:
        return self.verdict == DENY


def split_url(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"only http and https URLs are allowed, got {scheme!r}")
    if parts.username or parts.password:
        raise ValueError("URLs with credentials are not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("URL has no host")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    return scheme, host, port, path


def decide(scope: Scope, method: str, url: str) -> Decision:
    method = method.upper()
    try:
        scheme, host, port, path = split_url(url)
    except ValueError as exc:
        return Decision(DENY, f"bad URL: {exc}")

    base = dict(host=host, port=port, scheme=scheme, path=path)

    _, path_err = normalize_path(path)
    if path_err:
        return Decision(DENY, path_err, **base)

    excluded = scope.excluded(host, port, path)
    if excluded is not None:
        what = excluded.host.pattern + (f" paths {excluded.paths}" if excluded.paths else "")
        return Decision(DENY, f"{host}{path} is out of scope (out_of_scope: {what})", **base)

    rule = next((h for h in scope.hosts if h.matches(host, port)), None)
    if rule is None:
        tp = next((t for t in scope.third_party if t.host.matches(host, port)), None)
        if tp is None:
            return Decision(DENY, f"host {host}:{port} is not in scope", **base)
        if tp.policy == "deny":
            return Decision(DENY, f"third-party host {host} is denied by policy", third_party=True, **base)
        if method not in ("GET", "HEAD"):
            return Decision(REFUSE, f"third-party host {host} is read-only (GET, HEAD)", third_party=True, **base)
        return Decision(ALLOW, f"third-party host {host} allowed read-only", third_party=True, **base)

    ok, why = (rule.paths or scope.paths).permits(path)
    if not ok:
        return Decision(DENY, why, **base)

    if method not in scope.allowed_methods:
        return Decision(REFUSE, f"method {method} is not allowed by scope.yaml", **base)
    if method in scope.need_approval:
        # The gateway holds it until a human approves this exact request
        # (scope/approvals.py), or an auto_approve rule in scope.yaml covers it.
        return Decision(APPROVAL, f"method {method} needs your approval", **base)

    return Decision(ALLOW, f"{host}:{port} in scope; {why}", **base)


def resolve_checked(host: str, port: int, allow_private: bool) -> tuple[str | None, str]:
    """Resolve host once and check the address. Returns (ip, reason).
    The gateway connects to exactly this ip, so DNS cannot change it in between."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return None, f"DNS lookup failed for {host}: {exc}"
    for info in infos:
        ip = info[4][0]
        addr = ipaddress.ip_address(ip)
        special = (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
        if special and not allow_private:
            return None, f"{host} resolves to non-public address {ip}; blocked (allow_private_addresses is false)"
        return ip, "ok"
    return None, f"no address for {host}"
