"""Egress gateway: the only thing in the harness that talks to a target.

Callers send a JSON description of a request to POST /v1/request. The gateway
checks it against scope.yaml, resolves and checks the address once, adds the
required headers and the named session's headers, waits for the per-host rate
limit, sends it without following redirects, stores the redacted request and
response as evidence, and returns a trimmed, redacted response with its
evidence ID.

It is not an open proxy: CONNECT and absolute-form proxy requests are refused.
The provider tunnel (POST /v1/provider/<name>/v1/messages) forwards model calls
to providers named in providers.yaml, injects the key and keeps its own spend
ledger (gateway-spend.db) as a backstop to the engine's cap check.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlsplit

from ..core.log import get_logger
from ..core.redact import Redactor, header_is_secret
from ..evidence.store import EvidenceStore
from ..sessions.store import SessionError, SessionStore
from .gate import ALLOW, decide, resolve_checked
from .model import Scope
from . import tunnel
from .ratelimit import RateLimiter

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_REQUEST_JSON = 10 * 1024 * 1024
RETURN_BODY_CHARS = 4000
TIMEOUT = 20

# Headers a caller may never set: hop-by-hop, framing, and anything carrying credentials.
_DROP = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
}


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a pre-checked IP, with SNI and certificate check for the hostname."""

    def __init__(self, ip: str, port: int, hostname: str, timeout: float) -> None:
        super().__init__(hostname, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip
        self._hostname = hostname

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._hostname)


class Gateway:
    def __init__(self, scope: Scope, program_dir: str, redactor: Redactor | None = None,
                 clock=time.monotonic, sleep=time.sleep, providers=None, providers_raw: dict | None = None,
                 keys: dict[str, str] | None = None) -> None:
        self.scope = scope
        self.providers = providers  # ProvidersConfig for the provider tunnel, or None
        self.providers_raw = providers_raw  # the same, as plain data for the engine (no secrets in it)
        self.keys = keys or {}  # provider keys from .env; injected by the tunnel, never sent to the engine
        self.program_dir = program_dir
        self.redactor = redactor or Redactor()
        for v in (keys or {}).values():
            self.redactor.add_secret(v)
        self.sessions = SessionStore(os.path.join(program_dir, "sessions"), self.redactor)
        self.evidence = EvidenceStore(os.path.join(program_dir, "evidence.db"), scope.program, self.redactor)
        self.log = get_logger(f"gateway.{scope.program}", self.redactor,
                              os.path.join(program_dir, "logs", "gateway.log"))
        self.limiter = RateLimiter(scope.rps_for, clock=clock, sleep=sleep)
        self.halted: str | None = None
        self._lock = threading.Lock()
        self.spend = None
        if providers is not None:
            from ..providers.spend import SpendLedger
            private = os.path.join(program_dir, ".gateway")  # masked in the engine container
            os.makedirs(private, exist_ok=True)
            self.spend = SpendLedger(os.path.join(private, "gateway-spend.db"))

    # ---- the one way out -------------------------------------------------
    def request(self, spec: dict) -> dict:
        method = str(spec.get("method", "GET")).upper()
        url = str(spec.get("url", ""))
        session = spec.get("session")
        caller_headers = spec.get("headers") or {}
        body = self._body(spec)

        with self._lock:
            halted = self.halted
        if halted:
            return self._refuse(method, url, "halted", f"gateway halted after a scope violation: {halted}")

        d = decide(self.scope, method, url)
        if d.verdict != ALLOW:
            if d.violation and self.scope.on_violation == "halt":
                with self._lock:
                    self.halted = d.reason
            return self._refuse(method, url, d.verdict, d.reason)

        ip, why = resolve_checked(d.host, d.port, self.scope.allow_private_addresses)
        if ip is None:
            return self._refuse(method, url, "refuse", why)

        headers: list[tuple[str, str]] = []
        dropped = []
        if not isinstance(caller_headers, dict):
            return self._refuse(method, url, "refuse", "headers must be a mapping")
        required_lower = {k.lower() for k in self.scope.required_headers}
        for k, v in caller_headers.items():
            if any(c in str(k) + str(v) for c in "\r\n\0") or not str(k).strip():
                return self._refuse(method, url, "refuse", "header names and values may not contain line breaks or NUL")
            kl = str(k).lower()
            if kl in _DROP or kl in required_lower or header_is_secret(kl) or kl.startswith("proxy-"):
                dropped.append(str(k))
                continue
            headers.append((str(k), str(v)))
        if session is not None:
            try:
                headers.extend(self.sessions.headers_for(str(session)).items())
            except SessionError as exc:
                return self._refuse(method, url, "refuse", str(exc))
        headers.extend(self.scope.required_headers.items())
        default_port = 443 if d.scheme == "https" else 80
        host_header = d.host if d.port == default_port else f"{d.host}:{d.port}"

        waited = self.limiter.acquire(f"{d.host}:{d.port}")
        parts = urlsplit(url)
        target = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
        started = time.monotonic()
        try:
            if d.scheme == "https":
                conn = _PinnedHTTPS(ip, d.port, d.host, TIMEOUT)
            else:
                conn = http.client.HTTPConnection(ip, d.port, timeout=TIMEOUT)
            conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            for k, v in headers:
                conn.putheader(k, v)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            truncated_store = len(data) > MAX_RESPONSE_BYTES
            data = data[:MAX_RESPONSE_BYTES]
            status = resp.status
            resp_headers = list(resp.getheaders())
            conn.close()
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            eid = self.evidence.record(
                session=session, method=method, url=url,
                req_headers=[("Host", host_header)] + headers, req_body=body,
                status=None, resp_headers=[], resp_body=None, elapsed_ms=elapsed,
                note=f"network error: {exc.__class__.__name__}: {exc}",
            )
            self.log.info("ERROR %s %s -> %s (%s)", method, url, exc, eid)
            return {"ok": False, "evidence_id": eid, "error": self.redactor.text(str(exc))}

        elapsed = int((time.monotonic() - started) * 1000)
        notes = []
        if truncated_store:
            notes.append(f"response larger than {MAX_RESPONSE_BYTES} bytes; stored truncated")
        if dropped:
            notes.append("caller headers dropped: " + ", ".join(dropped))
        redirect = None
        location = next((v for k, v in resp_headers if k.lower() == "location"), None)
        if 300 <= status < 400 and location:
            nxt = urljoin(url, location)
            rd = decide(self.scope, "GET", nxt)
            redirect = {"location": self.redactor.text(nxt), "followed": False,
                        "in_scope": rd.allowed, "reason": rd.reason}
            notes.append(f"redirect not followed to {nxt}: {rd.verdict}: {rd.reason}")

        eid = self.evidence.record(
            session=session, method=method, url=url,
            req_headers=[("Host", host_header)] + headers, req_body=body,
            status=status, resp_headers=resp_headers, resp_body=data,
            elapsed_ms=elapsed, note="; ".join(notes),
        )
        self.log.info("SENT %s %s session=%s -> %s %s (waited %.2fs)", method, url, session, status, eid, waited)
        stored = self.evidence.get(eid)
        text = stored["resp_body"] or ""
        return {
            "ok": True,
            "evidence_id": eid,
            "status": status,
            "headers": stored["resp_headers"],
            "body": text[:RETURN_BODY_CHARS],
            "body_truncated": len(text) > RETURN_BODY_CHARS,
            "body_note": stored["resp_body_note"],
            "redirect": redirect,
            "elapsed_ms": elapsed,
        }

    def _body(self, spec: dict) -> bytes | None:
        if spec.get("body_b64") is not None:
            return base64.b64decode(spec["body_b64"])
        if spec.get("body") is not None:
            return str(spec["body"]).encode("utf-8")
        return None

    def _refuse(self, method: str, url: str, verdict: str, reason: str) -> dict:
        gid = self.evidence.log_refusal(method, url, verdict, reason)
        self.log.info("REFUSED %s %s: %s: %s", method, url, verdict, reason)
        return {"ok": False, "refused": verdict, "reason": self.redactor.text(reason), "gate_log_id": gid}

    def close(self) -> None:
        self.evidence.close()
        if self.spend is not None:
            self.spend.close()
        for h in list(self.log.handlers):
            h.close()
            self.log.removeHandler(h)


def make_server(gw: Gateway, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "hackbot-gateway"
        sys_version = ""

        def log_message(self, fmt, *args):  # route through the redacting logger
            gw.log.info("http %s", fmt % args)

        def _json(self, code: int, obj: dict) -> None:
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _not_a_proxy(self) -> bool:
            if self.path.startswith("/"):
                return False
            gw.evidence.log_refusal(self.command, self.path, "deny", "proxy-style request refused")
            self._json(403, {"ok": False, "refused": "deny",
                             "reason": "this gateway is not an open proxy; use POST /v1/request"})
            return True

        def do_CONNECT(self):
            gw.evidence.log_refusal("CONNECT", self.path, "deny", "CONNECT refused; providers go through /v1/provider/<name>/")
            self._json(403, {"ok": False, "refused": "deny", "reason": "CONNECT is not allowed"})

        def do_GET(self):
            if self._not_a_proxy():
                return
            if self.path == "/v1/health":
                return self._json(200, {"ok": True, "program": gw.scope.program, "halted": gw.halted})
            if self.path == "/v1/providers":
                return self._json(200, {"providers": gw.providers_raw})
            if self.path.startswith("/v1/evidence?search="):
                from urllib.parse import unquote
                q = unquote(self.path.split("=", 1)[1])[:200]
                return self._json(200, {"results": gw.evidence.search(q)})
            if self.path.startswith("/v1/evidence/"):
                rec = gw.evidence.get(self.path.rsplit("/", 1)[1])
                return self._json(200 if rec else 404, rec or {"ok": False, "reason": "no such evidence"})
            self._json(404, {"ok": False, "reason": "not found"})

        def do_POST(self):
            if self._not_a_proxy():
                return
            if self.path.startswith("/v1/provider/"):
                rest = self.path[len("/v1/provider/"):]
                name, _, sub = rest.partition("/")
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if 0 < length <= tunnel.MAX_BODY else b""
                status, data, note = tunnel.forward(gw.providers, name, "/" + sub, self.headers, body, gw.keys,
                                                     gw.spend)
                gw.log.info("provider tunnel %s: %s", name, note)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if self.path != "/v1/request":
                return self._json(404, {"ok": False, "reason": "not found"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_REQUEST_JSON:
                return self._json(400, {"ok": False, "reason": "bad request size"})
            try:
                spec = json.loads(self.rfile.read(length))
                if not isinstance(spec, dict):
                    raise ValueError("not an object")
            except ValueError as exc:
                return self._json(400, {"ok": False, "reason": f"bad JSON: {exc}"})
            self._json(200, gw.request(spec))

        def _refuse_other(self):
            if self._not_a_proxy():
                return
            self._json(405, {"ok": False, "reason": "method not allowed"})

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse_other

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv
