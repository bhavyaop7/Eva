"""Forward-proxy mode of the gateway, for the toolbox.

The toolbox container runs real security tools (curl, httpx, katana, nuclei,
sqlmap, ffuf, a browser). It sits on a Docker network with no route out; its
only exit is this listener, set as HTTP_PROXY and HTTPS_PROXY. Every request a
tool makes is turned into the same request description the engine sends to
POST /v1/request, and goes through Gateway.request(): scope check, your go,
approvals for state-changing methods, the per-host rate limit, required
headers, sessions and evidence. Nothing about a proxied request is checked
less than a request from the engine.

- CONNECT host:port is allowed only when https://host:port/ passes the scope
  check. The gateway then answers TLS itself with a certificate from its own CA
  (see mitm.py), reads each request inside the tunnel and checks it in full.
- Plain http:// requests come in absolute form and are checked the same way.
- Requests go out in vault mode: credentials in responses come back as
  placeholders that work only through this gateway, never as real values.
- A tool picks one of your sessions with the header X-Eva-Session: <label>, and
  sends an approval you gave with X-Eva-Approval: <id>. Both are removed before
  the request leaves.
- A refused request gets a 403 whose body says why; one waiting for you gets a
  403 with the approval id. Nothing is retried around a refusal.
- Accept-Encoding is removed so responses arrive uncompressed and the vault can
  find credentials in them.
- http://eva-gateway.accounts/ is answered by the gateway itself: test accounts with a
  temp-mail inbox, under the same rules as EVA's own (only when scope.yaml allows
  account creation, never past test_accounts.max_accounts, each one in the evidence
  database). Passwords and codes come back as placeholders that only work through this
  gateway; mail links come back as in-scope placeholder links.
    POST /new            {"purpose": "..."}  -> account_id, email, password placeholder
    GET  /inbox/<id>     the account's mail, digested (no real links or codes)
    POST /mark/<id>      {"status": "...", "session_label": "..."}
- http://eva-gateway.kb/ is answered by the gateway too: read-only search of EVA's
  knowledge base (payloads, cheat sheets, skill pages, disclosed report titles), marked
  as reference text that is never evidence.
    GET /search?q=TEXT&class=BUG_CLASS&tech=TECH&source=SOURCE&limit=N
    GET /entry/<id>
"""

from __future__ import annotations

import base64
import socket
import socketserver
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .gate import decide
from .mitm import CertAuthority, CertError

MAX_BODY = 10 * 1024 * 1024
PROBE_HOST = "eva-gateway.probe"
PROBE_BODY = "eva-proxy-ok"
ACCOUNTS_HOST = "eva-gateway.accounts"
KB_HOST = "eva-gateway.kb"
TUNNEL_TIMEOUT = 120
EVA_HEADERS = {"x-eva-session", "x-eva-approval", "x-eva-why"}
_HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate",
        "te", "trailer", "transfer-encoding", "upgrade", "content-length", "host", "accept-encoding"}
_RESP_DROP = {"connection", "keep-alive", "transfer-encoding", "content-length", "proxy-connection",
              "content-encoding", "upgrade", "trailer"}


def _read_chunked(rfile) -> bytes:
    out = bytearray()
    while True:
        line = rfile.readline(1024)
        if not line:
            raise ValueError("chunked body ended early")
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            while rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                pass
            return bytes(out)
        if len(out) + size > MAX_BODY:
            raise ValueError("request body too large")
        out += rfile.read(size)
        rfile.readline(4)


def authority_for(gw) -> CertAuthority:
    """The program's CA: private half in .gateway/ca, public half in toolbox/eva-ca.crt.
    Limited to the scope's in-scope and read-only third-party domains where it can be."""
    import ipaddress
    import os

    patterns = [h.pattern for h in gw.scope.hosts]
    patterns += [t.host.pattern for t in gw.scope.third_party if t.policy == "read"]

    def is_ip(p: str) -> bool:
        try:
            ipaddress.ip_address(p.strip("[]"))
            return True
        except ValueError:
            return False

    return CertAuthority(os.path.join(gw.program_dir, ".gateway", "ca"),
                         os.path.join(gw.program_dir, "toolbox"), patterns,
                         ip_hosts=any(is_ip(p) for p in patterns))


def make_proxy_server(gw, ca: CertAuthority, host: str = "127.0.0.1", port: int = 0,
                      origin: str = "toolbox") -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "eva-gateway-proxy"
        sys_version = ""
        timeout = TUNNEL_TIMEOUT
        _tunnel: tuple[str, int] | None = None

        def log_message(self, fmt, *args):
            gw.log.info("proxy %s", fmt % args)

        def _send(self, code: int, body: bytes, headers=(), reason: str | None = None) -> None:
            self.send_response(code, reason)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _refuse(self, code: int, verdict: str, reason: str, extra=()) -> None:
            body = (f"EVA gateway refused this request ({verdict}): {reason}\n").encode("utf-8", "replace")
            self._send(code, body, [("Content-Type", "text/plain; charset=utf-8"), ("X-Eva-Refused", verdict),
                                    *extra])

        # ---- CONNECT: check the host, then terminate TLS with our own certificate ----
        def do_CONNECT(self):
            if self._tunnel is not None:
                return self._refuse(400, "refuse", "CONNECT inside a tunnel")
            hostport = self.path
            host, _, port_s = hostport.rpartition(":")
            host = host.strip("[]")
            try:
                port = int(port_s)
            except ValueError:
                return self._refuse(400, "refuse", "CONNECT needs host:port")
            url = f"https://{host}:{port}/" if port != 443 else f"https://{host}/"
            d = decide(gw.scope, "GET", url)
            if not d.allowed and d.verdict != "approval":
                gw.evidence.log_refusal("CONNECT", hostport, d.verdict, d.reason)
                gw.log.info("REFUSED CONNECT %s: %s", hostport, d.reason)
                if d.violation and gw.scope.on_violation == "halt":
                    with gw._lock:
                        gw.halted = d.reason
                return self._refuse(403, d.verdict, d.reason)
            try:
                ctx = ca.context_for(host)
            except CertError as exc:
                return self._refuse(502, "refuse", str(exc))
            self.send_response(200, "Connection established")
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.flush()
            try:
                tls = ctx.wrap_socket(self.connection, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                gw.log.info("proxy TLS handshake with the tool failed for %s: %s", hostport, exc)
                self.close_connection = True
                return
            tls.settimeout(TUNNEL_TIMEOUT)
            self.connection = tls
            self.rfile = tls.makefile("rb", -1)
            self.wfile = socketserver._SocketWriter(tls)
            self._tunnel = (host, port)
            self.close_connection = False  # handle() goes on reading requests inside the tunnel

        # ---- every other method: rebuild the URL, then the full gateway check ----
        def _proxy(self):
            if self._tunnel is not None:
                if not self.path.startswith("/"):
                    return self._refuse(400, "refuse", "requests inside a tunnel must use a path")
                host, port = self._tunnel
                url = f"https://{host}{'' if port == 443 else f':{port}'}{self.path}"
            else:
                parts = urlsplit(self.path)
                if parts.scheme == "http" and parts.hostname == PROBE_HOST:
                    # answered here, nothing is contacted: lets the sandbox check its route to us
                    return self._send(200, PROBE_BODY.encode(), [("Content-Type", "text/plain")])
                if parts.scheme == "http" and parts.hostname == ACCOUNTS_HOST:
                    return self._accounts(parts.path)
                if parts.scheme == "http" and parts.hostname == KB_HOST:
                    return self._kb(parts.path, parts.query)
                if parts.scheme != "http" or not parts.netloc:
                    return self._refuse(400, "refuse",
                                        "send plain-HTTP requests in absolute form, and HTTPS through CONNECT")
                url = self.path
            try:
                if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                    body = _read_chunked(self.rfile)
                else:
                    length = int(self.headers.get("Content-Length") or 0)
                    if length < 0 or length > MAX_BODY:
                        return self._refuse(413, "refuse", "request body too large")
                    body = self.rfile.read(length) if length else None
            except ValueError as exc:
                self.close_connection = True
                return self._refuse(400, "refuse", str(exc))

            headers: dict[str, str] = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in _HOP or kl in EVA_HEADERS or kl.startswith("proxy-"):
                    continue
                headers[k] = f"{headers[k]}, {v}" if k in headers else v
            spec = {"method": self.command, "url": url, "headers": headers, "vault": True,
                    "full_body": True, "origin": origin}
            if self.headers.get("X-Eva-Session"):
                spec["session"] = self.headers["X-Eva-Session"].strip()
            if self.headers.get("X-Eva-Approval"):
                spec["approval_id"] = self.headers["X-Eva-Approval"].strip()
            if self.headers.get("X-Eva-Why"):
                spec["why"] = self.headers["X-Eva-Why"][:300]
            if body:
                spec["body_b64"] = base64.b64encode(body).decode("ascii")

            res = gw.request(spec)
            if res.get("pending_approval"):
                aid = res["pending_approval"]
                return self._refuse(403, "approval", res.get("reason", "waiting for your approval")
                                    + f". When it is approved, send the same request again with the header "
                                      f"X-Eva-Approval: {aid}", [("X-Eva-Approval-Needed", aid)])
            if res.get("refused"):
                return self._refuse(403, res["refused"], res.get("reason", ""))
            if not res.get("ok"):
                return self._refuse(502, "network", res.get("error", "upstream error"),
                                    [("X-Eva-Evidence", str(res.get("evidence_id", "")))])
            data = base64.b64decode(res["body_b64"]) if res.get("body_b64") is not None else b""
            out = [(k, v) for k, v in res.get("headers", []) if k.lower() not in _RESP_DROP]
            out.append(("X-Eva-Evidence", str(res.get("evidence_id", ""))))
            self._send(int(res["status"]), data, out)

        # ---- test accounts (answered by the gateway; nothing else is contacted here) ----
        def _accounts(self, path: str):
            import json as _json
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length < 0 or length > 64 * 1024:
                    return self._refuse(413, "refuse", "body too large")
                raw = self.rfile.read(length) if length else b""
                body = _json.loads(raw.decode("utf-8")) if raw.strip() else {}
                if not isinstance(body, dict):
                    raise ValueError("send a JSON object")
            except (ValueError, UnicodeDecodeError) as exc:
                return self._refuse(400, "refuse", f"bad request body: {exc}")
            seg = [p for p in path.split("/") if p]
            if self.command == "POST" and seg == ["new"]:
                res = gw.mail({"op": "new_account", "purpose": str(body.get("purpose") or "auth testing")[:200]})
            elif self.command == "GET" and len(seg) == 2 and seg[0] == "inbox":
                res = gw.mail({"op": "inbox", "account_id": seg[1]})
            elif self.command == "POST" and len(seg) == 2 and seg[0] == "mark":
                res = gw.mail({"op": "mark", "account_id": seg[1], "status": str(body.get("status") or ""),
                               "session_label": body.get("session_label")})
            elif self.command == "GET" and not seg:
                ta = gw.scope.test_accounts
                res = {"ok": True, "create_allowed": ta.create_allowed, "max_accounts": ta.max_accounts,
                       "used": gw.accounts.count() if ta.create_allowed else 0,
                       "signup_path": ta.signup_path, "login_path": ta.login_path,
                       "endpoints": ["POST /new", "GET /inbox/<account_id>", "POST /mark/<account_id>"]}
            else:
                return self._refuse(404, "refuse", "unknown accounts endpoint; GET / lists them")
            gw.log.info("proxy accounts %s %s -> %s", self.command, path,
                        "ok" if res.get("ok") else res.get("reason") or res.get("error"))
            code = 200 if res.get("ok") else 403 if res.get("refused") else 400
            data = _json.dumps(res).encode("utf-8")
            extra = [("X-Eva-Refused", res["refused"])] if res.get("refused") else []
            return self._send(code, data, [("Content-Type", "application/json"), *extra])

        # ---- knowledge base (answered by the gateway; read only) ----
        def _kb(self, path: str, query: str):
            import json as _json
            from urllib.parse import parse_qsl as _pq
            from ..kb.lookup import kb_path, log_path, lookup
            if self.command not in ("GET", "HEAD"):
                return self._refuse(405, "refuse", "the knowledge base is read only: use GET")
            seg = [p for p in path.split("/") if p]
            params = dict(_pq(query, keep_blank_values=True))
            if not seg:
                op = "about"
            elif seg == ["search"]:
                op = "search"
            elif seg == ["top"]:
                op = "top"
            elif len(seg) == 2 and seg[0] in ("entry", "read"):
                op = seg[0]
                params = {**params, "id": seg[1]}
            else:
                return self._refuse(404, "refuse", "unknown knowledge-base endpoint; GET / lists them")
            res = lookup(kb_path(gw.program_dir), op, params, log_file=log_path(gw.program_dir))
            gw.log.info("proxy kb %s %s -> %s", op, path, "ok" if res.get("ok") else res.get("error"))
            data = _json.dumps(res).encode("utf-8")
            code = 200 if res.get("ok") else 404 if res.get("error") == "no such entry" else 400
            return self._send(code, data,
                              [("Content-Type", "application/json")])

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _proxy

        def finish(self):
            try:
                super().finish()
            finally:
                if self._tunnel is not None:  # the TLS socket replaced the one socketserver closes
                    try:
                        self.connection.close()
                    except OSError:
                        pass

        def handle_one_request(self):
            try:
                super().handle_one_request()
            except (ssl.SSLError, socket.timeout, ConnectionError):
                self.close_connection = True

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv
