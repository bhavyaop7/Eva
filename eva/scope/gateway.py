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
import ipaddress
import json
import os
import re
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
from ..evidence.store import _is_text
from .approvals import ApprovalBook
from .gate import ALLOW, APPROVAL, decide, resolve_checked
from .golive import GoGate, scope_sha256
from .vault import Vault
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

    def __init__(self, ip: str, port: int, hostname: str, timeout: float, cafile: str | None = None) -> None:
        super().__init__(hostname, port, timeout=timeout, context=ssl.create_default_context(cafile=cafile))
        self._ip = ip
        self._hostname = hostname

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._hostname)


ANON_WRITES_PER_PATH = 10
_ID_SEG = re.compile(r"^(?:[0-9]{1,20}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                     r"|[0-9a-fA-F]{16,64})$")


_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
_ID_KEY = re.compile(r"(?:^|_)id$|[a-z]Id$|^ids?$")


def json_id_values(body: str) -> set[str]:
    """Values under id-like keys anywhere in a JSON body (what a create or the
    session-health page hands back as the object's or the user's id)."""
    out: set[str] = set()
    if not body or body.lstrip()[:1] not in ("{", "["):
        return out
    try:
        data = json.loads(body)
    except ValueError:
        return out

    def walk(o, depth=0):
        if depth > 8:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                if _ID_KEY.search(str(k)) and isinstance(v, (str, int)) and not isinstance(v, bool):
                    out.add(str(v))
                else:
                    walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o[:200]:
                walk(v, depth + 1)
    walk(data)
    return out


def object_ids(path: str, body: str) -> list[str]:
    """Id-like values a write refers to: path segments that look like ids, and
    JSON body values under keys ending in id (id, user_id, noteId ...)."""
    out = [seg for seg in path.split("/") if seg and _ID_SEG.match(seg)]
    if body and body.lstrip()[:1] in ("{", "["):
        try:
            data = json.loads(body)
        except ValueError:
            data = None

        def walk(o, depth=0):
            if depth > 6:
                return
            if isinstance(o, dict):
                for k, v in o.items():
                    if re.search(r"(?:^|_)id$|[a-z]Id$|^ids?$", str(k)) and isinstance(v, (str, int)) \
                            and not isinstance(v, bool) and _ID_SEG.match(str(v)):
                        out.append(str(v))
                    elif isinstance(v, list) and re.search(r"(?:^|_)ids$|[a-z]Ids$", str(k)):
                        out.extend(str(x) for x in v[:20] if isinstance(x, (str, int)) and _ID_SEG.match(str(x)))
                    else:
                        walk(v, depth + 1)
            elif isinstance(o, list):
                for v in o[:50]:
                    walk(v, depth + 1)
        walk(data)
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


class Gateway:
    def __init__(self, scope: Scope, program_dir: str, redactor: Redactor | None = None,
                 clock=time.monotonic, sleep=time.sleep, providers=None, providers_raw: dict | None = None,
                 keys: dict[str, str] | None = None, env: dict[str, str] | None = None,
                 upstream_cafile: str | None = None, alert_env: dict[str, str] | None = None) -> None:
        self.scope = scope
        self.alert_env = alert_env or {}  # phone alert tokens from .env (eva/alerts.py); never sent anywhere else
        # Tests only: trust a lab's own CA for upstream HTTPS. None means the system store.
        self.upstream_cafile = upstream_cafile
        self.providers = providers  # ProvidersConfig for the provider tunnel, or None
        self.providers_raw = providers_raw  # the same, as plain data for the engine (no secrets in it)
        self.keys = keys or {}  # provider keys from .env; injected by the tunnel, never sent to the engine
        self.program_dir = program_dir
        self.redactor = redactor or Redactor()
        for v in (keys or {}).values():
            self.redactor.add_secret(v)
        from ..alerts import SECRET_VARS
        for k in SECRET_VARS:
            if self.alert_env.get(k):
                self.redactor.add_secret(self.alert_env[k])
        self.sessions = SessionStore(os.path.join(program_dir, "sessions"), self.redactor)
        self.evidence = EvidenceStore(os.path.join(program_dir, "evidence.db"), scope.program, self.redactor)
        self.log = get_logger(f"gateway.{scope.program}", self.redactor,
                              os.path.join(program_dir, "logs", "gateway.log"))
        self.limiter = RateLimiter(scope.rps_for, clock=clock, sleep=sleep)
        self.halted: str | None = None
        self._lock = threading.Lock()
        self.spend = None
        private = os.path.join(program_dir, ".gateway")  # masked in the engine container
        os.makedirs(private, exist_ok=True)
        if providers is not None:
            from ..providers.spend import SpendLedger
            self.spend = SpendLedger(os.path.join(private, "gateway-spend.db"))
        self.vault = Vault(os.path.join(program_dir, "sessions", ".vault.json"), self.redactor)
        self.approvals = ApprovalBook(os.path.join(private, "approvals"), self.redactor, scope.approval)
        scope_file = os.path.join(program_dir, "scope.yaml")
        self.go = GoGate(private, scope_sha256(scope_file) if os.path.exists(scope_file) else "",
                         auto=scope.start == "auto")
        self.env = env or {}
        for v in self.env.values():
            if v and len(v) >= 4:
                self.redactor.add_secret(v)
        self._accounts = None
        self._write_uses: dict = {}

    # ---- the one way out -------------------------------------------------
    def request(self, spec: dict) -> dict:
        method = str(spec.get("method", "GET")).upper()
        url = str(spec.get("url", ""))
        session = spec.get("session")
        caller_headers = spec.get("headers") or {}
        vault_mode = bool(spec.get("vault"))
        full_body = bool(spec.get("full_body"))
        try:
            body = self._body(spec)
        except ValueError:
            return self._refuse(method, url, "refuse", "body_b64 is not valid base64")
        approval_note = ""

        with self._lock:
            halted = self.halted
        if halted:
            return self._refuse(method, url, "halted", f"gateway halted after a scope violation: {halted}")

        # A link from a verification mail: swap in the real link, then check it like any URL.
        if "/__eva_link/" in url:
            real = self.vault.resolve_link(url)
            if real is None:
                return self._refuse(method, url, "refuse", "unknown or foreign mail link placeholder")
            url = real

        d = decide(self.scope, method, url)
        if d.verdict not in (ALLOW, APPROVAL):
            if d.violation and self.scope.on_violation == "halt":
                with self._lock:
                    self.halted = d.reason
            return self._refuse(method, url, d.verdict, d.reason)

        # Placeholders become real values only for in-scope (not third-party) hosts.
        if not d.third_party:
            url, _ = self.vault.restore(url, d.host)
            if url != str(spec.get("url", "")) and "/__eva_link/" not in str(spec.get("url", "")):
                d2 = decide(self.scope, method, url)
                if d2.verdict not in (ALLOW, APPROVAL):
                    return self._refuse(method, url, d2.verdict, d2.reason)
            if body is not None and b"EVASECRET_" in body:
                restored, _ = self.vault.restore(body.decode("utf-8", "replace"), d.host)
                body = restored.encode("utf-8")

        ip, why = resolve_checked(d.host, d.port, self.scope.allow_private_addresses)
        if ip is None:
            return self._refuse(method, url, "refuse", why)
        if not ipaddress.ip_address(ip).is_private and not ipaddress.ip_address(ip).is_loopback:
            live, why = self.go.live_allowed()
            if not live:
                return self._refuse(method, url, "refuse", why)

        # State-changing methods: an approval you gave for this exact request,
        # or an auto_approve rule in scope.yaml. Checked last, so you are never
        # asked about a request the gateway would refuse anyway.
        if d.verdict == APPROVAL:
            ok, why = self._approved(spec, method, url, d.reason)
            if ok is None:
                return why  # pending: tells the caller how to get it approved
            if not ok:
                return self._refuse(method, url, "refuse", why)
            approval_note = why

        headers: list[tuple[str, str]] = []
        dropped = []
        if not isinstance(caller_headers, dict):
            return self._refuse(method, url, "refuse", "headers must be a mapping")
        required_lower = {k.lower() for k in self.scope.required_headers}
        for k, v in caller_headers.items():
            if any(c in str(k) + str(v) for c in "\r\n\0") or not str(k).strip():
                return self._refuse(method, url, "refuse", "header names and values may not contain line breaks or NUL")
            kl = str(k).lower()
            if kl in _DROP or kl in required_lower or kl.startswith("proxy-"):
                dropped.append(str(k))
                continue
            if header_is_secret(kl):
                # A credential header is kept only when it carries placeholders this
                # gateway issued (vault mode); the real values go in here.
                if not d.third_party and self.vault.has_placeholder(str(v)):
                    v, _ = self.vault.restore(str(v), d.host)
                else:
                    dropped.append(str(k))
                    continue
            elif not d.third_party and "EVASECRET_" in str(v):
                v, _ = self.vault.restore(str(v), d.host)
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
                conn = _PinnedHTTPS(ip, d.port, d.host, TIMEOUT, self.upstream_cafile)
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
        if approval_note:
            notes.append(approval_note)
        if spec.get("origin"):
            notes.append(f"sent for {str(spec['origin'])[:40]}")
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
        if vault_mode and not d.third_party:
            return self._vault_response(d.host, eid, status, resp_headers, data, redirect, elapsed, full_body)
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

    def _vault_response(self, host: str, eid: str, status: int, resp_headers, data: bytes, redirect, elapsed,
                        full_body: bool) -> dict:
        """Vault mode (the browser, account setup): credentials come back as
        placeholders instead of [REDACTED], so they can be sent again through
        this gateway, and only through it."""
        headers = [(k, self.vault.protect_header(k, v, host)) for k, v in resp_headers]
        ctype = next((v for k, v in resp_headers if k.lower() == "content-type"), "")
        is_text = _is_text(ctype, data)
        out = {"ok": True, "evidence_id": eid, "status": status, "headers": headers, "redirect": redirect,
               "elapsed_ms": elapsed, "vault": True}
        if is_text:
            text = self.vault.protect_text(data.decode("utf-8", "replace"), host)
            if full_body:
                out["body_b64"] = base64.b64encode(text.encode("utf-8")).decode("ascii")
            out["body"] = text[:RETURN_BODY_CHARS]
            out["body_truncated"] = len(text) > RETURN_BODY_CHARS
        else:
            if full_body:
                out["body_b64"] = base64.b64encode(data).decode("ascii")
            out["body"] = ""
            out["body_note"] = f"binary body, {len(data)} bytes"
        return out

    def _approved(self, spec: dict, method: str, url: str, reason: str):
        """(True, note) to send, (False, why) to refuse, or (None, pending_dict)."""
        aid = spec.get("approval_id")
        if aid:
            ok, why = self.approvals.consume(str(aid), spec)
            return ok, (f"approval {aid}: {why}" if ok else why)
        rule = self.approvals.auto_rule(method, url)
        if rule is not None:
            return True, f"auto-approved by your scope.yaml rule {rule.method} {rule.path}"
        if self.scope.approval.writes == "own_objects":
            return self._own_objects(spec, method, url)
        aid = self.approvals.ask(spec, reason, str(spec.get("why") or ""))
        gid = self.evidence.log_refusal(method, url, "approval", f"waiting for your approval {aid}")
        self.log.info("APPROVAL NEEDED %s %s: %s", method, url, aid)
        return None, {"ok": False, "refused": "approval", "pending_approval": aid, "gate_log_id": gid,
                      "reason": f"{reason}. Waiting for the human: python -m eva approve {self.scope.program}",
                      "timeout_seconds": self.scope.approval.timeout_seconds}

    # ---- writes without prompts: EVA's own accounts and objects only --------
    def _account_path(self, method: str, path: str) -> bool:
        ta = self.scope.test_accounts
        if not ta.create_allowed or method != "POST":
            return False
        return path in {p for p in (ta.signup_path, ta.login_path, ta.verify_path) if p}

    def _owned(self, token: str, labels: list[str]) -> bool:
        """Was this id handed to one of EVA's own sessions when it created or
        changed something (a 2xx answer to its POST/PUT/PATCH), or on its
        session-health page (its own user)? Public lists do not count, so ids of
        real users seen in a listing are never treated as EVA's."""
        if not labels:
            return False
        q = ("SELECT resp_body FROM evidence WHERE session IN (%s) AND status BETWEEN 200 AND 299 "
             "AND resp_body LIKE ? AND (method IN ('POST','PUT','PATCH')" % ",".join("?" * len(labels)))
        args = [*labels, f"%{token}%"]
        health = self.scope.session_health.path if self.scope.session_health else ""
        if health:
            q += " OR url LIKE ?"
            args.append(f"%{health}")
        q += ") ORDER BY ts DESC LIMIT 50"
        # A JSON answer counts only where the value sits under an id-like key (so a stray "1"
        # in a count or a status is never taken as EVA's object). A non-JSON answer counts
        # only for long ids (uuid, hex, 6+ digits), matched as a whole word.
        pat = re.compile(r"(?<![0-9A-Za-z])" + re.escape(token) + r"(?![0-9A-Za-z])")
        for (body,) in self.evidence.query(q, args):
            if not body:
                continue
            ids = json_id_values(body)
            if ids:
                if token in ids:
                    return True
            elif len(token) >= 6 and pat.search(body):
                return True
        return False

    def _own_emails(self) -> set[str]:
        try:
            return {str(r[0]).lower() for r in self.evidence.query("SELECT email FROM accounts", ()) if r[0]}
        except Exception:  # noqa: BLE001 - no accounts table yet
            return set()

    def _foreign_emails(self, body: str) -> list[str]:
        found = [m.group(0).lower() for m in _EMAIL.finditer(body or "")]
        if not found:
            return []
        own = self._own_emails()
        return [e for e in dict.fromkeys(found) if e not in own]

    def _own_objects(self, spec: dict, method: str, url: str):
        """approval.writes: own_objects. Send, or hold (refuse and log), never ask."""
        path = urlsplit(url).path or "/"
        session = spec.get("session")
        if session is None and self._account_path(method, path):
            with self._lock:
                n = self._write_uses.get(("acct", path), 0) + 1
                self._write_uses[("acct", path)] = n
            if n > self.scope.test_accounts.max_accounts * 4:
                return False, f"held: too many account set-up requests to {path} in this gateway run"
            return True, "sent without asking: account set-up path from scope.yaml test_accounts"
        body = self._body_text(spec)
        foreign_mail = self._foreign_emails(body)
        if foreign_mail:
            return False, (f"held: {method} carries an email address that is not one of EVA's test accounts "
                           f"({len(foreign_mail)} found); a write must never reach a real person")
        ids = object_ids(path, body)
        labels = self.sessions.labels()
        if session is not None:
            if str(session) not in labels:
                return False, "held: unknown session"
            foreign = [i for i in ids if not self._owned(i, labels)]
            if foreign:
                return False, (f"held: {method} touches {', '.join(foreign[:3])}, which EVA has not seen as its "
                               "own object; set approval.writes: ask in scope.yaml to be asked instead")
            if method == "DELETE" and not ids:
                return False, "held: DELETE without an object id EVA owns"
            return True, ("sent without asking: EVA's own test session"
                          + (f" on its own object(s) {', '.join(ids[:3])}" if ids else ""))
        # No session: no object ids, no DELETE, and a small cap per path (no spamming forms).
        if method == "DELETE":
            return False, "held: DELETE without one of EVA's sessions"
        if ids:
            return False, f"held: {method} without a session touches {', '.join(ids[:3])}"
        key = ("anon", re.sub(r"/[0-9]+", "/{n}", path))
        with self._lock:
            n = self._write_uses.get(key, 0) + 1
            self._write_uses[key] = n
        if n > ANON_WRITES_PER_PATH:
            return False, f"held: more than {ANON_WRITES_PER_PATH} {method} requests to {path} without a session"
        return True, f"sent without asking: no session and no object ids ({n} of {ANON_WRITES_PER_PATH} for this path)"

    def _body_text(self, spec: dict) -> str:
        try:
            b = self._body(spec)
        except ValueError:
            return ""
        return b.decode("utf-8", "replace")[:200_000] if b else ""

    def approval_status(self, aid: str) -> dict:
        return {"id": aid, "status": self.approvals.status(aid)}

    def health(self) -> dict:
        """Liveness plus whether your go stands (the service waits instead of running without it)."""
        live, why = self.go.live_allowed()
        return {"ok": True, "program": self.scope.program, "halted": self.halted,
                "go": {"given": live, "reason": why}}

    def session_labels(self) -> list[str]:
        return self.sessions.labels()

    # ---- test accounts and sessions EVA makes ------------------------------
    def _link_in_scope(self, url: str) -> bool:
        d = decide(self.scope, "GET", url)
        return d.allowed and not d.third_party

    @property
    def accounts(self):
        if self._accounts is None:
            from ..mail.accounts import AccountBook
            self._accounts = AccountBook(scope=self.scope, evidence_path=self.evidence.path,
                                         sessions_dir=os.path.join(self.program_dir, "sessions"),
                                         vault=self.vault, redactor=self.redactor, env=self.env,
                                         in_scope=self._link_in_scope)
        return self._accounts

    def mail(self, spec: dict) -> dict:
        op = spec.get("op")
        if op == "new_account":
            return self.accounts.new_account(str(spec.get("purpose") or "auth testing"))
        if op == "inbox":
            return self.accounts.inbox(str(spec.get("account_id") or ""))
        if op == "mark":
            return self.accounts.mark(str(spec.get("account_id") or ""), str(spec.get("status") or ""),
                                      spec.get("session_label"))
        return {"ok": False, "error": "op must be new_account, inbox or mark"}

    def alert(self, spec: dict) -> dict:
        """Phone alerts for findings EVA confirmed. The caller names a finding id (or asks for
        every pending one); the message is built here from findings/<id>.json."""
        from ..alerts import Notifier
        n = Notifier(self.program_dir, self.scope.program, self.alert_env)
        if spec.get("op") == "pending":
            done = n.notify_pending()
            for cid, r in done:
                self.log.info("alert %s: %s", cid, r.get("channels") or r.get("reason"))
            return {"ok": True, "sent": {cid: r for cid, r in done}}
        r = n.notify(str(spec.get("finding") or ""))
        self.log.info("alert %s: %s", spec.get("finding"), r.get("channels") or r.get("reason"))
        return r

    def save_session(self, spec: dict) -> dict:
        """Save headers (placeholders allowed) as sessions/<label>.json for an
        in-scope host. Real values go in here and never leave the gateway."""
        label = str(spec.get("label") or "")
        host = str(spec.get("host") or "")
        headers = spec.get("headers")
        if not isinstance(headers, dict) or not headers:
            return {"ok": False, "error": "headers must be a non-empty mapping"}
        if not self._link_in_scope(f"https://{host}/") and not self._link_in_scope(f"http://{host}/"):
            return {"ok": False, "error": f"{host!r} is not an in-scope host"}
        hostname = urlsplit(f"http://{host}/").hostname or ""
        real = {}
        for k, v in headers.items():
            if any(c in str(k) + str(v) for c in "\r\n\0"):
                return {"ok": False, "error": "line breaks are not allowed in headers"}
            real[str(k)], _ = self.vault.restore(str(v), hostname)
            if "EVASECRET_" in real[str(k)]:
                return {"ok": False, "error": "a placeholder did not belong to this host"}
        try:
            self.sessions.save(label, real)
        except SessionError as exc:
            return {"ok": False, "error": str(exc)}
        self.log.info("session %s saved by EVA for %s", label, host)
        return {"ok": True, "label": label}

    def _body(self, spec: dict) -> bytes | None:
        if spec.get("body_b64") is not None:
            return base64.b64decode(spec["body_b64"], validate=True)
        if spec.get("body") is not None:
            return str(spec["body"]).encode("utf-8")
        return None

    def _refuse(self, method: str, url: str, verdict: str, reason: str) -> dict:
        gid = self.evidence.log_refusal(method, url, verdict, reason)
        self.log.info("REFUSED %s %s: %s: %s", method, url, verdict, reason)
        return {"ok": False, "refused": verdict, "reason": self.redactor.text(reason), "gate_log_id": gid}

    def close(self) -> None:
        if self._accounts is not None:
            self._accounts.close()
            self._accounts = None
        self.evidence.close()
        if self.spend is not None:
            self.spend.close()
        for h in list(self.log.handlers):
            h.close()
            self.log.removeHandler(h)


def make_server(gw: Gateway, host: str = "127.0.0.1", port: int = 0, deny_from=()) -> ThreadingHTTPServer:
    """deny_from: networks (e.g. the toolbox's Docker subnet) that may not use this API.
    The toolbox gets only the proxy listener; it never reaches /v1/request, the provider
    tunnel, mail or session saving."""
    denied = [ipaddress.ip_network(n, strict=False) for n in deny_from]

    class Handler(BaseHTTPRequestHandler):
        server_version = "eva-gateway"
        sys_version = ""

        def handle(self):
            try:
                peer = ipaddress.ip_address(self.client_address[0])
            except ValueError:
                peer = None
            if peer is not None and any(peer in n for n in denied):
                gw.log.info("API connection from %s refused (toolbox network)", peer)
                try:
                    self.wfile.write(b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
                return
            super().handle()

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
                return self._json(200, gw.health())
            if self.path == "/v1/providers":
                return self._json(200, {"providers": gw.providers_raw})
            if self.path.startswith("/v1/evidence?search="):
                from urllib.parse import unquote
                q = unquote(self.path.split("=", 1)[1])[:200]
                return self._json(200, {"results": gw.evidence.search(q)})
            if self.path.startswith("/v1/approval/"):
                return self._json(200, gw.approval_status(self.path.rsplit("/", 1)[1][:40]))
            if self.path == "/v1/sessions":
                return self._json(200, {"labels": gw.session_labels()})
            if self.path.startswith("/v1/evidence/"):
                rec = gw.evidence.get(self.path.rsplit("/", 1)[1])
                return self._json(200 if rec else 404, rec or {"ok": False, "reason": "no such evidence"})
            self._json(404, {"ok": False, "reason": "not found"})

        def do_POST(self):
            if self._not_a_proxy():
                return
            if self.path.startswith("/v1/route/"):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if 0 < length <= tunnel.MAX_BODY else b""
                status, data, note = tunnel.route(gw.providers, self.path[len("/v1/route"):], self.headers, body,
                                                  gw.keys, gw.spend)
                gw.log.info("provider route: %s", note)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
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
            routes = {"/v1/request": gw.request, "/v1/mail": gw.mail, "/v1/session/save": gw.save_session,
                      "/v1/alert": gw.alert}
            if self.path not in routes:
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
            self._json(200, routes[self.path](spec))

        def _refuse_other(self):
            if self._not_a_proxy():
                return
            self._json(405, {"ok": False, "reason": "method not allowed"})

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse_other

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv
