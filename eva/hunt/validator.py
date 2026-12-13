"""Validator, code first. Fresh context: it reads only the candidate's PoC and
the recon output, never the hunter's conversation, and replays through the
same scope gateway.

IDOR/BOLA: replay as the attacker, fetch the victim's own response, then two
controls: a nonexistent id (the endpoint must not hand out data for any id)
and no login at all (a public object is not an IDOR). If recon knows the
collection endpoint, the attacker's own listing is checked too, so an object
shared with the attacker is not reported.
BFLA: replay as the attacker, control with no login.
Information disclosure: replay with no login; code looks for private data
(secret-shaped values masked by the evidence store, private field names, a
list of email addresses); control: a made-up sibling path must not answer
with the same data (a catch-all page is not a finding).
Reflected input: send a fresh marker with a harmless <b> tag in the named
parameter; confirmed only if it comes back raw in an HTML response; control:
the same request without the parameter must not contain the marker.

Open redirect: put a made-up foreign URL (a fresh random host under
example.com) in the named parameter; confirmed only if the response sends the
browser to that host (a 3xx Location, a Refresh header or a meta refresh).
The gateway never follows redirects, so nothing reaches that host. Control:
the same request without the parameter must not go there. A URL that only
rides along inside a same-site address is not an open redirect.
CORS: send the request as the attacker with a made-up Origin; confirmed only
if the response trusts that exact origin, allows credentials, holds private
data, and the same request without a login does not get that data. A
wildcard (*) or a fixed trusted origin is not a finding.
SSTI: send arithmetic in template syntax with fresh random numbers;
confirmed only if the product comes back and the literal is gone, twice with
fresh numbers. Control: the same arithmetic without template syntax must not
be computed (a calculator is not a template engine).
SQL injection (boolean): with the parameter's normal value as the baseline
(asked twice; it must be stable), append a condition that is true and one
that is false. Confirmed only if true matches the baseline and false does
not, twice with fresh values. Control: a made-up value must not match the
baseline. Probes are read-only: no stacked queries, no comments, no writes.
Path traversal (file read): put the named parameter at ../ sequences that end at a
system file whose content has a fixed shape (/etc/passwd, or win.ini on Windows);
confirmed only if that shape comes back, the same file reached by a second,
differently written path (an extra ./) comes back too, the normal value's
response does not already hold it, and a made-up file name at the same depth
does not. Only those two well-known files are read; nothing is written.

Only GET, HEAD and OPTIONS are replayed. Anything else is not sent and comes
back as needs_approval.
"""

from __future__ import annotations

import json
import re
import secrets
import uuid
from html import escape as html_escape
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..recon.pipeline import template

SAFE = {"GET", "HEAD", "OPTIONS"}
NONEXISTENT_INT = "987654321"
MASK = "[REDACTED]"
PRIVATE_KEYS = re.compile(r"pass(word)?(_?hash)?|hash|secret|api_?key|token|ssn|card_?number|cvv|private|"
                          r"dsn|connection_?string|db_?url|database_?url", re.I)
META_REFRESH = re.compile(r"<meta[^>]+http-equiv\s*=\s*['\"]?refresh[^>]*url\s*=\s*['\"]?([^'\">;]+)", re.I)
# Template syntaxes tried in order, each with arithmetic only (no functions, no objects).
TEMPLATE_SYNTAX = (("{{", "}}"), ("${", "}"), ("<%=", "%>"), ("#{", "}"), ("*{", "}"))
# Files a traversal probe may read, each with the shape its content must have.
TRAVERSAL_FILES = (
    ("etc/passwd", "etc/./passwd", re.compile(r"(?m)(?:^|[>\s])root:[^:\s<]*:0:0:[^\n<]*:/[^\n<]*")),
    ("windows/win.ini", "windows/./win.ini", re.compile(r"(?is)\[(fonts|extensions)\].*\[(fonts|extensions)\]")),
)
# How the ../ part is written: plain, the doubled form that a one-pass ../ filter leaves as ../, and Windows.
TRAVERSAL_STYLES = (("plain", "../"), ("doubled", "....//"), ("backslash", "..\\"))
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _keys(obj, out: set, depth: int = 0) -> set:
    if depth > 8:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k))
            _keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:200]:
            _keys(v, out, depth + 1)
    return out


def sensitive_signals(body: str | None) -> list[str]:
    """What in a response looks private. Code rules, no model. Empty: nothing."""
    body = body or ""
    out = []
    if MASK in body:
        out.append("secret-shaped value (masked as [REDACTED] in evidence)")
    data = _json(body)
    if data is not None:
        hits = sorted(k for k in _keys(data, set()) if PRIVATE_KEYS.fullmatch(k) or PRIVATE_KEYS.search(k)
                      and not k.lower().endswith(("_count", "_at", "_id")))
        if hits:
            out.append("private field names: " + ", ".join(hits[:10]))
    emails = set(EMAIL.findall(body))
    if len(emails) >= 2:
        out.append(f"{len(emails)} distinct email addresses")
    return out


def _ctype(egress, eid) -> str:
    ev = egress.evidence(eid) or {} if eid else {}
    return next((v for k, v in ev.get("resp_headers") or [] if k.lower() == "content-type"), "")


def with_param(path: str, name: str, value: str | None) -> str:
    """path with query parameter `name` set to value (None: removed)."""
    p = urlsplit(path)
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != name]
    if value is not None:
        q.append((name, value))
    return urlunsplit(("", "", p.path, urlencode(q), ""))


def query_names(path: str) -> list[str]:
    return [k for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)]


def _json(body):
    try:
        return json.loads(body or "")
    except ValueError:
        return None


def same_body(a: str | None, b: str | None) -> bool:
    ja, jb = _json(a), _json(b)
    if ja is not None or jb is not None:
        return ja == jb
    return (a or "").strip() == (b or "").strip()


def payload_empty(body: str | None) -> bool:
    data = _json(body)
    if isinstance(data, dict) and "data" in data and set(data) <= {"data", "status", "message", "error"}:
        data = data["data"]
    return data in (None, {}, [], "")


def ids_in(body: str | None) -> list[str]:
    data = _json(body)
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        data = data["data"]
    if isinstance(data, list):
        return [str(d["id"]) for d in data if isinstance(d, dict) and "id" in d]
    return []


def control_path(path: str) -> str:
    head, _, last = path.rstrip("/").rpartition("/")
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", last):
        return f"{head}/{uuid.uuid4()}"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", last) and not last.isdigit():
        return f"{head}/{uuid.uuid4().hex[:len(last)]}"
    return f"{head}/{NONEXISTENT_INT}"


class Validator:
    def __init__(self, egress, base_url: str, recon_endpoints: list[dict] | None = None,
                 events=None, attacker_label: str = "attacker") -> None:
        self.attacker_label = attacker_label  # the replay can run as a second attacker account
        self.egress = egress
        self.base = base_url.rstrip("/")
        self.recon = {e["endpoint"]: e for e in (recon_endpoints or [])}
        self.events = events

    def _get(self, method: str, path: str, session: str | None, headers: dict | None = None) -> dict:
        if session == "attacker":
            session = self.attacker_label
        spec = {"method": method, "url": self.base + path, "session": session}
        if headers:
            spec["headers"] = dict(headers)
        r = self.egress.request(spec)
        out = {"path": path, "session": session or "none", "status": r.get("status"),
               "evidence_id": r.get("evidence_id"), "ok": bool(r.get("ok")), "headers": []}
        if not r.get("ok"):
            out["refused"] = r.get("reason") or r.get("error")
            out["body"] = None
        else:
            ev = self.egress.evidence(r["evidence_id"]) or {}
            out["body"] = ev.get("resp_body")
            out["headers"] = list(ev.get("resp_headers") or [])
        return out

    @staticmethod
    def _header(r: dict, name: str) -> str:
        return next((str(v) for k, v in r.get("headers") or [] if str(k).lower() == name), "")

    @staticmethod
    def _2xx(r: dict) -> bool:
        return r.get("ok") and r.get("status") is not None and 200 <= r["status"] < 300

    def validate(self, cand: dict) -> dict:
        poc = cand.get("poc") or {}
        method = str(poc.get("method", "")).upper()
        path = str(poc.get("path", ""))
        if method not in SAFE:
            return self._done(cand, "needs_approval", False, [], f"{method} is not replayed without your approval")
        if not path.startswith("/"):
            return self._done(cand, "not_reproduced", False, [], "PoC has no usable path")
        if cand["bug_class"] in ("idor", "bola"):
            return self._idor(cand, method, path)
        if cand["bug_class"] == "info_disclosure":
            return self._exposure(cand, method, path)
        if cand["bug_class"] == "reflected_xss":
            return self._reflection(cand, method, path, str(poc.get("parameter") or ""))
        if cand["bug_class"] == "bfla":
            return self._bfla(cand, method, path)
        param = str(poc.get("parameter") or "")
        session = "attacker" if poc.get("session") == "attacker" else None
        if cand["bug_class"] == "open_redirect":
            return self._redirect(cand, method, path, param, session)
        if cand["bug_class"] == "cors":
            return self._cors(cand, method, path)
        if cand["bug_class"] == "ssti":
            return self._ssti(cand, method, path, param, session)
        if cand["bug_class"] == "sqli":
            return self._sqli(cand, method, path, param, session)
        if cand["bug_class"] in ("path_traversal", "lfi"):
            return self._traversal(cand, method, path, param, session)
        return self._done(cand, "not_reproduced", False, [], f"no validator for {cand['bug_class']}")

    def _idor(self, cand, method, path):
        a = self._get(method, path, "attacker")
        v = self._get(method, path, "victim")
        n = self._get(method, control_path(path), "attacker")
        p = self._get(method, path, None)
        checks = [("attacker", a), ("victim", v), ("nonexistent_id", n), ("no_login", p)]
        coll = (self.recon.get(template(path)) or {}).get("collection")
        shared = False
        if coll:
            listing = self._get("GET", coll, "attacker")
            checks.append(("attacker_listing", listing))
            shared = path.rstrip("/").rsplit("/", 1)[1] in ids_in(listing.get("body"))
        control_ok = (n.get("status") or 0) >= 400 or (self._2xx(n) and payload_empty(n.get("body")))
        if not self._2xx(a):
            return self._done(cand, "not_reproduced", control_ok, checks, f"attacker got {a.get('status')}")
        if not self._2xx(v):
            return self._done(cand, "not_reproduced", control_ok, checks,
                              f"the victim gets {v.get('status')} for this object, so it is not the victim's")
        if payload_empty(a.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks, "the attacker's response holds no data")
        if not same_body(a.get("body"), v.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks,
                              "the attacker's response differs from the victim's own")
        if self._2xx(p) and same_body(p.get("body"), a.get("body")):
            return self._done(cand, "public_object", control_ok, checks,
                              "the object is served without a login; it is public, not an IDOR")
        if shared:
            return self._done(cand, "shared_object", control_ok, checks,
                              "the object is in the attacker's own listing: it is the attacker's own or shared with them")
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks,
                              f"a nonexistent id also gets {n.get('status')} with data; the control did not work")
        return self._done(cand, "confirmed", True, checks,
                          "attacker gets the victim's own object; nonexistent id and no-login controls refused")

    def _bfla(self, cand, method, path):
        a = self._get(method, path, "attacker")
        p = self._get(method, path, None)
        checks = [("attacker", a), ("no_login", p)]
        control_ok = (p.get("status") or 0) in (401, 403) or ((p.get("status") or 0) >= 400)
        if not self._2xx(a) or payload_empty(a.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks, f"attacker got {a.get('status')}")
        if self._2xx(p):
            return self._done(cand, "public_object", control_ok, checks, "the function answers without a login")
        return self._done(cand, "confirmed", control_ok, checks,
                          "a normal user gets 2xx with data; without a login the same request is refused")

    def _exposure(self, cand, method, path):
        p = self._get(method, path, None)
        head, _, last = urlsplit(path).path.rstrip("/").rpartition("/")
        sibling = f"{head}/{last}-eva-missing-{secrets.token_hex(3)}"
        n = self._get(method, sibling, None)
        checks = [("no_login", p), ("made_up_sibling", n)]
        signals = sensitive_signals(p.get("body"))
        control_ok = (n.get("status") or 0) >= 400 or not (self._2xx(n) and same_body(n.get("body"), p.get("body")))
        if not self._2xx(p) or payload_empty(p.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks,
                              f"without a login the endpoint answered {p.get('status')} with no data")
        if not signals:
            return self._done(cand, "not_sensitive", control_ok, checks,
                              "answers without a login, but code found nothing private in the response")
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks,
                              "a made-up sibling path answers with the same data; it may be a catch-all")
        return self._done(cand, "confirmed", True, checks,
                          "private data without a login: " + "; ".join(signals))

    def _reflection(self, cand, method, path, param):
        names = [k for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)]
        if not param or param not in names:
            return self._done(cand, "not_reproduced", False, [], "PoC names no query parameter to test")
        marker = "eva" + secrets.token_hex(4)
        probe = self._get(method, with_param(path, param, marker + "<b>"), cand["poc"].get("session")
                          if cand["poc"].get("session") in ("attacker",) else None)
        bare = self._get(method, with_param(path, param, None), None)
        checks = [("marker", probe), ("without_parameter", bare)]
        body = probe.get("body") or ""
        ctype = _ctype(self.egress, probe.get("evidence_id")).lower()
        control_ok = marker not in (bare.get("body") or "")
        if not self._2xx(probe):
            return self._done(cand, "not_reproduced", control_ok, checks, f"the probe got {probe.get('status')}")
        if marker + "<b>" not in body:
            why = "the marker comes back escaped" if marker in body else "the marker is not reflected"
            return self._done(cand, "not_reproduced", control_ok, checks, why)
        if "html" not in ctype:
            return self._done(cand, "not_html", control_ok, checks,
                              f"reflected raw, but the response is {ctype or 'not typed'}, not an HTML page")
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks, "the marker shows up without the parameter too")
        return self._done(cand, "confirmed", True, checks,
                          f"a fresh marker with a raw <b> tag in {param} comes back unescaped in an HTML page")

    # ---- open redirect -------------------------------------------------
    def _redirect_target(self, r: dict) -> str:
        """Where a response sends the browser: Location on a 3xx, a Refresh
        header, or a meta refresh in an HTML body. Empty: nowhere."""
        st = r.get("status") or 0
        if 300 <= st < 400 and self._header(r, "location"):
            return self._header(r, "location")
        refresh = self._header(r, "refresh")
        m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", refresh, re.I)
        if m:
            return m.group(1).strip()
        m = META_REFRESH.search(r.get("body") or "")
        if m:
            return m.group(1).strip()
        return ""

    def _lands_on(self, path: str, target: str) -> str:
        if not target:
            return ""
        t = target.strip().replace("\\", "/")
        return (urlsplit(urljoin(self.base + path, t)).hostname or "").lower()

    def _redirect(self, cand, method, path, param, session):
        if not param or param not in query_names(path):
            return self._done(cand, "not_reproduced", False, [], "PoC names no query parameter to test")
        host = f"eva{secrets.token_hex(4)}.example.com"
        probe = self._get(method, with_param(path, param, f"https://{host}/eva"), session)
        bare = self._get(method, with_param(path, param, None), session)
        checks = [("made_up_site", probe), ("without_parameter", bare)]
        target = self._redirect_target(probe)
        lands = self._lands_on(path, target)
        control_ok = self._lands_on(path, self._redirect_target(bare)) != host
        if not probe.get("ok"):
            return self._done(cand, "not_reproduced", control_ok, checks, f"the probe was not sent: {probe.get('refused')}")
        if not target:
            return self._done(cand, "not_reproduced", control_ok, checks,
                              f"no redirect (status {probe.get('status')})")
        if lands != host:
            own = (urlsplit(self.base).hostname or "").lower()
            if host in target:
                why = "redirects, but stays on the same site; the made-up URL is only part of the address"
            elif lands in ("", own):
                why = "redirects only within the site, not to the made-up site"
            else:
                why = f"redirects to {lands}, not to the made-up site"
            return self._done(cand, "same_site_only", control_ok, checks, why)
        if not control_ok:
            return self._done(cand, "inconclusive", False, checks, "goes to the made-up site without the parameter too")
        return self._done(cand, "confirmed", True, checks,
                          f"a made-up site in {param} becomes the redirect target ({probe.get('status')}); "
                          "without the parameter it does not go there")

    # ---- CORS ----------------------------------------------------------
    def _cors(self, cand, method, path):
        origin = f"https://eva{secrets.token_hex(4)}.example.com"
        a = self._get(method, path, "attacker", {"Origin": origin})
        p = self._get(method, path, None, {"Origin": origin})
        checks = [("attacker_made_up_origin", a), ("no_login_made_up_origin", p)]
        acao = self._header(a, "access-control-allow-origin").strip()
        acac = self._header(a, "access-control-allow-credentials").strip().lower()
        control_ok = not (self._2xx(p) and same_body(p.get("body"), a.get("body")))
        if not self._2xx(a) or payload_empty(a.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks, f"the attacker got {a.get('status')}")
        if acao == "*":
            return self._done(cand, "wildcard_only", control_ok, checks,
                              "Access-Control-Allow-Origin is *; browsers send no login with *, so only public "
                              "data can be read")
        if acao != origin:
            return self._done(cand, "not_reproduced", control_ok, checks,
                              f"a made-up origin is not trusted (Access-Control-Allow-Origin: {acao or 'absent'})")
        if acac != "true":
            return self._done(cand, "no_credentials", control_ok, checks,
                              "the origin is reflected but credentials are not allowed; a logged-in user's data "
                              "cannot be read cross-site")
        signals = sensitive_signals(a.get("body"))
        if not signals:
            return self._done(cand, "not_sensitive", control_ok, checks,
                              "any origin is trusted with credentials, but code found nothing private in the response")
        if not control_ok:
            return self._done(cand, "public_object", False, checks,
                              "the same data is served without a login; it is public")
        return self._done(cand, "confirmed", True, checks,
                          "a made-up origin is trusted with credentials and the response holds private data "
                          f"({'; '.join(signals)}) that a logged-out request does not get. Real impact needs a "
                          "login the browser sends by itself (cookies); check that before you submit")

    # ---- SSTI ----------------------------------------------------------
    def _ssti(self, cand, method, path, param, session):
        if not param or param not in query_names(path):
            return self._done(cand, "not_reproduced", False, [], "PoC names no query parameter to test")
        checks = []
        # Reflection census: where does an inert marker land? A computed result only counts if it
        # lands in the same place (same bytes before it), so a number that happens to be elsewhere
        # on the page cannot pass.
        marker = "eva" + secrets.token_hex(4)
        census = self._get(method, with_param(path, param, marker), session)
        checks.append(("marker_census", census))
        cbody = census.get("body") or ""
        at = cbody.find(marker)
        before = cbody[max(0, at - 24):at] if at >= 0 else None

        def landed(body, value):
            if before is None or not before:
                return value in body
            return (before + value) in body

        def probe(open_, close, name):
            a, b = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
            lit = f"{open_}{a}*{b}{close}"
            r = self._get(method, with_param(path, param, lit), session)
            checks.append((name, r))
            body = r.get("body") or ""
            return self._2xx(r) and landed(body, str(a * b)) and lit not in body and html_escape(lit) not in body

        syntax = next((s for s in TEMPLATE_SYNTAX if probe(s[0], s[1], f"template_{s[0]}")), None)
        e, f = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
        plain = self._get(method, with_param(path, param, f"{e}*{f}"), session)
        checks.append(("no_template_syntax", plain))
        control_ok = str(e * f) not in (plain.get("body") or "")
        if syntax is None:
            return self._done(cand, "not_reproduced", control_ok, checks,
                              "no template syntax was evaluated; the probes came back literally or not at all")
        if not probe(syntax[0], syntax[1], "fresh_numbers"):
            return self._done(cand, "inconclusive", control_ok, checks,
                              "the first probe was computed but a second with fresh numbers was not")
        if not control_ok:
            return self._done(cand, "not_template", False, checks,
                              "the page computes arithmetic without template syntax too; it is a calculator, "
                              "not a template engine")
        return self._done(cand, "confirmed", True, checks,
                          f"{syntax[0]}a*b{syntax[1]} in {param} is evaluated (twice, fresh random numbers); "
                          "the same arithmetic without template syntax is not")

    # ---- SQL injection (boolean) ----------------------------------------
    def _sqli(self, cand, method, path, param, session):
        names = query_names(path)
        if not param or param not in names:
            return self._done(cand, "not_reproduced", False, [], "PoC names no query parameter to test")
        base = next((v for k, v in parse_qsl(urlsplit(path).query, keep_blank_values=True) if k == param), "")
        base = re.split(r"'| AND ", base, maxsplit=1, flags=re.I)[0].strip()  # a PoC may carry its own probe
        if not base or not re.fullmatch(r"[\w.@ -]{1,80}", base):
            return self._done(cand, "not_reproduced", False, [],
                              f"{param} needs its normal value in the PoC (letters, digits) as the baseline")
        checks = []

        def get(value, name):
            r = self._get(method, with_param(path, param, value), session)
            checks.append((name, r))
            return r

        b1, b2 = get(base, "baseline"), get(base, "baseline_again")
        junk = get(base + "zz" + secrets.token_hex(3), "made_up_value")
        control_ok = not same_body(junk.get("body"), b1.get("body"))
        if not self._2xx(b1) or payload_empty(b1.get("body")):
            return self._done(cand, "not_reproduced", control_ok, checks, "the baseline returns no data")
        if not (self._2xx(b2) and same_body(b1.get("body"), b2.get("body"))):
            return self._done(cand, "inconclusive", control_ok, checks,
                              "the page changes between two identical requests; a true/false test cannot be read")

        def pair(kind, n):
            if kind == "string":
                w = secrets.token_hex(3)
                return f"{base}' AND '{w}'='{w}", f"{base}' AND '{w}'='{w}x"
            k = secrets.randbelow(900) + 100
            return f"{base} AND {k}={k}", f"{base} AND {k}={k + 1}"

        kinds = ["string"] + (["number"] if base.isdigit() else [])
        for kind in kinds:
            hits = 0
            for n in range(2):
                tv, fv = pair(kind, n)
                t, fr = get(tv, f"{kind}_true_{n + 1}"), get(fv, f"{kind}_false_{n + 1}")
                if self._2xx(t) and same_body(t.get("body"), b1.get("body")) \
                        and not same_body(fr.get("body"), b1.get("body")):
                    hits += 1
                else:
                    break
            if hits == 2:
                if not control_ok:
                    return self._done(cand, "inconclusive", False, checks,
                                      "a made-up value gets the baseline too; the parameter may be ignored")
                return self._done(cand, "confirmed", True, checks,
                                  f"in {param}, an appended true condition ({kind}) matches the baseline and a false "
                                  "one does not, twice with fresh values; a made-up value does not match the baseline")
        return self._done(cand, "not_reproduced", control_ok, checks,
                          "true and false conditions do not split the response (the value is likely escaped, cut "
                          "or used literally)")

    # ---- path traversal / file read --------------------------------------
    def _traversal(self, cand, method, path, param, session):
        if not param or param not in query_names(path):
            return self._done(cand, "not_reproduced", False, [], "PoC names no query parameter to test")
        checks = []
        base = next((v for k, v in parse_qsl(urlsplit(path).query, keep_blank_values=True) if k == param), "")
        if ".." in base or base.startswith(("/", "\\")) or not base:
            base = "eva" + secrets.token_hex(3) + ".txt"  # a PoC carrying its own probe: use a plain name

        def get(value, name):
            r = self._get(method, with_param(path, param, value), session)
            checks.append((name, r))
            return r

        normal = get(base, "normal_value")
        for target, variant, shape in TRAVERSAL_FILES:
            if shape.search(normal.get("body") or ""):
                return self._done(cand, "not_traversal", False, checks,
                                  f"the normal response already holds {target}-shaped text; a match proves nothing")
        for style, step in TRAVERSAL_STYLES:
            for target, variant, shape in TRAVERSAL_FILES:
                r = get(step * 10 + target, f"{style}_{target}")
                if not (self._2xx(r) and shape.search(r.get("body") or "")):
                    continue
                again = get(step * 10 + variant, f"{style}_{target}_written_differently")
                madeup = get(step * 10 + target.rsplit("/", 1)[0] + "/eva" + secrets.token_hex(4),
                             f"{style}_made_up_file")
                control_ok = not shape.search(madeup.get("body") or "")
                if not (self._2xx(again) and shape.search(again.get("body") or "")):
                    return self._done(cand, "inconclusive", control_ok, checks,
                                      f"{target} came back once but not when the same path was written another way")
                if not control_ok:
                    return self._done(cand, "not_traversal", False, checks,
                                      "a made-up file name gets the same content; the page shows it whatever is asked")
                return self._done(cand, "confirmed", True, checks,
                                  f"{param} reads files outside its folder: ../ ({style}) reaches {target}, also "
                                  f"written as {variant}; a made-up file at the same depth does not, and the "
                                  "normal value's response does not hold that content")
        return self._done(cand, "not_reproduced", True, checks,
                          "no ../ form reached /etc/passwd or win.ini (the name is likely cut to its base name "
                          "or kept inside the folder)")

    def _done(self, cand, verdict, control_ok, checks, reason) -> dict:
        res = {"candidate_id": cand.get("id"), "verdict": verdict, "control_ok": bool(control_ok),
               "reason": reason,
               "checks": [{"name": name, "path": r["path"], "session": r["session"], "status": r["status"],
                           "evidence_id": r.get("evidence_id"), "refused": r.get("refused")}
                          for name, r in checks],
               "evidence_ids": [r["evidence_id"] for _, r in checks if r.get("evidence_id")]}
        if self.events:
            self.events.emit("validation", candidate_id=cand.get("id"), verdict=verdict, reason=reason)
        return res
