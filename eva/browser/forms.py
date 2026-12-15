"""A plain-HTTP page driver for EVA's account maker: reads HTML forms and
submits them through the scope gateway, keeping cookies as placeholders.

It is the fallback when Chromium is not available (or a site's sign-up is a
plain HTML form). It runs no JavaScript, so a sign-up page built only in
JavaScript needs the real browser (GatewayBrowser). Every request goes through
the gateway in vault mode, exactly like the browser: scope, rate limits,
evidence and the write policy all apply, and real cookies and tokens never
leave the gateway.
"""

from __future__ import annotations

import base64
import json
import re
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlsplit

TEXT_CHARS = 3000
MAX_REDIRECTS = 5
CAPTCHA_MARKERS = re.compile(r"g-recaptcha|recaptcha/api|hcaptcha|h-captcha|cf-turnstile|challenges\.cloudflare"
                             r"|data-sitekey|arkoselabs|funcaptcha|captcha", re.I)


def has_captcha(html: str) -> bool:
    return bool(CAPTCHA_MARKERS.search(html or ""))


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.loose: list[dict] = []  # fields outside any <form>
        self.buttons: list[dict] = []
        self.links: list[dict] = []
        self.title = ""
        self.text: list[str] = []
        self._form: dict | None = None
        self._labels: dict[str, str] = {}
        self._label_for: str | None = None
        self._label_text: list[str] = []
        self._in: list[str] = []
        self._select: dict | None = None
        self._textarea: dict | None = None
        self._a: dict | None = None

    def _field(self, f: dict) -> None:
        (self._form["fields"] if self._form is not None else self.loose).append(f)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        self._in.append(tag)
        if tag == "form":
            self._form = {"index": len(self.forms), "action": a.get("action", ""),
                          "method": (a.get("method") or "get").lower(), "id": a.get("id", ""),
                          "enctype": a.get("enctype", ""), "fields": []}
            self.forms.append(self._form)
        elif tag == "input":
            typ = (a.get("type") or "text").lower()
            if typ in ("submit", "image", "button", "reset"):
                if typ != "reset":
                    self.buttons.append({"text": a.get("value", ""), "name": a.get("name", ""),
                                         "value": a.get("value", ""), "form": self._idx()})
                return
            self._field({"tag": "input", "type": typ, "name": a.get("name", ""), "id": a.get("id", ""),
                         "value": a.get("value", "" if typ not in ("checkbox", "radio") else "on"),
                         "checked": "checked" in a, "required": "required" in a,
                         "placeholder": a.get("placeholder", ""), "autocomplete": a.get("autocomplete", ""),
                         "label": ""})
        elif tag == "select":
            self._select = {"tag": "select", "type": "select", "name": a.get("name", ""), "id": a.get("id", ""),
                            "value": "", "options": [], "required": "required" in a, "label": "", "placeholder": ""}
            self._field(self._select)
        elif tag == "option" and self._select is not None:
            self._select["options"].append(a.get("value", ""))
            if not self._select["value"] or "selected" in a:
                self._select["value"] = a.get("value", "")
        elif tag == "textarea":
            self._textarea = {"tag": "textarea", "type": "textarea", "name": a.get("name", ""), "id": a.get("id", ""),
                              "value": "", "required": "required" in a, "label": "",
                              "placeholder": a.get("placeholder", "")}
            self._field(self._textarea)
        elif tag == "button":
            typ = (a.get("type") or "submit").lower()
            if typ == "submit":
                self.buttons.append({"text": "", "name": a.get("name", ""), "value": a.get("value", ""),
                                     "form": self._idx()})
        elif tag == "label":
            self._label_for = a.get("for", "")
            self._label_text = []
        elif tag == "a" and a.get("href"):
            self._a = {"href": a["href"], "text": ""}
            self.links.append(self._a)

    def _idx(self):
        return self._form["index"] if self._form is not None else None

    def handle_endtag(self, tag):
        if self._in and self._in[-1] == tag:
            self._in.pop()
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "textarea":
            self._textarea = None
        elif tag == "label":
            if self._label_for:
                self._labels[self._label_for] = " ".join(self._label_text).strip()[:60]
            self._label_for = None
        elif tag == "a":
            self._a = None

    def handle_data(self, data):
        if self._in and self._in[-1] in ("script", "style"):
            return
        if self._in and self._in[-1] == "title":
            self.title += data
        if self._textarea is not None:
            self._textarea["value"] += data
        if self._label_for is not None:
            self._label_text.append(data.strip())
        if self._a is not None:
            self._a["text"] = (self._a["text"] + data.strip())[:60]
        if self.buttons and self._in and self._in[-1] == "button":
            self.buttons[-1]["text"] = (self.buttons[-1]["text"] + data.strip())[:60]
        if data.strip():
            self.text.append(data.strip())

    def finish(self) -> None:
        for f in [x for form in self.forms for x in form["fields"]] + self.loose:
            if not f["label"]:
                f["label"] = self._labels.get(f.get("id", ""), "") or f.get("placeholder", "")


def parse_page(html: str) -> dict:
    p = _FormParser()
    try:
        p.feed(html or "")
        p.close()
    except Exception:  # noqa: BLE001 - broken HTML is still a page
        pass
    p.finish()
    for form in p.forms:
        for f in form["fields"]:
            f["selector"] = (f"#{f['id']}" if f.get("id") else
                             f"{f['tag']}[name=\"{f['name']}\"]" if f.get("name") else None)
    return {"title": p.title.strip()[:200], "text": re.sub(r"\s+", " ", " ".join(p.text))[:TEXT_CHARS],
            "forms": p.forms, "buttons": p.buttons[:20], "links": p.links[:80], "loose_fields": len(p.loose),
            "captcha": has_captcha(html)}


class HttpBrowser:
    """Same calls as the account maker uses on GatewayBrowser: open, submit,
    cookie_header, auth_headers, close."""

    kind = "http"

    def __init__(self, *, egress, scope, base_url: str) -> None:
        self.egress = egress
        self.scope = scope
        self.base_url = base_url.rstrip("/")
        self.url = self.base_url + "/"
        self.jar: dict[str, dict[str, str]] = {}
        self.page: dict = {}
        self.last_json: object = None
        self.log: list[dict] = []

    def _abs(self, target: str) -> str:
        return urljoin(self.url, target) if not re.match(r"^https?://", target) else target

    def _cookies_for(self, url: str) -> str:
        host = urlsplit(url).hostname or ""
        return "; ".join(f"{k}={v}" for k, v in self.jar.get(host, {}).items())

    def _send(self, method: str, url: str, body: bytes | None = None, ctype: str = "") -> dict:
        headers = {"Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}
        cookie = self._cookies_for(url)
        if cookie:
            headers["Cookie"] = cookie
        if ctype:
            headers["Content-Type"] = ctype
        spec = {"method": method, "url": url, "headers": headers, "vault": True, "full_body": True,
                "session": None, "origin": "accounts", "why": "EVA account set-up"}
        if body is not None:
            spec["body_b64"] = base64.b64encode(body).decode("ascii")
        r = self.egress.request(spec)
        self.log.append({"method": method, "url": url, "status": r.get("status"), "evidence_id": r.get("evidence_id"),
                         "refused": r.get("refused"), "reason": r.get("reason") or r.get("error")})
        host = urlsplit(url).hostname or ""
        for k, v in r.get("headers") or []:
            if k.lower() == "set-cookie":
                first = v.split(";", 1)[0]
                if "=" in first:
                    name, val = first.split("=", 1)
                    if "max-age=0" in v.lower() or not val.strip():
                        self.jar.get(host, {}).pop(name.strip(), None)
                    else:
                        self.jar.setdefault(host, {})[name.strip()] = val.strip()
        return r

    def _load(self, method: str, url: str, body: bytes | None = None, ctype: str = "") -> dict:
        r = self._send(method, url, body, ctype)
        for _ in range(MAX_REDIRECTS):
            if not r.get("ok") or not (300 <= int(r.get("status") or 0) < 400):
                break
            loc = next((v for k, v in r.get("headers") or [] if k.lower() == "location"), "")
            if not loc:
                break
            url = urljoin(url, loc)
            r = self._send("GET", url)
        self.url = url
        if not r.get("ok"):
            self.page = {"url": url, "status": None, "error": r.get("reason") or r.get("error") or "refused",
                         "refused": r.get("refused"), "forms": [], "buttons": [], "links": [], "text": "",
                         "captcha": False}
            return self.page
        raw = base64.b64decode(r["body_b64"]).decode("utf-8", "replace") if r.get("body_b64") else (r.get("body") or "")
        ctype_resp = next((v for k, v in r.get("headers") or [] if k.lower() == "content-type"), "")
        self.last_json = None
        if "json" in ctype_resp.lower():
            try:
                self.last_json = json.loads(raw)
            except ValueError:
                self.last_json = None
        page = parse_page(raw) if "html" in ctype_resp.lower() or "<form" in raw.lower() else \
            {"title": "", "text": raw[:TEXT_CHARS], "forms": [], "buttons": [], "links": [], "captcha": False}
        page.update({"url": url, "status": r.get("status"), "evidence_id": r.get("evidence_id")})
        self.page = page
        return page

    # ---- the calls the account maker uses ----------------------------------
    def open(self, target: str) -> dict:
        return self._load("GET", self._abs(target))

    def submit(self, form_index: int, values: dict, tick: list | tuple = ()) -> dict:
        forms = self.page.get("forms") or []
        if not 0 <= form_index < len(forms):
            return {"error": "no such form on this page"}
        form = forms[form_index]
        pairs = []
        for f in form["fields"]:
            name = f.get("name")
            if not name or f.get("type") in ("file",):
                continue
            if f.get("type") in ("checkbox", "radio"):
                if name in tick or (f.get("checked") and name not in values):
                    pairs.append((name, f.get("value") or "on"))
                continue
            pairs.append((name, str(values.get(name, f.get("value", "")))))
        action = self._abs(form.get("action") or self.url)
        if form.get("method") == "post":
            if "json" in (form.get("enctype") or ""):
                return self._load("POST", action, json.dumps(dict(pairs)).encode(), "application/json")
            return self._load("POST", action, urlencode(pairs).encode(), "application/x-www-form-urlencoded")
        sep = "&" if "?" in action else "?"
        return self._load("GET", action + sep + urlencode(pairs))

    def post_json(self, target: str, data: dict) -> dict:
        """For sign-ups that are a JSON API with no HTML form."""
        return self._load("POST", self._abs(target), json.dumps(data).encode(), "application/json")

    def reset(self) -> None:
        """Forget cookies and the last page (a new account starts clean)."""
        self.jar.clear()
        self.page = {}
        self.last_json = None

    def cookie_header(self) -> str:
        return self._cookies_for(self.base_url + "/")

    def auth_headers(self) -> dict:
        """Login headers as placeholders: the cookie jar, or a bearer token from the last JSON answer."""
        cookie = self.cookie_header()
        if cookie:
            return {"Cookie": cookie}
        tok = _find_token(self.last_json)
        return {"Authorization": f"Bearer {tok}"} if tok else {}

    def close(self) -> None:
        pass


def _find_token(obj, depth: int = 0):
    if depth > 4:
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("token", "access_token", "accesstoken", "jwt", "id_token", "auth_token") \
                    and isinstance(v, str) and v.startswith("EVASECRET_"):
                return v
        for v in obj.values():
            t = _find_token(v, depth + 1)
            if t:
                return t
    return None
