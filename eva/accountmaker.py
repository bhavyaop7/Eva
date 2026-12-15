"""EVA makes its two test accounts (attacker and victim) by itself.

For each missing session label:
  1. a fresh temp-mail inbox and a random password (the gateway keeps both;
     this code only sees placeholders),
  2. the sign-up page (scope.yaml test_accounts.signup_path) is opened in
     Chromium through the gateway, or as plain HTML when Chromium is not
     available, and the sign-up form is filled and sent,
  3. the inbox is read; a verification link is opened, or a code is typed
     into the page's code form,
  4. the login page is opened and the login form is sent,
  5. the login (cookie or bearer token, as placeholders) is saved as the
     attacker or victim session and checked against session_health.

It stops and tells you, rather than guessing, when the page shows a CAPTCHA
(EVA does not solve those), when the form needs a terms box ticked and
scope.yaml does not say accept_terms: true, or when the program's account
cap is reached. Every step is retried a few times; a step that keeps failing
is reported with what the page said. Nothing here talks to the target except
through the gateway, so scope, rate limits and evidence all apply.

This is deterministic code, not a model: it needs no model spend.
"""

from __future__ import annotations

import re
import secrets
import time

from .browser.forms import HttpBrowser, has_captcha

EMAIL = re.compile(r"e-?mail|login|user(name)?$", re.I)
PASSWORD_CONFIRM = re.compile(r"confirm|repeat|again|retype|password2|pass2|verify", re.I)
NAME = re.compile(r"(first|last|full|display|user|nick)?[_ -]?name|handle|username", re.I)
TERMS = re.compile(r"terms|agree|accept|tos|policy|consent|conditions", re.I)
NEWS = re.compile(r"news|market|promo|offers|subscribe", re.I)
CODE_FIELD = re.compile(r"code|otp|token|pin|verif", re.I)
SIGNUP_WORDS = re.compile(r"sign.?up|register|join|create", re.I)
LOGIN_WORDS = re.compile(r"log.?in|sign.?in|session", re.I)


class Stop(Exception):
    """A reason to stop that a retry will not fix (CAPTCHA, terms, cap)."""


class ChromiumDriver:
    """The account maker's calls on top of GatewayBrowser (real Chromium)."""

    kind = "chromium"

    def __init__(self, browser) -> None:
        self.b = browser
        self.page: dict = {}

    def open(self, target: str) -> dict:
        out = self.b.open({"url": target})
        if out.get("refused") or out.get("error"):
            self.page = {"forms": [], "text": "", "error": out.get("error"), "captcha": False}
        else:
            self.page = out
        return self.page

    def submit(self, form_index: int, values: dict, tick=()) -> dict:
        page = self.b._page
        form = page.locator("form").nth(form_index)
        try:
            for name, value in values.items():
                el = form.locator(f'[name="{_css(name)}"]').first
                if el.evaluate("e => e.type") in ("hidden",):
                    continue
                el.fill(str(value), timeout=10000)
            for name in tick:
                form.locator(f'[name="{_css(name)}"]').first.check(timeout=10000)
            form.evaluate("f => f.requestSubmit ? f.requestSubmit() : f.submit()")
            try:
                page.wait_for_load_state("networkidle", timeout=15000)
            except Exception:  # noqa: BLE001 - a page that keeps polling is fine
                pass
        except Exception as exc:  # noqa: BLE001
            return {"error": f"submit failed: {str(exc).splitlines()[0][:200]}", "forms": [], "text": ""}
        self.page = self.b.summary()
        return self.page

    def post_json(self, target: str, data: dict) -> dict:
        import json
        page = self.b._page
        url = self.b._url(target)
        try:
            res = page.evaluate("([u, body]) => fetch(u, {method: 'POST', credentials: 'include', "
                                "headers: {'Content-Type': 'application/json'}, body}).then(r => r.status)",
                                [url, json.dumps(data)])
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc).splitlines()[0][:200], "status": None}
        return {"status": res, "forms": [], "text": ""}

    def reset(self) -> None:
        """A fresh browser context: no cookies or storage from the last account."""
        self.b.close()
        self.page = {}

    def auth_headers(self) -> dict:
        from urllib.parse import urlsplit
        cookie = self.b.cookie_header(urlsplit(self.b.base_url).hostname or "")
        if cookie:
            return {"Cookie": cookie}
        try:
            tok = self.b._page.evaluate(
                "() => { for (const s of [localStorage, sessionStorage]) for (let i = 0; i < s.length; i++) {"
                " const v = s.getItem(s.key(i)) || ''; const m = v.match(/EVASECRET_[0-9a-f]{16}/);"
                " if (m) return m[0]; } return null; }")
        except Exception:  # noqa: BLE001
            tok = None
        return {"Authorization": f"Bearer {tok}"} if tok else {}

    def close(self) -> None:
        self.b.close()


def _css(name: str) -> str:
    return name.replace("\\", "\\\\").replace('"', '\\"')


def pick_form(page: dict, kind: str) -> tuple[int, dict] | None:
    """The sign-up, login or code form on a page."""
    best, best_score = None, -1
    for f in page.get("forms") or []:
        fields = [x for x in f.get("fields") or [] if x.get("name")]
        pw = [x for x in fields if x.get("type") == "password"]
        em = [x for x in fields if x.get("type") == "email" or EMAIL.search(x.get("name", ""))
              or EMAIL.search(x.get("label", "")) or x.get("autocomplete") in ("email", "username")]
        code = [x for x in fields if x.get("type") not in ("hidden", "password", "checkbox")
                and (CODE_FIELD.search(x.get("name", "")) or CODE_FIELD.search(x.get("label", ""))
                     or x.get("autocomplete") == "one-time-code")]
        where = (f.get("action") or "") + " " + (f.get("id") or "")
        if kind == "code":
            score = 10 + len(code) if code and not pw else -1
        elif kind == "signup":
            score = (10 if pw and em else -1) + len(pw) * 2 + (5 if SIGNUP_WORDS.search(where) else 0) \
                + (-3 if LOGIN_WORDS.search(where) else 0) + len(fields)
        else:
            score = (10 if pw and em else -1) + (5 if LOGIN_WORDS.search(where) else 0) \
                + (-5 if len(pw) > 1 else 0) - len(fields)
        if score > best_score and score >= 0:
            best, best_score = (f["index"], f), score
    return best


def fill_values(form: dict, *, email: str, password: str, handle: str, code: str | None = None,
                accept_terms: bool = False) -> tuple[dict, list]:
    values, tick = {}, []
    for x in form.get("fields") or []:
        name, typ, label = x.get("name", ""), x.get("type", ""), x.get("label", "")
        if not name or typ in ("hidden", "submit", "file"):
            continue
        both = name + " " + label
        if typ == "checkbox":
            if TERMS.search(both):
                if not accept_terms:
                    raise Stop(f"the form needs its terms box ({name}) ticked; tick it by hand, or set "
                               "test_accounts.accept_terms: true in scope.yaml if the program allows it")
                tick.append(name)
            elif x.get("required") and not NEWS.search(both):
                tick.append(name)
            continue
        if typ == "password":
            values[name] = password
        elif code is not None and (CODE_FIELD.search(both) or x.get("autocomplete") == "one-time-code"):
            values[name] = code
        elif typ == "email" or EMAIL.search(name) or EMAIL.search(label) or x.get("autocomplete") in ("email", "username"):
            values[name] = email
        elif NAME.search(both):
            values[name] = handle
        elif typ in ("select", "radio"):
            continue
        elif x.get("required"):
            values[name] = handle
    return values, tick


class AccountMaker:
    def __init__(self, *, egress, scope, base_url: str, driver=None, events=None, retries: int = 3,
                 verify_wait: float = 120.0, poll: float = 3.0, log=None) -> None:
        self.egress = egress
        self.scope = scope
        self.ta = scope.test_accounts
        self.base_url = base_url.rstrip("/")
        self.driver = driver
        self.events = events
        self.retries = retries
        self.verify_wait = verify_wait
        self.poll = poll
        self.sleep = time.sleep
        self.say = log or (lambda msg: None)
        self.accounts: dict[str, dict] = {}

    # ---- setup -----------------------------------------------------------
    def _driver(self):
        if self.driver is not None:
            return self.driver
        from .browser.tool import GatewayBrowser, chromium_installed
        if chromium_installed():
            self.driver = ChromiumDriver(GatewayBrowser(egress=self.egress, scope=self.scope, base_url=self.base_url,
                                                        agent_id="accounts"))
        else:
            self.driver = HttpBrowser(egress=self.egress, scope=self.scope, base_url=self.base_url)
        return self.driver

    def _emit(self, kind: str, **kw) -> None:
        if self.events:
            self.events.emit(kind, **kw)

    def missing(self, labels=("attacker", "victim")) -> list[str]:
        have = set(self.egress.session_labels())
        return [x for x in labels if x not in have]

    # ---- the whole flow ----------------------------------------------------
    def run(self, labels=("attacker", "victim")) -> dict:
        if not self.ta.create_allowed:
            return {"ok": False, "made": [], "stopped": "scope.yaml does not let EVA create accounts "
                    "(test_accounts.create_allowed); log in yourself with eva session"}
        if not self.ta.signup_path:
            return {"ok": False, "made": [], "stopped": "scope.yaml test_accounts.signup_path is not set"}
        todo = self.missing(labels)
        made, failed, stopped = [], {}, ""
        try:
            for label in todo:
                last = ""
                # each account starts with no cookies, so one account's login is never saved as another's
                self._driver().reset()
                for attempt in range(1, self.retries + 1):
                    try:
                        self.say(f"{label}: attempt {attempt} with {self._driver().kind}")
                        self._one(label)
                        made.append(label)
                        failed.pop(label, None)
                        break
                    except Stop:
                        raise
                    except Exception as exc:  # noqa: BLE001 - a failed step is retried, then reported
                        last = str(exc)[:300]
                        failed[label] = last
                        self.say(f"{label}: attempt {attempt} failed: {last}")
                        self.sleep(min(10.0, 2.0 * attempt))
        except Stop as exc:
            stopped = str(exc)
        finally:
            if self.driver is not None:
                self.driver.close()
        return {"ok": not failed and not stopped and len(made) == len(todo), "made": made, "failed": failed,
                "stopped": stopped, "driver": getattr(self.driver, "kind", "none"),
                "accounts": {k: {"account_id": v["account_id"], "email": v["email"], "state": v["state"]}
                             for k, v in self.accounts.items()}}

    def _one(self, label: str) -> None:
        d = self._driver()
        acc = self.accounts.get(label)
        if acc is None:
            r = self.egress.mail({"op": "new_account", "purpose": f"{label} test account"})
            if not r.get("ok"):
                if r.get("refused"):
                    raise Stop(r.get("reason") or "account refused")
                raise RuntimeError(f"no inbox: {r.get('error') or r}")
            acc = {"account_id": r["account_id"], "email": r["email"], "password": r["password"],
                   "handle": "eva" + secrets.token_hex(4), "state": "inbox ready"}
            self.accounts[label] = acc
            self._emit("account_created", account_id=acc["account_id"], email=acc["email"], label=label)

        if acc["state"] in ("inbox ready",):
            self._signup(d, acc)
            acc["state"] = "signed up"
            self.egress.mail({"op": "mark", "account_id": acc["account_id"], "status": "signed up"})
        if acc["state"] == "signed up":
            self._verify(d, acc)
            acc["state"] = "verified"
        if acc["state"] == "verified":
            headers = self._login(d, acc)
            r = self.egress.save_session({"label": label, "host": _host(self.base_url), "headers": headers})
            if not r.get("ok"):
                raise RuntimeError(f"saving the {label} session failed: {r.get('error')}")
            ok, why = self._healthy(label, acc)
            if not ok:
                raise RuntimeError(f"the {label} login does not pass session_health: {why}")
            acc["state"] = "logged in"
            self.egress.mail({"op": "mark", "account_id": acc["account_id"], "status": "logged in",
                              "session_label": label})
            self._emit("session_saved", label=label, agent="accounts")

    # ---- steps -----------------------------------------------------------
    def _page(self, d, path: str) -> dict:
        page = d.open(path)
        if page.get("captcha") or has_captcha(page.get("text", "")):
            raise Stop(f"{path} shows a CAPTCHA; EVA does not solve those. Make this account by hand and save it "
                       "with eva session")
        if page.get("error"):
            raise RuntimeError(f"{path}: {page['error']}")
        return page

    def _signup(self, d, acc: dict) -> None:
        page = self._page(d, self.ta.signup_path)
        picked = pick_form(page, "signup")
        if picked is None:
            # A JSON sign-up API (no HTML form): post email and password.
            r = d.post_json(self.ta.signup_path, {"email": acc["email"], "password": acc["password"]})
            if not (200 <= int(r.get("status") or 0) < 300):
                raise RuntimeError(f"sign-up page has no form and a JSON sign-up returned {r.get('status')}: "
                                   f"{(r.get('text') or r.get('error') or '')[:150]}")
            return
        idx, form = picked
        values, tick = fill_values(form, email=acc["email"], password=acc["password"], handle=acc["handle"],
                                   accept_terms=self.ta.accept_terms)
        out = d.submit(idx, values, tick)
        if out.get("error"):
            raise RuntimeError(f"sign-up: {out['error']}")
        if out.get("captcha"):
            raise Stop("the sign-up answered with a CAPTCHA; EVA does not solve those")
        status = int(out.get("status") or 200)
        if status >= 400 and status != 409:
            raise RuntimeError(f"sign-up returned {status}: {out.get('text', '')[:150]}")

    def _verify(self, d, acc: dict) -> None:
        deadline = time.monotonic() + self.verify_wait
        msgs = []
        while True:
            box = self.egress.mail({"op": "inbox", "account_id": acc["account_id"]})
            msgs = box.get("messages") or []
            if msgs or time.monotonic() >= deadline:
                break
            self.sleep(self.poll)
        if not msgs:
            self.say(f"{acc['email']}: no verification mail after {int(self.verify_wait)}s; trying to log in anyway")
            return
        m = msgs[-1]
        if m.get("links"):
            page = d.open(m["links"][0])
            if page.get("error"):
                raise RuntimeError(f"verification link: {page['error']}")
            return
        if m.get("codes"):
            code = m["codes"][0]
            page = d.page if pick_form(getattr(d, "page", {}) or {}, "code") else {}
            if not page and self.ta.verify_path:
                page = self._page(d, self.ta.verify_path)
            picked = pick_form(page or {}, "code")
            if picked is None:
                raise RuntimeError("the mail has a code but no page with a code form was found "
                                   "(set test_accounts.verify_path)")
            idx, form = picked
            values, tick = fill_values(form, email=acc["email"], password=acc["password"], handle=acc["handle"],
                                       code=code, accept_terms=self.ta.accept_terms)
            out = d.submit(idx, values, tick)
            if out.get("error") or int(out.get("status") or 200) >= 400:
                raise RuntimeError(f"code form: {out.get('error') or out.get('status')}")

    def _login(self, d, acc: dict) -> dict:
        headers = d.auth_headers()
        if headers and self._probe(headers):
            return headers
        path = self.ta.login_path or self.ta.signup_path
        page = self._page(d, path)
        picked = pick_form(page, "login")
        if picked is None:
            r = d.post_json(path, {"email": acc["email"], "password": acc["password"]})
            if not (200 <= int(r.get("status") or 0) < 300):
                raise RuntimeError(f"login page has no form and a JSON login returned {r.get('status')}")
        else:
            idx, form = picked
            values, tick = fill_values(form, email=acc["email"], password=acc["password"], handle=acc["handle"],
                                       accept_terms=self.ta.accept_terms)
            out = d.submit(idx, values, tick)
            if out.get("error"):
                raise RuntimeError(f"login: {out['error']}")
            if int(out.get("status") or 200) >= 400:
                raise RuntimeError(f"login returned {out.get('status')}: {out.get('text', '')[:150]}")
        headers = d.auth_headers()
        if not headers:
            raise RuntimeError("logged in, but no cookie or token came back to save")
        return headers

    def _probe(self, headers: dict) -> bool:
        """Are these login headers already good? Only with a session_health page to ask."""
        sh = self.scope.session_health
        if not sh:
            return False
        r = self.egress.request({"method": "GET", "url": self.base_url + sh.path, "headers": headers,
                                 "vault": True, "session": None, "why": "account set-up: already logged in?"})
        return bool(r.get("ok")) and r.get("status") == sh.expect_status and \
            (not sh.must_contain or sh.must_contain in (r.get("body") or ""))

    def _healthy(self, label: str, acc: dict | None = None) -> tuple[bool, str]:
        sh = self.scope.session_health
        if not sh:
            return True, "no session_health page in scope.yaml to check against"
        r = self.egress.request({"method": "GET", "url": self.base_url + sh.path, "session": label,
                                 "why": f"session health for {label}"})
        if not r.get("ok"):
            return False, r.get("reason") or r.get("error") or "refused"
        if r.get("status") != sh.expect_status:
            return False, f"{sh.path} returned {r.get('status')}, expected {sh.expect_status}"
        body = r.get("body") or ""
        if sh.must_contain and sh.must_contain not in body:
            return False, f"{sh.path} does not contain {sh.must_contain!r}"
        if acc is not None:
            others = [a["email"] for k, a in self.accounts.items() if k != label and a["email"] != acc["email"]]
            if any(o and o in body for o in others):
                return False, f"{sh.path} shows another EVA account; the {label} login is not its own"
        return True, "ok"


def _host(url: str) -> str:
    from urllib.parse import urlsplit
    return urlsplit(url).netloc


def base_url_for(scope) -> str:
    """The first in-scope host as a URL (where the sign-up page lives)."""
    from .agentrun import scope_targets
    targets = scope_targets(scope)
    return targets[0].rstrip("/") if targets else ""


def ensure_accounts(egress, scope, base_url: str = "", *, events=None, say=None,
                    labels=("attacker", "victim")) -> dict | None:
    """Make the missing attacker/victim accounts, if scope.yaml lets EVA make
    accounts. None when nothing was needed."""
    ta = scope.test_accounts
    if not ta.create_allowed or not ta.signup_path or not hasattr(egress, "session_labels"):
        return None
    try:
        have = set(egress.session_labels())
    except Exception:  # noqa: BLE001 - the gateway answers later with a clear refusal
        return None
    if all(x in have for x in labels):
        return None
    base = base_url or base_url_for(scope)
    if not base:
        return {"ok": False, "made": [], "failed": {}, "stopped": "no in-scope host to sign up on"}
    m = AccountMaker(egress=egress, scope=scope, base_url=base, events=events, log=say)
    return m.run(labels)
