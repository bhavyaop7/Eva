"""Phone alerts when EVA confirms a P1 or P2 finding.

Channels (set the ones you use in .env; none is needed):
  EVA_ALERT_TELEGRAM_TOKEN + EVA_ALERT_TELEGRAM_CHAT   a Telegram bot you made with @BotFather
  EVA_ALERT_DISCORD_WEBHOOK                            a Discord channel webhook URL
  EVA_ALERT_NTFY_URL                                   an ntfy topic URL (https://ntfy.sh/<long-random-topic>)

What is sent is built here from findings/<id>.json, never from text a caller passes: the
severity, the program, the finding's title (cut to 150 characters) and where the draft is. No
request, response, evidence, header or token is ever sent. Only findings that EVA's validator
confirmed (status validated) with severity critical or high (P1 or P2) are sent, each once, at
most EVA_ALERT_MAX_PER_DAY (default 20) a day. The state lives in the program's .gateway/
folder, which the engine container cannot see.

In a container the engine has no internet, so it asks the gateway (POST /v1/alert with the
finding id) and the gateway, which holds the tokens, sends it. On your own machine without a
gateway, `eva alerts` sends directly.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ALERT_VARS = ("EVA_ALERT_TELEGRAM_TOKEN", "EVA_ALERT_TELEGRAM_CHAT", "EVA_ALERT_DISCORD_WEBHOOK",
              "EVA_ALERT_NTFY_URL", "EVA_ALERT_MAX_PER_DAY")
SECRET_VARS = ("EVA_ALERT_TELEGRAM_TOKEN", "EVA_ALERT_DISCORD_WEBHOOK", "EVA_ALERT_NTFY_URL")
SEVERE = {"critical": "P1", "p1": "P1", "high": "P2", "p2": "P2"}
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_DISCORD = re.compile(r"^https://(discord\.com|discordapp\.com|canary\.discord\.com)/api/webhooks/\d+/[\w-]+$")
_TG_TOKEN = re.compile(r"^\d{5,15}:[\w-]{20,80}$")
_TG_CHAT = re.compile(r"^(-?\d{1,20}|@\w{4,64})$")


def env_from(dotenv: dict[str, str] | None = None) -> dict[str, str]:
    dotenv = dotenv or {}
    return {k: (dotenv.get(k) or os.environ.get(k, "")).strip() for k in ALERT_VARS
            if (dotenv.get(k) or os.environ.get(k, "")).strip()}


def channels(env: dict[str, str]) -> list[tuple[str, str]]:
    """[(name, problem or "")] for each channel that is set; a problem means it will not be used."""
    out = []
    tok, chat = env.get("EVA_ALERT_TELEGRAM_TOKEN", ""), env.get("EVA_ALERT_TELEGRAM_CHAT", "")
    if tok or chat:
        bad = "" if _TG_TOKEN.match(tok) and _TG_CHAT.match(chat) else \
            "EVA_ALERT_TELEGRAM_TOKEN must look like 123456:ABC... and EVA_ALERT_TELEGRAM_CHAT like 123456789"
        out.append(("telegram", bad))
    hook = env.get("EVA_ALERT_DISCORD_WEBHOOK", "")
    if hook:
        out.append(("discord", "" if _DISCORD.match(hook) else "EVA_ALERT_DISCORD_WEBHOOK must be a discord.com webhook URL"))
    ntfy = env.get("EVA_ALERT_NTFY_URL", "")
    if ntfy:
        sp = urllib.parse.urlsplit(ntfy)
        ok = sp.scheme == "https" and sp.hostname and len(sp.path.strip("/")) >= 8 and not sp.query \
            and not sp.username
        out.append(("ntfy", "" if ok else "EVA_ALERT_NTFY_URL must be https with a long topic name, no query"))
    return out


def _clean(text: str, n: int) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()
    return text if len(text) <= n else text[: n - 3].rstrip() + "..."


def message(program: str, finding: dict) -> str:
    sev = str(finding.get("severity") or "").lower()
    p = SEVERE.get(sev, sev.upper())
    title = _clean(re.sub(r"^\[agents\]\s*", "", str(finding.get("title") or "untitled")), 150)
    cid = finding.get("id") or ""
    return (f"EVA confirmed a {p} ({sev}) on {program}\n{title}\n"
            f"Finding {cid}: draft in programs/{program}/review/{cid}.md\n"
            "Read and submit it yourself; EVA never submits.")


def _post(url: str, data: bytes, headers: dict[str, str], opener) -> int:
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with opener(req, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0


def send(env: dict[str, str], text: str, opener=urllib.request.urlopen) -> dict[str, str]:
    """Send text to every usable channel. Returns {channel: "sent" | "failed (status)"}; never a secret."""
    res = {}
    for name, problem in channels(env):
        if problem:
            res[name] = "not used: " + problem
            continue
        if name == "telegram":
            url = f"https://api.telegram.org/bot{env['EVA_ALERT_TELEGRAM_TOKEN']}/sendMessage"
            body = json.dumps({"chat_id": env["EVA_ALERT_TELEGRAM_CHAT"], "text": text,
                               "disable_web_page_preview": True}).encode()
            st = _post(url, body, {"Content-Type": "application/json"}, opener)
        elif name == "discord":
            body = json.dumps({"content": text, "allowed_mentions": {"parse": []}}).encode()
            st = _post(env["EVA_ALERT_DISCORD_WEBHOOK"], body, {"Content-Type": "application/json"}, opener)
        else:
            st = _post(env["EVA_ALERT_NTFY_URL"], text.encode(), {"Title": "EVA finding", "Priority": "high",
                                                                     "Tags": "rotating_light"}, opener)
        res[name] = "sent" if 200 <= st < 300 else f"failed ({st or 'no connection'})"
    return res


class Notifier:
    """Sends each confirmed P1/P2 once. State: <program>/.gateway/alerts.json."""

    def __init__(self, program_dir: str, program: str, env: dict[str, str], clock=time.time,
                 opener=urllib.request.urlopen) -> None:
        self.dir, self.program, self.env, self.clock, self.opener = program_dir, program, env, clock, opener
        self.state_path = os.path.join(program_dir, ".gateway", "alerts.json")
        try:
            self.cap = max(1, int(env.get("EVA_ALERT_MAX_PER_DAY") or 20))
        except ValueError:
            self.cap = 20

    def _state(self) -> dict:
        try:
            with open(self.state_path, encoding="utf-8") as fh:
                st = json.load(fh)
            return st if isinstance(st, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, st: dict) -> None:
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(st, fh, indent=1)
        os.replace(tmp, self.state_path)

    def finding(self, cid: str) -> dict | None:
        if not _ID.match(cid or ""):
            return None
        try:
            with open(os.path.join(self.dir, "findings", cid + ".json"), encoding="utf-8") as fh:
                f = json.load(fh)
        except (OSError, ValueError):
            return None
        return f if isinstance(f, dict) else None

    def pending(self) -> list[str]:
        sent = set(self._state().get("sent", {}))
        out = []
        fdir = os.path.join(self.dir, "findings")
        for name in sorted(os.listdir(fdir)) if os.path.isdir(fdir) else []:
            cid = name[:-5] if name.endswith(".json") else ""
            f = self.finding(cid) if cid else None
            if f and cid not in sent and str(f.get("status")) == "validated" \
                    and str(f.get("severity") or "").lower() in SEVERE:
                out.append(cid)
        return out

    def notify(self, cid: str) -> dict:
        f = self.finding(cid)
        if f is None:
            return {"ok": False, "reason": "no such finding"}
        if str(f.get("status")) != "validated":
            return {"ok": False, "reason": "only findings EVA's validator confirmed are sent"}
        if str(f.get("severity") or "").lower() not in SEVERE:
            return {"ok": False, "reason": "only P1 and P2 (critical, high) are sent"}
        st = self._state()
        sent = st.setdefault("sent", {})
        if cid in sent:
            return {"ok": True, "reason": "already sent", "channels": {}}
        day = time.strftime("%Y-%m-%d", time.gmtime(self.clock()))
        today = sum(1 for t in sent.values() if time.strftime("%Y-%m-%d", time.gmtime(t)) == day)
        if today >= self.cap:
            return {"ok": False, "reason": f"daily alert cap reached ({self.cap}, EVA_ALERT_MAX_PER_DAY)"}
        usable = [n for n, p in channels(self.env) if not p]
        if not usable:
            return {"ok": False, "reason": "no alert channel set in .env (see eva/alerts.py)"}
        res = send(self.env, message(self.program, f), self.opener)
        if any(v == "sent" for v in res.values()):
            sent[cid] = self.clock()
            self._save(st)
        return {"ok": any(v == "sent" for v in res.values()), "channels": res}

    def notify_pending(self) -> list[tuple[str, dict]]:
        return [(cid, self.notify(cid)) for cid in self.pending()]

    def test(self) -> dict[str, str]:
        return send(self.env, f"EVA test alert for {self.program}: alerts reach this channel.", self.opener)
