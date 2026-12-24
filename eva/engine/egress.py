"""The engine's only way to reach a target: the gateway, either in this
process (tests, the eval on Linux) or over HTTP (inside the sandbox)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request


class InProcessEgress:
    def __init__(self, gateway) -> None:
        self.gw = gateway

    def request(self, spec: dict) -> dict:
        return self.gw.request(spec)

    def evidence(self, eid: str) -> dict | None:
        return self.gw.evidence.get(eid)

    def evidence_search(self, text: str) -> list[dict]:
        return self.gw.evidence.search(text)

    def approval_status(self, aid: str) -> dict:
        return self.gw.approval_status(aid)

    def session_labels(self) -> list[str]:
        return self.gw.session_labels()

    def health(self) -> dict:
        return self.gw.health()

    def mail(self, spec: dict) -> dict:
        return self.gw.mail(spec)

    def save_session(self, spec: dict) -> dict:
        return self.gw.save_session(spec)


class HttpEgress:
    def __init__(self, base_url: str, timeout: float = 90) -> None:
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as exc:
            try:
                return json.loads(exc.read())
            except ValueError:
                return {"ok": False, "reason": f"gateway answered {exc.code}"}

    def request(self, spec: dict) -> dict:
        return self._call("POST", "/v1/request", spec)

    def evidence(self, eid: str) -> dict | None:
        from urllib.parse import quote
        r = self._call("GET", f"/v1/evidence/{quote(eid, safe='')}")
        return r if r.get("id") else None

    def evidence_search(self, text: str) -> list[dict]:
        from urllib.parse import quote
        return self._call("GET", "/v1/evidence?search=" + quote(text, safe="")).get("results", [])

    def approval_status(self, aid: str) -> dict:
        from urllib.parse import quote
        return self._call("GET", f"/v1/approval/{quote(aid, safe='')}")

    def session_labels(self) -> list[str]:
        return self._call("GET", "/v1/sessions").get("labels", [])

    def health(self) -> dict:
        return self._call("GET", "/v1/health")

    def mail(self, spec: dict) -> dict:
        return self._call("POST", "/v1/mail", spec)

    def save_session(self, spec: dict) -> dict:
        return self._call("POST", "/v1/session/save", spec)

    def alert(self, spec: dict) -> dict:
        """Ask the gateway (which holds the alert tokens) to send phone alerts for confirmed P1/P2s."""
        return self._call("POST", "/v1/alert", spec)
