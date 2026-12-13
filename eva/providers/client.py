"""A small client for the Anthropic Messages API shape, over the standard library.

It works against any base URL that speaks that shape (Claude, DeepSeek's and
GLM's Anthropic endpoints). It sends plain client tools only: no MCP servers
and no provider-specific fields. Where providers.yaml turns prompt_cache on,
it marks two cache breakpoints: the system page (which caches the tools and
the page) and the newest message (which caches the history so far), so each
turn re-reads the conversation at the cache-read price.

Errors are sorted into two kinds, because failover depends on it:
  Outage       HTTP 5xx (including 529 overloaded), a timeout or a refused
               connection. The router may move to the next listed provider.
  ProviderError anything else (401, 400, 404, 429, bad JSON). Never failed over.
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.request
from typing import Protocol

API_VERSION = "2023-06-01"


class ProviderError(Exception):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class Outage(ProviderError):
    pass


class MessagesBackend(Protocol):
    def send(self, *, role: str, model: str, system: str, messages: list, tools: list,
             max_tokens: int) -> dict: ...


_EPHEMERAL = {"type": "ephemeral"}


def cache_marked(system: str, messages: list) -> tuple[list, list]:
    """Copies of system and messages with cache_control on the system page and
    on the last block of the newest message. The caller's list is not changed,
    so what the loop keeps (and passes back) stays exactly what the model sent."""
    sys_blocks = [{"type": "text", "text": system, "cache_control": _EPHEMERAL}] if system else []
    out = list(messages)
    if out:
        last = dict(out[-1])
        content = last.get("content")
        if isinstance(content, str):
            content = [{"type": "text", "text": content}]
        if isinstance(content, list) and content:
            content = [dict(b) for b in content]
            content[-1]["cache_control"] = _EPHEMERAL
            last["content"] = content
        out[-1] = last
    return sys_blocks, out


class HttpMessagesClient:
    """POST {base_url}/v1/messages. When tunnel is set (inside the sandbox),
    the request goes to the gateway's provider tunnel instead, which forwards
    it only to the base_url configured for this provider."""

    def __init__(self, name: str, base_url: str, api_key: str, timeout_s: float,
                 tunnel: str | None = None, prompt_cache: bool = False) -> None:
        self.name = name
        self.prompt_cache = prompt_cache
        self.base_url = base_url.rstrip("/")
        self._key = api_key
        self.timeout_s = timeout_s
        self.tunnel = tunnel.rstrip("/") if tunnel else None

    def _url(self) -> str:
        if self.tunnel:
            return f"{self.tunnel}/v1/provider/{self.name}/v1/messages"
        return f"{self.base_url}/v1/messages"

    def send(self, *, role: str, model: str, system: str, messages: list, tools: list,
             max_tokens: int) -> dict:
        body = {"model": model, "max_tokens": max_tokens, "system": system, "messages": messages}
        if self.prompt_cache:
            body["system"], body["messages"] = cache_marked(system, messages)
        if tools:
            body["tools"] = tools
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self._url(), data=data, method="POST", headers={
            "content-type": "application/json",
            "anthropic-version": API_VERSION,
            "x-api-key": self._key,
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:500].decode("utf-8", "replace")
            if exc.code >= 500:
                raise Outage(f"{self.name}: HTTP {exc.code}", exc.code) from None
            raise ProviderError(f"{self.name}: HTTP {exc.code}: {detail}", exc.code) from None
        except (TimeoutError, socket.timeout) as exc:
            raise Outage(f"{self.name}: timed out after {self.timeout_s}s") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLError):
                raise ProviderError(f"{self.name}: TLS error: {exc.reason}") from None
            if isinstance(exc.reason, (TimeoutError, socket.timeout, ConnectionError, OSError)):
                raise Outage(f"{self.name}: cannot connect: {exc.reason}") from None
            raise ProviderError(f"{self.name}: {exc.reason}") from None
        try:
            msg = json.loads(raw)
        except ValueError as exc:
            raise ProviderError(f"{self.name}: response is not JSON") from exc
        if not isinstance(msg, dict) or "content" not in msg:
            raise ProviderError(f"{self.name}: response has no content")
        return msg
