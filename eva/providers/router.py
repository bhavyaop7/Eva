"""Role router: picks the provider and model for a role, enforces spend caps,
fails over only on an outage, and never routes around a refusal.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from ..core.redact import Redactor
from .client import HttpMessagesClient, Outage, ProviderError
from .config import ProvidersConfig, RoleChoice
from .demo import DemoBackend
from .spend import SpendCapReached, SpendLedger


class Refused(Exception):
    """The model declined. Logged and shown to you; never sent to another provider."""

    def __init__(self, result: "CallResult", detail: str) -> None:
        super().__init__(f"{result.provider} ({result.model}) refused the {result.role} request: {detail}")
        self.result = result
        self.detail = detail


class AllProvidersDown(Outage):
    pass


@dataclass
class CallResult:
    role: str
    provider: str
    model: str
    message: dict
    input_tokens: int
    output_tokens: int
    cost_usd: float
    failovers: list[str] = field(default_factory=list)
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    @property
    def stop_reason(self) -> str:
        return str(self.message.get("stop_reason") or "")

    @property
    def content(self) -> list:
        return list(self.message.get("content") or [])


def estimate_tokens(*parts) -> int:
    return max(1, len(json.dumps(parts, default=str)) // 3)


class Router:
    def __init__(self, config: ProvidersConfig, env: dict[str, str], ledger: SpendLedger,
                 redactor: Redactor | None = None, tunnel: str | None = None,
                 log: logging.Logger | None = None, demo: DemoBackend | None = None) -> None:
        self.config = config
        self.env = env
        self.ledger = ledger
        self.redactor = redactor or Redactor()
        self.tunnel = tunnel
        self.log = log or logging.getLogger("eva.providers")
        self.demo = demo or DemoBackend()
        self._backends: dict[str, object] = {}
        for spec in config.providers.values():
            if spec.kind == "anthropic" and env.get(spec.key_env):
                self.redactor.add_secret(env[spec.key_env])

    def backend(self, name: str):
        if name in self._backends:
            return self._backends[name]
        spec = self.config.providers[name]
        if spec.kind == "demo":
            b = self.demo
        elif spec.kind == "openai":
            raise ProviderError(f"{name} speaks only the OpenAI shape, which EVA carries for the agent team only; "
                                "EVA's own hunters and triager need an Anthropic-shaped provider")
        else:
            key = self.env.get(spec.key_env, "")
            if not key and self.tunnel:
                key = "held-by-gateway"  # the gateway sets the real key
            if not key:
                raise ProviderError(f"{name}: {spec.key_env} is not set in .env")
            b = HttpMessagesClient(name, spec.base_url, key, spec.timeout_s, tunnel=self.tunnel,
                                   prompt_cache=spec.prompt_cache)
        self._backends[name] = b
        return b

    def chain_for(self, role: str, avoid_provider: str | None = None) -> list[RoleChoice]:
        chain = list(self.config.chain(role))
        if avoid_provider and role in ("triager", "owner") and self.config.triager_differs_from_hunter:
            different = [c for c in chain if c.provider != avoid_provider]
            same = [c for c in chain if c.provider == avoid_provider]
            chain = different + same
        return chain

    def call(self, role: str, *, system: str, messages: list, tools: list | None = None,
             max_tokens: int | None = None, avoid_provider: str | None = None) -> CallResult:
        tools = tools or []
        failovers: list[str] = []
        for choice in self.chain_for(role, avoid_provider):
            spec = self.config.providers[choice.provider]
            mt = max_tokens or (spec.max_tokens if spec.kind != "demo" else 4096)
            worst = spec.cost(estimate_tokens(system, messages, tools), mt, model=choice.model)
            if spec.kind != "demo":
                try:
                    self.ledger.check(spec.name, spec.daily_cap_usd, worst)
                except SpendCapReached as exc:
                    self.ledger.event(spec.name, role, "spend_cap", str(exc))
                    self.log.warning("spend cap: %s", exc)
                    raise
            try:
                msg = self.backend(spec.name).send(role=role, model=choice.model, system=system,
                                                   messages=messages, tools=tools, max_tokens=mt)
            except Outage as exc:
                detail = self.redactor.text(str(exc))
                self.ledger.event(spec.name, role, "outage", detail)
                self.log.warning("outage on %s for %s: %s; trying the next listed provider", spec.name, role, detail)
                failovers.append(f"{spec.name}: {detail}")
                continue
            except ProviderError as exc:
                detail = self.redactor.text(str(exc))
                self.ledger.event(spec.name, role, "error", detail)
                self.log.error("provider error on %s for %s: %s (not failed over)", spec.name, role, detail)
                raise ProviderError(detail, exc.status) from None
            usage = msg.get("usage") or {}
            tin = int(usage.get("input_tokens") or 0)
            tout = int(usage.get("output_tokens") or 0)
            cread = int(usage.get("cache_read_input_tokens") or 0)
            cwrite = int(usage.get("cache_creation_input_tokens") or 0)
            cost = spec.cost(tin, tout, cread, cwrite, model=choice.model) if spec.kind != "demo" else 0.0
            self.ledger.record(spec.name, choice.model, role, tin + cread + cwrite, tout, cost)
            result = CallResult(role, spec.name, choice.model, msg, tin, tout, cost, failovers, cread, cwrite)
            if result.stop_reason == "refusal":
                details = msg.get("stop_details") or {}
                detail = self.redactor.text(json.dumps(details) if details else "no details given")
                self.ledger.event(spec.name, role, "refusal", detail)
                self.log.warning("refusal from %s (%s) for %s: %s", spec.name, choice.model, role, detail)
                raise Refused(result, detail)
            return result
        raise AllProvidersDown(f"every provider listed for {role} had an outage: " + "; ".join(failovers))
