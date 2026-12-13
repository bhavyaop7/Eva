"""providers.yaml: which provider and model each role uses, outage failover
order, prices and per-provider daily spend caps.

Every provider speaks the Anthropic Messages API shape (POST {base_url}/v1/messages).
Tools are plain client tools; nothing here uses MCP or prompt caching, so the
same requests work on Claude, DeepSeek's and GLM's Anthropic-shaped endpoints.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

import yaml

ROLES = ("planner", "hunter", "validator", "triager", "owner")


class ProviderConfigError(Exception):
    pass


@dataclass
class ProviderSpec:
    name: str
    kind: str  # "anthropic" (Messages API over HTTP) or "demo" (offline, no key)
    base_url: str = ""
    key_env: str = ""
    price_in_per_mtok: float = 0.0
    price_out_per_mtok: float = 0.0
    daily_cap_usd: float = 0.0
    timeout_s: float = 120.0
    max_tokens: int = 16000
    prompt_cache: bool = False

    def cost(self, input_tokens: int, output_tokens: int, cache_read: int = 0, cache_write: int = 0) -> float:
        """Cache reads bill at a tenth of the input price, cache writes at 1.25x
        (Anthropic's list rates for 5-minute caching)."""
        billed_in = input_tokens + 1.25 * cache_write + 0.1 * cache_read
        return (billed_in * self.price_in_per_mtok + output_tokens * self.price_out_per_mtok) / 1_000_000

    @property
    def host(self) -> str:
        return (urlsplit(self.base_url).hostname or "").lower()


@dataclass
class RoleChoice:
    provider: str
    model: str


@dataclass
class ProvidersConfig:
    providers: dict[str, ProviderSpec]
    roles: dict[str, list[RoleChoice]] = field(default_factory=dict)
    triager_differs_from_hunter: bool = True

    def chain(self, role: str) -> list[RoleChoice]:
        if role not in self.roles:
            raise ProviderConfigError(f"no providers configured for role {role!r}")
        return self.roles[role]


def _num(v, where: str, minimum: float = 0.0) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError) as exc:
        raise ProviderConfigError(f"{where} must be a number") from exc
    if f < minimum:
        raise ProviderConfigError(f"{where} must be at least {minimum}")
    return f


def parse_providers(data: dict) -> ProvidersConfig:
    if not isinstance(data, dict) or set(data) - {"providers", "roles", "triager_differs_from_hunter"}:
        raise ProviderConfigError("providers.yaml takes 'providers', 'roles' and 'triager_differs_from_hunter'")
    raw = data.get("providers") or {}
    if not isinstance(raw, dict) or not raw:
        raise ProviderConfigError("providers must be a non-empty mapping")
    provs: dict[str, ProviderSpec] = {}
    for name, p in raw.items():
        where = f"providers.{name}"
        if not isinstance(p, dict):
            raise ProviderConfigError(f"{where} must be a mapping")
        allowed = {"kind", "base_url", "key_env", "price_in_per_mtok", "price_out_per_mtok",
                   "daily_cap_usd", "timeout_s", "max_tokens", "prompt_cache"}
        if set(p) - allowed:
            raise ProviderConfigError(f"{where}: unknown keys {sorted(set(p) - allowed)}")
        kind = p.get("kind", "anthropic")
        if kind == "demo":
            provs[name] = ProviderSpec(name=name, kind="demo")
            continue
        if kind != "anthropic":
            raise ProviderConfigError(f"{where}.kind must be 'anthropic' or 'demo'")
        base = str(p.get("base_url", "")).rstrip("/")
        parts = urlsplit(base)
        local = (parts.hostname or "") in ("127.0.0.1", "localhost")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ProviderConfigError(f"{where}.base_url must be https (http only for localhost)")
        if parts.username or parts.password or parts.query:
            raise ProviderConfigError(f"{where}.base_url must not carry credentials or a query")
        key_env = str(p.get("key_env", ""))
        if not key_env.isidentifier():
            raise ProviderConfigError(f"{where}.key_env must name the .env variable holding the key")
        for k in ("price_in_per_mtok", "price_out_per_mtok", "daily_cap_usd"):
            if p.get(k) in (None, ""):
                raise ProviderConfigError(f"{where}.{k} is required (copy it from the provider's price page)")
        spec = ProviderSpec(
            name=name, kind="anthropic", base_url=base, key_env=key_env,
            price_in_per_mtok=_num(p["price_in_per_mtok"], f"{where}.price_in_per_mtok"),
            price_out_per_mtok=_num(p["price_out_per_mtok"], f"{where}.price_out_per_mtok"),
            daily_cap_usd=_num(p["daily_cap_usd"], f"{where}.daily_cap_usd"),
            timeout_s=_num(p.get("timeout_s", 120), f"{where}.timeout_s", 1),
            max_tokens=int(_num(p.get("max_tokens", 16000), f"{where}.max_tokens", 256)),
        )
        cache = p.get("prompt_cache")
        if cache is None:
            # On by default only where the endpoint is known to accept cache_control.
            cache = spec.host == "api.anthropic.com"
        if not isinstance(cache, bool):
            raise ProviderConfigError(f"{where}.prompt_cache must be true or false")
        spec.prompt_cache = cache
        if spec.price_in_per_mtok <= 0 or spec.price_out_per_mtok <= 0:
            raise ProviderConfigError(f"{where}: prices must be above 0, or spend caps cannot work")
        provs[name] = spec

    roles: dict[str, list[RoleChoice]] = {}
    for role, chain in (data.get("roles") or {}).items():
        if role not in ROLES:
            raise ProviderConfigError(f"unknown role {role!r}; roles are {ROLES}")
        if isinstance(chain, dict):
            chain = [chain]
        if not isinstance(chain, list) or not chain:
            raise ProviderConfigError(f"roles.{role} must list at least one provider")
        out = []
        for c in chain:
            if not isinstance(c, dict) or set(c) - {"provider", "model"} or "provider" not in c:
                raise ProviderConfigError(f"roles.{role} entries take 'provider' and 'model'")
            if c["provider"] not in provs:
                raise ProviderConfigError(f"roles.{role}: provider {c['provider']!r} is not defined")
            model = str(c.get("model", "demo" if provs[c["provider"]].kind == "demo" else ""))
            if not model:
                raise ProviderConfigError(f"roles.{role}: model is required for {c['provider']}")
            out.append(RoleChoice(c["provider"], model))
        roles[role] = out
    return ProvidersConfig(provs, roles, bool(data.get("triager_differs_from_hunter", True)))


def load_providers(path: str) -> ProvidersConfig:
    try:
        with open(path, encoding="utf-8") as fh:
            return parse_providers(yaml.safe_load(fh))
    except FileNotFoundError as exc:
        raise ProviderConfigError(f"{path} not found; copy providers.example.yaml to providers.yaml") from exc
    except yaml.YAMLError as exc:
        raise ProviderConfigError(f"providers.yaml is not valid YAML: {exc}") from exc


DEMO_ONLY = {"providers": {"demo": {"kind": "demo"}},
             "roles": {r: [{"provider": "demo"}] for r in ROLES}}

EXAMPLE = """\
# providers.yaml: copy to providers.yaml and edit. Keys go in .env, never here.
# Every provider must speak the Anthropic Messages API shape.
# Prices are USD per million tokens; copy them from each provider's price page.
# daily_cap_usd is enforced in code per provider per UTC day.

providers:
  claude:
    base_url: https://api.anthropic.com
    key_env: ANTHROPIC_API_KEY
    price_in_per_mtok: 4.00     # claude-opus-5-5 list price; check before use
    price_out_per_mtok: 20.00
    daily_cap_usd: 5
  deepseek:
    base_url: https://api.deepseek.com/anthropic
    key_env: DEEPSEEK_API_KEY
    price_in_per_mtok:          # fill in from DeepSeek's price page
    price_out_per_mtok:
    daily_cap_usd: 2
  glm:
    base_url: https://api.z.ai/api/anthropic
    key_env: ZAI_API_KEY
    price_in_per_mtok:          # fill in from Z.ai's price page
    price_out_per_mtok:
    daily_cap_usd: 2
  demo:
    kind: demo                  # offline, no key, scripted; for trying the harness

# Each role lists providers in order. The next one is used ONLY on an outage
# (HTTP 5xx or timeout). A refusal is never routed to another provider.
roles:
  planner:   [{provider: demo}]   # reserved: the orchestrator is code; no model plans today
# Model names for DeepSeek and GLM below are examples: check each provider's
# current model list and put the exact name here.
  hunter:    [{provider: claude, model: claude-opus-5-5}, {provider: deepseek, model: deepseek-chat}]
  validator: [{provider: demo}]   # the validator is code; this role is not called by a model today
  triager:   [{provider: glm, model: glm-4.6}, {provider: claude, model: claude-opus-5-5}]
# Optional: the component-owner reader. Without it, the owner uses the triager's list.
# owner:     [{provider: deepseek, model: deepseek-chat}, {provider: claude, model: claude-opus-5-5}]

# The cold readers (triager, owner) use the first provider in their list that
# differs from the hunter's, where one is configured.
# prompt_cache: true|false on a provider marks cache breakpoints so each turn
# re-reads the conversation at the cache-read price. It is on by default for
# api.anthropic.com only; turn it on elsewhere only if that endpoint takes
# cache_control.
triager_differs_from_hunter: true
"""
