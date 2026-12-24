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

# hunter_effort is not a failover chain: it lists the agent team's sub-agent models from lowest to
# highest effort, all on the hunter's provider (cheap ones for recon and JS reading, Opus for proof).
ROLES = ("planner", "hunter", "validator", "triager", "owner", "hunter_effort")


class ProviderConfigError(Exception):
    pass


@dataclass
class ProviderSpec:
    name: str
    # "anthropic" (Messages API: POST {base_url}/v1/messages), "openai" (Chat Completions:
    # POST {base_url}/chat/completions, agent team only) or "demo" (offline, no key)
    kind: str
    base_url: str = ""
    key_env: str = ""
    price_in_per_mtok: float = 0.0
    price_out_per_mtok: float = 0.0
    daily_cap_usd: float = 0.0
    timeout_s: float = 120.0
    max_tokens: int = 16000
    prompt_cache: bool = False
    # Per-model prices (USD per million tokens) for a provider that serves models at different
    # prices. A model listed here is billed at its own price; any other at the provider's.
    model_prices: dict[str, tuple[float, float]] = field(default_factory=dict)
    # A route that may keep, read or train on prompts (a free tier, for example). Target data goes
    # there only with allow_prompt_keeping: true at the top of providers.yaml.
    keeps_prompts: bool = False
    model_keeps_prompts: set[str] = field(default_factory=set)

    def keeps(self, model: str) -> bool:
        return self.keeps_prompts or model in self.model_keeps_prompts or model.endswith(":free")

    def prices(self, model: str | None = None) -> tuple[float, float]:
        if model:
            for name, pr in self.model_prices.items():
                # Providers answer with the model id they ran, sometimes with a date suffix.
                if model == name or model.startswith(name + "-"):
                    return pr
        return self.price_in_per_mtok, self.price_out_per_mtok

    def cost(self, input_tokens: int, output_tokens: int, cache_read: int = 0, cache_write: int = 0,
             model: str | None = None) -> float:
        """Cache reads bill at a tenth of the input price, cache writes at 1.25x
        (Anthropic's list rates for 5-minute caching)."""
        pin, pout = self.prices(model)
        billed_in = input_tokens + 1.25 * cache_write + 0.1 * cache_read
        return (billed_in * pin + output_tokens * pout) / 1_000_000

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
    allow_prompt_keeping: bool = False

    def route(self, routed: str) -> tuple[ProviderSpec, str] | None:
        """'<provider>/<model>' (what the agent team sends to the gateway) -> (provider, model)."""
        name, sep, model = routed.partition("/")
        spec = self.providers.get(name)
        if not sep or not model or spec is None or spec.kind not in ("anthropic", "openai"):
            return None
        return spec, model

    def chain(self, role: str) -> list[RoleChoice]:
        if role not in self.roles:
            raise ProviderConfigError(f"no providers configured for role {role!r}")
        return self.roles[role]

    def allowed_models(self, provider: str) -> set[str]:
        """Models the gateway forwards for a provider: those named in roles and in its models map."""
        spec = self.providers.get(provider)
        out = {c.model for chain in self.roles.values() for c in chain if c.provider == provider}
        if spec is not None:
            out |= set(spec.model_prices)
        return out


def _num(v, where: str, minimum: float = 0.0) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError) as exc:
        raise ProviderConfigError(f"{where} must be a number") from exc
    if f < minimum:
        raise ProviderConfigError(f"{where} must be at least {minimum}")
    return f


def parse_providers(data: dict) -> ProvidersConfig:
    if not isinstance(data, dict) or set(data) - {"providers", "roles", "triager_differs_from_hunter",
                                                  "allow_prompt_keeping"}:
        raise ProviderConfigError("providers.yaml takes 'providers', 'roles', 'triager_differs_from_hunter' "
                                  "and 'allow_prompt_keeping'")
    raw = data.get("providers") or {}
    if not isinstance(raw, dict) or not raw:
        raise ProviderConfigError("providers must be a non-empty mapping")
    provs: dict[str, ProviderSpec] = {}
    for name, p in raw.items():
        where = f"providers.{name}"
        if not isinstance(p, dict):
            raise ProviderConfigError(f"{where} must be a mapping")
        allowed = {"kind", "base_url", "key_env", "price_in_per_mtok", "price_out_per_mtok",
                   "daily_cap_usd", "timeout_s", "max_tokens", "prompt_cache", "models", "keeps_prompts"}
        if set(p) - allowed:
            raise ProviderConfigError(f"{where}: unknown keys {sorted(set(p) - allowed)}")
        kind = p.get("kind", "anthropic")
        if kind == "demo":
            provs[name] = ProviderSpec(name=name, kind="demo")
            continue
        if kind not in ("anthropic", "openai"):
            raise ProviderConfigError(f"{where}.kind must be 'anthropic', 'openai' or 'demo'")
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
        if any(c in name for c in "/: ") or not name:
            raise ProviderConfigError(f"{where}: a provider name can't contain '/', ':' or spaces")
        spec = ProviderSpec(
            name=name, kind=kind, base_url=base, key_env=key_env,
            price_in_per_mtok=_num(p["price_in_per_mtok"], f"{where}.price_in_per_mtok"),
            price_out_per_mtok=_num(p["price_out_per_mtok"], f"{where}.price_out_per_mtok"),
            daily_cap_usd=_num(p["daily_cap_usd"], f"{where}.daily_cap_usd"),
            timeout_s=_num(p.get("timeout_s", 120), f"{where}.timeout_s", 1),
            max_tokens=int(_num(p.get("max_tokens", 16000), f"{where}.max_tokens", 256)),
        )
        if not isinstance(p.get("keeps_prompts", False), bool):
            raise ProviderConfigError(f"{where}.keeps_prompts must be true or false")
        spec.keeps_prompts = p.get("keeps_prompts", False)
        cache = p.get("prompt_cache")
        if cache is None:
            # On by default only where the endpoint is known to accept cache_control.
            cache = spec.host == "api.anthropic.com"
        if not isinstance(cache, bool):
            raise ProviderConfigError(f"{where}.prompt_cache must be true or false")
        spec.prompt_cache = cache
        if spec.price_in_per_mtok <= 0 or spec.price_out_per_mtok <= 0:
            raise ProviderConfigError(f"{where}: prices must be above 0, or spend caps cannot work")
        models = p.get("models") or {}
        if not isinstance(models, dict):
            raise ProviderConfigError(f"{where}.models must map a model name to its prices")
        for mname, mp in models.items():
            mw = f"{where}.models.{mname}"
            if not isinstance(mp, dict) or not {"price_in_per_mtok", "price_out_per_mtok"} <= set(mp) \
                    or set(mp) - {"price_in_per_mtok", "price_out_per_mtok", "keeps_prompts"}:
                raise ProviderConfigError(f"{mw} takes price_in_per_mtok, price_out_per_mtok and keeps_prompts")
            if mp.get("keeps_prompts") is True:
                spec.model_keeps_prompts.add(str(mname))
            pin, pout = _num(mp["price_in_per_mtok"], mw), _num(mp["price_out_per_mtok"], mw)
            if pin <= 0 or pout <= 0:
                raise ProviderConfigError(f"{mw}: prices must be above 0, or spend caps cannot work")
            spec.model_prices[str(mname)] = (pin, pout)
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
    effort = roles.get("hunter_effort")
    if effort:
        if len(effort) < 2:
            raise ProviderConfigError("roles.hunter_effort lists two or more models, lowest effort first")
        if any(provs[c.provider].kind == "demo" for c in effort):
            raise ProviderConfigError("roles.hunter_effort: the demo provider can't run the agent team")
        if len({(c.provider, c.model) for c in effort}) != len(effort):
            raise ProviderConfigError("roles.hunter_effort lists a model twice")
    # The OpenAI shape is carried for the agent team only; EVA's own code (classic hunters, cold
    # triager, owner) speaks the Messages API.
    for role, chain in roles.items():
        if role in ("hunter", "hunter_effort"):
            continue
        for c in chain:
            if provs[c.provider].kind == "openai":
                raise ProviderConfigError(f"roles.{role}: {c.provider} speaks only the OpenAI shape; {role} needs "
                                          "an Anthropic-shaped provider (most providers offer one, see providers.example.yaml)")
    allow = data.get("allow_prompt_keeping", False)
    if not isinstance(allow, bool):
        raise ProviderConfigError("allow_prompt_keeping must be true or false")
    if not allow:
        for role, chain in roles.items():
            for c in chain:
                spec = provs[c.provider]
                if spec.kind != "demo" and spec.keeps(c.model):
                    raise ProviderConfigError(
                        f"roles.{role}: {c.provider} {c.model} is a route that may keep or read your prompts "
                        "(a free tier, for example), and EVA's prompts hold target data. Pick a paid model, or set "
                        "allow_prompt_keeping: true at the top of providers.yaml if the program's rules allow it.")
    return ProvidersConfig(provs, roles, bool(data.get("triager_differs_from_hunter", True)), allow)


def load_providers(path: str) -> ProvidersConfig:
    try:
        with open(path, encoding="utf-8") as fh:
            return parse_providers(yaml.safe_load(fh))
    except FileNotFoundError as exc:
        raise ProviderConfigError(f"{path} not found; copy providers.example.yaml to providers.yaml") from exc
    except yaml.YAMLError as exc:
        raise ProviderConfigError(f"providers.yaml is not valid YAML: {exc}") from exc


DEMO_ONLY = {"providers": {"demo": {"kind": "demo"}},
             "roles": {r: [{"provider": "demo"}] for r in ROLES if r != "hunter_effort"}}

EXAMPLE = """\
# providers.yaml: copy to providers.yaml and edit. Keys go in .env, never here.
# A provider speaks the Anthropic Messages API (kind: anthropic, the default) or, for the agent
# team only, the OpenAI Chat Completions API (kind: openai). Ready setups for DeepSeek, Token
# Harbor and a mix are in providers/ (eva providers use <name>).
# Prices are USD per million tokens; copy them from each provider's price page.
# daily_cap_usd is enforced in code per provider per UTC day, by EVA and by the gateway.
# This file loads as it is with only ANTHROPIC_API_KEY in .env.

providers:
  claude:
    base_url: https://api.anthropic.com
    key_env: ANTHROPIC_API_KEY
    price_in_per_mtok: 4.00     # claude-opus-5-5 list price (Dec 2026); check before use
    price_out_per_mtok: 20.00
    daily_cap_usd: 5
    # Models billed at their own price. The gateway forwards only models named in this
    # file (here or in roles), so every call is priced from your numbers.
    models:
      claude-sonnet-5-5: {price_in_per_mtok: 2.00, price_out_per_mtok: 10.00}
      # Haiku 5.5 is 0.10 / 0.50 up to 100K prompt tokens and 0.50 / 2.50 above; agent turns
      # often pass 100K, so the higher rate is used here and spend is never under-counted.
      claude-haiku-5-5: {price_in_per_mtok: 0.50, price_out_per_mtok: 2.50}
  # More providers: fill in the prices from their price pages, add the key to .env, then add
  # them to a role below. EVA refuses a provider without prices, so spend caps always work.
  # deepseek:
  #   base_url: https://api.deepseek.com/anthropic
  #   key_env: DEEPSEEK_API_KEY
  #   price_in_per_mtok:
  #   price_out_per_mtok:
  #   daily_cap_usd: 2
  # glm:
  #   base_url: https://api.z.ai/api/anthropic
  #   key_env: ZAI_API_KEY
  #   price_in_per_mtok:
  #   price_out_per_mtok:
  #   daily_cap_usd: 2
  demo:
    kind: demo                  # offline, no key, scripted; for trying the harness

# Each role lists providers in order. The next one is used ONLY on an outage
# (HTTP 5xx or timeout). A refusal is never routed to another provider.
roles:
  planner:   [{provider: demo}]   # reserved: the orchestrator is code; no model plans today
  hunter:    [{provider: claude, model: claude-opus-5-5}]
  validator: [{provider: demo}]   # the validator is code; this role is not called by a model today
  triager:   [{provider: claude, model: claude-sonnet-5-5}]
  # A model per job: the agent team's sub-agents, lowest effort first, all on the hunter's
  # provider. Recon and JS reading go to the cheap end; proof and chains to the top.
  # Remove this role to run every agent on the hunter's model.
  hunter_effort:
    - {provider: claude, model: claude-haiku-5-5}
    - {provider: claude, model: claude-sonnet-5-5}
    - {provider: claude, model: claude-opus-5-5}
# Optional: the component-owner reader. Without it, the owner uses the triager's list.
# owner:     [{provider: claude, model: claude-sonnet-5-5}]
# With a second provider, put it first for the triager so a different model reads each finding:
# triager:   [{provider: glm, model: glm-4.6}, {provider: claude, model: claude-sonnet-5-5}]

# The cold readers (triager, owner) use the first provider in their list that
# differs from the hunter's, where one is configured.
# prompt_cache: true|false on a provider marks cache breakpoints so each turn
# re-reads the conversation at the cache-read price. It is on by default for
# api.anthropic.com only; turn it on elsewhere only if that endpoint takes
# cache_control.
triager_differs_from_hunter: true
"""
