"""Second cold reader: the component owner. One model call with fresh
context and its own page (pages/owner.md), separate from the triager's page.
Giving reviewers the writer's page makes them rewrite instead of review, so
each reader gets a page of its own and sees only the candidate and the
validator's result. Uses the "owner" role from providers.yaml, or the
triager's providers when no owner role is set."""

from __future__ import annotations

import os

from ..providers import demo
from ..providers.router import Router
from .loop import ToolInputError, check_input, wrap_untrusted

PAGE = os.path.join(os.path.dirname(__file__), "pages", "owner.md")
VERDICT_TOOL = {
    "name": "owner_verdict",
    "description": "Your verdict, as the team that owns this component.",
    "input_schema": {"type": "object", "properties": {
        "verdict": {"type": "string", "enum": ["bug", "intended", "needs_human"]},
        "component": {"type": "string", "maxLength": 200},
        "reason": {"type": "string", "maxLength": 2000}},
        "required": ["verdict", "component", "reason"], "additionalProperties": False},
}


def page() -> str:
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read()


def review(router: Router, cand: dict, validation: dict, *, avoid_provider: str | None = None,
           steps=None, before_call=None, after_call=None) -> dict:
    view = {"candidate": {k: cand.get(k) for k in ("id", "title", "endpoint", "bug_class", "poc")},
            "validation": {k: validation.get(k) for k in ("verdict", "control_ok", "reason", "checks")}}
    user = "Review this candidate as its component owner.\n" + wrap_untrusted("candidate_and_validation", view)
    role = "owner" if "owner" in router.config.roles else "triager"
    if before_call:
        before_call()
    res = router.call(role, system=page(), messages=[{"role": "user", "content": user}],
                      tools=[VERDICT_TOOL], avoid_provider=avoid_provider)
    if after_call:
        after_call(res.cost_usd)
    if steps:
        steps.record("analysis", "owner", provider=res.provider, model=res.model,
                     input_tokens=res.input_tokens, output_tokens=res.output_tokens, cost_usd=res.cost_usd,
                     cache_read_tokens=res.cache_read_tokens, cache_write_tokens=res.cache_write_tokens)
    out = {"provider": res.provider, "model": res.model}
    use = next((b for b in res.content if b.get("type") == "tool_use" and b.get("name") == "owner_verdict"), None)
    if use is None:
        return {**out, "verdict": "needs_human", "component": "", "reason": "the owner reader gave no verdict"}
    try:
        check_input(VERDICT_TOOL["input_schema"], use.get("input") or {})
    except ToolInputError as exc:
        return {**out, "verdict": "needs_human", "component": "", "reason": f"malformed verdict: {exc}"}
    return {**out, **use["input"]}


def _demo_owner():
    def policy(system, messages, tools):
        data = demo.unwrap(messages[-1]["content"] if isinstance(messages[-1]["content"], str) else "")
        v = data.get("validation") or {}
        c = data.get("candidate") or {}
        if v.get("verdict") == "confirmed" and v.get("control_ok"):
            inp = {"verdict": "bug", "component": str(c.get("endpoint") or "")[:200],
                   "reason": "Demo owner (scripted): the replay shows behaviour the team would fix."}
        else:
            inp = {"verdict": "needs_human", "component": str(c.get("endpoint") or "")[:200],
                   "reason": "Demo owner (scripted): the replay did not confirm it."}
        return [demo.tool_use("owner_verdict", inp)], "tool_use"
    return policy


demo.register("owner", _demo_owner)
