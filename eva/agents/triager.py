"""Cold triager: one model call with fresh context, on a different provider
from the hunter where providers.yaml allows. It sees the candidate and the
validator's result only."""

from __future__ import annotations

import json
import os

from ..providers import demo
from ..providers.router import Router
from .loop import check_input, ToolInputError, wrap_untrusted

PAGE = os.path.join(os.path.dirname(__file__), "pages", "triager.md")
VERDICT_TOOL = {
    "name": "triage_verdict",
    "description": "Your verdict on this candidate.",
    "input_schema": {"type": "object", "properties": {
        "verdict": {"type": "string", "enum": ["report", "reject", "needs_human"]},
        "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "none"]},
        "reason": {"type": "string", "maxLength": 2000}},
        "required": ["verdict", "severity", "reason"], "additionalProperties": False},
}


def page() -> str:
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read()


def triage(router: Router, cand: dict, validation: dict, *, avoid_provider: str | None = None,
           steps=None, before_call=None, after_call=None) -> dict:
    view = {"candidate": {k: cand.get(k) for k in ("id", "title", "endpoint", "bug_class", "poc", "severity",
                                                   "severity_reason")},
            "validation": {k: validation.get(k) for k in ("verdict", "control_ok", "reason", "checks")}}
    user = "Triage this candidate.\n" + wrap_untrusted("candidate_and_validation", view)
    if before_call:
        before_call()
    res = router.call("triager", system=page(), messages=[{"role": "user", "content": user}],
                      tools=[VERDICT_TOOL], avoid_provider=avoid_provider)
    if after_call:
        after_call(res.cost_usd)
    if steps:
        steps.record("analysis", "triager", provider=res.provider, model=res.model,
                     input_tokens=res.input_tokens, output_tokens=res.output_tokens, cost_usd=res.cost_usd,
                     cache_read_tokens=res.cache_read_tokens, cache_write_tokens=res.cache_write_tokens)
    out = {"provider": res.provider, "model": res.model, "same_provider_as_hunter": res.provider == avoid_provider}
    use = next((b for b in res.content if b.get("type") == "tool_use" and b.get("name") == "triage_verdict"), None)
    if use is None:
        return {**out, "verdict": "needs_human", "severity": "none", "reason": "the triager gave no verdict"}
    try:
        check_input(VERDICT_TOOL["input_schema"], use.get("input") or {})
    except ToolInputError as exc:
        return {**out, "verdict": "needs_human", "severity": "none", "reason": f"malformed verdict: {exc}"}
    return {**out, **use["input"]}


def _demo_triager():
    def policy(system, messages, tools):
        data = demo.unwrap(messages[-1]["content"] if isinstance(messages[-1]["content"], str) else "")
        v = (data.get("validation") or {})
        c = (data.get("candidate") or {})
        if v.get("verdict") == "confirmed" and v.get("control_ok"):
            inp = {"verdict": "report", "severity": c.get("severity") or "medium",
                   "reason": "Demo triager (scripted): validator confirmed with working controls."}
        else:
            inp = {"verdict": "reject", "severity": "none",
                   "reason": f"Demo triager (scripted): validator said {v.get('verdict')}: {v.get('reason')}"}
        return [demo.tool_use("triage_verdict", inp)], "tool_use"
    return policy


demo.register("triager", _demo_triager)
