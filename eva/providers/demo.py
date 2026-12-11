"""Offline Demo provider: no key, no network, deterministic.

It returns Messages-API-shaped responses so the whole harness can run without
a model. Each role has a scripted policy (registered by the module that owns
that role). It is a stand-in for trying the harness and for tests; it is not
a model, and results produced with it say nothing about how a real model does.
"""

from __future__ import annotations

import itertools
import json
from typing import Callable

# A policy gets (system, messages, tools) and returns (content_blocks, stop_reason).
Policy = Callable[[str, list, list], tuple[list, str]]

_POLICIES: dict[str, Callable[[], Policy]] = {}
_ids = itertools.count(1)


def register(role: str, factory: Callable[[], Policy]) -> None:
    _POLICIES[role] = factory


def tool_use(name: str, inp: dict) -> dict:
    return {"type": "tool_use", "id": f"toolu_demo_{next(_ids):05d}", "name": name, "input": inp}


def text(t: str) -> dict:
    return {"type": "text", "text": t}


def last_tool_results(messages: list) -> list[dict]:
    """The tool_result blocks of the last user message, with JSON content parsed."""
    if not messages or messages[-1].get("role") != "user":
        return []
    out = []
    for block in messages[-1].get("content") or []:
        if isinstance(block, dict) and block.get("type") == "tool_result":
            raw = block.get("content")
            if isinstance(raw, list):
                raw = "".join(b.get("text", "") for b in raw if isinstance(b, dict))
            out.append({"id": block.get("tool_use_id"), "data": unwrap(raw), "is_error": block.get("is_error", False)})
    return out


def unwrap(raw) -> dict:
    """Tool results arrive wrapped as untrusted data; pull the JSON back out."""
    if not isinstance(raw, str):
        return {}
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end < start:
        return {"text": raw}
    try:
        return json.loads(raw[start:end + 1])
    except ValueError:
        return {"text": raw}


def _planner() -> Policy:
    def policy(system, messages, tools):
        last = messages[-1]["content"] if messages else ""
        if isinstance(last, list):
            last = " ".join(b.get("text", "") for b in last if isinstance(b, dict))
        reply = ("Demo provider (offline, scripted). I can't reason about your message, but the harness "
                 "works: try /scope, /providers, /hunt, /review or /help. Your message was "
                 f"{len(str(last))} characters.")
        return [text(reply)], "end_turn"
    return policy


register("planner", _planner)


class DemoBackend:
    """One instance per router. Policies keep state per conversation, reset when
    a conversation starts again (a single user message)."""

    def __init__(self) -> None:
        self._state: dict[str, Policy] = {}

    def send(self, *, role: str, model: str, system: str, messages: list, tools: list,
             max_tokens: int) -> dict:
        if role not in _POLICIES:
            content, stop = [text(f"Demo provider has no script for role {role!r}.")], "end_turn"
        else:
            if role not in self._state or len(messages) == 1:
                self._state[role] = _POLICIES[role]()
            content, stop = self._state[role](system, messages, tools)
        tin = max(1, len(json.dumps([system, messages, tools])) // 4)
        tout = max(1, len(json.dumps(content)) // 4)
        return {"id": f"msg_demo_{next(_ids):05d}", "type": "message", "role": "assistant", "model": "demo",
                "content": content, "stop_reason": stop, "usage": {"input_tokens": tin, "output_tokens": tout}}


def scripted(gen_fn) -> Callable[[], Policy]:
    """Turn a generator into a policy. The generator yields one block list per
    turn and receives the parsed tool results of that turn; its return value
    (a block list) ends the conversation."""
    def factory() -> Policy:
        state = {"gen": None}

        def policy(system, messages, tools):
            try:
                if state["gen"] is None:
                    state["gen"] = gen_fn(system, messages)
                    blocks = next(state["gen"])
                else:
                    blocks = state["gen"].send(last_tool_results(messages))
            except StopIteration as stop:
                return (stop.value or [text("Done.")]), "end_turn"
            stop_reason = "tool_use" if any(b.get("type") == "tool_use" for b in blocks) else "end_turn"
            return blocks, stop_reason
        return policy
    return factory
