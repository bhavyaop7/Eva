"""The hunters a scan can run, and the scan modes.

Each hunter is one agent with one job and one instruction page. The
coordinator is code (hunt/orchestrator.py): it decides which hunters run, in
what order and with what share of the budget. The model never starts agents.
"""

from __future__ import annotations

import dataclasses
import math
import os
from dataclasses import dataclass

PAGES = os.path.join(os.path.dirname(__file__), "pages")
SKILLS = os.path.join(os.path.dirname(__file__), "skills")


@dataclass(frozen=True)
class AgentSpec:
    name: str
    title: str
    page: str
    bug_classes: tuple[str, ...]
    skills: tuple[str, ...]


HUNTERS: dict[str, AgentSpec] = {
    "access_control": AgentSpec("access_control", "access control (IDOR, BOLA, BFLA)", "hunter_access_control.md",
                                ("idor", "bola", "bfla"), ("idor", "bfla", "false_positives")),
    "exposure": AgentSpec("exposure", "sensitive data exposure without a login", "hunter_exposure.md",
                          ("info_disclosure",), ("info_disclosure", "false_positives")),
    "reflection": AgentSpec("reflection", "reflected input in HTML (XSS markers, GET only)", "hunter_reflection.md",
                            ("reflected_xss",), ("reflected_xss", "false_positives")),
    "redirect": AgentSpec("redirect", "open redirects in redirect parameters (GET only, never followed)",
                          "hunter_redirect.md", ("open_redirect",), ("open_redirect", "false_positives")),
    "cors": AgentSpec("cors", "CORS that trusts any origin with credentials on private data (GET only)",
                      "hunter_cors.md", ("cors",), ("cors", "false_positives")),
    "injection": AgentSpec("injection", "template and SQL injection proven with read-only probes (GET only)",
                           "hunter_injection.md", ("ssti", "sqli"), ("ssti", "sqli", "false_positives")),
}

# mode -> (hunters, share of the scope.yaml budget). scope.yaml is always the ceiling.
MODES: dict[str, tuple[tuple[str, ...], float]] = {
    "quick": (("access_control",), 0.34),
    "standard": (("access_control", "exposure", "reflection"), 0.67),
    "deep": (("access_control", "exposure", "reflection", "redirect", "cors", "injection"), 1.0),
}
DEFAULT_AGENTS = ("access_control",)


class UnknownMode(ValueError):
    pass


def mode_agents(mode: str) -> tuple[str, ...]:
    if mode not in MODES:
        raise UnknownMode(f"scan mode must be one of {sorted(MODES)}")
    return MODES[mode][0]


def scaled_budget(budget, mode: str | None):
    """The run budget for a mode: a share of scope.yaml's budget, never more."""
    if mode is None:
        return budget
    if mode not in MODES:
        raise UnknownMode(f"scan mode must be one of {sorted(MODES)}")
    share = MODES[mode][1]
    if share >= 1.0:
        return budget
    return dataclasses.replace(
        budget, max_model_calls=max(1, math.floor(budget.max_model_calls * share)),
        max_target_requests=max(1, math.floor(budget.max_target_requests * share)),
        max_cost_usd=round(budget.max_cost_usd * share, 4))


def allowed_agents(agents, excluded) -> tuple[tuple[str, ...], list[str]]:
    """Drop hunters whose every bug class the program excludes (scope.yaml
    excluded_bug_classes). Returns (kept, skipped)."""
    excluded = set(excluded or ())
    kept, skipped = [], []
    for a in agents:
        (skipped if excluded and set(HUNTERS[a].bug_classes) <= excluded else kept).append(a)
    return tuple(kept), skipped


def page(spec: AgentSpec) -> str:
    with open(os.path.join(PAGES, spec.page), encoding="utf-8") as fh:
        return fh.read()


def skill_names() -> list[str]:
    return sorted(f[:-3] for f in os.listdir(SKILLS) if f.endswith(".md"))


def skill(name: str) -> str | None:
    if name not in skill_names():
        return None
    with open(os.path.join(SKILLS, name + ".md"), encoding="utf-8") as fh:
        return fh.read()
