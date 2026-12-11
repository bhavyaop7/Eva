"""Run budgets, enforced in code: model calls, target requests and cost.
The hunter cannot raise them; they come from scope.yaml."""

from __future__ import annotations

import threading

from ..scope.model import Budget


class BudgetExceeded(Exception):
    pass


class StoppedByYou(Exception):
    pass


class HuntControl:
    """Pause, resume and stop from the terminal UI. The hunt checks it before
    every model call and every target request, so a pause takes effect at the
    next step and nothing new reaches the target or a provider while paused."""

    def __init__(self) -> None:
        self._go = threading.Event()
        self._go.set()
        self.stop_requested = False

    def pause(self) -> None:
        self._go.clear()

    def resume(self) -> None:
        self._go.set()

    def stop(self) -> None:
        self.stop_requested = True
        self._go.set()

    @property
    def paused(self) -> bool:
        return not self._go.is_set()

    def checkpoint(self) -> None:
        self._go.wait()
        if self.stop_requested:
            raise StoppedByYou("stopped by you")


class RunBudget:
    def __init__(self, limits: Budget, control: HuntControl | None = None) -> None:
        self.control = control
        self.limits = limits
        self.model_calls = 0
        self.target_requests = 0
        self.cost_usd = 0.0
        self._lock = threading.Lock()

    def before_model_call(self) -> None:
        if self.control:
            self.control.checkpoint()
        with self._lock:
            if self.model_calls >= self.limits.max_model_calls:
                raise BudgetExceeded(f"model call budget used up ({self.limits.max_model_calls})")
            if self.cost_usd >= self.limits.max_cost_usd and self.limits.max_cost_usd > 0:
                raise BudgetExceeded(f"run cost budget used up (${self.limits.max_cost_usd:.2f})")
            self.model_calls += 1

    def add_cost(self, usd: float) -> None:
        with self._lock:
            self.cost_usd += usd

    def before_target_request(self) -> None:
        if self.control:
            self.control.checkpoint()
        with self._lock:
            if self.target_requests >= self.limits.max_target_requests:
                raise BudgetExceeded(f"target request budget used up ({self.limits.max_target_requests})")
            self.target_requests += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {"model_calls": self.model_calls, "max_model_calls": self.limits.max_model_calls,
                    "target_requests": self.target_requests,
                    "max_target_requests": self.limits.max_target_requests,
                    "cost_usd": round(self.cost_usd, 6), "max_cost_usd": self.limits.max_cost_usd}
