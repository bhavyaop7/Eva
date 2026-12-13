"""Backend bridge for external TUI clients."""

from eva_core.interface.tui.backend.controller import TuiController
from eva_core.interface.tui.backend.server import TuiBackendServer


__all__ = ["TuiBackendServer", "TuiController"]
