"""Housekeeping for a program that runs for weeks: old raw Strix runs are
removed (their findings are already in Eva's database and review/), and a scan
does not start when the data disk is nearly full.

Settings (environment): EVA_KEEP_STRIX_RUNS (default 10, the newest runs kept)
and EVA_MIN_FREE_GB (default 5)."""

from __future__ import annotations

import os
import shutil

DEFAULT_KEEP = 10
DEFAULT_MIN_FREE_GB = 5.0


def _env_number(name: str, default: float, cast=float):
    try:
        return cast(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def strix_runs_dir(program_dir: str) -> str:
    return os.path.join(program_dir, "strix", "strix_runs")


def prune_strix_runs(program_dir: str, keep: int | None = None) -> list[str]:
    """Remove all but the newest `keep` run folders. Only real folders directly
    inside programs/<p>/strix/strix_runs are touched; links are left alone."""
    keep = max(1, int(keep if keep is not None else _env_number("EVA_KEEP_STRIX_RUNS", DEFAULT_KEEP, int)))
    root = strix_runs_dir(program_dir)
    if not os.path.isdir(root) or os.path.islink(root):
        return []
    runs = []
    for name in os.listdir(root):
        p = os.path.join(root, name)
        if os.path.isdir(p) and not os.path.islink(p):
            runs.append((os.path.getmtime(p), p))
    runs.sort(reverse=True)
    removed = []
    for _, p in runs[keep:]:
        if os.path.dirname(os.path.realpath(p)) != os.path.realpath(root):
            continue
        shutil.rmtree(p, ignore_errors=True)
        if not os.path.exists(p):
            removed.append(os.path.basename(p))
    return removed


def free_gb(path: str) -> float:
    return shutil.disk_usage(path).free / 1e9


def check(program_dir: str, *, min_free_gb: float | None = None, usage=None) -> tuple[list[str], str | None]:
    """Prune, then check the disk. Returns (removed runs, reason to wait or None)."""
    min_free = min_free_gb if min_free_gb is not None else _env_number("EVA_MIN_FREE_GB", DEFAULT_MIN_FREE_GB)
    removed = prune_strix_runs(program_dir)
    free = (usage or free_gb)(program_dir)
    if free < min_free:
        return removed, (f"disk nearly full: {free:.1f} GB free where Eva keeps its data, and a scan needs "
                         f"{min_free:g} GB (EVA_MIN_FREE_GB). Free some space; Eva carries on by itself.")
    return removed, None
