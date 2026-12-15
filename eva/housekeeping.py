"""Housekeeping for a program that runs for weeks: old raw agent runs are
removed (their findings are already in EVA's database and review/), and a scan
does not start when the data disk is nearly full.

Settings (environment): EVA_KEEP_RUNS (default 10, the newest runs kept),
EVA_MIN_FREE_GB (default 5) and EVA_DISK_GUARDS, more drives or folders to watch,
like "C:\\=3;D:\\=2;E:\\=2" (path=GB, separated by ;). When a guard is low EVA
first removes its own older run folders (keeping the newest one) and checks again;
it never deletes anything else. A path that does not exist is skipped."""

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


def eva_runs_dir(program_dir: str) -> str:
    return os.path.join(program_dir, "agents", "eva_runs")


def prune_eva_runs(program_dir: str, keep: int | None = None) -> list[str]:
    """Remove all but the newest `keep` run folders. Only real folders directly
    inside programs/<p>/eva/eva_runs are touched; links are left alone."""
    keep = max(1, int(keep if keep is not None else _env_number("EVA_KEEP_RUNS", DEFAULT_KEEP, int)))
    root = eva_runs_dir(program_dir)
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


def guards(spec: str | None = None) -> list[tuple[str, float]]:
    """EVA_DISK_GUARDS as [(path, GB)]. Bad pairs are ignored."""
    spec = os.environ.get("EVA_DISK_GUARDS", "") if spec is None else spec
    out = []
    for part in spec.split(";"):
        path, sep, gb = part.strip().rpartition("=")
        if not sep or not path.strip():
            continue
        try:
            v = float(gb)
        except ValueError:
            continue
        if v > 0:
            out.append((path.strip(), v))
    return out


def _low(program_dir: str, min_free: float, usage, exists) -> list[str]:
    low = []
    free = usage(program_dir)
    if free < min_free:
        low.append(f"{free:.1f} GB free where EVA keeps its data (needs {min_free:g} GB, EVA_MIN_FREE_GB)")
    for path, gb in guards():
        if not exists(path):
            continue
        try:
            f = usage(path)
        except OSError:
            continue
        if f < gb:
            low.append(f"{f:.1f} GB free on {path} (needs {gb:g} GB, EVA_DISK_GUARDS)")
    return low


def check(program_dir: str, *, min_free_gb: float | None = None, usage=None,
          exists=os.path.exists) -> tuple[list[str], str | None]:
    """Prune, then check the disks. Returns (removed runs, reason to wait or None)."""
    min_free = min_free_gb if min_free_gb is not None else _env_number("EVA_MIN_FREE_GB", DEFAULT_MIN_FREE_GB)
    usage = usage or free_gb
    removed = prune_eva_runs(program_dir)
    low = _low(program_dir, min_free, usage, exists)
    if low:
        removed += prune_eva_runs(program_dir, keep=1)  # only EVA's own older run folders
        low = _low(program_dir, min_free, usage, exists)
    if low:
        return removed, ("disk nearly full: " + "; ".join(low) + ". Free some space; EVA carries on by itself.")
    return removed, None
