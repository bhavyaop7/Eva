"""`eva serve`: run one program's scan again and again, for a VPS.

It runs inside the engine container (no network but the gateway), one scan at a time, and
never loosens a gate: every request still goes through the scope gateway, your go, approvals,
budgets and spend caps. What the service adds is staying up:

- a heartbeat in programs/<p>/service/state.json, read by `eva health` (Docker healthcheck);
- a schedule (--every), a cap on runs per UTC day, and backoff after failures;
- waiting, not hammering, when only you can fix it: no go, scope.yaml changed since your go,
  a dead login ("re-login needed"), a provider refusal or a spend cap. It re-checks on its own
  and carries on once you have fixed it;
- a clean stop on SIGTERM/SIGINT (the current scan stops at its next checkpoint);
- recovery after a crash or restart: a run that was cut off is recorded, then the schedule goes on;
- a size-capped log (service/serve.log, 5 x 5 MB) through the redacting logger;
- housekeeping before each scan: old raw agent runs are removed (EVA_KEEP_RUNS) and
  a scan waits while the data disk has less than EVA_MIN_FREE_GB free.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import logging.handlers
import os
import signal
import threading
import time
import traceback

from .core.log import RedactingFilter
from .core.redact import Redactor

STATE_FILE = "state.json"
LOG_FILE = "serve.log"
START_FILE = "start-now"
HEARTBEAT_S = 15
MAX_BACKOFF_S = 3600


def service_dir(program_dir: str) -> str:
    return os.path.join(program_dir, "service")


def request_start(program_dir: str) -> str:
    """Ask a running `eva serve` for this program to start a scan now (it checks every second)."""
    os.makedirs(service_dir(program_dir), exist_ok=True)
    with open(os.path.join(service_dir(program_dir), START_FILE), "w", encoding="utf-8") as fh:
        fh.write(str(time.time()))
    st = read_state(program_dir)
    if not st or st.get("status") == "stopped" or time.time() - float(st.get("heartbeat", 0)) > 120:
        return "no service is running for this program, so nothing starts yet; run eva serve (or eva hunt)"
    if st.get("status") == "running":
        return "a scan is already running; the next one starts right after it"
    return "the service starts a scan within a few seconds"


def read_state(program_dir: str) -> dict:
    try:
        with open(os.path.join(service_dir(program_dir), STATE_FILE), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def health(program_dir: str, max_age_s: int = 120, now: float | None = None) -> tuple[bool, str]:
    """Is a service for this program alive? (Docker healthcheck.) Waiting for you counts as alive."""
    st = read_state(program_dir)
    if not st:
        return False, "no service state yet"
    age = (now or time.time()) - float(st.get("heartbeat", 0))
    line = f"{st.get('status', '?')}: {st.get('reason', '')}".strip(": ")
    if st.get("status") == "stopped":
        return False, "service stopped: " + st.get("reason", "")
    if age > max_age_s:
        return False, f"no heartbeat for {int(age)} s (last state {line})"
    return True, line


def classify(summary: dict) -> tuple[str, str]:
    """Map one run's summary to what the service does next.
    ok: normal schedule. wait_you: only the operator can fix it. wait_day: spend cap, next UTC day.
    retry: a failure worth retrying with backoff. stop: the service was asked to stop."""
    status, reason = summary.get("status", ""), summary.get("reason", "") or ""
    low = reason.lower()
    if status in ("done", "budget"):
        return "ok", reason or status
    if "re-login needed" in low or "session_health" in low:
        return "wait_you", reason
    if status == "refused":
        return "wait_you", reason
    if "spend cap" in low or "daily cap" in low:
        return "wait_day", reason
    if status == "stopped" and "stopped by you" in low:
        return "stop", reason
    return "retry", reason or status


class Service:
    def __init__(self, root: str, program: str, *, every_s: int, mode: str | None = None,
                 max_runs_per_day: int = 4, recheck_s: int = 1800, gateway_url: str | None = None,
                 local_lab: bool = False, target: str | None = None, build=None, run=None,
                 clock=time.time, sleep=time.sleep, stream=None, disk_usage=None) -> None:
        self.root, self.program = root, program
        self.program_dir = os.path.join(root, "programs", program)
        self.every_s, self.mode, self.recheck_s = max(60, int(every_s)), mode, max(30, int(recheck_s))
        self.max_runs_per_day = max(1, int(max_runs_per_day))
        self.gateway_url, self.local_lab, self.target = gateway_url, local_lab, target
        self._build, self._run = build, run
        self._disk_usage = disk_usage
        self.clock, self._sleep = clock, sleep
        self.stop_event = threading.Event()
        self.control = None
        self._lock = threading.Lock()
        os.makedirs(service_dir(self.program_dir), exist_ok=True)
        self.redactor = Redactor()
        self.log = self._logger(stream)
        self.state = read_state(self.program_dir)
        self._hb: threading.Thread | None = None

    # ---- plumbing ----------------------------------------------------------
    def _logger(self, stream) -> logging.Logger:
        log = logging.getLogger(f"eva.serve.{self.program}.{id(self)}")
        log.setLevel(logging.INFO)
        log.propagate = False
        fmt = logging.Formatter("%(asctime)s %(levelname)s serve %(message)s")
        fh = logging.handlers.RotatingFileHandler(os.path.join(service_dir(self.program_dir), LOG_FILE),
                                                  maxBytes=5_000_000, backupCount=5, encoding="utf-8")
        handlers: list[logging.Handler] = [fh]
        if stream is not False:
            handlers.append(logging.StreamHandler(stream))
        for h in handlers:
            h.setFormatter(fmt)
            h.addFilter(RedactingFilter(self.redactor))
            log.addHandler(h)
        return log

    def close(self) -> None:
        self.stop_event.set()
        if self._hb:
            self._hb.join(timeout=2)
        for h in list(self.log.handlers):
            self.log.removeHandler(h)
            h.close()

    def _save(self, **changes) -> None:
        with self._lock:
            self.state.update(changes)
            self.state["heartbeat"] = self.clock()
            self.state["pid"] = os.getpid()
            path = os.path.join(service_dir(self.program_dir), STATE_FILE)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.state, fh, indent=2)
            os.replace(tmp, path)

    def _heartbeat(self) -> None:
        while not self.stop_event.wait(HEARTBEAT_S):
            try:
                self._save()
            except OSError:  # a full disk must not kill the loop; the log says why
                self.log.warning("could not write the heartbeat")

    def _wait(self, seconds: float, why: str) -> None:
        """Sleep in small steps so a stop is honoured within a second or two."""
        until = self.clock() + seconds
        self._save(next_run_at=_iso(until))
        self.log.info("next check in %d s: %s", int(seconds), why)
        while not self.stop_event.is_set() and self.clock() < until:
            if self.take_start_request():
                self.log.info("starting now: you asked from the dashboard or eva start")
                break
            self._sleep(min(1.0, max(0.0, until - self.clock())))

    def take_start_request(self) -> bool:
        """A start-now request (dashboard Start hunt button or `eva start`) ends the wait early."""
        p = os.path.join(service_dir(self.program_dir), START_FILE)
        try:
            os.remove(p)
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return False

    def request_stop(self, *_a) -> None:
        self.log.info("stop requested; the current scan stops at its next checkpoint")
        self.stop_event.set()
        if self.control is not None:
            self.control.stop()

    def _runs_today(self) -> int:
        today = _day(self.clock())
        if self.state.get("day") != today:
            self.state["day"], self.state["runs_today"] = today, 0
        return int(self.state.get("runs_today", 0))

    # ---- one run -----------------------------------------------------------
    def _default_build(self):
        from .app import build
        return build(self.root, self.program, target=self.target, gateway_url=self.gateway_url,
                     local_lab=self.local_lab)

    def _default_run(self, rt, control):
        from .core.events import EventBus
        from .hunt.orchestrator import run_hunt
        from .ui.events_text import format_event
        bus = EventBus(None, rt.ctx.redactor)

        def show(ev: dict) -> None:
            line = format_event(ev)
            if line:
                self.log.info("%s", line[1])

        bus.subscribe(show)
        from .live import ClassicWatcher
        watcher = ClassicWatcher(self.program_dir, control).start()  # eva pause / resume / stop
        try:
            return run_hunt(rt.ctx, events=bus, mode=self.mode, notes=[], control=control)
        finally:
            watcher.close()

    def run_once(self) -> tuple[str, str]:
        from .app import AppError
        from .hunt.budget import HuntControl
        from .scope.model import ScopeError
        try:
            rt = (self._build or self._default_build)()
        except (AppError, ScopeError) as exc:
            return "wait_you", f"cannot start: {exc}"
        try:
            if not self.local_lab:
                h = rt.ctx.egress.health()
                go = h.get("go") or {}
                if h.get("halted"):
                    return "wait_you", "the gateway is halted (kill switch); clear it on the gateway side"
                if not go.get("given"):
                    return "wait_you", go.get("reason") or "no go for this program"
            self.control = HuntControl()
            if self.stop_event.is_set():
                return "stop", "stopped before the scan started"
            summary = (self._run or self._default_run)(rt, self.control)
        finally:
            self.control = None
            try:
                rt.close()
            except Exception:  # noqa: BLE001 - closing must not hide the run's result
                self.log.warning("closing the runtime failed: %s", traceback.format_exc(limit=2))
        kind, why = classify(summary)
        measures = summary.get("measures") or {}
        self._save(last_run_id=summary.get("run_id"), last_status=summary.get("status"),
                   last_reason=why[:300], last_promoted=measures.get("promoted", 0),
                   last_report=summary.get("report"))
        if measures.get("promoted"):
            self.log.info("%s finding(s) waiting for your review: %s", measures.get("promoted"),
                          summary.get("report"))
        return kind, why

    # ---- the loop ----------------------------------------------------------
    def serve(self, max_cycles: int | None = None) -> int:
        prev = self.state.get("status")
        if prev == "running":
            self.log.warning("the last run (%s) was cut off by a crash or restart; going on with the schedule",
                             self.state.get("current_run_started", "?"))
            self.state["interrupted_runs"] = int(self.state.get("interrupted_runs", 0)) + 1
        self._save(status="starting", reason="", started_at=_iso(self.clock()), every_s=self.every_s,
                   mode=self.mode or "default")
        self._hb = threading.Thread(target=self._heartbeat, name="eva-heartbeat", daemon=True)
        self._hb.start()
        failures = int(self.state.get("consecutive_failures", 0)) if prev == "running" else 0
        cycles = 0
        self.log.info("serving %s every %d s, at most %d runs per UTC day", self.program, self.every_s,
                      self.max_runs_per_day)
        while not self.stop_event.is_set():
            if max_cycles is not None and cycles >= max_cycles:
                break
            cycles += 1
            if self._runs_today() >= self.max_runs_per_day:
                self._save(status="waiting", reason=f"{self.max_runs_per_day} runs today already (cap)")
                self._wait(_seconds_to_next_day(self.clock()) + 5, "daily run cap reached")
                continue
            from . import housekeeping
            try:
                removed, low = housekeeping.check(self.program_dir, usage=self._disk_usage)
            except OSError as exc:
                removed, low = [], None
                self.log.warning("housekeeping failed: %s", exc)
            if removed:
                self.log.info("removed %d old agent run folder(s): %s", len(removed), ", ".join(removed))
            if low:
                self._save(status="waiting_for_you", reason=low[:300])
                self.log.warning("waiting for you: %s", low)
                self._wait(self.recheck_s, "re-checking free disk space")
                continue
            self._save(status="running", reason="", current_run_started=_iso(self.clock()))
            self.log.info("scan starting")
            try:
                kind, why = self.run_once()
            except Exception as exc:  # noqa: BLE001 - the service must outlive one bad run
                kind, why = "retry", f"crashed: {type(exc).__name__}: {exc}"
                self.log.error("run crashed:\n%s", traceback.format_exc())
            self.state["runs_today"] = self._runs_today() + (1 if kind in ("ok", "retry") else 0)
            if kind == "stop":
                break
            if kind == "ok":
                failures = 0
                self._save(status="waiting", reason="scan finished: " + why[:200], consecutive_failures=0,
                           last_ok_at=_iso(self.clock()))
                self._wait(self.every_s, "next scheduled scan")
            elif kind == "wait_you":
                self._save(status="waiting_for_you", reason=why[:300], consecutive_failures=failures)
                self.log.warning("waiting for you: %s", why)
                self._wait(self.recheck_s, "re-checking whether it is fixed")
            elif kind == "wait_day":
                self._save(status="waiting", reason=why[:300])
                self._wait(_seconds_to_next_day(self.clock()) + 5, "spend cap; waiting for the next UTC day")
            else:
                failures += 1
                delay = min(MAX_BACKOFF_S, 60 * 2 ** min(failures - 1, 6), self.every_s)
                self._save(status="backing_off", reason=why[:300], consecutive_failures=failures)
                self.log.warning("run failed (%d in a row): %s", failures, why)
                self._wait(delay, f"backoff after failure {failures}")
        self._save(status="stopped", reason="stopped on request" if self.stop_event.is_set() else "cycles done")
        self.stop_event.set()
        self.log.info("service stopped")
        return 0


def install_signal_handlers(svc: Service) -> None:
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, svc.request_stop)
        except (ValueError, OSError):  # not the main thread (tests)
            pass


def _iso(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d")


def _seconds_to_next_day(t: float) -> float:
    now = dt.datetime.fromtimestamp(t, dt.timezone.utc)
    nxt = (now + dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return (nxt - now).total_seconds()


def parse_every(text: str) -> int:
    """'90m', '6h', '1d' or seconds."""
    t = str(text).strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if t and t[-1] in mult:
        return int(float(t[:-1]) * mult[t[-1]])
    return int(t)
