"""`eva serve <program> --engine strix`: the VPS service runs Strix scans on its
schedule, with the same loop as Eva's own scans (eva/service.py): daily run cap,
heartbeat and health check, backoff after a failure, waiting for you when the go is
missing or the gateway halted, and a clean stop on SIGTERM.

Each scan is `eva strix <program>` in a child process, so a crash in Strix never
takes the service down, and a stop reaches it as SIGTERM (then SIGKILL after a grace
period). Its output goes to the service log, through the log's redaction filter.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
import time

from .engine.egress import HttpEgress

STOP_GRACE_S = 60


class _Ctx:
    def __init__(self, egress) -> None:
        self.egress = egress


class StrixRuntime:
    def __init__(self, root: str, program: str, gateway_url: str) -> None:
        self.root, self.program, self.gateway_url = root, program, gateway_url
        self.ctx = _Ctx(HttpEgress(gateway_url))

    def close(self) -> None:
        pass


def build(root: str, program: str, gateway_url: str | None):
    from .app import AppError
    if not gateway_url:
        raise AppError("Strix scans run only behind the gateway: set EVA_GATEWAY")
    return StrixRuntime(root, program, gateway_url)


def cleanup_sandboxes(network: str, log, keep_images=("eva:dev", "eva-strix:dev")) -> int:
    """Remove sandbox containers a crashed or killed scan left on the tools network.
    Called before each scan; the service runs one scan at a time, so any sandbox on
    the network at that point belongs to no running scan."""
    if not network:
        return 0
    try:
        import docker  # Strix's locked libraries include the Docker SDK
        client = docker.from_env()
    except Exception as exc:  # noqa: BLE001 - cleanup is best effort
        log.warning("could not check for leftover sandboxes: %s", exc)
        return 0
    removed = 0
    try:
        for c in client.containers.list(all=True, filters={"network": network}):
            tags = set(getattr(c.image, "tags", []) or [])
            labels = c.labels or {}
            if tags & set(keep_images) or labels.get("com.docker.compose.project"):
                continue  # the gateway and this runner
            log.info("removing leftover sandbox container %s (%s)", c.name, ", ".join(sorted(tags)) or c.id[:12])
            c.remove(force=True)
            removed += 1
    except Exception as exc:  # noqa: BLE001
        log.warning("leftover sandbox cleanup failed: %s", exc)
    finally:
        client.close()
    return removed


def run(rt: StrixRuntime, control, log, extra_args: list[str] | None = None, python: str | None = None,
        clock=time.time) -> dict:
    """One Strix scan in a child process. Returns a summary for service.classify."""
    cmd = [python or sys.executable, "-m", "eva", "--root", rt.root, "strix", rt.program,
           "--gateway", rt.gateway_url, *(["--", *extra_args] if extra_args else [])]
    cleanup_sandboxes(os.environ.get("EVA_TOOLS_NETWORK", ""), log)
    started = clock()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                            start_new_session=True)
    tail: list[str] = []

    def pump() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                tail.append(line)
                del tail[:-200]
                log.info("strix: %s", line[:2000])

    reader = threading.Thread(target=pump, name="strix-output", daemon=True)
    reader.start()
    stopped_by_you = False
    while proc.poll() is None:
        if control is not None and control.stop_requested and not stopped_by_you:
            stopped_by_you = True
            log.info("stopping the Strix scan (SIGTERM, then SIGKILL after %d s)", STOP_GRACE_S)
            _signal(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=STOP_GRACE_S)
            except subprocess.TimeoutExpired:
                _signal(proc, signal.SIGKILL)
        time.sleep(0.5)
    reader.join(timeout=5)
    if proc.stdout is not None:
        proc.stdout.close()
    code = proc.returncode
    text = "\n".join(tail)
    m = re.search(r"(\d+) Strix report\(s\); (\d+) validated", text)
    reports, validated = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    summary = {"run_id": f"strix-{int(started)}", "measures": {"promoted": validated, "strix_reports": reports},
               "report": os.path.join(rt.root, "programs", rt.program, "review") if validated else None}
    refused = next((ln for ln in tail if ln.startswith("refused:")), "")
    if stopped_by_you:
        summary.update(status="stopped", reason="stopped by you")
    elif refused:
        summary.update(status="refused", reason=refused)
    elif code == 0:
        summary.update(status="done", reason=f"Strix scan finished: {reports} report(s), {validated} validated by Eva")
    elif "spend cap" in text.lower() or "daily cap" in text.lower():
        summary.update(status="error", reason="provider spend cap reached (daily cap in providers.yaml)")
    else:
        summary.update(status="error", reason=f"Strix exited with code {code}: {tail[-1] if tail else ''}"[:300])
    return summary


def _signal(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError):
        try:
            proc.send_signal(sig)
        except ProcessLookupError:
            pass
