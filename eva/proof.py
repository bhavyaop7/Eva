"""Proof scripts: a finding counts as proven only if its script shows the attack and fails its control.

Why: EVA's own validators prove a handful of bug classes (IDOR, open redirect, reflected XSS and
the rest in hunt/validator.py). A finding of any other class used to wait as "unconfirmed" for
you to reproduce by hand. The agents already write a proof of concept script with each report
(the report's poc_script_code); EVA now runs it, twice, and believes the result only when both
runs behave:

  plain run      `python3 proof.py`          must send the attack from nothing, see the effect in
                                             the live response, print EVA-PROOF-OK and exit 0.
  control run    `python3 proof.py control`  must send the nearest legitimate request (the
                                             account's own object, a harmless value), apply the
                                             same check, and NOT print EVA-PROOF-OK.

A script that prints the marker whatever happens, or whose check passes on any answer, fails the
control run. The idea comes from OpenHack's proof stage (design only; no OpenHack code is used,
it is AGPL-licensed) and matches how a triager reproduces a report.

Where it runs: never on your computer. Each run is a throwaway container of EVA's own image on
the tools network, whose only exit is the gateway's proxy (EVA_TOOLS_NETWORK, the same network
the agents' sandbox uses). Read-only filesystem, no capabilities, no new privileges, an
unprivileged user, small memory/CPU/process limits, a time limit, and nothing mounted: the
script comes in on stdin and EVA's CA certificate in an environment variable. Every request it sends goes through the
gateway like any other: scope, your go, the write policy, rate limits, sessions (it picks an
account with the header X-Eva-Session: <label> and never sees a token) and the evidence log.

Script contract (also in the agents' proof standard page):
- Python 3 standard library only, one file, no secrets or tokens in it.
- Send requests normally (HTTP_PROXY and HTTPS_PROXY are set, and the CA is trusted through
  SSL_CERT_FILE); add X-Eva-Session: <label> to send one as a test account.
- Plain run: perform the attack and check its effect; print EVA-PROOF-OK and exit 0 only if seen.
- With the argument `control`: the nearest legitimate request and the same check; never print
  the marker then.
- Finish within the time limit (default 60 seconds per run).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Callable

MARKER = "EVA-PROOF-OK"
DEFAULT_IMAGE = "eva:dev"
DEFAULT_TIMEOUT = 60
MAX_SCRIPT = 20000
MAX_OUTPUT = 4000

CONTRACT = (
    "Write poc_script_code as one Python 3 file using only the standard library, with no tokens or "
    "secrets in it. EVA runs it twice in a sandbox whose only exit is the gateway proxy (already set "
    "in HTTP_PROXY/HTTPS_PROXY; add the header X-Eva-Session: <label> to send a request as a test "
    "account). Run plainly it must perform the attack from nothing, check the effect in the live "
    "response, print EVA-PROOF-OK and exit 0 only if the effect is there. Run with the argument "
    "`control` it must send the nearest legitimate request (the account's own object, a harmless "
    "value), apply the same check, and not print EVA-PROOF-OK. It must finish within 60 seconds."
)


class ProofUnavailable(Exception):
    """Proof scripts cannot run here (no Docker or no tools network)."""


def _clip(s: str, n: int = MAX_OUTPUT) -> str:
    s = s or ""
    return s if len(s) <= n else s[: n - 20] + "\n...[cut]"


def verdict(plain: dict, control: dict) -> tuple[str, str]:
    """Decide from the two runs. Returns (outcome, reason).

    outcome is proven, not_proven or inconclusive. Code only, no model."""
    if plain.get("timed_out") or control.get("timed_out"):
        which = "attack" if plain.get("timed_out") else "control"
        return "inconclusive", f"the {which} run did not finish in time"
    if plain.get("error") or control.get("error"):
        return "inconclusive", f"the script could not run: {plain.get('error') or control.get('error')}"
    p_ok = plain.get("exit") == 0 and MARKER in (plain.get("stdout") or "")
    c_ok = MARKER in (control.get("stdout") or "")
    if p_ok and not c_ok:
        return "proven", "the attack run showed the effect and the control run did not"
    if p_ok and c_ok:
        return "not_proven", "the control run printed the marker too, so the check does not tell the attack apart"
    return "not_proven", ("the attack run did not show the effect (no marker, or a non-zero exit); if the "
                          "gateway held one of its requests for approval, approve it and run eva retest")


@dataclass
class ProofRunner:
    """Runs a proof script in a throwaway container on the tools network."""

    network: str
    proxy: str  # host:port of the gateway's proxy listener
    ca_file: str | None = None
    image: str = DEFAULT_IMAGE
    timeout: int = DEFAULT_TIMEOUT
    execute: Callable[[list[str], int, str], subprocess.CompletedProcess] | None = None

    @classmethod
    def from_env(cls, program_dir: str, env: dict | None = None) -> "ProofRunner":
        env = dict(os.environ if env is None else env)
        net, proxy = env.get("EVA_TOOLS_NETWORK", ""), env.get("EVA_GATEWAY_PROXY", "")
        if not net or not proxy or ":" not in proxy:
            raise ProofUnavailable("proof scripts need EVA_TOOLS_NETWORK and EVA_GATEWAY_PROXY "
                                   "(the agents' sandbox network and the gateway's proxy)")
        ca = env.get("EVA_SANDBOX_CA") or os.path.join(program_dir, "toolbox", "eva-ca.crt")
        return cls(network=net, proxy=proxy, ca_file=ca if os.path.isfile(ca) else None,
                   image=env.get("EVA_PROOF_IMAGE", DEFAULT_IMAGE),
                   timeout=int(env.get("EVA_PROOF_TIMEOUT", DEFAULT_TIMEOUT)))

    def _ca_pem(self) -> str:
        if not self.ca_file:
            return ""
        try:
            with open(self.ca_file, encoding="ascii", errors="replace") as fh:
                return fh.read()[:20000]
        except OSError:
            return ""

    def command(self, control: bool) -> list[str]:
        """The docker command. The script comes on stdin and the CA in an environment variable, so
        nothing is mounted: this works the same when EVA itself runs in a container (the agents'
        runner service) as on your computer."""
        url = f"http://{self.proxy}"
        cmd = ["docker", "run", "--rm", "-i", "--network", self.network, "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10001:10001",
               "--pids-limit", "64", "--memory", "256m", "--cpus", "1",
               "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--workdir", "/tmp",
               "-e", f"HTTP_PROXY={url}", "-e", f"HTTPS_PROXY={url}", "-e", f"http_proxy={url}",
               "-e", f"https_proxy={url}", "-e", "NO_PROXY=", "-e", "PYTHONDONTWRITEBYTECODE=1"]
        boot = 'exec python3 -I - "$@"'
        if self._ca_pem():
            cmd += ["-e", "EVA_CA_PEM", "-e", "SSL_CERT_FILE=/tmp/eva-ca.crt",
                    "-e", "REQUESTS_CA_BUNDLE=/tmp/eva-ca.crt"]
            boot = 'printf "%s" "$EVA_CA_PEM" > /tmp/eva-ca.crt && ' + boot
        cmd += ["--entrypoint", "/bin/sh", self.image, "-c", boot, "proof"]
        return cmd + (["control"] if control else [])

    def _run_once(self, script: str, control: bool) -> dict:
        cmd = self.command(control)
        env = {**os.environ, "EVA_CA_PEM": self._ca_pem()}

        def default(c, t, data):
            return subprocess.run(c, input=data, capture_output=True, text=True, timeout=t, env=env)
        execute = self.execute or default
        try:
            cp = execute(cmd, self.timeout + 30, script)
        except subprocess.TimeoutExpired:
            return {"timed_out": True}
        except (OSError, ValueError) as exc:
            return {"error": str(exc)[:300]}
        out = {"exit": cp.returncode, "stdout": _clip(cp.stdout), "stderr": _clip(cp.stderr)}
        if cp.returncode == 125:  # docker itself failed (image, network)
            out["error"] = "docker could not start the proof container: " + _clip(cp.stderr, 300)
        return out

    def run(self, script: str) -> dict:
        """Run the script plainly and as its control. Returns the full record."""
        script = script or ""
        rec = {"ran_at": time.time(), "image": self.image, "network": self.network,
               "sha256": hashlib.sha256(script.encode()).hexdigest()}
        if not script.strip():
            return {**rec, "outcome": "no_script", "reason": "the report has no proof script"}
        if len(script) > MAX_SCRIPT:
            return {**rec, "outcome": "inconclusive", "reason": f"the script is longer than {MAX_SCRIPT} characters"}
        plain = self._run_once(script, control=False)
        control = self._run_once(script, control=True)
        outcome, reason = verdict(plain, control)
        return {**rec, "outcome": outcome, "reason": reason, "attack_run": plain, "control_run": control}


def save(program_dir: str, cid: str, script: str, record: dict) -> str:
    """Keep the script and both runs with the finding: proofs/<cid>/."""
    d = os.path.join(program_dir, "proofs", cid)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "proof.py"), "w", encoding="utf-8") as fh:
        fh.write(script or "")
    hist_path = os.path.join(d, "runs.json")
    hist = []
    if os.path.exists(hist_path):
        try:
            with open(hist_path, encoding="utf-8") as fh:
                hist = json.load(fh)
        except (OSError, ValueError):
            hist = []
    hist.append(record)
    with open(hist_path, "w", encoding="utf-8") as fh:
        json.dump(hist[-20:], fh, indent=2)
    return d


def retest(program_dir: str, runner: ProofRunner, ids: list[str] | None = None) -> list[dict]:
    """Run every saved proof again (or the named ones): reproduced, not reproduced or inconclusive.

    A finding that is not mentioned by a later hunt proves nothing; a proof that no longer works
    says the issue is fixed (or the test account changed). Writes retest/<timestamp>.json."""
    root = os.path.join(program_dir, "proofs")
    names = sorted(os.listdir(root)) if os.path.isdir(root) else []
    if ids:
        names = [n for n in names if n in set(ids)]
    out = []
    for cid in names:
        p = os.path.join(root, cid, "proof.py")
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8") as fh:
            script = fh.read()
        rec = runner.run(script)
        rec["retest"] = True
        save(program_dir, cid, script, rec)
        word = {"proven": "reproduced", "not_proven": "not reproduced"}.get(rec["outcome"], rec["outcome"])
        out.append({"candidate_id": cid, "result": word, "reason": rec["reason"]})
    if out:
        d = os.path.join(program_dir, "retest")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, time.strftime("%Y%m%d-%H%M%S") + ".json"), "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
    return out
