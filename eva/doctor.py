"""`eva doctor`: checks that this computer is ready to hunt, and says how to fix what isn't.

It reads and runs read-only commands only (`docker info`, `docker image inspect`, `git --version`).
It never prints a key: for .env it reports which variable names are set, not their values.
Works on Windows, on Linux, and inside WSL, where it also warns about slow or risky paths.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass

OK, WARN, FAIL = "ok", "warn", "FAIL"
IMAGES = (
    ("eva:dev", "gateway image", "built by `docker compose -f sandbox/docker-compose.yml build gateway`"),
    ("eva-agents:dev", "agent team image", "built by `docker compose -f deploy/docker-compose.agents.yml build agents`"),
    ("eva-sandbox:1.4.2", "sandbox image (tools, Chromium)", "pulled on the first `eva run` (several GB)"),
)
MIN_FREE_GB = 30.0


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


def _run(argv: list[str], timeout: float = 20.0) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    text = r.stdout if r.returncode == 0 else (r.stderr or r.stdout)
    return r.returncode, (text or "").strip()


def in_wsl(proc_version: str | None = None) -> bool:
    if proc_version is None:
        try:
            with open("/proc/version", encoding="utf-8", errors="replace") as fh:
                proc_version = fh.read()
        except OSError:
            return False
    return "microsoft" in proc_version.lower()


def wsl_path_issue(path: str) -> str:
    """A warning when the repo sits on a Windows drive seen from WSL (/mnt/c, /mnt/e ...)."""
    p = os.path.abspath(path).replace("\\", "/")
    parts = p.split("/")
    if len(parts) > 2 and parts[1] == "mnt" and len(parts[2]) == 1 and parts[2].isalpha():
        return (f"the repo is on the Windows drive {parts[2].upper()}: ({p}). File access from WSL to a "
                "Windows drive is many times slower and Docker bind mounts there are unreliable")
    return ""


def free_gb(path: str) -> float | None:
    try:
        return shutil.disk_usage(path).free / 1e9
    except OSError:
        return None


def check_python() -> Check:
    v = sys.version_info
    s = f"{v.major}.{v.minor}.{v.micro}"
    if (v.major, v.minor) < (3, 12):
        return Check("Python", FAIL, s, "install Python 3.12 or newer")
    missing = []
    for mod in ("yaml", "textual"):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        return Check("Python", FAIL, f"{s}, missing {', '.join(missing)}", "run `pip install -e .` in the venv")
    return Check("Python", OK, s)


def check_docker(run=_run) -> list[Check]:
    if not shutil.which("docker"):
        return [Check("Docker", FAIL, "docker not found",
                      "WSL: run scripts/wsl-setup.sh; Windows: install Docker Desktop (docs/SETUP-WSL-SSD.md)")]
    code, out = run(["docker", "info", "--format", "{{.ServerVersion}}|{{.DockerRootDir}}|{{.MemTotal}}|{{.NCPU}}"])
    if code != 0:
        first = out.splitlines()[0][:160] if out else ""
        return [Check("Docker", FAIL, "the Docker daemon does not answer" + (f": {first}" if first else ""),
                      "start Docker (WSL: `sudo service docker start`, or enable systemd as the guide says; "
                      "Windows: start Docker Desktop). If it says permission denied, log out and in after "
                      "`sudo usermod -aG docker $USER`")]
    parts = (out.split("|") + ["", "", "", ""])[:4]
    ver, root, mem, ncpu = parts
    out_checks = [Check("Docker", OK, f"server {ver}, data in {root}")]
    try:
        gb = int(mem) / 2**30
        cpu = int(ncpu)
        st = OK if gb >= 7 and cpu >= 4 else WARN
        out_checks.append(Check("Docker resources", st, f"{gb:.1f} GB RAM, {cpu} CPUs",
                                "" if st == OK else "give Docker 8 GB and 4 CPUs (WSL: .wslconfig memory= and processors=)"))
    except ValueError:
        pass
    code, out = run(["docker", "compose", "version", "--short"])
    out_checks.append(Check("Docker compose", OK if code == 0 else FAIL, out.splitlines()[0] if out else "",
                            "" if code == 0 else "install the compose plugin (Ubuntu: `sudo apt-get install docker-compose-v2`)"))
    for tag, what, how in IMAGES:
        code, _ = run(["docker", "image", "inspect", "--format", "{{.Id}}", tag])
        out_checks.append(Check(f"image {tag}", OK if code == 0 else WARN, what + (" present" if code == 0 else " missing"),
                                "" if code == 0 else how))
    if root and os.path.isdir(root):
        f = free_gb(root)
        if f is not None:
            out_checks.append(Check("Docker disk", OK if f >= MIN_FREE_GB else WARN, f"{f:.0f} GB free in {root}",
                                    "" if f >= MIN_FREE_GB else f"keep {MIN_FREE_GB:.0f} GB free: `deploy/eva-vps.sh prune`, "
                                    "or move Docker's data to your SSD (docs/SETUP-WSL-SSD.md)"))
    return out_checks


def check_repo(root: str, wsl: bool) -> list[Check]:
    out = []
    f = free_gb(root)
    if f is not None:
        out.append(Check("Disk (repo)", OK if f >= MIN_FREE_GB else WARN, f"{f:.0f} GB free at {os.path.abspath(root)}",
                         "" if f >= MIN_FREE_GB else f"keep {MIN_FREE_GB:.0f} GB free for runs, evidence and the knowledge base"))
    if wsl:
        issue = wsl_path_issue(root)
        out.append(Check("WSL path", WARN if issue else OK, issue or "repo is inside the Linux disk (fast)",
                         "clone the repo inside WSL, for example ~/eva (it then lives on the distro's disk on your SSD)"
                         if issue else ""))
    for name, fix in ((".env", "copy .env.example to .env and fill in the keys for the providers you use"),
                      ("providers.yaml", "copy providers.example.yaml to providers.yaml and check roles and caps")):
        p = os.path.join(root, name)
        out.append(Check(name, OK if os.path.isfile(p) else FAIL, "present" if os.path.isfile(p) else "missing",
                         "" if os.path.isfile(p) else fix))
    return out


def check_keys(root: str) -> list[Check]:
    """Which providers in providers.yaml have their key set. Names only, never values."""
    from .providers.config import load_providers
    from .providers.envfile import read_env
    pp, ep = os.path.join(root, "providers.yaml"), os.path.join(root, ".env")
    if not os.path.isfile(pp):
        return []
    try:
        cfg = load_providers(pp)
    except Exception as exc:  # noqa: BLE001 - a config error is the finding
        hint = "fix the file (see providers.example.yaml)"
        if "price_in_per_mtok" in str(exc) or "price_out_per_mtok" in str(exc):
            hint = ("fill in that provider's prices from its price page (EVA enforces spend caps with them), "
                    "or delete the provider and take it out of the roles; or switch with `eva providers use <preset>`")
        return [Check("providers.yaml", FAIL, f"does not load: {exc}"[:200], hint)]
    env = read_env(ep) if os.path.isfile(ep) else {}
    used = {c.provider for chain in cfg.roles.values() for c in chain}
    hunter = (cfg.roles.get("hunter") or [None])[0]
    effort = cfg.roles.get("hunter_effort") or []
    plan = ", ".join(f"{c.provider}/{c.model}" for c in (effort or ([hunter] if hunter else [])))
    out = [Check("Models", OK, (f"agents, lowest effort first: {plan}" if effort else f"agents: {plan}")
                 + (" (prompt keeping allowed)" if cfg.allow_prompt_keeping else ""))]
    if cfg.allow_prompt_keeping:
        out.append(Check("Prompt keeping", WARN, "allow_prompt_keeping is on: target data may go to routes that keep "
                         "or read prompts", "turn it off unless the program's rules allow it"))
    for name in sorted(used):
        spec = cfg.providers.get(name)
        if spec is None or not spec.key_env:
            continue
        have = bool(env.get(spec.key_env) or os.environ.get(spec.key_env))
        out.append(Check(f"key for {name}", OK if have else WARN, f"{spec.key_env} {'set' if have else 'empty'}",
                         "" if have else f"put {spec.key_env} in .env, or take {name} out of the roles that use it"))
    return out


def check_alerts(root: str) -> Check:
    from . import alerts
    from .providers.envfile import read_env
    ep = os.path.join(root, ".env")
    chans = alerts.channels(alerts.env_from(read_env(ep) if os.path.isfile(ep) else {}))
    if not chans:
        return Check("Phone alerts", WARN, "no channel set", "optional: docs/ALERTS.md (ntfy, Discord or Telegram)")
    bad = [f"{n}: {p}" for n, p in chans if p]
    if bad:
        return Check("Phone alerts", FAIL, "; ".join(bad)[:200], "fix the value in .env (docs/ALERTS.md)")
    return Check("Phone alerts", OK, ", ".join(n for n, _ in chans) + " (test: eva alerts <program> --test)")


def check_chrome() -> Check:
    from .browser.cdp import find_chrome
    p = find_chrome()
    if p:
        return Check("Chrome", OK, p)
    return Check("Chrome", WARN, "no Chrome, Chromium or Edge found (needed for the account sign-up browser)",
                 "WSL: scripts/wsl-setup.sh installs Google Chrome; or set EVA_CHROME_PATH")


def check_tools() -> list[Check]:
    out = []
    git = shutil.which("git")
    out.append(Check("git", OK if git else WARN, git or "not found", "" if git else "install git (needed for `eva kb import`)"))
    return out


def check_kb(root: str) -> Check:
    p = os.path.join(root, "kb", "index.db")
    if not os.path.isfile(p):
        return Check("Knowledge base", WARN, "not built", "run `eva kb import` (downloads public sources, a few hundred MB)")
    try:
        from .kb.store import KB
        kb = KB(p, readonly=True)
        try:
            n = kb.stats()["entries"]
        finally:
            kb.close()
    except Exception as exc:  # noqa: BLE001
        return Check("Knowledge base", WARN, f"cannot read: {exc}"[:200], "rebuild with `eva kb import`")
    return Check("Knowledge base", OK if n else WARN, f"{n:,} entries", "" if n else "run `eva kb import`")


def check_programs(root: str) -> list[Check]:
    from .scope.model import load_scope
    pdir = os.path.join(root, "programs")
    if not os.path.isdir(pdir):
        return [Check("Programs", WARN, "none yet", "make one with `eva init <program>` and fill in its scope.yaml")]
    out = []
    names = sorted(d for d in os.listdir(pdir) if os.path.isfile(os.path.join(pdir, d, "scope.yaml")))
    if not names:
        return [Check("Programs", WARN, "none yet", "make one with `eva init <program>` and fill in its scope.yaml")]
    for n in names:
        try:
            sc = load_scope(os.path.join(pdir, n, "scope.yaml"))
            out.append(Check(f"program {n}", OK, f"scope.yaml loads, {len(sc.hosts)} host rule(s)"))
        except Exception as exc:  # noqa: BLE001
            out.append(Check(f"program {n}", FAIL, str(exc)[:200], f"fix programs/{n}/scope.yaml (`eva check-scope {n}`)"))
    return out


def run_all(root: str, docker: bool = True) -> list[Check]:
    wsl = in_wsl()
    sysname = platform.system() + (" (WSL)" if wsl else "")
    checks = [Check("System", OK, f"{sysname}, {platform.machine()}"), check_python()]
    checks += check_repo(root, wsl)
    checks += check_keys(root)
    checks.append(check_alerts(root))
    if docker:
        checks += check_docker()
    checks.append(check_chrome())
    checks += check_tools()
    checks.append(check_kb(root))
    checks += check_programs(root)
    return checks


def render(checks: list[Check]) -> str:
    w = max(len(c.name) for c in checks)
    lines = []
    for c in checks:
        lines.append(f"  {c.status:<4}  {c.name:<{w}}  {c.detail}")
        if c.fix and c.status != OK:
            lines.append(f"  {'':<4}  {'':<{w}}  fix: {c.fix}")
    fails = sum(c.status == FAIL for c in checks)
    warns = sum(c.status == WARN for c in checks)
    lines.append("")
    lines.append("Ready to hunt." if not fails and not warns else
                 f"{fails} to fix, {warns} to look at." if fails else f"Ready, with {warns} to look at.")
    return "\n".join(lines)
