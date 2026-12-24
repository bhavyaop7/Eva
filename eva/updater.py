"""`eva update`: bring this copy of EVA up to date in one step.

1. Refuse if you have uncommitted changes to tracked files (your programs/, .env, kb/ and
   sessions are not tracked, so they never block it and are never touched).
2. `git fetch`, show what's new, `git pull --ff-only` (never a merge or a rebase).
3. Reinstall EVA into the current Python if pyproject.toml changed.
4. Rebuild the gateway and agent images if EVA's code or the Dockerfiles changed and the images
   exist on this machine (they bake EVA's code in, so a code update needs a rebuild).
5. Run `eva doctor`, and say which running services need a restart.

It never restarts a running scan by itself and never touches the sandbox image.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

IMAGE_PATHS = ("eva/", "eva_core/", "sandbox/", "third_party/", "pyproject.toml")
IMAGES = (
    ("eva:dev", ["docker", "compose", "-f", "deploy/docker-compose.vps.yml", "build", "gateway"]),
    ("eva-agents:dev", ["docker", "compose", "-f", "deploy/docker-compose.agents.yml", "build", "agents"]),
)


def _run(argv, cwd, timeout=1800):
    try:
        r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()


class Updater:
    def __init__(self, root: str, say=print, run=_run, python: str | None = None) -> None:
        self.root, self.say, self.run = os.path.abspath(root), say, run
        self.python = python or sys.executable

    def git(self, *args, timeout=300):
        return self.run(["git", *args], self.root, timeout)

    def update(self, check_only: bool = False, images: bool = True, allow_dirty: bool = False) -> int:
        if not shutil.which("git") and self.run is _run:
            self.say("git not found: install git first.")
            return 2
        code, out = self.git("rev-parse", "--abbrev-ref", "HEAD")
        if code != 0:
            self.say(f"{self.root} is not a git clone of EVA, so it can't be updated this way.")
            return 2
        branch = out.splitlines()[-1].strip()
        code, dirty = self.git("status", "--porcelain", "--untracked-files=no")
        if code == 0 and dirty.strip() and not (allow_dirty or check_only):
            self.say("You have changes to EVA's own files, so nothing was pulled:")
            for line in dirty.splitlines()[:15]:
                self.say("  " + line)
            self.say("Commit or stash them first (git stash), or re-run with --allow-dirty to keep them "
                     "if they don't touch what's new.")
            return 1
        code, up = self.git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
        upstream = up.splitlines()[-1].strip() if code == 0 else f"origin/{branch}"
        remote = upstream.split("/", 1)[0]
        code, out = self.git("fetch", "--quiet", remote, timeout=600)
        if code != 0:
            self.say("git fetch failed: " + (out.splitlines()[-1] if out else "no output"))
            return 1
        code, old = self.git("rev-parse", "HEAD")
        old = old.strip()
        code, log = self.git("log", "--oneline", "--no-decorate", f"HEAD..{upstream}")
        new = [ln for ln in log.splitlines() if ln.strip()] if code == 0 else []
        if not new:
            self.say(f"EVA is up to date ({branch} at {old[:7]}).")
            return 0 if check_only else self._after(old, old, images)
        self.say(f"{len(new)} new commit(s) on {upstream}:")
        for ln in new[:20]:
            self.say("  " + ln)
        if check_only:
            self.say("Run `eva update` to get them.")
            return 0
        code, out = self.git("pull", "--ff-only", remote, branch, timeout=600)
        if code != 0:
            self.say("git pull --ff-only failed (your branch has its own commits?): "
                     + (out.splitlines()[-1] if out else ""))
            return 1
        code, head = self.git("rev-parse", "HEAD")
        return self._after(old, head.strip(), images)

    def _after(self, old: str, new: str, images: bool) -> int:
        changed = []
        if old != new:
            code, out = self.git("diff", "--name-only", old, new)
            changed = out.splitlines() if code == 0 else []
            self.say(f"Updated {old[:7]} -> {new[:7]} ({len(changed)} file(s) changed).")
        if "pyproject.toml" in changed:
            self.say("Reinstalling EVA (pyproject.toml changed) ...")
            code, out = self.run([self.python, "-m", "pip", "install", "-q", "-e", "."], self.root, 1800)
            if code != 0:
                self.say("pip install failed:\n" + out[-1500:])
                return 1
        rebuild = images and any(f.startswith(IMAGE_PATHS) for f in changed)
        if rebuild:
            if not shutil.which("docker") and self.run is _run:
                self.say("EVA's code changed, but Docker isn't here; rebuild the images where they run.")
            else:
                for tag, argv in IMAGES:
                    code, _ = self.run(["docker", "image", "inspect", tag], self.root, 60)
                    if code != 0:
                        continue  # never built here: nothing to refresh
                    self.say(f"Rebuilding {tag} (it holds EVA's code) ...")
                    os.environ.setdefault("EVA_PROGRAM", "build")  # the compose files need a name
                    code, out = self.run(argv, self.root, 3600)
                    if code != 0:
                        self.say(f"Building {tag} failed:\n" + out[-1500:])
                        return 1
        code, out = self.run([self.python, "-m", "eva", "--root", self.root, "doctor"], self.root, 300)
        self.say(out)
        if rebuild:
            self.say("Running services keep the old code until you restart them: "
                     "deploy/eva-vps.sh stop <program> then start <program>.")
        return 0
