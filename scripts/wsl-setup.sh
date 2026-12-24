#!/usr/bin/env bash
# wsl-setup.sh - set up EVA inside WSL (Ubuntu 24.04) on your SSD. See docs/SETUP-WSL-SSD.md.
#
# Run from the repo folder inside WSL (for example ~/eva, NOT /mnt/c/... or /mnt/e/...):
#   bash scripts/wsl-setup.sh               Docker Engine, Python venv, Google Chrome, EVA
#   bash scripts/wsl-setup.sh --no-chrome   the same without Chrome
#   bash scripts/wsl-setup.sh --no-docker   skip Docker (you use Docker Desktop's WSL integration)
#
# It installs Ubuntu packages with sudo (docker.io, docker-compose-v2, python3-venv, git, jq),
# turns on systemd for this distro if it is off, adds you to the docker group, makes .venv and
# installs EVA into it, and copies .env.example and providers.example.yaml if you have none.
# It never writes a key. Re-running it is safe.
set -euo pipefail

want_chrome=1
want_docker=1
for a in "$@"; do
  case "$a" in
    --no-chrome) want_chrome=0 ;;
    --no-docker) want_docker=0 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $a"; exit 2 ;;
  esac
done

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(dirname "$here")"
cd "$repo"

say() { printf '\n== %s\n' "$*"; }

if ! grep -qi microsoft /proc/version 2>/dev/null; then
  echo "This script is for WSL. On a Linux server use deploy/eva-vps.sh install (deploy/VPS.md)."
  exit 1
fi
case "$repo" in
  /mnt/[a-zA-Z]/*)
    echo "The repo is on a Windows drive ($repo). From WSL that is slow and Docker mounts there"
    echo "are unreliable. Clone it inside WSL instead, for example:"
    echo "  cd ~ && git clone https://github.com/bhavyaop7/Eva.git eva && cd eva && bash scripts/wsl-setup.sh"
    echo "(If you moved the distro to your SSD, ~ is already on the SSD.)"
    exit 1 ;;
esac
if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as your normal user, not root (it uses sudo where it needs to)."
  echo "If WSL logs you in as root, set your user as default first (docs/SETUP-WSL-SSD.md, step 4)."
  exit 1
fi

# shellcheck disable=SC1091
. /etc/os-release
case "${VERSION_ID:-}" in
  24.04|24.10|25.*|26.*) ;;
  *) echo "EVA needs Python 3.12 or newer, which Ubuntu 24.04 has; this is ${PRETTY_NAME:-unknown}."
     echo "Install Ubuntu 24.04 on your SSD: in PowerShell, wsl --install -d Ubuntu-24.04 --location E:\\WSL\\Ubuntu-24.04"
     exit 1 ;;
esac

say "Ubuntu packages"
pkgs=(git jq curl ca-certificates python3 python3-venv python3-pip)
[ "$want_docker" = 1 ] && pkgs+=(docker.io docker-compose-v2)
sudo apt-get update -q
sudo apt-get install -y -q "${pkgs[@]}"
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
  echo "EVA needs Python 3.12 or newer; python3 here is $(python3 --version 2>&1)."
  exit 1
fi

say "systemd"
if [ "$(ps -p 1 -o comm= 2>/dev/null)" = systemd ]; then
  echo "systemd is running."
  need_restart=0
else
  if ! grep -qs '^\s*systemd\s*=\s*true' /etc/wsl.conf; then
    printf '\n[boot]\nsystemd=true\n' | sudo tee -a /etc/wsl.conf >/dev/null
    echo "Turned on systemd in /etc/wsl.conf."
  fi
  need_restart=1
fi

if [ "$want_docker" = 1 ]; then
  say "Docker Engine"
  if grep -qi 'Operating System: Docker Desktop' <<<"$(docker info 2>/dev/null || true)"; then
    echo "Docker Desktop's WSL integration is on for this distro. Use one Docker, not both:"
    echo "turn integration off for this distro in Docker Desktop, or re-run with --no-docker."
  fi
  if ! grep -qw docker <<<"$(id -nG "$USER")"; then
    sudo usermod -aG docker "$USER"
    echo "Added $USER to the docker group (takes effect after you restart WSL)."
    need_restart=1
  fi
  if [ "$need_restart" = 0 ]; then
    sudo systemctl enable --now docker >/dev/null 2>&1 || true
  fi
fi

if [ "$want_chrome" = 1 ]; then
  say "Google Chrome (for EVA's sign-up browser; runs headless)"
  if command -v google-chrome-stable >/dev/null 2>&1; then
    echo "already installed: $(google-chrome-stable --version 2>/dev/null || echo google-chrome-stable)"
  elif [ "$(dpkg --print-architecture)" != amd64 ]; then
    echo "Google Chrome is only built for amd64; install chromium and set EVA_CHROME_PATH instead."
  else
    tmp="$(mktemp -d)"
    if curl -fsSL -o "$tmp/chrome.deb" https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb \
        && sudo apt-get install -y -q "$tmp/chrome.deb"; then
      echo "installed: $(google-chrome-stable --version 2>/dev/null || echo google-chrome-stable)"
    else
      echo "Chrome could not be downloaded or installed; EVA still runs, but test-account sign-up needs it."
      echo "Try again later with: bash scripts/wsl-setup.sh"
    fi
    rm -rf "$tmp"
  fi
fi

say "EVA in .venv"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -e .
[ -f .env ] || { cp .env.example .env; echo "made .env from .env.example: put your keys in it (nano .env)"; }
chmod 600 .env
[ -f providers.yaml ] || { cp providers.example.yaml providers.yaml; echo "made providers.yaml: check roles and daily caps"; }
mkdir -p programs kb

say "Check"
if [ "$need_restart" = 1 ]; then
  .venv/bin/python -m eva doctor --no-docker || true
  echo
  echo "Next: in PowerShell run   wsl --shutdown   then open Ubuntu again and run"
  echo "  cd $repo && .venv/bin/python -m eva doctor"
  echo "(systemd and the docker group need that restart.)"
else
  .venv/bin/python -m eva doctor || true
fi
