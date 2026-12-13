#!/usr/bin/env bash
# eva-vps.sh - run Eva as a service on a Linux VPS (Ubuntu 22.04/24.04 or Debian 12).
#
#   sudo deploy/eva-vps.sh install          check Docker, build the image, install eva@.service
#   deploy/eva-vps.sh start  <program>      start (and enable at boot) the service for a program
#   deploy/eva-vps.sh stop   <program>      stop it (the current scan stops at its next checkpoint)
#   deploy/eva-vps.sh status <program>      containers, health and the service state
#   deploy/eva-vps.sh logs   <program>      follow the engine log
#
# Before start: the program folder exists (eva init), you saved both logins
# (eva session <program> attacker / victim), reviewed `eva prepare <program>` and gave
# `eva go <program>`. Without a go the service waits and tells you why; it never runs anyway.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(dirname "$here")"
cd "$repo"
compose() { docker compose -p "eva-$1" -f deploy/docker-compose.vps.yml "${@:2}"; }
need_program() {
  if [ -z "${1:-}" ]; then echo "usage: $0 $cmd <program>"; exit 2; fi
  if ! [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then echo "program names are lower-case letters, digits and -"; exit 2; fi
  if [ ! -f "programs/$1/scope.yaml" ]; then echo "programs/$1/scope.yaml not found (python3 -m eva init $1)"; exit 1; fi
}
cmd="${1:-}"
case "$cmd" in
  install)
    if [ "$(id -u)" -ne 0 ]; then echo "run install with sudo"; exit 1; fi
    if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
      echo "Docker Engine with the compose plugin is needed. On Ubuntu 24.04:"
      echo "  sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2"
      echo "Elsewhere follow https://docs.docker.com/engine/install/ and run this again."
      exit 1
    fi
    systemctl enable --now docker >/dev/null
    [ -f .env ] || { cp .env.example .env; echo "made .env from .env.example: put your keys in it"; }
    chmod 600 .env
    [ -f providers.yaml ] || { cp providers.example.yaml providers.yaml; echo "made providers.yaml: check roles and spend caps"; }
    [ -f deploy/vps.env ] || cp deploy/vps.env.example deploy/vps.env
    owner="${SUDO_USER:-root}"
    mkdir -p programs kb
    chown "$owner": programs kb .env 2>/dev/null || true
    grep -q '^EVA_UID=' deploy/vps.env || printf 'EVA_UID=%s\nEVA_GID=%s\n' "$(id -u "$owner")" "$(id -g "$owner")" >> deploy/vps.env
    set -a; . deploy/vps.env; set +a
    EVA_PROGRAM=build docker compose -f deploy/docker-compose.vps.yml build gateway
    sed "s#/opt/eva#$repo#g" deploy/eva@.service > /etc/systemd/system/eva@.service
    systemctl daemon-reload
    echo "installed. Next: deploy/eva-vps.sh start <program>"
    ;;
  start)
    need_program "${2:-}"
    for label in attacker victim; do
      [ -f "programs/$2/sessions/$label.json" ] || echo "note: no $label login saved yet (python3 -m eva session $2 $label)"
    done
    sudo systemctl enable --now "eva@$2"
    compose "$2" ps
    ;;
  stop)
    need_program "${2:-}"
    sudo systemctl disable --now "eva@$2"
    ;;
  status)
    need_program "${2:-}"
    compose "$2" ps
    compose "$2" exec -T engine python -m eva --root /data health "$2" || true
    if [ -f "programs/$2/service/state.json" ]; then cat "programs/$2/service/state.json"; echo; fi
    ;;
  logs)
    need_program "${2:-}"
    compose "$2" logs -f --tail 100 engine
    ;;
  *)
    sed -n '2,15p' "$0"; exit 2 ;;
esac
