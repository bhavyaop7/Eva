#!/usr/bin/env bash
# eva-vps.sh - run EVA as a service on a Linux VPS (Ubuntu 22.04/24.04 or Debian 12).
#
#   sudo deploy/eva-vps.sh install          check Docker, build the images, pull EVA's sandbox,
#                                           install eva@.service
#   deploy/eva-vps.sh start  <program>      start (and enable at boot) the service for a program
#   deploy/eva-vps.sh stop   <program>      stop it (the current scan gets 60 s to stop and save)
#   deploy/eva-vps.sh status <program>      containers, health and the service state
#   deploy/eva-vps.sh logs   <program>      follow the scan log
#   deploy/eva-vps.sh prune                 free disk: unused image layers and old build cache
#   sudo deploy/eva-vps.sh dashboard-install  run the web dashboard as a service on 127.0.0.1:8765
#   deploy/eva-vps.sh dashboard-link        print the dashboard sign-in link (holds your token)
#   deploy/eva-vps.sh up|down <program>     what eva@.service runs; you normally use start/stop
#
# Engine: EVA_ENGINE=agents (default: EVA's agent team, deploy/docker-compose.agents.yml) or
# EVA_ENGINE=classic (EVA's code-first hunters, deploy/docker-compose.vps.yml), set in deploy/vps.env
# or deploy/<program>.env.
#
# Before start: the program folder exists (eva init) and has two test logins (eva accounts
# <program> --create, or eva session <program> attacker / victim). With start: go in scope.yaml
# it also needs `eva go <program>`; without a go the service waits and tells you why.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(dirname "$here")"
cd "$repo"

load_env() {
  set -a
  if [ -f deploy/vps.env ]; then . deploy/vps.env; fi
  if [ -n "${1:-}" ] && [ -f "deploy/$1.env" ]; then . "deploy/$1.env"; fi
  set +a
  EVA_ENGINE="${EVA_ENGINE:-agents}"
  case "$EVA_ENGINE" in
    agents) file=deploy/docker-compose.agents.yml; svc=agents ;;
    classic) file=deploy/docker-compose.vps.yml; svc=engine ;;
    *) echo "EVA_ENGINE must be agents or classic, not $EVA_ENGINE"; exit 2 ;;
  esac
  if [ "$EVA_ENGINE" = agents ] && [ -z "${EVA_DOCKER_GID:-}" ] && [ -S /var/run/docker.sock ]; then
    EVA_DOCKER_GID="$(stat -c %g /var/run/docker.sock)"
    export EVA_DOCKER_GID
  fi
}
# EVA_PROGRAMS_DIR / EVA_COMPOSE_PROJECT: other locations, used by the tests
compose() { EVA_PROGRAM="$1" docker compose -p "${EVA_COMPOSE_PROJECT:-eva-$1}" -f "$file" "${@:2}"; }
need_program() {
  if [ -z "${1:-}" ]; then echo "usage: $0 $cmd <program>"; exit 2; fi
  if ! [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then echo "program names are lower-case letters, digits and -"; exit 2; fi
  load_env "$1"
  pdir="${EVA_PROGRAMS_DIR:-$repo/programs}/$1"
  if [ ! -f "$pdir/scope.yaml" ]; then echo "$pdir/scope.yaml not found (python3 -m eva init $1)"; exit 1; fi
}
# EVA's sandbox containers are started by the agents service, not by compose, so compose
# does not remove them. Remove any left on this program's tools network.
remove_sandboxes() {
  local net="eva-agents-$1-tools"
  docker network inspect "$net" >/dev/null 2>&1 || return 0
  docker ps -a --filter "network=$net" --format '{{.ID}} {{.Label "com.docker.compose.project"}}' \
    | awk '$2 == "" {print $1}' | xargs -r docker rm -f >/dev/null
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
    load_env
    EVA_PROGRAM=build docker compose -f deploy/docker-compose.vps.yml build gateway
    if [ "$EVA_ENGINE" = agents ]; then
      EVA_PROGRAM=build docker compose -f deploy/docker-compose.agents.yml build agents
      echo "pulling EVA's sandbox image (Kali tools, Caido, Chromium; several GB)"
      upstream="ghcr.io/usestrix/strix-sandbox:1.4.2"
      docker pull "$upstream"
      docker tag "$upstream" eva-sandbox:1.4.2
    fi
    chmod +x deploy/eva-vps.sh
    sed "s#/opt/eva#$repo#g" deploy/eva@.service > /etc/systemd/system/eva@.service
    systemctl daemon-reload
    echo "installed (engine: $EVA_ENGINE). Next: deploy/eva-vps.sh start <program>"
    ;;
  dashboard-install)
    if [ "$(id -u)" -ne 0 ]; then echo "run dashboard-install with sudo"; exit 1; fi
    [ -x .venv/bin/python ] || { echo "make the venv first (deploy/VPS.md, step 3)"; exit 1; }
    owner="${SUDO_USER:-$(stat -c %U programs)}"
    mkdir -p .dashboard && chown "$owner": .dashboard && chmod 700 .dashboard
    sudo -u "$owner" .venv/bin/python -m eva --root "$repo" dashboard --link >/dev/null
    sed -e "s#/opt/eva#$repo#g" -e "s#EVA_USER#$owner#g" deploy/eva-dashboard.service \
      > /etc/systemd/system/eva-dashboard.service
    systemctl daemon-reload
    systemctl enable --now eva-dashboard
    echo "dashboard running on 127.0.0.1:8765 as $owner (not reachable from the internet)."
    echo "From your computer: ssh -N -L 8765:127.0.0.1:8765 $owner@<vps>"
    echo "Then open the link from: deploy/eva-vps.sh dashboard-link"
    ;;
  dashboard-link)
    .venv/bin/python -m eva --root "$repo" dashboard --link
    ;;
  up)
    need_program "${2:-}"
    remove_sandboxes "$2"
    compose "$2" up -d --wait
    ;;
  down)
    need_program "${2:-}"
    compose "$2" stop -t 90
    remove_sandboxes "$2"
    ;;
  start)
    need_program "${2:-}"
    for label in attacker victim; do
      [ -f "$pdir/sessions/$label.json" ] || echo "note: no $label login saved yet (python3 -m eva session $2 $label)"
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
    echo "engine: $EVA_ENGINE"
    compose "$2" ps
    compose "$2" exec -T "$svc" python -m eva --root /data health "$2" || true
    if [ -f "$pdir/service/state.json" ]; then cat "$pdir/service/state.json"; echo; fi
    df -h "$pdir" | tail -1 | awk '{print "disk: " $4 " free of " $2 " (" $5 " used)"}'
    ;;
  prune)
    # Only untagged image layers and build cache older than a week; images in use, volumes
    # and your programs/ folder are never touched.
    docker image prune -f
    docker builder prune -f --filter until=168h
    df -h "$repo" | tail -1 | awk '{print "disk: " $4 " free of " $2}'
    ;;
  logs)
    need_program "${2:-}"
    compose "$2" logs -f --tail 100 "$svc"
    ;;
  *)
    sed -n '2,21p' "$0"; exit 2 ;;
esac
