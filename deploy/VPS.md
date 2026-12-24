# EVA on a Linux VPS

EVA runs one long-lived service per program. By default the scan engine is the agent team
(`EVA_ENGINE=agents`), with EVA's gates around it; `EVA_ENGINE=classic` runs EVA's own code-first hunters instead.

With the agents engine, each program has three containers:

- **gateway**: the only container that can reach the internet (the target, your model providers,
  the test-mail service). Every request is checked against `scope.yaml`, state-changing requests
  go through only on EVA's own test accounts (the rest is held), and each request is logged as
  evidence. It holds your keys and logins.
- **eva**: runs `eva serve --engine agents`, an agent scan every `EVA_EVERY`. Model calls go
  through the gateway, so it never holds a key. Its findings go through EVA's validators; the ones
  EVA confirms are drafted in `programs/<program>/review/`.
- **EVA's sandbox** (Kali tools, Caido, Chromium), started by the agents container for each scan,
  on an internal network whose only way out is the gateway's proxy.

Docker restarts the gateway or the runner after a crash or an out-of-memory kill, systemd brings
the program back after a reboot, logs are capped (10 MB x 5 per container, 50 MB x 3 for the
sandbox), every container has memory, CPU and process limits, and a sandbox left by a crash is
removed before the next start and when the service stops.

The eva container mounts the Docker socket so it can start the sandbox. Anything that controls
that container controls Docker on the VPS, so keep the VPS for EVA alone.

## What the VPS needs

- Ubuntu 24.04 or 22.04, or Debian 12, 64-bit.
- agents engine: 4 vCPU, 8 GB RAM and 40 GB disk for one program (the sandbox image alone is
  several GB). EVA engine only: 2 vCPU, 4 GB RAM, 10 GB disk.
- Docker Engine with the compose plugin. On Ubuntu 24.04: `sudo apt-get install -y docker.io docker-compose-v2`.
- No inbound port. EVA only makes outbound connections. Keep SSH as your only open port.

## Set up (once)

```
git clone https://github.com/bhavyaop7/Eva.git /opt/eva     # your private repo
cd /opt/eva
sudo deploy/eva-vps.sh install       # checks Docker, makes .env and providers.yaml,
                                     # builds the images, pulls EVA's sandbox image
nano .env                            # your keys; the file is chmod 600 and never committed
nano providers.yaml                  # roles and daily spend caps (enforced in code)
```

The agents use the `hunter` role's model in `providers.yaml`, and the `hunter_effort` models for
their sub-agents, from any providers listed there. `python3 -m eva providers use deepseek` (or
`tokenharbor`, `mix`, `claude`) switches to a ready setup; see `providers/README.md`.

## Add a program

```
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python -m eva doctor               # what is missing on this machine, and how to fix it
.venv/bin/python -m eva init acme            # then edit programs/acme/scope.yaml
.venv/bin/python -m eva accounts acme --create  # attacker and victim with temp mail, if the program allows it
#   or log in yourself: eva session acme attacker / eva session acme victim (hidden input)
.venv/bin/python -m eva prepare acme         # read what would be tested
deploy/eva-vps.sh start acme
```

`deploy/eva-vps.sh status acme` shows the containers, their health and the service state;
`deploy/eva-vps.sh logs acme` follows the scan log. Settings are in `deploy/vps.env`, or
`deploy/acme.env` for one program:

- `EVA_ENGINE` agents or classic; `EVA_AGENT_ARGS` (for example `--scan-mode deep`)
- `EVA_EVERY` time between scans, `EVA_MAX_RUNS_PER_DAY`, `EVA_RECHECK`
- `EVA_AGENTS_MEM`, `EVA_SANDBOX_MEM`, `EVA_SANDBOX_CPUS` limits
- `EVA_KEEP_RUNS` (10): raw agent run folders kept; older ones are removed before each
  scan (their findings are already in EVA's database and `review/`)
- `EVA_MIN_FREE_GB` (5): a scan waits while the data disk has less free space than this
- `EVA_TOOLS_SUBNET`: a second program on the same VPS needs a different subnet, for example
  `EVA_TOOLS_SUBNET=172.31.249.0/24` in `deploy/<second-program>.env`.

Each scan's spend is capped by `budget.max_cost_usd` in `scope.yaml` (passed to the agents as
`--max-budget`) and by the daily caps in `providers.yaml`, enforced by the gateway.

## When EVA waits for you

The service never works around a gate. It stops scanning, keeps its heartbeat, and looks again
every 30 minutes (`EVA_RECHECK`) when:

- only with `start: go` in `scope.yaml`: there is no go, or `scope.yaml` changed since your go: run
  `eva prepare` and `eva go` again (the default `start: auto` makes scope.yaml itself the go);
- a login died ("re-login needed"): run `eva session <program> <label>` again;
- a provider refused: you see it in the log and in `service/state.json`; it is not routed elsewhere;
- a spend cap was reached: it waits for the next UTC day;
- the data disk is nearly full (below `EVA_MIN_FREE_GB`): free space, for example with
  `deploy/eva-vps.sh prune`, which removes unused image layers and old build cache only.

The agents' requests that change state (POST, PUT, DELETE and the like) go through only on EVA's own
test accounts and the objects they made; anything else is held, and the agents are told so in their
brief. With `approval.writes: ask` in `scope.yaml` they wait for `eva approve` instead. Findings wait for you in
`programs/<program>/review/` (confirmed by EVA) and `programs/<program>/unproven/` (the agents said so,
EVA could not confirm). Nothing is submitted.

## Dashboard

One web dashboard shows every program: service state and why it waits, the go step, EVA's runs
with a live feed, findings with the validator's verdict and evidence, report drafts, test
accounts, requests the gateway refused, model spend against your caps, free disk and the log.
You can approve or deny a request the gateway is holding, as `eva approve` does. It cannot give a
go, change scope, start a scan or submit anything.

```
sudo deploy/eva-vps.sh dashboard-install    # once: a systemd service on 127.0.0.1:8765
deploy/eva-vps.sh dashboard-link            # the sign-in link (holds your token; keep it private)
```

It listens on 127.0.0.1 only, so the internet cannot reach it. From your Windows computer open
a tunnel in PowerShell and leave it open:

```
ssh -N -L 8765:127.0.0.1:8765 you@your-vps
```

then open the link in your browser. The link signs you in once and sets a cookie for 12 hours.
The token lives in `.dashboard/token` (mode 600); delete that file and restart the service
(`sudo systemctl restart eva-dashboard`) to get a new one, or set `EVA_DASHBOARD_TOKEN`.
Run it read only with `--read-only` in `/etc/systemd/system/eva-dashboard.service`.
If you put your own reverse proxy with its own login in front of it, add `--allow-host your.name`;
the token is still needed.

## Disk

`deploy/eva-vps.sh status <program>` shows free disk space. EVA's sandbox image is about
10 GB; each scan adds evidence and a run folder. A weekly prune keeps old image layers from
piling up after updates: `sudo crontab -e` and add
`0 4 * * 0 /opt/eva/deploy/eva-vps.sh prune`.

## Updating

```
cd /opt/eva && git pull && sudo deploy/eva-vps.sh install && sudo systemctl reload eva@acme
```
