# Eva on a Linux VPS

Eva runs one long-lived service per program: a gateway container (the only way out) and an
engine container running `eva serve`, which scans on a schedule with the same gates as a scan you
start by hand. Docker restarts either container after a crash or an out-of-memory kill, systemd
brings the program back after a reboot, logs are capped, and both containers have health checks.

## What the VPS needs

- Ubuntu 24.04 or 22.04, or Debian 12, 64-bit. 2 vCPU and 4 GB RAM is enough for one program
  with the browser; add 2 GB of swap on a smaller box. About 10 GB of disk.
- Docker Engine with the compose plugin. On Ubuntu 24.04: `sudo apt-get install -y docker.io docker-compose-v2`.
- No inbound port. Eva only makes outbound connections (the target, your model providers, the
  test-mail service). Keep SSH as your only open port.

## Set up (once)

```
git clone https://github.com/bhavyaop7/Eva.git /opt/eva     # your private repo
cd /opt/eva
sudo deploy/eva-vps.sh install       # checks Docker, makes .env and providers.yaml, builds the image
nano .env                            # your keys; the file is chmod 600 and never committed
nano providers.yaml                  # roles and daily spend caps (enforced in code)
```

## Add a program

```
python3 -m venv .venv && .venv/bin/pip install "PyYAML>=6,<7" "textual>=0.80,<9"
.venv/bin/python -m eva init acme            # then edit programs/acme/scope.yaml
.venv/bin/python -m eva session acme attacker   # paste the login headers (hidden input)
.venv/bin/python -m eva session acme victim
.venv/bin/python -m eva prepare acme         # read what would be tested
.venv/bin/python -m eva go acme              # type the program name to confirm
deploy/eva-vps.sh start acme
```

`deploy/eva-vps.sh status acme` shows the containers, their health and the service state;
`deploy/eva-vps.sh logs acme` follows the engine log. Settings (time between scans, mode, runs per
day, memory) are in `deploy/vps.env`, or `deploy/acme.env` for one program.

## When Eva waits for you

The service never works around a gate. It stops scanning, keeps its heartbeat, and looks again
every 30 minutes (`EVA_RECHECK`) when:

- there is no go, or `scope.yaml` changed since your go: run `eva prepare` and `eva go` again;
- a login died ("re-login needed"): run `eva session <program> <label>` again;
- a provider refused: you see it in the log and in `service/state.json`; it is not routed elsewhere;
- a spend cap was reached: it waits for the next UTC day.

Findings that pass the validator wait in `programs/<program>/review/` for you; nothing is submitted.

## Updating

```
cd /opt/eva && git pull && sudo deploy/eva-vps.sh install && sudo systemctl reload eva@acme
```
