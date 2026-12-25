# Proof scripts, retests, the write pass, coverage gaps and gray-box runs

Added Dec 25, 2026. The ideas come from studying OpenHack's pentest engine and ARTEX's recent
releases. Both are AGPL-licensed, so EVA uses none of their code: everything here is EVA's own.

## Proof scripts: attack run and control run

EVA's built-in validators prove a handful of bug classes. For any other finding the agent team
reports, EVA now runs the report's proof script (`poc_script_code`) twice:

| Run | Command | Must |
|---|---|---|
| Attack | `python3 proof.py` | do the attack from nothing, see the effect, print `EVA-PROOF-OK`, exit 0 |
| Control | `python3 proof.py control` | send the nearest legitimate request with the same check, and NOT print the marker |

Only a script that passes both runs makes the finding "validated" (a draft in `review/`, with
the script and both outputs in the draft). Anything else stays in `unproven/` with the reason.
The script and every run are kept in `proofs/<candidate>/`.

Where it runs: a throwaway container of `eva:dev` on the tools network, whose only exit is the
gateway's proxy. Read-only filesystem, no capabilities, no new privileges, user 10001, 256 MB,
one CPU, 64 processes, 60 seconds per run, nothing mounted (the script comes on stdin). Every
request goes through the gateway: scope, your go, the write policy, rate limits, sessions (the
script picks an account with `X-Eva-Session: <label>` and never sees a token) and the evidence
log. It never runs on your computer.

It runs automatically after `eva run` and `eva import-findings <program> --gateway ...` when
these are set (`deploy/docker-compose.agents.yml` and `deploy/eva-vps.sh` set them):

    EVA_TOOLS_NETWORK   the agents' sandbox network
    EVA_GATEWAY_PROXY   host:port of the gateway's proxy on that network
    EVA_PROOF_IMAGE     default eva:dev
    EVA_PROOF_TIMEOUT   seconds per run, default 60
    EVA_PROOF_SCRIPTS   set to 0 to turn proof scripts off

## eva retest

    eva retest acme              every saved proof
    eva retest acme c-12 c-15    just these

Runs each saved proof again, attack and control: reproduced, not reproduced (usually fixed) or
inconclusive. Results in `retest/<time>.json` and each finding's `proofs/<id>/runs.json`. Use it
before you submit (is it still there?) and when a program asks you to confirm a fix.

## The write pass: eva matrix --writes

    eva matrix acme --writes             PUT and PATCH
    eva matrix acme --writes --deletes   DELETE too (it removes the victim's object)

The GET matrix tried every object the victim read as the attacker. The write pass takes each
PUT/PATCH the victim made on an object URL (with a JSON body) and:
1. reads the object as the victim;
2. sends the same write with no login and a marker (the control);
3. sends it as the attacker with a second marker;
4. reads the object as the victim again: the attacker's marker there is a confirmed IDOR (write);
5. puts the victim's original value back.

A write with no login that lands is reported as broken authentication. A write the gateway holds
is reported as held and never retried. Only EVA's own test accounts are touched, and only methods
your `scope.yaml` allows.

## Coverage gaps from traffic

Before each run EVA reads `evidence.db` (everything sent through the gateway) and works out, per
route, which attack classes were actually sent, as which accounts, and with no login. Routes with
gaps (an id route never tried as a second account, a parameter never tried for injection, a
`next=` parameter never tried as a redirect or SSRF) go into the brief, most gaps first, with
"variant leads": sibling routes of earlier findings not yet tried for the same class. The ledger
is in `coverage/traffic.json`. Code only, no model spend.

## Gray-box runs: eva run --source

    eva run acme --source ~/src/acme-app

When you have the program's source (many programs are open source), EVA reads it for:
- the routes it declares (Express, Koa, Fastify, Flask, FastAPI, Django, Rails, Laravel, Spring,
  ASP.NET, Go net/http, gin, echo, chi);
- per bug family, the files with the most risky calls (raw SQL, shell, outbound requests, file
  paths, templates, deserialization, redirects, object lookups, tokens and resets).

Both lists go into the brief, and the folder goes to the agent team as a second target (they read
it inside their sandbox). The code is read, never run, and a finding still needs the live request
and EVA's proof. The analysis is kept in `source/analysis.json`.

When `eva run` itself runs in the agents' container (the VPS setup), put the source folder where
that container can see it, for example under the program folder.

## Recon reads source maps

When a JavaScript bundle ends with `sourceMappingURL=...` and the map is in scope, recon fetches
it and reads routes from the original sources. Exposed maps are listed in
`recon/source_maps.json` (an exposed map is usually only informative on its own; the routes in it
are what matter).
