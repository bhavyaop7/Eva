"""Program workspace: one folder per program under programs/."""

from __future__ import annotations

import os
import re

SUBDIRS = ("recon", "sessions", "unproven", "findings", "review", "runs", "logs")

NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

SCOPE_TEMPLATE = """\
# scope.yaml for {name}
# Copy the program's rules here. The harness refuses to start until both
# automation_allowed and ai_testing_allowed are true, so check the program's
# policy on automated and AI-assisted testing before changing them.

program: {name}
automation_allowed: false
ai_testing_allowed: false
report_channel: "fill in: platform and program page"
rewards: {{critical: 0, high: 0, medium: 0, low: 0}}

# Labs on your own machine need this; live programs should leave it false.
allow_private_addresses: false

# Exact hosts, host:port, or *.example.com (subdomains only).
# A host without a port allows 80 and 443 only.
hosts:
  - "app.example.com"
  # - host: "api.example.com"
  #   paths: {{allow: ["/v2/*"], deny: ["/v2/admin*"]}}

paths:
  allow: ["/*"]
  deny: []

methods:
  allowed: [GET, HEAD, OPTIONS]
  # Anything outside GET/HEAD/OPTIONS always needs your approval.
  need_approval: [POST, PUT, PATCH, DELETE]

rate_limit:
  default_rps: 1
  per_host: {{}}

required_headers: {{}}
  # X-Bug-Bounty: "your-handle"

redirects:
  follow: false

# SSO, storage and CDN hosts the app uses but the program does not own.
# policy deny: never requested. policy read: GET/HEAD only.
third_party: []
  # - host: "*.s3.amazonaws.com"
  #   policy: deny

on_violation: halt

# A page only a logged-in user sees. Checked for every session before each
# hunt; a failure stops the hunt with "re-login needed".
# session_health:
#   path: /api/me
#   expect_status: 200
#   must_contain: "email"

# Per-run limits, enforced in code.
budget:
  max_model_calls: 60
  max_target_requests: 200
  max_cost_usd: 2.0
  calls_per_hypothesis: 12

# Assets the program lists as out of scope. Checked before anything else:
# an out-of-scope match is refused even if a wildcard in hosts covers it.
out_of_scope: []
  # - "status.example.com"
  # - host: "app.example.com"
  #   paths: ["/billing/*"]

# The program's required user agent, if it asks for one. Sent on every request.
# user_agent: "Mozilla/5.0 (compatible; yourhandle-bugbounty)"

# The program's rules in your own words. Shown to every agent; the
# deterministic limits above are what the code enforces.
rules: []
  # - "No automated scanners above 1 request per second"
  # - "Do not contact support or other users"

# Test accounts. Off unless the program allows you to create accounts.
# EVA never makes more than max_accounts, logs each one in the evidence
# store, and keeps its password and tokens in sessions/ only.
test_accounts:
  create_allowed: false
  max_accounts: 2
  # signup_path: /signup
  # login_path: /login
  email:
    mode: none
    # HackerOne/Bugcrowd style alias, read from your own inbox over IMAP:
    # mode: platform_alias
    # alias: "yourhandle+{{tag}}@wearehackerone.com"
    # imap_host: imap.gmail.com
    # imap_user_env: EVA_IMAP_USER          (names of variables in .env)
    # imap_password_env: EVA_IMAP_PASSWORD
    # Or a mail.tm-style temp-mail API, only if the program allows it:
    # mode: temp_mail
    # temp_mail_api: "https://api.mail.tm"
    # temp_mail_fallback: ["https://api.mail.gw"]   (same API; used if the first is down)
    # Some sites refuse temp-mail domains; platform_alias works there.

# POST, PUT, PATCH and DELETE wait for you (eva approve <program>).
# auto_approve lets a listed POST/PUT/PATCH path through a set number of
# times. DELETE is never auto-approved.
approval:
  timeout_seconds: 600
  auto_approve: []
    # - {{method: POST, path: /graphql, max_uses: 20}}
"""

GITIGNORE = """\
# secrets and target data never go to git
.env
programs/*/sessions/
programs/*/evidence.db
programs/*/evidence.db-*
programs/*/runs/
programs/*/logs/
programs/*/recon/
programs/*/unproven/
programs/*/findings/
programs/*/review/
programs/*/hunt.db
programs/*/hunt.db-*
programs/*/memory.md
programs/*/.gateway/
programs/*/export/
programs/*/accounts.yaml
programs/*/eval.json
programs/*/spend.db
programs/*/events.jsonl
programs/*/assets.json
programs/*/surface/
programs/*/drafts/
programs/*/eva/
programs/*/toolbox/
programs/*/service/
/kb/
spend.db
providers.yaml
providers.yaml.bak-*
__pycache__/
*.pyc
.dashboard/
"""


ACCOUNTS_TEMPLATE = """\
# accounts.yaml: notes about YOUR two test accounts, for the hunter.
# No tokens here (those go in sessions/). Object ids the victim account owns
# let the hunter test access control without guessing ids.
# victim:
#   objects:
#     "/api/orders/{id}": [1234]
"""


def init_program(root: str, name: str) -> str:
    if not NAME.match(name):
        raise ValueError("program name: lowercase letters, digits, - and _ only")
    path = os.path.join(root, "programs", name)
    os.makedirs(path, exist_ok=True)
    for sub in SUBDIRS:
        os.makedirs(os.path.join(path, sub), exist_ok=True)
    scope = os.path.join(path, "scope.yaml")
    if not os.path.exists(scope):
        with open(scope, "w", encoding="utf-8") as fh:
            fh.write(SCOPE_TEMPLATE.format(name=name))
    acc = os.path.join(path, "accounts.yaml")
    if not os.path.exists(acc):
        with open(acc, "w", encoding="utf-8") as fh:
            fh.write(ACCOUNTS_TEMPLATE)
    mem = os.path.join(path, "memory.md")
    if not os.path.exists(mem):
        with open(mem, "w", encoding="utf-8") as fh:
            fh.write("# memory for " + name + "\n")
    return path
