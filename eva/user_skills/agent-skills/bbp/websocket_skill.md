---
name: websocket_skill
description: WebSocket bug bounty hunting — CSWSH, IDOR, unauth PTY, h2c smuggling, stored XSS via WS broadcast, multi-tenant subscription IDOR. Load when target uses WS/...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Field lessons: 16 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Original text of this page, unchanged: `/workspace/eva-skills/original/websocket_skill.md`.

# WebSocket Bug Bounty Skill

Full kill chain: discovery → CSWSH → IDOR → injection → race → report. See `README.md` for file map, then load the relevant numbered file by phase.

## Phase loading

| When | Load |
|---|---|
| Just found a WS endpoint or suspect one | `02_where_to_hunt.md` → `01_vuln_classes.md` |
| Unauth testing (no creds) | `03_hunting_methodology.md` (Phase 1) → `05_curl_commands_cheatsheet.md` |
| Authed testing (have account) | `03_hunting_methodology.md` (Phase 3+) → `04_auth_vs_unauth_matrix.md` |
| Two-account IDOR proof | `03_hunting_methodology.md` (Phase 4) → `06_poc_templates.md` |
| Writing the report | `07_report_templates.md` |

## Hard rules (the WS-specific way to break Rule 3)

1. **Read every file in this folder before declaring the WS surface covered.** `02` lists where; `01` lists what; without both you miss classes.
2. **CSWSH check is mandatory on every discovered WS endpoint.** Cross-Site WebSocket Hijacking is the #1 WS bug — origin check missing = HIGH.
3. **IDOR via WS subscription ID is mandatory on every authed WS.** Send sub-id=A as user B; data leak = P1.
4. **h2c smuggling probe is mandatory on every HTTPS host** that also exposes plain HTTP. h2c upgrade to internal admin = critical.
5. **Auth header check is mandatory** — many WS gateways skip auth middleware that protects the HTTP path. Connect with `wscat -c ws://host/path` and no cookie.

## Pairing with other skills

- Found WS endpoints → **johnwick** `references/web-misc.md` (CSWSH/CORS/origin) + **auth-attacks.md` (JWT/OAuth over WS)
- Found GraphQL subscriptions (`graphql-ws`, `subscriptions-transport-ws`) → **graphunt** skill
- Found IDOR via WS subscription → **idor-ato-hunter** (escalate to ATO chain)
- Race on subscribe/unsubscribe → **race-condition-hunter**
- Payload crafting for injection over WS → **sqli-hunter-agent** / **xss-hunter**

## Completion gate

Per-target WS surface is "covered" only when ALL of:
- [ ] Discovery: WS endpoints enumerated (DOM, JS, headers, CSP, /ws /socket.io /graphql-ws paths)
- [ ] Unauth probe: connect without cookies, log frames
- [ ] CSWSH probe: connect from attacker origin, log frames
- [ ] IDOR probe (with 2 accounts): subscribe as A, send A's sub-id as B
- [ ] Injection probe: SQL/XSS/path traversal/ssti in message bodies
- [ ] Race probe (if subscription/balance/limit flow): 50× parallel
- [ ] h2c smuggling probe (if HTTP+HTTPS both serve)
- [ ] Findings passed 7-Question validation gate before reporting

Quick-start command reference lives in `05_curl_commands_cheatsheet.md`.
Report templates (CSWSH/Unauth/IDOR) in `07_report_templates.md`.


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---
