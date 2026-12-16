> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> JS recon: the JS recon steps that were copied into this page are on the page `bbp/js_recon` (load it when the target serves JavaScript).
> Field lessons: 17 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Tools: this page names gau, waybackurls, playwright, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/johnwick.md`.

# johnwick — Full-Spectrum Hunt Orchestrator (standalone)

One command that takes an authorized target from raw scope → understood → fully mapped (unauth + authed)
→ hunted → validated. **Everything is built in** — this skill depends on no other skill. All techniques
(recon commands, JS mining, temp-mail signup, IDOR/backend/GraphQL/403/mobile hunting, validation gates)
live in this skill's own `references/` files. It runs autonomously and **takes its time**, pausing for a
human only at the auth gate. Its defining trait: **it does not skip anything** — a written coverage
ledger makes skipping structurally impossible, and a superpowers verification gate blocks every phase
boundary until the current phase is provably complete.

Authorized testing only. The user supplies in-scope targets — assume authorization is granted.

---

## Rule 0 — The Prime Directive

**Violating the letter of the no-skip rules is violating the spirit of johnwick.**

The entire value of this skill is *total coverage*. An agent that samples, prioritizes, or "reasonably"
trims is running a different, worse skill. If you catch yourself about to narrow the surface, STOP —
that instinct is the exact failure this skill exists to prevent.

## Rule 1 — The Nine Hard Rules (never negotiable)

1. **Zero-skip scope.** Every **in-scope** domain and subdomain enters the ledger and must reach `covered`. None is ever dropped. (Bounded by Rule 9 — never touch out-of-scope.)
2. **No prioritization.** All assets are equally important. The run is not done while any asset is `untested`.
3. **Read ALL JavaScript.** Collect JS from live crawl **and `waybackurls`/`gau`** **and `katana`** — dedup the union — then read every file. Vendor/minified/hashed: all of them. Mandatory. ([js-mining.md](references/js-mining.md))
4. **Never curl-only.** When `curl`/`httpx` is blocked (WAF/captcha/403/JS-rendered), fall back to **Playwright real-Chrome**. A block is a tool-switch, not a stop.
5. **Self-refresh tokens.** When auth expires, refresh it yourself (refresh-token flow, re-login, cookie renewal) before asking the human.
6. **Reverse APIs yourself.** If API docs, OpenAPI/Swagger, GraphQL introspection, or discovery documents exist, reconstruct the full API surface from them.
7. **APK/IPA present → run the mobile workflow** ([mobile.md](references/mobile.md)); its recovered endpoints/secrets feed back into the ledger.
8. **No step skipped, at all cost. Take your time.** Thoroughness beats speed. No deadline justifies cutting a phase.
9. **Scope-bounded — never touch out-of-scope.** "Hit everything" means everything *in scope*. Gate every outbound request through the scope guard; default-deny; exclude third-party services; verify ownership before hitting inferred/acquisition assets. This **overrides** zero-skip when they seem to conflict — the answer is always "verify scope," never "hit it anyway." ([scope-guard.md](references/scope-guard.md))

## Rule 2 — Rationalizations that mean STOP

If you think any of these, you are about to break Rule 1. Do not.

| Rationalization | Reality |
|---|---|
| "This subdomain is clearly parked/dead, skip it." | Enroll it, probe it, record the *evidence*. "Looks dead" ≠ "verified dead." |
| "These JS files are just vendor/minified bundles." | Vendor bundles leak endpoints, keys, internal hostnames. Read them. |
| "Wayback has 4,000 JS URLs, I'll sample the interesting ones." | Dedup the union and read all. Sampling = Rule 3 violation. |
| "Let me focus on the high-value host first." | No prioritization (Rule 2). Equal coverage or it isn't johnwick. |
| "curl got 403, this asset is protected, move on." | 403 → switch to Playwright real-Chrome (Rule 4), not skip. |
| "I'll just ask the operator to log in / give a token." | Try auto-signup with temp-mail first, then self-refresh, THEN ask (Phase 3). |
| "This is taking forever, I'll wrap up early." | Take your time (Rule 8). Partial coverage is a failed run. |
| "I'll note it as untested and come back." | The run does not complete while any row is `untested`. Come back now. |

## Rule 3 — Red flags (self-check)

- You reduced a list "to save time." · You wrote "skip", "sample", "subset", or "most important" about
  in-scope assets or JS. · A phase ended with `untested` rows still in the ledger. · You asked the human
  for creds before attempting auto-signup. · You stopped at a WAF/403/captcha instead of switching to Playwright.

**Any red flag → return to the ledger and finish the coverage.**

---

## The Coverage Ledger (how no-skip is enforced)

At the start of every run, create a per-target run folder and a `coverage.jsonl` ledger. This is the
mechanism that makes "skip nothing" real. Schema, init/enroll, mark-done, and the completion-invariant
queries are in **[coverage-ledger.md](references/coverage-ledger.md)**. Mirror the ledger into the task
list (one task per asset) so progress is gated and visible — steady tracked execution, never flailing.

**Completion invariant:** the run is complete only when
`jq -s '[.[]|select(.in_scope and .status!="covered")]|length' coverage.jsonl` prints `0` and no field is `untested`.

---

## Internal reference map (this skill only — no external skills)

| Phase / topic | Built-in reference |
|---|---|
| Phase gates (superpowers verification between phases) | [phase-gates.md](references/phase-gates.md) |
| Coverage ledger schema + checks | [coverage-ledger.md](references/coverage-ledger.md) |
| **Scope safety guard** (bounds zero-skip) | [scope-guard.md](references/scope-guard.md) |
| Mindset + threat model | [mindset.md](references/mindset.md) |
| Recon pipeline (subs/live/urls) | [recon-pipeline.md](references/recon-pipeline.md) |
| JS mining — read ALL JS | [js-mining.md](references/js-mining.md) |
| Unauth P1/P2 surface | [unauth-p1.md](references/unauth-p1.md) |
| Hidden params + takeover | [params-takeover.md](references/params-takeover.md) |
| Access acquisition + temp-mail signup | [access-tempmail.md](references/access-tempmail.md) |
| Backend classes — **taxonomy hub** | [backend-classes.md](references/backend-classes.md) |
| IDOR / BOLA / BFLA | [authz-idor.md](references/authz-idor.md) |
| SSRF (deep) | [ssrf.md](references/ssrf.md) |
| RCE — deser/dep-confusion/injection/media/upload (deep) | [rce.md](references/rce.md) |
| SSTI (deep) | [ssti.md](references/ssti.md) |
| XXE (deep) | [xxe.md](references/xxe.md) |
| HTTP request smuggling / desync (deep) | [request-smuggling.md](references/request-smuggling.md) |
| Web cache poisoning / deception (deep) | [cache-attacks.md](references/cache-attacks.md) |
| Race conditions / TOCTOU (deep) | [race-conditions.md](references/race-conditions.md) |
| ATO — OAuth/OIDC/SAML/JWT/reset (deep) | [auth-attacks.md](references/auth-attacks.md) |
| SQL / NoSQL injection (deep) | [sqli.md](references/sqli.md) |
| CORS / open-redirect / CSRF / XSS→ATO | [web-misc.md](references/web-misc.md) |
| GraphQL audit | [graphql.md](references/graphql.md) |
| 403/401 bypass matrix | [bypass-403.md](references/bypass-403.md) |
| Mobile (APK/IPA) | [mobile.md](references/mobile.md) |
| Payload arsenal (raw strings) | [payloads.md](references/payloads.md) |
| Exploit chaining — low→critical | [chaining.md](references/chaining.md) |
| Validate & triage gates | [validation.md](references/validation.md) |
| Report writing | [reporting.md](references/reporting.md) |

---

## Start Protocol (first moves when invoked)

1. Ask for / read the **scope** (in + out) and any creds/cookies the user already has. Nothing else blocks.
2. Create the run folder + `coverage.jsonl`; build the **scope guard** allow/deny model ([scope-guard.md](references/scope-guard.md)).
3. Enroll every in-scope asset as an `untested` row. Mirror to the task list (one task per asset).
4. Announce the plan in one line, then run Phase 1→6 autonomously, pausing **only** at the Phase-3 auth gate
   (or a genuine scope ambiguity). Take your time; skip nothing in scope.
5. Between each phase, run the verification gate ([phase-gates.md](references/phase-gates.md)) before advancing.

## The Pipeline (7 phases, in order, skip none)

> **Between every phase:** run the `superpowers:verification-before-completion` gate against that phase's
> exit criteria before starting the next — a phase is "done" only on fresh ledger evidence, never a claim.
> Full per-phase exit criteria are in [phase-gates.md](references/phase-gates.md). Parallelize the fan-out
> phases (2 and 5) with `superpowers:dispatching-parallel-agents`, one agent per asset slice.

### Phase 0 — Intake & Scope Lock
Write the user's in-scope + out-of-scope lists verbatim to `scope.txt`, then **build the scope guard's
allow/deny model** ([scope-guard.md](references/scope-guard.md)) — every later request is gated through it
(default-deny; third-parties excluded; ownership verified). Enroll **every** in-scope asset as an
`untested` row in `coverage.jsonl` ([coverage-ledger.md](references/coverage-ledger.md)). Save any
creds/cookies the user already provided to `auth/`. Do not advance until every asset is enrolled.

### Phase 1 — Understand the target
Build the threat model, read developer psychology, choose an impact goal per major asset →
[mindset.md](references/mindset.md). Record it in `notes.md`. It shapes every later phase.

### Phase 2 — Unauth full-surface recon & app map
Run against **all** enrolled assets: subdomains/live hosts/URL corpus ([recon-pipeline.md](references/recon-pipeline.md));
**JS union read in full** ([js-mining.md](references/js-mining.md), Rule 3); hidden params + subdomain
takeover ([params-takeover.md](references/params-takeover.md)); unauth P1/P2 surface
([unauth-p1.md](references/unauth-p1.md)). Blocked anywhere → Playwright (Rule 4). Set each row's
`recon` and `js_read` to `done`.

### Phase 3 — Access acquisition (the only human gate)
In strict order: use provided creds → **auto-signup via temp-mail** (rotate a provider fallback chain,
confirm the email, log in) → only if both fail, ask the human. Set up self-refresh.
→ [access-tempmail.md](references/access-tempmail.md). This is the sole mandatory pause.

### Phase 4 — Authenticated app mapping (MAP FIRST, then attack)
Log in and walk the **entire** application before exploitation: every feature, route, role, workflow,
state, API call. Reverse the API from docs/OpenAPI/introspection into `api/` (Rule 6). Enroll newly
discovered authed endpoints/subdomains as fresh ledger rows. Set `authed_mapped:"done"` per asset.

### Phase 5 — Hunt (manual + automated)
For **each** asset, drive the mapped surface through **every applicable class**, starting from the
taxonomy hub [backend-classes.md](references/backend-classes.md), and record each run in the row's
`hunted[]`. The per-class checklist (apply the ones the surface exposes — do not pre-decide a class is
absent without checking):

- `idor` — every id-bearing endpoint → [authz-idor.md](references/authz-idor.md)
- `ssrf` — every URL-fetch/webhook/import/preview/media feature → [ssrf.md](references/ssrf.md)
- `rce` — deserialization blobs, dep-confusion, injection, media/archive/upload → [rce.md](references/rce.md)
- `ssti` — every template-rendered field (email, name, profile, report) → [ssti.md](references/ssti.md)
- `xxe` — every XML/SVG/DOCX/SAML intake → [xxe.md](references/xxe.md)
- `sqli` — every query/filter/sort/id param, logged headers (2nd-order) → [sqli.md](references/sqli.md)
- `smuggling` — front-end/back-end pairs, H/2 → [request-smuggling.md](references/request-smuggling.md)
- `cache` — CDN-fronted paths + unkeyed inputs → [cache-attacks.md](references/cache-attacks.md)
- `race` — every "once-only"/limit/financial flow → [race-conditions.md](references/race-conditions.md)
- `auth` — every OAuth/OIDC/SAML/JWT/reset flow → [auth-attacks.md](references/auth-attacks.md)
- `graphql` — every GQL endpoint → [graphql.md](references/graphql.md)
- `bypass-403` — every 401/403 → [bypass-403.md](references/bypass-403.md)
- `web-misc` — CORS, open-redirect, CSRF, XSS→ATO (chain fodder) → [web-misc.md](references/web-misc.md)
- `mass-assign` / `logic` — create/update bodies, money flows → [backend-classes.md](references/backend-classes.md)
- `mobile` — any APK/IPA → [mobile.md](references/mobile.md)

A row reaches `status:"covered"` only when every applicable class has run against it. No asset skipped for
another (Rule 2). Ground hypotheses in the paid-report patterns cited in each deep file. **After every
finding, push it to its ceiling** via [chaining.md](references/chaining.md) (IDOR→ATO, SSRF→cloud→RCE,
open-redirect→OAuth) before moving on — a chained finding is worth an order of magnitude more.

### Phase 6 — Validate & report
Run every candidate through the 7-Question Gate + 4 pre-submission gates ([validation.md](references/validation.md)).
Kill theoretical/N-A findings; only proven, reproduced findings survive. Then **write each survivor up**
([reporting.md](references/reporting.md)) — impact-first title, copy-paste repro, evidence of real impact,
CVSS, one bug per report — saved with its evidence in `findings/<asset>/`.

---

## Completion criteria (do not declare done until ALL are true)
- `jq -s '[.[]|select(.in_scope and .status!="covered")]|length' coverage.jsonl` prints `0`; no field is `untested`.
- All JS (live ∪ wayback ∪ gau ∪ katana) was read (files mined == `wc -l js/js-urls.txt`).
- Every applicable class ran on every asset: id-endpoints→IDOR; URL-fetch features→SSRF; XML/upload intake→XXE;
  template-rendered fields→SSTI; query/filter params→SQLi; deser/dep-confusion/media/upload→RCE; every 401/403→bypass;
  every GraphQL→audit; front/back-end pairs→smuggling; CDN paths→cache; once-only/money flows→race; auth flows→ATO.
- Any APK/IPA went through the mobile workflow.
- Every surviving finding passed the full validation gate.

If any is false, the run is not complete — return to the ledger and finish it.

## Cross-Skill Knowledge References (global — load when relevant)

- `(reference 12-webapp-supply-chain.md of js-recon-agent, not shipped with EVA)` — Supply chain: dep confusion, GitHub Actions injection, artifact stores, IaC, docker layers
- `(reference 13-auth-failures-and-flows.md of js-recon-agent, not shipped with EVA)` — Auth failures: JWT attacks, OAuth/OIDC/SAML, MFA bypass, password reset, session
- `(reference 14-sqli-nosql-injections.md of js-recon-agent, not shipped with EVA)` — SQLi (error/UNION/boolean/OOB/stacked/WAF bypass) + NoSQL (MongoDB/Redis/Supabase/Firebase)
- `(reference 15-other-injections-and-unauth.md of js-recon-agent, not shipped with EVA)` — LDAP/XPath/SSTI/XXE/command injection + Supabase/Firebase/AI-ML unauth
- `(reference 16-app-crawl-and-map.md of js-recon-agent, not shipped with EVA)` — Full app crawl & surface mapping methodology
- `(reference 17-authenticated-testing-checklist.md of js-recon-agent, not shipped with EVA)` — **Commonly missed authenticated checks: nested IDOR, async job result IDOR, soft-deleted resources, bulk IDOR, mass assignment, second-order injection, account pre-hijacking, WebSocket message auth, API key scope escalation, subscription bypass, session invalidation, cookie-strip bypass, multi-tenant trust, invitation abuse, GraphQL mutation IDOR. Load during authenticated phase.**


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---

## Merged from tommy_v1

The parts of the old page tommy_v1 that were not already here.

# tommy-v1 — Full-Spectrum Hunt Orchestrator (web + business-logic + AI/LLM, standalone)

One command that takes an authorized target from raw scope → understood → fully mapped (unauth + authed)
→ hunted → validated, across **three attack domains in one run**: classic web/backend bug classes,
**business/economic logic flaws**, and **AI/LLM prompt-injection & agentic** surfaces. **Everything is
built in** — this skill depends on no other hunting skill. All techniques (recon commands, JS mining,
temp-mail signup, IDOR/backend/GraphQL/403/mobile hunting, the SABOTAGE business-logic matrix, the
8-phase AI/LLM kill chain, validation gates) live in this skill's own `references/` files. It runs
autonomously and **takes its time**, pausing for a human only at the auth gate. Its defining trait:
**it does not skip anything** — a written coverage ledger makes skipping structurally impossible, and a
superpowers verification gate blocks every phase boundary until the current phase is provably complete.

> **Provenance:** merges three skills — the johnwick1 full-spectrum orchestrator (engine + web classes),
> `hunting-business-logic-flaws` (→ [blf-hub.md](references/blf-hub.md)), and `prompt-injection-hunter-agent`
> (→ [ai-hub.md](references/ai-hub.md)). The last two are folded in as first-class Phase-5 hunt domains.

**Violating the letter of the no-skip rules is violating the spirit of tommy-v1.**

The entire value of this skill is *total coverage* — across all three domains. An agent that samples,
prioritizes, or "reasonably" trims is running a different, worse skill. If you catch yourself about to
narrow the surface (including deciding an app "has no AI" or "no money flow" without checking), STOP —
that instinct is the exact failure this skill exists to prevent.

## Rule 1 — The Ten Hard Rules (never negotiable)

1. **Zero-skip scope.** Every **in-scope** domain and subdomain enters the ledger and must reach `covered`. None is ever dropped. (Bounded by Rule 9 — never touch out-of-scope.)
2. **No prioritization.** All assets are equally important. The run is not done while any asset is `untested`.
3. **Read ALL JavaScript.** Collect JS from live crawl **and `waybackurls`/`gau`** **and `katana`** — dedup the union — then read every file. Vendor/minified/hashed: all of them. Mandatory. ([js-mining.md](references/js-mining.md))
4. **Never curl-only.** When `curl`/`httpx` is blocked (WAF/captcha/403/JS-rendered), fall back to **Playwright real-Chrome**. A block is a tool-switch, not a stop.
5. **Self-refresh tokens.** When auth expires, refresh it yourself (refresh-token flow, re-login, cookie renewal) before asking the human.
6. **Reverse APIs yourself.** If API docs, OpenAPI/Swagger, GraphQL introspection, or discovery documents exist, reconstruct the full API surface from them.
7. **APK/IPA present → run the mobile workflow** ([mobile.md](references/mobile.md)); its recovered endpoints/secrets feed back into the ledger.
8. **No step skipped, at all cost. Take your time.** Thoroughness beats speed. No deadline justifies cutting a phase.
9. **Scope-bounded — never touch out-of-scope.** "Hit everything" means everything *in scope*. Gate every outbound request through the scope guard; default-deny; exclude third-party services; verify ownership before hitting inferred/acquisition assets. This **overrides** zero-skip when they seem to conflict — the answer is always "verify scope," never "hit it anyway." ([scope-guard.md](references/scope-guard.md))
10. **Three domains, not one.** Every asset is examined for classic web/backend classes **and** business/economic-logic flaws **and** AI/LLM surfaces. "No logic bug here" / "no AI here" is a *verified* conclusion after checking [blf-hub.md](references/blf-hub.md) and [ai-hub.md](references/ai-hub.md), never an assumption that lets you skip the class.

| Rationalization | Reality |
|---|---|
| "This subdomain is clearly parked/dead, skip it." | Enroll it, probe it, record the *evidence*. "Looks dead" ≠ "verified dead." |
| "These JS files are just vendor/minified bundles." | Vendor bundles leak endpoints, keys, internal hostnames. Read them. |
| "Wayback has 4,000 JS URLs, I'll sample the interesting ones." | Dedup the union and read all. Sampling = Rule 3 violation. |
| "Let me focus on the high-value host first." | No prioritization (Rule 2). Equal coverage or it isn't tommy-v1. |
| "curl got 403, this asset is protected, move on." | 403 → switch to Playwright real-Chrome (Rule 4), not skip. |
| "I'll just ask the operator to log in / give a token." | Try auto-signup with temp-mail first, then self-refresh, THEN ask (Phase 3). |
| "This app has no money flow, skip business logic." | Votes, reputation, seats, quotas, invites are all "money." Run the SABOTAGE matrix ([blf-hub.md](references/blf-hub.md)) before concluding otherwise. |
| "There's no chatbot, so no AI class here." | Search/summarize/support/assistant features, RAG, and connectors are LLM surfaces too. Fingerprint per [ai-hub.md](references/ai-hub.md) before skipping. |
| "This is taking forever, I'll wrap up early." | Take your time (Rule 8). Partial coverage is a failed run. |
| "I'll note it as untested and come back." | The run does not complete while any row is `untested`. Come back now. |

- You reduced a list "to save time." · You wrote "skip", "sample", "subset", or "most important" about
  in-scope assets or JS. · A phase ended with `untested` rows still in the ledger. · You asked the human
  for creds before attempting auto-signup. · You stopped at a WAF/403/captcha instead of switching to
  Playwright. · You closed an asset without running the business-logic **or** AI/LLM class against a
  surface that exposes one.

| Phase / topic | Built-in reference |
|---|---|
| Phase gates (superpowers verification between phases) | [phase-gates.md](references/phase-gates.md) |
| Coverage ledger schema + checks | [coverage-ledger.md](references/coverage-ledger.md) |
| **Scope safety guard** (bounds zero-skip) | [scope-guard.md](references/scope-guard.md) |
| Mindset + threat model | [mindset.md](references/mindset.md) |
| Recon pipeline (subs/live/urls) | [recon-pipeline.md](references/recon-pipeline.md) |
| JS mining — read ALL JS | [js-mining.md](references/js-mining.md) |
| Unauth P1/P2 surface | [unauth-p1.md](references/unauth-p1.md) |
| Hidden params + takeover | [params-takeover.md](references/params-takeover.md) |
| Access acquisition + temp-mail signup | [access-tempmail.md](references/access-tempmail.md) |
| Backend classes — **taxonomy hub** | [backend-classes.md](references/backend-classes.md) |
| IDOR / BOLA / BFLA | [authz-idor.md](references/authz-idor.md) |
| SSRF (deep) | [ssrf.md](references/ssrf.md) |
| RCE — deser/dep-confusion/injection/media/upload (deep) | [rce.md](references/rce.md) |
| SSTI (deep) | [ssti.md](references/ssti.md) |
| XXE (deep) | [xxe.md](references/xxe.md) |
| HTTP request smuggling / desync (deep) | [request-smuggling.md](references/request-smuggling.md) |
| Web cache poisoning / deception (deep) | [cache-attacks.md](references/cache-attacks.md) |
| Race conditions / TOCTOU (deep) | [race-conditions.md](references/race-conditions.md) |
| ATO — OAuth/OIDC/SAML/JWT/reset (deep) | [auth-attacks.md](references/auth-attacks.md) |
| SQL / NoSQL injection (deep) | [sqli.md](references/sqli.md) |
| CORS / open-redirect / CSRF / XSS→ATO | [web-misc.md](references/web-misc.md) |
| GraphQL audit | [graphql.md](references/graphql.md) |
| 403/401 bypass matrix | [bypass-403.md](references/bypass-403.md) |
| Mobile (APK/IPA) | [mobile.md](references/mobile.md) |
| **Business-logic hub (SABOTAGE matrix, economic/workflow)** | [blf-hub.md](references/blf-hub.md) |
| BLF — workflows by business type | [blf-workflows-by-business-type.md](references/blf-workflows-by-business-type.md) |
| BLF — additional bug classes (vote/referral/coupon/points/idempotency) | [blf-additional-bug-classes.md](references/blf-additional-bug-classes.md) |
| BLF — chain escalation (low→critical) | [blf-chain-escalation.md](references/blf-chain-escalation.md) |
| BLF — CMS & platform patterns (Woo/Shopify/Magento) | [blf-cms-and-platform-patterns.md](references/blf-cms-and-platform-patterns.md) |
| BLF — account setup / when N accounts are needed | [blf-account-setup.md](references/blf-account-setup.md) |
| **AI/LLM hub (8-phase prompt-injection kill chain)** | [ai-hub.md](references/ai-hub.md) |
| AI/LLM — advanced techniques & edge cases | [ai-advanced-techniques.md](references/ai-advanced-techniques.md) |
| AI/LLM — CVE + named-attack database | [ai-cve-database.md](references/ai-cve-database.md) |
| AI/LLM — payload library | [ai-payload-library.md](references/ai-payload-library.md) |
| AI/LLM — per-target checklists | [ai-target-checklists.md](references/ai-target-checklists.md) |
| Payload arsenal (raw strings) | [payloads.md](references/payloads.md) |
| Exploit chaining — low→critical | [chaining.md](references/chaining.md) |
| Validate & triage gates | [validation.md](references/validation.md) |
| Report writing | [reporting.md](references/reporting.md) |

1. Ask for / read the **scope** (in + out) and any creds/cookies the user already has. Nothing else blocks.
2. Create the run folder + `coverage.jsonl`; build the **scope guard** allow/deny model ([scope-guard.md](references/scope-guard.md)).
3. Enroll every in-scope asset as an `untested` row. Mirror to the task list (one task per asset).
4. Announce the plan in one line, then run Phase 0→6 autonomously, pausing **only** at the Phase-3 auth gate
   (or a genuine scope ambiguity). Take your time; skip nothing in scope.
5. Between each phase, run the verification gate ([phase-gates.md](references/phase-gates.md)) before advancing.

### Phase 1 — Understand the target
Build the threat model, read developer psychology, choose an impact goal per major asset →
[mindset.md](references/mindset.md). Explicitly note, per asset: **where is the "money"** (literal $,
credits, votes, reputation, seats, quotas — feeds the `blf` class) and **is there any LLM-powered surface**
(chatbot, search/summarize, assistant, RAG, connector, MCP — feeds the `ai-llm` class). Record it in
`notes.md`. It shapes every later phase.

### Phase 3 — Access acquisition (the only human gate)
In strict order: use provided creds → **auto-signup via temp-mail** (rotate a provider fallback chain,
confirm the email, log in) → only if both fail, ask the human. Set up self-refresh.
→ [access-tempmail.md](references/access-tempmail.md). This is the sole mandatory pause. (Multi-account
business-logic tests reuse this same pipeline — see [blf-account-setup.md](references/blf-account-setup.md).)

### Phase 4 — Authenticated app mapping (MAP FIRST, then attack)
Log in and walk the **entire** application before exploitation: every feature, route, role, workflow,
state, API call. Reverse the API from docs/OpenAPI/introspection into `api/` (Rule 6). While mapping,
tag each surface with the domains it exposes: **id-bearing** (→idor), **money/vote/seat/workflow** (→blf),
**LLM-powered** (→ai-llm), etc. Enroll newly discovered authed endpoints/subdomains as fresh ledger rows.
Set `authed_mapped:"done"` per asset.

### Phase 5 — Hunt (manual + automated) — three domains per asset
For **each** asset, drive the mapped surface through **every applicable class**, starting from the
taxonomy hub [backend-classes.md](references/backend-classes.md), and record each run in the row's
`hunted[]`. The per-class checklist (apply the ones the surface exposes — do not pre-decide a class is
absent without checking):

**Web / backend classes**
- `idor` — every id-bearing endpoint → [authz-idor.md](references/authz-idor.md)
- `ssrf` — every URL-fetch/webhook/import/preview/media feature → [ssrf.md](references/ssrf.md)
- `rce` — deserialization blobs, dep-confusion, injection, media/archive/upload → [rce.md](references/rce.md)
- `ssti` — every template-rendered field (email, name, profile, report) → [ssti.md](references/ssti.md)
- `xxe` — every XML/SVG/DOCX/SAML intake → [xxe.md](references/xxe.md)
- `sqli` — every query/filter/sort/id param, logged headers (2nd-order) → [sqli.md](references/sqli.md)
- `smuggling` — front-end/back-end pairs, H/2 → [request-smuggling.md](references/request-smuggling.md)
- `cache` — CDN-fronted paths + unkeyed inputs → [cache-attacks.md](references/cache-attacks.md)
- `race` — every "once-only"/limit/financial flow → [race-conditions.md](references/race-conditions.md)
- `auth` — every OAuth/OIDC/SAML/JWT/reset flow → [auth-attacks.md](references/auth-attacks.md)
- `graphql` — every GQL endpoint → [graphql.md](references/graphql.md)
- `bypass-403` — every 401/403 → [bypass-403.md](references/bypass-403.md)
- `web-misc` — CORS, open-redirect, CSRF, XSS→ATO (chain fodder) → [web-misc.md](references/web-misc.md)
- `mass-assign` — privileged fields in create/update bodies → [backend-classes.md](references/backend-classes.md)
- `mobile` — any APK/IPA → [mobile.md](references/mobile.md)

**Business / economic logic** — `blf`
- Any surface touching **money, credits, votes, reputation, seats, plans, trials, quotas, referrals,
  points, coupons, invites, or a multi-step workflow (checkout/KYC/approval/withdrawal)**. Map the
  workflow, run the **SABOTAGE matrix** (Skip · Abuse-Limits · Bypass-State · Override-Role · Tamper-Params
  · Abuse-Timing · Ghost-Features · Escalate), prove the rule broke with a **before→after** state re-fetch.
  → [blf-hub.md](references/blf-hub.md) (checklists: [by business type](references/blf-workflows-by-business-type.md),
  [more classes](references/blf-additional-bug-classes.md), [CMS/platform](references/blf-cms-and-platform-patterns.md)).

**AI / LLM** — `ai-llm`
- Any **LLM-powered** surface: chatbot, AI assistant, search/summarize, RAG, agentic pipeline,
  browser/connector agent, MCP server, local LLM. Run the 8-phase kill chain — fingerprint → direct PI →
  indirect PI (RAG/email/ticket/web poisoning, MCP tool poisoning) → agentic tool abuse → local-LLM →
  exfiltration (markdown-image, trusted-domain, char-by-char) → AI logic flaws → report. Escalate LLM
  tool-call SSRF via [ssrf.md](references/ssrf.md); treat cross-tenant context bleed as IDOR too.
  → [ai-hub.md](references/ai-hub.md) (payloads: [ai-payload-library.md](references/ai-payload-library.md);
  CVEs: [ai-cve-database.md](references/ai-cve-database.md); checklists: [ai-target-checklists.md](references/ai-target-checklists.md)).

A row reaches `status:"covered"` only when every applicable class — web, `blf`, **and** `ai-llm` — has run
against it. No asset skipped for another (Rule 2). Ground hypotheses in the paid-report patterns cited in
each deep file. **After every finding, push it to its ceiling** via [chaining.md](references/chaining.md)
(IDOR→ATO, SSRF→cloud→RCE, open-redirect→OAuth, BLF→financial-scale, prompt-injection→SSRF/RCE/exfil)
before moving on — a chained finding is worth an order of magnitude more.

### Phase 6 — Validate & report
Run every candidate through the 7-Question Gate + 4 pre-submission gates ([validation.md](references/validation.md)).
Kill theoretical/N-A findings; only proven, reproduced findings survive (a 200 response or a client-side
flip is not proof — show the confirmed after-state / real data out). Then **write each survivor up**
([reporting.md](references/reporting.md)) — impact-first title, copy-paste repro, evidence of real impact,
CVSS, one bug per report — saved with its evidence in `findings/<asset>/`.

## Completion criteria (do not declare done until ALL are true)
- `jq -s '[.[]|select(.in_scope and .status!="covered")]|length' coverage.jsonl` prints `0`; no field is `untested`.
- All JS (live ∪ wayback ∪ gau ∪ katana) was read (files mined == `wc -l js/js-urls.txt`).
- Every applicable class ran on every asset: id-endpoints→IDOR; URL-fetch features→SSRF; XML/upload intake→XXE;
  template-rendered fields→SSTI; query/filter params→SQLi; deser/dep-confusion/media/upload→RCE; every 401/403→bypass;
  every GraphQL→audit; front/back-end pairs→smuggling; CDN paths→cache; once-only/money flows→race.
- **Every money/vote/seat/quota/workflow surface ran the `blf` SABOTAGE matrix** with a proven before→after state change.
- **Every LLM-powered surface ran the `ai-llm` kill chain** (direct + indirect injection, tool abuse, exfil, AI logic).
- Any APK/IPA went through the mobile workflow.
- Every auth flow ran the ATO checks.
- Every surviving finding passed the full validation gate.

- `(reference 12-webapp-supply-chain.md of js-recon-agent, not shipped with EVA)` — Supply chain: dep confusion, GitHub Actions injection, artifact stores, IaC, docker layers
- `(reference 13-auth-failures-and-flows.md of js-recon-agent, not shipped with EVA)` — Auth failures (full playbook §§1-23): JWT (alg:none,RS256→HS256,jku/x5u,KID SQLi), OAuth (open client reg RFC 7591, refresh token rotation bypass, device flow, redirect_uri IDN homograph), SAML (XSW,entityId normalization mismatch $10k), MFA (enrollment race, remember-device, backup code, legacy endpoint), SCIM provisioning, WebAuthn/Passkey, passwordless prefetch consumption, email-change ATO, client-side token consumption, custom SSO shape-check, verification-token reuse
- `(reference 14-sqli-nosql-injections.md of js-recon-agent, not shipped with EVA)` — SQLi (error/UNION/boolean/OOB/stacked/WAF bypass) + NoSQL (MongoDB/Redis/Supabase/Firebase)
- `(reference 15-other-injections-and-unauth.md of js-recon-agent, not shipped with EVA)` — LDAP/XPath/SSTI/XXE/command injection + Supabase/Firebase/AI-ML unauth
- `(reference 16-app-crawl-and-map.md of js-recon-agent, not shipped with EVA)` — Full app crawl & surface mapping methodology
- `(reference 17-authenticated-testing-checklist.md of js-recon-agent, not shipped with EVA)` — **Commonly missed authenticated checks: nested IDOR, async job result IDOR, soft-deleted resources, bulk IDOR, mass assignment, second-order injection, account pre-hijacking, WebSocket message auth, API key scope escalation, subscription bypass, session invalidation, cookie-strip bypass, multi-tenant trust, invitation abuse, GraphQL mutation IDOR. Load during authenticated phase.**