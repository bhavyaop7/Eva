> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# TRIAGE & VALIDATION

One wrong answer = STOP **this finding**. Kill **the finding**. Move on **to the next test class**.

> **Scope of "STOP" in this skill:** This skill's gates kill INDIVIDUAL FINDINGS that fail validation. They do NOT authorize stopping the engagement. Killing a finding via the 7-Question Gate just means *that finding* doesn't get submitted — every other test class in the engagement is still pending. See `redteam-mindset` "DO NOT STOP primary directive" for the coverage-axis rule.

> "N/A hurts your validity ratio. Informative is neutral. Only submit what passes all 7 questions."

## 2026 learning — CLI/CI findings use a command-level Q1, but the same proof bar

For an in-scope CLI or CI action, Q1's "exact request" is the exact local command plus fixture, not an HTTP request. Confirm the official release binary, run the smallest scratch-repository PoC, and show the concrete outside-boundary effect in captured output. A fake consumer is valid when the root cause is extraction/link creation and the consumer only demonstrates normal filesystem resolution. State separately what was not tested: real vendor sandbox behavior, real secrets, RCE, and production CI execution.

---

## THE 7-QUESTION GATE

Ask IN ORDER. One wrong answer = STOP immediately.

---

### Q1: Can an attacker use this RIGHT NOW, step by step?

Complete this template:
```
1. Setup:   I need [own account / another user's ID / no account]
2. Request: [exact HTTP method, URL, headers, body — copy-paste ready]
3. Result:  I can [read / modify / delete] [exact data shown in response]
4. Impact:  The real-world consequence is [account takeover / PII read / money stolen]
5. Cost:    Time: [X minutes], Capital: [$0 / $X subscription required]
```

**If you CANNOT write step 2 as a real HTTP request → KILL IT.**

---

### Q2: Is the impact on the program's accepted impact list?

Go to the program page. Find "Vulnerability Types" or "Out of Scope."

Common tiers:
- **Critical**: Any-user ATO without interaction, RCE, SQLi with data exfil, admin auth bypass
- **High**: Mass PII exfil, privilege escalation, internal SSRF with data, stored XSS all users
- **Medium**: IDOR on specific user non-critical data, XSS on sensitive page requiring click
- **Low**: Non-sensitive info disclosure, clickjacking with PoC

**If your bug maps to a listed exclusion → KILL IT.**

---

### Q3: Is the root cause in an in-scope asset?

Confirm:
- Vulnerable domain is on the in-scope list (not `*.internal.target.com`)
- It's a production asset (not staging/dev unless explicitly in scope)
- It's not a third-party service the company just uses (not Stripe, Salesforce, Google Auth)

**If out-of-scope → KILL IT.**

---

### Q4: Does it require privileged access that an attacker can't realistically get?

- "Admin can do X" = centralization risk = **KILL IT** (on 99% of programs)
- "Non-admin can do X that only admin should do" = valid
- "Requires physical access / MFA device" = usually invalid
- "Requires compromised victim account to work" = questionable, low severity at best

---

### Q5: Is this already known or accepted behavior?

Search:
1. Program's HackerOne/Bugcrowd disclosed reports: Ctrl+F endpoint name + bug class
2. GitHub issues on target repo: `is:issue label:security ENDPOINT_NAME`
3. Changelog/CHANGELOG.md — does it mention this behavior?
4. API docs / design docs — is it documented as intended?

**If acknowledged/design decision → KILL IT.**

---

### Q6: Can you prove impact beyond "technically possible"?

- XSS → show actual cookie theft or session hijack, not just `alert(1)` or `alert(document.domain)`
- SSRF → hit an internal endpoint that returns data, not just DNS ping
- SQLi → show actual data exfil from a real table, not just error message
- IDOR → show actual other-user's data in response, not just a 200 status code

**If you can only show "technically possible" → DOWNGRADE severity, not kill.**

---

### Q7: Is this a known-invalid bug class?

Check the NEVER SUBMIT list below. If it's on this list without a chain → **KILL IT.**

---

## THE LAYER-ORDERING TRAP — read before claiming any auth bypass

**A validation error does NOT prove you passed authentication.**

This is the highest-confidence false positive in the auth-bypass class, because the
evidence looks concrete. The reasoning that fails:

> "I sent an unauthenticated request and got back `400 — field X is required`.
> A validation error means the request cleared auth and reached business logic.
> Therefore auth is missing."

That inference is only valid if auth runs *before* input handling. Many stacks put a
**global input sanitiser, body parser, or schema filter in front of the auth
middleware.** A malformed body is then rejected before auth is ever consulted, and
the response is indistinguishable from "auth passed, validation failed."

**The test: re-send with a minimal WELL-FORMED body.**

```bash
# malformed body — trips the sanitiser, which runs FIRST
curl -s -X POST https://target/api/v1/resource -d '{'
# 400 {"code":"ERR-INPUT-0001","message":"Invalid text. Only permitted
#      characters are allowed"}                      <- looks like auth bypass

# same endpoint, well-formed empty object — now auth is reached
curl -s -X POST https://target/api/v1/resource -H 'Content-Type: application/json' -d '{}'
# 401 {"code":"ERR-AUTH-0001","message":"Not authenticated. Please log in."}
```

**Only the second response tells you where the auth layer sits.**

**Lesson from an authorized engagement.** On a production API, a malformed body
returned a validation-shaped `400` on the large majority of endpoints tested. Read
as an auth bypass, that is a Critical filed against production infrastructure
covering financial and administrative operations. It was a sanitiser reacting to
the `{` character before auth ran — every one of those endpoints returned `401` to
a well-formed `{}`. The false Critical was avoided only because someone re-tested.

**Rules:**
- Layer ordering is not observable from a single response. Never infer it.
- Probe auth with the *simplest valid* body the parser will accept, not a malformed one.
- If the error text is about **input shape or character class**, you are talking to a
  parser or sanitiser, not to business logic.
- If the error text names a **domain field** (`accountId is required`) AND a
  well-formed body still returns it, that is a real signal — proceed to Q6.
- Applies equally to WAF and CDN layers: an edge block is not an origin response.

---

## 4 PRE-SUBMISSION GATES

Run in sequence. ALL 4 must PASS.

### Gate 0: Reality Check (30 seconds)
```
[ ] Bug is REAL — confirmed with actual HTTP requests, not code reading alone
[ ] Bug is IN SCOPE — checked program scope page explicitly
[ ] Reproducible from scratch — can reproduce starting from fresh session
[ ] Evidence ready — screenshot, response body, or video
```

### Gate 1: Impact Validation (2 minutes)
```
[ ] Can answer: "What can attacker DO that they couldn't before?"
[ ] Answer is more than "see non-sensitive data" (unless program pays for info disclosure)
[ ] Real victim: another user's data, company's data, financial loss
[ ] Not relying on victim doing something unlikely
```

### Gate 2: Deduplication Check (5 minutes)
```
[ ] Searched HackerOne Hacktivity for this program + similar bug title/endpoint
[ ] Searched GitHub issues for target repo
[ ] Read most recent 5 disclosed reports for this program
[ ] Not a "known issue" in their changelog or public docs
[ ] Google: "TARGET_NAME ENDPOINT_NAME bug bounty"
```

### Gate 3: Report Quality (10 minutes)
```
[ ] Title: [Bug Class] in [Endpoint] allows [actor] to [impact]
[ ] Steps to Reproduce: copy-pasteable HTTP request
[ ] Evidence: screenshot/video of actual impact (not just 200 status)
[ ] Severity: matches CVSS 3.1 score AND program's severity definitions
[ ] Remediation: 1-2 sentences of concrete fix
[ ] NEVER used "could potentially" or "may allow"
```

---

## NEVER SUBMIT LIST

Submitting these destroys your validity ratio.

```
Missing CSP / HSTS / security headers
Missing SPF / DKIM / DMARC
GraphQL introspection alone (no auth bypass, no IDOR demonstrated)
Banner / version disclosure without working CVE exploit
Clickjacking on non-sensitive pages (no sensitive action PoC)
Tabnabbing
CSV injection (no actual code execution shown)
CORS wildcard (*) without credential exfil proof of concept
Logout CSRF
Self-XSS (only exploits own account)
Open redirect alone (no ATO or OAuth theft chain)
OAuth client_secret in mobile app (known, expected)
SSRF DNS callback only (no internal service access or data)
Host header injection alone (no password reset poisoning PoC)
Rate limit on non-critical forms (search, contact, login with Cloudflare)
Session not invalidated on logout
Concurrent sessions
Internal IP in error message
Mixed content
SSL weak ciphers
Missing HttpOnly / Secure cookie flags alone
Broken external links
Autocomplete on password fields
Pre-account takeover (usually — very specific conditions required)
```

---

## CONDITIONALLY VALID — CHAIN REQUIRED

Build the chain first, prove it works end to end, THEN report.

| Standalone Finding | Chain Required | Valid Result |
|---|---|---|
| Open redirect | + OAuth redirect_uri → auth code theft | ATO (Critical) |
| Clickjacking | + sensitive action + working PoC | Medium |
| CORS wildcard | + credentialed request exfils user PII | High |
| CSRF | + sensitive action (transfer funds, change email, delete account) | High |
| Rate limit bypass | + OTP/reset token brute force succeeds | Medium/High |
| SSRF DNS-only | + internal service access + data returned | Medium |
| Host header injection | + password reset email uses injected host | High |
| Prompt injection | + reads other user's data (IDOR) | High |
| S3 bucket listing | + JS bundles contain API keys or OAuth secrets | Medium/High |
| Self-XSS | + CSRF to trigger it on victim without their knowledge | Medium |
| Subdomain takeover | + OAuth redirect_uri registered at that subdomain | Critical |
| GraphQL introspection | + auth bypass mutation or IDOR on node() | High |

---

## CVSS 3.1 QUICK REFERENCE

### Common Score Examples

| Finding | Score | Severity | Vector |
|---|---|---|---|
| IDOR read PII, any user, auth required | 6.5 | Medium | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| IDOR write/delete, any user | 7.5 | High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Auth bypass → admin panel | 9.8 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| Stored XSS → cookie theft, stored | 8.5 | High | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N |
| SQLi → full DB dump | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N |
| SSRF → cloud metadata | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N |
| Race → double spend | 7.5 | High | AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N |
| GraphQL auth bypass | 8.1 | High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| JWT none algorithm | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |

> **UI for stored XSS is a judgment call.** Stored XSS that fires on page view is a long-standing CVSS gray area — NVD/FIRST frequently score it UI:R (which drops the stored-XSS row above to ~7.6). The UI:N above models "no extra action beyond normal page use"; if your triager expects UI:R, defend the choice or re-score before copying the number into a report.

### Metric Quick Guide

| What you have | Metric | Value |
|---|---|---|
| Exploitable over internet | AV | Network (N) |
| No special timing or race | AC | Low (L) |
| Free account needed | PR | Low (L) |
| No login needed | PR | None (N) |
| Admin needed | PR | High (H) |
| No victim action | UI | None (N) |
| Victim must click | UI | Required (R) |
| Reads all data | C | High (H) |
| Reads some data | C | Low (L) |
| Modifies all data | I | High (H) |
| Crashes service | A | High (H) |
| Affects only app | S | Unchanged (U) |
| Affects browser/OS/cloud | S | Changed (C) |

---

## KILL FAST RULES

The goal is to QUICKLY disqualify bad leads so you hunt real bugs:

1. **5-minute rule**: If you can't fill in Q1's template in 5 minutes → move on
2. **Precondition count**: More than 2 preconditions simultaneously required → kill it
3. **Impact test**: "What does attacker walk away with?" — if nothing tangible → kill it
4. **Admin bypass**: "Admin can do X" is NEVER a bug → kill it immediately
5. **Design doc test**: If it's documented behavior → kill it immediately
6. **Rabbit hole signal**: 30+ min on Q6 with no reproducible PoC → kill it

---

## PRE-SEVERITY GATE

Before labelling any finding **Critical** or **High** anywhere in your notes or report — write out the answer to each of these as a one-liner. If you can't answer concretely, **the severity is wrong**.

1. **Have I validated the FULL chain to attacker-attainable impact, or only one primitive in the middle?**
   — "Primitive confirmed at layer N" ≠ exploitable. Multi-stage chains require ALL stages validated before the severity matches the chain's top end.
2. **What does the attacker walk away with, in one concrete sentence?**
   — "RCE on the SP front-end web server" is concrete. "Could lead to RCE" is not — that's High at best, often Medium.
3. **Have I personally reproduced the full chain end-to-end at least twice?**
   — Twice = once during discovery, once for the report screenshot/PoC. Not "I'm sure it would work."
4. **Is there an inheritance gate, signature check, audience check, or other validation step still gating the chain?**
   — If yes, the chain is not Critical. Document it as "primitive present" at lower severity until the gate is bypassed.
5. **Has the program rejected this severity class before?**
   — Many programs cap "info disclosure with no concrete impact" at Low/Info regardless of the data type. Read the program scope.

**Lesson from an authorized engagement:** JWT `alg:none` was initially labelled **Critical** based on the signature-bypass primitive being confirmed at the audience-validation layer. Subsequent testing showed the issuer-trust check still rejected unsigned tokens — the full ATO chain did not complete. Finding had to be retracted. If the Pre-Severity Gate had been run on the original draft, Q1 would have killed the Critical label before submission.

---

## ANTI-PATTERNS THAT LOSE MONEY

```
Writing a report before confirming the bug exists (most common)
Submitting theoretical impact without proof
"The API returns more fields than necessary" (sensitivity matters — is it actually sensitive?)
Chaining A+B into one report when they're separate bugs (two separate payouts)
Reporting B saying "similar to A in my other report" — fresh Gate 0 for every bug
Overclaiming severity — triagers trust you less next time
Under-describing impact — triager doesn't understand why it matters
```

---

## RETRACTION DISCIPLINE

When a previously-claimed finding fails reproduction — **never silently drop it.** Document the retraction in the report's appendix. This proves to the triager that you validate your own work, and it saves them from chasing a phantom you've already disproved.

**Retraction entry template:**

```markdown
### Retracted: <finding name>

- **Original signal:** <one-line description of what looked like a bug>
- **Disproving evidence:** <concrete reproduction-step + observation that disproves it>
- **Why it looked like a bug:** <root cause of the false positive — e.g., natural marker collision, network jitter, status-code-only confidence>
- **Retraction date:** <YYYY-MM-DD>
```

**Concrete retractions from an authorized engagement — pattern reference:**

- **X-Forwarded-Proto reflection** — looked like header reflection across 4 pages; was the literal word `javascript` in SP help-link hrefs. Cause: non-unique marker.
- **Host header `:80@evil` bypass** — 200 OK on a path that normally 403s; body byte-identical to baseline (8341 bytes). Cause: status-code-only confidence; ELB Host normalisation dropped the `@evil` portion.
- **`download.aspx` file-existence oracle** — looked like a file-existence differentiator across path types; was SP's file-extension blocklist (`.ashx`/`.asmx`/`.svc`/`.config` always blocked regardless of existence). Cause: confusing server-side policy with file state.
- **`Administrator` timing leak** — single-shot 1527 ms vs ~700 ms control on Authentication.asmx Login; n=80 interleaved reproduction collapsed every group to 685-716 ms. Cause: single-sample statistical claim.

**Why this matters:** retracted findings put in an appendix demonstrate methodological honesty. Silently dropping them looks like you cherry-picked. A clean 11-finding report with a retraction appendix is more trustworthy than a 13-finding report where 2 fall apart at triage.

---

## Related Skills & Chains

- **`report-writing`** — When all 7 questions pass and the Pre-Severity Gate is clean. Workflow primitive: this skill is the gate that runs BEFORE `report-writing`; only findings that clear all 7Q + 4 pre-submission gates get the report-template handoff.
- **`bugcrowd-reporting`** — When a Bugcrowd VRT mapping is needed for an accepted finding. Workflow primitive: after this skill validates the finding, `bugcrowd-reporting` decides the VRT category and severity-request paragraph.
- **`evidence-hygiene`** — When the validated finding needs PoC evidence captured. Workflow primitive: this skill says "Q6 requires proof of impact"; `evidence-hygiene` provides the capture-and-redact protocol for that proof.
- **`security-arsenal`** — When checking the always-rejected / conditionally-valid tables. Workflow primitive: this skill's "Never Submit List" and `security-arsenal`'s "Always Rejected" table are aligned; either entry-point lookup decides whether a primitive is reportable alone or only with a chain.
- **`bb-methodology`** — When Phase 5 (Validate & Report) starts. Workflow primitive: Phase 5's pre-report gate explicitly invokes `/validate` (this skill's 7Q gate) before any report is drafted.

---

## Operator Notes (Claude-BugHunter)

> Engagement-derived additions to the vendored foundation. Wisdom from real
> authorized engagements + Phase 2 verification across this repo's 31+
> skill-area live tests. The upstream methodology covers the WHAT; this
> layer covers the WHEN-IT-ACTUALLY-WORKS and the FAILURE-MODES.

### 7-Question Gate at scale

The 7Q gate is the single highest-ROI artifact in this skill. Phase 2D's hardened-lab campaign verified it kills four distinct false-positive shapes:

1. **URL echo dressed as reflection** — payload appears in the response body because the response IS the URL. Q1 (is this a real HTTP request that does something on the server) kills it.
2. **Word collision dressed as marker hit** — the canary string `XSS-test` matched a CSS class name, not your injection. Marker Discipline + Q1 kill it.
3. **Server policy mistaken for state oracle** — `download.aspx?file=foo.config` always returns "blocked" regardless of whether the file exists. Q6 (impact beyond technically possible) kills it: there's no oracle, just a deny-list.
4. **200 OK without leak** — status code differs from baseline 403; body is byte-identical. Body-Diff Rule + Q6 kill it.

Without the 7Q gate, expect 10-20% submission validity loss across an engagement. With it, retraction rates trend to single digits.

### Pre-Severity Gate before reporting Critical

A authorized SharePoint engagement nearly submitted a Critical when the chain didn't actually complete end-to-end — a primitive that read auth state was conflated with a primitive that mutated it. The Pre-Severity Gate (run all 7 questions specifically against the **Critical claim**, not the generic "is this a bug" claim) would have caught it.

Process: write your draft Critical title. Take each of the 7 questions and answer them with the Critical claim substituted for "the bug." If Q6 (impact beyond technically possible) returns "I have a primitive that should let me do X, but I haven't demonstrated X end-to-end on a test account," downgrade. Critical means impact-demonstrated, not impact-inferable.

### Retraction discipline

If a finding stops reproducing 24h after submission — retract preemptively. Two reasons:

1. **Triagers retract for you with downgraded scoring.** A self-retraction reads "the researcher validates their own work." A triager-retraction reads "the researcher submitted noise."
2. **Validation rate is platform-tracked.** Self-retractions don't hit the same metric as triager-closed-as-N/A. Your reputation signal stays cleaner.

The retraction template in the RETRACTION DISCIPLINE section above is the canonical format. Don't silently delete — append a retraction appendix to the engagement report instead.

### When the 7Q feels obstructive

The friction is the gate working. The half of findings that get killed by the 7Q are the half that would have come back as Informative or N/A. Take the friction. Your average payout per submission goes up when low-confidence findings stop diluting the funnel.

The exception: if the 7Q kills a finding but you still believe it, the answer is **gather more evidence**, not **bypass the gate**. The gate is a "do you have proof" check. Get proof, then re-run the gate.

### Validation discipline rules cross-link

The 7 questions are the umbrella; the discipline rules from `bb-methodology` are the implementation:

| 7Q Question | Discipline Rule (bb-methodology) |
|---|---|
| Q1 (real HTTP request that does something) | Reproducibility Gate |
| Q2 (impact beyond informational) | Pre-Severity Gate |
| Q3 (server-side state change or data leak) | Server-Policy-vs-State |
| Q4 (cross-tenant / cross-user demonstrated) | OOB Gate (for blind class), Marker Discipline (for reflective class) |
| Q5 (not already known / dup) | disclosed-reports/ index + HackerOne hacktivity check |
| Q6 (impact beyond technically possible) | OOB Gate + Body-Diff Rule + Statistical-Sample Rule |
| Q7 (in scope per program rules) | scope.md lookup (engagement scaffold) |

When a question is hard to answer "yes" to, the cross-linked rule tells you which artifact to produce to make the answer yes. Q6 is the one most engagements stumble on; that's why three discipline rules back it.


### L-THE-GRANT-ANSWER-VOCABULARY -- three different 401s mean three different things

An OAuth token endpoint's error code is the discriminator, and the codes are a **vocabulary**,
not a single "401":

```
invalid_grant       ->  the GRANT RAN; the credentials were wrong
unauthorized_client ->  the client exists but may not use THIS grant
                        ("Client not allowed for direct access grants")
invalid_client      ->  the client id or its SECRET is wrong
404 "Realm does not exist" ->  the realm does not exist
```

Reading them as one answer is how a whole class of findings gets a false positive **or** a
false negative.  Always pair the probe with a made-up client id **and** a made-up realm on
the **same** endpoint: if all three answers come back identical, the endpoint is not
discriminating and none of your probes proved anything.

### L-A-PUBLIC-CLIENT-NEEDS-NO-SECRET -- send the grant WITHOUT the secret

Keycloak's built-in `admin-cli` and `account` clients are **public**: they have no secret, so
the Resource Owner Password Credentials grant runs with **no `client_secret` parameter at
all**.  A probe that always sends `client_secret=...` cannot tell a public client from a
confidential one, and it will wrongly conclude the grant needs a credential.

So, when you probe a direct grant, send it **twice**: once with no secret, once with the
client's real secret, and once with a wrong secret.  `invalid_grant` with **no secret
present** means the client is public -- which is a materially different finding from
"the grant is open", because it removes the client credential from the attack entirely.

### L-A-CHART-DEFAULT-IS-NOT-THE-DEPLOYED-KEY -- prove it with a per-host key-vs-control

A public Helm chart that ships `edc.api.control.auth.apikey.value=password` is a **leak on
every pull** -- but it is NOT proof that the deployed service uses it.  The honest test is a
**paired control on the same host**: send the chart's value and a wrong value to the SAME
`x-api-key`-gated route and compare the answers.

* chart key == control, byte for byte (`401/112 B` both ways) -> the chart's default is
  **not** deployed, the gate holds, and you have closed a lead instead of leaving it open;
* chart key `200` while the control is `401` -> the default IS deployed, and that is a
  Critical-class finding on its own.

The same applies to a Vault token: test it against **every** in-scope Vault with a
made-up-token control, because "the token is dead" is only a fact if the endpoint answers
the same for a token that cannot exist.


### L-A-DEFAULT-HIDES-BEHIND-AN-OVERRIDE -- read the LIBRARY's default, not the value the app injects

A shipped credential is often a **default** that the application overrides at runtime:

```js
const key = window.__ODS_TELEMETRY_API_KEY__ || "pk_39ebe829...";   // the DEFAULT
```

If you only look at the running application you see the **override** and never the
default -- and the default is frequently the **more privileged** of the two.  On this
estate the override pointed at a **dev** collector and the default pointed at the
**production** one.  Both were live.

So: **read the library's own default**, not just the value the app injects, and check where
the default endpoint points.  Two credentials in one file, scoped to two different
backends, is a finding the first pass cannot see.

### L-A-400-MAY-BE-A-PAYLOAD-REFUSAL -- read the collector's error vocabulary before you judge a key

An ingest endpoint's errors are a **vocabulary**, and one code in it is not about the
credential at all:

```
401 missing_api_key   ->  no credential was sent
403 bad_api_key      ->  the credential was sent and is wrong
204 accepted         ->  the credential is RIGHT and the event was ingested
400 Invalid payload  ->  the credential is RIGHT and the EVENT SHAPE was wrong
```

Reading `400` as "the key is dead" is a false negative produced by a malformed probe.
**The payload shape matters**: many collectors validate the event's fields against an
allow-list (here the `component` name had to be a real design-system component, e.g.
`ODSText`), so the probe must copy a **real** event's shape -- which is exactly what the
running application's own traffic shows you.  Use a marked, synthetic event.


### L-A-429-IS-NOT-A-VERDICT -- a third party's rate limit is not a refusal

When you probe a third-party ingest endpoint repeatedly in one session, you will meet its
rate limiter: `HTTP 429 {"error":"too_many_requests"}`.  **That is not a credential
verdict** -- and worse, it can arrive *after* the successful probes, so it tells you nothing
about the key.

The two disciplines:

1. **Read the limiter's own headers**: `ratelimit-policy: 120;w=60`, `ratelimit-remaining`,
   `ratelimit-reset`.  A `GET` on the service's root usually still answers, so you can read
   the quota **without consuming a write**.
2. **Do not make a check depend on re-proving something another report already proved.**
   Assert the **identity** of the credential against the other report's recorded artifact
   ("this is the same literal that was accepted with 204"), and make the live probe an
   **observation**, printed with the vocabulary (`204` = accepted, `429` = the limiter).
   A harness that re-proves liveness against a rate-limited third party is a harness that
   fails for reasons that have nothing to do with the finding.

### L-PGRST-ORACLE - PostgREST's error messages are a SCHEMA ORACLE, and the spec root may be blocked while the data path is not

A Supabase/PostgREST deployment can refuse its OpenAPI document at the root and still answer
every table. The refusal and the exposure live in different places:

```
GET /rest/v1/                       -> 403 "You cannot consume this service"   (the gateway)
GET /rest/v1/<a made-up table>      -> 404 PGRST205 "Could not find the table"  (the oracle)
GET /rest/v1/<a real table>         -> 200
GET /rest/v1/<table>?select=<made-up column>  -> 400 "column ... does not exist"
GET /rest/v1/<table>?select=<real column>      -> 200
```

So **the enumeration oracle is the finding, not the spec** - and it works on a data path even
when `Accept: application/openapi+json` is refused with `406`.

**THE WRITE-GRANT PROBE MUST SURVIVE THE PLANNER.** A DELETE filtered on a column that does
not exist dies at PLAN time (`42703` / `PGRST204`) **before** PostgreSQL's privilege check,
so it proves nothing. Read the column's type out of PostgreSQL's own error
(`invalid input syntax for type uuid` / `bigint`) and filter on a value of that type which no
row can hold (the nil UUID, `-9223372036854775807`); then `204` means the grant exists and
`42501 "permission denied for table X"` means it does not.

**AN EMPTY RESULT SET IS NOT A CLOSED FINDING AND NOT AN OPEN ONE.** `content-range: */0` on
every table is consistent with both "the tables are empty" and "RLS filters the anon role",
and the two are indistinguishable without an authenticated session. **State which one you
cannot rule out, and score the report on the schema that IS exposed.**

### L-ORACLE-NEEDS-A-REAL-POSITIVE - two made-up names prove NOTHING about an account-existence oracle

An account-existence oracle is proven by a **differential between a REGISTERED identifier
and a NOT-registered one**. If you only ever send made-up names, you have measured nothing:
the endpoint may answer identically for everything and still be an oracle for real accounts.

So the positive has to be a **real registered identifier**. This hunt already had one - a
named Telekom employee's corporate mailbox that an earlier report had published in the open
(report 287) - and it was exactly the right instrument:

    /authui/userFindPwd/exists   -> {"count":0}                       for all three
    /authui/fpwd/userexists      -> {"result":"domain or user not found"}  for all three
    /authui/register/exists      -> {"isExisted":false}               for all three
    /authui/login/verify         -> {"needVerify":true}               for all three

Three identifiers, one real and two made up, **identical answers** -> **no oracle**. Without
the real one, the same three tests would have looked like "the endpoint refuses to answer",
which is a different and much weaker conclusion.

**Use an identifier that an earlier report already published in the open.** It is not new
exposure, and it turns an unprovable question into a provable one.

### L-PARSE-THE-AUTHORITY - a payload inside a Location header is NOT an off-site redirect

An open-redirect test that only checks whether the attacker's string appears in the
`Location` header will report a false positive the moment the application **normalises**
the target into a path on its own host:

    GET /api/auth/signin/<provider>?callbackUrl=//evil.example/
      -> 302 /admin/auth/login?callbackUrl=https%3A%2F%2Fapp.example%2F%2Fevil.example%2F

`evil.example` is in the header -- and the browser goes to **app.example**, on the path
`//evil.example/`. The **authority did not change**.

**So parse the URL and compare its HOST (netloc) with the application's own.** The
protocol-relative form is the one that matters: a naive prefix check
(`startsWith(appHost)`) accepts `//evil.example/`, and a naive substring check
(`"evil.example" in location`) accepts it too -- but after normalisation the host is
still the application's.

**The paired control is the same-host path**: it must be KEPT, and the external form must
be REPLACED BY THE APP'S OWN ORIGIN. If both end up on the same host, the validation is
correct.

**And a 500 is not a redirect**: `javascript:` and `data:` targets that make the
application throw are a robustness bug, not a navigation -- there is no sink.

### L-SHAPE-NOT-DIFFERENTIAL - read the PAIR, not the page

A verdict that comes from **what the response LOOKS like** is a verdict waiting to be
wrong.  Two shapes that mean opposite things:

* the **failure page** of a login form, and
* the **login page itself**, which the failure page's own JavaScript redirects to
  (`location.href='.../SiteMain.jsp?errorusr=1'`).

A headless-browser renderer shows you the **login page** for a FAILED login -- so a
classifier that reads the page concludes "the login succeeded" when it did not.

**So: the verdict is the PAIR.**  Send the candidate and its control, and compare them
**byte for byte**:

* identical -> the candidate was refused, and the class is closed;
* different -> the candidate was accepted, and the class is open.

**And the pair is only meaningful from an address that is NOT locked out.**  If the
target locks your address out after N attempts, then "the default password was refused"
and "this address is locked out" produce the SAME bytes, and the negative result is
worth nothing.  **So measure the lockout state first, and test from an address that is
below the threshold.**  A keyless, non-archiving second vantage point:
`https://api.microlink.io/?url=<url>&meta=false&data.body.selector=body`.

### L-200-LOGIN-IS-401 - an auth filter that answers 200 has hidden the whole tree

An auth filter that serves the **login page with HTTP 200** (instead of a 302 to the
login page, or a 401) makes **every protected path look public**: each one answers 200
with a body, and a "is it a differential?" check has to compare that body with the
control's -- which is exactly the "200 + the SAME body as the control" case.

So on any host with a login form, **a 200 is only a finding if the body is NOT the
login page.**  Compare the body with the control's, and check the `<title>` and the
form's `action`.

### L-CONTROL-STATUS-NOT-BODY - the discriminator is the control's STATUS, not its bytes and not its markup

A detector that asks "does this host look like an identity provider?" has three
plausible tests, and **on this estate all three were wrong before the fourth was right**:

| the test | what it does | why it fails |
|---|---|---|
| **markup** | "does the body mention *keycloak*?" | a **single-page app that merely USES Keycloak as its IdP** matches -- it serves a login page that names it |
| **body equality** | "is the control's body different from the real one's?" | the SPA's document is the **same length but not the identical bytes** (it varies slightly per path), so "different" is true for everything |
| **status, tolerating a timeout** | "is the control's status not 200?" | **a control that TIMED OUT satisfies it** -- and a timeout is not an answer |
| **status, strictly** | **"is the control's status 401/403/404?"** | **THE RIGHT ONE** |

**THE RULE:** a **real** route that is parameterised by a name (a realm, a tenant, a
project) answers **404** for a made-up name, because the name is part of the route.  A
**catch-all** answers **200** for every name.  So:

* the control answers **200** -> **catch-all, not a finding** (whatever the bodies say);
* the control answers **401/403/404** -> **a real, name-specific route**;
* the control answers **nothing** (a timeout, a dropped connection) -> **INCONCLUSIVE**,
  and an inconclusive control **never** promotes a host to a finding.

**AND THE CATCH-ALL TEST MUST BE ASKED **PER PARAMETER**, NOT PER HOST.**  A host can
serve a single-page catch-all at the root **and** run a real identity provider behind a
path prefix (`/auth`, `/keycloak`).  A per-host test throws the whole host away and
loses a real instance.

### L-A-MARKER-ONE-RELEASE-OUT-OF-DATE-SILENTLY-DISMISSES-A-FINDING

A **positive marker** (the string that proves a document is the thing you claim) must be
**checked against a known positive before it is used to reject a hit.**  The Keycloak
administration console's `<title>` is:

* **"Keycloak Administration UI"** on the WildFly-era distribution, and
* **"Keycloak Administration Console"** on the Quarkus distribution.

A harness that looks for the first string **scores every public console as "not public"** --
while the paired control has already proved the route was name-specific.  **A marker that
is one release out of date does not fail loudly; it dismisses the finding.**  The same
applies to a JSON key, a response header and a cookie name.

### L-THE-GRANT-VERDICT-IS-THREE-VALUED - only one of the three answers is the finding

An OAuth token endpoint's answer to a password grant has **three** distinct meanings,
and **scoring the wrong two as failures invents a finding that does not exist**:

| the answer | the meaning | is it a finding |
|---|---|---|
| `invalid_grant` | **the grant RAN and the credential was wrong** | **yes -- and only if the controls separate** |
| `unauthorized_client` | the client exists but may not use direct access grants | **no -- the grant is DISABLED here** |
| `invalid_client` | the client id or its secret is wrong (or the client does not exist in that realm) | **no** |

**AND THE SAME RULE GOVERNS THE LOCKOUT TEST.**  "Eight wrong passwords produced one
distinct answer" is only evidence of **no lockout** if the eighth answer was
`invalid_grant`.  **Eight answers of `invalid_client` are ONE distinct answer** -- and
they would "prove" no lockout of a client **that does not exist**, which is a measurement
of nothing.  **A test must be gated on the thing it is measuring.**

### L-A-VENDORS-STOCK-API-REFERENCE-IS-NOT-A-CONTRACT-DISCLOSURE

A published API specification is a finding **when it is the TARGET'S OWN contract**, and a
**version disclosure** when it is the **vendor's stock reference document** -- and the two
look identical in a word count.  Google Looker's `swagger.json` is served by every Looker
instance on earth; the DIH platform's `/api-docs` is generated from Telekom's own services.
**Measure the difference before filing:**

| the test | a target's own contract | a vendor's stock document |
|---|---|---|
| occurrences of the organisation's own name in the document | many | ~0 (2 in 1.06 MB) |
| definition / model names | the organisation's own objects | the vendor's type names (`AccessToken`, `AgentLookml`, `BigQueryJob`) |
| operation names | the organisation's internal operations | the vendor's standard vocabulary |
| a `servers` block | often an **internal origin** | absent |
| the `info.title` | the service's real name | the vendor's product name ("Looker API 4.0 Reference") |

**A SPECIFICATION WITH NO ORGANISATION-SPECIFIC CONTENT IN IT DISCLOSES THE VENDOR, NOT THE
TARGET** -- and a vendor's reference document with a version number is on the
**"banner / version disclosure without working CVE exploit"** never-submit line.

### L-THE-OAUTH-REDIRECT-URI-VERDICT-IS-THREE-SHAPED -- and two 400s can differ

The OAuth account-takeover class (`redirect_uri` accepted for a client an attacker controls)
is decided **pre-auth**, so the verdict is read from the **answer**, never from a token:

| the answer | the meaning |
|---|---|
| a 302/200 to the provider's **own** login page | the `redirect_uri` was **ACCEPTED** -- and if it was the attacker's, the code goes to the attacker |
| a 400 page reading **"Invalid parameter: redirect_uri"** | the redirect was **evaluated and REJECTED** |
| a 400 page reading **"Client not found."** | the client is not in this realm -- the **control** |

**THE TWO 400 PAGES ARE DIFFERENT DOCUMENTS, AND THAT IS THE WHOLE PROOF.**  Hash both: if
the "Invalid parameter: redirect_uri" page and the "Client not found." page differ, then
**the `redirect_uri` WAS evaluated** -- as opposed to the request being refused *before* the
parameter was ever looked at, which is the trap that leaves the class recorded as
**"unmeasured"** instead of closed.

**THE VARIANTS THAT MATTER** are not only `https://evil.example/`: the **prefix-registration
shape** (`https://<tenant>.telekom.com.evil.example/`, `https://<tenant>.telekom.com@evil.example/`,
`https://<tenant>.telekom.com:8443/`, the uppercase host, `http://` vs `https://`,
`http://localhost`, `https://localhost.evil.example/`) is where a *prefix* rule fails and an
*exact* rule holds.

### L-THE-HARNESSES-OWN-HEADER-KEY-CAN-SILENTLY-DISABLE-THE-CHECK-THAT-CARRIES-THE-FINDING

The single most dangerous harness bug is not a wrong verdict -- it is a **check that never
runs and therefore never reports**.  A shared HTTP helper returned its response headers
**only** inside `r['headers']` (lowercased), and a verdict function read
`r.get('location')` -- a key that **never existed**.  `Location` came back `None` every
time, so the verdict function's **first branch** (the one that says "REDIRECTED TO THE
ATTACKER") **could not fire**, and a genuine `302` to an attacker's origin was recorded
as "302 to the provider's own login page".  The run looked clean, and it was **wrong**.

**THE RULES THAT MAKE THIS IMPOSSIBLE:**

1. **Read a header from ONE place only**, and **assert it is non-empty on at least one
   response** before trusting any verdict that depends on it.
2. **Print the header's value for EVERY case**, not only the interesting ones.  A run whose
   output shows `the Location: (none)` on every line **is telling you the check is dead** --
   read the output as evidence about the harness, not only about the target.
3. **A verdict function's branches must be ordered so that the most severe answer is
   checked FIRST against the raw value**, and the raw value must be **the value the server
   actually sent**.
4. **Re-run a negative result after any harness change.**  A close produced by a harness
   that has since changed is not a close until it has been re-run.

**THE SAME RULE APPLIES TO EVERY FIELD A HELPER PROMISES** (`server`, `content-type`,
`set-cookie`, `location`, `www-authenticate`): **a field that is documented but not
populated is a silent, total blind spot.**

### L-GATE-EVERY-ROW-ON-THE-CONTROL - a sweep row that is not gated is not a measurement

A sweep that fires the same request against many targets produces a table full of numbers,
**and most of them can be void without anything looking wrong.**  In one estate-wide sweep of
**212 realms**, **6 148 requests** were sent, and **154 of the 212 realm rows were VOID**:

| the control's answer | the realms | what it means |
|---|---|---|
| the expected refusal | **58** | **a real endpoint -- the rows count** |
| a redirect to the application's own session-expiry page | **128** | **the two catch-all hosts -- NOT an OAuth endpoint at all** |
| the same `400`/`500` the test gets | **26** | the request is refused before the parameter is evaluated |

**A catch-all host answers `200` for every path and `302` to its own login for every
authorization request -- and its rows look exactly like a realm's rows in the output.**
**So: every row must carry its own control, and the row is reported ONLY when the control
discriminates.**  **And the count of void rows belongs in the record** -- "248 registrations
found across **58** realms" and "across 212 realms" are different claims, and only the first
is true.

**THE SAME RULE GOVERNS A SUB-SWEEP:** 1 298 of the 1 624 valid probes answered "this client
is not in this realm".  **Those are not failures -- they are the census working.**  **Separate
the "the endpoint is not there" answer from the "the value was rejected" answer, and report
each count.**

### L-THE-CONTROL-MUST-ANSWER-THE-QUESTION-THE-ROW-IS-ABOUT

A paired control is not "the same path, made up" — it is **the answer to the question the
row is asking**.  Two ways this goes wrong, both caught by a harness in one session:

| the row is about | the WRONG control | the RIGHT control |
|---|---|---|
| "is this path a real route?" | "a made-up path answers 404" — **but the host is a catch-all that answers 200 with its index for every path** | **"the made-up path must not carry the payload"** — a **document** comparison, not a status comparison |
| "is this key live?" | "the endpoint answered 200" | **"the made-up key answers differently"** — and if it does not, **the key's liveness is NOT proven and the report must not claim it** |

**A CONTROL THAT IS WRONG ABOUT THE TARGET'S BEHAVIOUR MAKES THE WHOLE TABLE MEANINGLESS** —
and, worse, it fails **open**: the row looks fine, the table looks clean, and the finding
rests on a comparison that was never made.

### L-A-CHECKER-MUST-KNOW-WHAT-IT-IS-CHECKING

A report quotes three different kinds of thing in backticks: **a file it cites**, **a web
path on the target**, and **a bare name** (`scope.txt`, `config.json`).  **A checker that
treats all three as file citations reports false positives that look exactly like broken
references** — and the reflex is to "fix" the *report*, which is the wrong fix.

**THE RULE: THE FALSE POSITIVE BELONGS TO THE CHECKER, NOT TO THE REPORT.**
* a backticked token that **starts with `/`** is a **web path**, not a citation;
* a **bare** name is checked against the report's own evidence folder and the project root
  (a bare `scope.txt` is a real file at the project root — **two levels above the batch
  folder**, because `Reports/` is in between);
* **and when the checker is corrected, the report is ALSO corrected** — a report that quotes
  `/config.json` in prose should write it *as a path*, with its slash, so the next reader
  (and the next checker) is not misled.

**THE SAME PRINCIPLE APPLIES TO THE REPORT'S OWN PROSE: A REPORT THAT NAMES A WEB PATH
WITHOUT ITS SLASH IS WRITTEN IN A WAY THAT A PATH-EXISTENCE CHECKER WILL FLAG.**  **Fix the
writing, not the checker, in that case — and fix the checker when the token was never a
citation at all.**

### L-A-NUMBER-FROM-AN-INSTRUMENT-NEVER-PROVED-AGAINST-A-CONTROL IS NOT DATA

**THE MISTAKE.**  A sweep resolved 61 728 candidate names and printed **"1 266 live"** —
a plausible, specific, actionable number.  It was **completely false**.  The line was:

```python
for n, ips in zip(cands, ex.map(doh_a, sorted(cands))):
```

**`cands` IS A SET, AND `ex.map` ITERATES `sorted(cands)` -- SO EVERY NAME WAS PAIRED WITH
ANOTHER NAME'S ANSWER.**  The resolver was asked about 61 728 names and the printer was
handed 61 728 answers, in **two different orders**.  A second resolver then returned
**NXDOMAIN for every one of the "live" names.**

**WHY IT MATTERS MORE THAN A NORMAL BUG.**  **A mis-paired zip does not crash and does not
look like a bug -- it produces a number, and the number reads like data.**  A crash tells
you to look.  A wrong number tells you to file.  The hunt would have written "1 266 live
hosts" into a report and hunted 1 266 names that do not exist.

**THE THREE RULES THAT PREVENT IT:**
1. **ONE ORDERED LIST ON BOTH SIDES OF THE ZIP.**  `order = sorted(cands)` and then
   `zip(order, ex.map(fn, order))` -- never `zip(cands, ex.map(fn, sorted(cands)))`.
   **If a set is on one side and a sorted copy on the other, the pairing is a guess.**
2. **PROVE THE INSTRUMENT ON A CONTROL BEFORE THE RUN.**  A name that MUST resolve and a
   name that MUST NOT.  **If the control does not discriminate, the run stops -- no data
   comes out of a broken instrument.**  This is the same rule as "gate every row on its own
   control", applied to the *instrument* instead of the row.
3. **RE-VERIFY EVERY "HIT" ON ITS OWN, OUTSIDE THE MAP.**  Re-query each surviving name
   singly and **drop the ones that do not survive**.  **This catches the whole class of
   "the answer belonged to something else" errors, whatever their cause** -- a mis-paired
   zip, a cached entry under the wrong key, a reused connection.

**AND THE GENERAL FORM:** *a negative result from an instrument that was never proved is not
a negative result.*  The hunt already learned this the hard way with the shared HTTP helper
that never populated a top-level `location` — **the `redirect_uri` verdict's first branch
could not fire, and the first close was invalid.**  A silent instrument and a mis-paired zip
are the same failure: **the pipeline runs, the output looks right, and the output means
nothing.**

---

## General lesson (2026-11-28, CIAM / account-service session) — an echo is not a disclosure

**Before you write "the endpoint discloses X", prove the response VARIES with the input.**

A live "confirmed" finding in this session turned out to be an **echo**: the endpoint accepted an
unauthenticated request, returned `200`, and answered with the caller's own input plus two
*constant* fields — for **every** input, including values that cannot exist (`abc`, `-1`,
`' OR 1=1--`, a 20-digit number, UUID-shaped strings) and including a 2 400-id sweep of the id
space. Nothing varied. The endpoint was a per-input echo with a fixed payload.

**The three checks that separate "disclosure" from "echo" (run all three):**

1. **Non-existent inputs.** Send identifiers that cannot exist (garbage strings, negative ids,
   huge numbers, injection-shaped strings). If the response is byte-identical in the "found"
   fields, the server is not looking anything up — it is echoing.
2. **Identity-independence.** Send the same body with several different identity headers /
   tokens / cookies. If the answers are byte-identical, the identity is not selecting data.
   (In this case six different `x-syno-uid` values produced byte-identical responses.)
3. **Field variance across the id space.** Sweep a few thousand ids and look for ANY record
   whose fields differ from the default. Zero differing records ⇒ the constant is the whole
   payload.

**If all three say "echo":** the *authorization* defect can still be real (a route every sibling
protects with `401`, reachable with no credential at all), but the **data-disclosure claim is
not proven**. Say exactly that. Restate the title around the authorization defect, disclose the
alternative scores (including the one where confidentiality is None → the finding is
Informative on impact), and name the outstanding step: *re-test with a real principal and a
real record id*. A report whose headline is "leaks account status and timestamps" when the
status is always `not_set_up` and the timestamp always `0` will be closed on that basis, and it
takes the whole submission with it.

Corollary: **the strongest evidence of a lookup endpoint's semantics is a request that uses a
real, owned principal with a real record id.** If you do not have one, the claim is bounded.

## General lesson (2026-11-28) — map the disposable-domain blocklist before you burn hours on signup

Many account services validate the **email domain**, not the syntax, and reject a long list of
disposable-mail providers with a message that reads like a format error
(`400 {"columns":{"email":["The Email must be a valid email address."]}}`).

**Do this before automating signup:** send the *real* registration request once per candidate
domain and record accept/reject. 15 rejections + 6 acceptances took one hour of signup work that
would otherwise have been spent on providers that can never work. Two traps that look like
successes:

* The endpoint may be **CSRF-protected** (`x-xsrf-token` from a cookie). Without it the request
  is **redirected to a login SPA** — a `200` with HTML, which looks like "the endpoint accepted
  my request" and is actually "the endpoint ignored it".
* The **captcha token is usually single-use**. Replaying it returns `403 {"message":""}` — do
  not read that as "the captcha is not enforced"; it is the opposite.

### L-PROVE-A-NEW-ROW-AGAINST-A-FILED-REPORT

**When a finding is a sibling of an already-filed report — the same class, a different host
— the strongest thing you can add to it is an instrument that re-derives the FILED report's
own numbers.**

**THE MOVE:** put the **already-reported instance first in the harness** and assert that it
reproduces the filed report's figures, before the new instances are read against it.  A
reader can then see, in one command, that the harness is measuring the same thing the
earlier report measured — and that the new rows are therefore comparable to it.

**WHAT IT CAUGHT IN PRACTICE.**  The first version of the harness measured
**`/admin/master/console/`** (403) and the report was nearly written with *"the
administration console is NOT exposed"* — **while the filed sibling report measured the
`admin` REALM's console (`/admin/admin/console/`), a path that was never requested.**  One
request later it answered **200**, and the finding changed from "grant only" to the filed
report's exact two-part shape.  **ALWAYS MEASURE THE PATH THE FILED REPORT NAMES, NOT ONLY
THE OBVIOUS ONE.**

**AND THE THREE-ROW SHAPE OF A GOOD HARNESS FOR THIS CLASS:**
1. **the already-reported control instance** — it must reproduce the filed numbers;
2. **the new instances** — the same assertions;
3. **a control that discriminates the verdict** — for an OAuth grant, the made-up client id
   (`invalid_client`) against the real one (`invalid_grant` = the grant ran) and the client
   that exists but may not use it (`unauthorized_client`).

**AND THE SCORE MUST NOT BE INFLATED BEYOND WHAT WAS PROVED.**  When the new instance is
*weaker* than the filed one — here the `master` realm's console was `403` where the filed
report's host had it open — the score is the **class score the programme already uses**, and
the difference is stated in the report rather than argued away.

### L-A-VERDICT-READ-FROM-A-DEAD-CHANNEL-IS-NOT-A-NEGATIVE

**An out-of-band channel is an INSTRUMENT, and an instrument that is not proven live produces
negatives that look exactly like positives' absence.**

**THE TRAP.**  A sweep of 6 072 hosts reported *"the hosts that FETCHED the URL I named: 0 of
6072"* — and the reason was not the hosts.  The harness read an interactsh log file that was a
**stale snapshot from ten minutes earlier**, whose owning client had already exited; the live
client had meanwhile registered a **DIFFERENT** domain.  Every callback went to a domain the
harness was no longer reading.  The sweep's "0 fetched" was a **dead channel, not a negative.**

**THE MOVE — PROVE THE CHANNEL BEFORE THE SWEEP, WITH TWO CONTROLS:**
- the **positive control** — a host already *shown* to make the callback MUST call back;
- the **negative control** — a host already *shown* to refuse MUST NOT call back.

**If the positive control does not call back, the sweep does not run.**  A sweep that reports
"0 of N" over a dead channel is indistinguishable from one over a live channel, and the
second is a result while the first is a measurement failure.

**AND THE DOMAIN IS NOT AN ASSUMPTION.**  Read the OOB domain off the **running client's own
startup output**, and point the reader at **the file that client is writing** — not at a log
copied earlier "for convenience".  Two clients were running with two different domains in the
same session; the harness was reading the wrong one.

**THE SAME RULE FOR EVERY OOB VERDICT:** *the callback is the verdict, and a callback that
cannot arrive is not evidence of absence.*

### L-A-PERCENT-FORMAT-ON-A-URL-LITERAL-MAKES-A-SWEEP-ASK-NOTHING

**`'/_next/image?url=https%3A%2F%2F%s%s'` is not a format string.**  `%3A` is read by
`%`-formatting as a conversion spec and raises `ValueError: unsupported format character
'A'` — so **every request in the sweep dies before it is built.**  The `except` clause caught
it and returned `status=0`, which is **exactly what an unreachable host returns** — so 6 072
probes read as "6 072 hosts that answered nothing", in eight seconds.

**THE TWO RULES:**
1. **BUILD THE URL FIRST, THEN PERCENT-ENCODE IT** — `urllib.parse.quote(url, safe='')`
   applied to the finished URL, and the *encoded* value passed as a `%s` **argument**, never
   embedded in the format literal.
2. **A SWEEP THAT FINISHES FASTER THAN THE TIMEOUT ALLOWS HAS NOT RUN.**  6 072 probes at an
   8-second timeout cannot complete in 8 seconds.  **A duration far below `N x timeout /
   concurrency` is the tell** — and it is worth checking the harness's own request
   construction before believing a single one of its rows.

**AND THE ERROR TEXT WAS IN THE DATA THE WHOLE TIME:** the harness stored the exception
message in the row it then filtered out (`status == 0` rows were invisible in every bucket).
**Print the error distribution before printing any verdict.**

### L-A-STATUS-CHANGE-IS-NOT-A-GATE-OPENING-THE-GATE-IS-THE-BODY

**"The status changed" is not "the gate opened".**  A sweep that reports *"the request was
refused with 403, and with my header it came back 200"* has found **a page**, not a gate.

**WHAT WAS ACTUALLY HAPPENING, IN EVERY ONE OF THE 15 CASES:**
- the **200** was F5 ASM's own block page — `<title>Request Rejected</title> ... Your support
  ID is: 14683313083492666556` — i.e. the request was refused **more** firmly and the app
  behind it never saw it;
- the **200** was the app's own error page and the **403** was the WAF's — the two were
  **swapped**, not opened;
- the **403** was an empty-bodied refusal where the plain request got **200** with the real
  page (the spoofed request was *worse*);
- the **301/303/502** were a redirect to the host's own login and an upstream error.

**THE VERDICT IS THE BODY, AND THE BODY MUST CARRY WHAT YOU ASKED FOR.**  The right
instrument is not the status code at all — it is **the marker**: does the response contain the
unique value I put in the request?  Across **72 864 requests** the marker appeared **zero**
times.  A fixed allowlist, a WAF block page, a redirect and a 200-with-an-error-page all
change the status; **only a reflection changes the content.**

**SO THE TWO RULES:**
1. **CLASSIFY ON CONTENT, NEVER ON STATUS.**  Store the body's fingerprint and a marker
   search, and let the *diff* between the plain request and the modified request decide.  A
   status-only classifier will manufacture findings out of WAF pages — and it will manufacture
   them at scale, because the WAF's block page is often a **200** carrying a rejection
   message.
2. **THE PLAIN REQUEST IS ITS OWN CONTROL.**  Re-request the *same* path with *no* spoofed
   header and compare the two bodies.  If the plain request is the one that gets the real
   page, the header made things *worse*, not better.

**AND THE SCREENING HEURISTIC THAT CAUGHT IT.**  Flag a candidate when the status changes,
then **re-verify every flagged candidate by hand** before it becomes a row.  The flag is a
*screening* step, not a verdict — and here **15 of 15 flags were false positives**, which is
the point: the screen is cheap and the verdict is not.

**AND THE SAME RULE GOVERNS CORS.**  `Access-Control-Allow-Origin` being *present* is not the
bug — an allowlist is correct behaviour.  **The bug is the origin being REFLECTED.**  Send
**two invented origins** (on the reserved `.example` TLD) and only a host that echoes
*both* reflects; one that echoes a fixed vendor origin is an allowlist and must be recorded
as such.  And `ACAO: *` with `ACAC: true` is a misconfiguration browsers refuse, while a
**reflected** origin with `ACAC: true` is exploitable — different findings, scored
differently, and the report must say which one it is.

### L-MEASURE-THE-INTERMEDIARY-BEFORE-YOU-MEASURE-THE-TARGET

**Whenever your request passes through something you did not choose — a redirector, a CDN, a
WAF, a caching proxy, a shortener — that intermediary has its OWN behaviour, and its
behaviour can masquerade as the target's.**

**WHAT IT LOOKED LIKE.**  A test sent an SSRF endpoint at a public redirector, pointed the
redirector at a private address, and got a *different answer* from the target than it got
for a public target — which read as **"the target treats a redirect to a private address
differently"**, i.e. a real finding.  **But the redirector had its own SSRF filter**: it
answered **`403 Forbidden redirect URL`** for the private destination and a **302** for the
public one.  **The difference in the target's answers was the REDIRECTOR's policy, not the
target's.**  The whole escalation path was an artefact.

**THE MOVE — PROVE THE INTERMEDIARY BEHAVES THE WAY YOU ASSUME, BEFORE YOU READ ANYTHING
THROUGH IT:**
* **fetch the intermediary's response DIRECTLY**, from your own machine, for each target you
  intend to use — and look at its **status and its `Location`/`body`**;
* **pick an intermediary that verifiably issues the redirect you need** (one that returns a
  real `302` with the `Location` you want, not a policy error), **and prove it**;
* **and then use an out-of-band callback on the FINAL destination** to prove the chain was
  actually followed — because "the answers differ" is not "the chain was followed".

**THE SAME TRAP, THE SAME SHAPE, IN FIVE PLACES:** a WAF's block page (often a **200**), a
CDN's error page, a redirector's SSRF filter, a caching proxy's stale copy, and a client's
own default response.  **None of them is the target, and none of them answers your question.**
**Whenever the answer comes from something other than the target, measure that thing.**

### L-A-HARNESS-THAT-REPLACES-STDOUT-SILENTLY-BUFFERS-ITS-OWN-LOG

**`python -u` sets the buffering on the ORIGINAL `sys.stdout`.  A script that replaces it —
`sys.stdout = io.TextIOWrapper(sys.stdout.buffer, …)` — installs a wrapper with its OWN
8 KB block buffer, and `-u` no longer applies to it.**

**THE SYMPTOM IS ALARMING AND EASY TO MISREAD:** the job is running, the process exists, the
requests are going out — **and the log file is ZERO bytes** for minutes.  The natural
conclusion is *"the probe is slow"* or *"the hosts are timing out"*, and both are wrong.

**THE FIX:** `io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace',
line_buffering=True)` — or `sys.stdout.reconfigure(…, line_buffering=True)` for the
`reconfigure` form.

**AND THE RULE BEHIND IT: A LONG RUN MUST BE OBSERVABLE WHILE IT RUNS.**  A harness whose
output only appears at the end cannot be steered, cannot be diagnosed, and **cannot be
resumed** — see the next lesson.

### L-A-LONG-SWEEP-MUST-WRITE-ITS-WORK-AS-IT-GOES

**A session teardown, an OOM, or a Ctrl-C destroys every result a sweep is holding in
memory.**  Two sweeps in this session were lost that way: one after its control and before
its first result, one at 2 000 of 6 072 hosts.

**THE MOVE — APPEND EVERY ROW TO A JSONL THE MOMENT IT IS KNOWN, AND SKIP THE DONE HOSTS ON
RESTART:**
```python
CHECK = os.path.join(HERE, 'newsrc', 'sweep_rows.jsonl')
done = {}
if os.path.exists(CHECK):
    for ln in io.open(CHECK, encoding='utf-8', errors='replace'):
        if ln.strip().startswith('{'):
            try:
                d = json.loads(ln); done[d['host']] = d
            except Exception: pass
todo = [h for h in hosts if h not in done]
ck = io.open(CHECK, 'a', encoding='utf-8', newline='\n')
for r in ex.map(one, todo):
    ck.write(json.dumps(r, ensure_ascii=False) + '\n')
    ck.flush()          # **flush — the buffer is what loses the work**
```

**AND COUNT THE RESUMED ROWS ONCE.**  Reading the checkpoint twice — once for the resume
map and once for the index — **counts every resumed host twice**, and a count that is off by
the number of resumed hosts is a number nobody can audit.  **Read the checkpoint ONCE, at the
end, and derive both the count and the index from that single pass.**

### L-A-GREP-MUST-ACCOUNT-FOR-ABBREVIATED-HOST-LISTS

**"Grep the filed reports for the host string" is only decisive when the reports spell the
host in full.  A report that lists its hosts in ABBREVIATED FORM is INVISIBLE to the check,
and a host that is invisible to the check reads as "on no report."**

**WHAT IT LOOKED LIKE.**  A report listed twelve affected hosts as **bare labels** — `hub`,
`spark`, `trino`, `iceberg`, `kafka`, `minio`, `vault`, `grafana`, `flink`, `customsvc1`,
`customsvc2`, `customsvc3` — with the suffix stated once in prose: *"all on
`*.pluto-ai-nt.halo.telekom.net`"*.  **A GREP FOR `grafana.pluto-ai-nt.halo.telekom.net`
FOUND NOTHING**, and the host appeared to be brand new.

**THE MOVE — MATCH THE LABEL, NOT ONLY THE FULL NAME.**  For every candidate host, take its
**first label** and search the corpus for that label **plus** the domain suffix, and read
the report's **affected-hosts row** rather than searching its body.  **Then the count has to
come back right:** a label-aware re-census reproduced the filed report's own number exactly
(**twenty deployments, fifteen claimed**), which is what proves the re-census is measuring
the same thing.

**AND THE OPPOSITE ERROR IS JUST AS EXPENSIVE: "MENTIONED" IS NOT "CLAIMED".**  A host can
appear in a report's body **in the sentence that EXCLUDES it** — and a report's *affected
hosts* row and its *title* are what it claims.  **Search the header block, not the prose.**

### L-A-DEPLOYMENT-LABEL-IS-NOT-A-SCOPE-RULE

**A scope rule is a rule about WHO OWNS THE ASSET and WHICH DOMAIN IT IS ON.  A deployment
label — `dev`, `stg`, `test`, `uat` — is a fact about the ENVIRONMENT, and it does not take
an in-scope apex out of scope.**

**WHAT IT LOOKED LIKE.**  A filed report's own census identified five affected hosts and then
set them aside *"by the scope rules"*, because their labels were `-dev`/`-stg`.  **The scope
file contained no such rule** — it was a list of domains, and every one of the five was on
`*.telekom.net`.  **The report had answered a question nobody asked (is this production?)
with an instrument that was pointed somewhere else (is this domain in scope?).**

**THE MOVE — READ THE SCOPE FILE LINE BY LINE BEFORE YOU APPLY IT TO A HOST.**  And when a
filed report's scope reading disagrees with the scope file, **say so in the new report and
quote both** — because a reader who accepts the earlier report's premise will otherwise read
the new finding as a duplicate.

**AND THE FLAVOUR GAP IS THE FINDING.**  A remediation scoped to the hosts of the earlier
report leaves the excluded ones running.  This is the shape of **report `280`** (226's fix
missed 17 tenants), **report `309`** (the other two `gsus` flavours) and **report `311`** (the
`-dev`/`-stg` flavours of a platform whose own census had found them).

### L-MEASURE-WHAT-CONTENT-CAN-COME-BACK-BEFORE-YOU-SCORE-C:H

**"An unauthenticated SSRF that returns the response" and "an unauthenticated SSRF that
returns the response" are not the same sentence.  The CONTENT-TYPE POLICY of the fetching
component decides how much data actually crosses the boundary — and it is often much
narrower than the fetch itself.**

**WHAT IT LOOKED LIKE.**  The optimizer fetched an arbitrary URL and returned **16 870 bytes
of the target's own ICO**, byte-identically — a genuine server-side read.  **AND IT
REFUSED SVG** with a fourth, distinct message: *"image type is not allowed"*.  **SVG IS
TEXT.**  So the endpoint could reach an internal host and read its **raster image assets**,
but **could NOT exfiltrate an internal endpoint's JSON, HTML or SVG** — **and those are
where the data would be.**

**THE MOVE — BEFORE YOU SCORE `C:H`, ASK WHAT THE BYTES CAN BE:**
* **what content types come back?** (a PNG is not a credential; a JSON document is)
* **is there a TEXT format the component would pass through?** (SVG, XML, JSON, plain text —
  **test the text format explicitly**, because the fetch succeeding says nothing about it)
* **and what does the component do with a body that is not the type it expects?**

**AND THE BOUND BELONGS IN THE REPORT.**  The honest statement is *"the endpoint discloses
the **existence**, the **status** and the **raster image assets** of the hosts it can reach —
**not arbitrary internal data**"* — and the rating then rests on the **proven capability**,
with the sample that was actually read named explicitly.  **A capability rating is legitimate;
a rating that quietly implies a data breach nobody demonstrated is not.**

### L-A-WILDCARD-ACAO-IS-NOT-THE-SAME-BUG-AS-A-REFLECTED-ACAO

**`Access-Control-Allow-Origin: *` and `Access-Control-Allow-Origin: <the request's origin>`
are different findings, and only the second is exploitable with credentials.**

**THE BROWSER'S RULE.**  When the request's credentials mode is `include`, the Fetch
specification requires the `Access-Control-Allow-Origin` value to be **the request's own
origin** — **the wildcard is REFUSED**, so the response is not exposed to the attacker's page.
**So `ACAO: *` with `ACAC: true` is a misconfiguration, and a REFLECTED origin with
`ACAC: true` is the vulnerability.**

**AND THE MEASUREMENT MUST THEREFORE CLASSIFY ON THE VALUE, NOT ON THE PRESENCE OF THE
HEADER.**  A fixed allowlist is **correct behaviour** — so send **two invented origins** and
require **both** to be echoed.  A host that echoes neither is an allowlist and must be
recorded as such: in the sweep that produced this lesson, **eight hosts echoed a fixed vendor
origin, and an instrument that treated "ACAO is present" as the bug would have filed eight
false positives.**

**AND THE CREDENTIAL TYPE DECIDES THE IMPACT.**  A **bearer token in `localStorage`** is
readable only by the origin's own script, so a cross-origin page cannot use it — a host with
`ACAC: true` and a bearer-token auth is **not** exploitable.  An **IAP / SSO session cookie**
is sent automatically by the browser on a credentialed cross-origin request, so the
attacker's page needs only the **response** to be readable.  **Check which one the host uses
before claiming `C:H`.**

---

## L-ECHO-2 — An unconditional success response measures nothing (2026-11-28, CIAM / password-reset hunt)

A `200 {"success":true}` from a "send the code" endpoint is **not** evidence that a code was
queued, that the account exists, or that the destination was honoured.  **Run the same request
three ways and compare:**

| variant | what it proves |
|---|---|
| real subject + real destination | the happy path |
| **non-existent subject** | whether the success is an **echo** |
| **bogus tenant / bogus method / malformed destination** | whether the field is even read |

In the hunt that produced this lesson, `send_otp` returned `200 {"success":true}` with a
per-request 3-char `otpIdentityCode` for **a non-existent account, a bogus tenant and a bogus
method**.  Every "the code was queued for this victim" claim built on that 200 was wrong, and a
finding that had already been written into a register had to be retracted.

**Rule: if the response is identical for a subject that does not exist, the response carries no
information.**  Report the *request* as the finding (the endpoint is unauthenticated and
unthrottled) and never the *response*.

## L-OTP-ORACLE — Measure the whole OTP-verification posture, not just the 429 (2026-11-28)

For any short-code (OTP / 2FA / password-reset) verification endpoint, five measurements make
the finding:

1. **Is it session-free and pre-auth?**  Send the wrong code with no cookie at all.
2. **Does the wrong-code answer differ from the no-request answer?**  `time_out` vs
   `user_not_found` (or `invalid_code`) is a clean **oracle**: it says whether a challenge is
   outstanding for that subject.  If the two answers are identical, the endpoint still throttles
   by subject but reveals nothing.
3. **Does a wrong guess consume the challenge?**  Verify the challenge is still pending *after*
   N wrong guesses.  If it survives, the whole space is reachable in one sitting.
4. **Is there any escalation?**  Lockout, 429, captcha, or a growing delay after 50/100/1000
   wrong guesses.  Measure the per-guess latency too — a server that takes 250 ms per guess is
   a real brake and belongs in the report as the mitigation that exists.
5. **How big is the space?**  Take it from the shipped client (`maxlength`, `mask`), not from
   assumption.  A 6-digit code is 10⁶; a 10-char alphanumeric code is 10¹⁵ and is a different
   severity conversation.

**Report what you measured, and separate "no rate limit" from "no rate limit *and* the space was
exhausted".**  If the sweep did not finish, say so and name the remaining step — but the
defect itself (unauthenticated, no lockout, no captcha, oracle present, space known) is
reportable on its own, and it is a much stronger report when a single correct code is then
supplied to close the chain.

## L-RLSHORT — A rate-limit measured on a short-circuiting path measures nothing (2026-11-28)

`POST /login/.../email/send` returned `429` after six requests, and that looked like a solid
limit.  It was not: the sixth request had been answered `429` because the *earlier* requests
short-circuited on `user_not_found` for a subject that does not exist, so the limiter was
counting **rejected** requests, not **attempts against a live challenge**.  **Always measure the
limit on the path that actually reaches the check** (a real subject with a live pending
challenge) and on a **separate** path for the subject-existence oracle.  The two limits are
independent and a single number conflates them.

## L-OTP-PREFIX — A short "identity code" next to a numeric code is a display prefix (2026-11-28)

Some flows return a 3-character alphanumeric `otpIdentityCode` alongside a 6-digit numeric code
and render it to the user as `PREFIX - 123456`, while **posting only the digits** to the verify
endpoint.  Do not spend attempts treating the prefix as the secret: it is handed back to the
caller by the unauthenticated send endpoint, so it carries **no extra entropy for an attacker**
and the guessable space is the numeric part alone.  Read the component that renders the input
to confirm exactly which characters are posted.

## L-DUPE — A SUBSET OF A PRIOR REPORT'S HOST SET IS NOT A NEW FINDING (2026-11-28)

**WRITE THE TITLE LAST.**  A finding is a set of **assets**, not a set of numbers.  Before a
report gets a number, compute the set difference against the **closest prior report**:

```
|new_hosts − (prior_report_hosts ∪ …)|
```

**IF THAT IS ZERO, THE FINDING IS FILED.**  The prior host lists are usually machine-readable
(the prior report's census, its harness, its JSON result) — **read them, don't recall them.**
A draft that measured 153 hosts where the prior reports covered the same 153 hosts (100 %,
and the 17 it called "new" were the prior report's 17 **by name**) was **withdrawn**, not
filed.

**A MATCHING CLASS + REALM + ENDPOINT + MECHANISM IS A DUPLICATE EVEN WHEN THE COUNTS
DIFFER.**  The counts do not create novelty; the assets do.  **And if a prior report already
states the CHAIN you are about to write, you have written a summary, not a finding** — read
the prior report's *related* section, not only its summary.

**A SCORE THAT RISES WITH A SCALE THAT WAS ALREADY FILED IS INFLATION.**  Two reports on the
same defect class, on the same realm, at the same endpoint, with the same mechanism, score
differently only because one of them counted the population twice.

**IF THE NEW MATERIAL IS ONLY A FIX-SCOPE AID, A NEGATIVE RESULT, OR A CONFIGURATION DEFECT,
IT IS NOT A REPORT.**  Keep it — in the closed-class evidence — and say so in those words.

**THE WITHDRAWAL IS A DELIVERABLE.**  Keep the draft, its evidence and the arithmetic proof;
**make the proof exit non-zero if the overlap is ever below 100 %**, so it can never be used
to wave a finding through.

## L-NEGMATCH — A MATCHER THAT RECOGNISES NOTHING IS NOT A NEGATIVE (2026-11-28)

An automatic verdict function that looks for markers in a response body and **matched none of
its own markers** — because the platform rendered the message **inside its own themed error
page** rather than in the strings the matcher expected.  **A page carrying a 400 and a
19 999-byte HTML body is not a negative; it is an UNREAD verdict.**

**Read the page's visible text.**  Strip the markup, collapse the whitespace, and look at the
sentence a human would see: *"Registration not allowed"* is a **definitive close**, and it is
invisible to a matcher looking for `not_enabled` or `registration_disabled`.

**THE GENERAL RULE: AN ERROR PAGE IS A VERDICT IN PROSE.  THE STATUS IS NOT THE VERDICT.**
The same applies to a control flow, a WAF page, and a framework's own error document: **read
it, do not pattern-match it.**

## L-GENERICERR — A GENERIC ERROR MESSAGE CANNOT TELL A SOUND GATE FROM A BROKEN ONE (2026-11-28)

Four forged bearer tokens — one that is not a token, an `alg=none` JWT, an `HS256` JWT signed
with a wrong secret, and a **well-formed `RS256` JWT signed with a wrong key** — **all
answered the same generic `403 {"errors":["Failed to decode token"]}`.**

**That generic message alone cannot distinguish a correctly verifying gate from one that
never checks the signature.**  **THE DISCRIMINATOR IS THE FORGERY THAT IS STRUCTURALLY
PERFECT**: a well-formed `RS256` token with a wrong key reaches the signature path, so the
**same** error proves the signature **is** checked.

**So the token matrix must include a well-formed token signed with the WRONG KEY — not just
malformed and algorithm-confused ones.**  Without it, a broken gate and a sound gate look
identical, and the honest report would have to say "cannot tell", which is itself a finding
about the measurement, not about the target.

## L-REGISTER — THE REGISTRATION ENDPOINT IS THE STEP THAT DECIDES A PASSWORD-GRANT CHAIN

An unthrottled password-grant surface on a realm with a **published** user directory is only
a *blind* attack until something tells the attacker **which usernames exist**.  **The only
source of that is self-registration**, so **probe the registration endpoint before writing
the chain** — and probe it on **both** the realm itself and **any in-scope proxy** for it.

Three-valued answer: **the registration form** (usable) · **"Registration not allowed"**
(closed) · **an `Invalid parameter` page** (the parameter was wrong — **not a verdict on the
policy**, so re-probe with a client id that exists in that realm before concluding anything).

Related: [[L-DUPE]] · [[L-NEGMATCH]]

---

## L-COOLDOWN — A rate limit that leaves the attacker's state alive is not a mitigation (2026-11-29)

A "we do rate-limit" control has to be judged on **what it costs the attacker**, not on whether
an error code eventually appears.  Measure three things about any lockout, challenge or
cooldown:

1. **How many attempts does it absorb?** (here: ~97 000 at 169-215 req/s before the first
   penalty — that is not a rate limit, it is a delayed ban.)
2. **How long does it last, and does the attacker keep their state?** The lock here cleared by
   itself after **11-12 minutes**, and — the part that matters — the *pending challenge the
   attacker had created was still verifiable afterwards*, so the pause cost them nothing but
   time. A mitigation that expires but does not invalidate the attacker's progress is a
   **cooldown, not a control**: the attacker just resumes.
3. **Can the victim undo it?** Here the lock was armed against the account by an
   *unauthenticated* party, and the account holder's own authenticated requests were refused
   with the same error — so the control was a **denial-of-service primitive aimed at a chosen
   victim**.

**A control that is armed by an anonymous caller, targets one account, cannot be cleared by the
account owner, and does not destroy the attacker's progress is itself the finding** — and it
usually has a higher impact than the "missing rate limit" it replaced.

**Corollary on sweeping:** to test whether a code space is reachable, don't stop at the first
penalty. Measure the penalty's lifetime, wait it out, and confirm the challenge survived
(`time_out` again, not `user_not_found`). If it did, the space is sweepable across the
cooldowns and the attack is practical — say so with the arithmetic (guesses per window ×
windows), and state the coverage you actually achieved.

## L-VALIDBASELINE — A rejected request proves nothing about injection (2026-11-29)

When testing SQLi (or any injection) on a field with **server-side validation**, sending an
incomplete body produces a *validation* error, and a validation error looks exactly like a
rejection of the payload. Both readings are wrong.

1. Send a **complete, valid body first** and confirm it is accepted (200).
2. Change **one field** to the injection payload, keeping everything else valid.
3. Compare against the baseline response **and** the baseline timing.

In the case that produced this lesson, the first pass sent a body missing `language`,
`company`, `company_size` and `country`, so every payload "failed" with
`{"columns":{"language":["The Preferred Language field is required."]}}` — a validation error,
not a security control. With the valid baseline the same payloads were accepted with 200 and
showed **no time delay and no error delta**, which is what actually refutes the SQLi.

**The same rule applies to XSS:** "the value is stored raw" is not a finding. It is a finding
only when it is rendered **unescaped** into an executable context. Check the raw bytes of the
page (`&lt;img` vs `<img`) and prove execution in the target origin with a browser flag
(`window.__xss`), not with a 200.

## L-NEGCTL — A USERNAME ORACLE NEEDS A NEGATIVE CONTROL (2026-11-28)

**A FINDING THAT CLAIMS "THIS IDENTIFIER EXISTS" MUST BE TESTED AGAINST AN IDENTIFIER THAT
CANNOT EXIST.**  Two unsubmitted drafts claimed a username-enumeration oracle on an OTP
gateway on the strength of a **content-length gap** and a **timing gap** — and both were
**refuted** the moment an alias that cannot exist was tried:

* the marker element the draft called "only emitted in the valid-user response" **was emitted
  for every alias**, valid or not;
* the **second-stage form was served for an alias that cannot exist** — the server did not
  check the identifier before serving it;
* the timing did not separate them (**1.09×**, the same band);
* **and the second-stage answer was identical for all four aliases.**

**THE REAL DISCRIMINATOR WAS SOMETHING ELSE ENTIRELY — THE CSRF TOKEN.**  A fresh token
advanced the flow; a made-up or absent one did not.  **THE DRAFT'S "INVALID USER" CONTROL WAS
AN INVALID-CSRF REQUEST**, and the ~320 ms "invalid user" figure was the invalid-CSRF
figure.

**THE RULE: EVERY ORACLE CLAIM NEEDS (a) A POSITIVE CONTROL — an identifier KNOWN to exist —
and (b) A NEGATIVE CONTROL — one that CANNOT exist — MEASURED THROUGH THE EXACT SAME REQUEST
SHAPE.  AND THE CONTROLS MUST BE COMPARED WITHIN THE SAME DEPLOYMENT: the three deployments
answered the same page at 549 / 553 / 555 bytes, so **the length tracked the DEPLOYMENT, not
the USERNAME** — and comparing across deployments manufactures a false "three shapes".**

**A CLAIM THAT A REPORT'S NUMBERS WERE RIGHT BUT ITS INFERENCE WAS WRONG IS THE MOST
VALUABLE THING A HUNTER CAN PRODUCE** — **and the fix is to correct the draft, not to defend
it.**

## L-GENERICERR2 — A GENERIC JSON ERROR IS NOT A PRODUCT SIGNATURE (2026-11-28)

**A SWEEP THAT CLASSIFIES BY "THE BODY IS JSON WITH AN `error` FIELD" WILL COUNT A SPRING BOOT
APPLICATION AS A KEYCLOAK** — because Spring answers `{"error":"Unable to find matching target
resource method"}` for **every unknown path**.  **305 of 332 raw hits were Spring.**

**THE STRICT SIGNATURE IS THE PRODUCT'S OWN**: a Keycloak answers `"HTTP 405 Method Not
Allowed"` (the token endpoint's answer to a GET), a RESTEasy error (`RESTEASY00x`), or a realm
document with `"issuer"` and `"token_endpoint"`.  **THE VERDICT IS THE BODY — BUT THE BODY MUST
BE THE RIGHT BODY.**

Related: [[L-GENERICERR]] · [[L-NEGCTL]] · [[L-DUPE]]

## L-SHORT-CIRCUIT — A GENERIC "WRONG CODE" ANSWER MEANS YOU NEVER REACHED THE COMPARISON (2026-11-29)

**THE RULE: BEFORE YOU MEASURE A BRUTE-FORCE OR RATE-LIMIT SURFACE, PROVE THE ENDPOINT ACTUALLY
REACHES ITS COMPARISON LOGIC.  ONE REQUEST MUST PRODUCE A DISTINCTIVE, ATTEMPT-SPECIFIC ANSWER
AND YOU MUST SEE IT.**

A Synology Account OTP verifier answered `400 {"error_code":"time_out"}` to **1.14 million**
consecutive wrong codes.  That looked like "no rate limiting anywhere".  It was an artefact: the
same endpoint answered `200 {"pass":false}` for a wrong code **when a server-side pending
request existed**, and `time_out` when it did not.  **The entire sweep had run against a
short-circuiting path that never compared a single code.**  The "1.14 M attempts, no penalty"
number was worthless and the report built on it had to be retracted.

**HOW TO PROVE YOU ARE ON THE COMPARISON PATH — a two-probe matrix, both with the SAME wrong
code:**

| state | answer | meaning |
|---|---|---|
| verify **without** first creating the pending request | `400 {"error_code":"time_out"}` | short circuit — no comparison happened |
| verify **after** the `send` call | `200 {"pass":false}` | **the comparison happened**, the code was wrong |

If those two answers are **identical**, you are measuring a no-op and every number you collect
is meaningless.

**THE GENERIC-ERROR TRAP IN GENERAL:** an endpoint that answers the *same* body for a wrong
code, a malformed code, an empty code, a 5-digit code, a 7-digit code and an absent code is
answering about **your request's well-formedness**, not about the secret.  A server that really
checks the secret usually has at least three distinct answers: "no such attempt", "wrong
secret", "attempt expired".

**THE ERROR VOCABULARY IS THE PROOF — read it out of the shipped client, not out of your
own probes.**  The Synology sign-in SPA ships its whole error set:

```js
const zd="time_out", Sd="invalid_login_challenge", Md="hack_syno_detected",
      qd="user_autoblocked", $d="invalid_device";
async function Ad(e){
  if (e instanceof Response && 400 === e.status) {
    try { const t = await e.clone().json();
      if ([zd,Sd,Md,qd,$d].includes(t.error_code)) return false;   // system-level -> rethrow
    } catch {}
    return true;                                                  // user-level -> show a message
  }
  return false;
}
```

**The UI treats `time_out` as a SYSTEM error and everything else as a USER error.**  A user
error is the "wrong code" answer — here the `200 {"pass":false}` body — while `time_out` means
"there is no attempt to check".  **One function in the shipped bundle told me which of my
answers were verdicts and which were short circuits; eleven days of sweeping could not.**

Related: [[L-OTP-ORACLE]] · [[L-RLSHORT]] · [[L-PENDINGTTL]] · [[L-ERRORVOCAB]]

## L-PENDINGTTL — MEASURE THE TTL OF THE PENDING REQUEST BEFORE YOU QUOTE ANY SWEEP (2026-11-29)

**MANY OTP VERIFIERS ONLY COMPARE CODES WHILE A SERVER-SIDE "PENDING REQUEST" EXISTS**, and that
request is created by a *different* endpoint (a `send`/`request`/`challenge` call) and then
**expires**.  If your sweep starts later than the TTL, every answer is the same generic
"no attempt" error and the sweep's headline number — "N attempts, no lock, no 429" — is a
measurement of nothing.

**MEASURE IT IN THREE STEPS, IN THIS ORDER:**

1. `send` (create the pending request) — record the exact time;
2. `verify` with a wrong code — confirm you get the **attempt-specific** answer
   (`{"pass":false}`, not the generic error);
3. poll `verify` once a minute until the answer changes back — **that interval is the TTL**.

**AND STATE WHICH GENERATION EACH SWEEP CHUNK TARGETED.**  A sweep split into chunks against a
code that was re-sent mid-run produces a coverage number that is not a coverage number: chunk 1
hit code generation A, chunk 3 hit generation B, and no chunk ever covered the whole space
against one generation.  **Re-sending an OTP invalidates the previous one** — so a "full sweep"
must run against a single generation with no re-send in the middle, and the report must say
so.

Related: [[L-SHORT-CIRCUIT]] · [[L-OTP-ORACLE]]

## L-ANONSESSION — "REQUIRES A SESSION" IS NOT AN ACCESS CONTROL UNTIL YOU INSPECT THE SESSION (2026-11-29)

An endpoint answered `401 session unauthorized`.  The "session" was a single cookie that **every
visitor obtains by loading a public page** (`c2_nsdnse_lc`, set by `GET /` on the sign-in host).
Any anonymous attacker can obtain it, so it is **not** an access control — but until you fetch
it and re-test, the endpoint looks protected.

**THE TEST: fetch the cookie the way the browser does, replay the request with it, and see
whether the answer changes from "unauthorized" to a real verdict.**  If it does, the endpoint is
**pre-authenticated in substance** and the cookie is decoration.

**SECOND HALF OF THE SAME LESSON — the establishing call matters.**  In one flow the page-load
cookie was *not* enough: the endpoint still answered `401` until a `send`-style call had been
made in the same session.  **So a session may be established by an API call, not by a page
load.**  When an endpoint answers "unauthorized", replay the whole documented flow in order
(page load → send → verify) before concluding it is closed.

Related: [[L-SHORT-CIRCUIT]] · [[L-OTP-ORACLE]]

## L-DESTFIELD — A CLIENT-SUPPLIED "SEND IT HERE" FIELD IS A MAILBOX-PRIMITIVE, BUT 200 PROVES NOTHING (2026-11-29)

An SSO `send_otp` endpoint took a `destination` field and accepted **anything**: a real second
address, `not-an-email`, three spaces, `x@y.evil.invalid`.  The shipped client only sends that
field for one method (`ForgotPassword`) and never for the other — yet the server honoured it for
both.

**THAT IS NOT YET A VULNERABILITY.**  The send endpoint answered `200 {"success":true}` for
every one of those destinations, and **not one disposable inbox ever received a mail** — across
eleven providers.  Two explanations fit that evidence equally well: the mail service refuses
disposable domains, **or the field is ignored and the code went to the account's registered
address**.  A `200` from the send endpoint is an **echo**, not a delivery receipt.

**SO THE MEASUREMENT THAT MATTERS IS DELIVERY, AND IT NEEDS A MAILBOX YOU CAN READ.**  Either:
(a) use a disposable provider whose API you can poll, trying **several** — one working provider
is enough, several failures are not evidence of anything; or (b) use two addresses you control
and see **which** one the code lands in — that also answers "is the field ignored?".

**AND IF NEITHER IS AVAILABLE, WRITE IT AS AN OUTSTANDING STEP, NOT AS AN IMPACT.**  The
finding is then "the field is unvalidated and the server accepts it" — real, and worth a
paragraph — while the takeover stays explicitly conditional.

Related: [[L-ECHO]] · [[L-ECHO-2]] · [[L-RESETCHAIN]]

## L-RESETCHAIN — THE RESET-CODE VERIFIER IS THE ATTACK SURFACE, AND PASSWORD-LESS ACCOUNTS CLOSE THE WHOLE FAMILY (2026-11-29)

**In a password-reset flow the interesting endpoint is the one that CHECKS THE CODE, not the one
that sends it.**  The shape worth hunting for is a verifier that takes only
`{email, verification_code}` — **no session, no login challenge, no identity code** — because
that is a pre-auth 6-digit brute force with a password write behind it.

**AND CHECK THE ACCOUNT SHAPE FIRST.**  A password-less account answers
`400 {"error_code":"no_password"}` to the whole reset family, so **every reset-chain test
against such an account is vacuous** — and so is every report built on it.  The account portal
tells you which family your test account belongs to
(`is_password_enabled`, `need_create_password`, `is_email_otp_enabled`, `is_totp_enabled`,
`is_two_factor_enabled`); read it before designing the chain, and if the account is in the
wrong family, **get the account into the right family** (create a password) rather than
reporting a chain you never exercised.

Related: [[L-DESTFIELD]] · [[L-OTP-BRUTE]] · [[L-ECHO]]

## L-SCHEMAFILTER — A GATEWAY THAT VALIDATES BODIES BEFORE ROUTING IS A FREE ROUTE ORACLE (2026-11-29)

**When a gateway validates request bodies against an OpenAPI schema before routing, the
400-vs-404 difference becomes a route oracle and the error text discloses the required
fields.**  An OpenAPI-filtering proxy answers a request to a **real** route with a bad body:

```
400 {"error_desc":"error in openapi3filter.RequestError: request body has an error:
     doesn't match schema: Error at \"/login_challenge\":
     property \"login_challenge\" is missing"}
```

and a request to a route that does not exist with `404 {"service":"..."}`.

**Use it to recover the request shape of undocumented endpoints** — that error names every
required property one at a time, so you can walk a schema by sending an empty body and
reading what it asks for.  **But check the false-positive rate first:** some gateways answer a
generic `400` for every path under a matched prefix, which makes the oracle useless.  Probe one
obviously-bogus leaf under the same prefix; if it also answers `400`, the oracle is dead.

Related: [[L-SRP]] · [[L-OTP-BRUTE]]

## L-EDGEBLOCK — A 403 CAN BE A CACHED CDN ERROR OR A LIVE ORIGIN BAN; TEST A FRESH PATH (2026-11-29)

**When a target suddenly answers `403 Forbidden` for everything you send, decide which it is
before you start waiting or working around it.**

* `X-Cache: Error from cloudfront` + `Server: awselb/2.0` and an nginx error page = the CDN is
  serving a **cached** error for the paths it has seen;
* **the discriminator: request a path you have NEVER requested before** (add a random query
  parameter, or a random path).  If the fresh path also answers `403`, the **origin** is
  refusing your IP and no amount of cache expiry will help — you are in an IP ban and you must
  **pace everything** and wait.

**A live origin ban is a real constraint on the rest of the hunt.**  Know which of your hosts
are behind the same origin: a ban on one can silently take down the others.  Probe a sibling
host to map the blast radius before you conclude a surface is closed.

**AND WHILE YOU WAIT: KEEP A CHAINED MEASUREMENT RUNNING.**  A background script that polls a
single cheap endpoint and then executes the deferred measurement the moment it answers costs
nothing and captures the window the instant it opens.

Related: [[L-RLSHORT]] · [[L-SHORT-CIRCUIT]]

## L-EDGEERR — THE EDGE'S OWN ERROR IS NOT A BYPASS (2026-11-29)

**When you are attacking a WAF or an edge rule, the verdict is the BODY, and the body must carry
what the path promised.**  A bypass is **the application's own answer** — the admin console page, a
Keycloak document, a token endpoint that evaluates the credential.

**Three answers that are NOT bypasses, each with the reason the triager will use:**
* **the edge's `400`/`404`** — the edge rejected the malformed path EARLIER IN THE PIPELINE.
  **The gate did not open; the request never reached the thing behind it.**
* **the upstream's `502`** — the request reached the application and the application FAILED.
  **Still no content.  A 502 is a signal to chase, not a finding.**
* **the application's own `404`** — **the edge rule WAS bypassed and the app WAS reached**, but if
  the thing you wanted is not there (the realm name is **not case-folded**), **the console was not
  reached and there is no finding.**

**A status change is not a gate opening.  A `403` becoming a `502` is the weakest possible
signal**, and the gate that catches it is: **does the answer contain the thing?**

## L-KCPATHVAL — A MODERN KEYCLOAK REFUSES THE MATRIX PARAMETER ITSELF (2026-11-29)

**Do not build a report on a canonicalisation trick the deployment has already fixed.**  Keycloak
validates its own request path and answers the classic bypasses with the application's own error:

```
{"error":"invalidCharacter","error_description":"Request path contains invalid character ';'"}
{"error":"missingNormalization","error_description":"Request path not normalized"}
```

**So the "matrix parameter bypasses the Apache deny rule" finding is DEAD on every deployment that
validates its own path — and the modern deployments are the majority.**  **Check the deployment's
generation before you write the report**, and **say in the report which deployments still carry the
old behaviour and which do not** — a report that claims a bypass estate-wide when one host is
vulnerable gets closed for the other hosts.

## L-REDIRECT — FOLLOW IT, AND A REDIRECT BACK TO THE BLOCKED PATH IS NOT A BYPASS (2026-11-29)

**A 3xx IS A STEP IN THE FLOW, NOT THE END.**  The dot-segment forms answered **302 with an empty
body**, pointing back at the canonical (blocked) path — **and following it returns the same 403.**
**A harness that compares only the FIRST response counts two "bypasses" that are in fact the edge
normalising the request and then blocking it.**  **Follow the redirect, record the FINAL status and
the FINAL body, and treat "the follow landed back on the blocked path" as a close.**

## L-REPRODUCE — A SIGNAL THAT DOES NOT REPRODUCE IS NOT A SIGNAL (2026-11-29)

**The most common false positive in edge-rule work is a one-shot `502`/`503`/timeout**, because an
upstream that is momentarily unhealthy answers exactly as if a gate opened.  **Re-run every anomaly
at least twice, on a different connection, before it is allowed to become a lead.**  In an 8
624-request sweep the single anomaly — a leading-backslash form answering `502` where the control
answered `403` — **became a consistent `403` on the re-run: transient upstream flakiness.**

## L-VOCAB — A VOCABULARY THAT IS THE WRONG NOUN IS NOT A SWEEP (2026-11-29)

**Before spending a corpus, check what NOUN it is.**  A 99 959-name corpus of **hostname labels**
(`reverse`, `trap`, `uat-trap`, `caas-t3413`) fed into a **realm** census is 26 hosts x 100 000
requests of noise.  **The right vocabulary is what the estate ITSELF names** — the realm names in
the filed reports, the realm names in the live corpus, the built-ins.  **50 names instead of 99 959,
every one of them a realm the estate actually names.**

**AND A CENSUS NEEDS A UNIVERSE-SHAPED CONTROL.**  Include one name shaped like the thing but
impossible (`zzz-realm-does-not-exist-9x7`) and **it must not appear.**  **Without it, a census
that returns everything has proven nothing.**

## L-CLIENTPOLICY — THE PASSWORD GRANT IS A PER-CLIENT POLICY, SO `admin-cli` IS NOT A PROXY FOR IT (2026-11-29)

**In Keycloak the OAuth2 password grant is a PER-CLIENT setting.**  A realm can have `admin-cli`
with it disabled and its own business client with it enabled.  **So a sweep that only asks about
`admin-cli` never learns which clients a realm has** — and the three-valued verdict is what makes
the policy readable:

```
invalid_grant      = the grant RAN
unauthorized_client = the client EXISTS but may not use the grant
invalid_client     = the client does not exist
```

**`unauthorized_client` is the ONLY answer that proves a client exists**, and **`invalid_grant`
on a client that is not `admin-cli` is the finding** — because it means a **business** client runs
the password grant.  **Always pair it with a made-up `client_id` control** to prove the realm and
the path are real before believing any of it.

## L-CENSUS — A CENSUS IS ONLY AS WIDE AS ITS VOCABULARY, AND IT NEEDS A CONTROL (2026-11-29)

**A PRIOR REPORT'S NEGATIVE IS BOUNDED BY THE LIST IT PROBED — NOT BY THE TRUTH.**  A filed report
stated that a Keycloak instance carried **one** realm, with the note *"21 realm names probed"*.
**Re-running the census with 22 003 names and a control name found THREE realms** — and the third
one had its own signing key, a public administration console and a running password grant.

**SO: A REPORT THAT PROVES "I CHECKED N NAMES" HAS PROVED NOTHING ABOUT THE NAMES IT DID NOT
CHECK.**  **BEFORE FILING ANY CENSUS-BASED NEGATIVE, ASK WHAT THE LIST WAS AND WHETHER A WIDER
ONE EXISTS** — the hunt's harvested corpus is usually two to three orders of magnitude larger
than a hand-written list.

**AND EVERY CENSUS NEEDS A UNIVERSE-SHAPED CONTROL.**  Put one name in that is shaped like the
thing and cannot exist (`zzz-realm-does-not-exist-9x7`, `zzctrl-no-such-client-9f2b`) and
**assert that it does not appear**.  **A census that returns everything has proven nothing**, and
a census that returns *nothing* may simply have the wrong discriminator.

**THE DISCRIMINATOR IS THE BODY, NOT THE STATUS.**  A realm that does not exist answers
`404 {"error":"Realm does not exist"}`; a client that does not exist answers
`401 {"error":"invalid_client"}` — **and that distinction is the whole instrument**: on some
hosts every client id answers `unauthorized_client`, and **there `unauthorized_client` proves
NOTHING**, so the grant state is *unmeasurable* and no claim may be made.

## L-POSITIONAL — THE RESULT MUST APPEAR WHERE THE MARKER WAS (2026-11-29)

**A NUMBER APPEARING SOMEWHERE IN A PAGE IS NOT A TEMPLATE EVALUATION.**  The first SSTI verdict
in this class was *"the expected result is present in the payload response AND absent from the
control response AND the payload is not echoed literally"* — and it produced **78 "template
injections" out of 319 reflectors, every one of them junk**: an S3/Object-Storage bucket listing
whose XML contained `49`, a 403 "Access Denied" page whose *reference number* contained `49`, a
WAF block page.

**THE VERDICT MUST BE POSITIONAL.**  Take the bytes that PRECEDE the marker in the control
response; the payload response must contain **that exact run of bytes** with the **evaluated
result in the marker's place**.  **AND THE RESPONSE MUST BE A `200`** — a WAF block and an error
page are the edge and the application *refusing* the request, and a refusal is not a verdict.

**THIS IS THE SAME RULE AS THE EVERYWHERE-ELSE RULE, APPLIED TO A NUMBER INSTEAD OF A STRING:**
*is the marker replaced by the result, or is the result merely somewhere else in the document?*

## L-HDRHOST — A HEADER THAT REACHES THE REDIRECT TARGET OF A LOGIN PAGE (2026-11-29)

**When an application builds a redirect target from a client-supplied host header, the client
chooses where the browser goes.**  **On a LOGIN PAGE that is a phishing primitive, not an open
redirect, and it should be scored as the composite.**  **THE PROOF THAT THE HOST PORTION IS THE
CLIENT-SUPPLIED PART IS THE APPLICATION'S OWN PORT STILL BEING IN THE URL** — an application that
builds `scheme://<host>:<its own port><path>` leaves the port alone, so a changed host with an
unchanged port can only mean the host was the client's.

**THE VERDICT MUST SURVIVE THREE FALSE POSITIVES, AND EACH HAS A RULE:**
* **a page that DUMPS THE REQUEST HEADERS** → **the marker must be the HOST OF A URL**
  (`http://MARK`, `https://MARK`, `//MARK`, `host=MARK`).  **An attribute-or-parameter pattern
  would match the header dump and manufacture a finding.**
* **a page that already contains the string** → **the control** (the same request with no header)
  must not contain the marker.
* **a signal that reproduces once** → **two distinct markers**, and both must be followed.

**AND MARK WITH AN RFC 2606 `.invalid` NAME** — it can never resolve, so **nothing is ever sent
to a third party**, and the `Location` header alone proves the defect.

**AND THE RELATION TO A PRIOR REPORT MUST BE STATED EXPLICITLY**: *"the same mechanism as report
`N`, but a different consequence and different hosts"* — **and if the same host appears in a prior
report for a DIFFERENT class, say so in the report, because the duplicate gate is about the
host AND the class, not the host alone.**

## L-PAIR — A BOOLEAN PAIR IS COMPARED WITH ITS OWN OTHER HALF (2026-11-29)

**THE SINGLE MOST EXPENSIVE MISTAKE IN AN INJECTION HUNT, AND IT IS MADE BY HARNESSES, NOT BY
HUNTERS.**  The comparison *"the payload response differs from the baseline"* is **wrong**, because
**a parameter the application simply REJECTS differs from the baseline** -- a rejection is not a
boolean difference.

**THE PROOF, FROM THIS HUNT'S OWN FIRST VERSION:** `userapi.dih.telekom.com/api/v1/country?
locale=` was reported as an injection -- and **both halves of the pair returned the IDENTICAL
22-byte `"Language not supported"`.**  The parameter was *rejected*; the rejection merely looked
like a differential because it was measured against the baseline instead of against the other half.

**THE RULE: `A != B`, NEVER `A != CONTROL`.**  **A BOOLEAN PAIR THAT IS COMPARED AGAINST ITS OWN
OTHER HALF CANNOT BE SATISFIED BY A REJECTION.**

**AND THE THREE THINGS A CANDIDATE MUST ALSO SATISFY BEFORE IT IS A FINDING:**
  1. **THE CONTROL IS STABLE ACROSS TWO REQUESTS** -- a page that varies by itself (the
     `growthhub` 404 page: 14 584 / 16 241 / 16 303 B for the same URL; `iot.telekom.com`'s
     `locales[]` array, which comes back in a RANDOM ORDER) manufactures a differential.
  2. **THE PAYLOAD ACTUALLY CHANGES THE ANSWER.**
  3. **THE DIFFERENCE REPRODUCES ON A SECOND ROUND** -- a signal that reproduces once is a signal.

**AND THE CONTROL MUST BE THE SAME PATH WITH A BENIGN VALUE OF THE SAME PARAMETER -- NOT THE
ROOT**, because adding a parameter can change the page entirely (a 200 at the root becomes a 404
at `/?id=`), and then "the payload changed something" is meaningless.

## L-ECHO3 — THE PAYLOAD ECHO COMES BACK IN THREE ENCODINGS, AND SO DO THE PER-REQUEST IDS (2026-11-29)

**BEFORE YOU COMPARE TWO BODIES, STRIP EVERYTHING THAT IS NOT THE VERDICT.  THE LIST IS LONGER
THAN IT LOOKS, AND EACH ENTRY COST A FALSE POSITIVE IN THIS HUNT:**
  * **the payload, RAW;**
  * **the payload, URL-ENCODED** -- **an application that echoes the query string echoes the
    *encoded* value, so replacing only the raw form leaves the echo in place**;
  * **the payload, DOUBLE-ENCODED** -- the Kantega SAML SP on `acceptance.jira.telekom.de` echoes
    it into its meta-refresh URL as `%2520%25271`;
  * **the AWS `RequestId` and `HostId`** -- every object-storage error response carries a new
    one;
  * **the APIGateway `request_id`**; the **WAF's `support ID`** (a new one on every blocked
    request); the **TYPO3 error page's CSP `nonce` and its `Request: <hex>` line**; the **CSP
    nonce**; the `?nocache=<timestamp>`; any ISO timestamp.

**A BODY THAT DIFFERS ONLY BY ONE OF THESE IS NOT A DIFFERENTIAL.**  **AND A MISSING KEY MUST
RETURN `None`, NOT `0`** -- `j.get('data', [])` returns an empty list for a missing key and
`len([])` is `0`, so **every error response read as "zero records"** and the detector fired on
the 400s.

**THE MEASURE OF A GOOD HARNESS IS NOT HOW MANY CANDIDATES IT PRODUCES -- IT IS HOW MANY IT
KILLS, AND WHETHER IT CAN SAY WHY.**


---

## General lessons (2026-11-29 — the estate-wide screen that closed a class, and what made the zero trustworthy)

### L-ZERO — a clean zero is the output most likely to be wrong, so it needs its own proof

**A sweep that finds nothing has produced the one result that no reviewer will check.**  A
reviewer reads "0 findings" and moves on; a false zero survives forever.  **So a zero must carry
the chain that produced it, and every link's count**, so a reader can see where the candidates
died and why.

**THE SHAPE THAT WORKS** (from a 109 216-request estate-wide screen that closed a whole
vulnerability class):

| Stage | Count left |
|---|---|
| the screen | 204 differentials |
| the error channel (a DBMS signature in any body) | **0** |
| the control-stability gate | 862 excluded |
| the WAF gate | 232 hosts |
| the form-independent echo test | 25 survivors |
| the control-against-itself test | **0** |

**Read the chain, not the headline.**  "204 → 25 → 0" is a proof.  "0 findings" is a claim.

### L-OBSERVER4 — a control that errored has not observed

**A probe that returns status 0 for every request makes every pair of halves compare EQUAL**, so
every candidate reads as "no differential", and the sweep prints a confident zero over 100 000
requests.  **This is not a rare edge case: it is what a one-line helper bug does** -- a SNI-aware
connection that set its target-IP attribute on one object and then built a different object of the
same class, so every request raised and every body came back empty.

**THE CONTROL IS ONE REQUEST TO A HOST YOU KNOW ANSWERS, AND THE STATUS MUST NOT BE 0.**  Run it
before the sweep and again after any change to the probe.  **A sweep that has never produced a
non-zero status has observed nothing**, whatever its output says.

**AND THE RELATED RULE:** *a finding is only as good as the harness that produced it* -- so the
harness's own artefacts (the per-request identifiers, the encodings, the self-varying pages)
deserve the same rigour as the finding.

### L-DIFFREGION — read the differing region, not the verdict

When two responses differ, **the diff region is the evidence**, and it must be classified before
the pair is called a differential.  In one sweep, 204 candidate pairs produced regions that were:
the payload's own echo (in four different encodings); a **correlation UUID**; a **random hex
token**; a **status digit** (`0` against `8`); and the **CSRF token** of a Rails sign-in page.

**Two general tests settle all of them:**

1. **THE FORM-INDEPENDENT ECHO TEST.**  The two payloads of a boolean pair differ in exactly ONE
   character, so **a response differing only in that character is an echo**, whatever encoding
   carries it.  (Comparing against a list of encodings instead produced 122 false survivors whose
   diff region was literally `1` against `2`.)
2. **THE CONTROL-AGAINST-ITSELF TEST.**  **Request the control twice.**  If the two control
   responses differ in the same region as the candidate does, **that region is the host's own
   noise** -- a correlation id, a nonce, a timestamp -- and the candidate is dead.

**A "differential" whose diff region is a UUID is not a differential.**

### L-REPRO — a result that happened once is not a result

**A WAF-bypass stage reported a bypass on a host; every repeat of the same request answered with
the block page.**  A second host produced the same false verdict the same way.  **Require the
result to reproduce** -- twice, for both halves of the claim: the thing that must be blocked has
to be blocked every time, and the thing that must get through has to get through every time.

**This is the same discipline as "a signal that reproduces once is a signal and not a finding",
and it applies to every technique that produces a verdict from a single observation.**

---

## General lessons (2026-11-29, second block) — the clean count that measured nothing

### L-CLEANCOUNT — a count of zero is a claim about the code, not about the target

**A harness printed `0` for "the obfuscations that reached the application" over sixteen hosts
and 200 requests, and the zero was beautiful.**  **The loop that was supposed to set the flag
was MISSING FROM THE FILE** — so the counter read a key that was never written, and every row
was skipped.

**THE RULE: A CLEAN COUNT IS A CLAIM ABOUT THE CODE.**  **Assert the loop exists** — count the
rows it was supposed to touch and fail loudly if it is zero — **and give every stage an observer
control that must produce a NON-ZERO result.**  **The control for a parameter miner is one known
JS file that must return a body of non-zero length; the control for a bypass stage is one known
host whose bypass must reproduce; the control for a probe is one known host that must answer.**

**A LOOP THAT NEVER RUNS PRODUCES THE SAME OUTPUT AS A LOOP THAT FINDS NOTHING, AND THAT IS WHY
THE OUTPUT CANNOT BE READ AS A NEGATIVE.**

### L-WAFDIFF — "the WAF blocked it" is a differential, and 865 became 16

**A sweep that classifies a host as WAF-blocked and skips it has created a blind spot, and the
classification has to be a DIFFERENTIAL.**  **865 hosts were classified; for 722 the CONTROL
also answered `403`**, so those hosts refuse everything — **and refusing is an access control,
not a WAF.**  **The genuine set -- the control is the application and the payload is blocked --
was 16.**

**AND THE IMPACT OF A BYPASS IS WHATEVER IS BEHIND IT, SO MEASURE THAT:** **if every parameter
returns the identical document, there is no sink**, and **if there IS a sink, the whole class
must be re-run THROUGH the bypass**, because the WAF was blinding the original sweep on exactly
those hosts.

### L-URLSPLIT — a helper that takes (host, path) must never be given a URL

**A fetch helper whose signature is `probe(host, path)` was called with a full URL**, so every
request resolved a hostname that was actually a URL, every fetch failed, and the stage reported
**"0 parameters"** across 704 hosts carrying 98 script surfaces.  **SPLIT THE URL FIRST, AND
RUN ONE FETCH AS A CONTROL THAT MUST RETURN A NON-ZERO BODY.**

### L-WAFPATH — the path that is MEANT to get past the WAF must still RECOGNISE the WAF

**The harness had a `--waf` path that re-sent the boolean pair in the obfuscated forms which get
past a WAF.  It had NO WAF CHECK -- because the whole point of that path is to get past the
WAF.**  **THE CONSEQUENCE WAS 120 FALSE CANDIDATES:** on the hosts whose WAF blocks the obfuscated
forms too, both halves came back as the WAF's **block page**, and the block page carries a
per-request artefact -- **the CloudWAF "FALSE ALARM ID", `02-55-47-20261129141629-fe4a1319`** --
which differs between the two requests.  **So two block pages differed, and the harness said
DIFFERENTIAL.**

**TWO GENERAL RULES:**
  * **A per-request artefact on a BLOCK PAGE belongs in the NOISE SET** -- it is a per-request
    identifier like any other, and a normaliser that does not know about it manufactures a
    differential out of a block page;
  * **and the order of the checks matters: THE WAF CHECK COMES BEFORE THE ERROR CHECK AND
    BEFORE THE DIFFERENTIAL**, because a block page that also contains the word "error" must read
    as a block page.

**THE OBSERVER CONTROL FOR THIS CLASS IS SPECIFIC AND CHEAP: A HOST KNOWN TO BLOCK THE PAYLOAD
MUST READ `WAF` (OR `STILL-BLOCKED`) AND NEVER `DIFFERENTIAL`.**  **A harness that reads a known
block page as a differential has no WAF check, and every candidate it produces after that is
noise.**


---

## Lessons appended 2026-11-29 (fifth block) — four ways a "closed class" can be closed too early

### L-ZERONOTCLOSED — a class closed on GUESSED parameter names is NOT closed

**The gate question "did you check this?" has a hidden second question: "did you check it with the
parameter the application actually reads?"**  **A sweep over eight GUESSED parameter names
(`id`, `q`, `search`, `filter`, `sort`, `name`, `user`, `order`) proved nothing about WordPress's
`s` or `rest_route`, about ServiceNow's `sysparm_query`, or about GitLab's `order_by`.**

**THE TEST FOR A CLASS-CLOSURE CLAIM:  THE PARAMETER NAMES MUST BE TRACEABLE TO THE APPLICATION.**
  * **THEY COME FROM THE APPLICATION'S OWN BUNDLE** (the mined list — 586 names across 50 hosts
    here), **OR**
  * **THEY COME FROM THE PRODUCT'S OWN SPECIFICATION** (`s` and `rest_route` for WordPress,
    `sysparm_query` for ServiceNow, `order_by` for GitLab), **OR**
  * **THEY COME FROM A DOCUMENTED ALLOW-LIST** the application's own error message names.

**A closure that names only the eight guessed names is a closure of the ATTACKER'S vocabulary, and
a triager who knows the product will say so in one line.**  **This is the same failure mode as
L-CLEANCOUNT: a count of zero is only as wide as the vocabulary that produced it.**

### L-NAMENOTHOST — a certificate SAN is a NAME until it resolves

**A report or a session note that says "N new hosts" when the N came from a certificate's SAN
list is wrong unless every name was resolved.**  **Measured: 47 SAN names → 9 resolve, 38 NXDOMAIN.**
**The 38 are the names of decommissioned services still carried on a shared certificate — and a
host that answers `404` at the root may still serve a real API under a prefix, so "NXDOMAIN" is
the only test that settles it.**

**THE VALIDATION QUESTION:  FOR EVERY HOST THE CLAIM CALLS NEW, WAS IT RESOLVED AND WAS IT
REQUESTED?**  **A name in a certificate is evidence that the CERTIFICATE covers it, not evidence
that the SERVICE exists.**

### L-SCOPEGATE — the request count is also a scope count

**A harness that reads the shared host corpus without re-applying the scope filter sent 20 993
requests to hosts the programme EXCLUDES.**  **The scope gate is not a property of the corpus
file — it is a property of the programme, and every harness must carry it.**

**THE VALIDATION QUESTION:  CAN YOU ACCOUNT FOR EVERY REQUEST YOUR HARNESS MADE BY HOST, AND IS
EVERY HOST IN SCOPE?**  **A harness that prints its own request count but not its own scope
filter cannot be audited by anyone reading the output.**

### L-HARNESSHASH — the number describes a FILE, and the file can change

**A WAF check was added mid-session; four parallel workers were already running against the older
file; their first pass produced 240 DIFFERENTIAL rows that were ALL false positives; one worker
caught the change, re-proved every row by hand, re-ran, and recorded the SHA-256 of the file it
used.**

**THE VALIDATION QUESTION FOR A PARALLEL RUN:  WHICH VERSION OF THE HARNESS PRODUCED THIS
NUMBER?**  **If the output does not carry the hash, it does not carry the answer.**  **And the
worker that notices the change must PROVE the old numbers were false before discarding them —
"the harness changed, so I am re-running" is not the same as "the harness changed, so the old
numbers were wrong".**

### L-WORDPRESSPARAM — the product's own parameter names are the ones worth the extra pass

**Four names carry most of the risk and none of them is guessed:**  `s` and `rest_route`
(WordPress), `sysparm_query` (ServiceNow — it is the QUERY LANGUAGE, not a filter), `order_by`
(GitLab — an allow-listed column name), `search` (the GitHub/Gitea/GitLab REST APIs).  **A
product-specific parameter is a **different code path** from a generic one, and the generic sweep
never reaches it.**


---

## Lessons appended 2026-11-29 (sixth block) — the FOURTH channel, and the one that no sweep sends

### L-TIMINGCHAN — a class closed on the DIFFERENTIAL and the ERROR is not closed

**THE SQLi CLASS HAS FOUR CHANNELS, AND A SWEEP THAT EXERCISES THREE OF THEM HAS NOT CLOSED
IT:**

| # | the channel | what it shows | what it needs |
|---|---|---|---|
| 1 | **the DIFFERENTIAL** | the two halves of a boolean pair differ | two requests, and a comparison |
| 2 | **the ERROR SIGNATURE** | a DBMS error string in a body | one request |
| 3 | **the WAF** | the payload was blocked before it reached anything | one request, and the control |
| **4** | **THE TIMING** | **the response arrived 4 s late** | **a stopwatch, and the control timed too** |

**CHANNEL 4 PRODUCES NO DIFFERENTIAL AND NO ERROR -- IT PRODUCES A DELAY, AND ONLY A DELAY.**
**SO A HOST WITH A BLIND TIME-BASED INJECTION READS AS `ECHO` IN EVERY DIFFERENTIAL SWEEP, AND
`ECHO` IS INDISTINGUISHABLE FROM A CLEAN HOST.**  **A differential sweep over a time-based-only
injection is a sweep that measured nothing.**

**THE FIX, AND IT IS CHEAP -- `SLEEP` / `pg_sleep` / `WAITFOR DELAY` / `DBMS_PIPE.RECEIVE_MESSAGE`
COST FOUR EXTRA REQUESTS PER (HOST, PARAMETER) AND FIND WHAT NOTHING ELSE CAN.**

**BUT THE VERDICT IS A DIFFERENTIAL IN TIME, AND BOTH HALVES MUST HOLD:**
  * **THE CONTROL MUST BE TIMED TOO.**  A payload is only interesting against ITS OWN host's
    baseline, because a slow host is slow for every request.  **A payload time compared against a
    global average is not a measurement.**
  * **THE THRESHOLD IS THE SLEEP.**  **A 4-second sleep means a candidate is a payload at least
    3.0 s slower than the control** -- and the margin has to clear the sleep, not just clear the
    noise.
  * **AND EVERY CANDIDATE IS RE-MEASURED** -- three payload repeats and three control repeats --
    **and it survives only if the SLOWEST CONTROL IS STILL FASTER THAN THE FASTEST PAYLOAD.**
    **A DELAY THAT HAPPENS ONCE IS NOT A DELAY.**  **This is the same reproduction requirement the
    WAF bypass stage learned the hard way, applied to time.**
  * **A WAF THAT BLOCKS THE PAYLOAD IS RECORDED AS A WAF, NOT AS A TIMING CANDIDATE** -- the
    block page comes back instantly, so it is never slow.  **AND THE WAF THAT BLOCKS THE SLEEP IS
    A BLIND SPOT OF ITS OWN: A TIME-BASED INJECTION BEHIND A WAF THAT BLOCKS `SLEEP` IS
    INVISIBLE TO THE TIMING CHANNEL TOO** -- so the timing channel's WAF hosts must be re-tried
    with the OBFUSCATED FORMS, exactly as the differential channel was.

**AND THE TIMER MUST NOT INCLUDE THE DNS.**  **Resolve the host once before the clock starts, or
the first request's timing measures the resolver rather than the server.**  **A cold DNS lookup
on a slow resolver is itself a multi-second "delay" that would read as a finding.**

### L-CHANNELCOVERAGE — count the channels, not the requests

**A class-closure claim should say WHICH CHANNELS were exercised, in numbers, per channel.**  A
report that says "the class is closed" while listing one harness, one parameter set and one
verdict chain has not said which channels were covered -- and the reader cannot tell whether the
missing channel was covered by another harness or not covered at all.  **A harness sweep that
lists only its own requests cannot establish that the class is closed.**

**THE FIX IS ONE LINE OF PROSE AND IT IS THE MOST IMPORTANT LINE IN THE CLOSURE:**  **"The
differential channel, the error-signature channel, the WAF channel and the timing channel were
each exercised, with N requests each, over M hosts."**  **A reviewer can then see exactly which
channel is missing -- and if one is, the closure is not a closure.**


---

## Lessons appended 2026-11-29 (seventh block) — the timing channel's noise floor is the CONTROL'S OWN SPREAD

### L-NOISEFLOOR — a single control is not a baseline; a host's own spread IS the baseline

**THE TIMING CHANNEL PRODUCED EXACTLY ONE CANDIDATE IN THE ESTATE, AND IT WAS A FALSE POSITIVE
THAT THE RE-MEASUREMENT KILLED.  THE REASON IS WORTH MORE THAN THE FINDING.**

**THE CANDIDATE: `rec.telekom.com?search=` -- the control `200` in 2.42 s, the MySQL sleep
payload `200` in 5.56 s, a delta of +3.14 s, which clears the 3.0 s threshold.**

**THE RE-MEASUREMENT: three payload repeats and three control repeats.  THE CONTROL TIMES WERE
8.453 s, 4.812 s AND 1.172 s -- THREE IDENTICAL REQUESTS, SPREADING BY SEVEN SECONDS.  THE MARGIN
(min payload − max control) WAS −7.19 s.**

**THE HAND MEASUREMENT, SIX IDENTICAL REQUESTS EACH:**

| | the range | the spread |
|---|---|---|
| **six IDENTICAL CONTROLS** | 2.890 s .. 6.750 s | **3.860 s** |
| **six IDENTICAL SLEEP PAYLOADS** | 1.563 s .. 9.156 s | **7.593 s** |

**min(payload) − max(control) = −5.19 s.  AND THE MEDIAN PAYLOAD (4.00 s) IS FASTER THAN THE
MEDIAN CONTROL (5.52 s).**

**SO THE RULE IS:  THE TIMING CHANNEL'S THRESHOLD MUST CLEAR THE HOST'S OWN NOISE FLOOR, AND THE
HOST'S NOISE FLOOR IS MEASURED BY THE SPREAD OF THE CONTROL -- NOT BY A SINGLE CONTROL.**

**THE SINGLE-CONTROL COMPARISON WAS WORTHLESS BECAUSE THE HOST IS SIMPLY SLOW AND VARIABLE, AND A
4-SECOND SLEEP SITS INSIDE A 3.9-SECOND CONTROL SPREAD.**

**THIS IS THE TIMING CHANNEL'S EXACT EQUIVALENT OF THE CONTROL-AGAINST-ITSELF TEST, AND IT MUST BE
BUILT THE SAME WAY:**
  * **THE DIFFERENTIAL CHANNEL'S CONTROL-AGAINST-ITSELF** compares two controls for a DIFFERENCE in
    CONTENT -- it kills the per-request identifiers (a UUID, a CSRF token, a correlation id).
  * **THE TIMING CHANNEL'S CONTROL-AGAINST-ITSELF** compares the SPREAD of several controls for a
    DIFFERENCE in TIME -- it kills the slow host, the cache miss, the backend's own variance and
    the network's variance.
  * **AND THE VERDICT MUST BE `min(payload) − max(control)`, NEVER `payload − control`.**  A single
    payload against a single control is a measurement of the two slowest things in the system.

**THE FIX IS ONE EXTRA LINE AND IT MAKES THE CHANNEL USABLE:**
  * **MEASURE THE CONTROL'S SPREAD FIRST** -- three identical controls -- **AND SET THE THRESHOLD
    ABOVE IT.**  A host whose control spreads by 3.9 s cannot be judged by a 3.0 s threshold at
    all; it needs a longer sleep, or it needs to be excluded from the timing channel with the
    reason recorded.
  * **OR USE A SLEEP LONG ENOUGH TO CLEAR THE NOISE** -- but that costs wall-clock on every
    request, so the noise floor has to be measured first to know how long is long enough.

**AND THE CANDIDATE'S REFLECTION WAS WORTH READING, BECAUSE IT SHOWS WHY THE PARAMETER MATTERS NOT
AT ALL:  THE MARKER APPEARED 48 TIMES, AND EVERY OCCURRENCE WAS THE PARAMETER ROUND-TRIPPED
THROUGH A LOCALE LINK'S `href` (`href="https://rec.telekom.com/?search=MARKERRC9&amp;locale=cs_CZ"`)
-- IT IS ECHOED BACK INTO THE PAGE'S OWN LINKS, NOT SENT TO A DATABASE.**

### L-WAFBLINDTIMING — the WAF blocks the SLEEP, and that is a blind spot of its own

**THE TIMING PASS'S VERDICT TABLE, OVER 2 172 REQUESTS: NO-SIGNAL 1 140, WAF 488, CANDIDATE 1.**
**SO 22 % OF THE SLEEP PAYLOADS NEVER REACHED THE APPLICATION AT ALL.**

**AND THE WAF'S RULE IS LEXICAL, NOT SEMANTIC:  THE UNICODE MODIFIER APOSTROPHE FORM, WHICH GETS
THE BOOLEAN PAIR THROUGH ON SEVEN HOSTS, IS BLOCKED ON EVERY ONE OF THEM WHEN THE PAYLOAD CARRIES
THE WORD `SLEEP` -- SO THE WAF MATCHES THE `SLEEP` KEYWORD EVEN WHEN THE QUOTE IS OBFUSCATED.  THE
DOUBLE URL-ENCODING GETS THE WHOLE PAYLOAD THROUGH ON SIX OF THE EIGHT BYPASS HOSTS -- AND THERE IS
STILL NO DELAY (32 TIMED REQUESTS, 0 CANDIDATES).**

**SO THE TIMING CHANNEL HAS TO BE RE-RUN THROUGH THE BYPASS, EXACTLY AS THE DIFFERENTIAL CHANNEL
WAS, AND THE ANSWER IS THE SAME:  THE CLASS STAYS CLOSED.**


---

## Lessons appended 2026-11-29 (eighth block) — a boolean pair whose two halves are the SAME STRING is not a boolean pair

### L-DEGENERATEPAIR — never DERIVE the second half of a boolean pair by string-replacing the first

**THE BOOLEAN PAIR'S TWO HALVES MUST BE TWO DIFFERENT STRINGS, AND THE HARNESS MUST PROVE IT.**

**THE DEFECT, FOUND BY ONE OF THIS HUNT'S OWN PARALLEL WORKERS:  THE `waf_bypass()` PATH BUILT THE
SECOND HALF WITH `.replace("'1'='1", "'1'='2")`.**  **AND THAT REPLACE IS A NO-OP FOR THREE OF THE
FOUR OBFUSCATION FORMS:**
  * **the unicode modifier apostrophe** carries `U+02BC` (`ʼ`), never an ASCII `'`;
  * **the double URL-encoding** carries `%27`, never an ASCII `'`;
  * **the backslash escape** carries `\'`, never a bare `'`.

**SO FOR THOSE THREE FORMS THE "BOOLEAN PAIR" WAS THE SAME STRING SENT TWICE.**

**AND A PAIR THAT IS THE SAME STRING SENT TWICE PRODUCES TWO IDENTICAL REQUESTS -- AND THE HOST'S
OWN PER-REQUEST NOISE (a correlation id, a CSRF token, a per-request cookie) THEN MAKES THEM
DIFFER, SO THE HARNESS REPORTS A DIFFERENTIAL WHERE THERE IS NONE.**  **THIS IS A FALSE POSITIVE
GENERATOR BUILT OUT OF A ONE-LINE DEFECT, AND IT LOOKED LIKE A FINDING.**

**THE FIX IS TWO THINGS, AND BOTH ARE GENERAL:**
  * **WRITE THE SECOND HALF OUT, EXPLICITLY, FOR EVERY FORM.**  **A tuple of forms carries its own
    B half: `('the unicode modifier apostrophe', A, B, headers)`.**  **A derived half is a half
    that silently degenerates the moment the spelling changes.**
  * **AND ASSERT THAT THE TWO HALVES DIFFER, IN THE HARNESS.**  **If `a == b`, the row is not a
    verdict at all -- it is `DEGENERATE-PAIR`, and it is counted separately so it can never be read
    as a candidate.**  **THIS IS THE SAME DISCIPLINE AS THE CONTROL-AGAINST-ITSELF TEST, APPLIED TO
    THE REQUEST INSTEAD OF THE RESPONSE.**

**THE RE-RUN AFTER THE FIX, ON THE EIGHT BYPASS HOSTS x 4 FORMS x 8 PARAMETERS = 256 ROWS:
NO-SIGNAL 148, STILL-BLOCKED 108, DIFFERENTIAL 0.**

**AND THE GENERAL RULE FOR ANY OBFUSCATION LIST:  THE LIST AND ITS PAIR MUST BE WRITTEN AS ONE
STRUCTURE, NEVER AS A BASE STRING AND A RULE FOR MUTATING IT.**  **A base plus a mutation rule is
two things that have to agree, and they will stop agreeing the first time somebody adds a form
whose spelling does not contain the rule's literal.**

### L-DERIVEDPAIR — the same class of defect, and the general test

**THE GENERAL TEST FOR "IS THIS ACTUALLY A PAIR?":  PRINT THE TWO HALVES AND LOOK AT THEM.**  **A
pair whose halves differ in EXACTLY ONE CHARACTER is a well-formed boolean pair** -- and that is the
same one-character property the echo test relies on, so **the same check serves both.**  **A pair
that differs in zero characters is not a pair; a pair that differs in the WRONG character (the
parameter name, an encoding) is not a pair either.**

**SO:  THE ASSERTION BELOW COSTS ONE LINE AND IT IS WORTH IT, BECAUSE THE FAILURE MODE IS A
FINDING THAT LOOKS REAL.**
```python
if a == b:
    row['verdict'] = 'DEGENERATE-PAIR'   # NOT a candidate, NOT a negative -- a defect in the test
    continue
```


---

## Lessons appended 2026-11-29 (ninth block) — a WAF verdict that can fire on the CONTROL is not a verdict

### L-WAFHEADER — the edge header is a LABEL; the verdict is a differential against the control

**THE RULE THIS HUNT ALREADY HAD, IN ONE SENTENCE:  "A 'WAF blocked it' VERDICT IS A
DIFFERENTIAL: THE CONTROL MUST BE THE APPLICATION AND THE PAYLOAD MUST BE BLOCKED."**

**AND THEN THE HARNESS IMPLEMENTED IT WRONG, IN THE MOST NATURAL WAY POSSIBLE.**

**THE HARNESS HAD A PER-RESPONSE HELPER, `is_waf(status, body, headers)`, AND IT CONTAINED THIS
LINE:**
```python
if 'cloudwaf' in (hdrs.get('server', '') or '').lower():
    return True
```

**AND THAT LINE IS EXACTLY BACKWARDS, AND MEASURED LIVE:**
  * **CLOUDFRONTING FRONTS *EVERY* RESPONSE OF A FRONTED HOST -- INCLUDING THE SUCCESSFUL `200`
    APPLICATION DOCUMENTS.**  Measured on `blog.test.tsi-if.otc-service.com`: **the control answers
    `200` with 15 154 bytes of the application's own page and `Server: CloudWAF`; the payload
    answers `418`.**  **SO THE HEADER CHECK CLASSIFIED THE CONTROL AS A WAF -- WHICH MEANS THE
    BOOLEAN PAIR WAS NEVER COMPARED, AND THE HOST WAS SILENTLY EXCLUDED FROM THE SWEEP.**
  * **AND THE REAL BLOCK PAGES DO NOT CARRY THE HEADER AT ALL.**  **THE CLOUDFRONTED BLOCK PAGE
    ARRIVES WITH `Server: elb` AND PUTS `CloudWAF` IN THE PAGE'S OWN
    `<meta name="Server" content="CloudWAF">` -- so the header check fired on the APPLICATION
    RESPONSE AND NOT ON THE BLOCK PAGE.**

**THE CONSEQUENCE IS THE MOST PAINFUL SHAPE A HARNESS DEFECT CAN HAVE:  IT EXCLUDED PRECISELY THE
HOSTS THAT MATTER MOST.**  **THE CLOUDFRONTED HOSTS ARE EXACTLY THE ONES WHERE A WAF BLOCKS THE
PLAIN PAYLOAD AND AN OBFUSCATED FORM GETS THROUGH -- SO THE BROKEN CHECK SYSTEMATICALLY REMOVED
THE HOSTS WHERE A WAF-BYPASS BLIND SPOT COULD BE FOUND, AND REPORTED A SMALLER LIST OF BYPASS
HOSTS THAN REALLY EXIST.**

**THE FIX, AND IT IS GENERAL:**
```python
def is_waf(status, body, headers=None):
    b = body or ''
    # **A SUCCESSFUL RESPONSE IS THE APPLICATION -- WHATEVER THE EDGE SAYS.**
    if status in (200, 201, 202, 204, 301, 302, 304, 307, 308) and not WAFSIG.search(b):
        return False
    if WAFSIG.search(b):
        return True
    if status in (403, 406, 418, 444, 451, 493, 520, 521, 522, 523, 524):
        return True
    return False
```
**THE SERVER HEADER IS NOW A LABEL TO REPORT, NOT A VERDICT TO RETURN.**

### L-VERDICTNEEDS2 — a verdict that inherently needs TWO responses cannot live in a one-response helper

**THE GENERAL RULE THIS DEFECT TEACHES, AND IT IS THE MOST PORTABLE LESSON IN THIS FILE:**

**A VERDICT THAT CAN FIRE ON THE CONTROL IS NOT A VERDICT -- IT IS A LABEL.**  **AND A VERDICT
THAT INHERENTLY REQUIRES TWO RESPONSES (THE CONTROL AND THE PAYLOAD) CANNOT BE COMPUTED BY A
HELPER THAT IS GIVEN ONE RESPONSE.**

**SO SPLIT THE HELPER IN TWO:**
  * **THE PER-RESPONSE HELPER MAY ONLY CLASSIFY THE RESPONSE** -- "this document is a block page",
    "this document is the application", "this status is a redirect".  **It must never return a
    verdict about the PAIR.**
  * **THE PAIR VERDICT IS COMPUTED WHERE BOTH RESPONSES ARE IN HAND** -- `if is_block(payload) and
    not is_block(control): verdict = 'WAF'`.

**AND THE ASSERTION THAT CATCHES IT:  RUN THE HELPER ON THE CONTROL.**  **IF `is_waf(control)` IS
TRUE FOR A HOST WHOSE CONTROL IS THE APPLICATION'S OWN DOCUMENT, THE HELPER IS WRONG.**  **THIS IS
THE PER-REQUEST EQUIVALENT OF THE OBSERVER CONTROL, AND IT COSTS ONE LINE.**

**AND THE SAME RULE APPLIES TO EVERY OTHER PER-RESPONSE VERDICT IN A SWEEP:**  **AN ERROR-SIGNATURE
CHECK MUST LOOK AT THE PAYLOAD, NOT AT THE CONTROL; A "THE PARAMETER IS IGNORED" CHECK MUST COMPARE
TWO DIFFERENT VALUES OF THE PARAMETER; AND NONE OF THEM MAY BE TRUE OF A SUCCESSFUL APPLICATION
RESPONSE.**

**THE OBVERSE IS ALSO WORTH WRITING DOWN, BECAUSE IT IS THE TEMPTATION:  IT IS VERY TEMPTING TO
TREAT "THE EDGE'S HEADER SAYS CLOUDFRONTED" AS "THE EDGE BLOCKED THIS".  **THE HEADER SAYS WHERE
THE RESPONSE CAME FROM; IT SAYS NOTHING ABOUT WHETHER THE REQUEST WAS ALLOWED.**  **THE STATUS AND
THE DOCUMENT SAY WHETHER THE REQUEST WAS ALLOWED.**


---

## Lessons appended 2026-11-29 (tenth block) — the THREE-WAY REGION TEST, which replaces the list

### L-THREEREGION — classify every DIFFERING REGION, do not compare the whole body

**THE ECHO NORMALISER IS A LIST OF KNOWN ENCODINGS, AND THE LIST IS NEVER FINISHED.**  **THE
WORDPRESS PASS PROVED IT ON A REAL ESTATE:  38 "DIFFERENTIALs" OVER 13 HOSTS, EVERY ONE OF THEM
THE PAYLOAD ECHOED BACK IN AN ENCODING THE LIST DID NOT COVER** -- a Nuxt 404 `<title>`, an ASP.NET
`access_denied.aspx` `sURL` inside an `href`, a Next.js flight payload's `urlParts`, a
`<meta http-equiv="refresh">` URL.  **ALL THIRTEEN WERE CORRECTLY ESCAPED AND NONE WAS A FINDING.**

**AND THE CONTROL-AGAINST-ITSELF TEST CANNOT CATCH THAT CLASS**, BECAUSE **THE CONTROL DOES NOT
CARRY THE PAYLOAD -- SO THE CONTROL'S STABILITY SAYS NOTHING ABOUT WHETHER THE DIFFERENCE IS THE
ECHO.**

**THE COMPLETE TEST CLASSIFIES EVERY DIFFERING REGION, AND IT IS THREE PARTS:**

  1. **THE ECHO REGION -- the region's differing characters are a SUBSET of the two payloads'
     differing characters.**  **A BOOLEAN PAIR DIFFERS IN EXACTLY ONE CHARACTER, SO THIS SET IS
     TINY AND KNOWN, AND THE TEST IS INDEPENDENT OF HOW THE ECHO IS ENCODED.**
  2. **THE NOISE REGION -- the region's differing characters are also in the diff between TWO
     IDENTICAL CONTROLS.**  **THAT IS THE HOST'S OWN PER-REQUEST VALUE (A CACHE-BUSTER, A NONCE, A
     CORRELATION ID), AND IT IS NOT EVIDENCE OF ANYTHING.**
  3. **THE UNKNOWN REGION -- neither.**  **THAT IS THE ONLY KIND OF REGION THAT IS A CANDIDATE.**

**AND THE VERDICT IS:  IF EVERY REGION IS AN ECHO REGION OR A NOISE REGION, IT IS AN ECHO.  IF ANY
REGION IS UNKNOWN, IT IS A DIFFERENTIAL AND IT IS LOOKED AT BY HAND.**

**WHY THIS IS BETTER THAN EVERYTHING ELSE:  IT IS A MEASUREMENT OF WHAT ACTUALLY DIFFERS, NOT A
GUESS ABOUT HOW THE ECHO IS ENCODED.**  **THE LIST-BASED NORMALISER IS A GUESS; THIS IS A
MEASUREMENT.  **AND THE NOISE REGION IS FOUND AUTOMATICALLY -- NO LIST OF PER-REQUEST IDENTIFIERS
NEEDS TO BE MAINTAINED, BECAUSE THE CONTROL MEASURES THE NOISE DIRECTLY.**

### L-SCOPE-LIST — AUDIT THE HOST LIST AGAINST A FRESH RESOLUTION BEFORE CLAIMING ESTATE-WIDE COVERAGE

**THE ESTATE SWEEP RAN OVER `full_live.txt` (27 826 NAMES, 6 826 IN SCOPE).  THE AUDIT RESOLVED
THE FRESH HARVEST'S 61 656 NAMES (18 902 LIVE) AND COMPARED EVERY ONE WITH THE CORPUS:  203 LIVE
HOSTS WERE MISSING, 38 OUT OF SCOPE, AND 165 IN SCOPE AND NEVER SWEPT.**

**SO THE ESTATE-WIDE CLAIM WAS 6 826 OF ~6 991 -- A 2.4 % HOLE THAT NOBODY MEASURED.**  **A CORPUS
FILE IS A SNAPSHOT OF ONE SESSION'S ENUMERATION, AND THE ENUMERATION IS NEVER FINISHED.**

**THE AUDIT IS CHEAP (ONE DoH RESOLUTION PER NAME, PARALLEL) AND IT IS THE DIFFERENCE BETWEEN "THE
CLASS IS CLOSED ESTATE-WIDE" AND "THE CLASS IS CLOSED ON THE LIST I HAPPENED TO HAVE."**

### L-LINEARDIFF — the same, for the triage side

**`difflib.SequenceMatcher(..., autojunk=False)` ON TWO 60 KB HTTP BODIES IS QUADRATIC.**  **THE
TRIAGE OF 38 CANDIDATES RAN FOR OVER AN HOUR ON EIGHT CORES AND WAS KILLED.**  **THE FIX IS O(n):
STRIP THE COMMON PREFIX AND THE COMMON SUFFIX, AND SPLIT ONLY THE SMALL MIDDLE.**  **A DIFF THAT
TAKES AN HOUR PER CANDIDATE IS NOT A TRIAGE, IT IS A HANG — AND A TRIAGE THAT CANNOT FINISH
PRODUCES NO VERDICT AT ALL, WHICH IS THE SAME FAILURE AS A HARNESS THAT PRINTS A CLEAN ZERO.**

### L-QUOTEINERT — "THE VALUE IS SERVED AS A DOCUMENT" IS NOT "THE VALUE IS EXECUTED"

**THE TRIAGE TRAP:  A FINDING CLAIMS THAT A CUSTOMER-SUPPLIED VALUE IS SERVED AS EXECUTABLE
JAVASCRIPT, AND THE TRIAGER READS THE SERVED DOCUMENT AND FINDS THE VALUE IN **DOUBLE QUOTES** --
WHICH MEANS IT IS LITERAL TEXT AND THE WHOLE FINDING FALLS.**

**THE MEASURED CASE:  `VITE_APP_ORG_NAME: "${orgName}",` -- EIGHT TENANTS STORED THE LITERAL
PLACEHOLDER.  **A TEMPLATE EXPRESSION NEEDS BACKTICKS.**  **THE INJECTION PATH WAS OPEN (THE
FILE IS `application/javascript`, LOADED BY A `<script src>`, WITH **NO CSP**) -- BUT THE VALUE AS
SERVED WAS INERT.**

**THE FOUR-QUESTION TRIAGE GATE:**
  1. **HOW IS THE VALUE QUOTED IN THE SERVED DOCUMENT?  READ IT VERBATIM.**  **DOUBLE QUOTES ->
     INERT.  BACKTICKS -> LIVE.  A JSON STRING -> INERT UNLESS THE PRODUCER ESCAPES THE QUOTE.**
  2. **WHO GENERATED THE DOCUMENT, AND DOES IT ESCAPE?**  **IF IT IS A TEMPLATE OR A CONCATENATION
     WITH NO ESCAPING, A CUSTOMER-CONTROLLED VALUE IS A REAL BREAKOUT CANDIDATE.**
  3. **IS THERE A SINK?**  **THE VALUE MUST BE **RENDERED** SOMEWHERE.  **AN EXPORTED VALUE IS NOT
     A SINK.**  **AND THE RENDERING IS IN THE TEMPLATES AND IN THE LAZY CHUNKS, WHICH ARE IN THE
     SOURCE MAP AND THE CHUNK LIST -- NOT IN THE ENTRY BUNDLE.**
  4. **CAN A REAL VALUE EXERCISE IT?  (SEE `L-BREAKOUTDATA`.)**

**AND THE MIRROR READING, WHICH IS HOW THE LEAD WAS FOUND AT ALL:  **A `${...}` INSIDE STORED DATA
IS A POINTER TO THE PRODUCER.**  **EITHER IT IS A GENERATION BUG IN THE PRODUCER -- WHICH IS A
DATA-QUALITY OBSERVATION AND OFTEN THE ONLY FINDING -- OR IT IS A LIVE TEMPLATE EXPRESSION, IN
WHICH CASE THE PRODUCER EVALUATES CUSTOMER-CONTROLLED DATA AND THE FINDING IS SERIOUS.**

### L-BREAKOUTDATA — A MISSING ESCAPE IS NOT A FINDING UNTIL A REAL VALUE EXERCISES IT

**THE TRIAGE GATE THAT KILLS THE MOST FALSE POSITIVES IN THIS CLASS:  **SHEER THE STORED DATA
BEFORE CALLING THE DEFECT LIVE.**

**THE MEASURED CASE:  THE FLEET HELD **151 DISTINCT CUSTOMER-SUPPLIED LEGAL NAMES**, AND EXACTLY
**ONE** CARRIED AN HTML METACHARACTER:  `&` IN `"Meleghy & Cie. Automotive GmbH"`.  **AN
AMPERSAND IS NOT A BREAKOUT.  **AND THE REQUEST-INFLUENCE TEST HELD:  NO HEADER AND NO QUERY
PARAMETER REACHED THE FIELD.**

**THE GATE, IN THREE STEPS:**
  1. **SHEER THE FLEET.**  **COLLECT THE ACTUAL STORED VALUES AND COUNT THE ONES THAT CARRY THE
     BREAKOUT CHARACTER.**  **IF NONE DOES, THE DEFECT IS **LATENT**, NOT LIVE.**
  2. **CAN ANY REQUEST PATH CHANGE THE VALUE?**  **IF THE VALUE IS STORED DATA AND NO REQUEST
     INFLUENCES IT, THEN THE ATTACKER NEEDS AN ACCOUNT THAT WRITES IT -- AND THAT IS A PREREQUISITE
     THAT MUST BE **ESTABLISHED**, NOT ASSUMED.**
  3. **AND IF THE WRITE PATH CANNOT BE ESTABLISHED, THE HONEST VERDICT IS A **CLOSURE**, NOT A
     REPORT** -- WITH THE MEASUREMENT RECORDED SO THE NEXT SESSION DOES NOT RE-OPEN IT.**

**THE GENERAL RULE:  **A MISSING ESCAPE WITH NO EXPLOITABLE INPUT IS A HARDENING OBSERVATION.  **A
MISSING ESCAPE WITH AN EXPLOITABLE INPUT IS A FINDING.  **THE DIFFERENCE IS THE DATA, AND THE
DATA MUST BE MEASURED.**

### L-PAIRMATRIX — WHEN A BINDING BETWEEN TWO VALUES IS THE QUESTION, A SINGLE CROSSED REQUEST IS
NOT THE TEST

**THE TRIAGE TRAP:  A SINGLE CROSSED REQUEST SAYS SOMETHING AMBIGUOUS, AND THE AMBIGUITY GETS
REPORTED AS A FINDING.**

**THE MEASURED CASE:  EVERY TENANT OF A MULTI-TENANT PLATFORM PUBLISHED ITS OWN OIDC `client_id`
AND ITS OWN `redirect_uri`, ALL TENANTS PROXIED THE SAME REALM, AND A PRIOR REPORT HAD ALREADY
PROVED THE REALM'S **ALIAS SET** WAS NOT TENANT-SCOPED.  **THE HYPOTHESIS WAS GOOD:  IF A
TENANT'S CLIENT IS NOT BOUND TO ITS OWN ORIGIN, A TENANT CAN COMPLETE AN AUTHORIZATION_CODE FLOW
FOR ANOTHER TENANT'S CLIENT AND RECEIVE THAT TENANT'S DATA.**  **THE FIRST MEASUREMENT WAS 42x
`200` AND 78x `400` -- AMBIGUOUS.**

**THE MATRIX THAT RESOLVED IT -- 3 x 184 x 3 = 1 656 REQUESTS:**

| the cell | the first half | the second half | the verdict |
|---|---|---|---|
| **C2** | **A's own client** | **B's origin** | **552/552 -> `400 invalid redirect_uri`** |
| **C3** | B's client | B's origin | 303 accepted |
| **C4** | B's client | A's origin | 552/552 -> `400` |
| the control | a bogus client | anything | `400 invalid client` |
| the control | the tenant's own | the tenant's own | `200` |

**THE AMBIGUITY WAS THE BENIGN CASE:  **THE REALM SERVES THE LOGIN PAGE FOR ANY VALID PAIR,
**WHATEVER TENANT'S PROXY THE REQUEST CAME THROUGH**.  **THE PROXY HOST IS NOT THE BOUNDARY;  THE
BACKEND'S OWN REGISTRATION IS.**

**THE GATE:  **WHEN THE QUESTION IS "IS VALUE A BOUND TO VALUE B",  MEASURE THE MATRIX OF (A, B),
NOT THE SINGLE CROSSED CELL.  **AND READ THE ERROR TEXT -- "invalid redirect_uri" AND "invalid
client" ARE DIFFERENT VERDICTS AND THEY ARE THE PROOF OF WHICH CHECK FIRED.**

### L-FLEETDELTA — A FLEET GROWS, AND A REPORT'S HOST LIST IS A SNAPSHOT

**THE TRIAGE TRAP:  A NEW FINDING NAMES A HOST THAT A PRIOR REPORT OF THE SAME CLASS ALSO COVERS,
AND THE TRIAGER CLOSES IT AS A DUPLICATE -- OR THE HUNTER FILES IT AND IT IS CLOSED AS ONE.**

**THE ARITHMETIC IS THE ONLY ANSWER, AND IT IS CHEAP:**

| | the count |
|---|---|
| the prior report's host set | 149 |
| the same fleet, measured today | **202 of 202** |
| **the DELTA** | **+53 TENANTS** |

**THE GATE:  **COMPUTE `|new_hosts − prior_hosts|` EXPLICITLY, AND SAY SO IN THE REPORT.**  **AND
RE-MEASURE THE FLEET RATHER THAN TRUSTING THE OLD NUMBER -- THE OLD NUMBER IS A SNAPSHOT OF ONE
DAY'S ENUMERATION.**

**AND THE MEASUREMENT MUST BE HONEST ABOUT ITS OWN BOUNDS:  **THE MAP'S HASH IS **PER TENANT**,
SO THE MAP NAME IS DISCOVERED FROM EACH TENANT'S OWN `index.html` AND NEVER GUESSED;  THE READ IS
**BOUNDED TO A `Range` REQUEST** (202 UNBOUNDED READS OF A 2.6 MB MAP WOULD MOVE 525 MB);  AND
**ONE MAP PER DISTINCT BUILD IS READ IN FULL** TO PROVE `sourcesContent` RATHER THAN ASSUME IT --
BECAUSE A MAP'S KEY ORDER PUTS THE GIANT `mappings` STRING FIRST, SO A HEAD OR MIDDLE PROBE CANNOT
PROVE `sourcesContent` AT ALL.**

### L-ZEROSWEEP — A CLEAN ZERO FROM A SWEEP MUST BE CHECKED AGAINST A KNOWN-GOOD REQUEST

**THE TRIAGE TRAP:  A HARNESS PRINTS A CLEAN ZERO, AND THE ZERO IS BELIEVED, AND THE ZERO IS
VOID.**

**THE MEASURED CASE:  THE CHUNK SWEEP FETCHED **0 OF 452 CHUNKS** -- A PERFECT ZERO -- BECAUSE
`host = url.split('/', 1)[0]` WAS APPLIED TO A VALUE THAT WAS **ONLY A PATH**, AND THE FIRST
ELEMENT OF A PATH IS THE EMPTY STRING.**  **THE FIX WAS ONE LINE, AND THE 454 CHUNKS ARE WHAT
PROVED THE APPLICATION'S SENSITIVE FIELD IS **NEVER RENDERED** -- THE FINDING THE HUNT WAS AFTER.**

**THE GATE:  **EVERY SWEEP THAT PRINTS A ZERO MUST BE RUN ONCE AGAINST A REQUEST KNOWN TO
ANSWER.**  **IF IT PRINTS ZERO THERE, THE ZERO IS VOID.**  **AND THE DEFECTS THAT PRODUCE CLEAN
ZEROS ARE THE DANGEROUS KIND, BECAUSE THEY LOOK LIKE A RESULT.**

**THE FOUR THIS HUNT HAS NOW FOUND:  (i) A URL BUILT BY SPLITTING A PATH;  (ii) A STATUS-0 RETURN
THAT PRINTS A CLEAN ZERO;  (iii) A RESPONSE-BODY WINDOW TOO SMALL TO HOLD THE MARKER;  (iv) A
VERDICT HELPER THAT CAN FIRE ON THE CONTROL.**

### L-ERRISERROR — AN ERROR SIGNATURE MUST REQUIRE AN *ERROR* SHAPE, AND A SCHEMA DOCUMENT
DESCRIBING ITS OWN BACKING STORE IS THE WORST FALSE POSITIVE

**THE TRIAGE TRAP:  A DBMS-SIGNATURE REGEX MATCHES THE WORD "PostgreSQL" IN A TYPE DESCRIPTION
AND THE CANDIDATE IS REPORTED AS A SQL ERROR IN A `200`.**

**THE MEASURED CASE:  A GITLAB GRAPHQL SCHEMA CONTAINED "Instance wide usage data for events stored
in either PostgreSQL (default) or ClickHouse (when configured)" -- AND THE SIGNATURE FIRED ON IT.**

**THE GATE:  **THE SIGNATURE MUST DEMAND THE ERROR'S SHAPE -- THE COLON, THE PUNCTUATION, THE
PHRASE THAT ONLY APPEARS IN AN ERROR STRING:**
```
sql syntax error | syntax error at or near | unclosed quotation | PSQLException: |
BadSqlGrammar | SQLGrammarException | SQLException: | Invalid column name |
Unknown column | Undefined table | relation "..." does not exist | could not determine data type |
SQLITE_ERROR | ORA-\d{5} | MySQLSyntaxErrorException | com\.mysql\.jdbc\.exceptions
```
**A PRODUCT NAME, A STORAGE-ENGINE NAME OR A SENTENCE IN A DESCRIPTION IS NOT AN ERROR.  **AND
THE SIGNATURE MUST ALSO BE PROVEN ON THE CONTROL, BECAUSE A SIGNATURE THAT FIRES ON A CLEAN REQUEST
IS A PATTERN AND NOT A SIGNAL.**

### L-SCOPEOFZERO — "0 DIFFERENTIALS" MUST BE STATED IN THE UNITS THE TEST WAS IN

**THE TRIAGE TRAP:  A REPORT (OR A CLOSURE NOTE) SAYS "0 SQLi ACROSS 109 216 REQUESTS", AND THE
TRIAGER ACCEPTS IT, AND THE 109 216 WERE **ALL SENT AT THE ROOT PATH**, WHERE A SINGLE-PAGE
APPLICATION READS NOTHING.**

**THE MEASURED CASE:  **THE SWEEP SENT `/?name=<PAYLOAD>` ON EVERY HOST.  **AN SPA SERVES THE SAME
SHELL FOR EVERY PATH AND EVERY QUERY STRING, SO EVERY ONE OF THOSE 109 216 REQUESTS ESTABLISHED
ONLY THAT **THE ROOT DOCUMENT IS PARAMETER-INSENSITIVE** -- WHICH IS AN SPA'S NATURE.**

**THE GATE, IN THREE QUESTIONS, AND THEY MUST ALL BE ANSWERABLE FROM THE RESULT FILE:**
  1. **AT WHAT PATH WAS THE PAYLOAD SENT?**  **"AT THE ROOT" AND "AT THE APPLICATION'S OWN API
     PATH" ARE DIFFERENT TESTS AND THE SECOND IS THE ONE THAT MEANS SOMETHING.**
  2. **HOW MANY OF THE PAIRS WERE **ADJUDICATED** -- COMPARED, WITH A STABLE CONTROL?**  **NOT HOW
     MANY REQUESTS WERE SENT.**
  3. **HOW MANY OF THE PAIRS WERE AGAINST AN ENDPOINT THAT **ACTUALLY EXISTS**?**  **A NEGATIVE
     AGAINST A 404 SHELL OR A 401 GATE IS VACUOUS, AND IT MUST BE COUNTED AS VACUOUS.**

**THE HONEST FORM OF THE CLAIM:  **"0 DIFFERENTIALS ACROSS **3 689 ADJUDICATED PAIRS AT 59 REAL
ENDPOINTS OVER 65 HOSTS**, PLUS **N** AT THE MINED NAMES ON THE DEEP ENDPOINTS" -- AND **"6 101
PAIRS WERE VOID (the control varies by itself), 145 HOSTS WERE UNREACHABLE (blocked at the
control), AND 1 345 WERE WAF-BLOCKED."****

**THE GENERAL RULE:  **A COUNT IS NOT A COVERAGE STATEMENT.  **A COUNT PLUS THE UNIT IT WAS
MEASURED IN IS.**

### L-VACUOUSZERO — A ZERO AGAINST A SURFACE THAT READS NOTHING IS NOT A CLOSURE

**THE TRIAGE TRAP:  A SWEEP PRINTS A CLEAN ZERO, THE ZERO IS READ AS A CLOSURE, AND THE SURFACE
WAS ONE THAT COULD NOT HAVE PRODUCED A DIFFERENTIAL.**

**THE MEASURED CASE, IN TWO SHAPES:**
  * **THE VACUOUS PATH.**  **A PREFIX-LEVEL ENDPOINT LIST (`/api`, `/api/v1`, `/api/v2`) RESOLVED BY
    A PREFIX PROBE CONTAINS **PREFIXES, NOT ENDPOINTS**.  **AND WHEN THE SWEEP'S OWN NAMES WERE PUT
    ON THEM:  **1 554 PAIRS, 100 % "NO EFFECT"** -- AND OF THE 398 PAIRS AGAINST A `200`, THE
    ENDPOINTS WERE `/health`, `/openapi.json`, `/docs`, `/.well-known/openid-configuration` AND
    `/index.html` -- **NOT ONE A DATA API.**  **A 100 % VACUITY RATE IS THE SIGNATURE OF A SURFACE
    THAT CANNOT ANSWER.**
  * **THE VACUOUS CARRIER.**  **A PARAMETER SENT AT THE ROOT OF AN SPA IS READ BY NOTHING** (see
    `L-SCOPEOFZERO` above).

**THE GATE:  **A NEGATIVE IS ONLY A CLOSURE IF THE SURFACE **COULD HAVE** ANSWERED DIFFERENTLY.**
**AND THE PROOF THAT IT COULD HAVE IS THE CONTROL:  **TWO DIFFERENT BENIGN VALUES MUST PRODUCE
DIFFERENT ANSWERS BEFORE THE INJECTION PAIR IS EVEN SENT.**  **IF THEY DO NOT, THE PARAMETER NEVER
REACHED A FILTER, AND THE NEGATIVE IS VACUOUS BY CONSTRUCTION.**

**AND THE TELL:  **IF THE VACUITY GUARD FIRES ON **EVERY** REQUEST, THE SWEEP IS WRONG, NOT THE
TARGET.**

### L-UNREACHABLE — REPORT THE COVERAGE IN FOUR BUCKETS, NEVER IN TWO

**THE TRIAGE TRAP:  "147 HOSTS WERE EXCLUDED AS WAF" READS AS "147 HOSTS WERE CONSIDERED AND
FOUND NOTHING".  **IN THE MEASURED CASE, **117 OF THE 147 ANSWERED `403` OR `418` ON THE
**CONTROL** TOO** -- 77 x `403` AND 40 x `418` -- **SO THEY WERE **UNREACHABLE**, NOT UNTESTED, AND
ONLY **30** HAD A REAL APPLICATION CONTROL.**

**THE FOUR BUCKETS, AND EVERY CLOSURE MUST REPORT ALL FOUR:**
| the bucket | the meaning |
|---|---|
| **the ADJUDICATED PAIRS** | a control and a pair were actually compared |
| **the VOID PAIRS** | the control varies by itself, so the pair was never comparable |
| **the UNREACHABLE HOSTS** | the control is blocked too |
| **the WAF-BLOCKED HOSTS** | the control is normal and the payload is blocked |

**AND THE CONSEQUENCE:  **"0 DIFFERENTIALS OVER 109 216 REQUESTS" AND "0 DIFFERENTIALS OVER 3 689
ADJUDICATED PAIRS" ARE NOT THE SAME CLAIM, AND ONLY THE SECOND IS A CLOSURE.**  **AND A TRIAGER
WHO ASKS "HOW MANY PAIRS WERE ACTUALLY COMPARED?" SHOULD NOT HAVE TO READ THE HARNESS TO ANSWER.**

### L-ADJUDICATORNOTWEAKER — RE-ADJUDICATE EVERY CANDIDATE WHEN THE ADJUDICATOR CHANGES

**THE TRIAGE TRAP:  A CANDIDATE IS RE-EXAMINED BY HAND, IT IS WRITTEN UP AS AN ECHO, IT IS THEN
MACHINE-ADJUDICATED BY AN ARBITER, AND THE ARBITER'S NOISE LIST IS **WEAKER** THAN THE DETECTOR
THAT PRODUCED IT -- SO THE ARBITER CANNOT REPRODUCE THE DETECTOR'S OWN READING OF "NOISE".**

**THE MEASURED CASE:  **THE ARBITER CARRIED **FIVE** NOISE PATTERNS AND THE DETECTOR CARRIED
**SEVENTEEN** -- **AND THE TWELVE MISSING ONES INCLUDE THE CLOUDWAF "FALSE ALARM ID" AND THE 418
BLOCK PAGE'S PER-REQUEST IFRAME FRAGMENT, WHICH ARE **THE WHOLE** OF THE "DIFFERENTIAL" ON A
CLOUDFRONTED HOST.**

**THE GATE:  **WHEN THE ADJUDICATOR'S LIST CHANGES, **EVERY EXISTING CANDIDATE MUST BE RE-JUDICATED
-- AND THE COUNT OF CANDIDATES THAT DISAPPEAR IS THE MEASURE OF HOW BAD THE OLD ADJUDICATOR WAS.**
**AND THE ARBITER'S LIST MUST BE THE **UNION** OF EVERY LIST ANY DETECTOR USES, BECAUSE **THE
ADJUDICATOR MUST NEVER BE WEAKER THAN THE DETECTOR**.**

**AND THE CHEAPER TEST, WHICH NEEDS NO LIST AT ALL:  **SEND THE SAME REQUEST TWICE AND DIFF IT.**
**IF THE DIFFERING REGION MOVES OR ITS CONTENT CHANGES BETWEEN TWO IDENTICAL REQUESTS, IT IS
NOISE.**

### L-MINERQUALITY — A MINED NAME THAT WAS NEVER SENT IS A GAP IN THE MINER, NOT IN THE COVERAGE

**THE TRIAGE TRAP:  A CLOSURE CLAIMS "THE APPLICATION'S OWN 313 MINED PARAMETER NAMES WERE SENT".
**THE MEASURED CASE:  **THE MINER PRODUCED 586 NAMES, BUT **145 WERE ONE OR TWO CHARACTERS** (`e`,
`a`, `c`, `n`) **-- THE PRODUCT OF A REGEX MATCHING JS OBJECT-LITERAL KEYS -- AND 206 WERE
ARRAY-INDEX NOTATION**, **LEAVING 234 REAL-LOOKING AND ONLY **34** SQL-REACHABLE.**  **AND `keep[:26]`
SILENTLY DROPPED 262 MORE.**

**THE GATE:  **BEFORE A MINED SET IS CLAIMED AS COVERAGE, PUBLISH THE SET'S QUALITY:  **HOW MANY,
HOW MANY ARE REAL-LOOKING, HOW MANY ARE SQL-REACHABLE, AND HOW MANY WERE ACTUALLY SENT.**  **AND
THE FILE-NAME TRAP:  **THE MINER WROTE `*_sf.json` AND THE SWEEP READ `*.json` -- A **2-BYTE
`{}`** -- SO EVERY HOST RECEIVED ONLY THE GENERIC NAMES AND **THE DISTINCT PARAMETER SET OVER ALL
704 ROWS WAS **ONE**.**

**THE GENERAL RULE:  **NEVER TRUST THAT A FILE THE HARNESS READS CONTAINS WHAT THE HARNESS
PROMISES.  **ASSERT ON THE CONTENT, AND MAKE THE DISTINCT PARAMETER SET COUNT PART OF THE OUTPUT.**

### L-SCOPEOFZERO — THE FOUR BUCKETS, AND THE FIFTH ONE THAT IS NOT A NEGATIVE

**⚠ CORRECTED IN PLACE (2026-11-30):  **THE "IGNORED" BUCKET **MUST NOT BE A SKIP.**  **A LOCAL
KNOWN-VULNERABLE ENDPOINT SHOWED THAT **AN EXACT-MATCH LOOKUP MISSES ON BOTH BENIGN VALUES**, SO
THE "IGNORED" TEST FIRES ON AN INJECTABLE PARAMETER.  **SO THE BUCKET IS A **LABEL** ON THE ROW
("THIS VALUE MATCHES NOTHING"), AND **THE INJECTION PAIR IS ALWAYS SENT.**

**THE TRIAGE TRAP:  **A CLOSURE SAYS "0 DIFFERENTIALS ACROSS 354 SURVIVORS", AND EVERY ONE OF
THOSE 354 WAS **NOT** A DIFFERENTIAL AT ALL -- IT WAS **THE SAME DOCUMENT WITH ITS KEYS IN A
DIFFERENT ORDER**, OR **THE SAME PAGE WITH A DIFFERENT PER-REQUEST NONCE.**

**THE MEASURED CASE, IN TWO SHAPES:**
  * **THE JSON KEY ORDER.**  **20 IDENTICAL REQUESTS -> **4** DISTINCT RAW BODIES, **1** DISTINCT
    CANONICAL BODY.  **ONLY 24 % OF THE 190 PAIRS OF IDENTICAL REQUESTS AGREED RAW.**
  * **THE PER-REQUEST NONCE.**  **8 IDENTICAL GETS -> **8** DISTINCT RAW BODIES AND **64** DIFFERING
    REGIONS, ALL RANDOM HEX.**

**AND THE DECISIVE FACT, WHICH IS THE CHEAPEST TEST IN THE WHOLE CLASS:  **THE INJECTED PAYLOAD
APPEARED IN **0** OF THE 354 BODIES.**  **IF THE VALUE NEVER APPEARS IN THE OUTPUT, THE OUTPUT IS
NOT REFLECTING IT, AND THE DIFFERENCE IS THE HOST'S OWN NOISE.**

**THE FIVE BUCKETS, AND EVERY CLOSURE MUST REPORT ALL FIVE:**
| the bucket | the meaning |
|---|---|
| **ADJUDICATED** | a stable surface, the control and the pair compared |
| **IGNORED** | two benign values give the same document, so **the parameter reaches no filter** -- **not a negative about SQLi** |
| **VOID** | the two identical controls differ, so the surface is not byte-stable |
| **UNREACHABLE** | the control is blocked too |
| **WAF-BLOCKED** | the control was the application and the payload was blocked |

**AND THE GATE:  **BEFORE THE INJECTION PAIR, ASK WHETHER THE SURFACE IS BYTE-STABLE, BY REQUESTING
THE CONTROL TWICE.**  **IF THE TWO IDENTICAL CONTROLS DIFFER, **NO PAIR ON THAT SURFACE CAN BE
ADJUDICATED** -- AND A TRIAGER WHO ASKS "HOW MANY PAIRS WERE ACTUALLY COMPARED?" MUST NOT HAVE TO
READ THE HARNESS TO ANSWER.**

### L-SELFTEST — a harness that prints a zero must be shown to see a difference first

**THE TRIAGE TRAP:  **THE FIXED HARNESS PRINTS A PERFECT ZERO, AND THE ZERO IS READ AS A CLOSURE --
WHILE THE HARNESS'S OWN STRIPPER COULD HAVE BEEN SO AGGRESSIVE THAT IT WOULD CALL **EVERY**
CANDIDATE AN ECHO.**

**THE MEASURED CASE:  **THE HARNESS'S ECHO STRIPPER USED A **SET** OF THE PAYLOAD'S SPELLINGS, AND
A SET HAS **NO ORDER** -- **SO THE SHORT MARKER FORM WAS SOMETIMES STRIPPED BEFORE THE FULL
PAYLOAD FORM, WHICH DESTROYED THE FULL FORM'S MATCH AND LEFT THE PAYLOAD'S TAIL BEHIND, WHICH READ
AS A DIFFERENTIAL.**  **THE FIX WAS ONE LINE (`sorted(..., key=len, reverse=True)`).**

**THE GATE:  **A HARNESS THAT PRINTS A ZERO MUST BE RUN ON AN INPUT KNOWN TO DIFFER -- **AND THE
SELF-TEST MUST INCLUDE THE HARD CASE:  **A REAL VALUE DIFFERING **WHILE THE PAYLOAD IS ALSO
ECHOED** -> THE VERDICT MUST BE `DIFFERENTIAL`.**  **A STRIPPER THAT IS TOO AGGRESSIVE TURNS EVERY
CANDIDATE INTO AN ECHO, AND THE SWEEP PRINTS A BEAUTIFUL ZERO.**

**AND THE ORDERING RULE:  **ANY "REMOVE EVERY SPELLING OF X" STEP MUST HAVE A DETERMINISTIC ORDER,
AND THE ORDER MUST BE **LONGEST-FIRST** -- BECAUSE THE SPELLINGS ARE NESTED INSIDE EACH OTHER.**

### L-SCOPEOFZERO — THE SHAPE OF THE BOOLEAN PAIR IS PART OF THE SCOPE OF THE ZERO

**THE TRIAGE TRAP:  **A CLOSURE SAYS "0 DIFFERENTIALS ACROSS 13 652 TIMING ROWS AND 3 689 ADJUDICATED
PAIRS", AND EVERY ONE OF THOSE PAIRS USED **ONE** BOOLEAN SHAPE -- `X' AND '1'='1` AGAINST
`X' AND '1'='2` -- **WHICH CANNOT DIFFER ON AN EXACT-MATCH OR NUMERIC PARAMETER AT ALL.**

**THE MEASURED CASE, AGAINST A LOCAL KNOWN-VULNERABLE ENDPOINT (`?artist=` ON A NAIVE SQLITE
CONCATENATION):**
| the shape | the first half | the second half | the result |
|---|---|---|---|
| **THE STRING-AND SHAPE** | `Sq7Z' AND '1'='1` -> 35 bytes | `Sq7Z' AND '1'='2` -> 35 bytes | **IDENTICAL -- AND THE INJECTION IS RIGHT THERE** |
| **THE STRING-OR SHAPE** | `Sq7Z' OR '1'='1` -> **88 bytes** | `Sq7Z' OR '1'='2` -> 35 bytes | **DIFFERENTIAL -- THE INJECTION FOUND** |

**SO THE GATE, IN ONE QUESTION:  **CAN THE PAIR ACTUALLY DIFFER IN THE CONTEXT IT WAS SENT IN?**
**AND THE THREE SHAPES A CLOSURE MUST NAME:**
  1. **THE STRING-AND SHAPE** -- `X' AND '1'='1` / `X' AND '1'='2`.
  2. **THE NUMERIC-AND SHAPE** -- `1 AND 1=1` / `1 AND 1=2`.
  3. **THE STRING-OR SHAPE** -- `X' OR '1'='1` / `X' OR '1'='2`.

**AND THE CONSEQUENCE:  **A ZERO MEASURED WITH ONE SHAPE IS NOT A CLOSURE -- IT IS A MEASUREMENT OF
ONE SHAPE, AND THE CLOSURE MUST SAY SO.**  **AND THE COST IS BOUNDED, BECAUSE **THE LADDER STOPS AT
THE FIRST DIFFERENTIAL** -- TWO EXTRA REQUESTS PER (HOST, PARAMETER), NOT TWELVE.**

### L-VACUITYLABEL — a gate that can produce a false negative is the most dangerous kind of gate

**THE TRIAGE TRAP:  **A HARNESS SENDS TWO BENIGN VALUES AND **SKIPS** THE INJECTION PAIR WHEN THEY
MATCH -- **AND ON AN EXACT-MATCH LOOKUP BOTH ARBITRARY VALUES MISS, SO THE PARAMETER IS REPORTED AS
"REACHING NO FILTER" WHILE IT IS INJECTABLE.**  **THE SWEEP THEN PRINTS A BEAUTIFUL ZERO.**

**THE MEASURED CASE:  **THE HUNT'S OWN CORRECTED HARNESS DID EXACTLY THIS, AND THE **LOCAL
KNOWN-VULNERABLE ENDPOINT** WAS THE THING THAT CAUGHT IT.**

**THE GATE:  **A MEASUREMENT MAY **LABEL** A ROW; IT MAY NOT **SKIP** A TEST.  **AND THE LABEL
MUST BE NAMED FOR WHAT IT SHOWS:  **"THIS VALUE MATCHES NOTHING" -- NOT "THE PARAMETER IS
INERT", BECAUSE THE MEASUREMENT CANNOT SUPPORT THE SECOND CLAIM.**

**AND THE GENERAL RULE:  **A GATE THAT CAN PRODUCE A FALSE NEGATIVE IS THE MOST DANGEROUS KIND OF
GATE, BECAUSE IT MAKES THE SWEEP PRINT A CLEAN ZERO.  **WHEN A GATE IS UNDER DOUBT, MAKE IT A
LABEL.**

### L-SCOPEOFZERO — THE SHAPE OF THE BOOLEAN PAIR IS PART OF THE SCOPE OF THE ZERO

**SEE `hunt-sqli`'s `L-SHAPELADDER`.**

**THE ONE-LINE VERSION:  **A CLOSURE MUST NAME THE BOOLEAN SHAPES IT USED, AND A ZERO MEASURED
WITH ONE SHAPE IS A MEASUREMENT OF ONE SHAPE, NOT A CLOSURE.  **`X' AND '1'='1'` AGAINST
`X' AND '1'='2'` **CANNOT DIFFER ON AN EXACT-MATCH OR NUMERIC PARAMETER** -- BOTH HALVES MATCH
NOTHING -- **SO THE SHAPES ARE:  THE STRING-AND, THE NUMERIC-AND (`1 AND 1=1`) AND **THE
STRING-OR (`X' OR '1'='1`), WHICH IS THE UNIVERSAL ONE**.

### L-UNSTABLESURFACE — a surface that is not byte-stable manufactures differentials

**THE TRIAGE TRAP:  **A CANDIDATE LIST IS FULL OF "DIFFERENTIALs" THAT ARE **THE SAME DOCUMENT
WITH ITS KEYS IN A DIFFERENT ORDER**, OR **THE SAME PAGE WITH A DIFFERENT PER-REQUEST NONCE.**

**THE MEASURED CASE:  **20 IDENTICAL REQUESTS PRODUCED **4** DISTINCT RAW BODIES AND **1** DISTINCT
CANONICAL BODY -- **ONLY 24 % OF THE 190 PAIRS OF IDENTICAL REQUESTS AGREED RAW.**  **AND 8
IDENTICAL GETS PRODUCED **8** DISTINCT RAW BODIES AND **64** DIFFERING REGIONS, ALL RANDOM HEX.  **AND
THE INJECTED PAYLOAD APPEARED IN **0** OF THE 354 CANDIDATE BODIES.**

**THE GATE:  **THE CHEAPEST DECISIVE TEST IS **"DID THE PAYLOAD APPEAR IN THE OUTPUT AT ALL?"**  **IF
NOT, THE OUTPUT IS NOT REFLECTING IT AND THE DIFFERENCE IS THE HOST'S OWN NOISE.**  **AND THE
STRUCTURAL FIX:  **CANONICALISE (SORT THE JSON KEYS) AND MAKE THE SURFACE'S STABILITY A GATE --
TWO IDENTICAL CONTROLS THAT DIFFER MEAN THE VERDICT IS `UNSTABLE`, A VOID, NOT A DIFFERENTIAL AND
NOT A NEGATIVE.**

### L-STRIPORDER — THE ECHO STRIPPER'S ORDER IS PART OF THE ADJUDICATION

**THE TRIAGE TRAP:  **A HARNESS REMOVES THE PAYLOAD FROM A RESPONSE IN EVERY SPELLING IT COULD HAVE
BEEN ECHOED AS, USING A **SET** -- **AND A SET HAS **NO ORDER**, AND A SHORT FORM APPLIED FIRST
DESTROYS THE MATCH OF A LONGER ONE, LEAVING THE PAYLOAD'S TAIL BEHIND, WHICH READS AS A
DIFFERENTIAL.**

**THE MEASURED CASE:  **THE HUNT'S OWN NEW HARNESS PRODUCED **5** FALSE DIFFERENTIALs THIS WAY.  **THE
FIX WAS ONE LINE:  `sorted(..., key=len, reverse=True)`.**

**THE GATE:  **ANY "REMOVE EVERY SPELLING OF X" STEP MUST HAVE A **DETERMINISTIC ORDER**, AND IT
MUST BE **LONGEST-FIRST**, BECAUSE THE SPELLINGS ARE NESTED INSIDE EACH OTHER.**

### L-SELFTEST — a harness that prints a zero must be shown to see a difference first

**THE TRIAGE TRAP:  **THE FIXED HARNESS PRINTS A PERFECT ZERO, AND THE HARNESS'S OWN STRIPPER OR
GATE COULD HAVE BEEN SO AGGRESSIVE THAT IT WOULD CALL **EVERY** CANDIDATE AN ECHO.**

**THE GATE:  **A HARNESS THAT PRINTS A ZERO MUST BE RUN ON AN INPUT KNOWN TO DIFFER -- **AND THE
SELF-TEST MUST INCLUDE THE HARD CASE:  **A REAL VALUE DIFFERING **WHILE THE PAYLOAD IS ALSO
ECHOED** -> THE VERDICT MUST BE `DIFFERENTIAL`.  **AND THE STRONGEST FORM OF THE PROOF IS **AN
END-TO-END RUN AGAINST A **LOCAL** KNOWN-VULNERABLE ENDPOINT** (A `http.server` BACKED BY SQLITE
CONCATENATING THE PARAMETER INTO THE SQL) -- **BECAUSE A PUBLIC TEST SITE THAT IS UNREACHABLE
ANSWERS `STATUS 0`, **WHICH IS THE "A PROBE THAT RETURNS 0 MAKES THE SWEEP PRINT A COMPLETELY VOID
ZERO" TRAP.**

### L-GENERATORORDER — a generator that truncates from its own marker must be run in ascending order, and nobody should be able to run it out of order

**THE TRIAGE TRAP:  **A DOCUMENT IS BUILT BY SEVERAL SECTION GENERATORS, EACH OF WHICH **TRUNCATES
THE DOCUMENT FROM ITS OWN MARKER TO THE END** AND RE-APPENDS ITS OWN SECTION -- **SO THE SECTIONS
CAN BE REGENERATED IN ANY ORDER.  **AND RUNNING THEM IN THE WRONG ORDER **DELETES THE SECTIONS
THAT FOLLOW** -- **AND THE DELETION IS SILENT, BECAUSE THE GENERATOR PRINTS A SUCCESS LINE.**

**THE MEASURED CASE:  **THE EVIDENCE FILE HAD **31** SECTIONS AND **§21.30 WAS MISSING** AFTER A
FULL "FINALISE" RUN -- **AND THE CAUSE WAS THAT ONE GENERATOR RAN OUT OF ORDER AND TRUNCATED FROM
ITS OWN MARKER, DELETING §21.31 AND §21.32, WHICH A LATER GENERATOR RE-ADDED BUT THE ONE THAT
DELETED THEM DID NOT.**  **AND THE CHECKLIST'S THREE NEW BLOCKS ENDED UP OUT OF NUMERIC SEQUENCE
FOR THE SAME REASON:  **EACH GENERATOR APPENDS ITS OWN AND NOTHING ORDERS THEM.**

**THE FIX, AND IT IS THREE PARTS:**
  * **ONE ASSEMBLER, AND IT IS THE ONLY ENTRY POINT.**  **IT RUNS THE GENERATORS IN ASCENDING
    ORDER, REORDERS THE BLOCKS INTO NUMERIC ORDER, **AND THEN **VERIFIES** THAT THE SECTIONS ARE
    IN ORDER AND THAT NO BLOCK IS DUPLICATED.**
  * **AND THE VERIFICATION IS PART OF THE ASSEMBLER, NOT A SEPARATE STEP** -- **BECAUSE A CHECK
    THAT IS NOT IN THE ASSEMBLER IS A CHECK SOMEBODY WILL SKIP.**
  * **AND THE BLOCK DETECTOR MUST REQUIRE THE HEADER **AT COLUMN 0**:**  **AN INDENTED CONTINUATION
    LINE THAT HAPPENS TO START WITH "AG127)" IS **THE TAIL OF THE PREVIOUS BLOCK**, NOT A BLOCK
    HEADER -- **AND A DETECTOR THAT STRIPS THE LINE FIRST CALLS IT A DUPLICATE AND DELETES A REAL
    ENTRY.**

**THE GENERAL RULE:  **A DOCUMENT THAT IS BUILT BY SEVERAL GENERATORS HAS AN ORDERING
**INVARIANT**, AND THE INVARIANT MUST BE ENFORCED BY THE ONE THING THAT WRITES THE DOCUMENT -- **NOT
BY THE GENERATORS, WHICH CANNOT SEE EACH OTHER.**

### L-SCOPEOFZERO — THE NOISE IS IDENTIFIED BY ITS CONTEXT, AND A RESIDUAL ON AN UNSTABLE SURFACE IS A VOID

**SEE `hunt-sqli`'s `L-NOISESLOT` AND `L-RESIDUALVOID`.**

**THE ONE-LINE VERSION:  **A HOST'S PER-REQUEST VALUE IS IDENTIFIED BY **WHERE** IT IS (THE SAME
PREFIX AND SUFFIX SURROUND IT EVERY TIME), **NOT** BY ITS VALUE (THE CANDIDATE'S COPY IS RANDOM AND
DIFFERENT) **AND NOT** BY A PATTERN (THE SERVICENOW NONCE IS **8** HEX CHARACTERS AND A 16-CHARACTER
RULE MISSES IT).  **AND ON A SURFACE WHOSE TWO IDENTICAL CONTROLS DIFFERED, A RESIDUAL DIFFERENCE
AFTER THE MASKING IS **A VOID, NOT A DIFFERENTIAL** -- **THE SERVICENOW SHELL SHIFTS EVERY OFFSET
WHEN ITS NONCE CHANGES LENGTH.**

### L-SCOPEOFZERO — THE SUMMARY VERDICT MUST AGREE WITH EVERY PART'S VERDICT

**SEE `hunt-sqli`'s `L-VERDICTCONSISTENT`.**

**THE TRIAGE TRAP:  **A ROW READS "ECHO" WHILE ITS OWN DETAIL SAYS "UNSTABLE", BECAUSE THE LOOP'S
FINAL VERDICT OVERWROTE A PART THAT COULD NOT BE ADJUDICATED.  **THE GATE:  **IF ANY PART COULD NOT
BE ADJUDICATED, THE SUMMARY IS **NOT** A NEGATIVE -- **AND THE ASSERTION IS TO PRINT THE VERDICT
AND THE DETAIL TOGETHER AND READ THEM AS ONE SENTENCE.**

**AND THE **FIFTH** INSTANCE,  **MEASURED ON **TWO** REAL ROWS:  **A ROW READS "**DIFFERENTIAL**"
WHILE ITS OWN DETAIL SAYS "**NOT AN INJECTION**",  **BECAUSE A **DOWNGRADE** GATE CHANGED THE
PART'S VERDICT BUT **DID NOT CLEAR** THE RECORDED DIFFERENTIAL.**  **AND THAT IS **THE MOST
DANGEROUS** OF THE FIVE,  **BECAUSE A ROW THAT SAYS "DIFFERENTIAL" IS WHAT A TRIAGER READS FIRST.**

**AND THE RULE:  **A DOWNGRADE MUST **CLEAR** THE RECORDED DIFFERENTIAL**  --  **SO THE ROW'S
VERDICT CAN NEVER DISAGREE WITH ITS OWN SHAPE VERDICTS**  --  **AND THE ASSERTION IS THE SAME
ONE:  **PRINT THE VERDICT AND THE DETAIL TOGETHER AND READ THEM AS ONE SENTENCE.**  **A ROW THAT
SAYS "DIFFERENTIAL" AND "NOT AN INJECTION" IS **SELF-CONTRADICTORY**  --  **AND A SELF-CONTRADICTORY
ROW IS **NOT** A FINDING,  **IT IS A BUG IN THE HARNESS.**

### L-GENERATORORDER — THE ADDENDUM: **MAKE THE GENERATORS ORDER-INDEPENDENT, AND SPLICE THE
SECTIONS FROM FILES**

**SEE THE `L-GENERATORORDER` ABOVE.  **THIS IS THE STRONGER FORM, AND IT WAS MEASURED THE HARD WAY:
**§21.30 AND §27.26 **BOTH VANISHED TWICE** -- **ONCE BECAUSE A GENERATOR TRUNCATED FROM ITS OWN
MARKER TO THE END, AND ONCE BECAUSE THE SECTION HAD NEVER BEEN INSERTED AND WAS THEREFORE APPENDED
AT THE END, OUT OF ORDER.**

**THE THREE-PART FIX:**
  1. **A GENERATOR REPLACES **ONLY** ITS OWN SECTION** -- **THE SPAN FROM ITS MARKER TO THE **NEXT**
     `### ` HEADING AT COLUMN ZERO** -- **AND LEAVES EVERYTHING ELSE EXACTLY WHERE IT IS.**
     **AND THE "NEXT HEADING" IS FOUND BY A RULE THAT REQUIRES THE HEADING AT **COLUMN ZERO**,
     BECAUSE A PARAGRAPH THAT MERELY STARTS WITH `###` INSIDE A PROSE BLOCK IS NOT A HEADING.**
  2. **EVERY GENERATOR ALSO WRITES ITS BLOCK TO **ITS OWN FILE** (`sec_2130.md`, ...).**
  3. **AND THE ASSEMBLER **SPLICES** THOSE FILES INTO THE DOCUMENT **IN ORDER** -- **SO THE ORDER IS
     A PROPERTY OF THE ASSEMBLER AND NOT OF THE RUN ORDER.**

**AND THE POINT OF ALL THREE:  **THE ORDERING INVARIANT MUST NOT BE A TRAP THAT A SINGLE
MIS-ORDERED RUN CAN SPRING.**  **THE FIRST FORM OF THE FIX (THE ASSEMBLER ALONE) STILL LOST TWO
SECTIONS, BECAUSE A GENERATOR RUN **BY HAND**, OR A GENERATOR RUN BY AN OLD SCRIPT, STILL DELETED
ITS NEIGHBOURS.**

**AND THE ESCAPING LESSON, WHICH COST FOUR BROKEN PATCHES IN ONE SESSION:  **A BACKSLASH-N INSIDE
A HEREDOC IS RE-INTERPRETED BY SOMETHING IN THE CHAIN, AND **A PATCH THAT WRITES PYTHON SOURCE MUST
BUILD ITS ESCAPES FROM `chr(92)`** -- **OR, BETTER, **THE PATCH MUST BE WRITTEN AS A FILE AND RUN
AS A FILE**, WHICH IS THE SESSION'S OWN STANDING RULE.**

### L-AUTHVOID — a 401, or a 400 that does not change with the parameter, is a VOID, not a negative

**THE TRAP, AND IT IS THE FINAL FORM OF THE VOID-ZERO TRAP:  **AN INJECTION HARNESS THAT SENDS
ITS PAYLOAD TO AN ENDPOINT AND RECORDS "NO DIFFERENCE" HAS MEASURED **THE AUTH MIDDLEWARE**,
NOT THE PARAMETER.  **THE AUTH MIDDLEWARE ANSWERS 401 BEFORE ANY HANDLER RUNS, SO THE PAYLOAD
NEVER REACHED A QUERY, AND "THE PARAMETER IS NOT INJECTABLE" IS **NOT** WHAT WAS MEASURED.**

**THE TWO SHAPES OF THE VOID, AND THEY MUST BE SEPARATED BY MEASUREMENT:**
  * **A 401** --  THE AUTH GATE IS DOWNSTREAM OF THE PARAMETER PARSE.  **THE PARAMETER WAS NEVER
    REACHED.**
  * **A 400** --  **AND THE 400 IS **THE SAME** FOR EVERY PARAMETER NAME AND EVERY VALUE** --
    THE ENDPOINT REJECTS UNCONDITIONALLY.  **IF THE MESSAGE CHANGES WITH THE PARAMETER, THE
    PARAMETER **IS** BEING READ, AND THE SURFACE IS LIVE.**

**AND THE TRAP INSIDE THE TRAP:  **AN ERROR PAGE THAT ECHOES THE REQUEST URL MAKES EVERY
PARAMETER LOOK LIKE A HIT,  BECAUSE A LONGER PARAMETER NAME MAKES A LONGER BODY.  **SO THE
VERDICT MUST BE **THE `message` FIELD ONLY**,  WITH THE URL ECHO STRIPPED -- **NOT A LENGTH
COMPARISON.**

**AND THE RULE:  **LABEL IT `VOID` -- **NOT `ECHO`, NOT `CLEAN`, NOT "NO VULNERABILITY".**  **A
VOID MEANS THE PARAMETER IS **UNTESTED**,  AND THE RECORD MUST SAY EXACTLY THAT.**

**THE MEASURED CASES THAT PROVED IT:**  **A CONSENT API WHOSE `?serviceId=` AND `?clientId=`
ANSWER 401 ON EVERY DATA ENDPOINT;  AND A CIBA ENDPOINT THAT ANSWERED **400 "Bad Request"** FOR
**31 DIFFERENT PARAMETER NAMES** OVER **GET** AND **POST** --  **ONE SINGLE DISTINCT OUTCOME --
SO THE PARAMETER NAME WAS NEVER THE ISSUE AND THE SURFACE WAS NEVER REACHED.**

### L-BUNDLEONLYHOST — a host that appears ONLY as a `baseUrl` inside another host's bundle is on
no host list and in no corpus

**THE SEAM:  **A MINER THAT EXTRACTS **PATHS** AND **PARAMETER NAMES** FROM A BUNDLE MISSES THE
**HOST** --  AND THE HOST IS OFTEN THE MOST IMPORTANT THING IN THE BUNDLE.**  **AN API HOST THAT
IS NAMED ONLY INSIDE ANOTHER HOST'S JAVASCRIPT IS ON NO SUBDOMAIN LIST,  IS IN NO RECON CORPUS,
AND HAS NEVER BEEN PROBED.**

**THE FIX IS ONE LINE OF MINING:  **EXTRACT THE **ABSOLUTE URLS** FROM EVERY BUNDLE AND DIFF THE
**HOST** SET AGAINST THE KNOWN HOST SET.  **THE NEW HOSTS ARE THE GAP.**

**AND THE MINER MUST READ THE **CLIENT** CODE, NOT ONLY THE ROUTES:  **THE API CALLS ARE OFTEN
NOT ROUTES AT ALL,  BUT **A FETCH CALL WITH A TEMPLATED PATH** --  `` `${base}/admin/cases/${id}` ``
--  WHICH NO ROUTE-SCRAPER SEES.**

**THE MEASURED CASE:  **A NEXT.JS APP NAMED AN ENTIRE API HOST **ONLY** INSIDE ONE CHUNK,  AND
THAT HOST SERVED A NESTJS API WITH **TWO STRING PARAMETERS** ON **GET** --  THE EXACT CONTEXT
WHERE THE BOOLEAN-AND SHAPE IS BLIND AND THE OR SHAPE BITES.**

**AND THE TWO DISCIPLINES THAT KEEP IT HONEST:  **THE NEW HOST IS STILL IN SCOPE-CHECKED BEFORE
ANY REQUEST,  AND A HOST FOUND ONLY IN A BUNDLE IS **CHARACTERISED**, NOT ASSUMED.**

### L-TOKENVALIDATION — when an API is behind a bearer guard, the decisive question is whether the
signature is verified, and a standard set of cases settles it

**AN API THAT VALIDATES **ENTRA** / **AZURE AD** TOKENS CAN BE FORGED IF IT ONLY **DECODES** THE
JWT.**  **AND THE TEST IS CHEAP:  **THIRTEEN FORGINGS,  ONE REQUEST EACH,  AND THE OUTCOME
COUNTED.**

| the case | what it tests |
|---|---|
| `alg: none` | a token with no signature at all |
| `HS256` with a handful of ordinary secrets | the algorithm-substitution probe |
| **`HS256` signed with **THE ISSUER'S OWN JWKS PUBLIC KEY** -- the RS256-to-HS256 confusion, in both the PEM and the raw `n`+`e` encodings, over several keys | the confusion attack that works when the server picks the algorithm from the header |
| a well-formed token with the wrong `aud` | the claim check |

**AND THE ORACLE:  **IF EVERY CASE GIVES **ONE** IDENTICAL RESPONSE,  THE VALIDATION IS SOUND AND
THERE IS NO INFORMATION LEAK.  **IF THE CASES SPLIT INTO TWO OR MORE RESPONSES,  THE VALIDATION
LEAKS HOW FAR IT GOT --  AND THAT LEAK IS ITSELF A FINDING.**

**AND TO GET THE ISSUER'S KEY,  READ THE **MSAL / OIDC CONFIGURATION OUT OF THE BUNDLE**:  THE
CLIENT ID, THE AUTHORITY (WHICH NAMES THE TENANT), AND THE SCOPES.**  **THE TENANT'S JWKS IS
THEN A PUBLIC URL.**

**AND THE DISCIPLINE:  **THE FORGERY TEST TOUCHES **NO REAL ACCOUNT** AND **NO REAL USER'S DATA**,
AND IT IS ONLY RUN AGAINST AN ENDPOINT THAT HAS ALREADY ANSWERED 401 TO AN UNAUTHENTICATED
REQUEST.**

### L-WAFBYPASSFORMAT — a bypass is proved by "THE EDGE DID NOT SERVE ITS OWN BLOCK PAGE", and a
different carrier is not a bypass at all

**THE MEASURED CLASS, AND THE TWO RULES THAT CAME OUT OF IT.**

**RULE ONE -- THE VERDICT IS A **BODY SIGNATURE**, NOT A STATUS.**  **A WAF'S BLOCK PAGE IS
IDENTIFIABLE:  **SEND THE PAYLOAD,  TAKE THE SIGNATURE OF THE 403 IT RETURNS,  AND THEN A
TRANSFORM THAT COMES BACK WITH A **DIFFERENT** SIGNATURE **REACHED THE APPLICATION.**  **A
DIFFERENT **403** IS **STILL A 403** --  **AND AN EDGE THAT SERVES A DISTINCT PAGE PER BLOCK
REASON MAKES A NAIVE "THE STATUS CHANGED" TEST PRODUCE FALSE BYPASSES.**

**RULE TWO -- A PAYLOAD MOVED TO A DIFFERENT **CARRIER** IS **NOT** A BYPASS OF THE QUERY-STRING
FILTER.**  **PUTTING THE PAYLOAD IN `X-Forwarded-For` TAKES IT **OUT OF THE QUERY STRING** --  THE
EDGE NEVER SAW IT,  SO NOTHING WAS EVADED.  **IT IS A DIFFERENT **CARRIER**,  AND IT MATTERS ONLY
IF THE APPLICATION READS THAT CARRIER INTO A QUERY --  WHICH IS ITS OWN BUG CLASS AND MUST BE
MEASURED SEPARATELY.**

**AND THE TRANSFORMS THAT **MEASURED** A REAL BYPASS,  IN THE ORDER THEY ARE WORTH TRYING:**
  1. **THE INLINE COMMENT** -- `a/**/Nd` -- the first one to work, every time.
  2. **THE TAB** -- `%09` -- a space that is not a space.
  3. **THE NEWLINE** -- `%0a` -- the same.
  4. **THE DOUBLE ENCODING** -- `%2527` -- the edge decodes once, the application twice.
  5. **THE CONCATENATION** -- `||` -- where `OR` is the blocked word.
  6. **THE CASE VARIATION** -- `aNd`.

**AND THE TRANSFORMS THAT **DID NOT** WORK ON A MODERN EDGE:**  **THE UNICODE FULLWIDTH QUOTE,
THE PARAMETER POLLUTION,  AND THE `X-HTTP-Method-Override`.**

**AND THE TEST THAT MUST FOLLOW EVERY BYPASS, OR THE BYPASS PROVES NOTHING:  **THE **IMPACT
TEST**.  **A BYPASS ON A SURFACE WITH NOTHING BEHIND IT IS NOT A FINDING.  **SO ASK TWO
QUESTIONS, BOTH MEASURED:**
  * **THE **SPA TEST** --  **IS THE TARGET PATH'S RESPONSE **BYTE-IDENTICAL** TO THE ROOT'S?**  **IF
    IT IS,  THERE IS NO HANDLER BEHIND THE PATH AND NO DATABASE TO REACH.**
  * **THE **AUTH-GATE TEST** --  **DOES THE APPLICATION ANSWER **401** TO THE BENIGN CONTROL?**  **IF
    IT DOES,  THE BYPAYLOAD REACHED THE APPLICATION AND THE APPLICATION STILL REFUSED IT FOR
    LACK OF AUTHORIZATION --  **SO THE PARAMETER IS **STILL** NEVER READ.**

**AND THE RULE THAT FALLS OUT:  **A BYPASS **WITHOUT** A REACHABLE SURFACE IS **A VOID** --  **AND
THE RECORD MUST SAY "THE EDGE WAS EVADED AND **NOTHING WAS BEHIND IT**",  NOT "A WAF BYPASS WAS
FOUND".**

### L-EXTRACTORBLOCK — a block rule on an identity provider's admin realm is a DEFENCE, and its
bypass is tested with PATH transforms, not query transforms

**AN IDENTITY PROVIDER'S `master` REALM OFTEN ANSWERS **403** ON ITS WELL-KNOWN --  **AND THAT IS
A **DENY RULE IN FRONT OF IT**,  NOT KEYCLOAK'S NORMAL 404.**  **THE DENY RULE IS A DEFENCE,  SO
THE QUESTION IS WHETHER IT CAN BE EVADED --  **AND THE TRANSFORMS THAT EVADE A **QUERY-STRING**
FILTER ARE THE **WRONG** ONES FOR A **PATH** RULE.**

**THE PATH TRANSFORMS, IN THE ORDER THEY ARE WORTH TRYING:**
  1. **THE CASE VARIATION** -- `Master` -- **AND READ THE ANSWER CAREFULLY:  **A **404 "Realm does
     not exist"** MEANS **THE REQUEST REACHED THE IDENTITY PROVIDER** (AND THE REALM NAME IS
     CASE-SENSITIVE);  **A **403** MEANS THE RULE STILL MATCHES.**
  2. **THE URL MATRIX PARAMETER** -- `;jsessionid=x` -- the classic.
  3. **THE DOUBLE SLASH** AND **THE DOT SEGMENT** --  **AND ON A MODERN KEYCLOAK THESE ANSWER
     **400 `missingNormalization`**,  WHICH IS **KEYCLOAK'S OWN PATH VALIDATION** --  **AND THAT
     ANSWER IS THE PROOF THAT THE REPORT-215 BYPASS **DOES NOT** WORK HERE.**
  4. **THE TRAILING SLASH** AND **THE ENCODED SLASH**.

**AND THE COMPANION CLASS:  **A REALM MAY HAVE **NO** `admin-cli` CLIENT AT ALL,  AND THEN THE
WHOLE "ADMIN-CLI PASSWORD GRANT" FINDING CLASS DOES NOT APPLY TO IT.**  **SO THE REALM'S CLIENT
LIST MUST BE **PROBED**, NOT ASSUMED:  **EVERY BUILT-IN CLIENT ID AGAINST THE REALM, AND **THE
ERROR IS THE ANSWER** --  "Client not allowed for direct access grants" (no direct access grants),
"Invalid user credentials" (**the grant IS open** and only the credential is missing),  and
"Invalid client or Invalid client credentials" (**the client does not exist, or it is
CONFIDENTIAL**).**

### L-STABLEWINDOW — the stability gate must ask EVERY control sample, because a per-request RANDOM value can COINCIDE

**THE DEFECT, MEASURED ON A REAL SURFACE (`smnow-uat.telekom.net`,
`/service/transaction/cancel`):**

**THE SERVICENOW SPA SHELL EMITS `var g_serverTime = parseInt("22")` --  **AND IT IS **RANDOM**,
NOT A CLOCK** (six consecutive requests gave **22, 20, 21, 30, 20, 28**).  **IT ALSO EMITS A
64-HEX `g_ck` NONCE.**

**THE OLD STABILITY GATE ASKED **ONE PAIR** OF IDENTICAL CONTROLS:  "DID THEY DIFFER?"  **AND IF
THEY DID NOT,  IT SILENTLY DISABLED THE RESIDUAL-VOID RULE** (because the rule's precondition was
"the two identical controls differed").

**AND A **RANDOM** VALUE CAN COINCIDE.**  **SO THE PAIR (22, 22)  --  TWO SAMPLES THAT HAPPENED
TO MATCH --  SILENTLY DISABLED THE ONLY RULE THAT WAS HOLDING THE LINE,  WHILE THE TWO HALVES
LANDED ON **31** AND **35**  --  **AND THE CLOCK-NOISE DIFFERENCE WAS CALLED A **DIFFERENTIAL**.**

**THREE FALSE DIFFERENTIALS WERE PRODUCED THAT WAY,  AND FIVE IDENTICAL REQUESTS PROVED THE
SURFACE UNSTABLE (13-19 DIFFERING REGIONS,  EVERY ONE OF THEM THE NOISE).**

**THE FIX, IN THREE PARTS:**

1. **THE CONTROL PAIR MUST **BRACKET** THE HALVES** --  **ONE CONTROL IMMEDIATELY BEFORE THE TWO
   HALVES AND ONE IMMEDIATELY AFTER** --  **SO ANY PER-REQUEST VARIATION BETWEEN THE HALVES ALSO
   APPEARS BETWEEN THE CONTROLS.**
2. **THE GATE MUST ASK **EVERY** SAMPLE,  NOT ONE PAIR:  **IF **ANY** TWO OF THE IDENTICAL
   CONTROLS DISAGREE,  THE SURFACE IS `UNSTABLE` --  **A VOID --  AND NO DIFFERENTIAL MAY BE
   RETURNED.**  **FOUR SAMPLES SPREAD OVER THE TASK MAKE A COINCIDENCE OF A ~30-VALUE RANDOM
   VARIABLE EFFECTIVELY IMPOSSIBLE.**
3. **AND THE DIFFERENTIAL IS **RECORDED**,  NOT RETURNED,  AT THE MOMENT IT IS FOUND** --  **THE
   STABILITY DECISION COMES **FIRST**,  BECAUSE IT NEEDS THE CONTROL SAMPLE TAKEN **AFTER** THAT
   SHAPE.**

**AND THE ORDER OF THE VERDICTS IS THEREFORE:  **THE STABILITY GATE FIRST,  THEN THE SHAPES.**

**AND THE GENERAL RULE:  **A STABILITY GATE THAT ASKS **ONE** SAMPLE IS NOT A GATE.**  **A
PER-REQUEST VALUE CAN BE **RANDOM**,  AND **A RANDOM VALUE CAN COINCIDE.**  **ANY GATE THAT
DEPENDS ON A SINGLE PAIR MUST BE **REPLACED** WITH ONE THAT ASKS FOR **AGREEMENT AMONG MANY**.**

### L-BYPASSFORM — a bypass form must SPLIT THE KEYWORD, not surround the operator, and its verdict must reach the record

**THE DEFECT, MEASURED:  **THE HARNESS'S "inline-comment" FORM WAS
`X'/**/AND/**/'1'='1`  --  **WHICH REPLACES THE OPERATOR BUT LEAVES THE WORD **"AND"**
**LITERALLY IN THE URL,  SO THE EDGE STILL MATCHED IT AND IT WAS STILL BLOCKED.**

**THE FORM THAT ACTUALLY WORKS IS THE **WORD SPLIT**:  `X' a/**/Nd '1'='1`  --  **THE EDGE SEES
`a/**/Nd`,  WHICH IS NOT THE WORD "AND",  AND THE APPLICATION SEES `aNd`.**

**AND THE SAME PRINCIPLE FIXES THE TAB AND THE NEWLINE:  **`X' a<TAB>Nd '1'='1`  --  NOT
`X'<TAB>AND<TAB>'1'='1`,  WHICH LEAVES THE WORD INTACT.**

**THE MEASURED RESULT:  **ON `buzzbingo.devops.telekom.de` AND `spa-dev.tsms.telekom.net`,
THE HARNESS'S OLD FORMS WERE ALL `STILL-BLOCKED`,  AND THE WORD-SPLIT, THE TAB, THE NEWLINE AND
THE DOUBLE-URL-ENCODING ALL GOT THROUGH.**

**AND THE SECOND HALF OF THE LESSON,  WHICH IS ABOUT THE HARNESS AND NOT ABOUT THE TARGET:  **THE
BYPASS STAGE RAN **AFTER** THE SWEEP AND ITS VERDICTS WERE ONLY **PRINTED** --  **SO A BYPASSED
PAYLOAD THAT **DIFFERENTIATED** WOULD HAVE NEVER REACHED THE RESULT FILE.**  **THE BYPASSED PAYLOAD
MUST BE **SENT**,  **ADJUDICATED**,  **AND ITS VERDICT MUST BE **THE ROW'S VERDICT**.**

**AND THE THIRD HALF,  ABOUT THE URL QUOTER:  **A **DOUBLE-URL-ENCODED** FORM MUST GO OUT **RAW**,
OR THE HARNESS'S OWN QUOTER ENCODES IT AGAIN** (`%2527` BECOMES `%252527`).  **AND A TAB OR A
NEWLINE MUST BE AN **ESCAPE SEQUENCE** IN THE PAYLOAD STRING,  BECAUSE A RAW CONTROL CHARACTER IN
A REQUEST LINE IS REJECTED BY THE HTTP CLIENT --  **THE QUOTER IS WHAT MAKES THEM SENDABLE.**

**AND THE ORDER OF THE TRANSFORMS,  AS MEASURED:**
  1. **THE WORD SPLIT** -- `a/**/Nd` -- **THE FIRST ONE TO WORK, EVERY TIME.**
  2. **THE DOUBLE URL ENCODING** -- `%2527` -- **SENT RAW.**
  3. **THE TAB** AND **THE NEWLINE** -- **INSIDE THE WORD.**
  4. **THE CONCATENATION** -- `||` -- where `OR` is the blocked word.
  5. **THE CASE VARIATION** -- `aNd`.

**AND THE ONES THAT **DID NOT** WORK:  **THE UNICODE FULLWIDTH QUOTE,  THE PARAMETER POLLUTION,
AND THE `X-HTTP-Method-Override`.**

---

### L-SERVERSTATE — THE SERVER MUST HAVE ANSWERED THE SAME WAY FOR EVERY REQUEST IN THE PAIR

**THE ARBITER'S JOB IS TO COMPARE TWO BODIES AND DECIDE WHETHER THE DIFFERENCE IS THE INJECTION.
**BUT IF IT NEVER ASKS **WHETHER THE SERVER ANSWERED THE SAME WAY TWICE**,  IT WILL COMPARE TWO
DIFFERENT SERVER STATES AND CALL THE DIFFERENCE A DIFFERENTIAL.**

**THIS WAS MEASURED TWICE,  ON REAL ROWS,  AND IT PRODUCED **FIFTY-NINE** FALSE DIFFERENTIALS:**

| the measured row | the A half | the B half | the truth |
|---|---|---|---|
| **THE EDGE BLOCKED ONE HALF** | `403` -- **THE EDGE'S OWN BLOCK PAGE** | `200` -- **THE APPLICATION'S PAGE** | **the WAF, not the injection** |
| **THE RATE LIMITER FIRED MID-PAIR** | `401` -- **AN XML ERROR DOCUMENT** | `429 {"message":"Rate limit exceeded."}` | **the limiter, not the injection** |

**AND THE FIX IS THE RULE THE HUNT ALREADY HAD, GENERALISED:  **"A BYPASS IS PROVED BY '**THE EDGE
DID NOT SERVE ITS OWN BLOCK PAGE**' (BY **BODY SIGNATURE**) -- **NOT BY "THE STATUS CHANGED"**"  **THE
GENERAL FORM OF THAT IS:  **EVERY REQUEST IN THE PAIR MUST HAVE GOT THE **SAME** ANSWER.**

**SO THE ARBITER TAKES THE STATUS OF EVERY REQUEST IN THE PAIR --  THE CONTROL BEFORE,  THE
CONTROL AFTER,  AND THE TWO HALVES --  AND REFUSES TO ADJUDICATE WHEN THEY DISAGREE.**  **THE
VERDICT IS `STATE-CHANGED`,  WHICH IS A **VOID**,  NOT A DIFFERENTIAL.**

**AND THE STATUS GATE MUST BE CHECKED **BEFORE** ANY BODY COMPARISON,  BECAUSE A PAIR THAT CAME
FROM TWO SERVER STATES IS NOT A PAIR.**

**AND THE SECOND HALF:  **THE BYPASS STAGE MUST CHECK **BOTH** HALVES FOR A BLOCK.  **ASKING ONLY
"IS THE **A** HALF BLOCKED?" AND THEN COMPARING THE A HALF AGAINST THE B HALF COMPARES **THE
APPLICATION'S PAGE** AGAINST **THE EDGE'S BLOCK PAGE** WHEN THE EDGE BLOCKED THE **B** HALF.**

### L-REPLAY — A DIFFERENTIAL THAT DOES NOT REPRODUCE IS NOT A DIFFERENTIAL

**SOME HOSTS CARRY A **RANDOM** PER-REQUEST VALUE --  **THE SERVICENOW SPA SHELL'S RANDOM HEX IS
THE STANDING EXAMPLE.**  **AND A RANDOM VALUE MEANS **TWO** IDENTICAL CONTROL REQUESTS CAN
**COINCIDE** (BOTH CACHE HITS)  **WHILE THE TWO HALVES STRADDLE A CACHE MISS.**

**SO THE EVERY-SAMPLE STABILITY GATE **CANNOT** CATCH IT:  **THE TWO CONTROL SAMPLES **AGREE**,
AND THAT IS EXACTLY WHAT THE GATE IS LOOKING FOR.**

**THE MEASUREMENT:  **ON `cicdpipe.sdx.telekom.net/stats.do?sysparm_id=` THE TWO HALVES DIFFERED IN
**107** REGIONS,  **AND EVERY ONE OF THEM WAS A RANDOM HEX** (`6f66bc`, `8899d24c54b159c42`,
`05e22c685c`).  **AND THE CONTROL PAIR DIFFERED TOO --  **THE BODY LENGTH ALTERNATED BETWEEN
**21 329** AND **21 341** BYTES.**

**THE FIX SETTLES IT RATHER THAN PROBABILISING IT:  **SEND THE PAIR **AGAIN**.**

> **A REAL INJECTION DIFFERENTIALS **EVERY** TIME.  **A RANDOM VALUE DIFFERENCES **ONCE**.**

**SO A DIFFERENTIAL THAT DOES NOT REPRODUCE IS `NON-REPRODUCING`  --  **A VOID.**  **AND THIS IS
CHEAP:  **THE REPLAY COSTS **TWO** REQUESTS AND ONLY RUNS ON THE ROWS THAT ALREADY LOOKED LIKE A
DIFFERENTIAL.**

**AND THE GENERAL FORM:  **A DIFFERENTIAL IS **NOT** A FINDING UNTIL IT **REPRODUCES**.  **AND A
TRIAGER WILL ASK YOU TO SHOW IT TWICE.**

### L-PIPEDEADLOCK — A CAPTURED-STDOUT SUBPROCESS DEADLOCKS ON THE PIPE BUFFER, AND IT LOOKS EXACTLY
LIKE "THE TARGET HUNG"

**`subprocess.run(..., capture_output=True)` MEANS THE CHILD'S STDOUT IS A PIPE THAT THE PARENT
ONLY READS **AFTER** THE CHILD EXITS.**  **SO ONCE THE CHILD WRITES MORE THAN THE PIPE BUFFER
(**64 KB** ON WINDOWS),  **THE CHILD BLOCKS ON `write()` AND NEVER EXITS**  --  **AND THE PARENT
WAITS FOREVER.**

**THE SYMPTOM IS **MISLEADING**:  **THE CHILD LOOKS HUNG,  AND THE NATURAL CONCLUSION IS "A HOST
HUNG"**  --  **WHICH IS **ALSO** A REAL FAILURE MODE,  **SO THE TWO ARE EASILY CONFUSED.**

**THE FIX IS ONE LINE:  **GIVE THE CHILD A **FILE** TO WRITE TO,  **NOT** A PIPE.**

```python
with open(logf, 'w', encoding='utf-8', errors='replace') as fh:
    rc = subprocess.call([PY, script, ...], cwd=HERE, stdout=fh,
                         stderr=subprocess.STDOUT, timeout=DEADLINE + 600)
```

**AND THE TELL:  **IF THE CHILD'S OUTPUT IS **ALREADY ON DISK** AND COMPLETE  --  **THE RESULT FILE
IS THERE WITH ITS FULL CONTENT**  --  **THEN THE CHILD DID **NOT** HANG ON THE NETWORK,  **IT
DEADLOCKED ON ITS OWN OUTPUT.**

**AND THE SECOND TELL:  **A PIPELINE (`| tail`) **ALSO** FILLS THE PIPE**  --  **AND `tail` DOES NOT
FLUSH PER LINE**,  **SO A BACKGROUND TASK WRITING TO A PIPE CAN LOOK COMPLETELY EMPTY WHILE IT IS
WORKING PERFECTLY.**

### L-VOCABNOISE — A BARE JAVASCRIPT OBJECT KEY IS NOT A PARAMETER, AND THE TERNARY OPERATOR MATCHES
`?name=`

**THE PARAMETER VOCABULARY A HARNESS SENTS DECIDES WHAT IT FINDS,  **AND TWO NAIVE EXTRACTORS
SPEND THE WHOLE BUDGET ON NOISE:**

| the naive extractor | what it returns | the truth |
|---|---|---|
| **ANY** `key:` in **ANY** javascript object | `a`, `E`, `M`, `O`, `S`, `_.from`, `a.left` | **BUNDLE CONSTANTS** |
| **`[?&]name=`** over the whole bundle | `A`, `A.type`, `Ct.innerHTML`, `Number.NEGATIVE_INFINITY` | **THE **TERNARY OPERATOR** -- `cond ? a = b : c` CONTAINS `?a=`** |

**AND THE FIXES, IN THE ORDER THEY MATTER:**
  1. **THE QUERY-STRING EXTRACTION MUST BE SCOPED TO **STRING LITERALS**.**  **A REAL QUERY
     STRING NAME LIVES INSIDE A STRING (`"?name="`);  **THE TERNARY OPERATOR LIVES IN CODE.**
  2. **THE CONFIG-OBJECT CONTEXT MUST BE AN **ARGUMENT POSITION** --  **A `{` OR A `,`
     IMMEDIATELY BEFORE `params:`/`query:`/`data:`/`body:`**  --  **NOT THE BARE KEY,  WHICH IN A
     MINIFIED BUNDLE IS EVERY OBJECT LITERAL.**
  3. **A SINGLE LETTER,  OR A LETTER AND A DIGIT,  IS A **MINIFIER**,  NOT A PARAMETER.**

**AND THE DOTTED-NAME RULE,  WHICH IS THE SUBTLE ONE:  **A DOTTED NAME IS A PARAMETER **ONLY IF ITS
PREFIX IS A KNOWN SERVER-SIDE FAMILY** (`sysparm_`, `sys_`, `ni.`, `sp.`, `oid`).  **OTHERWISE IT IS
A **JAVASCRIPT PROPERTY PATH** --  `Ct.innerHTML`, `Number.NEGATIVE_INFINITY`, `a.constructor`,
`_.from`  --  **AND THOSE ARE NOT PARAMETERS.**  **AND THE EXCEPTION PROVES THE RULE:  **SERVICENOW'S
`ni.noecho.user_name` **IS** A PARAMETER,  **AND `ni.` IS A KNOWN FAMILY.**

**AND THE THREE PLACES A PARAMETER NAME **REALLY** LIVES,  IN ORDER OF TRUST:**
  1. **A QUERY STRING THE APPLICATION ITSELF WRITES**  --  **THE SERVER READS IT.**
  2. **A FORM INPUT THE APPLICATION ITSELF RENDERS**  --  **THE SERVER READS IT,  **AND A FORM IS
     ALSO THE **POST** CANDIDATE.**
  3. **AN API-CLIENT CONFIG OBJECT** IN ITS OWN BUNDLE  --  `axios.get(u, {params: {name: v}})`.

### L-SWALLOWEDEXC — A HARNESS THAT SWALLOWS ITS OWN EXCEPTIONS PRODUCES A VACUOUS ZERO WITH A ZERO
EXIT CODE

**`except Exception: pass` AROUND A WORKER'S RESULT TURNED **480** OF **488** HARVES INTO
**NOTHING**,  **AND THE SCRIPT STILL EXITED **0** AND PRINTED A CLEAN SUMMARY.**

**THE OUTPUT SAID: "**the kinds: {'DEAD': 8}**"  --  **AND THE EVIDENCE FILE WAS **TWO** BYTES OF
JSON.**  **A READER WOULD HAVE BELIEVED IT.**

**THE FIX IS BOTH PARTS:**
  * **COLLECT THE FAILURES AND **PRINT** THEM**  --  `failed.append((host, repr(e)))`.
  * **AND ASSERT THE COUNT**:  **IF THE NUMBER OF RESULTS IS NOT THE NUMBER OF INPUTS,  **SAY SO**,
    **AND EXIT NON-ZERO.**

**AND THE GENERAL FORM:  **A HARNESS THAT CANNOT FAIL LOUDLY MUST NOT BE ALLOWED TO REPORT A ZERO.**

### L-COVERAGEHOSTCOUNT — "ZERO DIFFERENTIALS" WITHOUT THE HOST COUNT IS UNINTERPRETABLE

**THE ESTATE HAD **740** HOSTS WHOSE CONTROL REQUEST REACHED A REAL APPLICATION.  **THE SQLi
CORPORA REACHED **68** OF THEM.  **AND **672** HOSTS WITH A LIVE APPLICATION RECEIVED **NO** SQLi
TASK AT ALL**  --  **OF WHICH **184** ARE STATIC OBJECT STORES,  **LEAVING **488** REAL
APPLICATIONS NEVER PROBED.**

**AND THE WORST OF IT:  **THE ESTATE-WIDE SWEEP **DID** TOUCH ALL **740**  --  **BUT WITH **ONE**
PARAMETER (`id`),  **AT **ONE** PATH (`/`),  **WITH **ONE** SHAPE,  **AND IT READ **THE WAF VERDICT**
OFF IT,  **NOT A DIFFERENTIAL.**

**AND THE SECOND COVERAGE LOSS IS INSIDE THE CORPUS:  **A CAP OF EIGHT PARAMETER NAMES PER HOST
LEFT **969** MINED NAMES **NEVER SENT**,  **ON **43** HOSTS.**

**AND THE THIRD IS THE **VECTORS**:  **A `GET`-PLUS-QUERY-STRING HARNESS **CANNOT** REACH A
**POST BODY**,  **A **PATH SEGMENT**,  **A HEADER** OR **A COOKIE**  --  **AND THE CLASSIC PRODUCT
PARAMETERS (`sysparm_query`, `jql`, `repo=`)  **LIVE IN THE **SERVER'S** CODE,  NOT IN THE
**CLIENT'S** BUNDLE**,  **SO A MINED NAME LIST **NEVER** CONTAINS THEM.**

**THE RULE:  **A NEGATIVE IS ONLY AS GOOD AS THE **COVERAGE** IT IS STATED OVER.**  **ALWAYS REPORT
THE HOST COUNT,  THE PATH COUNT,  THE PARAMETER COUNT AND THE VECTOR LIST ALONGSIDE "ZERO
DIFFERENTIALS"  --  **AND IF THE COVERAGE WAS THIN,  **THE VERDICT IS **"UNCOVERED"**,  NOT
"NEGATIVE".**

**AND THE COROLLARY,  WHICH IS THE ONE THAT BIT THIS HUNT:  **THE ESTATE'S OWN "CLEAN" SQLi
VERDICTS WERE ALL PRODUCED BY **ONE** SHAPE  --  **AND THE SHAPE WAS **PROVED BLIND** (THE BOOLEAN-AND
PAIR CANNOT DIFFER ON AN **EXACT-MATCH** OR **NUMERIC** PARAMETER).  **SO EVERY "ECHO" FROM EVERY
OLDER SWEEP IS **SUSPECT**,  AND THE RE-SWEEP MUST USE THE **FULL LADDER**  --  **STRING-AND,
NUMERIC-AND AND **STRING-OR**  --  **NOT JUST THE ONE THAT WORKS ON A LISTING PAGE.**

---

### L-SEARCHORACLE — A SURFACE THAT REFLECTS THE PARAMETER NEEDS A **NULL CONTROL**, BECAUSE ITS TWO HALVES ARE TWO DIFFERENT TERMS

**THE HUNT'S ARBITER WAS BUILT FOR A **BLIND** ORACLE:  **A SURFACE THAT DOES NOT **REFLECT** THE
PARAMETER,  **WHERE THE RESPONSE IS THE SAME WHATEVER THE VALUE IS.**  **AND ON A SURFACE THAT
**DOES** REFLECT,  **THE WHOLE-PAGE COMPARISON IS **STRUCTURALLY VOID**,  **AND THE ARBITER WILL
CALL IT A DIFFERENTIAL.**

**WHY:  **THE TWO HALVES OF A BOOLEAN PAIR ARE **TWO DIFFERENT SEARCH TERMS**,  **SO THEY RETURN
**TWO DIFFERENT RESULT SETS** EVEN WITH **NO** INJECTION AT ALL.**  **AND THE SURFACE ALSO
EMBEDS **A HASH OF THE QUERY STRING**  --  **TYPO3's `cHash` IS AN HMAC OF IT**  --  **SO TWO
DIFFERENT TERMS ALWAYS PRODUCE DIFFERENT PAGES,  AND THE HASH IS A **DETERMINISTIC** FUNCTION OF
THE PAYLOAD,  **NOT RANDOM NOISE,  **SO THE STABILITY GATE **CANNOT** MASK IT.**  **THE GATE
PASSES** (two identical control requests produce the same `cHash`)  **AND THE HALVES DIFFER **BY
CONSTRUCTION**.**

**THE NULL CONTROL IS ONE PAIR,  AND IT IS DECISIVE:**

> **SEND TWO TERMS WITH **THE SAME SQL TRUTH VALUE** AND **THE SAME LENGTH**:
>   * **BOTH TRUE:**  `X' AND '1'='1'`  AND  `X' AND '2'='2'`
>   * **BOTH FALSE:** `X' AND '1'='2'`  AND  `X' AND '2'='1'`
>
> **IF THE PARAMETER WERE CONCATENATED INTO SQL,  **BOTH** HALVES OF EACH PAIR WOULD RETURN **THE
> SAME** RESULT SET.  **SO ANY DIFFERENCE PROVES THE DIFFERENCE IS **THE TERM**,  NOT THE SQL.**

**THE MEASUREMENT, ON TWO TYPO3 SEARCH ENDPOINTS:**

| the pair | the A | the B | the delta |
|---|---|---|---|
| **both TRUE** | 46 148 | 46 738 | **+590** -- **DIFFERENT** |
| **both FALSE** | 46 837 | 46 837 | **+0** -- **IDENTICAL** |
| **the OR pair** | 47 198 | 52 416 | **+5 218** -- **THE FALSE HALF IS BIGGER** |

**AND THE SECOND, INDEPENDENT CHECK IS FREE:  **THE SIGN.  **FOR AN INJECTION,  **THE "TRUE" HALF
MUST RETURN **MORE** ROWS**  --  **SO `OR '1'='1'` MUST BE **BIGGER** THAN `OR '1'='2'`.**  **IF THE
FALSE HALF IS BIGGER,  **IT IS **NOT** AN INJECTION**,  **AND NO FURTHER REQUESTS ARE NEEDED.**

**AND THE THIRD:  **THE PAGE LENGTH TRACKS **THE RESULT SET**,  **NOT THE PAYLOAD** --  **SO THE
TERMS WITH **NO SQL METACHARACTER** RETURN **THE CONTROL PLUS EXACTLY THE ECHO**,  **WHILE THE
TERMS WITH A QUOTE RETURN A **DIFFERENT RESULT SET**.  **THAT IS A **SEARCH**,  **NOT A DATABASE.**

**AND THE RULE:  **BEFORE SWEEPING A REFLECTING SURFACE WITH THE LADDER,  **FIND OUT WHETHER IT
REFLECTS**  --  **IF IT DOES,  **RUN THE NULL CONTROL FIRST.**

### L-SYNTAXERROR — RUN THE CHEAPEST DECISIVE TEST FIRST: A SINGLE QUOTE AND AN UNBALANCED PAREN

**THE HUNT-SQLI SKILL'S OWN FIRST STEP IS "**CONFIRM INJECTION: SEND A SINGLE `'` AND LOOK FOR A DB
ERROR**."  **AND THE HUNT KEPT REACHING FOR THE **SHAPE LADDER** INSTEAD  --  **WHICH COSTS
**SEVEN** REQUESTS PER SHAPE,  **CANNOT** DISTINGUISH "THE SERVER CHANGED ITS ANSWER" FROM "THE
INJECTION WORKED" ON A REFLECTING SURFACE AT ALL,  **AND IS **THE WRONG ORDER**.**

**THE TWO-REQUEST TEST,  AND IT IS **DECISIVE** IN BOTH DIRECTIONS:**

| the probe | if the parameter reaches a SQL parser | if it does not |
|---|---|---|
| `X'` | **A DB ERROR** or a 500 -- the string is unterminated | **NOTHING** -- the value is data |
| `X' AND (` | **A DB ERROR** -- the parenthesis is unbalanced | **NOTHING** |

**AND THE MEASUREMENT ON THE TYPO3 SEARCH:  **NEITHER PRODUCED A DATABASE SIGNATURE NOR A **500**,
**ON EITHER HOST,  **ACROSS SEVEN MALFORMED TERMS**  --  **WHILE THE PARAMETER **DEMONSTRABLY**
REACHED THE APPLICATION**  --  **THE VALUE CAME BACK IN THE FORM AND CHANGED THE RESULT SET.**

**AND THE ORDER MATTERS FOR THE COST,  TOO:  **THE TWO-REQUEST TEST IS **CHEAP** AND **DECISIVE**;
**THE LADDER IS **EXPENSIVE** AND **AMBIGUOUS** ON A REFLECTING SURFACE.  **RUN THE CHEAP ONE
FIRST.**

**AND THE GENERAL FORM:  **A PARAMETER THAT PRODUCES **NO** ERROR ON **EITHER** MALFORMED PROBE IS
**STRONG** EVIDENCE THAT IT NEVER REACHED A SQL PARSER  --  **AND THAT IS A **PROVEN NEGATIVE**,
**NOT A VOID,  **BECAUSE THE PARAMETER'S REACH WAS DEMONSTRATED BY THE REFLECTION.**

### L-MARKERINPAYLOAD — THE MARKER MUST BE **IN** THE PAYLOAD

**THE HUNT'S ECHO STRIPPER TAKES THE MARKER AND THE PAYLOADS AND REMOVES EVERY SPELLING OF THEM
FROM THE BODY,  **SO THAT A REGION WHICH IS NOTHING BUT THE ECHO NEVER EXISTS.**  **AND A PROBE
THAT PASSED THE MARKER **ONLY** IN THE ARBITER'S `mk` ARGUMENT  --  **WHILE THE PAYLOAD WAS BUILT
FROM SOMETHING ELSE**  --  **STRIPS **NOTHING**,  **AND THE ARBITER THEN COMPARES TWO WHOLE PAGES
INCLUDING EVERY HASH AND EVERY PER-QUERY TOKEN.**

**THE MARKER IS **THE IDENTIFIER** OF THE ECHO.  **IF IT IS NOT IN THE PAYLOAD,  **THERE IS NO
ECHO TO STRIP**,  **AND EVERY DIFFERENCE THE PAYLOAD CAUSES IS **A DIFFERENCE IN THE RECORD.**

**AND THE HARDER FORM OF THE SAME RULE,  WHICH IS WORTH A SEPARATE MENTION:  **THE MARKER MUST BE
IN **EVERY** SHAPE.**  **A LADDER WHOSE FIRST SHAPE CARRIES THE MARKER AND WHOSE SECOND DOES NOT
WILL STRIP ONE HALF'S ECHO AND NOT THE OTHER'S,  **AND THAT ALONE PRODUCES A DIFFERENTIAL.**

**AND THE ROBUST FORM,  WHICH IS BETTER THAN ANY FIXED LIST OF SPELLINGS:  **STRIP **THE TOKEN
AROUND** EVERY MARKER OCCURRENCE.**  **THE MARKER IS ALPHANUMERIC,  **SO IT IS **NEVER** ESCAPED**,
**AND EVERY SPELLING OF THE PAYLOAD **CONTAINS** IT  --  **INCLUDING PHP'S `&#039;`,  WHICH IS
**NOT** IN ANY FIXED LIST OF ESCAPINGS**  --  **SO A REGEX THAT MATCHES THE **TOKEN** (A RUN OF
NON-WHITESPACE,  **OR** AN HTML TAG) **CONTAINING** THE MARKER,  **AND REPLACES THE WHOLE TOKEN,
**REMOVES EVERY ESCAPING DIALECT AT ONCE.**

---

### L-SELFSAME — SEND THE SAME PAYLOAD TWICE. IT IS THE CHEAPEST AND STRICTLY STRONGEST GATE IN THE WHOLE CLASS.

**THE REPLAY GATE SENDS THE **PAIR** TWICE AND ASKS "DOES IT DIFFER AGAIN?"**  **AND THAT PROVES
**REPRODUCIBILITY** --  **NOT **CAUSATION**.**  **AND ON A SURFACE WITH A **RANDOM** PER-REQUEST
VALUE,  **EVERY** PAIR DIFFERS,  **SO THE REPLAY ALWAYS "CONFIRMS" IT AND PROVES NOTHING.**

**THE STRICTLY STRONGER GATE IS ONE REQUEST CHEAPER AND ONE IDEA SIMPLER:**

> **SEND **THE SAME PAYLOAD TWICE** AND COMPARE **THE TWO RESPONSES** TO **EACH OTHER**.**
>
> **IF THE SAME PAYLOAD GIVES **TWO** DIFFERENT BODIES,  **THE SURFACE VARIES PER REQUEST AND NO
> PAIR ON IT CAN BE ADJUDICATED**  --  **AND THE ROW IS A **VOID**,  NOT A DIFFERENTIAL.**

**AND IT IS DECISIVE IN BOTH DIRECTIONS:  **A STABLE SURFACE GIVES **TWO** IDENTICAL BODIES,  **AND
A REAL DIFFERENTIAL SURVIVES.**

**AND THE MEASUREMENT THAT PROVED IT:  **ON THE SERVICENOW SPA SHELL,  **THE SAME PAYLOAD CAME BACK
**21 330** BYTES **AND** 21 330 BYTES  --  **THE SAME LENGTH AND **DIFFERENT** CONTENT.**  **AND THE
TWO **BENIGN** CONTROL VALUES ALSO DIFFERED.**  **A SURFACE THAT CHANGES ITS CONTENT WITHOUT
CHANGING ITS LENGTH HAS A **RANDOM** VALUE IN IT,  **AND **20** OF THE CLASSIC PROBE'S REMAINING
DIFFERENTIALS CAME BACK `VOID-UNSTABLE` ON THIS TEST.**

**AND WHY THE ARBITER'S MASKING DID NOT CATCH IT:  **ITS HEX PATTERNS REQUIRE **SIXTEEN** CONSECUTIVE
HEX CHARACTERS,  **AND THE SHELL'S TOKENS ARE **MIXED CASE** WITH SHORT RUNS  --  **SO THE MASK NEVER
FIRED.**  **THE SAME-PAYLOAD-TWICE TEST IS **STRUCTURAL** AND DOES NOT DEPEND ON KNOWING THE NOISE'S
SHAPE AT ALL.**

**AND THE COST:  **TWO** REQUESTS PER SHAPE,  **AND IT RUNS **BEFORE** ANY COMPARISON.**

**AND THE RULE:  **A STABILITY GATE MUST ASK **"IS THIS SURFACE EVEN STABLE?"**  **AND THE CHEAPEST
WAY TO ASK IS TO **ASK THE SAME QUESTION TWICE**.**

### L-ESCAPEDLENGTH — THE NULL CONTROL MUST COMPARE **THE ESCAPED** LENGTHS, NOT **THE RAW** ONES

**A SURFACE THAT REFLECTS ITS INPUT **ESCAPES** IT,  **AND **THE ESCAPE CHANGES **THE LENGTH**.**

**THE MEASURED CASE:  **THE HOST HTML-ESCAPES ITS REFLECTION,  **AND **ONE** APOSTROPHE BECOMES
**SIX** CHARACTERS  --  **`&#039;`**  --  **SO THE REFLECTION IS **FIVE** BYTES LONGER EVEN THOUGH
**THE VALUE** IS THE SAME LENGTH.**  **AND A "SAME-LENGTH" NULL CONTROL PRODUCED A **FIVE-BYTE**
RESPONSE DIFFERENCE  --  **WHICH LOOKED EXACTLY LIKE A DIFFERENTIAL.**

**THE PROOF,  **AND IT IS **PERFECTLY LINEAR**:  **THE RESPONSE LENGTH IS EXACTLY `9068 + the
escaped length` ON ONE HOST AND `4038 + the escaped length` ON ANOTHER**  --  **AND THE MEASUREMENT
SHOWED **15 → 9 083**,  **19 → 9 087**,  **20 → 9 088**,  **24 → 9 092**,  **WITH A DOUBLE QUOTE
(`&quot;`, ALSO SIX CHARACTERS) GIVING EXACTLY THE SAME LENGTH AS THE APOSTROPHE.**

**AND THE RULES THAT FALL OUT:**
  1. **THE NULL CONTROL MUST COMPARE **THE **ESCAPED** LENGTHS**  --  **NOT **THE **RAW** ONES.**
  2. **AND THE STRONGEST FORM OF THE CONTROL IS **THE LINEARITY** ITSELF:  **SEND VALUES OF
     **SEVERAL** DIFFERENT ESCAPED LENGTHS AND CHECK THAT THE RESPONSE LENGTH **FOLLOWS** IT.**
     **A DIFFERENTIAL THAT IS A **LINEAR FUNCTION** OF **THE VALUE'S OWN LENGTH** IS **THE ECHO**,
     **AND NOT AN INJECTION.**
  3. **AND THE ROBUST CONTROL IS **ONE** THAT DOES **NOT** DEPEND ON THE ESCAPING AT ALL:  **STRIP THE
     ECHO FROM **BOTH** BODIES AND COMPARE **THE RESIDUAL**  --  **WHICH IS EXACTLY WHAT THE
     ARBITER'S `strip_echo` DOES,  **PROVIDED **THE MARKER IS **IN THE PAYLOAD** (L-MARKERINPAYLOAD).**

**AND THE ESCAPING DIALECTS THAT MUST BE IN ANY FIXED LIST,  BESIDES THE OBVIOUS ONES:  **PHP's
`&#039;`**,  **`&#39;`**,  **`&apos;`**,  **`&quot;`**,  **and Python's `&#x27;`**  --  **and the
MARKER IS ALPHANUMERIC,  **SO IT IS **NEVER** ESCAPED**,  **WHICH IS WHY STRIPPING **THE TOKEN
AROUND** THE MARKER HANDLES **EVERY** DIALECT AT ONCE.**

---

### L-SELFSAME — SEND THE SAME PAYLOAD TWICE. IT IS THE CHEAPEST AND STRICTLY STRONGEST GATE IN THE WHOLE CLASS.

**THE REPLAY GATE SENDS THE **PAIR** TWICE AND ASKS "DOES IT DIFFER AGAIN?"**  **AND THAT PROVES
**REPRODUCIBILITY** --  **NOT **CAUSATION**.**  **AND ON A SURFACE WITH A **RANDOM** PER-REQUEST
VALUE,  **EVERY** PAIR DIFFERS,  **SO THE REPLAY ALWAYS "CONFIRMS" IT AND PROVES NOTHING.**

**THE STRICTLY STRONGER GATE IS ONE REQUEST CHEAPER AND ONE IDEA SIMPLER:**

> **SEND **THE SAME PAYLOAD TWICE** AND COMPARE **THE TWO RESPONSES** TO **EACH OTHER**.**
>
> **IF THE SAME PAYLOAD GIVES **TWO** DIFFERENT BODIES,  **THE SURFACE VARIES PER REQUEST AND NO
> PAIR ON IT CAN BE ADJUDICATED**  --  **AND THE ROW IS A **VOID**,  NOT A DIFFERENTIAL.**

**AND IT IS DECISIVE IN BOTH DIRECTIONS:  **A STABLE SURFACE GIVES **TWO** IDENTICAL BODIES,  **AND
A REAL DIFFERENTIAL SURVIVES.**

**AND THE MEASUREMENT THAT PROVED IT:  **ON THE SERVICENOW SPA SHELL,  **THE SAME PAYLOAD CAME BACK
**21 330** BYTES **AND** 21 330 BYTES  --  **THE SAME LENGTH AND **DIFFERENT** CONTENT.**  **AND THE
TWO **BENIGN** CONTROL VALUES ALSO DIFFERED.**  **A SURFACE THAT CHANGES ITS CONTENT WITHOUT
CHANGING ITS LENGTH HAS A **RANDOM** VALUE IN IT,  **AND **%d** OF THE CLASSIC PROBE'S REMAINING
DIFFERENTIALS CAME BACK `VOID-UNSTABLE` ON THIS TEST.**

**AND WHY THE ARBITER'S MASKING DID NOT CATCH IT:  **ITS HEX PATTERNS REQUIRE **SIXTEEN** CONSECUTIVE
HEX CHARACTERS,  **AND THE SHELL'S TOKENS ARE **MIXED CASE** WITH SHORT RUNS  --  **SO THE MASK NEVER
FIRED.**  **THE SAME-PAYLOAD-TWICE TEST IS **STRUCTURAL** AND DOES NOT DEPEND ON KNOWING THE NOISE'S
SHAPE AT ALL.**

**AND THE COST:  **TWO** REQUESTS PER SHAPE,  **AND IT RUNS **BEFORE** ANY COMPARISON.**

**AND THE RULE:  **A STABILITY GATE MUST ASK **"IS THIS SURFACE EVEN STABLE?"**  **AND THE CHEAPEST
WAY TO ASK IS TO **ASK THE SAME QUESTION TWICE**.**

### L-ESCAPEDLENGTH — THE NULL CONTROL MUST COMPARE **THE ESCAPED** LENGTHS, NOT **THE RAW** ONES

**A SURFACE THAT REFLECTS ITS INPUT **ESCAPES** IT,  **AND **THE ESCAPE CHANGES **THE LENGTH**.**

**THE MEASURED CASE:  **THE HOST HTML-ESCAPES ITS REFLECTION,  **AND **ONE** APOSTROPHE BECOMES
**SIX** CHARACTERS  --  **`&#039;`**  --  **SO THE REFLECTION IS **FIVE** BYTES LONGER EVEN THOUGH
**THE VALUE** IS THE SAME LENGTH.**  **AND A "SAME-LENGTH" NULL CONTROL PRODUCED A **FIVE-BYTE**
RESPONSE DIFFERENCE  --  **WHICH LOOKED EXACTLY LIKE A DIFFERENTIAL.**

**THE PROOF,  **AND IT IS **PERFECTLY LINEAR**:  **THE RESPONSE LENGTH IS EXACTLY `9068 + the
escaped length` ON ONE HOST AND `4038 + the escaped length` ON ANOTHER**  --  **AND THE MEASUREMENT
SHOWED **15 → 9 083**,  **19 → 9 087**,  **20 → 9 088**,  **24 → 9 092**,  **WITH A DOUBLE QUOTE
(`&quot;`, ALSO SIX CHARACTERS) GIVING EXACTLY THE SAME LENGTH AS THE APOSTROPHE.**

**AND THE RULES THAT FALL OUT:**
  1. **THE NULL CONTROL MUST COMPARE **THE **ESCAPED** LENGTHS**  --  **NOT **THE **RAW** ONES.**
  2. **AND THE STRONGEST FORM OF THE CONTROL IS **THE LINEARITY** ITSELF:  **SEND VALUES OF
     **SEVERAL** DIFFERENT ESCAPED LENGTHS AND CHECK THAT THE RESPONSE LENGTH **FOLLOWS** IT.**
     **A DIFFERENTIAL THAT IS A **LINEAR FUNCTION** OF **THE VALUE'S OWN LENGTH** IS **THE ECHO**,
     **AND NOT AN INJECTION.**
  3. **AND THE ROBUST CONTROL IS **ONE** THAT DOES **NOT** DEPEND ON THE ESCAPING AT ALL:  **STRIP THE
     ECHO FROM **BOTH** BODIES AND COMPARE **THE RESIDUAL**  --  **WHICH IS EXACTLY WHAT THE
     ARBITER'S `strip_echo` DOES,  **PROVIDED **THE MARKER IS **IN THE PAYLOAD** (L-MARKERINPAYLOAD).**

**AND THE ESCAPING DIALECTS THAT MUST BE IN ANY FIXED LIST,  BESIDES THE OBVIOUS ONES:  **PHP's
`&#039;`**,  **`&#39;`**,  **`&apos;`**,  **`&quot;`**,  **and Python's `&#x27;`**  --  **and the
MARKER IS ALPHANUMERIC,  **SO IT IS **NEVER** ESCAPED**,  **WHICH IS WHY STRIPPING **THE TOKEN
AROUND** THE MARKER HANDLES **EVERY** DIALECT AT ONCE.**

### L-NAMEDPLACEHOLDERS — A LONG POSITIONAL FORMAT CALL IS A TRAP. COUNT THE PLACEHOLDERS, OR USE NAMES.

**THE GENERATORS THAT WRITE THE EVIDENCE SECTIONS FILL THEIR PLACEHOLDERS **POSITIONALLY**  --
**AND THE PROSE IS **LONG** AND **THE ARGUMENT LIST IS **LONG**,  **SO ADDING ONE PLACEHOLDER
WITHOUT ADDING ONE ARGUMENT RAISES A `StopIteration` DEEP INSIDE THE FORMATTER**  --  **WHICH IS
AT LEAST **LOUD**,  **BUT ADDING ONE ARGUMENT WITHOUT ONE PLACEHOLDER IS **SILENT**:  **EVERY
VALUE AFTER IT SHIFTS BY ONE AND THE SECTION IS WRONG WITHOUT ANY ERROR AT ALL.**

**AND THIS BIT **FOUR** TIMES IN ONE SESSION**,  **AND ONCE IT PUT **THE WRONG TABLE** IN A
SECTION**  --  **THE CONTROLS TABLE LANDED IN THE PATH-SEGMENT TABLE'S PLACEHOLDER**  --  **AND THE
ONLY THING THAT CAUGHT IT WAS **THE TABLE LINTER** COMPLAINING THAT A ROW HAD **FOUR** CELLS AND
THE HEADER HAD **THREE**.**

**SO THE RULES:**
  1. **COUNT THE PLACEHOLDERS AND THE ARGUMENTS,  **AND MAKE THE GENERATOR **ASSERT** THAT THEY
     MATCH**  --  **BEFORE** IT WRITES ANYTHING.**
  2. **OR USE **NAMED** PLACEHOLDERS**  --  **`%(the_hosts)d`**  --  **SO A MISSING ONE IS A
     `KeyError` AND A REPEATED ONE IS IMPOSSIBLE.**
  3. **AND RUN **THE TABLE LINTER** AFTER EVERY GENERATOR**  --  **IT IS THE ONLY THING THAT CATCHES
     A VALUE THAT LANDED IN THE WRONG PLACEHOLDER**,  **BECAUSE A MISALIGNED TABLE HAS THE **WRONG
     NUMBER OF CELLS**  --  **AND A MISALIGNED PROSE NUMBER IS **SILENT**.**

**AND THE PROSE RULE THAT FALLS OUT OF IT:  **THE `%` OPERATOR IS **THE WRONG TOOL** FOR PROSE
THAT CONTAINS **LITERAL PERCENT SIGNS** (`%2527`,  `%09`,  `%0a`)  --  **IT MISALIGNS SILENTLY WHEN
A PLACEHOLDER IS ADDED OR REMOVED**  --  **AND THE FIX IS A **POSITIONAL** FORMATTER THAT SUBSTITUTES
**IN ORDER**  --  **WHICH IS WHAT THE HUNT'S GENERATORS NOW USE.**
---

### L-CONSTANTSURFACE — A SURFACE THAT ANSWERS THE SAME BYTES FOR EVERY VALUE HAS NO DIFFERENTIAL TO CARRY

**A SURFACE THAT ANSWERS **ONE** DISTINCT RESPONSE FOR EVERY VALUE --  **THE SAME STATUS,  **THE SAME
LENGTH,  **THE SAME BODY**  --  **CANNOT BE ADJUDICATED BY **THE BOOLEAN CLASS AT ALL**,  **AND **IT IS
NOT A NEGATIVE,  **AND **IT IS NOT EVEN A VOID**  --  **IT IS A SURFACE WHERE THE BOOLEAN CLASS **HAS
NOTHING TO COMPARE**,  **AND **THE ESTATE'S "ZERO DIFFERENTIALS" VERDICT FOR IT IS **A VACUOUS ZERO**
**THAT LOOKS LIKE A CLEAN ONE.**

**THIS WAS MEASURED TWICE IN ONE ROUND,  **AND **THE TWO SURFACES ARE **COMPLETELY DIFFERENT
APPLICATIONS**:**

| the surface | what it answers | the boolean class | the clock class |
|---|---|---|---|
| **`/check_access_key`** (a session-key lookup) | **one** 380-byte 404 for **28** key formats | **vacuous** -- **there is nothing to compare** | **closed** -- **5** sleep shapes x **8** rounds, the median delta **+0.01 s** at worst |
| **`/a/publicActions/contactForm`** (a **POST**) | **one** 119-byte `{"status":"success"}` for **every** value | **vacuous** -- **the form is accepted and the reply is constant** | **closed** -- **6** sleep shapes, the elapsed stayed between **0.68 s** and **0.76 s** |

**SO THE RULE IS THREE-PART:**
  1. **IF THE SURFACE IS CONSTANT,  **THE BOOLEAN CLASS **CANNOT** BE ADJUDICATED**  --  **AND **THAT IS
     NOT A NEGATIVE,  **AND **IT MUST BE **LABELLED** AS SUCH**  --  **NOT COUNTED AS A PASS.**
  2. **THE TIME-BASED CLASS **MUST BE SENT BEFORE THE CLASS IS CLOSED**  --  **BECAUSE **IT IS **THE
     ONLY** VECTOR THAT WORKS ON A CONSTANT SURFACE**,  **AND **THE BOOLEAN CLASS IS **THE ONE THAT
     CANNOT SEE IT.**
  3. **AND THE CLOCK CLASS IS **CHEAP ON A CONSTANT SURFACE**:  **THE SIGNAL IS **SECONDS** AGAINST
     **MILLISECONDS**,  **SO **ONE REQUEST PER SHAPE SETTLES IT**  --  **AND **THAT MATTERS BECAUSE **A
     SUCCESSFUL POST IS **A REAL ENQUIRY**  --  **AND **THE COMPANY'S INBOX IS **NOT THE TESTER'S TO
     SPAM.**

### L-EDGE502 — A 502 "PROXY ERROR" IS THE EDGE DYING, NOT THE APPLICATION ANSWERING

**THE PAGE SAYS:  `502 Proxy Error -- The proxy server received an invalid response from an upstream
server.`  **AND **THAT IS **THE EDGE'S OWN** ERROR PAGE**,  **NOT THE APPLICATION'S** --  **AND **THE
HUNT HAS ALREADY MET THIS CLASS IN ANOTHER FORM**  (**THE EDGE'S BLOCK PAGE AGAINST THE APPLICATION'S
PAGE**).**

**AND THE TWO HALVES **BOTH** ANSWERING IT IS **THE DANGEROUS CASE**,  **BECAUSE **A PAIR THAT COMES
FROM THE SAME 502 PAGE **IS** COMPARABLE --  **AND **THE COMPARISON SAYS "IDENTICAL"  --  **AND **THE
VERDICT LOOKS LIKE **A CLEAN NEGATIVE**  --  **WHEN IN FACT **THE APPLICATION NEVER ANSWERED**.**

**SO THE RULE:  **A **502** FROM THE EDGE IS **A VOID**,  **NOT CLEAN**  --  **AND **THE CLASS IS ONLY
CLOSED WHEN **A LATER, UNBLOCKED SHAPE** (THE CLOCK CLASS, OR THE OBFUSCATION FAMILY) ALSO COMES BACK
EMPTY.**

**AND THE MEASURED INSTANCE:  **ON THE MAPP ENGAGE LOGIN,  **THE SINGLE QUOTE ANSWERED **200** AND THE
BOOLEAN PAIR ANSWERED **502**  --  **AND **THE PAIR WAS **NOT** COMPARABLE**  --  **AND **THE CLASS WAS
CLOSED WITH **THE CLOCK CLASS**,  **NOT** WITH THE BOOLEAN ONE.**

### L-WAFVOID — A WAF-BLOCKED SHAPE IS A VOID, NOT A NEGATIVE, AND THE LADDER MUST CONTINUE PAST IT

**THIS IS THE SHAPE LADDER'S OWN RULE,  **AND **IT HAS A NEW INSTANCE.**  **ON THE MAPP ENGAGE LOGIN,
THE BOOLEAN SHAPES WERE **KILLED BY THE EDGE** (THE **502**),  **AND **THE CLASS WAS **NOT** CLOSED
THERE  --  **THE LADDER CONTINUED**  **WITH THE OBFUSCATION FAMILY**:**

| the shape | the answer |
|---|---|
| `x' AND SLEEP(6)-- -` | `200`  --  **no delay** |
| `x'/**/AND/**/SLEEP(6)-- -` | **`502`**  --  **the edge killed it** |
| `x'\tAND\tSLEEP(6)-- -` | `200`  --  **no delay** |
| `x'\nAND\nSLEEP(6)-- -` | `200`  --  **no delay** |
| `x%2527%2520AND%2520SLEEP(6)--%2520-` | `200`  --  **no delay** |
| `x' AND (SELECT SLEEP(6))-- -` | `200`  --  **no delay** |
| `x' UNION SELECT SLEEP(6)-- -` | **`502`**  --  **the edge killed it** |
| `12345 AND SLEEP(6)` | `200`  --  **no delay** |
| `x' AND BENCHMARK(10000000,MD5('a'))-- -` | `200`  --  **no delay** |

**AND **THE RESULT:  **THE **MEDIAN** DELTA WAS AT MOST **+0.12 s** AGAINST A **6 s** SLEEP  --  **SO
**BOTH** THE BOOLEAN CLASS **AND** THE CLOCK CLASS ARE **CLOSED** ON THAT PARAMETER**  --  **AND **THE
CLOSURE IS **A PROOF**  --  **AND **IT TOOK **NINE** SHAPES TO GET IT.**

### L-CSRFSESSION — A CSRF TOKEN IS AN IDENTITY, AND AN IDENTITY TRAVELS IN THE SESSION COOKIE

**THE PUBLIC CONTACT FORM ANSWERED `{"status":"error","title":"Security Error","body":"Invalid
security token. Please refresh the page and try again."}`  --  **FOR EVERY VALUE**  --  **INCLUDING THE
BENIGN CONTROL.**  **AND **THE FIRST PROBE HAD ALREADY SENT **THE LIVE TOKEN**,  **READ FROM THE PAGE**
--  **AND **IT WAS **STILL** REJECTED.**

**AND THE REASON:  **THE HOMEPAGE SETS A `PHPSESSID`,  **AND **THE TOKEN IS BOUND TO THAT SESSION**  --
**AND **THE POST CARRIED NO COOKIE**,  **SO **THE SERVER HAD NO SESSION TO MATCH THE TOKEN AGAINST.**

**AND THE FIX IS ONE LINE:  **ONE COOKIE JAR,  **AND **THE PAGE AND THE POST BOTH THROUGH IT**  --  **AND
**THE DECIDER IS **WHETHER THE "Security Error" GOES AWAY**  --  **BECAUSE **UNTIL IT GOES, **EVERY
PROBE IS A VOID**  --  **AND **A VOID IS NOT A NEGATIVE**  --  **AND **THE HUNT HAS BEEN BURNED BY THAT
BEFORE.**

**AND THE GENERAL FORM:  **WHERE THE IDENTITY TRAVELS IS A SEPARATE AXIS FROM WHAT THE IDENTITY IS.**
**A TOKEN IS AN IDENTITY,  **SO IT TRAVELS IN EVERY CARRIER THE SERVER READS**  --  **THE BODY,  **THE
COOKIE,  **THE HEADER**  --  **AND **PROBING **ONE** CARRIER AND CONCLUDING "THE GATE IS THERE" IS
**WRONG** UNLESS **EVERY** CARRIER WAS TRIED.**

### L-FORMVALIDATION — A PUBLIC FORM'S OWN VALIDATION ERROR ENUMERATES ITS FIELDS

**THE CONTACT FORM'S FIRST COMPLETE POST CAME BACK WITH **THE LIST OF THE MISSING FIELDS**:
`Salutation is required<br>Company is required<br>First Name is required<br>Last Name is required<br>
Email is required<br>Country is required<br>Message is required<br>Consent is required<br>Invalid email
format<br>Consent is required`.**

**AND THAT LIST **IS THE FORM'S OWN VOCABULARY**  --  **AND **IT IS **FREE**  --  **AND **IT IS **THE
FASTEST** WAY TO LEARN A FORM'S SHAPE**  --  **AND **THE HARVEST'S VERSION OF IT **MISSED **TWO** FIELDS
(`contact_salutation`, `contact_message`)  **BECAUSE **THEY ARE **A `<select>` AND **A `<textarea>`**,
**AND **THE HARVEST ONLY READ `<input>`S.**

**SO THE RULE:  **WHEN A FORM REFUSES A POST,  **READ THE REFUSAL**  --  **IT IS A FIELD LIST**  --  **AND
**FILL IT**  --  **AND **THEN THE POST **REACHES THE STORAGE LAYER**,  **AND **THE PROBE BECOMES
REAL.**

**AND THE CONSEQUENCE FOR THE HUNT:  **A FORM THAT **ACCEPTS** **A POST IS **THE POST-BODY VECTOR**  --
**AND **THE ESTATE'S SQLi SWEEP IS **GET-ONLY**,  **SO **THIS IS **A CLASS THE SWEEP **CANNOT** REACH.**

### L-POSTBODY — A GET-ONLY SWEEP CANNOT REACH THE POST BODY, AND THE POST BODY HAS ITS OWN VOID TAXONOMY

**THE ESTATE'S SQLi SWEEP IS **GET-ONLY**,  **AND **THE POST BODY IS **A SEPARATE VECTOR CLASS**  --
**AND **IT COMES WITH **ITS OWN GATES**,  **IN ORDER:**
  1. **THE ROUTE**  --  **THE FORM'S OWN ACTION**  --  **AND **NOT A PATH THE CROSS PRODUCT GUESSED.**
  2. **THE CSRF TOKEN**  --  **AND **IT IS **BOUND TO THE SESSION**  --  **SEE L-CSRFSESSION.**
  3. **THE VALIDATION**  --  **AND **UNTIL EVERY FIELD IS FILLED, **THE VALUE NEVER REACHES THE
     HANDLER**  --  **SEE L-FORMVALIDATION.**
  4. **AND THEN THE VALUE IS STORED**  --  **AND **THE RESPONSE IS **A CONSTANT**  --  **AND **THE
     BOOLEAN CLASS IS VACUOUS**  --  **AND **ONLY THE CLOCK REMAINS**  --  **SEE L-CONSTANTSURFACE.**

**AND THE DISCIPLINE THE POST BODY ADDS:  **EVERY SUCCESSFUL SUBMISSION IS **A REAL ENQUIRY**  --  **SO
**RUN THE CHEAPEST DECISIVE TEST FIRST**  --  **A CONTROL AND **ONE SINGLE QUOTE**  --  **TWO REQUESTS
PER FIELD**  --  **AND **ONLY ESCALATE ON A FIELD THAT ACTUALLY CHANGED.**

### L-QUERYSTRINGROUTING — AN NGINX `location ~ \.php` RULE MATCHES THE QUERY STRING TOO

**A PARAMETER VALUE ENDING IN `.php` **CHANGES THE UPSTREAM**  --  **AND **THE 404 THAT COMES BACK IS
**FROM A DIFFERENT STACK**  --  **AND **IT LOOKS LIKE **AN LFI**  --  **AND **IT IS NOT.**

**AND THE MEASUREMENT,  **WHICH FITS EVERY SINGLE OBSERVATION**:**

| the value | the answer |
|---|---|
| `x`, `x.txt`, `x.js`, `x.css`, `x.html`, `x.json`, `x.xml`, `x.svg`, `x.jpg` | **`200`** --  **the identical page** |
| `x.php`, `nope.php`, `../config/app.php`, `../routes/web.php` | **`404`** --  **18 bytes, "Document Not Found"**  --  **THE SPRING BOOT BODY** |
| `x.php5`, `x.phar`, `x.PHP`, `x.php ` (trailing space) | **`200`** --  **the identical page** |
| ` x.php` (leading space) | **`404`** --  **the Spring Boot body** |

**AND THE EXPLANATION:  **NGINX'S `location ~` REGEX MATCHES **THE WHOLE REQUEST URI**,  **INCLUDING THE
QUERY STRING**  --  **SO `/?view=x.php` ENDS IN `.php` AND MATCHES THE PHP LOCATION**  --  **AND
**`/?view=x.php ` DOES NOT**  --  **AND **THE CASE SENSITIVITY EXPLAINS `x.PHP`.**

**AND THE DECIDER,  **WHICH IS **THE ONE THAT COSTS NOTHING**:  **THE PAGE IS **BYTE-IDENTICAL** FOR
EVERY OTHER VALUE**  --  **SO **IF A PARAMETER VALUE CHANGES THE UPSTREAM,  **THE VALUE IS NOT BEING
READ BY THE APPLICATION AT ALL**  --  **AND **THERE IS NO LFI.**

### L-APPLICATIONFIRST — READ THE APPLICATION BEFORE THE PROBE, OR THE PROBE IS GUESSING

**THE ROUND PRODUCED **SIX** CLASSES,  **AND **THE FIRST PROBE OF EACH **WAS **A GUESS**  --  **AND
**EVERY ONE OF THEM **WAS REPLACED BY A READ**  --  **AND **THE READS FOUND THE REAL VECTORS:**
  * **THE FORM'S OWN `(action, name)` COUPLE**  --  **AND **THE CROSS PRODUCT SENDS `?sysparm_query=` TO
    **A PATH THAT NEVER HAD IT**  --  **AND **THE DECLARED PAIRS GO IN **FIRST**.**
  * **THE STACK**  --  **FROM THE COOKIE NAME** (`sra_s` = **LARAVEL**, `JSESSIONID` = **JAVA**,
    `PHPSESSID` = **PHP**)  --  **AND **FROM THE SERVER HEADER** (`AmazonS3`, `OpenVPN-AS`, `nginx`).
  * **THE GATE**  --  **WHETHER THE FORM NEEDS A TOKEN,  **A SESSION,  **AND **A COMPLETE FIELD SET.**

**AND THE RULE:  **A PARAMETER NAME IS NOT A FINDING,  **AND **A PROBE SHAPE GUESSED FROM THE HARVEST
IS **A TICKET TO A VOID**  --  **AND **THE HARVEST'S **PARAMETER NAMES** ARE **THE STARTING POINT**,
**NOT **THE TEST.**

### L-CHARBYTE — `len(str)` IS CHARACTERS AND `len(bytes)` IS BYTES, AND A UTF-8 PAGE MAKES THEM DIFFER

**THE MEASUREMENT THAT LOOKED LIKE **A USER-AGENT NEGOTIATION**:  **THE SAME ASSET CAME BACK **299 979**
"BYTES" FROM ONE READER AND **2 472 631** "BYTES" FROM ANOTHER**  --  **AND **THE TWO READERS **SENT THE
SAME URL**  --  **AND **THE TWO SHA-256 **WERE IDENTICAL**.**

**AND THE REASON:  **ONE READER DECODED THE RESPONSE TO TEXT AND MEASURED **CHARACTERS**,  **AND **THE
OTHER MEASURED **BYTES**  --  **AND **THE PAGE IS FULL OF **UTF-8** (umlauts, `ü`),  **SO **THE RATIO IS
ABOUT **8 : 1**.**

**AND THE RULE:  **MEASURE **BYTES** (`len(r.read())`) AND **COMPARE **HASHES**  --  **NOT LENGTHS**  --
**AND **A "CONTENT NEGOTIATION" FINDING **MUST BE PROVED WITH **A HASH DIFFERENCE**,  **BECAUSE **A
LENGTH DIFFERENCE CAN BE **A MEASUREMENT BUG**.**

**AND THE ONE REAL UA DIFFERENCE **THIS** ROUND FOUND,  **WHICH WAS **NOT** A VULNERABILITY**:  **AN
OLD-IE USER-AGENT GETS **A 45-BYTE PLAIN-TEXT** "Microsoft Internet Explorer is not supported."**  --  **AND
**THAT IS **A BROWSER GATE**,  **NOT **A CONTENT NEGOTIATION FLAW.**
---

### L-ASYMMETRY — WHEN ONE ROUTE IS OPEN AND EVERY SIBLING IS GATED, THE ASYMMETRY IS THE FINDING

**A DISCLOSURE FINDING IS STRONGEST WHEN IT IS AN **ASYMMETRY**:  **ONE** ROUTE ON AN API ANSWERS
**200** WITH DATA,  **AND EVERY** SIBLING ROUTE ON **THE SAME** API ANSWERS **401**.  **AND **THAT
ASYMMETRY **MUST BE MEASURED**,  **NOT CLAIMED**  --  **AND **THE MEASUREMENT IS CHEAP** (ONE GET PER
ROUTE)  --  **AND **THE PAYLOAD CLASS **MUST BE STATED HONESTLY**,  **BECAUSE **A DOCUMENTATION
DISCLOSURE AND **A DATA DISCLOSURE **ARE **DIFFERENT FINDINGS**  --  **AND **THE REPORT MUST NOT
INFLATE THE FIRST INTO THE SECOND.**

**THE MEASURED INSTANCE:  **ONE** ROUTE OF **THIRTY-THREE** ANSWERED WITH DATA** --  **THREE
MEGABYTES**,  **SEVEN** CATEGORIES,  **TWENTY-NINE** PAGES  --  **AND **ONE OF THOSE CATEGORIES WAS
TITLED, **BY THE APPLICATION ITSELF**, **"PART VI: ADMINISTRATION (Admin/Manager Only)"**,  **AND **EVERY
PAGE IN IT STATED **ITS OWN** `REQUIRED ROLE: Admin or Manager` **OR** `REQUIRED ROLE: Admin only`
**INSIDE THE TEXT THAT WAS BEING SERVED ANONYMOUSLY.**  **AND **THE FOURTEEN SIBLING ROUTES THAT
CARRY DATA ALL ANSWERED **401**.**

**AND THE HONESTY REQUIREMENT,  **WHICH IS **WHAT MAKES **THE** REPORT TRUSTWORTHY**:  **THE SCAN OF
THAT PAYLOAD FOUND **ZERO** BEARER TOKENS,  **ZERO** JWTs,  **ZERO** AWS KEYS,  **ZERO** CONNECTION
STRINGS,  **ZERO** REAL INTERNAL HOSTNAMES (THE DOCUMENT'S HOSTNAMES WERE **REDACTED PLACEHOLDERS**),
**AND ZERO** PERSONAL DATA**  --  **AND **SO **THE SEVERITY WAS **LOW-MEDIUM**  --  **AND **THE
BOUNDARY WAS PUT **IN THE REPORT'S OWN TABLE**,  **NOT** IN A PARAGRAPH **THAT** MIGHT **BE** SKIPPED.**

**AND THE GENERAL FORM:  **THE APPLICATION **KNOWS** WHICH OF ITS PAGES ARE ADMIN-ONLY**  --  **IT SAYS
SO IN THE TEXT**  --  **AND **AN ACCESS RULE **THAT IS WRITTEN INTO THE DOCUMENT AND NOT ENFORCED BY
THE SERVER IS **WORSE** THAN **NO** RULE AT ALL,  **BECAUSE **IT READS AS THOUGH IT IS PROTECTED.**

### L-WRITESIDE — PROBE THE WRITE WITH AN INVALID BODY, SO THE PERMISSION IS MEASURED WITHOUT A WRITE

**AN UNAUTHENTICATED READ AND AN UNAUTHENTICATED WRITE ARE **DIFFERENT FINDINGS**,  **AND **THE WRITE
SIDE MUST BE TESTED**  --  **AND **IT MUST BE TESTED **WITHOUT WRITING**  --  **AND **THE WAY IS
**ONE REQUEST WITH A DELIBERATELY INVALID BODY**:**

| the answer | the meaning |
|---|---|
| **`401`** or **`403`** | **the view is gated**  --  **and there is no anonymous defacement and no anonymous stored-XSS primitive** |
| **`400`** | **the view ACCEPTS the write**  --  **and nothing was created, because the body was invalid**  --  **and that is itself a finding** |
| **`2xx`** | **a real write happened**  --  **and the object is now in the system** |

**AND WHY THIS IS THE RIGHT PROBE RATHER THAN A VALID POST:  **A VALID POST **IS** A WRITE**  --  **AND
**THE OBJECT **MAY NOT BE DELETABLE BY THE TESTER** (THE DELETE IS AS OFTEN GATED TOO)  --  **AND **SO
**A VALID POST **CAN LEAVE A MARK** IN a production system**  --  **AND **AN INVALID BODY **MEASURES
THE PERMISSION**  --  **THE PERMISSION **IS **WHAT THE REPORT IS ABOUT**  --  **AND **THE OBJECT **IS
NOT.**

**AND THE MEASURED INSTANCE:  **THE READ WAS **3 MB** OF ADMIN-ORIENTED DOCUMENTATION**  --  **AND
WITHOUT **THE WRITE-SIDE** GATE **THE FINDING WOULD HAVE BEEN OVERSTATED**  --  **BECAUSE **AN
UNAUTHENTICATED READ OF **A PAGE-CREATION ENDPOINT** **LOOKS LIKE** THE PRECONDITION OF **A STORED
XSS**  --  **AND **IT WAS NOT**  --  **AND **ALL FOUR WRITE ROUTES ANSWERED **401**.**

### L-PERREQUESTUUID — A PER-REQUEST RANDOM VALUE IS NOT AN ORACLE

**BEFORE COMPARING TWO ANSWERS,  **STRIP EVERY PER-REQUEST RANDOM VALUE**  --  **A `challenge_token`,  **A
`request_id`,  **A `nonce`,  **A PER-REQUEST UUID.**  **IF ONE OF THEM SURVIVES INTO THE COMPARISON,
**WHAT YOU ARE MEASURING IS **THE SERVER'S RANDOMNESS**,  **NOT ITS BEHAVIOUR.**

**AND THE HUNT WAS **BURNED BY EXACTLY THIS** **TWICE** IN ONE SESSION:**
  * **ON **THE VEMA SUPABASE, **THE PASSWORD-GRANT ANSWERS **APPEARED** TO BE **THREE** DISTINCT
    ANSWERS** --  **AND **THE **ONLY** DIFFERENCE WAS **THE RANDOM `request_id`**  --  **AND **A
    PER-REQUEST UUID IS **NOT** AN ACCOUNT-EXISTENCE ORACLE.**
  * **ON **THE OTMS RECOVERY FLOW, **THE `challenge_token` IS **DIFFERENT ON EVERY REQUEST**  --  **AND
    **THE ACCOUNT-EXISTENCE QUESTION **WAS ANSWERED "NO"** ONLY BECAUSE **THE TOKEN WAS STRIPPED
    FIRST.**

**AND THE RULE:  **AN ORACLE IS **A DIFFERENCE IN **THE SEMANTICS**,  **NOT **A DIFFERENCE IN **THE
BYTES**  --  **AND **THE STRIPPING MUST BE **PART OF **THE HARNESS**,  **NOT **PART OF **THE
ANALYSIS**,  **BECAUSE **THE ANALYSIS IS **WHERE THE ERROR** GETS MISSED.**

### L-GENERATORTRUNCATION — A GENERATOR THAT TRUNCATES FROM ITS OWN MARKER DELETES EVERYTHING AFTER IT

**THE PATTERN THAT HAS NOW COST THE HUNT **THREE** SECTIONS **TWICE** AND **TWO** GATES **TWICE**:
```python
if MARK in s:
    s = s[:s.index(MARK)]          # **AND THIS DELETES EVERY SECTION AFTER IT**
s = s.rstrip("\n") + "\n\n" + add  # **AND PUTS ITS OWN AT THE END**
```
**AND **THE FIX **IS NOT** "BE CAREFUL"** --  **THE FIX **IS** A **VERIFIED SPAN**:  **REPLACE **ONLY**
**THE SECTION THE MARKER IDENTIFIES**,  **AND **ASSERT** THAT NOTHING UNEXPECTED FOLLOWS IT**  --  **AND
**IF THE ASSERTION FIRES,  **THE GENERATOR STOPS** INSTEAD OF WRITING.**

**AND THE MEASURED COST IN THIS SESSION:  **THE VALIDATION GENERATOR DELETED **GATE 24** AND
**GATE 25** --  **WHICH HAD **NO** GENERATOR OF **THEIR** OWN** --  **TWICE**,  **AND **THEY HAD TO BE
RECOVERED FROM **THE TRANSCRIPT**  --  **AND **THE RECOVERY TOOL IS **THE HUNT'S OWN**
`dt-skill-file-recovery` LESSON:  **THE TRANSCRIPT IS THE SOURCE OF TRUTH**,  **AND **A
`toolUseResult.originalFile` HOLDS **THE WHOLE FILE** AS IT WAS.**

**AND THE GENERAL FORM,  **WHICH IS **THE** RULE FOR **ANY** GENERATOR IN **ANY** HUNT**:  **A
GENERATOR MUST **NEVER** TOUCH **A SPAN IT DOES NOT OWN**,  **AND **THE SPAN **MUST BE VERIFIED**,
**AND **A BACKUP **MUST BE TAKEN BEFORE **THE FIRST** WRITE**  --  **AND **THE `.bak` FILE **MUST BE
**CHECKED FOR **THE CONTENT** THE FIX DEPENDS ON**,  **NOT JUST ITS SIZE**  --  **BECAUSE **A BACKUP
TAKEN **BEFORE **A FIX** IS **A REGRESSION**,  **AND **THIS SESSION'S BACKUP **WAS** ONE** --  **THE
`VALIDATION_2026-11-28.md.bak-lrender` FILE **WAS** **OLDER** THAN **THE TWO GATE ROWS' FIX**,  **AND
**RESTORING IT **ROLLED THE FIX BACK**  --  **AND **THE TABLE LINTER **CAUGHT IT**  --  **WHICH IS **THE
SECOND TIME IN **THIS** HUNT **THAT **THE LINTER WAS **THE **ONLY** THING THAT **CAUGHT **A
SILENT** REGRESSION**."

### L-DECLCOUPLE — THE APPLICATION'S OWN (ACTION, NAME) COUPLE IS A REAL PARAMETER PAIR

**THE CROSS PRODUCT OF **A HARVESTED** PATH LIST **AND **A HARVESTED** NAME LIST **IS NOT A PARAMETER
MAP**  --  **IT SENDS `?sysparm_query=` TO **A PATH THAT NEVER HAD IT**  --  **AND **THE APPLICATION'S
OWN **(ACTION, NAME)** COUPLE **IS **A REAL ONE**  --  **AND **IT IS **FREE**  --  **IT IS **THE FORM
THE PAGE RENDERS.**

**AND THE MEASURED PAYOFF:  **THE DECLARED COUPLE IS **WHAT FOUND **THE **REPORT-317** HOST**  --  **THE
HARVEST'S OWN PARAMETER VOCABULARY FLAGGED THE HOST AS **AN API**,  **AND **THE APPLICATION'S BUNDLE
NAMED **THE WHOLE ROUTE TABLE**,  **AND **THE DECLARED COUPLE **IS** WHAT THE FORM RENDERS**  --  **SO
**THE DECLARED PAIRS GO IN **FIRST**,  **AND **THEY GO IN **BEFORE** THE CROSS PRODUCT.**
### L-ORFAMILYGAP -- A BYPASS FAMILY THAT COVERS ONE OPERATOR LEAVES THE OTHER OPERATOR'S SHAPE BLIND

**THE SHAPE LADDER CARRIES THREE SHAPES:  **THE STRING-AND, THE NUMERIC-AND AND **THE STRING-OR**,
**AND THE STRING-OR IS **THE UNIVERSAL ONE**  --  **ON AN EXACT-MATCH LOOKUP IT MAKES THE FIRST HALF
RETURN EVERY ROW AND THE SECOND NONE,  **SO IT DIFFERENCES WHERE THE AND SHAPE CANNOT.**

**AND THE BYPASS FAMILY,  **ON THE MEASURED ESTATE**,  **COVERED **ONLY THE "AND"** OPERATOR:**
**THE WORD SPLIT `a/**/Nd`,  **THE TAB,  **THE NEWLINE AND THE DOUBLE-ENCODING**  --  **AND EVERY
ONE OF THEM SPLITS **THE WORD "AND"**  --  **AND NONE OF THEM TOUCHES THE WORD "OR".**

**AND THE CONSEQUENCE,  **MEASURED AND NOT ASSUMED:  **THE "OR"** SHAPE **WAS BLOCKED BY THE EDGE
ON **771** ROWS,  **AND ON **EVERY** ONE OF THOSE ROWS **IT WAS **NEVER RETRIED IN AN OBFUSCATED
FORM.**  **SO AN OR-BASED INJECTION **BEHIND** A WAF IS **INVISIBLE** TO EVERY SWEEP THAT HAS EVER
RUN ON THAT ESTATE**  --  **AND THE CLASS WAS CLOSED WITH A ZERO DIFFERENTIALS THAT DID NOT COVER
THE MOST UNIVERSAL SHAPE.**

**THE RULE,  **AND IT IS A COVERAGE RULE AND NOT A PAYLOAD RULE:**

> **THE BYPASS FAMILY MUST BE STATED **PER OPERATOR**,  **AND EVERY SHAPE IN THE LADDER MUST HAVE
> **AT LEAST ONE** OBFUSCATED FORM.**  **A FAMILY THAT SPLITS ONE KEYWORD LEAVES THE OTHER KEYWORD
> INTACT,  **AND AN INTACT KEYWORD IS THE WORD THE EDGE MATCHES.**

**AND THE CONSEQUENCE FOR THE RECORD:  **A CLASS THAT WAS CLOSED WITH A BYPASS FAMILY THAT DID NOT
COVER **ONE** OF THE LADDER'S SHAPES IS **NOT CLOSED**  --  **IT IS **PARTIALLY** CLOSED**,  **AND
THE RECORD MUST SAY WHICH SHAPE WAS BLIND.**  **THE HUNT'S OWN RULE IS ALREADY THERE IN A
DIFFERENT FORM:  **"A CLASS CLOSED ON GUESSED PARAMETER NAMES IS NOT CLOSED"**  --  **AND THIS IS
THE SAME CLASS ONE LEVEL UP:  **A CLASS CLOSED ON A PARTIAL **PAYLOAD** FAMILY IS NOT CLOSED.**

**AND THE FORMS THAT CLOSE IT:  **THE WORD SPLIT FOR **OR** IS `o/**/R`  --  **THE EDGE SEES
`o/**/R`,  **WHICH IS NOT THE WORD "OR",  **AND THE APPLICATION SEES `oR`.**  **AND THE SAME FOR THE
TAB, THE NEWLINE AND THE DOUBLE-ENCODING**  --  **AND EACH ONE CARRIES **ITS OWN** B HALF,  **BECAUSE
A DERIVED SECOND HALF IS A DEGENERATE PAIR THAT MANUFACTURES FALSE DIFFERENTIALS (L-DEGENERATEPAIR).**

---

### L-NAMECAP -- A CORPUS THAT CAPS THE PARAMETER NAMES PER HOST IS A CAPPED CLASS, AND THE CAP MUST BE REPORTED

**THE MEASURED CASE:  **THE MINER FOUND **1 334** PARAMETER NAMES ACROSS **50** HOSTS**  --  **THE
APPLICATION'S OWN NAMES,  **TAKEN FROM THE QUERY STRINGS IT WRITES,  **THE FORM INPUTS IT RENDERS
AND THE API-CLIENT CONFIG OBJECTS IN ITS OWN BUNDLES**  --  **AND THE CORPUS SENT **EIGHT** OF THEM
PER HOST.**  **SO **969** NAMES WERE **NEVER SENT**,  **ON **43** HOSTS**,  **AND ONE OF THEM WAS
HOSTED **27** NAMES AND ONLY **8** WENT OUT.**

**AND THE GENERAL RULE:  **THE COVERAGE OF A PARAMETER SWEEP MUST BE STATED AS
`(hosts, paths, parameters, names sent, names NEVER sent)`**  --  **AND A CAP IS NOT A COVERAGE
STATEMENT.  **A CLASS CLOSED ON **8** OF **27** NAMES IS NOT CLOSED;  **IT IS **PARTIALLY** CLOSED,
AND THE RECORD MUST SAY SO.**

**AND THE COST OF THE CAP IS **NOT** IN THE MISSED NAMES ALONE:  **THE **BINDING** OF A NAME TO A
PATH IS WHAT DECIDES WHETHER IT IS READ,  **AND A CAP ON THE NAMES PER HOST IS USUALLY A CAP ON
THE (HOST, PATH) COMBINATIONS TOO**  --  **SO THE CAP ALSO DROPS THE PAIRS.**

**AND THE FIX IS ONE LINE,  **AND IT IS NOT EXPENSIVE:  **THE CAP IS A BUDGET,  **SO SPEND THE
BUDGET WHERE IT PAYS:  **THE APPLICATION'S OWN (ACTION, NAME) COUPLE IS A REAL PAIR,  **AND IT IS
FREE,  **AND IT GOES IN FIRST**  --  **BEFORE THE CROSS PRODUCT**  --  **AND THE CROSS PRODUCT OF
A PATH LIST AND A NAME LIST SENDS `?sysparm_query=` TO **A PATH THAT NEVER HAD IT**  --  **WHICH
IS THE HUNT'S OWN MOST RECURRING IMPRECISION.**

**AND THE PRODUCT-SPECIFIC NAMES ARE **NOT** IN THE MINED LIST AT ALL:  **THE CLASSIC PRODUCT
PARAMETERS (`sysparm_query`, `jql`, `rest_route`, `s`) **LIVE IN THE SERVER'S CODE,  **NOT IN THE
CLIENT'S BUNDLE**,  **SO A MINED NAME LIST NEVER CONTAINS THEM.**  **AND A PRODUCT-SPECIFIC
PARAMETER IS A DIFFERENT CODE PATH:  **`?rest_route=/wp/v2/posts&search=<P>` AND `?s=<P>` DO NOT
REACH THE SAME QUERY BUILDER**  --  **SO SEND BOTH.**

---

### L-BUNDLESEAMWIDE -- THE BUNDLE-ONLY-HOST SEAM, RE-APPLIED ESTATE-WIDE, IS **CHEAP** AND IT IS **ONE** DISCOVERY SOURCE NO ENUMERATION REACHES

**THE SEAM:  **A MINER THAT EXTRACTED **PATHS** AND **PARAMETER NAMES** MISSES THE **HOST**  --
**AND AN API HOST THAT IS NAMED ONLY INSIDE ANOTHER HOST'S JAVASCRIPT IS ON NO SUBDOMAIN LIST,  **IS
IN NO RECON CORPUS,  **AND HAS NEVER BEEN PROBED.**

**AND THE ESTATE'S ENUMERATION CANNOT FIND IT EITHER:  **SUBFINDER AND THE CERTIFICATE TRANSPARENCY
LOGS FIND **NAMES**,  **AND AN API HOST NAMED ONLY INSIDE A BUNDLE IS NOT A NAME ANYWHERE ELSE.**

**AND THE COST OF THE WHOLE SWEEP IS **ONE PASS OVER THE LOCAL FILES**  --  **THE MINING IS LOCAL,
AND THE RESOLUTION AND THE PROBING COME LATER,  **AND ONLY FOR THE HOSTS THE PASS FINDS.**

**AND THE DIFF MUST BE AGAINST **THE SQLi CORPORA'S OWN HOST SETS**,  **NOT AGAINST A SUBDOMAIN
LIST**  --  **SO THE OUTPUT IS PRECISELY "THE HOSTS THAT WERE NEVER SQLi-PROBED"**,  **AND NOT
"THE HOSTS WE HAVE NEVER HEARD OF".**  **AND THE APEXES MUST BE FILTERED OUT:  **A BUNDLE
REFERENCES ITS OWN APEX ALL THE TIME,  **SO `www.telekom.de` AND `telekom.de` COME OUT OF THE
SEAM EVERY TIME,  **AND THEY ARE NOT NEW HOSTS.**

**AND THE MEASURED RESULT ON THIS ESTATE:  **409 JAVASCRIPT FILES READ,  **10 IN-SCOPE HOSTNAMES
MENTIONED INSIDE THEM,  **AND **9** OF THEM NEVER TOUCHED BY A SQLi TASK**  --  **AND EVERY ONE OF
THE **9** WAS **AN APEX OR AN ALREADY-KNOWN HOST**  --  **SO THE SEAM IS **A CLEAN NEGATIVE** FOR
THIS ESTATE **AT THIS CORPUS DEPTH.**  **AND A CLEAN NEGATIVE IS A RESULT:  **IT IS THE ONE
DISCOVERY SOURCE THAT WAS MEASURED AND FOUND EMPTY,  **AND THE NEXT SESSION DOES NOT RE-SPEND IT.**

---

### L-ORREACHED -- THE SHAPE THAT HAD NEVER BEEN TRIED WAS **REACHED**, AND THE ANSWER WAS CLEAN

**THE MEASURED RESULT,  **AND IT IS THE FIRST TIME THE "OR"** SHAPE WAS EVER SENT IN AN
OBFUSCATED FORM ON THIS ESTATE**:  **THE "OR"-FAMILY FORMS WERE SENT ON **968** ROWS OVER **54**
HOSTS,  **AND THE EDGE WAS EVADED ON **765** OF THEM**  --  **THE TAB-SPLIT ("o<TAB>R") REACHED THE
APPLICATION ON **522** ROWS,  **THE NEWLINE-SPLIT ("o<NL>R") ON **522**,  **THE WORD SPLIT
("o/**/R") ON **158**,  **THE DOUBLE-ENCODED OR ON **41**,  **AND THE CASE SPLIT ("oR") ON **9**.

**AND ON **EVERY** ONE OF THOSE ROWS THE PAIR CAME BACK CLEAN**  --  **"THE BODIES ARE IDENTICAL
ONCE THE ECHOED PAYLOAD IS REMOVED"**  --  **AND THE IMPACT TEST SPLIT THEM THREE WAYS:  **369** ON
A **LIVE SURFACE** (the bypass reached the application and the application answered),  **256** AT AN
**AUTH GATE** (the application answered **401** -- **so the parameter WAS NEVER READ**),  **AND 140**
ON AN **SPA SHELL** (the target path's response is byte-identical to the root's -- **so there was no
handler behind the path**).

**AND **ZERO** DIFFERENTIALS.**  **SO THE CLASS IS NOW CLOSED OVER THE MOST UNIVERSAL SHAPE,  **AND
THE CLOSURE IS A **MEASUREMENT** INSTEAD OF AN ASSUMPTION**  --  **AND **THAT IS THE WHOLE POINT
OF SENDING THE SHAPE AT ALL:  **A CLOSURE OVER A SHAPE THAT WAS NEVER SENT IS NOT A CLOSURE.**

**AND THE SECOND HALF,  **WHICH CORRECTS THE HUNT'S OWN GATE 25:  **THE WORD SPLIT IS **NOT** THE
FORM THAT WORKS FIRST,  **EVERY TIME**  --  **ON THIS ESTATE IT WAS **STILL-BLOCKED ON **804** OF
**963** ROWS**,  **WHILE THE TAB GOT THROUGH ON **517**.**  **SO THE RANKED ORDER OF THE TRANSFORMS
IS **THE TAB FIRST**,  **AND THE WORD SPLIT IS **NOT** AUTOMATICALLY FIRST**  --  **AND THE ORDER
MUST BE **MEASURED PER EDGE**,  **NOT CARRIED OVER FROM ANOTHER ESTATE.**

---

### L-CARRIERNOTREAD -- A CARRIER SWEEP IS A QUESTION ABOUT THE APPLICATION, AND ITS ANSWER IS A LIST OF NAMES

**THE MEASURED RESULT:  **THE HEADER, THE COOKIE AND THE PATH-SEGMENT CARRIERS WERE SENT ON **352**
ROWS OVER **61** HOSTS,  **AND EVERY SINGLE ONE OF THE EIGHT HEADERS AND EVERY ONE OF THE EIGHT
COOKIES CAME BACK **NOT-READ** --  **THE APPLICATION IGNORES THEM.**  **THE TWO EXCEPTIONS ARE NOT
EXCEPTIONS:  **`X-Requested-With` AND `X-Custom-Request-Id` CAME BACK **ECHO** --  **WHICH MEANS
THE CARRIER COMES BACK IN THE RESPONSE**  --  **SO IT REACHES **THE RESPONSE** AND NOT **A QUERY**,
**AND AN ECHO IS NOT A FINDING.**

**AND THE PATH SEGMENT:  **FOUR ROWS CAME BACK **READ-REFLECTED** (the segment value returns in the
400 body)  --  **AND THE CLOCK THROUGH THAT CARRIER RETURNED **NO-DELAY** (the margins were **-0.112 s**
AND **-0.012 s** against a **4 s** sleep)**  --  **SO THE SEGMENT REACHES THE RESPONSE AND NOT A
QUERY.**

**AND THE RULE:  **A CARRIER SWEEP PRODUCES **A LIST OF THE CARRIERS THE APPLICATION READS**,  **AND
THE LIST IS THE FINDING**  --  **AND IT IS OBTAINED BY **READING THE APPLICATION'S OWN BUNDLE**  --
**BECAUSE **THE BUNDLE NAMES THE HEADERS THE CLIENT SETS**  --  **AND THE MEASUREMENT CONFIRMS OR
CONTRADICTS IT.**  **AND THE FINDING WAS **A NEGATIVE**,  **AND A NEGATIVE LIST IS WORTH AS MUCH AS
A POSITIVE ONE:  **IT IS THE LIST OF THE CARRIERS THE NEXT SESSION DOES NOT RE-SEND.**

**AND THE CARRIER IS ALSO **NOT** A BYPASS:  **A PAYLOAD MOVED TO A DIFFERENT CARRIER IS **NOT** A
BYPASS OF THE QUERY-STRING FILTER**  --  **PUTTING IT IN X-Forwarded-For TAKES IT **OUT OF** THE
QUERY STRING,  **THE EDGE NEVER SAW IT,  **SO NOTHING WAS EVADED**  --  **IT IS A DIFFERENT CARRIER,
AND IT MATTERS **ONLY IF THE APPLICATION READS THAT CARRIER INTO A QUERY.**

---

### L-HARNESSHANG -- A SWEEP THAT HANGS ON ONE HOST WRITES NOTHING, UNLESS IT WRITES INCREMENTALLY

**THE MEASURED CASE:  **THE OR-FAMILY SWEEP WROTE **963** OF **968** ROWS TO A PARTS FILE,  **AND
THEN HUNG** --  **ONE HOST'S THREAD WAITING ON A SOCKET THAT NEVER ANSWERS**  --  **AND THE PROCESS
SAT THERE FOR **SIX HOURS**  **PRODUCING NOTHING**  --  **AND **A HARNESS THAT WRITES ONLY AT THE END
WRITES NOTHING AT ALL IF IT IS KILLED.**

**SO THE RULE HAS TWO HALVES:**
  1. **WRITE EVERY ROW TO THE PARTS FILE **AS IT IS MEASURED**,  **AND FLUSH IT**  --  **SO THE
     PARTS FILE IS THE RAW RECORD,  **AND A KILL COSTS THE LAST ROW AND NOT THE RUN.**
  2. **PUT A HARD TIMEOUT ON **EVERY** REQUEST,  **AND A HARD TIMEOUT ON **EVERY** THREAD**  --  **A
     THREAD THAT IS STILL ALIVE AFTER ITS BUDGET IS **NOT** A THREAD THAT WILL FINISH.**

**AND THE ASSEMBLY MUST READ **THE PARTS FILE**,  **NOT THE ROWS IN MEMORY**  --  **SO THE RESULT
FILE CAN BE REBUILT FROM THE PARTS AFTER A KILL,  **AND THE MISSING ROWS CAN BE MEASURED
SEPARATELY WITH A TIMEOUT**  --  **WHICH IS EXACTLY WHAT WAS DONE:  **THE **5** MISSING ROWS WERE
**ALL** ON **ONE** HOST (`unified.portal.cloud.telekom.net`),  **THEY WERE MEASURED,  **AND THE
RESULT FILE WAS ASSEMBLED FROM **963** PLUS **5** = **968** ROWS.**

**AND THE GENERAL FORM,  **WHICH THE HUNT ALREADY KNOWS IN ANOTHER SHAPE (L-PIPEDEADLOCK):  **A
PROCESS THAT IS ALIVE IS NOT A PROCESS THAT IS MAKING PROGRESS**  --  **AND THE TELL IS **THE PARTS
FILE STOPPING GROWING**  --  **AND THE FIX IS TO **MEASURE THE GROWTH**  --  **NOT TO WAIT.**
### L-MASKEDSELF -- THE SELF-SAME GATE MUST COMPARE **MASKED** BODIES, OR IT VOIDS EVERY SURFACE THAT CARRIES A CSP NONCE

**THE DEFECT,  **AND IT IS **A DEFECT IN THE GATE** AND NOT IN THE TARGET:  **THE SELF-SAME GATE
ANSWERS "DOES THE SAME PAYLOAD COME BACK THE SAME TWICE?"  --  **AND IT COMPARES **THE RAW
BYTES**.**  **AND A SURFACE THAT CARRIES A PER-REQUEST VALUE  --  **A CSP NONCE, A CSRF TOKEN, A
SESSION KEY**  --  **ANSWERS "NO" EVERY TIME**  --  **SO THE GATE VOIDS **EVERY** PAIR ON IT**  --  **EVEN
WHEN THE VALUE IS **PERFECTLY MASKABLE**  --  **EVEN THOUGH THE HARNESS ALREADY MASKS IT**  --  **AND
THE MASKING IS NEVER REACHED,  **BECAUSE THE GATE RUNS FIRST.**

**THE MEASURED CASE:  **`sporttickets.telekom.com` AT `/`  --  **A **LIVE** (200) **LOGIN FORM WITH
`username`, `password` AND `returnUrl`**  --  **AND THE PER-REQUEST VALUE IS A **CSP NONCE**:
`nonce="Gageh4Y9ucbmWpbOHlVLodw5S8W02Nv7ybtZ2RC9UvI="` AGAINST
`nonce="f/C/ykZXLBrclXMOwVPLBr5T0w43XjYzJOhdHrCfeVM="`  --  **29 DIFFERING REGIONS,  **ALL OF THEM
NONCES**  --  **AND THE VOID LEFT THE ROUND WAS **A VOID ON A LIVE SURFACE**,  **WHICH IS THE ONE KIND
OF VOID THAT MATTERS.**

**THE FIX IS **ONE LINE**  --  **AND IT IS THE SAME IDEA AS `L-NOISESLOT`:  **THE COMPARISON MUST BE
MADE **WHERE THE NOISE IS**,  **NOT ON THE RAW BYTES:**
```python
if mask(ba2) != mask(ba):      # **NOT** `if ba2 != ba`
    row['the_verdict'] = 'VOID-UNSTABLE'
```
**AND THE SAME FIX APPLIES TO **THE STABILITY GATE**,  **WHICH COMPARES THE TWO IDENTICAL CONTROLS.**

**AND THE DISCIPLINE THE FIX DOES **NOT** RELAX:  **ONE COOKIE JAR FOR THE WHOLE PROBE**  --  **A CSRF
TOKEN IS AN IDENTITY AND IT TRAVELS IN THE SESSION COOKIE** (L-CSRFSESSION)  --  **AND THE MASK IS
**CONTEXTUAL** (THE TOKEN AROUND THE VALUE),  **NOT A LIST OF VALUE SPELLINGS**  --  **AND THE NULL
CONTROL IS STILL THE DECIDER ON A REFLECTING SURFACE.**

**AND THE NULL CONTROL EARNED ITS PLACE IMMEDIATELY:  **THE `returnUrl` PARAMETER **CAME BACK AS A
DIFFERENTIAL**  --  **AND **THE NULL CONTROL CAME BACK **AS A DIFFERENTIAL TOO**  --  **BECAUSE THE
SURFACE **REFLECTS** THE PARAMETER**  --  **AND THE PROOF IS THE PAGE'S OWN FORM:**
`<form method="post" action="/?returnUrl=Sq7Z%27%20AND%20%271%27%3D%271">`  --  **THE ONLY DIFFERING
CHARACTER BETWEEN THE TWO HALVES WAS **'1'** AGAINST **'2'**,  **AND IT WAS **THE ECHO**  --  **SO TWO
TERMS WITH **THE SAME** SQL TRUTH VALUE MATCH **THE SAME** SET**  --  **AND THE PARAMETER IS **NOT**
INJECTABLE**  --  **AND THE CLOCK CONFIRMED IT:  **THE MARGIN WAS **-0.885 s** AGAINST A **4 s**
SLEEP.**

**AND THE GENERAL FORM:  **A VOID IS NOT A VERDICT,  **AND A VOID CAUSED BY **THE HARNESS** IS NOT A
VOID AT ALL**  --  **IT IS A DEFECT**  --  **AND THE TELL IS THE SAME ONE THE HUNT ALREADY HAS:
**THE SAME PAYLOAD CAME BACK WITH **THE SAME LENGTH** AND DIFFERENT CONTENT**  --  **AND **THAT** IS
THE SHAPE OF A MASKABLE PER-REQUEST VALUE**  --  **AND A MASKABLE VALUE IS NOT A SURFACE,  **IT IS A
NOISE.**  **SO:  **BEFORE A VOID IS ACCEPTED,  **ASK WHETHER THE MASK WAS APPLIED**  --  **AND IF IT
WAS NOT,  **THE VOID IS THE HARNESS'S,  **NOT THE TARGET'S.**
