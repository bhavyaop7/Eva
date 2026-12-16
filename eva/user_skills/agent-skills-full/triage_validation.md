> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Field lessons: 11 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Original text of this page, unchanged: `/workspace/eva-skills/original/triage_validation.md`.

# TRIAGE & VALIDATION

One wrong answer = STOP **this finding**. Kill **the finding**. Move on **to the next test class**.

> **Scope of "STOP" in this skill:** This skill's gates kill INDIVIDUAL FINDINGS that fail validation. They do NOT authorize stopping the engagement. Killing a finding via the 7-Question Gate just means *that finding* doesn't get submitted — every other test class in the engagement is still pending. See `redteam-mindset` "do not STOP primary directive" for the coverage-axis rule.

> "N/A hurts your validity ratio. Informative is neutral. Only submit what passes all 7 questions."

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

Check the never SUBMIT list below. If it's on this list without a chain → **KILL IT.**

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

## Never SUBMIT LIST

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

## CONDITIONALLY VALID — CHAIN required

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
4. **Admin bypass**: "Admin can do X" is never a bug → kill it immediately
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
false negative. Always pair the probe with a made-up client id **and** a made-up realm on
the **same** endpoint: if all three answers come back identical, the endpoint is not
discriminating and none of your probes proved anything.

### L-A-PUBLIC-CLIENT-NEEDS-NO-SECRET -- send the grant WITHOUT the secret

Keycloak's built-in `admin-cli` and `account` clients are **public**: they have no secret, so
the Resource Owner Password Credentials grant runs with **no `client_secret` parameter at
all**. A probe that always sends `client_secret=...` cannot tell a public client from a
confidential one, and it will wrongly conclude the grant needs a credential.

So, when you probe a direct grant, send it **twice**: once with no secret, once with the
client's real secret, and once with a wrong secret. `invalid_grant` with **no secret
present** means the client is public -- which is a materially different finding from
"the grant is open", because it removes the client credential from the attack entirely.

### L-A-CHART-DEFAULT-IS-NOT-THE-DEPLOYED-KEY -- prove it with a per-host key-vs-control

A public Helm chart that ships `edc.api.control.auth.apikey.value=password` is a **leak on
every pull** -- but it is NOT proof that the deployed service uses it. The honest test is a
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
default -- and the default is frequently the **more privileged** of the two. On this
estate the override pointed at a **dev** collector and the default pointed at the
**production** one. Both were live.

So: **read the library's own default**, not just the value the app injects, and check where
the default endpoint points. Two credentials in one file, scoped to two different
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
running application's own traffic shows you. Use a marked, synthetic event.


### L-A-429-IS-NOT-A-VERDICT -- a third party's rate limit is not a refusal

When you probe a third-party ingest endpoint repeatedly in one session, you will meet its
rate limiter: `HTTP 429 {"error":"too_many_requests"}`. **That is not a credential
verdict** -- and worse, it can arrive *after* the successful probes, so it tells you nothing
about the key.

The two disciplines:

1. **Read the limiter's own headers**: `ratelimit-policy: 120;w=60`, `ratelimit-remaining`,
   `ratelimit-reset`. A `GET` on the service's root usually still answers, so you can read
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

**THE WRITE-GRANT PROBE must SURVIVE THE PLANNER.** A DELETE filtered on a column that does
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

    /authui/userFindPwd/exists -> {"count":0} for all three
    /authui/fpwd/userexists -> {"result":"domain or user not found"} for all three
    /authui/register/exists -> {"isExisted":false} for all three
    /authui/login/verify -> {"needVerify":true} for all three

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
wrong. Two shapes that mean opposite things:

* the **failure page** of a login form, and
* the **login page itself**, which the failure page's own JavaScript redirects to
  (`location.href='.../SiteMain.jsp?errorusr=1'`).

A headless-browser renderer shows you the **login page** for a FAILED login -- so a
classifier that reads the page concludes "the login succeeded" when it did not.

**So: the verdict is the PAIR.** Send the candidate and its control, and compare them
**byte for byte**:

* identical -> the candidate was refused, and the class is closed;
* different -> the candidate was accepted, and the class is open.

**And the pair is only meaningful from an address that is NOT locked out.** If the
target locks your address out after N attempts, then "the default password was refused"
and "this address is locked out" produce the SAME bytes, and the negative result is
worth nothing. **So measure the lockout state first, and test from an address that is
below the threshold.** A keyless, non-archiving second vantage point:
`https://api.microlink.io/?url=<url>&meta=false&data.body.selector=body`.

### L-200-LOGIN-IS-401 - an auth filter that answers 200 has hidden the whole tree

An auth filter that serves the **login page with HTTP 200** (instead of a 302 to the
login page, or a 401) makes **every protected path look public**: each one answers 200
with a body, and a "is it a differential?" check has to compare that body with the
control's -- which is exactly the "200 + the SAME body as the control" case.

So on any host with a login form, **a 200 is only a finding if the body is NOT the
login page.** Compare the body with the control's, and check the `<title>` and the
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
project) answers **404** for a made-up name, because the name is part of the route. A
**catch-all** answers **200** for every name. So:

* the control answers **200** -> **catch-all, not a finding** (whatever the bodies say);
* the control answers **401/403/404** -> **a real, name-specific route**;
* the control answers **nothing** (a timeout, a dropped connection) -> **INCONCLUSIVE**,
  and an inconclusive control **never** promotes a host to a finding.

**AND THE CATCH-ALL TEST must BE ASKED **PER PARAMETER**, NOT PER HOST.** A host can
serve a single-page catch-all at the root **and** run a real identity provider behind a
path prefix (`/auth`, `/keycloak`). A per-host test throws the whole host away and
loses a real instance.

### L-A-MARKER-ONE-RELEASE-OUT-OF-DATE-SILENTLY-DISMISSES-A-FINDING

A **positive marker** (the string that proves a document is the thing you claim) must be
**checked against a known positive before it is used to reject a hit.** The Keycloak
administration console's `<title>` is:

* **"Keycloak Administration UI"** on the WildFly-era distribution, and
* **"Keycloak Administration Console"** on the Quarkus distribution.

A harness that looks for the first string **scores every public console as "not public"** --
while the paired control has already proved the route was name-specific. **A marker that
is one release out of date does not fail loudly; it dismisses the finding.** The same
applies to a JSON key, a response header and a cookie name.

### L-THE-GRANT-VERDICT-IS-THREE-VALUED - only one of the three answers is the finding

An OAuth token endpoint's answer to a password grant has **three** distinct meanings,
and **scoring the wrong two as failures invents a finding that does not exist**:

| the answer | the meaning | is it a finding |
|---|---|---|
| `invalid_grant` | **the grant RAN and the credential was wrong** | **yes -- and only if the controls separate** |
| `unauthorized_client` | the client exists but may not use direct access grants | **no -- the grant is DISABLED here** |
| `invalid_client` | the client id or its secret is wrong (or the client does not exist in that realm) | **no** |

**AND THE SAME RULE GOVERNS THE LOCKOUT TEST.** "Eight wrong passwords produced one
distinct answer" is only evidence of **no lockout** if the eighth answer was
`invalid_grant`. **Eight answers of `invalid_client` are ONE distinct answer** -- and
they would "prove" no lockout of a client **that does not exist**, which is a measurement
of nothing. **A test must be gated on the thing it is measuring.**

### L-A-VENDORS-STOCK-API-REFERENCE-IS-NOT-A-CONTRACT-DISCLOSURE

A published API specification is a finding **when it is the TARGET'S OWN contract**, and a
**version disclosure** when it is the **vendor's stock reference document** -- and the two
look identical in a word count. Google Looker's `swagger.json` is served by every Looker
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

**THE TWO 400 PAGES ARE DIFFERENT DOCUMENTS, AND THAT IS THE WHOLE PROOF.** Hash both: if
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
runs and therefore never reports**. A shared HTTP helper returned its response headers
**only** inside `r['headers']` (lowercased), and a verdict function read
`r.get('location')` -- a key that **never existed**. `Location` came back `None` every
time, so the verdict function's **first branch** (the one that says "REDIRECTED TO THE
ATTACKER") **could not fire**, and a genuine `302` to an attacker's origin was recorded
as "302 to the provider's own login page". The run looked clean, and it was **wrong**.

**THE RULES THAT MAKE THIS IMPOSSIBLE:**

1. **Read a header from ONE place only**, and **assert it is non-empty on at least one
   response** before trusting any verdict that depends on it.
2. **Print the header's value for EVERY case**, not only the interesting ones. A run whose
   output shows `the Location: (none)` on every line **is telling you the check is dead** --
   read the output as evidence about the harness, not only about the target.
3. **A verdict function's branches must be ordered so that the most severe answer is
   checked FIRST against the raw value**, and the raw value must be **the value the server
   actually sent**.
4. **Re-run a negative result after any harness change.** A close produced by a harness
   that has since changed is not a close until it has been re-run.

**THE SAME RULE APPLIES TO EVERY FIELD A HELPER PROMISES** (`server`, `content-type`,
`set-cookie`, `location`, `www-authenticate`): **a field that is documented but not
populated is a silent, total blind spot.**

### L-GATE-EVERY-ROW-ON-THE-CONTROL - a sweep row that is not gated is not a measurement

A sweep that fires the same request against many targets produces a table full of numbers,
**and most of them can be void without anything looking wrong.** In one estate-wide sweep of
**212 realms**, **6 148 requests** were sent, and **154 of the 212 realm rows were VOID**:

| the control's answer | the realms | what it means |
|---|---|---|
| the expected refusal | **58** | **a real endpoint -- the rows count** |
| a redirect to the application's own session-expiry page | **128** | **the two catch-all hosts -- NOT an OAuth endpoint at all** |
| the same `400`/`500` the test gets | **26** | the request is refused before the parameter is evaluated |

**A catch-all host answers `200` for every path and `302` to its own login for every
authorization request -- and its rows look exactly like a realm's rows in the output.**
**So: every row must carry its own control, and the row is reported only when the control
discriminates.** **And the count of void rows belongs in the record** -- "248 registrations
found across **58** realms" and "across 212 realms" are different claims, and only the first
is true.

**THE SAME RULE GOVERNS A SUB-SWEEP:** 1 298 of the 1 624 valid probes answered "this client
is not in this realm". **Those are not failures -- they are the census working.** **Separate
the "the endpoint is not there" answer from the "the value was rejected" answer, and report
each count.**

### L-THE-CONTROL-MUST-ANSWER-THE-QUESTION-THE-ROW-IS-ABOUT

A paired control is not "the same path, made up" — it is **the answer to the question the
row is asking**. Two ways this goes wrong, both caught by a harness in one session:

| the row is about | the WRONG control | the RIGHT control |
|---|---|---|
| "is this path a real route?" | "a made-up path answers 404" — **but the host is a catch-all that answers 200 with its index for every path** | **"the made-up path must not carry the payload"** — a **document** comparison, not a status comparison |
| "is this key live?" | "the endpoint answered 200" | **"the made-up key answers differently"** — and if it does not, **the key's liveness is NOT proven and the report must not claim it** |

**A CONTROL THAT IS WRONG ABOUT THE TARGET'S BEHAVIOUR MAKES THE WHOLE TABLE MEANINGLESS** —
and, worse, it fails **open**: the row looks fine, the table looks clean, and the finding
rests on a comparison that was never made.

### L-A-CHECKER-MUST-KNOW-WHAT-IT-IS-CHECKING

A report quotes three different kinds of thing in backticks: **a file it cites**, **a web
path on the target**, and **a bare name** (`scope.txt`, `config.json`). **A checker that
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
WITHOUT ITS SLASH IS WRITTEN IN A WAY THAT A PATH-EXISTENCE CHECKER WILL FLAG.** **Fix the
writing, not the checker, in that case — and fix the checker when the token was never a
citation at all.**

### L-A-NUMBER-FROM-AN-INSTRUMENT-NEVER-PROVED-AGAINST-A-CONTROL IS NOT DATA

**THE MISTAKE.** A sweep resolved 61 728 candidate names and printed **"1 266 live"** —
a plausible, specific, actionable number. It was **completely false**. The line was:

```python
for n, ips in zip(cands, ex.map(doh_a, sorted(cands))):
```

**`cands` IS A SET, AND `ex.map` ITERATES `sorted(cands)` -- SO EVERY NAME WAS PAIRED WITH
ANOTHER NAME'S ANSWER.** The resolver was asked about 61 728 names and the printer was
handed 61 728 answers, in **two different orders**. A second resolver then returned
**NXDOMAIN for every one of the "live" names.**

**WHY IT MATTERS MORE THAN A NORMAL BUG.** **A mis-paired zip does not crash and does not
look like a bug -- it produces a number, and the number reads like data.** A crash tells
you to look. A wrong number tells you to file. The hunt would have written "1 266 live
hosts" into a report and hunted 1 266 names that do not exist.

**THE THREE RULES THAT PREVENT IT:**
1. **ONE ORDERED LIST ON BOTH SIDES OF THE ZIP.** `order = sorted(cands)` and then
   `zip(order, ex.map(fn, order))` -- never `zip(cands, ex.map(fn, sorted(cands)))`.
   **If a set is on one side and a sorted copy on the other, the pairing is a guess.**
2. **PROVE THE INSTRUMENT ON A CONTROL BEFORE THE RUN.** A name that must resolve and a
   name that must not. **If the control does not discriminate, the run stops -- no data
   comes out of a broken instrument.** This is the same rule as "gate every row on its own
   control", applied to the *instrument* instead of the row.
3. **RE-VERIFY EVERY "HIT" ON ITS OWN, OUTSIDE THE MAP.** Re-query each surviving name
   singly and **drop the ones that do not survive**. **This catches the whole class of
   "the answer belonged to something else" errors, whatever their cause** -- a mis-paired
   zip, a cached entry under the wrong key, a reused connection.

**AND THE GENERAL FORM:** *a negative result from an instrument that was never proved is not
a negative result.* The hunt already learned this the hard way with the shared HTTP helper
that never populated a top-level `location` — **the `redirect_uri` verdict's first branch
could not fire, and the first close was invalid.** A silent instrument and a mis-paired zip
are the same failure: **the pipeline runs, the output looks right, and the output means
nothing.**

---

## L-ECHO-2 — An unconditional success response measures nothing (2026-11-28, CIAM / password-reset hunt)

A `200 {"success":true}` from a "send the code" endpoint is **not** evidence that a code was
queued, that the account exists, or that the destination was honoured. **Run the same request
three ways and compare:**

| variant | what it proves |
|---|---|
| real subject + real destination | the happy path |
| **non-existent subject** | whether the success is an **echo** |
| **bogus tenant / bogus method / malformed destination** | whether the field is even read |

In the hunt that produced this lesson, `send_otp` returned `200 {"success":true}` with a
per-request 3-char `otpIdentityCode` for **a non-existent account, a bogus tenant and a bogus
method**. Every "the code was queued for this victim" claim built on that 200 was wrong, and a
finding that had already been written into a register had to be retracted.

**Rule: if the response is identical for a subject that does not exist, the response carries no
information.** Report the *request* as the finding (the endpoint is unauthenticated and
unthrottled) and never the *response*.

## L-OTP-ORACLE — Measure the whole OTP-verification posture, not just the 429 (2026-11-28)

For any short-code (OTP / 2FA / password-reset) verification endpoint, five measurements make
the finding:

1. **Is it session-free and pre-auth?** Send the wrong code with no cookie at all.
2. **Does the wrong-code answer differ from the no-request answer?** `time_out` vs
   `user_not_found` (or `invalid_code`) is a clean **oracle**: it says whether a challenge is
   outstanding for that subject. If the two answers are identical, the endpoint still throttles
   by subject but reveals nothing.
3. **Does a wrong guess consume the challenge?** Verify the challenge is still pending *after*
   N wrong guesses. If it survives, the whole space is reachable in one sitting.
4. **Is there any escalation?** Lockout, 429, captcha, or a growing delay after 50/100/1000
   wrong guesses. Measure the per-guess latency too — a server that takes 250 ms per guess is
   a real brake and belongs in the report as the mitigation that exists.
5. **How big is the space?** Take it from the shipped client (`maxlength`, `mask`), not from
   assumption. A 6-digit code is 10⁶; a 10-char alphanumeric code is 10¹⁵ and is a different
   severity conversation.

**Report what you measured, and separate "no rate limit" from "no rate limit *and* the space was
exhausted".** If the sweep did not finish, say so and name the remaining step — but the
defect itself (unauthenticated, no lockout, no captcha, oracle present, space known) is
reportable on its own, and it is a much stronger report when a single correct code is then
supplied to close the chain.

## L-RLSHORT — A rate-limit measured on a short-circuiting path measures nothing (2026-11-28)

`POST /login/.../email/send` returned `429` after six requests, and that looked like a solid
limit. It was not: the sixth request had been answered `429` because the *earlier* requests
short-circuited on `user_not_found` for a subject that does not exist, so the limiter was
counting **rejected** requests, not **attempts against a live challenge**. **Always measure the
limit on the path that actually reaches the check** (a real subject with a live pending
challenge) and on a **separate** path for the subject-existence oracle. The two limits are
independent and a single number conflates them.

## L-OTP-PREFIX — A short "identity code" next to a numeric code is a display prefix (2026-11-28)

Some flows return a 3-character alphanumeric `otpIdentityCode` alongside a 6-digit numeric code
and render it to the user as `PREFIX - 123456`, while **posting only the digits** to the verify
endpoint. Do not spend attempts treating the prefix as the secret: it is handed back to the
caller by the unauthenticated send endpoint, so it carries **no extra entropy for an attacker**
and the guessable space is the numeric part alone. Read the component that renders the input
to confirm exactly which characters are posted.

## L-DUPE — A SUBSET OF A PRIOR REPORT'S HOST SET IS NOT A NEW FINDING (2026-11-28)

**WRITE THE TITLE LAST.** A finding is a set of **assets**, not a set of numbers. Before a
report gets a number, compute the set difference against the **closest prior report**:

```
|new_hosts − (prior_report_hosts ∪ …)|
```

**IF THAT IS ZERO, THE FINDING IS FILED.** The prior host lists are usually machine-readable
(the prior report's census, its harness, its JSON result) — **read them, don't recall them.**
A draft that measured 153 hosts where the prior reports covered the same 153 hosts (100 %,
and the 17 it called "new" were the prior report's 17 **by name**) was **withdrawn**, not
filed.

**A MATCHING CLASS + REALM + ENDPOINT + MECHANISM IS A DUPLICATE EVEN WHEN THE COUNTS
DIFFER.** The counts do not create novelty; the assets do. **And if a prior report already
states the CHAIN you are about to write, you have written a summary, not a finding** — read
the prior report's *related* section, not only its summary.

**A SCORE THAT RISES WITH A SCALE THAT WAS ALREADY FILED IS INFLATION.** Two reports on the
same defect class, on the same realm, at the same endpoint, with the same mechanism, score
differently only because one of them counted the population twice.

**IF THE NEW MATERIAL IS only A FIX-SCOPE AID, A NEGATIVE RESULT, OR A CONFIGURATION DEFECT,
IT IS NOT A REPORT.** Keep it — in the closed-class evidence — and say so in those words.

**THE WITHDRAWAL IS A DELIVERABLE.** Keep the draft, its evidence and the arithmetic proof;
**make the proof exit non-zero if the overlap is ever below 100 %**, so it can never be used
to wave a finding through.

## L-NEGMATCH — A MATCHER THAT RECOGNISES NOTHING IS NOT A NEGATIVE (2026-11-28)

An automatic verdict function that looks for markers in a response body and **matched none of
its own markers** — because the platform rendered the message **inside its own themed error
page** rather than in the strings the matcher expected. **A page carrying a 400 and a
19 999-byte HTML body is not a negative; it is an UNREAD verdict.**

**Read the page's visible text.** Strip the markup, collapse the whitespace, and look at the
sentence a human would see: *"Registration not allowed"* is a **definitive close**, and it is
invisible to a matcher looking for `not_enabled` or `registration_disabled`.

**THE GENERAL RULE: AN ERROR PAGE IS A VERDICT IN PROSE. THE STATUS IS NOT THE VERDICT.**
The same applies to a control flow, a WAF page, and a framework's own error document: **read
it, do not pattern-match it.**

## L-GENERICERR — A GENERIC ERROR MESSAGE CANNOT TELL A SOUND GATE FROM A BROKEN ONE (2026-11-28)

Four forged bearer tokens — one that is not a token, an `alg=none` JWT, an `HS256` JWT signed
with a wrong secret, and a **well-formed `RS256` JWT signed with a wrong key** — **all
answered the same generic `403 {"errors":["Failed to decode token"]}`.**

**That generic message alone cannot distinguish a correctly verifying gate from one that
never checks the signature.** **THE DISCRIMINATOR IS THE FORGERY THAT IS STRUCTURALLY
PERFECT**: a well-formed `RS256` token with a wrong key reaches the signature path, so the
**same** error proves the signature **is** checked.

**So the token matrix must include a well-formed token signed with the WRONG KEY — not just
malformed and algorithm-confused ones.** Without it, a broken gate and a sound gate look
identical, and the honest report would have to say "cannot tell", which is itself a finding
about the measurement, not about the target.

## L-REGISTER — THE REGISTRATION ENDPOINT IS THE STEP THAT DECIDES A PASSWORD-GRANT CHAIN

An unthrottled password-grant surface on a realm with a **published** user directory is only
a *blind* attack until something tells the attacker **which usernames exist**. **The only
source of that is self-registration**, so **probe the registration endpoint before writing
the chain** — and probe it on **both** the realm itself and **any in-scope proxy** for it.

Three-valued answer: **the registration form** (usable) · **"Registration not allowed"**
(closed) · **an `Invalid parameter` page** (the parameter was wrong — **not a verdict on the
policy**, so re-probe with a client id that exists in that realm before concluding anything).

Related: [[L-DUPE]] · [[L-NEGMATCH]]

---

## L-COOLDOWN — A rate limit that leaves the attacker's state alive is not a mitigation (2026-11-29)

A "we do rate-limit" control has to be judged on **what it costs the attacker**, not on whether
an error code eventually appears. Measure three things about any lockout, challenge or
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

**A FINDING THAT CLAIMS "THIS IDENTIFIER EXISTS" must BE TESTED AGAINST AN IDENTIFIER THAT
CANNOT EXIST.** Two unsubmitted drafts claimed a username-enumeration oracle on an OTP
gateway on the strength of a **content-length gap** and a **timing gap** — and both were
**refuted** the moment an alias that cannot exist was tried:

* the marker element the draft called "only emitted in the valid-user response" **was emitted
  for every alias**, valid or not;
* the **second-stage form was served for an alias that cannot exist** — the server did not
  check the identifier before serving it;
* the timing did not separate them (**1.09×**, the same band);
* **and the second-stage answer was identical for all four aliases.**

**THE REAL DISCRIMINATOR WAS SOMETHING ELSE ENTIRELY — THE CSRF TOKEN.** A fresh token
advanced the flow; a made-up or absent one did not. **THE DRAFT'S "INVALID USER" CONTROL WAS
AN INVALID-CSRF REQUEST**, and the ~320 ms "invalid user" figure was the invalid-CSRF
figure.

**THE RULE: EVERY ORACLE CLAIM NEEDS (a) A POSITIVE CONTROL — an identifier KNOWN to exist —
and (b) A NEGATIVE CONTROL — one that CANNOT exist — MEASURED THROUGH THE EXACT SAME REQUEST
SHAPE. AND THE CONTROLS must BE COMPARED WITHIN THE SAME DEPLOYMENT: the three deployments
answered the same page at 549 / 553 / 555 bytes, so **the length tracked the DEPLOYMENT, not
the USERNAME** — and comparing across deployments manufactures a false "three shapes".**

**A CLAIM THAT A REPORT'S NUMBERS WERE RIGHT BUT ITS INFERENCE WAS WRONG IS THE MOST
VALUABLE THING A HUNTER CAN PRODUCE** — **and the fix is to correct the draft, not to defend
it.**

## L-GENERICERR2 — A GENERIC JSON ERROR IS NOT A PRODUCT SIGNATURE (2026-11-28)

**A SWEEP THAT CLASSIFIES BY "THE BODY IS JSON WITH AN `error` FIELD" WILL COUNT A SPRING BOOT
APPLICATION AS A KEYCLOAK** — because Spring answers `{"error":"Unable to find matching target
resource method"}` for **every unknown path**. **305 of 332 raw hits were Spring.**

**THE STRICT SIGNATURE IS THE PRODUCT'S OWN**: a Keycloak answers `"HTTP 405 Method Not
Allowed"` (the token endpoint's answer to a GET), a RESTEasy error (`RESTEASY00x`), or a realm
document with `"issuer"` and `"token_endpoint"`. **THE VERDICT IS THE BODY — BUT THE BODY must
BE THE RIGHT BODY.**

Related: [[L-GENERICERR]] · [[L-NEGCTL]] · [[L-DUPE]]

## L-SHORT-CIRCUIT — A GENERIC "WRONG CODE" ANSWER MEANS YOU never REACHED THE COMPARISON (2026-11-29)

**THE RULE: BEFORE YOU MEASURE A BRUTE-FORCE OR RATE-LIMIT SURFACE, PROVE THE ENDPOINT ACTUALLY
REACHES ITS COMPARISON LOGIC. ONE REQUEST must PRODUCE A DISTINCTIVE, ATTEMPT-SPECIFIC ANSWER
AND YOU must SEE IT.**

A Synology Account OTP verifier answered `400 {"error_code":"time_out"}` to **1.14 million**
consecutive wrong codes. That looked like "no rate limiting anywhere". It was an artefact: the
same endpoint answered `200 {"pass":false}` for a wrong code **when a server-side pending
request existed**, and `time_out` when it did not. **The entire sweep had run against a
short-circuiting path that never compared a single code.** The "1.14 M attempts, no penalty"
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
answering about **your request's well-formedness**, not about the secret. A server that really
checks the secret usually has at least three distinct answers: "no such attempt", "wrong
secret", "attempt expired".

**THE ERROR VOCABULARY IS THE PROOF — read it out of the shipped client, not out of your
own probes.** The Synology sign-in SPA ships its whole error set:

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

**The UI treats `time_out` as a SYSTEM error and everything else as a USER error.** A user
error is the "wrong code" answer — here the `200 {"pass":false}` body — while `time_out` means
"there is no attempt to check". **One function in the shipped bundle told me which of my
answers were verdicts and which were short circuits; eleven days of sweeping could not.**

Related: [[L-OTP-ORACLE]] · [[L-RLSHORT]] · [[L-PENDINGTTL]] · [[L-ERRORVOCAB]]

## L-PENDINGTTL — MEASURE THE TTL OF THE PENDING REQUEST BEFORE YOU QUOTE ANY SWEEP (2026-11-29)

**MANY OTP VERIFIERS only COMPARE CODES WHILE A SERVER-SIDE "PENDING REQUEST" EXISTS**, and that
request is created by a *different* endpoint (a `send`/`request`/`challenge` call) and then
**expires**. If your sweep starts later than the TTL, every answer is the same generic
"no attempt" error and the sweep's headline number — "N attempts, no lock, no 429" — is a
measurement of nothing.

**MEASURE IT IN THREE STEPS, IN THIS ORDER:**

1. `send` (create the pending request) — record the exact time;
2. `verify` with a wrong code — confirm you get the **attempt-specific** answer
   (`{"pass":false}`, not the generic error);
3. poll `verify` once a minute until the answer changes back — **that interval is the TTL**.

**AND STATE WHICH GENERATION EACH SWEEP CHUNK TARGETED.** A sweep split into chunks against a
code that was re-sent mid-run produces a coverage number that is not a coverage number: chunk 1
hit code generation A, chunk 3 hit generation B, and no chunk ever covered the whole space
against one generation. **Re-sending an OTP invalidates the previous one** — so a "full sweep"
must run against a single generation with no re-send in the middle, and the report must say
so.

Related: [[L-SHORT-CIRCUIT]] · [[L-OTP-ORACLE]]

## L-ANONSESSION — "REQUIRES A SESSION" IS NOT AN ACCESS CONTROL UNTIL YOU INSPECT THE SESSION (2026-11-29)

An endpoint answered `401 session unauthorized`. The "session" was a single cookie that **every
visitor obtains by loading a public page** (`c2_nsdnse_lc`, set by `GET /` on the sign-in host).
Any anonymous attacker can obtain it, so it is **not** an access control — but until you fetch
it and re-test, the endpoint looks protected.

**THE TEST: fetch the cookie the way the browser does, replay the request with it, and see
whether the answer changes from "unauthorized" to a real verdict.** If it does, the endpoint is
**pre-authenticated in substance** and the cookie is decoration.

**SECOND HALF OF THE SAME LESSON — the establishing call matters.** In one flow the page-load
cookie was *not* enough: the endpoint still answered `401` until a `send`-style call had been
made in the same session. **So a session may be established by an API call, not by a page
load.** When an endpoint answers "unauthorized", replay the whole documented flow in order
(page load → send → verify) before concluding it is closed.

Related: [[L-SHORT-CIRCUIT]] · [[L-OTP-ORACLE]]

## L-DESTFIELD — A CLIENT-SUPPLIED "SEND IT HERE" FIELD IS A MAILBOX-PRIMITIVE, BUT 200 PROVES NOTHING (2026-11-29)

An SSO `send_otp` endpoint took a `destination` field and accepted **anything**: a real second
address, `not-an-email`, three spaces, `x@y.evil.invalid`. The shipped client only sends that
field for one method (`ForgotPassword`) and never for the other — yet the server honoured it for
both.

**THAT IS NOT YET A VULNERABILITY.** The send endpoint answered `200 {"success":true}` for
every one of those destinations, and **not one disposable inbox ever received a mail** — across
eleven providers. Two explanations fit that evidence equally well: the mail service refuses
disposable domains, **or the field is ignored and the code went to the account's registered
address**. A `200` from the send endpoint is an **echo**, not a delivery receipt.

**SO THE MEASUREMENT THAT MATTERS IS DELIVERY, AND IT NEEDS A MAILBOX YOU CAN READ.** Either:
(a) use a disposable provider whose API you can poll, trying **several** — one working provider
is enough, several failures are not evidence of anything; or (b) use two addresses you control
and see **which** one the code lands in — that also answers "is the field ignored?".

**AND IF NEITHER IS AVAILABLE, WRITE IT AS AN OUTSTANDING STEP, NOT AS AN IMPACT.** The
finding is then "the field is unvalidated and the server accepts it" — real, and worth a
paragraph — while the takeover stays explicitly conditional.

Related: [[L-ECHO]] · [[L-ECHO-2]] · [[L-RESETCHAIN]]

## L-RESETCHAIN — THE RESET-CODE VERIFIER IS THE ATTACK SURFACE, AND PASSWORD-LESS ACCOUNTS CLOSE THE WHOLE FAMILY (2026-11-29)

**In a password-reset flow the interesting endpoint is the one that CHECKS THE CODE, not the one
that sends it.** The shape worth hunting for is a verifier that takes only
`{email, verification_code}` — **no session, no login challenge, no identity code** — because
that is a pre-auth 6-digit brute force with a password write behind it.

**AND CHECK THE ACCOUNT SHAPE FIRST.** A password-less account answers
`400 {"error_code":"no_password"}` to the whole reset family, so **every reset-chain test
against such an account is vacuous** — and so is every report built on it. The account portal
tells you which family your test account belongs to
(`is_password_enabled`, `need_create_password`, `is_email_otp_enabled`, `is_totp_enabled`,
`is_two_factor_enabled`); read it before designing the chain, and if the account is in the
wrong family, **get the account into the right family** (create a password) rather than
reporting a chain you never exercised.

Related: [[L-DESTFIELD]] · [[L-OTP-BRUTE]] · [[L-ECHO]]

## L-SCHEMAFILTER — A GATEWAY THAT VALIDATES BODIES BEFORE ROUTING IS A FREE ROUTE ORACLE (2026-11-29)

**When a gateway validates request bodies against an OpenAPI schema before routing, the
400-vs-404 difference becomes a route oracle and the error text discloses the required
fields.** An OpenAPI-filtering proxy answers a request to a **real** route with a bad body:

```
400 {"error_desc":"error in openapi3filter.RequestError: request body has an error:
     doesn't match schema: Error at \"/login_challenge\":
     property \"login_challenge\" is missing"}
```

and a request to a route that does not exist with `404 {"service":"..."}`.

**Use it to recover the request shape of undocumented endpoints** — that error names every
required property one at a time, so you can walk a schema by sending an empty body and
reading what it asks for. **But check the false-positive rate first:** some gateways answer a
generic `400` for every path under a matched prefix, which makes the oracle useless. Probe one
obviously-bogus leaf under the same prefix; if it also answers `400`, the oracle is dead.

Related: [[L-SRP]] · [[L-OTP-BRUTE]]

## L-EDGEBLOCK — A 403 CAN BE A CACHED CDN ERROR OR A LIVE ORIGIN BAN; TEST A FRESH PATH (2026-11-29)

**When a target suddenly answers `403 Forbidden` for everything you send, decide which it is
before you start waiting or working around it.**

* `X-Cache: Error from cloudfront` + `Server: awselb/2.0` and an nginx error page = the CDN is
  serving a **cached** error for the paths it has seen;
* **the discriminator: request a path you have never requested before** (add a random query
  parameter, or a random path). If the fresh path also answers `403`, the **origin** is
  refusing your IP and no amount of cache expiry will help — you are in an IP ban and you must
  **pace everything** and wait.

**A live origin ban is a real constraint on the rest of the hunt.** Know which of your hosts
are behind the same origin: a ban on one can silently take down the others. Probe a sibling
host to map the blast radius before you conclude a surface is closed.

**AND WHILE YOU WAIT: KEEP A CHAINED MEASUREMENT RUNNING.** A background script that polls a
single cheap endpoint and then executes the deferred measurement the moment it answers costs
nothing and captures the window the instant it opens.

Related: [[L-RLSHORT]] · [[L-SHORT-CIRCUIT]]

## L-EDGEERR — THE EDGE'S OWN ERROR IS NOT A BYPASS (2026-11-29)

**When you are attacking a WAF or an edge rule, the verdict is the BODY, and the body must carry
what the path promised.** A bypass is **the application's own answer** — the admin console page, a
Keycloak document, a token endpoint that evaluates the credential.

**Three answers that are NOT bypasses, each with the reason the triager will use:**
* **the edge's `400`/`404`** — the edge rejected the malformed path EARLIER IN THE PIPELINE.
  **The gate did not open; the request never reached the thing behind it.**
* **the upstream's `502`** — the request reached the application and the application FAILED.
  **Still no content. A 502 is a signal to chase, not a finding.**
* **the application's own `404`** — **the edge rule WAS bypassed and the app WAS reached**, but if
  the thing you wanted is not there (the realm name is **not case-folded**), **the console was not
  reached and there is no finding.**

**A status change is not a gate opening. A `403` becoming a `502` is the weakest possible
signal**, and the gate that catches it is: **does the answer contain the thing?**

## L-KCPATHVAL — A MODERN KEYCLOAK REFUSES THE MATRIX PARAMETER ITSELF (2026-11-29)

**Do not build a report on a canonicalisation trick the deployment has already fixed.** Keycloak
validates its own request path and answers the classic bypasses with the application's own error:

```
{"error":"invalidCharacter","error_description":"Request path contains invalid character ';'"}
{"error":"missingNormalization","error_description":"Request path not normalized"}
```

**So the "matrix parameter bypasses the Apache deny rule" finding is DEAD on every deployment that
validates its own path — and the modern deployments are the majority.** **Check the deployment's
generation before you write the report**, and **say in the report which deployments still carry the
old behaviour and which do not** — a report that claims a bypass estate-wide when one host is
vulnerable gets closed for the other hosts.

## L-REDIRECT — FOLLOW IT, AND A REDIRECT BACK TO THE BLOCKED PATH IS NOT A BYPASS (2026-11-29)

**A 3xx IS A STEP IN THE FLOW, NOT THE END.** The dot-segment forms answered **302 with an empty
body**, pointing back at the canonical (blocked) path — **and following it returns the same 403.**
**A harness that compares only the FIRST response counts two "bypasses" that are in fact the edge
normalising the request and then blocking it.** **Follow the redirect, record the FINAL status and
the FINAL body, and treat "the follow landed back on the blocked path" as a close.**

## L-REPRODUCE — A SIGNAL THAT DOES NOT REPRODUCE IS NOT A SIGNAL (2026-11-29)

**The most common false positive in edge-rule work is a one-shot `502`/`503`/timeout**, because an
upstream that is momentarily unhealthy answers exactly as if a gate opened. **Re-run every anomaly
at least twice, on a different connection, before it is allowed to become a lead.** In an 8
624-request sweep the single anomaly — a leading-backslash form answering `502` where the control
answered `403` — **became a consistent `403` on the re-run: transient upstream flakiness.**

## L-VOCAB — A VOCABULARY THAT IS THE WRONG NOUN IS NOT A SWEEP (2026-11-29)

**Before spending a corpus, check what NOUN it is.** A 99 959-name corpus of **hostname labels**
(`reverse`, `trap`, `uat-trap`, `caas-t3413`) fed into a **realm** census is 26 hosts x 100 000
requests of noise. **The right vocabulary is what the estate ITSELF names** — the realm names in
the filed reports, the realm names in the live corpus, the built-ins. **50 names instead of 99 959,
every one of them a realm the estate actually names.**

**AND A CENSUS NEEDS A UNIVERSE-SHAPED CONTROL.** Include one name shaped like the thing but
impossible (`zzz-realm-does-not-exist-9x7`) and **it must not appear.** **Without it, a census
that returns everything has proven nothing.**

## L-CLIENTPOLICY — THE PASSWORD GRANT IS A PER-CLIENT POLICY, SO `admin-cli` IS NOT A PROXY FOR IT (2026-11-29)

**In Keycloak the OAuth2 password grant is a PER-CLIENT setting.** A realm can have `admin-cli`
with it disabled and its own business client with it enabled. **So a sweep that only asks about
`admin-cli` never learns which clients a realm has** — and the three-valued verdict is what makes
the policy readable:

```
invalid_grant      = the grant RAN
unauthorized_client = the client EXISTS but may not use the grant
invalid_client     = the client does not exist
```

**`unauthorized_client` is the only answer that proves a client exists**, and **`invalid_grant`
on a client that is not `admin-cli` is the finding** — because it means a **business** client runs
the password grant. **Always pair it with a made-up `client_id` control** to prove the realm and
the path are real before believing any of it.

## L-CENSUS — A CENSUS IS only AS WIDE AS ITS VOCABULARY, AND IT NEEDS A CONTROL (2026-11-29)

**A PRIOR REPORT'S NEGATIVE IS BOUNDED BY THE LIST IT PROBED — NOT BY THE TRUTH.** A filed report
stated that a Keycloak instance carried **one** realm, with the note *"21 realm names probed"*.
**Re-running the census with 22 003 names and a control name found THREE realms** — and the third
one had its own signing key, a public administration console and a running password grant.

**SO: A REPORT THAT PROVES "I CHECKED N NAMES" HAS PROVED NOTHING ABOUT THE NAMES IT DID NOT
CHECK.** **BEFORE FILING ANY CENSUS-BASED NEGATIVE, ASK WHAT THE LIST WAS AND WHETHER A WIDER
ONE EXISTS** — the hunt's harvested corpus is usually two to three orders of magnitude larger
than a hand-written list.

**AND EVERY CENSUS NEEDS A UNIVERSE-SHAPED CONTROL.** Put one name in that is shaped like the
thing and cannot exist (`zzz-realm-does-not-exist-9x7`, `zzctrl-no-such-client-9f2b`) and
**assert that it does not appear**. **A census that returns everything has proven nothing**, and
a census that returns *nothing* may simply have the wrong discriminator.

**THE DISCRIMINATOR IS THE BODY, NOT THE STATUS.** A realm that does not exist answers
`404 {"error":"Realm does not exist"}`; a client that does not exist answers
`401 {"error":"invalid_client"}` — **and that distinction is the whole instrument**: on some
hosts every client id answers `unauthorized_client`, and **there `unauthorized_client` proves
NOTHING**, so the grant state is *unmeasurable* and no claim may be made.

## L-POSITIONAL — THE RESULT must APPEAR WHERE THE MARKER WAS (2026-11-29)

**A NUMBER APPEARING SOMEWHERE IN A PAGE IS NOT A TEMPLATE EVALUATION.** The first SSTI verdict
in this class was *"the expected result is present in the payload response AND absent from the
control response AND the payload is not echoed literally"* — and it produced **78 "template
injections" out of 319 reflectors, every one of them junk**: an S3/Object-Storage bucket listing
whose XML contained `49`, a 403 "Access Denied" page whose *reference number* contained `49`, a
WAF block page.

**THE VERDICT must BE POSITIONAL.** Take the bytes that PRECEDE the marker in the control
response; the payload response must contain **that exact run of bytes** with the **evaluated
result in the marker's place**. **AND THE RESPONSE must BE A `200`** — a WAF block and an error
page are the edge and the application *refusing* the request, and a refusal is not a verdict.

**THIS IS THE SAME RULE AS THE EVERYWHERE-ELSE RULE, APPLIED TO A NUMBER INSTEAD OF A STRING:**
*is the marker replaced by the result, or is the result merely somewhere else in the document?*

## L-HDRHOST — A HEADER THAT REACHES THE REDIRECT TARGET OF A LOGIN PAGE (2026-11-29)

**When an application builds a redirect target from a client-supplied host header, the client
chooses where the browser goes.** **On a LOGIN PAGE that is a phishing primitive, not an open
redirect, and it should be scored as the composite.** **THE PROOF THAT THE HOST PORTION IS THE
CLIENT-SUPPLIED PART IS THE APPLICATION'S OWN PORT STILL BEING IN THE URL** — an application that
builds `scheme://<host>:<its own port><path>` leaves the port alone, so a changed host with an
unchanged port can only mean the host was the client's.

**THE VERDICT must SURVIVE THREE FALSE POSITIVES, AND EACH HAS A RULE:**
* **a page that DUMPS THE REQUEST HEADERS** → **the marker must be the HOST OF A URL**
  (`http://MARK`, `https://MARK`, `//MARK`, `host=MARK`). **An attribute-or-parameter pattern
  would match the header dump and manufacture a finding.**
* **a page that already contains the string** → **the control** (the same request with no header)
  must not contain the marker.
* **a signal that reproduces once** → **two distinct markers**, and both must be followed.

**AND MARK WITH AN RFC 2606 `.invalid` NAME** — it can never resolve, so **nothing is ever sent
to a third party**, and the `Location` header alone proves the defect.

**AND THE RELATION TO A PRIOR REPORT must BE STATED EXPLICITLY**: *"the same mechanism as report
`N`, but a different consequence and different hosts"* — **and if the same host appears in a prior
report for a DIFFERENT class, say so in the report, because the duplicate gate is about the
host AND the class, not the host alone.**

## L-PAIR — A BOOLEAN PAIR IS COMPARED WITH ITS OWN OTHER HALF (2026-11-29)

**THE SINGLE MOST EXPENSIVE MISTAKE IN AN INJECTION HUNT, AND IT IS MADE BY HARNESSES, NOT BY
HUNTERS.** The comparison *"the payload response differs from the baseline"* is **wrong**, because
**a parameter the application simply REJECTS differs from the baseline** -- a rejection is not a
boolean difference.

**THE PROOF, FROM THIS HUNT'S OWN FIRST VERSION:** `userapi.dih.telekom.com/api/v1/country?
locale=` was reported as an injection -- and **both halves of the pair returned the IDENTICAL
22-byte `"Language not supported"`.** The parameter was *rejected*; the rejection merely looked
like a differential because it was measured against the baseline instead of against the other half.

**THE RULE: `A != B`, never `A != CONTROL`.** **A BOOLEAN PAIR THAT IS COMPARED AGAINST ITS OWN
OTHER HALF CANNOT BE SATISFIED BY A REJECTION.**

**AND THE THREE THINGS A CANDIDATE must ALSO SATISFY BEFORE IT IS A FINDING:**
  1. **THE CONTROL IS STABLE ACROSS TWO REQUESTS** -- a page that varies by itself (the
     `growthhub` 404 page: 14 584 / 16 241 / 16 303 B for the same URL; `iot.telekom.com`'s
     `locales[]` array, which comes back in a RANDOM ORDER) manufactures a differential.
  2. **THE PAYLOAD ACTUALLY CHANGES THE ANSWER.**
  3. **THE DIFFERENCE REPRODUCES ON A SECOND ROUND** -- a signal that reproduces once is a signal.

**AND THE CONTROL must BE THE SAME PATH WITH A BENIGN VALUE OF THE SAME PARAMETER -- NOT THE
ROOT**, because adding a parameter can change the page entirely (a 200 at the root becomes a 404
at `/?id=`), and then "the payload changed something" is meaningless.

## L-ECHO3 — THE PAYLOAD ECHO COMES BACK IN THREE ENCODINGS, AND SO DO THE PER-REQUEST IDS (2026-11-29)

**BEFORE YOU COMPARE TWO BODIES, STRIP EVERYTHING THAT IS NOT THE VERDICT. THE LIST IS LONGER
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

**A BODY THAT DIFFERS only BY ONE OF THESE IS NOT A DIFFERENTIAL.** **AND A MISSING KEY must
RETURN `None`, NOT `0`** -- `j.get('data', [])` returns an empty list for a missing key and
`len([])` is `0`, so **every error response read as "zero records"** and the detector fired on
the 400s.

**THE MEASURE OF A GOOD HARNESS IS NOT HOW MANY CANDIDATES IT PRODUCES -- IT IS HOW MANY IT
KILLS, AND WHETHER IT CAN SAY WHY.**


---