> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# BUG CHAINING — Low → Critical Playbook

> Single-bug reports get triaged. Chained reports get paid.
> $10K+ reports are almost always chains.

---

## THE ONLY QUESTION THAT MATTERS

**"Can I connect finding A to finding B so that an attacker walks away with real harm — account takeover, stolen money, PII exfil, RCE — that they couldn't achieve with either bug alone?"**

If you can't answer YES with a working PoC → keep escalating or move on.

---

## THE 10-QUESTION CHAIN FILTER

Run for every candidate finding before spending more than 30 minutes on it.

```
Q1.  Cross-user impact?           → IDOR/BOLA family
Q2.  Cross-tenant impact?         → massive multiplier on SaaS
Q3.  Leaks credentials/tokens?    → secret family (esp. cloud/admin)
Q4.  Pre-auth?                    → eliminates social-engineering need
Q5.  0-click?                     → eliminates user-interaction cost
Q6.  Persistent (stored)?         → keeps paying after report
Q7.  Internal/cloud-metadata?     → SSRF chain
Q8.  Source code / config read?   → feeds future bugs
Q9.  Leads to RCE/SQLi/admin?     → critical
Q10. Mass-exploitable?            → dramatic multiplier
```

- **3+ YES → ready to report** (check payout tier below)
- **1-2 YES → keep escalating** (find the connector gadget)
- **0 YES → kill it, move on**

---

## THE 15 PROVEN CHAIN PATTERNS

### Pattern A — Recon → Source disclosure → Bug class flood
**Payout range: $5K–$50K**
```
1. .git exposed / source map present / public S3 with code
2. Pull source
3. Grep for: SQL strings, command runners, deserialization, hardcoded secrets,
   weak JWT keys, internal endpoints
4. Test discovered endpoints/sinks against live target
5. Multiple critical bugs in one report
```
**Signal**: `.git/HEAD` returns `ref: refs/heads/main`; `.js.map` in wayback URLs; S3 bucket named `target-frontend-assets`

---

### Pattern B — Subdomain takeover → Cookie/CSP/OAuth bypass → ATO
**Payout range: $5K–$25K** (takeover alone: ~$200)
```
1. Find dangling CNAME pointing to expired provider
   (GitHub Pages, Heroku, Fastly, Zendesk, Shopify, S3, Azure, etc.)
2. Register a resource at that provider for the vulnerable CNAME
3. Domain now responds under target's subdomain
4. Check: does target set cookies with domain=.target.com?
   → If yes: your takeover page receives those cookies
5. Check: does target's CSP allowlist this subdomain?
   → If yes: XSS on main app bypasses CSP
6. Check: is this subdomain an OAuth redirect_uri?
   → If yes: register it and steal auth codes
```
**Kill if**: subdomain has no cookie scope, no CSP mention, no OAuth registration.

---

### Pattern C — Open redirect → OAuth code theft → ATO
**Payout range: $5K–$15K** (redirect alone: $0–$200)
```
1. Find any open redirect on target.com
   (redirect=, return_to=, next=, url=, r=, continue=)
2. Check if target.com is an OAuth redirect_uri allowlisted provider
3. Craft: /oauth/authorize?redirect_uri=https://target.com/redirect?to=https://evil.com
4. Victim clicks → auth code arrives at evil.com via Referer or fragment
5. Exchange code for access token → ATO
```
**Variants**:
- Wildcard `*.target.com` → takeover a subdomain and register it as redirect_uri
- `redirect_uri=https://target.com.evil.com` (suffix bypass on startsWith check)
- `redirect_uri=https://target.com/oauth/../../redirect?to=evil.com` (path traversal)

---

### Pattern D — SSRF → Cloud metadata → Cloud creds → S3 source → harder bugs
**Payout range: $10K–$50K** (blind SSRF alone: $200–$500)
```
Escalation ladder:
1. Detect SSRF (blind ping to OOB listener) → $200–500
2. Hit http://169.254.169.254/latest/meta-data/ → confirm cloud environment
3. Extract IAM role: /latest/meta-data/iam/security-credentials/
4. Read access_key, secret_key, session_token from credentials endpoint
5. Use creds: aws s3 ls → find source code buckets
6. Download JS bundles → extract API keys / admin secrets
7. Find more critical bugs using extracted source
```
**IMDSv2 (AWS)**: requires a PUT first for a token. If SSRF only allows GET, try:
- GCP: `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` + `Metadata-Flavor: Google`
- Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` + `Metadata: true`

**Internal pivot targets**:
```
127.0.0.1:6379   → Redis → RCE via cron/SSH
127.0.0.1:8080   → Internal admin
127.0.0.1:9200   → Elasticsearch → data exfil
127.0.0.1:8200   → Vault → secret dump
10.x.x.x         → internal services (often no auth)
```

---

### Pattern E — IDOR + mass assignment → Self-promote to admin
**Payout range: $5K–$20K**
```
1. IDOR: request targeting another user's object works
2. Mass assignment: PUT/PATCH accepts role/isAdmin/permissions in body
3. Combine: PATCH /api/users/{victim_id} {"role":"admin"}
4. Your account or victim's account → admin
```
**Test mass assignment params**: `role`, `isAdmin`, `isOwner`, `plan`, `credit`, `verified`, `email_verified`, `balance`, `permissions`, `group_id`, `subscription_tier`

---

### Pattern F — File upload → Stored XSS in admin view → CSRF to admin → Plugin install → RCE
**Payout range: $15K–$50K**
```
1. Upload SVG/HTML file that renders in admin view
2. Blind XSS payload steals admin's CSRF token + session cookie
3. Use token to POST to plugin install or webhook endpoint
4. Plugin executes on server-side → RCE
```
**Simpler variant**: Upload → XSS in admin email notification → admin clicks → session stolen → use admin session for further privesc.

**File types to try**: `.svg`, `.html`, `.xml` (XXE), `.pdf` (SSRF via annotation), `.docx`/`.pptx` (XXE in rels), polyglot GIF+PHP, CSV injection.

---

### Pattern G — Cache poisoning → Stored XSS → Mass session theft
**Payout: PayPal paid $18,900**
```
1. Find unkeyed header that reflects in response (X-Forwarded-Host, X-Forwarded-For, X-Original-URL)
2. Inject XSS payload via unkeyed header
3. Cache stores the poisoned response
4. All subsequent visitors receive XSS payload → mass session theft
```
**Variations**: fat GET (add body to GET request, CDN ignores body but origin uses it), query string stripping discrepancy.

---

### Pattern H — Request smuggling → Cache poisoning → ATO
**Payout: Slack-class, $5K–$15K**
```
1. Detect CL.TE or TE.CL desync between frontend proxy and backend
2. Smuggle a prefix that poisons the next user's response
3. Poisoned response contains redirect to attacker or reflects session cookie
4. Mass session theft or ATO
```
**Test**: Send `Transfer-Encoding: chunked` with a malformed body. Watch for 400 errors from backend only.

---

### Pattern I — JWT alg confusion → Cross-tenant ATO
**Payout range: $5K–$20K**
```
1. Target uses RS256 JWT
2. Test: change alg to HS256 in header, sign with the server's PUBLIC key as HMAC secret
3. Modify payload: change user_id, tenant_id, role, aud
4. If server accepts → cross-tenant or admin ATO
```
**Variants**: `alg=none` (some libraries), kid path traversal (`kid=../../../../dev/null`), weak secret brute force (hashcat -a 0 -m 16500).

---

### Pattern J — GraphQL node bypass → IDOR on admin types
**Payout range: $3K–$15K**
```
1. REST /admin/users is properly protected
2. GraphQL node(id: "AdminUser:123") resolves the same object
3. Authorization check only on the REST layer → bypassed via GraphQL
4. Read/update admin records, other users' data
```
**Also**: GraphQL batch = rate limit bypass for OTP brute force. Alias = same for field-level rate limits.

---

### Pattern K — Race on coupon → Negative price → Free purchase
**Payout range: $3K–$10K**
```
1. Find coupon, refund, credit, or subscription change endpoint
2. Send N parallel requests (HTTP/2 single-packet for best timing)
3. Observe duplicate application (both requests succeed)
4. If coupon stacks: negative price → refund as credit → spend on real items
```
**Tools**: Turbo Intruder (single-packet), Python asyncio with simultaneous send, Burp Pro parallel.

---

### Pattern L — XXE in SAML → File read → AWS keys → S3 source → all the bugs
**Payout range: $10K–$50K**
```
1. Target accepts SAML assertions (SSO login)
2. Inject XXE in SAML response XML
3. Read /etc/passwd, /proc/self/environ, AWS credentials at ~/.aws/credentials
4. Use extracted cloud keys → full Pattern D chain
```
**Also test**: SVG upload with DOCTYPE, DOCX/PPTX (word/_rels/document.xml.rels), SOAP endpoints, REST endpoints with Content-Type: application/xml.

---

### Pattern M — Self-XSS → CSRF → Stored XSS on victim
**Payout range: $2K–$8K** (self-XSS alone: $0)
```
1. XSS payload in profile field only affects own account view
2. Find CSRF that can set that profile field for any user
3. Chain: CSRF sets victim's field to your XSS payload
4. Victim views their own profile → payload fires on their session
```
**Upgrade**: Stored XSS on victim page → steal session cookie → ATO.

---

### Pattern N — CVE on subdomain → Lateral to main app via shared session cookie
**Payout range: $3K–$15K**
```
1. Old marketing/blog subdomain runs vulnerable WordPress/Drupal/Jira
2. Exploit public CVE for RCE on that host
3. Check Set-Cookie headers: domain=.target.com → main app cookies readable
4. Forge/steal main app session → ATO on production
```
**Stop at**: confirming cookie scope access. Do NOT exfil real user sessions — just demonstrate the attack path with your own test accounts.

---

### Pattern O — Dependency confusion → Build agent RCE → Deploy key → Production
**Payout range: $5K–$25K**
```
1. Find internal package names (GitHub source, error messages, npm lock file)
2. Register those names on public npm/pip/RubyGems/Maven
3. Build agent installs your package → runs your code
4. Exfil build agent env (has SSH deploy key or IAM role)
5. STOP HERE — demonstrate RCE, do not push to production
```
**Evidence needed**: screenshot of env vars / id / hostname from your package's install script. Never push backdoored code.

---

## CONDITIONAL CHAIN TABLE

Standalone findings that need a connector gadget before submitting:

| Standalone Finding | Gadget Needed | Valid Result | Tier |
|---|---|---|---|
| Open redirect | + OAuth redirect_uri → code theft | ATO | Critical |
| Clickjacking | + sensitive action PoC | Action performed | Medium |
| CORS wildcard | + credentialed request exfils PII | PII exfil | High |
| CSRF | + funds transfer / email change / delete | State change | High |
| Rate limit bypass | + OTP/reset token brute success | Auth bypass | Medium/High |
| SSRF (DNS only) | + internal service access + data returned | Info/RCE | Medium |
| Host header injection | + password reset email uses injected host | ATO | High |
| Prompt injection | + reads other user's data | IDOR | High |
| S3 bucket listing | + JS bundles contain live API keys | Secret leak | Medium/High |
| Self-XSS | + CSRF to trigger on victim | Stored XSS | Medium |
| Subdomain takeover | + OAuth redirect_uri registered | ATO | Critical |
| GraphQL introspection | + auth bypass mutation or IDOR node() | Data access | High |
| Reflected XSS on logout page | + CSRF on victim's active session | XSS → ATO | High |

---

## ESCALATION LADDER BY VULN CLASS

### XSS escalation
```
alert(1)         → Proof only (Low/Medium)
document.cookie  → Show cookie is readable (High if HttpOnly absent)
Steal session    → Send cookie to attacker (High → Critical if cross-user)
Force action     → XHR to change email/password while victim is online (Critical ATO)
Blind XSS        → Admin panel hit → exfil admin session (Critical)
```

### SSRF escalation
```
DNS ping         → Blind (Low $200)
HTTP to OOB      → Full SSRF confirmed (Medium $500)
Internal port    → Internal service access (High $1K-$3K)
Cloud metadata   → IAM creds extracted (Critical $5K-$15K)
Cloud creds used → S3 read / cross-account / SSM secrets (Critical $15K-$50K)
```

### IDOR escalation
```
Read own data    → Not a bug
Read other user  → Valid IDOR (Medium/High)
Read all users   → Automate scrape, show scale (High)
Write other user → Update email/password/role (Critical)
Delete other user→ DoS or account destruction (High/Critical)
Tenant pivot     → Cross-tenant access (Critical on SaaS)
```

### SQLi escalation
```
Error message    → Stack trace (Low)
Boolean diff     → Confirmed injection (Medium)
Data extraction  → Dump hashes/emails/keys (High)
Auth bypass      → Login as any user (Critical)
File write       → INTO OUTFILE web shell (Critical RCE)
OS commands      → xp_cmdshell / LOAD_FILE (Critical RCE)
```

### Auth flaw escalation
```
Rate limit miss  → Brute-force OTP/password (Medium)
Token reuse      → Account persistence past logout (Medium)
Token leak       → Via Referer/log exfil (High)
Host header      → Token delivered to attacker (Critical ATO)
0-click ATO      → No victim interaction needed (Critical)
Mass ATO         → All users affected simultaneously (Critical)
```

---

## PAYOUT TIERS — WHERE TO AIM

### Tier S ($20K–$50K)
1. Pre-auth RCE on production / VPN / SSO host
2. Dependency confusion on internal package → build agent RCE
3. 0-click ATO via password reset / email confirmation / SAML flaw
4. GraphQL auth bypass exposing all tenant data
5. SSRF → cloud metadata → IAM creds → cross-account / S3 takeover
6. HTTP request smuggling → mass session theft
7. Supply chain: build agent → deploy key → prod

### Tier A ($10K–$20K)
8. Cache poisoning → stored XSS or mass session theft
9. SSTI → RCE (Jinja2/Twig/Freemarker/ERB/Spring)
10. File upload → RCE (ImageMagick MSL, GhostScript, polyglot, ZIP slip)
11. XXE → file read → cloud creds
12. JWT alg confusion → cross-tenant ATO
13. Race condition on payment → financial loss at scale

### Tier B ($1K–$10K)
14. IDOR → mass PII exfil (show scale)
15. Subdomain takeover → cookie/OAuth → ATO chain
16. Mass assignment → privilege escalation
17. Open redirect → OAuth code theft → ATO
18. Self-XSS → CSRF → stored XSS → ATO
19. CORS misconfig → credentialed PII exfil

---

## CHAIN-FINDING WORKFLOW

### Step 1 — Classify your candidate
```
What did you find?
├─ Low-impact finding (redirect, self-XSS, CORS, rate limit, host header)
│   → Go to Conditional Chain Table above
│   → Find the gadget needed, hunt 20 min
│   → If no gadget found: park it, move on
│
├─ Medium finding (SSRF-dns, IDOR on non-sensitive, blind injection)
│   → Run the Escalation Ladder for that class
│   → Spend max 45 min trying to escalate one level
│   → If stuck: 10-question filter — which Q can you make YES?
│
└─ High/Critical confirmed → write the report NOW
```

### Step 2 — Find the connector gadget

A gadget is the missing piece that turns A into B. Common gadgets:

| You have | Gadget to find | Result |
|---|---|---|
| XSS on low-sensitivity page | Endpoint that loads it in admin context | Blind XSS → admin ATO |
| SSRF (blind) | Redirect chain on internal service | Full-response SSRF |
| Open redirect | OAuth flow that allows that redirect_uri | ATO |
| IDOR (read) | API that accepts the exposed ID to write | Write IDOR → ATO |
| Mass assignment | Endpoint that respects the role field | Privesc |
| Subdomain takeover | Cookie with domain=.target.com | ATO chain |
| Self-XSS | CSRF on the field that stores it | Stored XSS |

### Step 3 — Prove the full chain end-to-end

Write out the complete attack as step-by-step HTTP requests BEFORE writing the report:
```
1. Setup: [accounts needed, preconditions]
2. Step 1: [exact request → response showing vulnerability A]
3. Step 2: [use A's output as input to vulnerability B]
4. Step 3: [B's output used to achieve final impact]
5. Impact: [what attacker has now that they didn't before]
```

If you cannot write Step 2 as a real HTTP request → the chain isn't proven. Do not submit.

### Step 4 — Maximize before reporting

Run the 10-question filter again on the chain as a whole.
Each additional YES raises your payout tier.

---

## IMPACT-WRITING RULES

When writing the chain's impact section:

**Do this:**
- Specific numbers: "All ~12M users are affected via this endpoint"
- Worst-case demonstrated: "I was able to read account #12345's API key, billing info, and 2FA recovery codes"
- CIA classification: Confidentiality (data read) / Integrity (data changed) / Availability (service disrupted)
- Demonstrated vs theoretical: show the worst you can without harming prod users

**Never write:**
- "Could potentially allow..."
- "An attacker might be able to..."
- "Under certain conditions..."

**Template:**
```
An attacker can [EXACT IMPACT] via [ENDPOINT] by [METHOD],
demonstrated against test account [ACCOUNT_ID].
[N] users are affected.
This requires [no auth / free account / paid account only].
```

---

## CVSS CHAIN MULTIPLIERS

When chaining, the final CVSS score reflects the chain, not the individual primitives:

| Chain outcome | Score range | Key vectors |
|---|---|---|
| ATO, 0-click, any user | 9.0–9.8 | AV:N AC:L PR:N UI:N S:U C:H I:H A:N |
| ATO, victim click, any user | 8.0–8.8 | AV:N AC:L PR:N UI:R S:U C:H I:H A:N |
| Tenant pivot → all tenant data | 9.1 | AV:N AC:L PR:L UI:N S:C C:H I:H A:N |
| RCE pre-auth | 9.8 | AV:N AC:L PR:N UI:N S:U C:H I:H A:H |
| Cloud creds → cross-account | 9.1–9.8 | AV:N AC:L PR:N UI:N S:C C:H I:H A:H |
| Admin bypass via chain | 9.0 | AV:N AC:L PR:N UI:N S:U C:H I:H A:N |
| Mass PII (IDOR iteration) | 7.5–8.5 | AV:N AC:L PR:L UI:N S:U C:H I:N A:N |

**Scope changed (S:C)**: if your chain pivots out of the vulnerable component (XSS grabs main-app cookie from subdomain, SSRF reaches cloud control plane) → S:C, big payout multiplier.

---

## THE 30-MINUTE CHAIN CLOCK

```
0:00  — Identify candidate finding
0:05  — Run 10-question filter
0:10  — Look up relevant chain pattern (A–O)
0:20  — Try to find the connector gadget
0:25  — If chain confirmed: write PoC steps
0:30  — DECISION: chain proven → write report | chain not proven → park + move on
```

**Rule**: If you can't prove the chain in 30 minutes of active testing → park the primitive in your notes and move to a new surface. Return only if you find the missing gadget elsewhere.

---

## RED FLAGS — CHAINS THAT WON'T PAY

- Self-XSS + "if attacker could trick the user..." → not a chain, not payable
- CORS wildcard + "with credentials=true it would leak data" → prove it or kill it
- SSRF DNS + "could be used to access internal services" → show the data or kill it
- Open redirect + "could be used in a phishing attack" → not a chain, P5 noise
- "Rate limit bypass that could allow brute force" → demonstrate a cracked account or kill it
- Admin can do X + "this is a security risk" → not a bug, kill it
- Chain that requires victim to run a local binary → not realistic, kill it
- Chain with 4+ required preconditions simultaneously → kill it

---

## CHAIN ANTI-PATTERNS THAT LOSE MONEY

```
Reporting A and B as a chain when they're actually separate (two separate payouts, not one)
Submitting a chain report without end-to-end PoC (triager marks it theoretical)
Overclaiming: chain that requires social engineering as "0-click"
Underdescribing: listing steps without showing actual response bodies
Writing the report before the chain works end-to-end (most common mistake)
```

---

## QUICK REFERENCE — CHAIN STARTERS BY SURFACE

| You're testing... | Hunt for chains via... |
|---|---|
| Password reset flow | Host header injection → ATO (Pattern auth-tier-S) |
| OAuth callback | Open redirect on any page → code theft (Pattern C) |
| File upload | SVG XSS → admin blind XSS → session (Pattern F) |
| URL/webhook parameter | SSRF → metadata → cloud creds (Pattern D) |
| ID parameter | IDOR + mass assignment → privesc (Pattern E) |
| XML/SAML input | XXE → file read → cloud creds (Pattern L) |
| Subdomain CNAME | Takeover → cookie/OAuth (Pattern B) |
| JWT | Alg confusion → tenant pivot (Pattern I) |
| GraphQL | node() auth bypass → IDOR (Pattern J) |
| Coupon/payment | Race condition → double spend (Pattern K) |
| Any JS-heavy app | Source map → Pattern A |
| npm/pip/Maven pkgs | Internal pkg name → Pattern O |
| Cache behavior | Unkeyed headers → Pattern G |
| HTTP frontend proxy | Smuggling → Pattern H |
| Self-XSS | + CSRF → Pattern M |
| Old subdomain CVE | + cookie scope → Pattern N |

---

### Pattern P — URL secret → third-party analytics → full-app takeover (added 2026-11)
**Payout range: $1.5K–$5K**
```
1. Find a page that accepts a credential in the query string (?key=, ?token=, ?apikey=)
   — diagnostic consoles, playgrounds, logins, share links
2. Load it with a canary secret and capture EVERY request the page makes
3. Classify per host AND per location (URL param / body / header) — the tag's JS reads
   document.location.href and ships the whole URL to HubSpot / GA / LinkedIn / GTM
4. NEGATIVE CONTROL: same secret via the FORM → if clean, the scope is exactly the URL flow
5. Weaponise: use the leaked secret against the victim's OWN service
   → mint a token, read an authenticated endpoint, perform an authenticated write
6. Report the customer credential as the impact — a vendor-published demo key is
   out of scope at most programs; the customer's own key is not
```
**Kill if**: the page has no ad/analytics tags, the form path leaks identically (then it
is a broader "secret in the app" finding), the leaked value is a vendor-published demo
credential, or you cannot demonstrate real capability with it.
**Anti-pattern**: `strict-origin-when-cross-origin` is set and you assume there is no leak.
The leak is via JS reading `document.location`, so the Referrer policy is irrelevant.

**Refinement that makes this report survive triage — diff the routes.** Some routes that
take a credential in the URL are **protected**: the server answers `302` with a token-free
`Location`, so the credential never reaches the tag bundle. Find that mitigation on one
route and then check the siblings — **the route without the redirect is the bypass**, and
naming that inconsistency ("the reset route strips the token; the sibling account-recovery
route does not") is a far more actionable finding than "URL secrets leak to analytics".

Run the negative control with a **LIVE** credential, not a canary: a dummy token can take a
different code path from a valid one. If the only way to get a valid one is lockout
probing or brute force, that is out of scope — report the parameter disclosure, state the
bound, and do not force the impact.

**Measurement hygiene that decides the whole report:**
- classify third parties by **host**, not by substring (vendors percent-encode your own
  domain inside `currentUrl=`, so a substring test calls every vendor first-party);
- use a **fresh `browser.new_context()` per URL** — handlers registered inside a loop
  accumulate and inflate the counts;
- capture the leaking route and a known-clean route **in the same run**; the delta is the
  finding.

**Escalation ladder for this pattern (measured, in order):** key with secret → mint a
long-lived token → read endpoints (`/stats`, channel list, message history, presence) →
write endpoints (publish, update/delete-any) → **push-admin** (the whole device registry
and the ability to notify every registered device of the victim's app). Prove push-admin
with an **empty-body** POST: an authorised request returns a validation error (`40000`),
an unauthorised one returns `40160`. **Never send a real push to real users' devices.**

---

### Pattern Q — Signed request captured from the browser → redeemable without any secret (2026-11)
**Payout range: $500–$1.5K**
```
1. Find a page whose JS signs a request with a credential and POSTs it to a
   URL-parameter-controlled host (?cname=, ?host=, ?endpoint=, ?ws=)
2. Intercept the host with Playwright ctx.route() answering the CORS preflight —
   no public tunnel needed:
     ctx.route("**://evil.example/**", fulfill with Access-Control-Allow-Origin: https://target)
3. Capture the signed body (MAC'd, timestamp-bound, short TTL)
4. Try to redeem it AT THE VENDOR with NO Authorization header — signed requests
   (MAC/JWS/token-request style) are often standalone bearer credentials
5. Use the redeemed token for a real read and a real write
```
**Kill if**: the redeemed token has no capability, the signature covers the destination
host, or the page refuses to sign for anything other than the vendor's own key.
**Mandatory**: capture and redeem **atomically** in ONE script — a 5-minute TTL expires
between manual steps and a stale-timestamp error reads like a false positive. Ship that
one script as the reproduction.


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

**An empty-body `403` from an API gateway is an input-filter rejection, not an authentication verdict.** Gateways
run input filters that reject malformed header values (a non-numeric id, the literal string `None` from a failed
variable interpolation, a missing version header) with `403 Access Denied` and an empty body. That is a *filter*
rejection, not the origin's auth result. **Re-run the identical request on a brand-new cookie jar with a brand-new
throwaway account before drawing any conclusion from a 403.** A header you blamed for the 403 may be irrelevant —
the same request succeeded with it, without it, and with two different values of it.

**Never reuse one cookie jar across probes.** A shared `requests.Session` carries the previous principal's session
cookie, so the same request can flip between `200` / `401` / `403` depending only on what ran before it. One fresh
jar per probe. Attach a session deliberately, and only for the control probe that is *meant* to have one.

**Where the identity travels is a separate axis from what the identity is.** A server may read the subject id from a
raw HTTP header while the shipped client sends the same value as a query parameter (or the reverse). Test the value
in every plausible carrier — header, query, body, path — before concluding an endpoint is closed. Copying the
client's request shape is not the same as reproducing what the server actually reads; on one real CIAM the client's
query-parameter form returned `401` while moving the identical value into a header returned `200` with the
victim's id bound into the response.

**One-shot server state creates false negatives.** If the resource is one-shot per identity, your own earlier probe
consumed the slot and the next identical request now fails. Re-verify every "blocked" result against a fresh,
reporter-created account.

**Prove the state change, not the `200`.** Show the victim's own identical request being refused afterwards
(`ALREADY_EXISTS` / `ERR_*_ALREADY_*`); that is what turns "I got a 200" into "I wrote state owned by another
principal", which is a real integrity impact and survives triage.

**Never let a blocked final step inflate the severity.** If the obvious next step of a chain (a vendor attestation,
a signature, an approval) cannot be completed from your network, say **"this step was not completed and is not
claimed"**, describe exactly what blocked it, and score the severity on what you actually proved. An overclaimed
chain gets the whole report closed — including the parts you genuinely did prove.

**For this skill specifically:** chain steps are only chain steps once each link is *completed and shown*. A
step you could not finish because of network egress, a vendor attestation, or a device requirement belongs in a
"what remains" paragraph, never in the impact section.

## General lessons (2026-11-04 - CIAM stateless-identity session)

General, target-agnostic rules distilled from a deep mobile-CIAM hunt. They apply to any programme; the identifiers in the lessons are placeholders.

### L-STATS - A multi-step auth flow may be stateless and steerable: the target is a free parameter

Some CIAM flows never put the principal in server-side state. The client sends the subject in a
request header on *every* hop, and the flow handle (an `authId`, a session id, a continuation
token) carries **no subject at all**. Four symptoms, each individually sufficient to suspect it:

1. the flow handle decodes (base64url the middle segment of the JWT) to a payload with **no**
   `sub` / customer id / principal claim;
2. a continuation succeeds on a **brand-new cookie jar carrying no cookie at all** - there is no
   client session to lose, so there is no session to attack;
3. the flow **entry** does not need to name a target at all;
4. a continuation that names a *different* principal is accepted and the server binds the response
   to **that** principal.

Procedure: decode the handle; run the continuation on a fresh jar with no cookies; run
entry=A -> continue=B; and read back a response field that **echoes the resolved principal**
(L-ECHO). If the echo follows the header, the flow is steerable and the impact is cross-customer,
not merely "one request forgot to check a header".

Mandatory control: drop the identity from the continuation entirely. If it fails outright with a
specific error rather than falling back to the entry-time identity, the flow has **no entry-time
binding either** - so do not claim a session-fixation variant; the only binding is the header.
Report exactly what you proved and nothing beyond it.

### L-ECHO - Assert on an echoed-principal field, never on the status code

A `200` proves the request was accepted, not *whose* data it acted on. Find a response field that
names the resolved principal - WebAuthn/FIDO2 `serverData` is the cleanest oracle, but an echoed
`customerId` / `userId` / `sub` claim works just as well - and assert on **its value** in every
test. A `200` whose echo shows the wrong customer is a full cross-customer read. A `200` with no
echo at all is not yet evidence of anything: it is a status code.

### L-INERT - Prove a second identity carrier is inert by driving it eight ways

When a flow carries two identity carriers (e.g. `username` and `new-customer-id`, or a path id and
a body id), the second may be **never compared**. Drive it at least eight ways against a principal
that holds the required state: same value / a different real principal / a third principal / a
garbage value / absent / moved to a different carrier (query vs header) / both carriers equal /
both carriers different. If every variant succeeds and the response echo is always bound to the
**first** carrier, then there is **no comparison to bypass** - the strongest possible statement of
a missing authorization check, and a negative result you can put in a report as proof.

Testing only the "same value" case proves nothing. Only the divergent values are evidence.

### L-REPORT - Severity follows the proven impact, and the impact follows the echo

Score the finding on what you demonstrated, not on what the flow *could* lead to. Cross-customer
binding proven with an echoed principal is a real customer-data impact. A chain that stops at a
vendor attestation or an approval you cannot complete: say **"this step was not completed and is
not claimed"**, describe exactly what blocked it, and score only the proven part. An overclaimed
chain gets the whole report closed - including the parts you genuinely did prove.

---

## General lessons (2026-11-05 - vendor-RP-gated CIAM escalation session)

### L-ONESHOT - A second attempt failing does not mean the first one succeeded

When a flow is one-shot per principal (a registration slot, a nonce, a challenge, a
verification code), the *second* call legitimately fails with an "already used / already
registered / expired" style error - **even when the first call did nothing at all**. Reading
that second error as proof that the first call succeeded is the single easiest way to report
a takeover that never happened.

Before claiming a state change from a second-call error:
- re-read the first call's response and confirm it actually reported success;
- confirm the state changed for a **principal you own** and that you can observe the change
  from a **fresh** session, a fresh cookie jar, and a fresh token;
- prove the same error does NOT appear after a deliberately failed first attempt (this is the
  control that separates "it worked" from "the slot is simply consumed by the attempt").

If the control fails, the second-call error proves only that the slot was spent, nothing more.

### L-SHAPE - "The same error for every id" is usually a broken request shape

A differential that returns one identical error for your own id, another tenant's id and a
non-existent id is very often **not** a negative result - it is a request that never parsed.
GraphQL input types with several non-null fields, REST endpoints with a required path
segment, and SDK payloads with a required envelope all produce exactly this signature.

Before reading a differential, resolve the **exact** input shape from the client itself
(Apollo/GraphQL generated model classes, Retrofit method signatures, OpenAPI schemas) and
replay with every required field present. Then re-run the three-way differential. Only a
differential taken with a shape the real client uses is evidence.

The same discipline applies in reverse: a finding that was parked on a bad shape should be
re-tested before it is closed.

### L-COOKIE - The session cookie is part of the credential

When a login is split across several HTTP calls (enrolment -> authorize -> token, or a
multi-leg SSO), each leg usually needs the **cookie set by the previous leg**. A probe that
builds a fresh HTTP client per request silently loses that cookie and fails in ways that look
like server-side policy: an OAuth code exchange that answers "missing parameter, code", a
journey that answers "login failure", a step that answers "invalid session".

Keep **one** cookie jar for the whole flow, log the `Set-Cookie` of every leg, and treat a
"missing parameter / login failure" on a later leg as a **client bug first**.

### L-RETRACTION - Withdraw an escalation with evidence, do not quietly keep the claim

When a report says "this chain would become <higher impact> if step N completed", push step N
to its end and then **say what happened**. If it fails, the report must carry the failure and
its reason, and the higher-impact claim must be withdrawn explicitly.

A report that documents its own failed escalation is markedly stronger than one that leaves
the claim open: it shows the finding was taken to its boundary, and it stops the triager from
spending the budget rediscovering the same wall. Rewrite the "outstanding step" paragraph
rather than appending a footnote, and correct any **stated reason** that turned out to be
wrong - a wrong reason is more damaging than a missing one.

### L-UAF - A UAF/FIDO final challenge is a structured object, not the raw challenge

When synthesising a FIDO/UAF registration or authentication response, the "final challenge"
(`fcParams`) that the server hashes is usually **not** the challenge string the server issued.
In the common implementation it is a serialised object - base64url of a small JSON document
carrying the app id, the challenge, a channel-binding object and a facet id - and the
`FINAL_CHALLENGE_HASH` in the key-registration data is the hash of **that encoded string**.
Send the raw challenge and the hash silently mismatches.

Watch the failure signature: a wrong final challenge is usually rejected **at parse time**,
with the same error as a garbage payload. If your "well-formed but rejected" payload returns
exactly the same error as an empty string, the payload is not reaching the validator - the
envelope is wrong, not the signature.

Also derive the facet/app id the way the client does. When the registration request carries
no app id, mobile SDKs commonly fall back to a **signing-certificate hash**
(`android:apk-key-hash:` + base64(SHA1(signing cert))), which means a synthetic response
must reproduce the app's real signing certificate or it will never validate. That hash is
recoverable from the app package (its signing certificate) - if you pruned the package,
keep the certificate fingerprint next time.

### L-VENDOR - When a vendor service validates the payload, the bank is relaying a verdict

In mobile-CIAM and identity programmes the attestation is frequently validated by a **vendor
Relying Party** that the bank's own authentication server calls server-side and whose verdict
it relays back. Two consequences for reporting:

- The bank's endpoint rejecting your payload may be the **vendor's** rejection, not a defect
  in the bank's code. Read the server's *code* carefully: a different error code for a
  well-formed payload than for a malformed one usually means "parsed, then rejected upstream".
- The vendor host is **third-party** and out of scope. Observe its verdict only through the
  in-scope endpoint; never send crafted payloads to the vendor service itself.

When this is the case the honest finding is "the missing authorization is real, the escalation
terminates at a vendor control", and the impact section must say exactly that.

---

## TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (triPica / multi-tenant SaaS API)

Verified this session. Generalise; drop the target names.

### L1. A User-Agent check is not an access control (and it is usually two layers)
Multi-tenant SaaS demo/prod APIs (React-Native + Java/Spring "use-case tier" stack) frequently
restrict their mobile app's API with **nothing but a `User-Agent` string test**.
* Browser-like UA -> app-layer `403` with a **constant** `errorId` (the same id is reused as the
  generic "access denied" id, so it tells you nothing).
* The mobile app's own UA (e.g. `okhttp/4.9.3`) -> **everything is served normally**.
* **Empty** UA -> a *different*, lower-layer (nginx) 403 with an **HTML** body.
Tell the layers apart by body shape: JSON `{"trpcStatus":403,...}` = app layer;
`<html><title>403 Forbidden` = edge/proxy layer.
**Always try the mobile UA first on any "browser-only" API.** Then the whole surface opens.
Also record the *constant* errorId: if the same id appears on unrelated 403s, it is a generic
denial, not a per-resource error.

### L2. The anonymous token often arrives in the RESPONSE header, and write ops need it
The anonymous/prospect JWT is echoed in the **`Authorization` response header** of a public GET,
not in the body. It is easy to dismiss as a trap ("the token is in a header so it is fake").
Check it: it is a **real signed token**, and write operations (e.g. creating an order) return
`400` without it and `201` with it. Treat it as a *prospect* token - legitimate for creating
prospect-scoped records, not a session.

### L3. Validation runs BEFORE authorization - use the status code as a shape oracle
Consistent ordering across the whole tier:
* `400` = your body is wrong (reached the validator).
* `403` = body was right, you are not allowed.
* `412` **with a semantic `errorCode`** (e.g. `MISSING_<THING>_OUID`) = **the business layer ran
  with no credential at all**. This is the strongest unauthenticated-reachability signal you can get.
So bisect a `412` by satisfying the named precondition and watch it turn into `403`: that proves
the business logic executed before the auth check. A `403` that flips to `400` when you fix the
body means validation is *before* auth on that route.

### L4. A 404 on one tenant's OpenAPI list means a REDUCED DEPLOYMENT, not a missing feature
The same product runs several tenants with different module sets. Enumerate **at least two
tenants** before concluding an endpoint does not exist. A tenant with a short path list usually
is missing the whole use-case/agent tier - which changes where the interesting bugs live.
Compare path counts across tenants: a tenant with 31 vs 86 vs 89 paths tells you which one has
the customer/agent operations deployed.

### L5. Use-case-tier registration usually cannot be completed - use the order tier instead
Pattern: a "registration" endpoint that **creates a new Sandbox/order on every POST** can never
validate an emailed PIN, because the PIN is bound to the *first* order and each retry makes a
new one (error code stays `BAD_ORDER_VALIDATION_CODE` forever, with the correct code, the
correct uuid, and every token variant).
The working path is the lower-level order API:
1. public GET -> take the **response-header** token;
2. POST the order with `characteristics` containing the validation field **present but empty**
   (if the key is missing you get `MISSING_ORDER_CHARACTERISTICS` and **no PIN mail at all**);
3. read the 4-digit PIN from the mailbox;
4. **PUT the same order back** with the field filled in;
5. `POST .../login/jwt` -> real session.
Build the order from **that tenant's own** catalogue, not from another tenant's.
This is what unlocks every authenticated test (IDOR/BOLA/BAC) in a self-service SaaS.

### L6. Prove a parameter is *used* before you call it an IDOR
Two traps that produce false positives:
* A response that differs between two inputs can be **LLM non-determinism**, not data switching.
  Re-request with a **random/garbage identifier** and compare. If random == your own value,
  the parameter is ignored -> no IDOR.
* Some endpoints accept an id but **ignore it and return the caller's own object**. Diff the
  caller's own id against a *random* id; identical bytes -> the endpoint ignores the parameter.
Always run both controls (own id, random id) before writing an IDOR claim, and say so in the
report. Negative controls that clear the bug are what keep a report alive.

### L7. "Unauthenticated row factory" endpoints: real but bounded
Password-reset style endpoints sometimes need no credential, **create a Login + Customer row for
any supplied address**, and echo the whole internal object (including `password`,
`oldPassword1/2`, `passwordToken`, `refreshTokens`, `customerOuid`).
Prove the bound with these negative controls before reporting:
* does it ever return a **populated** `passwordToken`? (empty -> no takeover)
* does it ever touch the **existing** account row, or always mint a new one? (new -> no takeover)
* can a victim still register / log in with an address the attacker pre-created? (yes -> no squat)
* is the response identical for existing vs non-existing addresses? (yes -> **no existence oracle**)
Report it as unauthenticated record creation + schema disclosure, at the score that matches -
not as account takeover.

### L8. Measure the throttle instead of asserting it
"To establish that no rate limiting is enforced, N consecutive unauthenticated calls were issued
from a single client; all N returned 2xx and produced N distinct persisted records in X seconds."
Quote the count and the elapsed time. It converts an assertion into a measurement.

### L9. Filter parameters that are silently ignored are a dead end
Before probing an injectable filter/`query` parameter, **prove the filter changes the result set**
(ask for `end:1` and count the rows). Many APIs accept a rich `filters=` JSON blob and ignore it
entirely. If the row count never changes, there is no query builder to attack -> stop.
A keyword WAF in front of the app (blocks `OR`/`UNION`/`SELECT`/`/*` in the raw query string and
returns an HTML 403) is *not* evidence of an injection behind it - and finding a bypass of the
WAF is only worth it if the value reaches a sink.

### L10. Path traversal: let the proxy answer
`..%2f` chains usually get **400 Bad Request** at the edge (normalised) and `..%252f` gets 403 -
that is the proxy closing the door, not the app. Only a body that actually contains a foreign
file's content is a finding. Check the *body*, not the status.

### L11. Read the mobile app's JS bundle as the endpoint inventory
The APK's React-Native bundle (`assets/index.android.bundle`) is a Hermes string blob: read it
**directly** (never grep-only) and extract the hostnames, API paths, third-party endpoints and
embedded keys. It named every host and several paths I had not guessed. It also distinguishes
which hardcoded keys are **in scope** (present in the in-scope APK) from keys found in an
out-of-scope sibling web app - check the in-scope artifact before filing a key finding.
Also mine the bundle for the app's own **service credentials** (e.g. an APIM `apikey` header) and
confirm them live with a plain `curl`.

### L12. Temp-mail pragmatics
`mail.tm`: the address must be **lowercase** or `POST /api/token` 401s (the service normalises);
`POST /api/accounts` can 422 "already used"; the message body may be **HTML-only** and `html` is
a JSON **array**, not a string - normalise it or you will "find no PIN" in a mail that has one.
Localised templates break fixed regexes ("is your 4 digit PIN" vs "c'est votre code PIN") -
use a loose standalone 4-digit fallback.

### L16. HTTP 2xx on a write endpoint proves NOTHING — run a positive control
**The single most valuable discipline in this class of work.** A write endpoint that returns
`204`/`201` may be a **no-op stub** that accepts and discards any input. Before you ever call
it a write, run two controls:

* **Positive control (does it write at all?):** call it on **your own** object with a unique
  marker, then read your own object back. If your own data did not change, the endpoint writes
  nothing and the 2xx means nothing.
* **Negative control (is it scoped?):** call it with a **random 32-hex identifier** and with a
  **non-UUID string**. If a random id also returns 2xx, the endpoint does not even validate that
  the object exists — it is a stub, and there is no authorisation bug, because there is no write.
  If the random id is rejected (4xx) but the *other* customer's real id succeeds, that **is** a
  genuine cross-tenant BOLA.

Concrete instance: `PUT /api/private/v1/productOrder/uuid/{id}` and
`POST /api/private/v1/sandBox/uuid/{uuid}/productOrder/note` both returned `204` for another
customer's real ids — and also returned `204` for `00000000-0000-0000-0000-000000000000` and for
the literal string `NOT-A-UUID`, and the victim's order state/description/notes never changed.
They are unimplemented stubs. Filed on the 204 alone it would have been a false report.
**Generalise:** on every candidate "cross-customer write", the mandatory trio is
(victim id -> 2xx) + (own id with marker -> data changes?) + (random id -> 2xx or 4xx?).
Only the combination (victim 2xx AND own-write visible AND random rejected) is a reportable BOLA.

---

## General lessons (2026-11-05 - evening session: CIAM journey boundaries, operation-set replay, closing a SQLi ladder)

### L-STATEGATE - a request flag can switch a branch between "fresh" and "continue"

Some branches are gated on **state**, not on identity. A request flag (a "forgot",
"resume", "continue", "existing" header/parameter) selects the path that requires the
principal to *already* hold a pending record; the same request **without** the flag starts
a fresh flow for any principal. The consequence for testing is that a matrix run against
one principal is self-invalidating: row N changes the precondition for row N+1, and a
later row that "fails" may only be failing because it inherited a precondition.

Rules:
* one **fresh synthetic principal per matrix row**, always;
* a 401 "login failure" on a branch that demonstrably honours an identity header means
  **"state precondition not met"**, not "identity check failed" - test the same row
  without the flag before drawing any conclusion;
* when the state gate is discovered, **re-run the headline PoC without the flag**: the
  cleanest reproduction is the one with no prior-state dependency at all;
* capture the **boundary matrix** (flag x header x value-exists) in the report, not just
  the success case - the boundary is what the vendor re-tests.

### L-CODEBOOK - the client ships the server's error-code table

Mobile and SPA clients usually ship an enum that maps backend error codes to the
server-side component names (`ERR_IAM_1xx_00x` -> `CustomerAlreadyRegistered`,
`ERR_IAM_1xx_00y` -> an "update the registration challenge" component name). Reading that enum from the
decompiled app is free, and it converts a pile of opaque codes into a map. Two uses:
* each code you can now name tells you **which server component produced it** - a
  challenge-fetch code, an update code and a customer-state code are three different
  layers, and they tell you how far your request travelled;
* a code that is **absent from the client enum** is a code the legitimate client never
  produces - your request shape is anomalous, and that absence is itself evidence.

Server-side exception messages leaking through the same field (a null dereference naming
the API the framework called) are a **mechanism oracle**: they tell you which framework
call your input reached. Cite them as root-cause evidence, not as a separate finding -
stack-trace disclosure is usually excluded by most programmes.

### L-NOCRASH - a matrix variant that crashed produced no verdict

In a payload / shape matrix, a variant that died client-side (a missing constant, a bad
import, an exception in the builder) **has no result**. It must be recorded as *not
executed*, never as "the same as the others". Those crashed rows are frequently the
interesting ones - the shapes that carry the certificate chain, the second attestation
type, the alternate algorithm. Re-run every crashed variant after the fix, on a fresh
principal, and only then summarise the matrix.

### L-IDENTITYHDR - in a CIAM journey the subject is often a request header

In ForgeRock/Keycloak-style CIAM journeys the caller's identity is frequently **not in
the body at all**. Read the client's HTTP interface: the subject may be a per-request
**header** (`username`, `customer-id`, `idToken`, `transaction-id`) rather than a JSON
field, and the *branch* may be selected by another header. If a request that names a
principal returns an artefact **bound to that principal** (an id, a challenge, a
certificate request, a token), the branch is missing authorization - no further proof is
needed.

Always run the **transport differential** as well: send the same value as a header, then
as a query parameter, then in the body. A negative in one position and a positive in
another proves which input the server actually honours, and it is a cheap, hard-to-refute
piece of evidence.

### L-INERT-2 - "the second identity field is inert" needs both halves proven

When a request carries two identity-ish fields and only one is honoured, the claim
"the other is inert" has two halves and both must be shown:
* the **honoured** field demonstrably binds the result (the artefact names it); and
* the **ignored** field has no effect across all of {same value, a different principal, a
  third principal, garbage, absent, in the wrong position, both at once}.

Then separate the two questions people conflate: is the ignored field **ignored**, or is
it **validated but not compared**? A field that must *exist* but is never *compared* is a
different (and stronger) statement than a field that is not read at all. Report the
distinction - it tells the vendor exactly which check to add.

### L-OPSREPLAY - replay the client's own operation set to enumerate an API

When an API's shape is only known from the client (a mobile app, a thick client, an
internal dashboard), the most complete surface map you can get is **the client's own
operation set**. Extract every operation document (GraphQL/Apollo documents, REST specs,
protobuf definitions) from the shipped artefact and replay each one against the target
with no credentials. This is the complete survey of what the backend can answer, it needs
no guessing, and it produces a per-operation authorisation verdict that reads like a
coverage table in the report.

Practical notes: replay only read operations (never a mutation); supply type-aware
dummy values for required variables and record which operations failed on the variable
rather than on the authorisation; and cap any returned record to one, with personal
fields redacted to a type marker. The result is normally a clean split - public content
returns data, every customer-scoped operation refuses - which is exactly the negative
result the next session needs.

### L-CIAMTREE - a CIAM journey tree is a menu, and every branch must be walked

A CIAM authentication journey is a **tree of branches**, and the client picks the branch
with a header or a callback answer. The entry point usually returns a menu; each menu
entry leads to a different node with different preconditions. Testing only the branch
the client happens to use leaves the rest of the tree unexamined.

Walk it properly:
* entry with **no** identity header - record the menu;
* **every** menu index, and each journey name the client can request as a header;
* for each branch, with a real principal, a different principal, a non-existent
  principal, and **no** principal at all.

Two things to look for:
* a branch that returns a **principal-bound artefact** to an unauthenticated caller -
  that is missing authorization, and the artefact's binding field is the proof;
* a branch that returns `200` but **names no principal** - that is a *breadth*
  observation (the tree is open), not an impact. Say so precisely; over-claiming a
  branch that issues nothing is the fastest way to lose a triager.

Also read the **journey code of the client** to see which header each branch really
uses: an authentication branch usually takes **no** identity header (it uses the
session), while a registration branch that takes one is a candidate for the
missing-authorization finding.


---

# TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (part 2)
General hunting lessons from a full API-surface session. Nothing here is
target-specific; apply them to the next target.

### L17 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

A finding phrased as "this endpoint has no authentication" is weak. A finding phrased as
"of the **232** routes in this namespace, exactly **one** is open, and **zero** are open on
the sibling tenant" is a scoped, credible, actionable misconfiguration that survives triage.

Procedure:
1. Extract **every** route literal for the namespace from the client bundle (include templated
   paths, and substitute real identifiers so you test the objects, not just the shapes).
2. Request each one **anonymously** on the affected host, and again on a **sibling host** of
   the same product as the negative control.
3. Tabulate `2xx / 4xx / 404` per host and state the totals in the report.

This also stops you over-claiming: the sweep tells you immediately whether the tenant has no
authentication at all (a platform bug) or whether **one resource** is missing the check (a
deployment bug) - two very different severities and two very different fixes.

### L18 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

On object-by-id routes, a **third** response state - one that is neither "your object" nor
"not found" - leaks existence across users. The classic triple is:
```
own object        -> 200 + full body
other user's      -> 403            <-- leaks that it EXISTS
non-existent      -> 204 / 404      <-- leaks that it does NOT
```
Test all three explicitly, every time, on every object-by-id route you touch.

Severity of this class depends on two things you must measure, not assume:
* **Is the id walkable?** If it is `PREFIX-<6-digit counter>`, the whole tenant's set is
  enumerable one request at a time and the exposure is unbounded and growing.
* **Does the same primitive exist for richer objects** (customers, invoices, files,
  subscriptions)? If yes, this is a directory/ledger leak, not a count leak.

**Boundary discipline:** the oracle must be proven to open up *only* for a valid principal.
Test with **no** Authorization header and with a garbage bearer - if all three cases return
403, the correct privilege level is `PR:L`, not `PR:N`. And prove the *contents* are never
returned: a foreign object must give an empty body, otherwise the finding is a much larger
IDOR and must be filed as one.

### L19 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

Backends get locked **during** a long session: an endpoint that answered 201 for a
low-privilege token can start answering 403 for everyone. A report filed from the earlier
observation will not reproduce, gets closed N/A, and **contaminates the credibility of every
other report you file in the same batch**.

Therefore:
* Re-run the **whole** reproduction (read, write, read-back, restore) as the **last** action of
  the session, and capture it to a fresh evidence file.
* If the behaviour is gone, **delete the report file** so it cannot be submitted by mistake,
  and write the withdrawal and its cause into the summary, the validation record and the notes
  - including what you *did* observe, so the next session knows the lead existed and why it
  died.
* A withdrawal you documented is a result. A report you quietly left in the folder is a
  liability.

### L20 - File the control-plane write you proved, not the downstream impact you assume

When you can write a security-relevant configuration but cannot reach the component that would
consume it (an execution endpoint, a worker, a downstream provider), file the **write** - with
its own CVSS - and state the unproven part explicitly rather than implying it.

Say what you *did* show: the write returns success, the value persists, a read-back returns it
verbatim, and the original was restored. Then say plainly what you did **not** show: that no
request reached a consumer, that no data was exfiltrated, that no downstream provider was
redirected. A reviewer who can tell the difference between the two will trust the parts you
did prove, including any severity you claim for them.

Pair it with the negative controls that make the write credible: sibling-tenant behaviour,
mass-assignment results, CORS, the set of fields that actually bind, and a namespace sweep
showing how many sibling routes *are* protected.

---

## General lessons (2026-11-06 - CIAM branch scope, realm enumeration, app-id boundaries)

### L-BRANCHSCOPE - walk EVERY branch of an auth tree before calling a finding "the auth flaw"

An authentication service is a **tree**, and the client picks a branch with a
header or a menu answer. A finding that is real on one branch says nothing
about the other branches, and a report that only exercises the branch the
client uses invites the vendor to reply "the other journeys are properly
gated" - which, if true, is the single most useful sentence in their reply
because it narrows the fix to one node.

Always walk the whole tree, and drive each branch in **the exact shape the
client uses**, with three arms:
* the client's own header set + a real principal;
* the same, with **no** principal at all;
* the same, with a **non-existent** principal id.

The third arm is what separates "this branch is properly gated" from "this
branch's 401 was about something else" (a missing state precondition, a
gateway filter). When a branch answers 200 but names no principal, record it
as a **breadth** observation - the tree is open - and say plainly that it
issues nothing, because over-claiming a branch that hands out no credential
is the fastest way to lose a triager.

The **result is a scope statement**, and it is worth more than another
instance of the same bug: "this defect is unique to branch X; branches Y and Z
all refuse" tells the vendor exactly which node to fix, and it tells the
triage desk that the tester did their homework.

### L-NOIDINBUNDLE - prove whether a client-supplied app id exists before blaming the missing package

Mobile security SDKs often key their registration to an **app identity** that
is derived from the installed package's signing certificate
(`android:apk-key-hash:` + base64 of the certificate digest). When a chain
dies at such a check, the instinctive conclusion is "we need the package".

Read the SDK's **initialisation bundle** in the client before accepting that.
If the client puts an explicit application id into the bundle, the id is in
the app's code and the chain is **not** blocked - it was never really blocked
and the next session wasted its time looking for a file that was already
needed. If the bundle carries only a licence and feature flags, then the id is
computed from the installed package and the conclusion is **definitive**, not
an assumption - and you can state that as a characterised boundary instead of
an open question.

Either way the test is cheap (read one method) and the answer changes what the
next session does.

### L-PKGID - a facet/app id computed from the signing certificate is a hard boundary

When a registration payload is rejected by a vendor relying party and the
payload carries an **app/facet id** computed from the installed package's
signing certificate, the chain is blocked on the package. This is worth
stating crisply in the report rather than leaving as "we could not complete
this step":

* say exactly which value is needed and how it is derived
  (`"android:apk-key-hash:" + base64(digest(signingCertificate))`);
* say where it lives (the package's signing block), and that it is not
  published on any in-scope host;
* and confirm by reading the client's SDK init that the app does **not** pass
  the id explicitly, so there is no shortcut.

That turns an unexplained failure into a **characterised boundary**: the
triager can see the chain was taken to its end and where it stops, and the
next session does not re-spend a day trying to derive a value that cannot be
derived.

Then keep the **proven** impact separate and score only that. A missing
authorization that hands out a principal-bound artefact is a real finding on
its own; a chain that would have become a takeover is not.

---

## General lessons (2026-11-06, late block - TTL bounds and client-side allowlists)

### L-TTLBOUND - "permanent" is an assertion; a TTL is a measurement

A one-shot server-side slot (a registration record, a claim, a nonce, an
invite) is often described in a report as making the denial **"permanent"**.
That word is a claim about a duration you did not measure, and it is the
easiest word in the whole report for a triager to disprove: they wait for the
slot to clear, it does not, or it does, and either way the report's credibility
goes with it.

Measure it instead, with a **lower bound**:

* re-issue the *exact* request that consumed the slot, against the *same*
  identity, at a later time;
* include a **fresh** identity as a control, created in the same run - without
  it you cannot tell "the slot is still consumed" from "the service changed
  behaviour";
* report the **bound you observed** - "still consumed 48 hours later, no
  expiry observed" - and not the word "permanent".

This costs one request and it converts the weakest sentence in an impact
section into the strongest one, because a measured bound cannot be argued
with. If the slot *does* clear, that is equally good news to have found before
submission rather than after.

Apply the same discipline to every temporal word: "permanently", "forever",
"irreversibly", "cannot be recovered".

### L-ALLOWLIST - a client-side allowlist is not a server-side control

Mobile and web clients routinely carry an allowlist in a **feature flag** or a
bundled configuration - a list of customer ids allowed to use a manual,
high-value path ("rebinding", "override", "manual input", "emergency
access"). The client checks the list before it lets the user type an id in.

That check is **client-side**. It stops the app's own UI, and it stops
nothing else.

To prove the server does not enforce the list, use an identity that **cannot
be on it**: create the identity **during the probe run**. A list that was
fetched from a configuration service before the identity existed cannot
contain it. If the server issues a customer-bound artefact for that fresh
identity, the allowlist is client-side only, and the server-side fix cannot be
"the app already limits who may do this".

State the residual honestly: a configuration service *could* push a new id at
runtime, but that is a configuration question, not a server-side control, and
the server must resolve and authorize the subject itself.

---

## General lessons (2026-11-06, second block - production parity, gateway filters, cached verdicts)

### L-PRODPARITY - a staging proof is not a production proof; test both

A defect proven against a staging, UAT or sandbox deployment is a defect in
**that deployment**. The production deployment is a separate system with its
separate configuration, its separate gateway rules and its separate customer
base, and it may differ in **both** directions: production may have the same
defect, or it may have a compensating control that staging lacks.

Before submitting, ask the question explicitly: *has this been tested against
production?* If the production surface has never been exercised at all, that
is the highest-value thing left in the engagement, and it is usually one
script and a few minutes.

Two disciplines make it safe:

* **Do not carry an assumption across.** Re-run the *same* proof against
  production rather than reasoning that production must behave the same.
  Production may answer a different status code for the same request, and the
  difference is itself the finding.
* **Do not name a real customer.** To prove an authorization defect you need
  an identity that exists, and on production you cannot borrow one. Create
  your own through the public signup flow, and then **state plainly in the
  report** that the target was a reporter-created synthetic account, that no
  real customer id was guessed, sequentialised or enumerated, and that the
  mechanism is identical to the one proven elsewhere.

The same discipline applies to every other surface, not just auth: if a
`sweep` was run against one host, it has not been run against its sibling.

### L-GWAFILTER - a gateway rule is a rule on the literal request, not on the behaviour

When an edge device blocks a request with `403` / "Access Denied" and an
empty body, it has filtered **the request it saw**. It has not necessarily
stopped the behaviour. Two ways the behaviour usually survives:

* **A different spelling of the same instruction.** A rule that matches a
  header *value* does not match a value in a query parameter, a differently
  cased value, or a value the server accepts under another route.
* **A different route to the same branch.** If the server exposes the same
  operation as a *menu entry* as well as through a header, filtering the
  header filters only the header. Always look for the second, less obvious
  path: the menu, the choice index, the default branch, the REST alias, the
  WebSocket upgrade.

The test that settles it: **make the request that the filter allows, and
read what the server actually did.** If the response is the operation you
wanted, the rule was incomplete. If it is something else - a menu, an empty
result, a different branch - the rule covered the only route.

Then say plainly which of the two you found, and never present a `200` from
the filter as proof that the *blocked* behaviour is reachable.

### L-CACHEBUST - the same request-id on different requests means a cached response

If several different requests come back with the **same** correlation id,
they were not evaluated separately - a cached response object was served to
each of them. A cached verdict is the worst possible basis for a conclusion,
because it says nothing about the request you just sent.

Before concluding anything from a gateway or CDN response:

* add a per-request cache-buster (a harmless unique query parameter) to every
  request and compare;
* keep the request id of every response and check whether it varies;
* if it does not vary, the response you are reading is a **cache entry**, and
  the rule that produced it may have been produced by an earlier request -
  possibly your own.

This also explains the "the same request behaves differently each time"
symptom that gets misfiled as a rate limiter. It may be neither a rate
limiter nor a policy - it may be a cached error page served by URL.

### L-CASEVAR - a value the filter rejects but the server ignores is not a bypass

Case variants are the classic first move against a case-sensitive filter, and
the classic first mistake in reporting one.

If `X-Foo: value` is blocked but `x-foo: value` is not, that proves the
**filter** is case-sensitive. It does **not** prove the behaviour is
reachable: the server may match the value case-sensitively too, in which case
the variant selects nothing and the response is a different branch entirely
(a menu, an empty result, the default node).

Settle it by reading the response. A menu listing the available operations
means the server ignored your value. A challenge, a token, a record, or any
artefact that names the thing you targeted means the behaviour is reachable
and the filter was incomplete.

A filter that can be walked around is a finding worth reporting on its own -
but only after you have proved the *behaviour* survives, not just the
*string*.

### L-RESETTOKEN - a reset token returned by an API removes the mailbox from the flow

A password-reset flow is meant to prove control of the registered address. If the platform also
stores the reset token where the **account's own session can read it**, the second factor is gone:
the token no longer has to come from the mailbox.

The place it shows up is usually the **notification** endpoint. Notifications are customer-visible
UI objects, and the reset notification frequently carries the token in its `parameters` payload
(`{"type":"RESET_PASSWORD_ASK","parameters":{"email":...,"token":"<uuid>-<suffix>"}}`) with no
redaction.

The test is short and decisive:

1. Trigger a reset for the account.
2. Read the token out of the notification list.
3. `PUT` it to the reset endpoint with a new password.
4. Log in with the **new** password -> expect success; with the **old** -> expect failure.

That pair of logins is what separates "a token is exposed" from "the token works" - do not report
the exposure without it.

**Bound it before you score it.** Two questions decide the severity:

* **Is the list session-scoped?** Try a garbage `customerOuid` / `filters` filter and compare the
  returned set with the unfiltered one. If the parameters are ignored and the same rows come back,
  it is derived from the **session**, not from the query. That makes it `PR:L`, not `PR:N`.
* **Can you aim it at another account?** Request a reset for a *second* address while
  authenticated as the first, then re-read the first account's list. If a token appears there, you
  have a **cross-account** primitive and the score changes materially. If the token lands in the
  *second* account's own list, the delivery target is correct and the finding is a
  removal-of-the-second-factor, not takeover.

Also check whether the tokens are **single-use and expiring** - several live tokens accumulating on
one account is evidence that they are not.

---

## General lessons (2026-11-06, third block - live routes, protocol-native probing, stale corpora)

### L-LIVEROUTE - on an allow-list gateway, the status code is the map

When an API gateway fronting an app answers `404` for everything you throw
at it, the paths you get `404` on are the paths that do not exist. A path
that answers **anything else** - `401`, `403`, `405`, `400` - is a route the
gateway *knows about*, and it has just told you so.

That difference is worth a lot:

* `404` -> the route does not exist.
* `401` -> the route exists and wants credentials.
* `403` -> the route exists, the credentials satisfied one policy, and a
  **second** policy rejected the request. (This is the interesting one: it
  means you have found the credential and the thing that is stopping you is a
  second, separate rule - which is often the rule worth attacking.)
* `405` -> the route exists, the method is wrong.

So when a sweep returns a wall of `404`s with a single outlier, **read the
outlier**. It is the whole lead.

And once you know a route is a socket, a stream or a different protocol,
probe it *as that protocol*, not as a URL. A plain `GET` to a WebSocket
route answers `400` and tells you nothing; a real RFC 6455 handshake (with
`Upgrade`, `Connection`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`) is
what the route is actually for.

### L-SEMANTICSPROBE - probe a service with ITS semantics, not with generic web paths

A generic web path sweep (`/.git/HEAD`, `/.env`, `/actuator/env`,
`/swagger.json`) against an S3 bucket answers **identically** whether the
bucket is locked down or wide open, because S3 answers "not this object" for
everything. The sweep returns a wall of `AccessDenied` and the tester
concludes "closed" - having learned nothing.

Probe the service with **its own API**:

* S3 - `?list-type=2` (and the `?prefix=` / `?delimiter=` forms) for listing,
  and the sub-resources `?acl`, `?policy`, `?cors`, `?website`, `?versioning`,
  `?location`, `?uploads`, `?logging`, `?notification`, `?lifecycle`,
  `?tagging`, `?requestPayment`, `?object-lock`, `?encryption`,
  `?publicAccessBlock` - `?policy` alone discloses the bucket policy, which
  names other buckets and the account.
* Also ask for the **objects that matter**: `index.html`, `robots.txt`,
  `sitemap.xml`, `.env`, `package.json`, and above all **`*.js.map` source
  maps** - a published source map is the entire original source, with real
  variable names and internal paths.
* The same rule for every other protocol: speak its dialect, not yours.

### L-STALECORPUS - your downloaded corpus may be from a build that no longer exists

A bundle scan is only as good as the bundle it scanned. Before you trust
your own results, check the corpus against the live deployment:

* re-read the **build id / version / etag** the site serves now and compare
  it with the one your corpus was captured from (a Next.js `buildId`, a
  `webpack` hash in the runtime, an `X-Amz-Version-Id`, a `Last-Modified`);
* if they differ, **re-scan**. A scan of a stale corpus is not a negative
  result about the live site, it is a statement about a file that is no
  longer served.

The same applies to an APK, an IPA, a container image and a mobile bundle -
and it is the difference between "I looked" and "I looked at what is
actually running".

### L-STATICEXPORT - a static export has a fixed path set, so there is nothing to reflect

When a site is a static export, its dynamic-looking routes
(`/blog/[slug]`, `/faq/[slug]`) are **not** dynamic: the set of paths was
fixed at build time from real content, and anything else answers `404`.

That closes the whole family of slug-reflection questions at once - no
reflection, no open redirect through the slug, no DOM XSS - and it is worth
establishing explicitly, because "the slug is reflected" is a claim a
reviewer will test, and the honest test is four payload shapes per route
family against the live site.

### L-ESCALATE - measure the escalation of a finding against a KNOWN-WORKING account

When a Medium finding *looks* like it could be a takeover, prove the escalation **empirically**
rather than arguing it. The trap: if the account you test against is already broken (locked,
password changed, unverified), every result looks like "no escalation" and you have proved
nothing.

The clean method:

1. **Baseline first** - log in with the account and confirm **201 + a JWT** *right now*.
2. Run the attack.
3. **Re-test the original credential** - if it still returns 201, the account was neither hijacked
   *nor* locked out.
4. **Test the attacker's credential** on the same account - if it returns 201, it is a takeover.
5. Only then state the escalation (or its absence).

Measured this way on one target: a finding that creates a login row for any email **without a
password** was confirmed inert - the victim's original password kept working (201) and the injected
password was rejected (403). That is a *measured* Medium, not an assumed Medium - and it is far
stronger to file than "we could not demonstrate takeover".

### L-CIPHERPWD - when a DTO says "ciphered", a verbatim write cannot impersonate that identity

Mass-assignment findings often land on a field the platform stores **transformed**: the schema
says *"Ciphered user password"*, *"encrypted token"*, *"hashed secret"*. If the write endpoint
stores the supplied value **verbatim** (the response echoes it unchanged), the injected row now
holds plaintext where every legitimate row holds a cipher - so the login comparison can never
match, and the finding stays "row creation" instead of "account takeover".

Before escalating a Medium into a Critical, test the transformation instead of arguing about it:

1. **Enumerate the transforms** - inject one row per candidate encoding of the same secret
   (plaintext, base64, base64url, MD5/SHA-1/SHA-256/SHA-512 in hex / upper / base64 / raw bytes,
   reversed, lower-cased, UTF-16-LE base64) and then log in with the **plaintext** each time.
   A 20-row x 4-body-shape x 2-route matrix is cheap and decisive.
2. **Try the platform's own completion flow** - if there is a "send reset link" endpoint, request
   it for an address **you control**. If the platform mails a token and accepts it, it writes the
   field correctly (ciphered) and the row becomes a working identity. If the token comes back
   **empty** and **no mail is sent**, the row can never be completed - that is the answer.
3. **Check the read-back** - a create that returns `"password": ""` (or a 3-character truncation)
   while storing your input is a server-side cipher: you cannot reproduce it, so you cannot sign
   with it.
4. **Check for an ownership field** - if the create endpoint rejects a foreign `loginOuid` with
   `400` while accepting your own, the row is bound to your tenant and cannot be aimed at a
   victim.

Say the result plainly in the report ("escalation attempted and measured: the injected row does
**not** authenticate") and include the table. A **measured** Medium is far harder to reject than
an assumed one, and it stops a triager from assuming you simply did not try.

---

## General lessons (2026-11-07, fourth block - observer integrity, tenant boundaries, unadjudicated mutations)

### L-OBSERVER - a control that errored has NOT been observed

The most dangerous artefact in a bug-bounty report is a **control that
failed to print**. A probe that ends with `decode failed`, `KeyError`,
`NoneType has no attribute` or a stack trace has **not** produced a
verdict - it has produced a *silent gap* in the middle of a narrative that
reads as if it did.

The trap is that everything else in the run is usually fine. The verdicts
sit on a different code path, so the log looks healthy, and the one line
that failed is exactly the line nobody re-reads.

**The rule:** grep your own logs for `failed`, `error`, `Traceback`,
`None`, `?` and `<<` before you write a single sentence of conclusion. If a
control line is an error, **the control did not run** - go back and run it
again with the observer fixed, and let the evidence file show the value.

**And say so in the report.** A one-line honesty note - *"the probe's own
decoder raised here; the verdicts are on a different path and are
unaffected; the control was re-run separately and its log is attached"* -
costs nothing and protects every other claim in the document from being
discounted. A triager who finds an unexplained `decode failed` in an
evidence file and no note about it will reasonably assume the whole run is
sloppy.

A useful corollary: **an assertion that never fires is not a pass.** Write
the probe so that the success path *prints the value* and the failure path
*prints a different, unmistakable marker*. If both print nothing, you have
no result.

### L-TENANTBOUNDARY - a third-party broker's verdict is per-tenant, not per-vendor

When a backend hands work to a third-party broker - an identity provider,
an attesting relying party, a payment or risk vendor - that broker usually
serves **many tenants** from one deployment, and **each tenant has its own
policy**. A rejection you observed on tenant A says nothing about tenant B.

So a proof built on the broker's behaviour does not transfer across
environments when the broker's tenant changes. Check, before assuming a
staging proof covers production:

* the broker's host **and path prefix** - a `/dev/` prefix against a
  `/prod/` prefix is a different tenant;
* whether the request carries a tenant, realm, issuer or policy id that
  differs between the two;
* whether the app-identity or credential policy is per-tenant configuration
  (very often it is).

When it differs, **re-run the whole escalation on the other tenant**. Do not
carry the verdict across. Re-running is cheap; a wrong carry-over is a
report that says "verified in production" and is not.

### L-NOVAR - a mutation you cannot type-validate cannot be adjudicated for authorization

A GraphQL endpoint that answers every unauthorized mutation with a
**generic** error has told you about the *body*, not about the *credential*.
The request was rejected at validation, so the authorization decision was
never reached - the mutation is **unadjudicated**, not safe.

Split the mutation set by whether a **type-valid request can be built for
it at all**:

* a mutation whose arguments are **all optional or absent** can be sent
  with `{}` and no variables; that request is type-valid, so the server
  *must* reach an authorization decision. **Replay exactly those** - they
  are the entire adjudicable subset, and they are usually a small,
  hand-checkable handful.
* a mutation with a **required argument** cannot be asked the question
  without inventing a value, and the invented value is what creates or
  mutates state. **Leave those alone** and record them as *not adjudicated*.

Never let "the generic error came back for the other 147" be reported as
"the other 147 are protected". Say: *147 were not adjudicated, for a stated
reason*. That is a defensible sentence; the other one is not.

The same shape applies to any API with a typed body: if you cannot produce
a well-formed request, you cannot test the authorization on it.

### L-REFRESH - the wordlist is stale before the target is

An asset inventory built from a wordlist is only as current as the
wordlist. Before you treat "I probed every host" as coverage, **re-run the
enumeration** and diff it against what you have already tested.

On a mature programme the refresh is where new surface actually appears:
hosts that were never alive before, deployments that were stood up since
your last pass, and — commonly — a **new gateway product** fronting an
existing backend, which you would otherwise never think to probe because
you have never seen it before.

Two things make the refresh worth the time:

* keep the **never-probed** set as a first-class list and sweep it
  deliberately - "resolved but never probed" is the single most useful
  column in an inventory;
* a newly-discovered host is often the **shape** of a whole family (a
  `twilio.`, a `partner-onboarding.`, a `static-…`), so when one new name
  is live, look for its siblings.

### L-STATUSORIGIN - an edge status code is a routing answer, not an auth verdict

Intermediaries answer before the origin does, and their status codes are
about **routing and shape**, not about the credential:

* `404` - no route / no object.
* `401` - route exists, credential wanted.
* `403` - route exists, one policy passed and a **second** rejected.
* `405` - route exists, method wrong.
* `400` **with a body** - route exists and is complaining about the
  request; a `400` with an empty body on a host where everything else is
  `404` is a route that wants a different shape, not a dead route.
* `409` - the route exists and the resource is not in a servable state.
* `421 Misdirected Request` - the request was routed to a server that will
  not serve that host: a **Host-header or distribution split**, and a
  clean proof that the two deployments are separate distributions rather
  than one vhost.
* `200` **with an empty token** - the route exists and issued nothing;
  it is not a successful authentication.
* a **TCP connection that opens and then never completes the TLS
  handshake** - a **network filter**, not a request-level rule. There is no
  request to shape, so "bypassing the WAF" is the wrong frame entirely.

Read the body, not the code, before you decide what a status means. And
when a control distinguishes *filter* from *branch* - a value the filter
rejects but the server ignores, landing on a default chooser - **read the
returned menu**. A menu is not the branch.

### L-PUBLICROUTE - a route that returns 200 with and without a credential is PUBLIC, not a bypass

The single most reliable way to kill a false "unauthenticated access" report: **fetch the same
route twice — once anonymous, once with a valid token — and diff the bodies byte for byte.**

| Anonymous | Authenticated | What it actually is |
|---|---|---|
| 200 | 200, **byte-identical** | a **public** route. Only a finding if the public data is sensitive (PII, secrets, internal topology) |
| 200 | 200, **different** (more data, or the caller's own records) | a **real authorization gap** - the credential changes what is returned |
| 403 / 401 | 200 | the route is protected; the 403 is the boundary |
| 400 / 412 | 400 / 412 | **validation ran before authorization**. The status proves nothing about access control. Only a *well-formed* request tells you whether the call was refused or executed |
| 400 | 200 | the request was rejected by validation, not by auth. Re-test with a body that satisfies the schema before drawing any conclusion |

A 400 that comes back **identically with and without a credential** means the request never
reached an authorization check - it failed validation or reached a dead downstream. That is
*not* an access-control finding.

Conversely, a route that returns 200 anonymously and 403 for the "privileged" twin is the
**dual-tier shadowing** pattern worth chasing: two base prefixes for one function, only one
enforced. Chase it only when the exposed tier holds data the other tier does not.

---

## General lessons (2026-11-07, fifth block - app identity, pre-existing accounts, per-journey policies, auth levels)

### L-APPIDENTITY - an identity derived from a publicly distributable artefact is not a control

Mobile and desktop authenticators increasingly check that a request came from
*the app* rather than from a script. The check is usually an **app id** or
**facet id** derived from the application's own **signing certificate**
(e.g. a fixed prefix plus a hash of the DER certificate), sometimes with a
platform-specific prefix.

That value is **not a secret**. It is a pure function of an artefact the
attacker can simply download and install, and it identifies *which app*
produced a request - it cannot authenticate *who* produced it. A relying
party that treats it as an authentication factor has a check that every
user of the app passes for free.

**Two consequences for the hunt.**

1. When a chain stops at an app-identity rejection, **the artefact is
   usually already in your workspace** - an APK, an IPA, an installer, a
   CI build, a container image. Read the client SDK's derivation code first
   to prove exactly what the value is, then extract it. Do not assume it is
   unobtainable because a previous session could not obtain it.
2. When the value *is* unobtainable, it is usually only a **product
   identifier**, and the report should say so rather than claiming the chain
   is blocked.

**And the same logic applies to any "only the vendor app can do this"
claim**: if the check's inputs are all shipped to every user, it is a
product identifier. Ask what an attacker can compute from the artefact they
already downloaded.

### L-PREEXISTING - prove the takeover against an account that already existed

The strongest objection to any account-takeover proof is *"you took over an
account you had just created yourself"*. It is strong enough to close the
report on its own.

**Split the run across two processes.** The first creates one test account
and exits, writing only the account's id to a file. The second - holding no
cookie, no session, no token and no credential, and **creating nothing** -
reads that id and performs the takeover. If the takeover completes in the
second process, the account pre-existed the attack, and the objection has no
ground.

It costs one extra script invocation and it converts an argument into a
measurement. It also gives you the natural place to record the **boundary**
(the second attempt against the same account), because the boundary is a
property of the account's state and the state is now known to have been
consumed by the attack.

### L-AAIDPOLICY - the accepted authenticator set is per journey, and it is in the challenge

Attestation-based flows usually publish, in the challenge itself, the set of
**authenticator ids** the server will accept - often inside a `policy`
structure with `accepted` / `disallowed` lists, and often **different for
every journey** in the same tree. A device-registration journey and a
passcode-registration journey under the same authentication contract can
accept entirely disjoint sets.

**Read the accepted set out of the challenge and use one of those values.**
Hardcoding the constant you met in the first journey is the single most
common reason a later journey "fails on the payload": the payload is fine
and the identifier in it belongs to a different journey.

When a journey refuses a payload, **diff its challenge against the one that
works**, key by key: the policy, the header extension list, the operation
code, the version. The difference names the work that is actually missing -
in one observed case, the failing journey carried a different set of
authenticator ids **and** twice as many header extensions, which is what
identified it as a different kind of registration rather than a malformed one.

### L-AUTHLEVEL - an auth-level refusal is not an authorization verdict

When an API gateway sits in front of the origin, it enforces an
**authentication level** policy before the origin sees the request. A session
that authenticated successfully but at too low a level is refused with an
authorisation-shaped error (`INVALID_AUTH_TOKEN`, `insufficient_scope`,
`step-up required`, and so on), frequently with a `source` naming the
gateway.

**That refusal is a statement about the level, not about the object.** It
fires before any customer check, so it is **not** evidence that a
cross-tenant read failed - and equally, it is **not** evidence that the
object is protected. Two consequences:

* When testing an id-taking operation with a low-privilege session, a
  level refusal tells you nothing about authorization. You must raise the
  session's level first, or the operation is **unadjudicated**.
* When reporting a takeover, **measure and state what the stolen session
  does not reach.** "Profile data yes, financial operations no - the
  gateway refused on auth level before any customer check" is a sentence
  that makes the rest of the report trustworthy. A report that claims full
  account control without measuring the refusal is the one that gets
  closed.

### L-BOUNDARYMEASURE - measure what the credential does NOT reach

When you demonstrate access, the boundaries are part of the finding, not a
disclaimer bolted on afterwards. Measure them, in the same run:

* **which operations answer and which refuse** (and *why* they refuse);
* **what state the attack consumed** - re-run the victim's own identical
  request and show it is now refused;
* **whether the attack reaches an already-established account** or only
  fresh ones;
* **whether a neighbouring route works around the boundary** - and if it
  does not, say that too, with the measurement.

A negative measurement is worth as much as a positive one, and it is what
stops a reviewer from thinking you did not look. Two of the strongest
results in one session were negative: a second attempt against the same
account was refused (so the attack is bounded), and a neighbouring
migration route issued a token bound to the *caller* rather than to the
named principal (so that route is the same defect, not a second one).

### L-FALSEPREMISE - the blocker in your report can be a false premise

A report that says *"the chain stops because value X cannot be obtained"*
records a **statement about one session**, not a law. The next session may
find X sitting in a directory, in a build artefact, in a container layer, in
a package cache, or in a file the reporter downloaded weeks ago.

Before you write that sentence:

* search the workspace for the artefact the value is derived from - by name,
  by extension, by package id, by version string;
* check whether the *value* appears in any prior log, note or transcript;
* and if the value really is unobtainable, say **what it is** and **why it
  cannot authenticate anyone**, because "we could not compute it" is a
  statement about your tooling, not about the target.

When a report has shipped a claim like this and the premise turns out to be
wrong, **correct it in every artefact that carries it** - the report, the
findings register, the notes, the checklist - and mark the superseded
statement in place, with the revision that replaced it. Editing the report
silently leaves the next session reading a stale claim and re-deriving the
wrong conclusion.

---

## General lessons (2026-11-08, sixth block - packaging, citation resolution, secret redaction, identifier provenance)

### L-PACKAGESELFVERIFY - the archive must be able to prove it is complete

When you hand a programme an archive instead of a pile of attachments, the
archive *becomes* the artefact. Build it with a script that **resolves the
citations out of your own documents** - never from a hand-written file list,
which rots - copies in what those citations point at, and then **verifies the
archive it just wrote**:

1. every member is **non-empty**;
2. every citation resolves **inside the archive**, not merely on your disk -
   a reviewer who receives only the archive must be able to follow every path;
3. every identifier in the archive is one you can **prove** you created (see
   L-IDPROV);
4. no **live secret** is in any shipped file (see L-REDACTPRECISE).

The build must **fail** when it cannot prove those four things. An archive
that ships with "I think everything is in there" is worse than no archive:
it looks complete and is not. Re-run the build after **every** edit to the
documents - a copy that was correct when you wrote it is not correct after
the next paragraph.

Generate the archive's **index** from the same pass, so the index cannot
describe a different package than the one you built, and state plainly what
is deliberately **not** in it and why.

### L-CITATIONPROSE - a prose mention of a path is not a claim pointing at a file

Any scanner that reads path-shaped tokens out of your documents will
eventually read a **prose mention** as a citation: a sentence that says "the
scripts live under `evidence/`", a table that names a directory, or a note
that mentions a file **that does not exist**. Both failure modes are silent
unless you look for them:

* a **directory** token resolves to the whole tree, and the archive quietly
  grows by hundreds of files that **no claim points at** - which defeats the
  entire purpose of assembling a package out of claims;
* a **file** token that does not exist is either a **dangling citation** (the
  build fails, correctly) or, worse, it gets **silently dropped** and the
  reader is left with a claim pointing at nothing.

The rule: **expand a directory token only when it names a deliberate set**
(the directories you ship wholesale); treat any other directory token as
prose. And **never weaken a citation check to make a build pass** - a
genuinely broken citation must break the build. Fix the prose instead: write
the path so it does not read as a citation.

### L-REDACTPRECISE - redact secrets at package time, with a pattern precise enough to spare your own tooling

Your own working scripts often contain a live secret - a webhook, a token, an
API key - and the channel you used during the session is part of the
engagement record. Ship the script, not the secret.

* **Redact on the way into the archive**, and **leave the on-disk originals
  intact**. The originals still work; the shipped copies are what a third
  party sees.
* **Use a precise pattern** - the URL **plus** the token, not "does this blob
  contain the word `discord`". A naive substring test also matches **your own
  redactor's pattern source**, and you will ship a broken tool or, worse,
  ship the secret because your check silently stopped matching.
* **Strip the secret before any other scan runs.** A webhook **id** is often
  a long digit run and will be read as a customer id, a session id, or
  anything else that is digit-shaped. Clean the text first, then scan it.
* **Say what the channel was**, in the archive's own index: whose it was, what
  it was used for, and that nothing was sent to the target, to an employee,
  or anywhere public. A reader who finds a webhook in an evidence bundle needs
  that context immediately, not in a reply six emails later.

### L-IDPROV - prove that every identifier in your evidence is yours

Programmes that forbid touching real accounts expect you to **prove** that
every customer, order, invoice and account id in your evidence is one you
created. An assertion ("all ids are synthetic") is worth far less than a
proof, and a proof is mechanical:

* identify the **single mutation or endpoint** through which an id can enter
  your engagement - for a CIAM, the account-creation mutation - and say so
  explicitly;
* place every id on **several independent kinds of evidence**, so no single
  log carries the whole claim: the **response** that minted it; the
  **script** whose source creates it and whose output contains it; the
  **run** that printed it; a **registry** with a per-id provenance note; and
  the **deliberate non-existent controls** that prove a refusal is a missing
  subject rather than a missing permission;
* **fail the build** if any id cannot be placed.

**The per-run log is not the primary record - the session transcript is.** A
flat log filename is overwritten by the next run of the same script, so a
note that quotes it may quote the wrong run. That is not a rare accident: it
happened to four ids in one engagement, and the class of evidence that covers
it - "the run that printed this, as the transcript still holds it" - is what
closed the proof.

### L-NONEMPTY - "the file exists" is not "the file has content"

A file can be truncated to zero bytes and still pass every existence check.
Logs get truncated when a run is killed, when a pipeline is interrupted, and
when a redirect is opened before the producer writes. In an evidence bundle a
zero-byte file is worse than a missing one: it looks like evidence and is
empty.

* **Assert non-empty on every member** of the archive, not merely present;
* **restore from the authoritative dated copy** when a log is empty, and keep
  per-run directories so an authoritative copy exists;
* keep a repair script that re-fills the known-empty files from their dated
  originals, and run it as part of the build.

---

## General lessons (2026-11-08, seventh block - generated numbers, provenance of rewritten values, document layout)

### L-GENERATEDNUM - a tool that rewrites numbers must know which numbers are its own

Numbers that appear in more than one artefact (a member count, a citation
count, an archive size, a line count, a token total) go stale the moment any
of those artefacts is edited. The reflex is to make them **generated**: a
script reads the built artefact and rewrites every occurrence in every
document.

**Do not implement that with a generic pattern.** The obvious version -
"replace every `NNN members` and every `X.XX MB`" - is wrong, because your
corpus contains **numbers of its own**: a directory that was 5.61 MB, a
decompile pruned of 30.35 MB, a backup zip of 2.78 MB, a sentence recording
that a build once grew to 933 members. A generic pattern cannot tell a
*generated* number from a *historical fact* that happens to have the same
shape, so it rewrites both. In one engagement this silently corrupted the
historical record of five documents, and the corruption was invisible: the
numbers still looked plausible.

The rules that make generated numbers safe:

* **Anchor the rewrite on the values you last wrote**, kept in a small state
  file. The script can then only ever undo or redo **its own** writes. A
  number it has never written is a number it must not touch.
* **Anchor numeric matches on a digit boundary.** `3.07 MB` must not be found
  inside `13.07 MB`.
* **Escape every pattern before it reaches the regex engine.** `**452**
  members` is literal text; unescaped, `**` is a repeat operator and the
  pattern either fails to compile or means something else entirely.
* **Format the replacement, and check what you actually wrote.** An
  unformatted template string (a percent-s placeholder) written into a
  document is a bug that looks like content. Read the file back after the
  write.
* **Assert that the historical facts survive.** Keep a list of the corpus's
  historical values and **fail the run** if a rewrite would remove one. A
  guard that is never exercised is not a guard - write a test that runs the
  *old* generic behaviour and asserts it *does* break a sentinel, then runs
  the anchored behaviour and asserts it does not.

**When a generated rewrite has already gone wrong, recover from the artefact
you built before the damage.** If the archive, the report or the log was
produced before the tool misfired, it still holds the correct text - take the
damaged documents back out of it **verbatim** rather than reconstructing them
by hand, and keep the damaged copies as a backup. A hand-reconstructed
historical number is a guess wearing the costume of a fact.

**The general lesson is not about regexes: a generated number needs a recorded
provenance.** The same discipline that proves every customer id in your
evidence is yours applies to every number a tool writes into your documents.
If a reader cannot tell which numbers you generated and which you observed,
the generated ones are not evidence of anything.

### L-PACKAGELAYOUT - put every document in one place, and keep the working set out of it

When a programme receives an archive plus a set of documents, the documents
must be findable. Scatter them across the project root and the reviewer
finds three of five. Consolidate every document - the reports, the cover
sheet, the register, the checklist, the scope note, the generated index -
into **one folder**, and say in the cover sheet exactly where each one lives.

Three things follow from the move, and all three are worth doing on purpose:

* **Paths are what every check is built on.** Update the scripts that
  construct paths, and sweep every absolute path in every document and
  assert each one exists. A checker that resolves paths it no longer
  verifies is worse than no checker.
* **A move finds real defects in your own tooling.** A consistency checker
  that identified reports by a *heuristic* ("does it contain the word
  Summary?") started failing the moment a non-report moved into the same
  folder. Replace heuristics with **explicit lists**, and narrow checks
  deliberately - and say in the notes what you narrowed, so a reviewer can
  confirm the check did not get weaker.
* **Keep the archive itself out of the documents folder**, at the top of the
  project, so the one file to hand over cannot be mistaken for part of the
  working set.

---

## General lessons (2026-11-08, eighth block - the render, and the whole-line anchor)

### L-RENDER - a broken table does not fail a structural scan, it fails to BE a table

Every check you write about a document reads the **source**: the claim is
present, the cited path exists, the row has the right words, the number is the
number your script wrote. All of those can be true of a document that renders
as a wall of pipes.

**A markdown table is not a table because it contains pipes.** It is a table
because it has a header row, a separator row, and contiguous data rows under
them. Break any one of those and the renderer ends the table there and prints
everything after it as literal text. The words are still in the file. The
reviewer reads a paragraph of `| 42 | the thing | that happened |`.

Three defect classes, all silent in the source:

* **A blank line inside the table.** It ends the table. A blank line *between*
  two tables is correct and must survive - the difference is that the row below
  a blank line starts its own header, or does not.
* **A row with the wrong number of cells.** The renderer drops the extra ones.
  A row with too few loses its tail silently.
* **A row split across two physical lines.** The tail stops being cells and is
  printed as a stray paragraph.

So the rule is: **render what the reader gets, not just what the source
contains.** A scan of the source proves the text is present. It proves nothing
about whether the text is a table. Those are different questions and only one
of them is what a triager experiences. Six defects of this class survived four
independent audits of a delivered report set - every audit was green, and the
register a reviewer opens first was rendering as prose.

**The mechanical gate.** Parse the document with a real markdown renderer and
assert:

1. no block of rows renders as a paragraph (a headerless row block);
2. every row's cell count equals its header's (escape-aware: `\|` is not a
   separator, and an unescaped `|` inside a code span in a cell is itself a
   defect);
3. no non-row line sits between two rows (a split row).

Then **self-test the gate**: one instance of each defect class, plus clean
documents that must produce nothing. A gate that cannot fail is worse than no
gate, because it manufactures confidence.

### L-ANCHOR - a generator that edits a document must anchor on whole lines

The bug class that produces broken tables in the first place is the **prefix
anchor**:

```python
t.replace(anchor, anchor + block, 1)      # anchor is a PREFIX of a longer line
```

The insert lands in the **middle** of that line, and the tail of the line is
orphaned onto its own physical line. For a table row the tail stops being
cells. The text is still in the file, so every "the document contains the
claim" check keeps passing and the damage ships.

Three rules, and they are cheap:

* **Anchor on a complete, unique line.** A helper that *refuses* an anchor
  which is only a prefix of a longer line turns a careful habit into a
  guarantee.
* **A prefix may LOCATE a line; the insert happens at the line boundary.**
  Sometimes the only stable handle on a line is a prefix, because the line's
  own text is regenerated on every run. That is fine - locate by prefix, then
  insert at the boundary.
* **Never append table rows without a header.** Rows with no header above
  them render as literal text, and no source-level check notices.

And a rule about the generator itself: **make it one-shot.** A script that
appends rows will, if it is ever run twice, append them twice - and the second
copy is a perfectly well-formed table, so no scanner will complain. Put a
guard at the top that refuses to re-run, and keep the guard honest: the
duplicate is invisible to everything except the row-number audit.

Both lessons have the same shape: **the thing you are checking is not the
thing that is delivered.** The source is not the render. The generator's
intent is not the generator's output. Check the delivered artefact, and make
the check mechanical.
