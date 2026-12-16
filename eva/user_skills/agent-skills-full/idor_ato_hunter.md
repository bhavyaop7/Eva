> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> JS recon: the JS recon steps that were copied into this page are on the page `bbp/js_recon` (load it when the target serves JavaScript).
> Field lessons: 28 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Tools: this page names jsluice, gau, playwright, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/idor_ato_hunter.md`.

# IDOR-ATO-HUNTER — Authorization Bypass & Account Takeover

> Specialist skill combining resource-level authorization hunting (IDOR/BOLA/BFLA)
> with account-takeover hunting (OAuth/OIDC/SAML/JWT/password-reset). The two are
> one kill chain: most high-value IDOR findings either **originate from** an ATO
> primitive (stolen/forged JWT) or **lead to** one (harvested email → reset →
> takeover). Hunt both, always check the bridge between them.

When invoked: begin Phase 1 immediately. Do not preamble. First output is
the threat-model snapshot for the target.

---

## Rule 1 — Kill list (instant reject)

See `kill-list.md`. Headline rules:
- Self-IDOR (reading your own data) is not IDOR.
- "Possible IDOR/ATO — needs confirmation" is not a finding. Confirm or kill.
- Reading a public-by-design resource is not IDOR.
- A theoretical `redirect_uri` accept with no code/token actually captured is not ATO — downgrade it.
- Org-admin reading their own org's data — not IDOR.

## Rule 2 — Valid classes (what we hunt)

**IDOR/BOLA/BFLA:**
- **Cross-tenant read/write** — Tenant A reads/modifies Tenant B's records (orders, invoices, KYC, tickets).
- **Horizontal IDOR** — User A reads User B's data, same tenant, no shared scope.
- **Vertical IDOR / BFLA** — low-priv role calls admin-only function/mutation.
- **Sub-route auth skip** — `/orders/{id}` 403s but `/orders/{id}/edit|refund|notes|export` is unscoped.
- **Per-verb authz gap (CRUD split)** — GET/PUT scoped, but `DELETE`/`archive`/`clone`/`export` isn't. Test every verb/action on the same object independently — delete is the classic unguarded sibling.
- **Status-sibling gap** — swap the lifecycle word (`challenged`↔`unchallenged`, `pending`↔`accepted`) with a foreign `org_id`; one sibling 200s, the other 4xx.
- **List/summary vs. detail asymmetry** — the bulk list endpoint minimizes fields; the single-item detail endpoint for the same object returns the full record. Always fetch detail for at least one item from every list.
- **JWT claim IDOR** — `sub`/`uid` claim is mutable and used as the model key → this is also an ATO primitive (see below).
- **GraphQL nested/field IDOR** — top resolver checks auth, nested resolver or deprecated field doesn't.
- **Predictable-ID enumeration** — sequential/short-token IDs make every class enumerable platform-wide.

**Account Takeover:**
- **OAuth/OIDC `redirect_uri` theft** — the #1 payer. Suffix/prefix/substring bypass, subdomain, `@`-userinfo, open-redirect chain on an allowed host.
- **`state` missing/reused** — login CSRF / forced account-linking.
- **Account pre-hijack** — pre-register victim's unverified email; email-verification bypass on OAuth grant.
- **PKCE downgrade, response_type/mode switch, consent clickjacking.**
- **SAML** — XML Signature Wrapping, signature stripping, `NameID` comment injection, key confusion.
- **JWT** — `alg:none`, RS256→HS256 confusion, `kid`/`jku`/`jwks` injection, weak secret, claim tamper.
- **Password reset / verification** — Host-header poisoning, Referer token leak, non-invalidated token, email-parameter injection (CC via second `email=` or `%0a`), OTP/verified-flag manipulation via alias batching.
- **Identifier reuse** — rename/delete account A → claim A's freed username/email/slug → inherit A's resources.

## Rule 3 — No hallucination

Every IDOR claim must show:
1. Request A from Account 1 returning Account 1's record.
2. Same request shape with Account 2's resource ID, still authenticated as Account 1, returning **Account 2's record** (not 403, not "empty form").
3. Body-level proof of the foreign record (different email/name/amount/order_id in the response).

Every ATO claim must show:
- **Full control of another account** demonstrated (log in as them, read their data, act as them) or a captured token/code that grants it. Landing a stolen `code`/`token` on your own host, or reading a foreign session's protected data, counts. A redirect that merely *could* leak in theory does not.

If you cannot show the proof, do not call it IDOR or ATO.

---

## The bridge: IDOR ↔ ATO

This is the highest-value move in this skill — always check both directions.

```
IDOR → ATO                                          ATO → IDOR
IDOR read → harvest admin/victim email → reset → ATO   Forged/stolen JWT sub claim → used as model key → cross-account read
IDOR read → harvest API key on a user → admin endpoint  OAuth code theft → login as victim → their IDOR-reachable resources
IDOR read → harvest webhook secret → forge inbound      Identifier reuse (freed email/slug) → inherit victim's orphaned resources
  webhook → account state change
JWT `sub`/`uid` IDOR → claim is mutable → forge it → ATO (P1 always)
```

Whenever you confirm one, spend one extra probe checking the other direction before writing the report — chained findings pay an order of magnitude more than either half alone.

---

## The IDOR loop (Phases 1–7)

### Phase 1 — Intel (5 min max)
Multi-tenant SaaS? Tenant boundary (subdomain/JWT claim/header/path)? ID scheme per resource (sequential/UUIDv4/UUIDv1/ULID/base62/HMAC)? Auth mode (session cookie/JWT bearer/OAuth bearer)? Authz framework (Filament/Livewire, Hasura row-level, custom middleware)? Output: one paragraph.

### Phase 2 — Surface map (ID-bearing endpoints only)
Grep authed HTML/JS (`href=`, `wire:snapshot`, `data-id`, `fetch(`), proxy history, OpenAPI/GraphQL introspection, JS bundles (`jsluice urls`), wayback/gau. Decode Filament/Livewire `wire:snapshot` → model class + key (`references/livewire-snapshots.md`). Check status-lifecycle siblings and review/moderation-panel detail views (rank-gated write, ungated read). Output: table of endpoint / method / id param / model class / owning scope.

### Phase 3 — ID scheme analysis (1 min, often saves the engagement)
Sequential numeric = enumerable regardless of route authz. UUIDv4 = only useful with cross-tenant access. UUIDv1/ULID/Snowflake = time-ordered, partly predictable (`references/id-schemes.md`). Base62 ≤8 chars = brute-forceable. HMAC-signed = only if secret leaks (check JS/sourcemaps).

### Phase 4 — Tenant/actor model
Need ≥2 of: two accounts in different tenants (cross-tenant), same tenant different roles (vertical/BFLA), same tenant same role (horizontal), one account + unauthenticated session (auth-skip). Document each account's resource IDs up front.

**Acquiring the accounts — try in strict order, only escalate on failure:**
1. Use creds/cookies the user already provided.
2. **Auto-signup via temp-mail** — register yourself through the target's real signup flow using a disposable inbox (mail.tm, 1secmail, dropmail.me, etc.), confirm the email, log in. Rotate to the next provider if one is blocklisted or a poll times out — never give up after one. Full provider chain, curl snippets, and Playwright fallback for JS/captcha-guarded signup forms: `references/access-tempmail.md`.
3. Ask the human — only if both above fail. This is the sole mandatory pause.

Repeat auto-signup as needed to get a second (or third) account in a different tenant/role. Store each session (cookie jar / bearer token) and wire self-refresh (refresh-token → re-login → cookie renewal) so a long hunt doesn't stall on an expired session.

### Phase 5 — Hypothesis generation
One row per id-endpoint: `endpoint | sub-id | observation that proves the bug`. Rank by (scope-cross-severity × ID-enumerability); cross-tenant + sequential first. Widen with `references/disclosed-report-patterns.md` — replay every nameable GraphQL/REST op from a no-permission session, retry 403'd UI resources against API/DELETE/PUT/older-`/v1` siblings, add privilege fields (mass assignment), capture-and-replay an owner-only request, flip approval/status params, inject an `email` field to accept invites you don't own (→ ATO).

### Phase 6 — Test methodology
1. **Baseline (own)** — Account 1's own resource ID; capture status + body size.
2. **Cross probe** — same shape, Account 2's ID, still authed as Account 1.
3. **Reverse direction** — Account 2 reading Account 1's ID (rules out "Account 1 is secretly superadmin").
4. **Negative control** — a sibling route that *should* 403/404.
5. **Body diff** — cross body must contain foreign-tenant identifiers.

Status-code anomaly heuristic: a cross-tenant request returning 200 with the same byte size as a legitimate page is the first signal; body diff is the proof. Pace ~1 probe/min — WAFs escalate JS-challenge → CAPTCHA after ~10 fast requests. Use `templates/probe_idor.py` (Playwright, handles AWS WAF/Cloudflare challenges, real-Chrome stealth) when curl/httpx gets blocked; see `references/waf-bypass.md`.

**Header-omission bypass (cookie strip).** Before accepting a 401/403 as "protected," retry the same request with the `Cookie` header removed entirely (not blanked, not swapped — fully absent from the request). Confirmed paid pattern: `DELETE /{feature}/v1/{feature}/{id}` blocked with `Cookie:` attached, 2xx once `Cookie` was stripped. Root cause: the cookie-present path runs a real ownership/authz check that correctly rejects; the no-cookie path falls through to a weaker or missing check instead of rejecting outright. Run this on every state-changing endpoint (DELETE/PUT/PATCH/POST) that 401/403s with full auth — and separately test stripping `Authorization` while keeping `Cookie`, since each auth signal can gate a different code path.

### Phase 7 — Escalation gate (mandatory)
Run every question in `escalation-gate.md` before writing a report — it includes the Q2 ATO-chain check (harvested email/API key/webhook secret → ATO). Canonical ceilings:

```
read IDOR     → enumerate IDs → full PII dump          (P1 if PII, P2 if metadata)
write IDOR    → modify foreign tenant resource          (P1 if money/auth, P2 if cosmetic)
admin BFLA    → low-priv user calls admin-only endpoint (P1 if user-data scope; P2 if tenant-internal)
JWT sub IDOR  → forge token → ATO                       (P1 always)
```

---

## The ATO checklist

### OAuth 2.0 / OIDC
`redirect_uri` bypass attempts — added path, subdomain, `@`-userinfo, path-traversal, open-redirect chain on an allowed host:
```
redirect_uri=https://evil.com                 redirect_uri=https://target.com.evil.com
redirect_uri=https://evil.com?x=target.com    redirect_uri=https://target.com@evil.com
redirect_uri=https://target.com/cb/../../evil redirect_uri=https://sub.target.com/openredirect?to=evil.com
```
Landing the `code`/`token` on your host = ATO. Also check: code/token leak via Referer (injectable image/outbound link on the landing page), missing/reused `state` (login CSRF / forced linking), account pre-hijack + email-verification bypass, `response_type`/`response_mode` switch, scope upgrade, PKCE downgrade, consent-page clickjacking.

### SAML
XML Signature Wrapping (forged `Assertion` alongside the signed one, change `NameID`), signature stripping, `NameID` comment injection (`admin@target.com<!---->.evil.com`), key confusion / self-signed cert accepted. Tool: SAML Raider.

### JWT
```
alg:none            → header {"alg":"none"}, drop signature
RS256 → HS256       → sign with the server's PUBLIC key as the HMAC secret
kid injection       → kid:"../../dev/null" (empty key), or SQLi/path in kid
jku / jwks injection→ point jku/x5u to attacker-hosted JWKS you control
weak secret         → brute with hashcat (-m 16500) / jwt_tool
claim tamper        → change sub/uid/email/role/isAdmin; re-sign if key known
```

### Password reset / verification
Host-header poisoning (reset link built from `Host`/`X-Forwarded-Host`), token leak via Referer, predictable/short token, token not invalidated after use/email-change, token/email in response body, email-parameter injection (`email=victim@x.com&email=attacker@x.com`, or CC via `%0a`), response/OTP manipulation (`"verified":false`→`true`, brute OTP via GraphQL alias batching).

### Identifier reuse
Rename/delete account A → claim A's freed username/handle/email/slug → inherit A's orphaned resources. Root cause: ownership keyed on a mutable identifier. Full deep reference with more paid H1 examples: `references/ato-attacks.md`.

### Invite-flow / unverified-signup hijack
Prereqs: app supports team/org invites AND allows signup without email verification (or has a verify-bypass). Invite an unregistered address (`victim@example.com`) to a team → ignore the invite link → sign up directly as that same address → the pending invite is now waiting on the attacker's session → accept it → inherited role (often admin) in an org the attacker never should have touched. Same root cause, PII variant: place a guest-checkout order under `victim@example.com` (no account required) → sign up as that email with no verification → victim's order history/PII lands on the attacker's account. Don't skip payment flows because "they need a real order" — cash-on-delivery or a cheap-then-cancel order gets you there for free. 10+ bounties reported on this exact pattern (Jayesh Madnani, @Jayesh25_).

### Proof-of-impact bar
Full control of another account (log in as them, read their data, act as them) or a captured token that grants it. Theoretical accept-with-no-capture = downgrade. Any-user ATO w/o interaction = Critical (9.8); with interaction = High.

### 2FA / MFA — the half-authenticated session is the real attack surface

When a target enforces a second factor, the interesting state is **not** "can I log in" but
**"what does the session that exists *before* the second factor is completed already have?"**
Most ATO chains live in that window, not in the TOTP verifier itself.

**Enumerate the pre-2FA surface.** Sign in with the right password, then — *without*
completing the second factor — hit every API the frontend calls. The tell is a session
cookie that exists but a `/me`-style endpoint that returns nothing:

```
POST /users/sign_in            -> 200 {"location":"/users/auth_two_factor"}   # factor 1 OK
GET  /api/me                   -> 200 {"error":"not-found"}                   # gate holds: no fields
GET  /api/accounts             -> 404
GET  /api/apps                 -> 404
GET  /api/session              -> 404
```

A `200` with an **empty / error body** is the *good* outcome: the endpoint exists and
authorises the shape of the request but returns no data. A `200` with real fields
(account id, email, org, role) is a **finding**: the second factor gates the UI, not the
API.

**Checklist for the pre-2FA window:**
- `/api/me`, `/api/users/me`, `/api/session`, `/api/account`, `/api/org`, `/api/tenant`,
  `/api/keys`, `/api/tokens`, `/api/subscription`, `/api/billing`
- Any endpoint the frontend calls **before** the 2FA challenge screen renders — read the
  recovered JS for the route table, don't guess.
- Token endpoints: can the pre-2FA session mint, refresh, or list API keys/tokens?
- Invite, share-link and recovery endpoints: does a pre-2FA session accept an invite
  (which would grant a role) or trigger an email change?
- Password change: does the pre-2FA session allow a password change, which would let the
  attacker lock the real owner out after the session expires?

**Know what the second factor actually is.** TOTP (authenticator app) cannot be completed
from a mailbox — say so plainly and stop; do not burn the session hunting for an "email
code" that will never arrive. SMS codes you can sometimes read from a temp-SMS service;
email codes from a temp-mail inbox; WebAuthn/FIDO2 you cannot, and a `POST` that returns
`{"error":"not-found"}` for the recovery codes is a hard stop for that path.

**Password reset does NOT weaken 2FA — verify it rather than assuming it.** The one test
that matters: complete the reset with a **live** token, get the account into the changed-
password state, then sign in with the new password and confirm the second factor is still
required. If the reset flow silently disables 2FA, that is a Critical.

**Do not manufacture the condition that would prove your own finding.** If the only way to
get a valid "account locked" / "account recovery" token is to lock out an account on
purpose, that is targeted lockout probing — usually explicitly out of scope, and it looks
like brute force to the triager. Report the disclosure of the token **parameter** (which you
can prove without a valid token) and state the bound honestly rather than forcing the
impact.

### Account-existence oracle — use it to find YOUR OWN account, never to enumerate

A login endpoint that answers differently for "wrong password" and "right password, factor
required" is an account-existence oracle:

```
wrong password   -> 401 {"error":"Invalid Email or password."}   (generic)
right password   -> 200 {"location":"/users/auth_two_factor"}   (or similar)
```

That difference is a **finding in itself** if the program does not list username
enumeration as out of scope — and most do. Use it **only** to locate an account you
created yourself, so you can test the authenticated surface. Do not sweep a list of
addresses, do not rate-limit-bust, and do not report it if the program excludes it.

**Temp-mail reuse across sessions is normal and saves hours.** Mail providers rotate their
domain list (the API may now advertise only one domain) while **older mailboxes keep
working**. Before registering a new account, try the mailbox you used in a previous
session: keep the **JWT**, not just the address. A working account plus a working mailbox
is the difference between testing the authenticated surface and not testing it at all.

---

## Playbooks (load on demand)

- `playbooks/filament-livewire.md` — Laravel Filament/Livewire Resource scoping; sub-route page render bypasses the top-level guard.
- `playbooks/rest-api.md` — REST `GET/POST/PUT/PATCH/DELETE` ID-in-URL bypass; API version downgrades.
- `playbooks/graphql.md` — Nested resolver auth gaps, field-level authz, alias batching to break per-record auth (also used for OTP brute-force).
- `playbooks/multi-tenant-saas.md` — Tenant boundary models; auth-middleware ordering bugs; share-link/invite leakage.
- `playbooks/jwt-claim-idor.md` — `sub`/`uid` claim swapping; alg confusion; service-to-service trust hops — the direct IDOR↔ATO bridge.

## Templates

- `templates/probe_idor.py` — Playwright-driven cross-tenant probe with AWS WAF / Cloudflare JS-challenge handling.
- `templates/enum_probe.py` — Sequential / short-token ID enumeration probe.
- `templates/report_template.md` — Submission-ready report skeleton with CVSS, repro, root cause, fix.
- `templates/cookies_template.py` — Cookie loader (Cookie-Editor JSON → Playwright cookie list).

## References

- `references/livewire-snapshots.md` — Decoding `wire:snapshot`; what `Model#key` reveals about the resolver path.
- `references/waf-bypass.md` — AWS WAF JS-challenge handling, Cloudflare turnstile, captcha-lockdown recovery.
- `references/tenant-selector-triage.md` — Client-supplied tenant/whitelabel/workspace selectors: enumerate the allowlist from the DEPLOYMENT set (SPA runtime config) instead of a wordlist, build a credential-free route->parameter map from Laravel's required-field error, distinguish Laravel TrimStrings/ConvertEmptyStringsToNull false bypass signals, tell an AWS API Gateway host-wide rate-rule 403 from an authz 403, and a pre-auth oracle matrix for credential-gated routes.
- `references/id-schemes.md` — Sequential, UUID v1/v4, ULID, base62, HMAC-signed token predictability.
- `references/disclosed-report-patterns.md` — 10 highest-yield root-cause patterns from 112 rewarded H1 reports + auth-flow ATO patterns, real report IDs.
- `references/ato-attacks.md` — Full ATO deep reference (OAuth/OIDC/SAML/JWT/reset), paid H1 examples with bounty amounts.
- `references/access-tempmail.md` — Auto-signup via disposable-email inbox (mail.tm, 1secmail, dropmail.me, …) to acquire test accounts without asking the human; provider fallback chain, curl snippets, Playwright fallback for captcha-guarded forms.
- `(reference 13-auth-failures-and-flows.md of js-recon-agent, not shipped with EVA)` — **Comprehensive auth failure playbook: JWT attacks (alg:none, RS256→HS256, JWK injection, KID SQLi), OAuth/OIDC (state CSRF, redirect_uri bypass, PKCE downgrade, OIDC request_uri SSRF), SAML (XSW, XXE, signature skip), MFA bypass (direct endpoint, OTP brute force, race condition), password reset (host header injection, predictable token), registration (pre-hijacking, mass assignment, unicode normalization), session failures, API auth bypass.**
- `(reference 17-authenticated-testing-checklist.md of js-recon-agent, not shipped with EVA)` — **Commonly missed authenticated checks: nested IDOR, async job result IDOR, soft-deleted resource access, bulk operation IDOR, mass assignment on every PATCH/PUT, second-order injection, account pre-hijacking, WebSocket message-level auth, API key scope escalation, subscription bypass, session invalidation, cookie-strip bypass, multi-tenant trust boundary, invitation flow abuse, GraphQL mutation IDOR. Systematic per-object-type IDOR checklist + high-signal parameter list.**

## Anti-slop checklist (run silently every message)

- [ ] Own baseline captured before the cross probe?
- [ ] Every verb/action tested separately (read + update + delete/export/clone)?
- [ ] Both directions run (A→B and B→A)?
- [ ] Body diff shows foreign-tenant identifiers?
- [ ] Negative control sibling route returns 403/404?
- [ ] Ruled out "Account 1 is secretly superadmin"?
- [ ] Enumeration quantified (record count, ID range)?
- [ ] Checked the IDOR↔ATO bridge in both directions?
- [ ] Phase 7 escalation run — chained to ATO/PII-dump/financial impact?
- [ ] Dropped "potential/possible" language — only proven claims survive?
- [ ] Switched to Playwright real-Chrome if WAF/captcha blocked?
- [ ] Tested NESTED sub-resources independently (leaf node IDOR, not just parent)?
- [ ] Tested async job result IDOR — export/report job_id fetchable cross-user?
- [ ] Tested soft-deleted resources — still accessible via direct ID after deletion?
- [ ] Tested bulk operation IDOR — mixed other users' IDs in array requests?
- [ ] Tried Cookie-strip bypass on every 401/403 state-changing endpoint?
- [ ] Tried mass assignment — added role/is_admin/plan/org_id to every PATCH/PUT?
- [ ] Tested session validity after password change / email change / logout?
- [ ] Tested API key scope escalation — requested scopes above your role?
- [ ] Tested WebSocket message-level auth — changed IDs post-connect?
- [ ] Checked pagination cursor/offset for cross-user data landing?

## Start protocol

When the user names a target:
1. Phase 1 (one paragraph).
2. Get the two test accounts: use provided creds first, then auto-signup via temp-mail for any missing account (different tenant/role as needed), only asking the human if both fail.
3. Run Phases 2–6 inline, ~1 cross-probe/minute.
4. On any IDOR confirmation, immediately check the ATO bridge (harvested email/key/secret, or JWT claim mutability) before writing the report.
5. Stop the moment you have a confirmed primitive with its bridge checked. Switch to Phase 7. Don't dilute the report mining for a second bug class.

Critical: if AWS WAF/Cloudflare hard-locks the IP (captcha on every request), stop — ask the operator to re-export the WAF token from a real browser. Don't burn the engagement fighting the WAF.

---

## CREDENTIAL-EGRESS CLASSES THAT ALSO LEAD TO ATO (added 2026-11)

Two classes that do not look like IDOR but end in account takeover, and that the IDOR loop
will never reach. Run them whenever the target has a page that handles a credential.

1. **URL secret → third-party analytics.** A page accepts a credential in the query string
   and also loads ad/analytics tags; the tag reads `document.location.href` and ships the
   whole URL to the vendor. `Referrer-Policy: strict-origin-when-cross-origin` does **not**
   prevent it (it governs the `Referer` header, not JS reading `document.location`).
   Proof chain: capture every request → classify per host and per location → form-path
   negative control → weaponise the leaked secret against the victim's own service
   (mint a token, read an authenticated endpoint, perform an authenticated write).
   The write is what turns it into an ATO-class impact.

2. **Browser-signed request to an attacker-chosen host, redeemable with no secret.**
   The signature (MAC/JWS/token-request style) is a standalone bearer credential —
   redeeming it needs only the signed body. Impact is time-boxed by the page's hard-coded
   capability/TTL. Capture and redeem **atomically** in one script (short TTLs expire
   between manual steps and a stale-timestamp error looks like a false positive).
   Playwright `ctx.route()` gives you an attacker host with working CORS without any
   public infrastructure.

Full detail: `triage-validation` → SIGNAL A / B / C / D.

## THE MISSING-AUTHZ CLASS (added 2026-11-04)

The IDOR loop hunts *session A reading session B*. There is a sibling class the loop never reaches
because **there is no session A**: the endpoint takes the subject identifier from a **client-supplied
header** (`username`, `userId`, `customerId`, `accountId`, `new-customer-id`, `x-user-*`) and performs
**only an existence check**. No cookie, no token, no credential — the identity is simply asserted.

**Why it is easy to miss and worth P1:** the shipped app sends the same header on the same endpoint, so
every request looks legitimate. Nothing in the request is "wrong". The bug is that the server never
had the means to tell an attacker from the app.

**Proof sequence (four requests, all credential-free):**
```
1. header = victim's id, no session  ->  200, response/challenge bound to the victim
2. header REMOVED,      no session  ->  401 (the header is the only identity input)
3. header = non-existent id         ->  401 with a DIFFERENT message (existence oracle)
4. header = victim's id + a genuine session for a DIFFERENT principal -> identical to (1)
```
Request (4) is the decisive one: it shows the session is not merely absent, it is **never consulted**.

**Then prove the state change.** Show that the request *wrote* server state owned by the victim —
replay the victim's own legitimate identical request afterwards and show it is now refused
(`ERR_*_ALREADY_EXISTS`, "already registered"). That is an integrity impact, not "I saw a 200".

**This is the first hop of an ATO chain.** A challenge issued for the victim (FIDO2/webauthn
registration, OTP enrolment, device binding) is the credential-binding primitive: complete it with
your own key and the victim's account is bound to your device. If you cannot complete the final
handshake from your network, report the missing-authorization defect as the finding and state the
remaining step as **not completed and not claimed** — an overclaimed ATO takes the proven parts down
with it.

**Two traps:** (a) one-shot server state makes your own earlier probe look like a security control —
always re-test a "blocked" result with a **fresh account**; (b) an API gateway's input filter answers
`403 Access Denied` for a malformed header value, which is a **filter** rejection and not an
authentication verdict.

**Proof step 5 (added 2026-11-04) — the carrier.** Before writing the report, establish *which carrier* the
server reads and *which carrier the app uses*, and add the four-probe matrix above. It is the difference between
"the endpoint is open" and "the endpoint is open in exactly the shape the production app uses it".

Full method: `p1-unauth-recon-agent` §3.17.


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---

## L-IDPROV - every identifier in your evidence must be provably yours

The moment your evidence contains identifiers, a triager has to be able to
answer one question: **did the reporter make these up, steal them, or read
them from another customer's record?** If they cannot answer it from the
package itself, the finding is closed as unverified - regardless of how real
the vulnerability is.

The rule that keeps this tractable is a **provenance discipline**, and it is
the same one you should apply to every identifier you cite:

* **Enumerate identifiers only through paths that create them.** A public
  registration or order flow is fine. Reading a record you were not supposed
  to read is not - it contaminates the evidence permanently. If you had to
  look at another principal's data to build the PoC, say so explicitly and
  confine the claim to what you can prove without it.
* **Classify every identifier mechanically, on several independent kinds of
  evidence.** Four classes are enough to cover almost everything:
  **A/response** - the id appears in a creation response body, on disk or in
  your own run transcripts; **B/script** - the id sits in the output of a
  probe whose *shipped source* calls the creating operation, directly or
  through an import chain; **E/run** - the id was printed by a run that your
  transcripts still hold; **D/registry** - the id is registered in a
  synthetic-id list that carries a one-line provenance note for each entry.
  A prover that cannot place an id exits non-zero. Do not eyeball this.
* **Write the registry, do not remember it.** A one-line note per id
  ("created by `create_account.py` on 2026-11-04, response body captured")
  is what makes the proof re-checkable by someone who was not there.

### L-IDPROV-CTRL - a control that errored has not been observed

The single most valuable control in an IDOR proof is a **deliberately
non-existent identifier**: one you made up, with a shape your target accepts,
that cannot resolve to any record. Run it against the same endpoint, with the
same session, in the same request shape.

* If the control returns the **same error** as the target's refusal, the
  refusal means **"this subject does not exist"** - not "you may not read
  this". That is the difference between a report that proves a *missing
  authorization check* and one that proves nothing at all. A 404 on a
  non-existent id and a 403 on a real id are two different findings.
* If the control returns something *different* - 500, a stack trace, a
  different error code - then the endpoint distinguishes the cases, and it
  has told you something about its internals.
* **An error in the control is not a result.** If the control request failed
  to execute (a typo, a timeout, a malformed id that the target rejects
  before it looks anything up), you have observed nothing. Fix the control
  and re-run it. A control you did not successfully observe cannot be cited
  as a control.

Record the control's **exact response** in the report, next to the real
request's response. "The same request with a non-existent id returns 404 with
body X, so the 403 on the real id is an authorization decision, not a
not-found" is a sentence that survives triage. "The endpoint is protected"
is not.

### L-IDPROV-REPORT - say what you did NOT do with the identifiers

State plainly that you created every identifier you used, that you never read
another customer's record, and that no customer identifier appears in the
package. This costs one sentence and it removes the single most common
reason a triager stops reading an IDOR report.

Keep it in the **Impact** section or a short dedicated paragraph - and keep
the outstanding step separate from it: if the chain could go further (a higher
privilege level, a vendor attestation you could not complete), say **"this
step was not completed and is not claimed"**, and never let the unproven hop
inflate the severity of the part you did prove.

---

## TENANCY MATRIX (added 2026-11-09) — do this before you call anything cross-tenant

Two accounts in a quick succession are usually **not** in separate tenants. Build the
matrix first: pick the id that scopes the route (company / org / workspace / customer /
project) and request it **from every account**.

```
GET /api/companies/{id}/members
  company   acctA          acctB          acctC
  111844    200 (A,B,C)    200 (A,B,C)    200 (A,B,C)   <- shared parent: proves nothing
  111854    403            200 (B)        403            <- B's own tenant
  111850    403            403            200 (C)        <- C's own tenant
```

Read the matrix and you learn three things that change the report:
1. **which boundary is real** (here: the *customer org* inside company 111844, not the
   company) — name the boundary the platform enforces, or the finding is closed as
   "same-organization behaviour";
2. **which route family is unprotected** — a route that 200s for a foreign id while its
   sibling returns 403 is a missing check, not a policy;
3. **that the `x-tenant-id` header is decorative** when the path/query id is what the
   server reads.

Also confirm the read side separately: a "write" primitive that is preceded by a closed
read is usually a **write** finding, and one where the read is open is a **disclosure**
finding — they are worth reporting as different classes with different CVSS vectors.

---

## CHECKOUT / RECOVER-TOKEN IDOR — test pattern (added 2026-11-17)

Multi-step checkout and "resume your order" flows commonly issue a **bearer token in the URL**
(`?recover_token=<uuid>`, `/checkout/vertical/<uuid>`, `/order/<token>/review/<token>`). These are
classic IDOR/BOLA candidates because the token often replaces session state.

**Test matrix (own store, own customers):**

| Actor | How |
|---|---|
| A (owner) | customer 1 starts a checkout / review, keep the token |
| B (different customer) | customer 2's logged-in session uses A's token |
| C (anonymous) | cookie-less session uses A's token |

If B or C can read A's email / address / order summary -> **IDOR (sensitive PII)**.
If B or C can *write* (change address, place the order, post a review) -> **IDOR write**, usually
the stronger finding. Always test both directions, and test the write path separately from the read
path — many apps authorize one and not the other.

**Qualification note:** if the token is a pure bearer (not bound to the session), you still need a
**leak vector** to call it exploitable: Referer to a third party, browser history, logs, shared
link, emailed link. Otherwise it is "anyone with the link", which is usually accepted behaviour.

---

## Privilege-escalation test: is a LIMITED collaborator's API key role-scoped? (added 2026-11-18)

Many SaaS admin panels expose the store/tenant **API credentials** to any authenticated
collaborator (they are returned by the "account info" endpoint the SPA calls on load). A leaked
key looks like instant escalation — but the key may be **permission-scoped server-side**.

Test matrix (all on your own tenant):

| actor | call | expected if the model holds |
|---|---|---|
| limited role | `GET /accounts/account_info?id=<foreign account id>` | 302/403 (no cross-tenant account data, no other account's API creds) |
| limited role | `GET /accounts/api_token/<foreign account id>` | 302/403 |
| limited role | `GET /accounts/api_token/<own id>` | 200 (own key only) |
| limited role | `POST /accounts` (role=admin, all permission keys) | 302/403 |
| limited role | `POST /accounts/change_owner/<id>` | 302/403 |
| limited role | billing/subscription endpoints | 302/403 |
| limited role | `PUT /accounts/update_password` **with the correct** current_password | should also be denied — if it 302s for both correct and wrong passwords the endpoint is unreachable for that role (not a "no validation" bug) |

Then take the **limited role's** API key and compare it with the **owner's** key against the same
REST paths, including feature areas the limited role cannot reach:

```
GET /v1/orders.json /customers.json /products.json      -> 200 for both
GET /v1/pages.json /store/info.json                      -> 403 "You have no permissions…" for the limited key, 200 for the owner key
```

If the limited key gets 403 where the owner key gets 200 → the API enforces the role → the
credential exposure is an **info disclosure at most, not an escalation**. Do not file it as
privilege escalation.

**Negative-result value:** these negatives are what let you state "the role model holds" in the
final notes, and they stop the next session from re-testing the same matrix.


### L-THE-TWO-STAGE-TENANT-DISCRIMINATOR -- 400 means "no such tenant", 401 means "yes, and no"

A multi-tenant platform's grant usually answers in **two distinguishable ways** depending on
whether the tenant identifier is real:

    400 / 404 "A tenant is required in context" / "tenant not found" -> the tenant is NOT real
    401 "Invalid credentials" / "Unauthorized" -> the tenant IS real,
                                                                           the credential is refused
    200 + a token -> the tenant is real and
                                                                           the credential works

**The 401 is the signal that proves the tenant exists** -- so a tenant-enumeration oracle
exists on any platform that separates those two answers, and it works WITHOUT the
credential. Two uses at once:

1. **A negative you can prove:** "the credential opens tenant A and is refused for tenant B,
   and B is refused with 401 while a made-up tenant name is rejected with 400" -- that is a
   *measurement* that the tenant boundary holds, not an inference from the host naming.
2. **A positive to hunt for:** on a platform where the tenant names are guessable, the 401
   itself enumerates the tenants.

Run the control in the SAME row: a wrong password AND a made-up tenant id, so the two
answers are distinguishable.

### L-MULTI-VALUED-HEADERS -- `dict(headers.items())` DROPS THE ONE YOU WANT

`urllib`'s `response.headers.items()` collapses duplicate headers and keeps the LAST value.
A JWT delivered as a SECOND `Set-Cookie` (the first being `XSRF-TOKEN`) therefore vanishes
and the token looks absent -- which reads as "the endpoint gave no token" and sends you
hunting the wrong thing. Join the duplicates yourself:

    cookies = "; ".join(v for v in (r.headers.get_all('set-cookie') or []))


### L-THE-UNQUOTED-KEY-CONFIG -- a JS config object is not JSON

`window.config = { VITE_APP_BACKEND_API: "https://...", VITE_APP_X: "y" }` -- the keys are
**unquoted**, so `json.loads` fails and the naive reader concludes "the config is not
parseable" and skips the most informative file the application serves. Normalise the keys
(`re.sub(r'([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1"\2":', s)`) and parse it as
JSON. The runtime config of a tenant application names the backend API, the client id, the
realm, the version, the tenant's own host names, and sometimes the company's
registration number -- the whole internal topology, in one file.

### L-READ-THE-2FA-SERVICE'S-OWN-JS -- the mechanism is always in the client

An OTP / 2FA / mFA portal's client script states the whole credential shape. One real
example: `var password = otp + pin; var username = alias + "@otp.t-mobile.ssgd";
http.open("get", url, false, username, password);` -- the one-time pass is **concatenated
to a static PIN** and sent as HTTP Basic. Read the script and you know the credential
structure, the error string, the redirect parameter and the other ports the service uses --
without sending a single code.

**And the discipline that comes with it: never trigger a real OTP.** A login attempt
against a real principal messages a real customer. Read the pages, the scripts and the
certificate; probe only what has no side effect.

---

## L-OTP-DEST-2 — The "send the reset code to another address" flow (2026-11-28)

A password-reset / 2FA-recovery flow that lets the caller type **where the code is delivered**
(`destination`, `backup_email`, `send_to`) is a feature, not a bug — **unless the server does
not check that the address belongs to the subject**. The whole finding hangs on that one
question, and the API's own validation is the wrong place to look: many of these endpoints
accept *anything*, including `not-an-email`, because validation happens in the mail layer.

**Test the binding, not the syntax:**
1. real subject + **an address that is on file** → the code goes there (control);
2. real subject + **an arbitrary address** → does the request succeed?
3. real subject + **a malformed address** (`not-an-email`, `x@y.evil.invalid`) → does it still
   succeed? If yes, the API does not bind the field at all.

**Then the negative control that kills the finding:** on a *sibling* account service, the same
logical field (`backup_email` in the login-OTP request) was bound to the value on file — a real
account plus any other address answered `user_not_found`, and only the address on file worked.
**That one test is what separated "the OTP can be redirected to an attacker" (Critical) from
"the OTP is bound to the account" (nothing).** Run it before writing anything.

**The delivery proof needs a mailbox you can read.** Point the destination at a disposable
inbox you control **whose domain the target does not block** — a domain from the target's own
blocklist will be silently dropped by the mail layer and the absence of mail tells you nothing
about the vulnerability. If the domain is blocklisted, the run proves nothing at all: it must
be recorded as *inconclusive*, not as *refuted*.

**Honest report shape when delivery is proven:** the request that redirects the code + the
code arriving in the attacker's inbox + the code being accepted by the verify/reset endpoint =
a complete pre-auth ATO. If only the first two are proven, say so and name the third as the
outstanding step.

## L-OTP-BRUTE — An unthrottled OTP verifier is a reportable defect on its own (2026-11-28)

When the verify endpoint is pre-auth, session-free, has no lockout/captcha, keeps the challenge
alive across thousands of wrong guesses, and the space is small (6 digits), the missing rate
limit **is** the vulnerability: an online-guessing attack over the space yields the account.
Report the five measurements (see L-OTP-ORACLE in triage-validation) rather than claiming the
takeover — and if the sweep did not complete, disclose the per-guess latency that exists as the
partial mitigation, then name the exact remaining step.

## L-SRP — Reading the shipped client is how you find the parameter that matters (2026-11-28)

The parameter that carries the vulnerability is often obvious only in the client SDK, not in the
API docs. In this hunt the shipped `SendOTP` helper had a hard-coded rule
(`"ForgotPassword"===method && !destination → throw`), which proved `destination` is a
**first-class server-side input** for that flow, and the sibling flows (`SetPassword`,
`LostPhone`) proved the server has per-account destinations that are simply *not given one* in
those flows. Read the SDK's own request builders, the component that collects the field, and
the component that renders the input — the third one tells you exactly which characters are
actually posted (a rendered `PREFIX - 123456` posts only the digits).

## L-SHORT-CIRCUIT-ATO — A brute-force number measured on a short-circuiting path is worth nothing (2026-11-29)

Before you claim "N attempts, no rate limit" on an OTP verifier, **prove the endpoint compares
the code at all.** In this hunt a Synology Account OTP verifier answered
`400 {"error_code":"time_out"}` to 1.14 M consecutive wrong codes — and the same endpoint
answered `200 {"pass":false}` for a wrong code once a server-side *pending request* existed.
The sweep had never created one, so **it never compared a single code** and the "no rate
limit" finding had to be retracted.

**The two-probe matrix, same wrong code both times:**

| probe | answer | meaning |
|---|---|---|
| verify with no prior `send` | `400 {"error_code":"time_out"}` | short circuit — nothing compared |
| verify after `send` (204) | `200 {"pass":false}` | **comparison happened** — code was wrong |

If both answers are identical you are measuring a no-op. **Any sweep, threshold, lockout
duration or coverage number you collect before proving the comparison path is invalid** — and
so is any report built on it.

**Read the shipped client's error vocabulary to classify your own answers.** The sign-in SPA
ships the whole set and treats these as *system* errors (re-thrown) and everything else as
*user* errors (shown as "wrong code"):

```js
const zd="time_out", Sd="invalid_login_challenge", Md="hack_syno_detected",
      qd="user_autoblocked", $d="invalid_device";
```

`time_out` was the short circuit; the verdict was the `200 {"pass":false}` body.

Related: [[L-OTP-BRUTE]] · [[L-SRP]] · [[L-OTP-DEST-2]]

## L-PENDINGTTL-ATO — The pending request has a TTL; a sweep that starts after it expires proves nothing (2026-11-29)

The pending request that an OTP verifier checks against is created by a **separate** `send`
endpoint and **expires**. Measure, in this order: (1) `send` — note the time; (2) `verify`
with a wrong code — confirm the attempt-specific answer; (3) poll `verify` once a minute until
the answer reverts — **that is the TTL**.

**And say which code generation each sweep chunk targeted.** Re-sending an OTP invalidates the
previous one, so a chunked sweep that re-sent mid-run produced a "coverage" number that was
not a coverage number — chunk 1 hit generation A, chunk 3 hit generation B, and no chunk ever
covered the whole space against one generation. **A full sweep must run against a single
generation with no re-send in the middle.**

Related: [[L-SHORT-CIRCUIT-ATO]] · [[L-OTP-BRUTE]]

## L-SRP-2 — The OTP verifier may be a different endpoint than the UI uses, and may need fewer fields (2026-11-29)

**In an SSO/SRP stack, read the SDK's route table and find EVERY endpoint that takes an `otp`
or `code` field — the verifier the app calls is not always the only one.** Here the shipped
client exposed, alongside the obvious `send_otp`/`verify_otp`/`resetpwd` trio, a `challenge`
call that carried the OTP inside the SRP handshake itself (`{username, tenant, otp, region}`),
and a `resetpwd` that took the OTP again.

Two of them verified a 6-digit code with **no session, no login challenge and no identity
code** — only `{tenant, username, otp, lang}` plus one anonymous cookie that every visitor
gets by loading a public page. **That is a materially smaller attack surface than the flow the
UI exposes**, and it is invisible unless you read the SDK.

**Also read the SDK's own field-construction rules.** It only sent the `destination` field for
one method and omitted it for another, and it omitted `region` when the value was empty — which
is why an empty-string body produced `400 invalid request parameters` while the same body with
the real values worked. **Recover the exact shapes from the client before you conclude an
endpoint is closed.**

Related: [[L-SRP]] · [[L-SHORT-CIRCUIT-ATO]] · [[L-DESTFIELD-2]]

## L-DESTFIELD-2 — Prove delivery, or write it as an outstanding step (2026-11-29)

An SSO `send_otp` accepted an unvalidated `destination` — a real second address,
`not-an-email`, whitespace, `x@y.evil.invalid` — and answered `200 {"success":true}` for every
one. **That is an echo, not a delivery receipt, and no disposable inbox ever received a
mail** (eleven providers tried). Two explanations fit equally well: the mail service refuses
disposable domains, or the field is ignored and the code went to the account's real address.

**So the measurement that matters is delivery, and it needs a mailbox you can read.** Use two
addresses you control and see which one the code lands in — that also answers "is the field
ignored?". If no mailbox is available, the finding is "the field is unvalidated" and the
takeover stays explicitly conditional.

Related: [[L-OTP-DEST-2]] · [[L-SRP-2]]

## L-RESET-ATO — A password-reset chain needs a password-bearing account, and its verifier is the surface (2026-11-29)

A password-less account answers `400 {"error_code":"no_password"}` to the entire reset family
(`password/reset/send`, `password/reset/verify`, `password/reset`). **Every test of that
chain against such an account is vacuous** — including the report built on it. Read the
account's own security state first (`is_password_enabled`, `need_create_password`,
`is_email_otp_enabled`, `is_totp_enabled`, `is_two_factor_enabled`) and get the account into
the right family before designing the chain.

**Then hunt the CODE CHECK, not the send.** The shape that matters is a verifier taking only
`{email, verification_code}` — no session, no challenge, no identity code — because that is a
pre-auth 6-digit brute force with a password write behind it. The send endpoint being
rate-limited does not protect it.

Related: [[L-SRP-2]] · [[L-OTP-BRUTE]] · [[L-SHORT-CIRCUIT-ATO]]

<!-- 2026-12 P1-PHASE PART-2 LESSONS -->

## Merged from idor_claude

The parts of the old page idor_claude that were not already here.

# IDOR-CLAUDE — Authorization Bypass Hunter

> Specialist skill spun out from APEX-HUNTER. **Hunts only resource-level
> authorization bugs (IDOR, BOLA, BFLA, cross-tenant)**. Every finding chains
> to PII-at-scale, ATO, or financial impact before it gets reported.

See `kill-list.md`. Headline rules:
- Self-IDOR (reading your own data) is not IDOR.
- "Possible IDOR — needs confirmation" is not a finding. Confirm or kill.
- Reading a public-by-design resource (e.g., published event listing) is not IDOR.
- ID disclosure in a URL with no read/write follow-on is not a P-class finding.
- Org-admin reading their own org's data — not IDOR.

## Rule 2 — Valid IDOR/BOLA classes (what we hunt)

- **Cross-tenant read** — Tenant A reads Tenant B's records (orders, invoices, customers, attendees, support tickets, KYC docs).
- **Cross-tenant write** — Tenant A modifies Tenant B's resource (the Phase 7 escalation of any cross-tenant read).
- **Horizontal IDOR** — User A reads User B's data within the same tenant when no shared scope exists.
- **Vertical IDOR / BFLA** — Low-privilege role calls admin-only function/mutation.
- **Sub-route auth skip** — Top-level `/orders/{id}` is properly 403/404, but `/orders/{id}/edit`, `/orders/{id}/refund`, `/orders/{id}/notes` is unscoped. *(See `playbooks/filament-livewire.md` — that is exactly the Eventcube pattern.)*
- **Per-verb authz gap (CRUD split)** — the ownership check exists on *some* operations of a resource but not all. `GET` (read) and `POST/PUT` (update) correctly 403/404 on a foreign id, but `DELETE` (or `archive`/`clone`/`export`/`duplicate`) skips it. **Test every verb/action on the same object independently** — never assume that because read is scoped, write and delete are too. Delete is the classic unguarded sibling because it's added late and reuses no render path. *(Real: a `template/delete` endpoint destroyed any tenant's records while `template/get`/`set` were correctly scoped; the IDs were time-ordered UUIDv1 → predictable and enumerable.)*
- **Rank/trust-tier gate on write, none on read (same object)** — a moderation/review panel (support tickets, abuse/content queues, user-submitted issue trackers, map-editor update requests) visibly gates *actions* behind a trust tier — the UI literally says "reach level/rank X to manage this" and disables the approve/moderate buttons — but the *read/detail* view of the identical object has no tier check at all. A zero-history, zero-rank account can therefore see everything a moderator can. Test: open the detail view with a brand-new, minimum-permission account before doing anything else; if it renders full content while the same screen tells you that you lack rank to act on it, the read path is unguarded. *(Real: a rank:0 account with zero edit history read every field — including the reporting user's route history and device/payment settings — of a community-report object, while the identical panel disabled its moderation buttons for lacking "Level 2".)*
- **List/summary vs. detail-endpoint asymmetric leakage** — the bulk list endpoint for a resource returns a minimized projection (one ID, one coordinate, a title), while the single-item "get one"/detail endpoint for the exact same object returns the full record: nested location history, device/account settings, linked third-party or financial/government-service enrollment flags. Testers who only probe the list endpoint under-call the severity. **Always fetch the detail endpoint for at least one item from every list**, and diff its response against what the UI actually renders — the gap is usually where the bounty is.
- **JWT claim IDOR** — `sub`/`uid` claim is mutable and used as the model key, or a foreign claim is trusted by service-to-service hops.
- **GraphQL nested IDOR** — top resolver auth checks, nested resolver does not.
- **GraphQL field-level auth gap** — `viewer { permissions }` works but `viewer { __underlying.someAdminField }` doesn't check.
- **Predictable-ID enumeration** — sequential or short-token IDs make every prior class enumerable to the whole user base.
- **Signed-URL/share-link forgery** — predictable HMAC / weak token / no expiry on a download URL.

If you cannot show all three, do not call it IDOR.

## The 7-phase IDOR loop

### Phase 1 — Intel (5 minutes max)

Just enough to know what authorization model you are attacking.

- Multi-tenant SaaS? Single-tenant app with users? Marketplace?
- Tenant boundary: subdomain (`acme.app.com`), JWT claim, header, path segment?
- ID scheme by resource type: numeric sequential? UUID v4? base62 / nanoid? signed token?
- Auth mode: session cookie (Laravel/Rails/Django/Express)? JWT bearer? OAuth bearer?
- Authz framework: Filament/Livewire? Hasura row-level? custom middleware? Django guardian?

Output: one paragraph naming the tenant model, the ID schemes (per resource), and the auth/authz stack.

### Phase 2 — Surface map (ID-bearing endpoints only)

You are looking for **endpoints that take a resource ID** — in the path,
query, body, or a JWT/cookie claim. Sources, in priority order:

1. The HTML/JS of the logged-in app — grep `href=`, `wire:snapshot`, `data-id`, `fetch(`, `axios`, `<a href="/resource/`.
2. Burp/proxy history if you have one — every request that includes a digit-sequence or UUID.
3. Sitemap, OpenAPI/Swagger, GraphQL introspection.
4. JS bundles + sourcemaps — `jsluice urls js/*.js`.
5. wayback / gau historical URLs.
6. *Filament/Livewire specific:* every `wire:snapshot` exposes a `memo.path` and `data.<model>.key` — that key IS the model ID and it tells you the model class. Decode `wire:snapshot` attributes. See `references/livewire-snapshots.md`.
7. *Status/state siblings:* for every endpoint whose path contains a lifecycle word (`challenged`/`unchallenged`, `pending`/`accepted`, `active`/`archived`, `draft`/`published`, `invited`/`member`, `open`/`closed`), enumerate the sibling words. Authz is frequently implemented per-variant and one sibling forgets the ownership check. Real P1: `GET /v2/invitations/unchallenged?org_id=*` → 200 leaking pending invitation tokens + cross-org PII, while `/challenged` → 422. A status-code diff between siblings on the same param is the tell.
8. *Review/moderation panels:* any queue a low-trust account can open — support tickets, abuse reports, content-moderation queues, community/user-submitted report trackers. Open the item **detail** view with a brand-new, minimum-rank account even if the UI disables that same account's moderate/approve/solve buttons for lack of rank — the write-side gate rarely extends to the read side, and the detail endpoint (not the list) is where the full object (location/route history, device/account settings, linked payment/service-enrollment flags) actually leaks.

Output: a table — endpoint, HTTP method, ID parameter name + location, model class, owning scope (user / tenant / public).

### Phase 3 — ID scheme analysis (1 minute, often saves the whole engagement)

For each ID found, classify:
- **Sequential numeric (1, 2, 3, …)** — enumerable. Even if route authz is correct, every successful read sweeps the whole platform. *Eventcube example: order IDs 2.4M+ sequential, customers globally enumerable.*
- **UUID v4** — not enumerable by guessing; only useful with cross-tenant access.
- **UUID v1 / ULID / Snowflake** — partially predictable (time-ordered, MAC-derived) — write to `references/id-schemes.md` for nuances.
- **Base62 short token (≤8 chars)** — brute-forceable if no rate limit.
- **HMAC-signed token** — only forge-able if the secret leaks; check JS bundles + sourcemaps.

Phase 5 hypothesis ranking is driven by ID scheme × authorization scope. Sequential + per-tenant scope = highest priority.

### Phase 4 — Tenant / actor model

You need at least two of these to test IDOR meaningfully:
- Two accounts in **different tenants** (cross-tenant).
- Two accounts in the **same tenant** with different roles (vertical / BFLA).
- Two accounts in the **same tenant, same role** (horizontal).
- One account + an unauthenticated session (auth-skip).

Document IDs for each account's resources up front — they are your A/B test
material. From the Eventcube hunt: A1=org-owner of store 18251, A2=org-owner
of store 16426. Both directions tested = both eliminate "first-account-is-superadmin"
false positives.

### Phase 5 — Hypothesis generation

For every ID-bearing endpoint, generate one or more hypotheses. Each
hypothesis is one row:

```
endpoint                    sub-id       observation that proves the bug
GET /orders/{id}/edit       cross-tenant 200 OK + foreign customer email in response body
POST /api/users/{uid}       cross-user   role field accepted in body, no 403
GET /api/v1/invoices/{id}   sequential   /api/v1/ has no auth (auth was added in /api/v2/)
GET /invitations/unchall…   status-sib   /unchallenged?org_id=X → 200; /challenged?org_id=X → 422 (authz only on one sibling)
GET /reports/{id}/detail    rank-gate    zero-rank account reads full detail (route history, device/payment settings) while the same panel disables moderate/approve for lacking rank
```

Rank by (scope-cross-severity × ID-enumerability). Cross-tenant + sequential
is always tested first.

**Widen the hypothesis set with the disclosed-report catalog.** Before finalizing Phase 5,
open `references/disclosed-report-patterns.md` and add its highest-yield rows as hypotheses —
they are the root causes that actually paid across 112 rewarded H1 reports and cover surfaces
raw ID-swapping misses:
- Replay every nameable GraphQL/REST op from a **no-permission / lowest-role** session
  (undocumented mutations with no authz check are the #1 payer). `Not found` ≠ safe — the check
  may be existence-only; retry with a valid foreign id.
- For any resource that 403s in the UI or on GET, retry the **API, DELETE, PUT, /edit, older
  /v1** siblings — the check is often on one surface only.
- Add a privilege field (`admin:true`, `role`, `is_admin`) to any update request (mass-assignment).
- Capture an **owner-only** request and replay it verbatim as a low-priv user (forced request).
- Flip approval/status params (`status=ACTIVE`, `agree-*`) to skip moderation.
- Inject an `email` field / accept invites without owning the mailbox (verify-bypass → ATO).
- Edit-and-reimport export files (inject `*_ids`, `template:true`, `file://`) — import is a trust hole.
- Feed wayback/gau-harvested UUIDs back into current endpoints.

### Phase 6 — Test methodology

For each hypothesis:

1. **Baseline (own)** — Request with Account 1's own resource ID. Capture status + body size. This is what "looks right" looks like.
2. **Cross probe** — Same request shape with Account 2's resource ID, still authenticated as Account 1. Capture status + body size.
3. **Reverse direction** — Account 2 reading Account 1's resource ID. Rules out single-direction false positives ("Account 1 happens to be a superadmin").
4. **Negative control** — A sibling sub-route that *should* be unauthorized (e.g., `/orders/{cross-id}` top-level). Capture its 403/404.
5. **Body diff** — compare own-baseline body to cross body. The cross body must contain identifiers from the foreign tenant (foreign email, foreign name, foreign order ref) before you call it IDOR.

**Status-code anomaly heuristic.** Eventcube example: error pages were 5,134 bytes (403) / 5,043 bytes (404); legitimate pages were 60–350 KB. A cross-tenant request returning **200 OK with the same byte size as a legitimate page** is the first signal — but body diff is the proof.

See `templates/probe_idor.py` for the canonical Playwright probe (handles AWS WAF JS challenge, real Chrome stealth, slow pacing, response interception so Intercom / SPA shells don't corrupt the captured body).

### Phase 7 — Escalation gate (mandatory)

Do not write a report until every question in `escalation-gate.md` is answered.

Headline: a cross-tenant **read** of one record is not a P1 by itself. Prove
the chain: *one read* → *enumerate the ID range* → *quantify the PII at scale*
→ *probe the matching write endpoint for cross-tenant modification* → ceiling.

For the IDOR hunter, the canonical chains are:

If your finding does not chain to one of those, escalate further before
reporting.

- `playbooks/filament-livewire.md` — Laravel Filament/Livewire Resource scoping bugs. Exactly the Eventcube pattern; sub-route page render bypasses the top-level guard.
- `playbooks/rest-api.md` — REST `GET/POST/PUT/PATCH/DELETE` ID-in-URL bypass; API version downgrades; ID in body vs path mismatch.
- `playbooks/graphql.md` — Nested resolver auth gaps, field-level authz, input-type mass assignment, alias batching to break per-record auth.
- `playbooks/multi-tenant-saas.md` — Tenant boundary models (subdomain / JWT claim / header / path); auth-middleware ordering bugs; share-link/invite leakage.
- `playbooks/jwt-claim-idor.md` — `sub`/`uid` claim swapping; alg confusion; service-to-service trust hops.

- `references/livewire-snapshots.md` — How to decode `wire:snapshot` attributes; what `Model#key` references reveal about the resolver path.
- `references/waf-bypass.md` — AWS WAF JS-challenge handling (real-Chrome channel + stealth init script), Cloudflare turnstile considerations, captcha-lockdown recovery.
- `references/id-schemes.md` — Sequential, UUID v1/v4, ULID, base62, HMAC-signed token; predictability and enumeration cost per scheme.
- `references/bearer-key-credential.md` — the licence/activation key as the only credential for a money-affecting API route (desktop-app licence managers): format validation, key-as-oracle, key-in-query-string, rate limiting, and how to write it up when no key can be legally obtained.
- `references/disclosed-report-patterns.md` — **10 highest-yield root-cause patterns distilled from 112 rewarded H1 reports** (undocumented GraphQL ops, destructive-ID IDOR, per-verb/API-vs-UI gaps, role mass-assignment, forced owner-request, approval/status replay, email-injection invite bypass, import/export trust holes, cross-tenant scope gaps) + auth-flow ATO patterns, each with real report IDs. Load in Phase 5 for extra hypotheses.

- [ ] Did I capture the **own baseline** before the cross probe?
- [ ] Did I test **every verb/action** on the object separately (read *and* update *and* delete/export/clone)? Delete is the classic unguarded sibling.
- [ ] Did I run **both directions** (A→B and B→A)?
- [ ] Did I diff the body and find **foreign-tenant identifiers** in the cross response?
- [ ] Did I confirm a **negative control** sibling route returns 403/404 so I know my session is correct?
- [ ] Did I rule out **role-elevation explanations** (Account 1 isn't secretly a superadmin)?
- [ ] Did I quantify enumeration (count of records, ID range observed)?
- [ ] Did I run Phase 7 — chained to ATO/PII-dump/financial impact?
- [ ] Did I drop "potential/possible" language? Only PROVEN claims survive.
- [ ] If WAF/captcha blocks me, did I switch to Playwright with `channel="chrome"` + stealth init?

When the user names a target:
1. Phase 1 (one paragraph).
2. Ask for or load the two test accounts. If only one is given, ask for the second before testing cross-tenant.
3. Run Phases 2–6 inline. Show one cross-probe per minute, not a burst — WAFs escalate JS-challenge → CAPTCHA after ~10 fast requests.
4. Stop testing the moment you have a confirmed cross-tenant primitive. Switch to Phase 7 escalation. Don't dilute the report by mining for a second bug class.

Critical: if AWS WAF / Cloudflare hard-locks the IP (captcha-page on every
request), **stop** — ask the operator to re-export the WAF token from a real
browser. Don't burn the remainder of the engagement fighting the WAF.

## Cross-Skill Knowledge References (global — load when relevant)

- `(reference 13-auth-failures-and-flows.md of js-recon-agent, not shipped with EVA)` — Auth failures: JWT attacks, OAuth/OIDC/SAML, MFA bypass, password reset, session
- `(reference 17-authenticated-testing-checklist.md of js-recon-agent, not shipped with EVA)` — **Commonly missed authenticated checks: nested IDOR, async job result IDOR, soft-deleted resources, bulk IDOR, mass assignment on every PATCH/PUT, second-order injection, account pre-hijacking, WebSocket message auth, API key scope escalation, subscription bypass, session invalidation, cookie-strip bypass, multi-tenant trust boundary, invitation flow abuse. Systematic per-object-type IDOR checklist + high-signal parameter list.**