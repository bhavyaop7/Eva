---
name: idor_ato_hunter
description: Elite IDOR/BOLA/BFLA and Account-Takeover hunting skill for authorized bug bounty, pentests.
---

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

> Page cut at 24000 characters. The full text is in the sandbox at `/workspace/eva-skills/idor_ato_hunter.md` (65762 characters).
