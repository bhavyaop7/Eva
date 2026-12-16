---
name: graphunt
description: Elite GraphQL security hunting for bug bounty, pentest.
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> JS recon: the JS recon steps that were copied into this page are on the page `bbp/js_recon` (load it when the target serves JavaScript).
> Field lessons: 14 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Tools: this page names burp, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/graphunt.md`.

# GRAPHUNT — GraphQL Bug Bounty Kill Chain

## Overview

GraphQL collapses an entire API behind **one endpoint and one HTTP method**. That design choice
moves the whole authorization burden into resolvers, and resolvers are where it breaks. The
single highest-value truth of GraphQL hunting:

> **The gateway authenticates. The resolvers authorize — or forget to.** Almost every P1/P2 in a
> GraphQL API is a resolver that returns data or performs a mutation without re-checking that
> *this* viewer may touch *this* object. Introspection, batching, and aliasing are the tools that
> let you enumerate and multiply that mistake.

Core principle (impact-first, per operator profile): the only question that matters is *"Can an
attacker do this RIGHT NOW against a real user who took no unusual action, and does it cause real
harm — money, PII, ATO, RCE?"* If no → stop. This skill drives you to that answer fast.

## The 7-phase kill chain (do these in order, never skip)

```
1. DISCOVER    → find the endpoint(s) — even hidden/renamed ones
2. FINGERPRINT → which engine? (Apollo/Hasura/graphql-ruby/Yoga/…) → engine-specific bugs + WAF
3. MAP SCHEMA  → introspection ON → dump it. OFF → recover it (suggestions, JS, persisted ops)
4. RANK        → from the schema, list every operation touching money/PII/roles/other tenants
5. HUNT        → work EVERY class the schema points to (authz → injection → DoS → logic → CSRF)
6. CONFIRM     → reproduce live, cross-tenant, with a 60-second curl a triager can run
7. REPORT      → impact-first, honest CVSS, copyable PoC
```

Each phase has a dedicated reference file below. **Read the one you are in before acting** — they
contain the real disclosed examples, the exact payloads, and the false-positive killers.

## Reference files (load the phase you're in)

| File | Phase | What's inside |
|------|-------|---------------|
| `references/01-discovery-fingerprint.md` | 1–2 | Endpoint discovery, hidden-endpoint hunting, `graphw00f` engine fingerprinting, WAF detection, GET-vs-POST |
| `references/02-introspection-schema.md` | 3 | Full introspection query, schema visualization, **recovering schema when introspection is OFF** (field-suggestion / clairvoyance, JS mining, persisted-query abuse) |
| `references/03-authz-bola-bfla-idor.md` | 4–5 | **THE money class.** `node(id:)` global-ID IDOR, alias-based object enumeration, nested-resolver authz gaps, BFLA on mutations. Real disclosed examples + payouts |
| `references/04-injection.md` | 5 | SQLi / NoSQLi / SSRF / OS-command / XSS through GraphQL arguments; Hasura & directive injection. Real examples |
| `references/05-dos-batching-complexity.md` | 5 | Query batching, aliasing, deep recursion, field duplication, directive overload, circular fragments — with severity honesty |
| `references/06-auth-bypass-ratelimit.md` | 5 | **Batching & alias brute force** to defeat rate limits on OTP/2FA/password/coupon. The classic high-payout GraphQL bug. Real examples |
| `references/07-csrf-logic-massassign.md` | 5 | GraphQL CSRF (GET-based, form-content-type), mass assignment via mutation inputs, business-logic abuse, info disclosure / verbose errors |
| `references/08-tooling-poc-report.md` | 6–7 | Tool cheatsheet (InQL, graphql-cop, clairvoyance, batchql, gqlspection, nuclei), curl/Burp PoC templates, report skeleton, CVSS, payout reality |
| `payloads/` | — | Ready-to-paste introspection queries, batching brute-force JSON, DoS queries, WAF-bypass encodings |

## Quick reference — the 12 checks that catch 90% of GraphQL bugs

| # | Check | One-liner to run | Bug class |
|---|-------|------------------|-----------|
| 1 | Introspection enabled? | `POST {"query":"{__schema{types{name}}}"}` → non-empty = win | Info disclosure → maps everything |
| 2 | Suggestions enabled (introspection off)? | Send `{ qeury }` typo → "Did you mean 'query'?" | Schema recovery (clairvoyance) |
| 3 | `node(id:)` / global-object IDOR | Decode a base64 global ID, increment, re-request cross-account | BOLA / IDOR (P1) |
| 4 | Alias-based object enumeration | 100 aliased `user(id:N)` in one query | BOLA + rate-limit bypass |
| 5 | Batching brute force | JSON array of N `login`/`verifyOtp` mutations | Auth bypass / 2FA bypass (P1) |
| 6 | Mutation authz (BFLA) | Call admin/owner-only mutation with low-priv token | Privilege escalation (P1) |
| 7 | Mass assignment | Add `role:"admin"`/`isVerified:true` to a mutation input | Privesc / logic |
| 8 | GET-based mutation → CSRF | `GET /graphql?query=mutation{...}` executes? | CSRF (state change) |
| 9 | Injection via args | `id:"1' OR '1'='1"`, SSRF via URL args | SQLi/SSRF/RCE |
| 10 | Verbose errors / debug | Trigger a resolver error → stack trace, SQL, paths | Info disclosure |
| 11 | DoS: depth/aliases/batch | Deep nested / duplicated fields (only if program allows) | DoS (respect rules) |
| 12 | Deprecated/hidden fields | Read `@deprecated` + JS-only operations | Reaches unguarded resolvers |

## When NOT to waste time (kill upfront)

- **"Introspection is enabled" alone is NOT a valid finding** on most programs — it's an
  info-leak accepted as low/informational. Only report it as the *enabler* of a concrete bug you
  actually exploited, or where the program explicitly rewards it. Don't inflate a P4 into a P1.
- **CSRF on a query** (read-only) = no impact. Only state-changing mutations count.
- **Self-DoS** you can only trigger against yourself with no amplification = not a finding.
- **Field suggestions on** with introspection off, but no sensitive operation reachable = low.
- A **stack trace** with no secret/no exploit path = informational, not P2.

Downgrade honestly. A wrong severity call wastes a submission (operator rule).

## Guardrails (non-negotiable, from operating profile)

- In-scope only; passive-first; **exfil cap = proof only, hard 50 records** — prefer counts
  (`totalCount`, `aggregate{count}`) over pulling data. One redacted record + a count = complete PoC.
- **No DoS / high-RPS** where the program forbids it. Many programs forbid automated GraphQL DoS
  outright — read the rules before firing depth/batch bombs.
- **No write/delete mutations without confirming first** unless clearly reversible and in scope —
  read-only by default. Leaked admin secrets get identity-only confirmation, never used further.
- Account creation for multi-tenant testing is fine (temp-mail); **never bypass captcha** — use the
  human-in-the-loop split.

## Common mistakes (that cost hunters the bug)

- Testing only the operations the UI sends. **The schema/JS holds operations the UI never calls** —
  those are the unguarded ones. Mine them (Phase 3) before hunting.
- Assuming the gateway's auth = authorization. It almost never is. Test **every** object type's
  resolver cross-tenant.
- Reporting introspection/verbose-errors as high severity. Chain them into a real exploit or downgrade.
- Forgetting **nested resolvers**: `me { organization { members { email } } }` — the top object may be
  authorized while a nested field silently leaks another tenant's data. Test depth.
- Not checking **both** transports: many engines accept the same operation via GET (query params) and
  POST; GET-reachable mutations are CSRF-able.


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---
