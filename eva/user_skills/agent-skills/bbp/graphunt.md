---
name: graphunt
description: Elite GraphQL security hunting for bug bounty, pentest, and CTF. ALWAYS activate for GraphQL, /graphql, /api/graphql, /v1/graphql, gql, Apollo, Hasura, Relay...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

<!-- MANDATORY-JS-RECON-DOCTRINE v1 — injected across EVERY skill. Do not delete or gate behind a condition. -->

# 🚨 MANDATORY JS RECON GATE — NO SKIP, NO EXCEPTIONS

**This block is law in every skill.** Whatever else this skill does, if a web/HTTP target is
anywhere in scope you MUST complete the JS recon pipeline below BEFORE you conclude recon,
rank surface, declare "nothing found," or move to the next phase. Skipping any step is a
**process failure, not an optimization.** There is no file-count exception, no time-pressure
exception, no "it's a small app / SPA / static site" exception.

> Client-side JS is the attack-surface map of the entire application. Every bundle, chunk,
> worker, and source map leaks endpoints, secrets, roles, feature flags, and business logic
> the server never meant you to see. Hunters who skip JS lose the P1s. **For GraphQL
> specifically, the JS bundle is where the operations live** — persisted-query hashes, the
> `gql\`...\`` template literals, operation names, input types, and the exact endpoint path
> are all embedded client-side. Read the JS and you often reconstruct the schema even when
> introspection is disabled.

---

## RULE 1 — The three crawlers are MANDATORY on EVERY live host

Run **all three** — never just one, never "pick your favourite." Enumerate subdomains first,
then run this per host (each subdomain can ship its own bundle, secrets, and logic):

```bash
subfinder -d "$T" -all -silent | httpx -silent -mc 200 -o live_hosts.txt   # per-host, not per-apex

# PASSIVE (zero-touch history — catches dead/forgotten/rotated-but-still-live JS)
echo "$HOST" | waybackurls | grep -iE '\.js(\?|$)' | anew js.txt
echo "$HOST" | gau --subs   | grep -iE '\.js(\?|$)' | anew js.txt   # gauplus --subs = same

# ACTIVE (live DOM, dynamic <script>, chunk loads)
katana   -u "https://$HOST" -jc -jsl -d 5 -silent | grep -iE '\.js(\?|$)' | anew js.txt
hakrawler -u "https://$HOST" -d 3 -subs 2>/dev/null | grep -iE '\.js'     | anew js.txt
gospider  -s "https://$HOST" -d 3 --js 2>/dev/null  | grep -oE 'https?://\S+\.js' | anew js.txt
```

**MANUAL CRAWL is equally mandatory — tools miss auth-gated and lazy-loaded routes:**
- Open the app in a real browser with Burp/mitmproxy inline. **Log in.**
- Click through **every** route, tab, modal, multi-step wizard, settings/admin area.
- Watch the Network panel: every `.js`, every XHR/fetch, every GraphQL POST to `/graphql`
  goes into `js.txt` / the operation list. SPAs load chunks lazily — a route you never
  visited = a bundle you never saw = **operations you never captured**.
- Toggle every feature you can and note the JS + GraphQL operations that load behind each one.
- Burp extensions **JS Miner** + **Param Miner** + **InQL** run passively while you browse — enable all three.

---

## RULE 2 — Recover, beautify, and READ every file (never grep-only)

```bash
sort -u js.txt -o js.txt && mkdir -p js_files beautified recovered
xargs -a js.txt -P20 -I@ sh -c 'curl -sL -A "Mozilla/5.0" "@" -o "js_files/$(echo @ | md5sum | cut -c1-16).js"'
for f in js_files/*.js; do js-beautify "$f" > "beautified/$(basename "$f")"; done

# SOURCE MAPS = full original source (readable, real var names, internal paths). A 200 is game over.
while read u; do curl -so /dev/null -w "%{http_code} $u.map\n" "$u.map"; done < js.txt | grep '^200'
sourcemapper -url "https://$HOST/static/main.js.map" -output ./recovered/   # or unwebpack / webcrack

# GRAPHQL-SPECIFIC: mine every operation the client already knows how to call
grep -rhoE '(query|mutation|subscription)\s+[A-Za-z0-9_]+' beautified/ | sort -u   # operation names
grep -rhoE 'gql`[^`]+`' beautified/ | sort -u                                      # inline gql literals
grep -rhoE '"(sha256Hash|persistedQuery|documentId)"' beautified/                  # persisted-query hashes
grep -rhoE '/([a-z0-9_-]+/)*graphql[a-z0-9_/-]*' beautified/ | sort -u             # the real endpoint path
```

**Grep is a triage pass to prioritize — NEVER the analysis itself.** Grep finds `gql\`` and
`fetch(`. It does not tell you a mutation input silently accepts an `isAdmin` field (mass
assignment), or that a `role` flag is set client-side and never re-checked. **Every beautified
file gets read end to end.** No exception for hundreds of files across dozens of hosts.

---

## RULE 3 — Hunt these in every file (the money list)

Static-scan to triage, then READ to confirm. Scanners: `trufflehog filesystem js_files/`,
`jsluice urls|secrets js_files/*.js`, `mantra -f js.txt`, `LinkFinder`, `nuclei -t http/exposures/ -l js.txt`.

- **Secrets / tokens** — AWS `AKIA…`, GCP `AIza…`, Stripe `sk_live_`, GitHub `ghp_`, JWTs `eyJ…`,
  **Hasura `x-hasura-admin-secret`**, Apollo Studio keys, Firebase config, Algolia admin keys.
- **GraphQL operations & endpoints** — every `query`/`mutation` name in JS is an UNTESTED operation.
  Grep for `/graphql`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`, persisted-query hashes.
- **Client-side auth & roles** — `isAdmin`, `role === 'admin'`, `hasPermission`, `viewer.canX` — any
  UI/route gated ONLY client-side is a BFLA lead → call the mutation directly with a low-priv token.
- **Mutation input shapes** — read the input types the client sends; hidden fields (`role`, `ownerId`,
  `isVerified`, `price`) not shown in the UI are mass-assignment leads.
- **Hardcoded IDs / IDOR seeds** — UUIDs, base64 Relay global IDs (`VXNlcjox` = `User:1`), numeric
  `userId/orgId` belonging to other tenants → cross-tenant test material.
- **Cloud & 3rd-party refs, DOM XSS sinks, prototype pollution, dependency CVEs** — as always.
- **Historical / version diffing** — pull OLD JS from Wayback and diff vs live; removed operations are
  frequently STILL LIVE server-side.

---

## RULE 4 — Confirm dynamically, THEN it's a finding (kill false positives)

Nothing gets reported on a regex hit alone. Prove it live: hit the operation cross-tenant and diff;
mint a token from leaked creds; drive the batching/alias attack and screenshot the multiplied effect.
**Only then write the report. No "could potentially" — prove it or drop it.**

---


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

**For this skill specifically:** GraphQL op-discovery must include fields the *client never selects* — an
unselected field on a public collection is a common leak; and a GraphQL `400 UNKNOWN_ERROR` means the request
reached the backend (useful) while `MISSING_AUTH_HEADERS` means it did not.

## General lessons (2026-11-04 - CIAM stateless-identity session)

General, target-agnostic rules distilled from a deep mobile-CIAM hunt. They apply to any programme; the identifiers in the lessons are placeholders.

### L-GW - Read the `source` on a gateway 403; it names the layer that produced the verdict

A body like `{"errors":[{"code":"403","detail":"Access Denied","source":"apigw"}]}` came from the
**API gateway**, as a deterministic input filter on the request shape - not from the origin's
authorization logic, and not from a rate limiter. The gateway naming its own layer tells you which
conclusion is safe to draw. Always re-run the identical request with the offending header removed:
if it then succeeds, the filter protects nothing, and you have *proven* that rather than assumed it.

Corollary: an origin-level `401`/`403` with no `source` field is the one that carries an auth
verdict. The two must never be read the same way.

### L-EVID - Keep the evidence in the project, not in a temp transcript

Raw output written to a task's temporary output file can vanish mid-session, leaving you citing a
file that no longer exists. Redirect every long-running probe's output straight into a project
log (`> name.log`), and keep a checker that asserts **every path cited in the report exists**
before you send it. A report citing a missing file gets closed as unreproducible, and the
reproduction steps go with it.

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


> Page cut at 24000 characters. The full text is in the sandbox at `/workspace/eva-skills/graphunt.md` (79021 characters).
