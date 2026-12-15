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

### L-STEER - Sweep identity steering across every entry point of the identity provider

A missing authorization on one authentication journey does not mean the rest of the identity
provider is loose - and the inverse is also true. A client-supplied identity header that one
journey honours is worth testing everywhere the same identity can be supplied:

- the **token endpoint / authorization endpoint**: `login_hint`, `username`, `id_token_hint`,
  `prompt`, `acr_values`, a wider `scope`, a different `response_type`, dropping PKCE, and
  dropping the anti-CSRF parameter;
- the **authentication endpoint's index selectors**: `authIndexType` = `service`, `user`,
  `resource`, `policy`, `scripted`, and the bare endpoint with no index at all;
- the **session-establishment endpoint**: does the enrolment/registration leg honour the same
  identity header as the challenge leg?
- the **resource API**: does the API gateway honour the header the way the identity server
  does, or only the identity server?

Two checks make the result meaningful: decode the issued token and confirm the **subject and
the customer/resource id claim** (a "successful" login can still issue an anonymous or
unbound principal), and confirm the target used in the test is one you created.

A negative sweep is worth writing down: "no identity-steering vector exists on the identity
provider" is a real result that stops the next session from repeating it.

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

### L-INERT - "the second identity field is inert" needs both halves proven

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

### L-SQLILADDER - close a SQLi hypothesis with a ladder, not a payload

Before closing (or claiming) SQL injection through a filter parameter, run a **ladder**
of payload families against it and record each family:

1. the bare value, the value with one quote, and the value with a quote plus comment;
2. a quote-only breakout attempt, and a double-quote breakout (second-order / nested
   document injection);
3. boolean and time-based shapes;
4. comment-splitting, conditional comments, pipe-concat, case mangling, extra
   parentheses, backslash escapes;
5. control-character separators (NUL, tab, newline, vertical tab);
6. non-ASCII look-alikes (fullwidth quote, unicode escape, double encoding).

A filter that answers **literally** (the same count for `x'`, `0` for `x'y`) is
sanitising the value, not evaluating it - that is a clean negative. Also test the
**one-character** value: many backends short-circuit a single-character filter and
return the whole collection, which is a curiosity, and occasionally a filter that
unlocks a collection that is otherwise restricted - check every collection against
both the unfiltered and the filtered shape before concluding.

Log which payloads the WAF blocks and which it lets through: a WAF that 403s multi-token
SQL patterns but passes a single keyword tells you what the filter parser sees, and it
is worth one line in the report.


---

# TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (part 2)
General hunting lessons from a full API-surface session. Nothing here is
target-specific; apply them to the next target.

### L1 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

The most common false positive in business-logic hunting: an unauthenticated request that
answers `412 Precondition Failed` with a semantic error code such as
`MISSING_<FIELD>`, `MISSING_<RESOURCE>_OUID` or `MISSING_<PLAN>_PRODUCT`.

That only proves the **validation** layer ran. It says nothing about the **authorization**
layer, because the request never reached it.

**Always re-test with the missing field populated.** If the response flips from 412 to 403,
authorization is enforced and the endpoint is protected - the lead is dead. If it flips to
2xx or to a *new* error code that implies a lookup, you have a real finding.

Treat 412-with-errorCode as a **lead to re-test**, never as a finding. Also re-test with a
valid low-privilege token: if anon and customer get identical statuses, there is no
privilege gap at all.

### L2 - Validate the authorization ORDER, not just the status code

The sequence of status codes as you enrich a request is itself a diagnostic. Run the route
with an empty body, then with the required field, then with a valid low-privilege token, and
compare:

| Anon + empty | Anon + field | Low-priv token + field | Reading |
|---|---|---|---|
| 400 | 400 | 400 | body validation only, nothing else reached |
| 412 | **403** | 403 | validation first, **authorization enforced** - protected |
| 412 | 412 | 412 | validation still failing - refine the body |
| 412 | **2xx / new lookup error** | ... | **business layer executed without a credential** - real lead |

The same table decides the severity of a *write* endpoint: a financial, provisioning or
administrative operation that returns 400/412 rather than 401/403 for an anonymous caller is
a candidate missing-authorization finding, but only the enriched test proves it.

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
