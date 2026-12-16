> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# Field lessons

Lessons from earlier hunts that were copied between the operator's pages, each kept once, in the order first seen. Names like L-ONESHOT are the lesson ids used in the pages. Treat each as a lead to check on the current target, not a fact about it.

## NEW SIGNALS (2026-11) — three additions to the money list

_First seen on the page apex_hunter._

1. **A secret in the URL query string, on a page that loads ad/analytics tags.**
   The tag reads `document.location.href` and ships the whole URL (secret included) to
   HubSpot / GA / LinkedIn / GTM. `Referrer-Policy: strict-origin-when-cross-origin` does
   **NOT** prevent it — that governs the `Referer` header, not JS reading `document.location`.
   Prove it by capturing every request and classifying per host **and** per location, run
   the form-path negative control, then weaponise the leaked secret against the victim's
   own service. See `triage-validation` → SIGNAL A.

2. **Source maps on modern SPAs are the highest-value artifact available.** Vite/Rolldown
   builds ship `assets/<name>-<hash>.js.map` with full `sourcesContent` — the original
   source of every module (one target yielded 2 813 recovered files). Fetch
   `bundle.js.map`, then read `sourcesContent`. Gatsby-era maps 404 — don't waste time.

3. **Prior-report IDs hide in source comments.** Recovered sources often carry the
   vendor's own triage notes (e.g. `// ... redirect the connection — and the token it
   carries — to an attacker host. See VUL-516.`). Grep for `VUL-`, `BUG-`, `SEC-`,
   `ticket`, `previously reported`. It tells you what was already fixed — and exactly
   what the fix did **not** cover, which is where the next finding lives. See
   `triage-validation` → SIGNAL B.

<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page apex_hunter._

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

**For this skill specifically:** a high-severity auth finding is only apex-grade if the state change is demonstrated;
the `ALREADY_EXISTS` replay is what makes it apex-grade.

## General lessons (2026-11-04 - CIAM stateless-identity session)

_First seen on the page apex_hunter._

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

### L-PRECOND - A 401 on a branch is usually a missing state precondition, not an authorization verdict

Before concluding "the server rejected the mismatched id", prove the precondition: call the
endpoint that **creates** the state (the onboarding / registration call) with the same flow or
journey header the real client uses, and confirm a challenge is actually issued. Two ways to
fool yourself:

- the staging call **silently downgrades** instead of erroring - without the flow header it returns
  a *menu* (`200`) rather than a challenge, so no state exists and every later call `401`s. You
  will read that as "the server compared the ids and rejected the mismatch";
- the server performs **no comparison at all**, and the `401` was about *state*, not identity.

Rule: rebuild the client's exact call shape from the client code - every header, in order - before
drawing any conclusion from a negative result. One missing header produces a false negative that
looks exactly like a working security control.

### L-INERT - Prove a second identity carrier is inert by driving it eight ways

When a flow carries two identity carriers (e.g. `username` and `new-customer-id`, or a path id and
a body id), the second may be **never compared**. Drive it at least eight ways against a principal
that holds the required state: same value / a different real principal / a third principal / a
garbage value / absent / moved to a different carrier (query vs header) / both carriers equal /
both carriers different. If every variant succeeds and the response echo is always bound to the
**first** carrier, then there is **no comparison to bypass** - the strongest possible statement of
a missing authorization check, and a negative result you can put in a report as proof.

Testing only the "same value" case proves nothing. Only the divergent values are evidence.

### L-GW - Read the `source` on a gateway 403; it names the layer that produced the verdict

A body like `{"errors":[{"code":"403","detail":"Access Denied","source":"apigw"}]}` came from the
**API gateway**, as a deterministic input filter on the request shape - not from the origin's
authorization logic, and not from a rate limiter. The gateway naming its own layer tells you which
conclusion is safe to draw. Always re-run the identical request with the offending header removed:
if it then succeeds, the filter protects nothing, and you have *proven* that rather than assumed it.

Corollary: an origin-level `401`/`403` with no `source` field is the one that carries an auth
verdict. The two must never be read the same way.

### L-AM - Enumerate the CIAM's real surface before assuming paths exist

Assumptions that cost hours and produced nothing:

- a ForgeRock AM JSON base behind a gateway usually requires the **`/am` prefix**; the same path
  without it 404s and looks like "there is no API here";
- the authentication-service list is **small**: an unknown `authIndexValue` returns
  `400 {"code":400,"message":"No Configuration found"}` while a valid one starts a flow - that 400
  is a **working enumeration oracle**, so enumerate the values rather than guessing names;
- sessions / users / session-properties / `/json/system/*` / console / XUI endpoints typically 404
  behind the gateway;
- the OAuth surface is `authorize` + `access_token` only, and the client registry may hold exactly
  **one** client;
- a scope outside the client's registered set returns **404, not 400** - a 404 on a scope you
  invented is a scope-clamp oracle;
- `client_credentials`, `password` and `refresh_token` grants all fail on a public mobile client;
  the public PKCE code flow is the only usable one;
- a `preRegistration`-style flow can mint a token whose claims are `sub=unbounddevice`, `acr=0`,
  `auth_level=0` - an **unbound device token**. It is not a customer session and must never be
  treated as one.

### L-CARRIER - The carrier of an identity matters more than its value

The same id in a header and in a query parameter can produce completely different verdicts
(`200` vs `401`) because the server reads one and ignores the other. Read the client's interface
annotations (Retrofit `@Header` vs `@Query`) to learn what the server actually reads, and test
**every** plausible carrier - header, query, body, path - before concluding an endpoint is closed.

Corollary: when a client sends an unauthenticated, attacker-chosen identifier in a header on a
public flow, that is a **finding surface**, not a broken app - the server is trusting a
client-supplied principal. Copying the shipped client's request shape is not the same as
reproducing what the server actually reads.

### L-REPORT - Severity follows the proven impact, and the impact follows the echo

Score the finding on what you demonstrated, not on what the flow *could* lead to. Cross-customer
binding proven with an echoed principal is a real customer-data impact. A chain that stops at a
vendor attestation or an approval you cannot complete: say **"this step was not completed and is
not claimed"**, describe exactly what blocked it, and score only the proven part. An overclaimed
chain gets the whole report closed - including the parts you genuinely did prove.

### L-EVID - Keep the evidence in the project, not in a temp transcript

Raw output written to a task's temporary output file can vanish mid-session, leaving you citing a
file that no longer exists. Redirect every long-running probe's output straight into a project
log (`> name.log`), and keep a checker that asserts **every path cited in the report exists**
before you send it. A report citing a missing file gets closed as unreproducible, and the
reproduction steps go with it.

## General lessons (2026-11-05 - vendor-RP-gated CIAM escalation session)

_First seen on the page apex_hunter._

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

## TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (triPica / multi-tenant SaaS API)

_First seen on the page apex_hunter._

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

## General lessons (2026-11-05 - evening session: CIAM journey boundaries, operation-set replay, closing a SQLi ladder)

_First seen on the page apex_hunter._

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

## TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (part 2)

_First seen on the page apex_hunter._

# TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (part 2)
General hunting lessons from a full API-surface session. Nothing here is
target-specific; apply them to the next target.

### L13 - Dual-tier API shadowing - a route that 403s may exist under a second base prefix

A single logical route is often served by **several base paths** on the same product, e.g.
`/api/private/v1/...`, `/apiui/private/v1/...`, `/apiadaptor/v1/...`, `/cms/api/1/...`.
The authentication middleware is frequently wired to **only one** of them, so the same
operation is protected on one tier and completely open on another.

**Never write a route off because it returned 403.** Before you conclude "protected",
re-test the identical operation under every other base prefix the product uses.

Find the prefixes in the client's SDK rather than guessing - most SPAs/mobile apps build URLs
through accessor helpers whose definitions name the roots explicitly:
```
getRootPrivateUrl()      = getBaseUrl()  + '/private/v1'   -> /api/private/v1/**
getRootPrivateUiApiUrl() = getUiApiUrl() + '/private/v1'   -> /apiui/private/v1/**   <-- often the broken one
getRootUiApiUrl()        = getUiApiUrl() + '/v1'           -> /apiui/v1/**
getRootPublicUrl()       = getBaseUrl()  + '/v1'           -> /api/v1/**
```
Print those accessor definitions with surrounding source context and derive the mapping from
them. Then sweep **both** tiers. A single `grep` for the route string finds the copy that is
protected and hides the copy that is not.

### L14 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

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

### L15 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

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

### L16 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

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

### L17 - File the control-plane write you proved, not the downstream impact you assume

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

## General lessons (2026-11-06 - CIAM branch scope, realm enumeration, app-id boundaries)

_First seen on the page apex_hunter._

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

### L-REALM - a CIAM host usually serves more realms than the client uses

An identity service is organised into **realms**, and a mobile client
authenticates against exactly one of them (the path segment is part of the
URL). Every other realm on the same host is untested surface, and the ones
that matter are the ones the client never touches: a staff realm, a partner
realm, an operations realm, and the **default/root realm**, which on many
products carries the administrative authentication chain.

Enumerate the realm dimension with a small dictionary of names (the client's
own realm, the root/default realm, and the obvious operational ones), one
request each, and for every realm that answers **200** on the public
pre-registration index, immediately re-test the *finding you already have*
against that realm. A second realm carrying the same defect is not a
duplicate - it is a second, independently-scoped instance, and it usually
means the defect is systemic rather than a one-off.

Do the same along the **authentication-service** dimension: the service name is
also part of the URL, and sibling service names (a separate "forgot", "otp",
"reset", "enrolment" service) are equally untested.

## General lessons (2026-11-06, late block - TTL bounds and client-side allowlists)

_First seen on the page apex_hunter._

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

<!-- ably-session-2026-11-06-fileedit -->

## General lessons (2026-11-06, second block - production parity, gateway filters, cached verdicts)

_First seen on the page apex_hunter._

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

## General lessons (2026-11-06, late block - one host is often several services)

_First seen on the page apex_hunter._

### L-TIERMAP - one hostname is usually several services; each has its own live spec

A target that looks like "one API" is often a **gateway in front of several backend services**,
each with its own route prefix, its own role model, and - crucially - **its own OpenAPI document
served from the public edge**. The first API you enumerate is rarely the only one.

How to find the siblings, in order:

1. **Fetch the spec of every prefix you can see**, not just the one your app calls. Common
   discovery points: `/v3/api-docs`, `/swagger-ui/index.html`, `/api-docs`, `/openapi.json`,
   `/swagger.json`, and the same path under each prefix you have seen.
2. **Read the prefix off the spec's own `info.title`.** A spec titled `triPica api-agt REST API`
   sitting behind `/api/v1/agent/` tells you the service behind that prefix is a *different*
   service with a *different* role model - 290 routes the first service never mentions.
3. **Look for a `/<something>/v3/api-docs` under a prefix you have not probed.** The most valuable
   spec on a target is usually the one belonging to the tier your app does not use, because that is
   the tier nobody tested.
4. **Check whether the spec's own paths are relative to the prefix.** If the spec served at
   `/apiui/v1/v3/api-docs` describes paths beginning `/apiui/v1/`, then any path it does *not*
   describe under that same service (e.g. `/apiui/private/v1/**`) is **an undocumented attack
   surface** - see L-PRIVATEUNDOC.

Then treat each service as its own target: it may enforce auth where its sibling does not, expose
routes the sibling does not, and have completely different privilege semantics.

**Do not stop at the spec.** A spec enumerates what the developers chose to publish; the private
tier of the same service is frequently absent from it.

### L-PRIVATEUNDOC - a service's *private* tier is a separate surface that no spec documents

The spec served at `/apiui/v1/v3/api-docs` documents `/apiui/v1/**`. The same service also answers
on `/apiui/private/v1/**` - a tier that appears in **no** OpenAPI document and in **no** client
bundle as a literal path (the client reaches it through a base-URL helper, e.g.
`getRootPrivateUrl() = getBaseUrl() + "/private/v1"`).

That tier is where an unauthenticated write can hide, because it is a **different filter chain**
from the documented one. It will not appear in your route list, your crawler output, or your
spec-driven enumeration.

How to hunt it:

* **Derive it from the helper functions, not from literals.** In a minified bundle the literal
  `"/private/v1"` may appear exactly once, inside a base-URL helper, while every route is
  concatenated onto it. Read the helper, then enumerate what it prefixes.
* **Enumerate a sibling's routes under the private prefix.** If `/api/private/v1/agent/**` is
  protected and `/apiui/private/v1/agent/**` answers differently, that is the lead - the same
  route under two prefixes is the single highest-yield differential on a multi-service gateway.
* **Fuzz it when the spec runs out.** Build a wordlist from the other services' path segments plus
  the client bundles' own route strings, and probe every path x every method. A **405** is a strong
  signal: the route exists but that method is not allowed, which a 404-only sweep misses entirely.
* **A `400` is a route that exists.** Validation ran before authorization - the route is live and
  unauthenticated, you simply have not matched the body shape yet.

### L-PRIVATEWRITE - a password-reset endpoint that creates rows is an account factory, not a reset

Test every password-reset endpoint for **which row it binds to**. The distinction decides the
severity, and it is never obvious from the endpoint's name:

* If it **updates** the row matching a server-generated single-use token -> a genuine reset.
* If it **creates a new row** from the caller's body -> an **account factory**. Every call mints a
  new identity, and the caller controls whatever fields the DTO accepts.

Prove which one it is with a **repeat call carrying the same token**: two different row ids mean it
creates; the same row id means it updates.

Then enumerate what the DTO lets the caller set. A reset DTO on a *staff/admin* tier frequently
accepts the **authority set** and the **profile name** as writable fields. Those are the fields
that decide what the identity may do later.

**The honest bound:** a mass-assignment write that never yields a working session is a
**write primitive**, not account takeover. Say so, score it as such, and name the missing link
precisely (e.g. "an authentication path that trusts the stored authority set") - the next tester
can then close it, and a triager will not dismiss the report as over-claimed.

### L-STOREDAUTHZ - stored authority fields are the authorization source of truth

When an identity record carries its own permissions as a **field** (a string of `ROLE` codes, a
comma list, a profile name), that field is very often what the app consults at request time - the
client SDK reads it to decide which screens and write actions to enable, which means the server
reads it too.

So the interesting question for a write primitive is not "can I log in" but **"whose authority set
will be in that record when the login does happen"**. If the caller can set it, then any path that
later authenticates that record inherits the attacker's roles. Report the write primitive with the
authority set that was persisted, and state the escalation as the *next test*, not as a claim.

### L-NOAUTHZ - a 403 on every route of a tier is a control, not a gap

Before reporting "the staff API is reachable", check that the tier is actually **supposed** to be
staff-only, and prove the role check by testing the **whole tier** with a **customer** token, not
one route. A tier where 103/103 write routes answer 403 for a customer token is enforcing roles
correctly; the interesting routes are the ones that answer differently.

Two things worth measuring and reporting when you find them:

* **A tier that checks authentication but not role.** Probe every route of the tier with a
  *customer* token. If the private routes answer 200/201, that is a privilege escalation, and it is
  a completely different finding from "unauthenticated".
* **A shadow prefix that checks authentication but not role.** If `/api/private/v1/**` refuses a
  customer token but `/apiui/private/v1/**` (the same routes, a different prefix) accepts one,
  the shadow is the bypass. Sweep **every** route of the tier under **every** sibling prefix with
  the customer token, not just unauthenticated - unauth-only sweeps miss exactly this.

### L-SPECMINE - mine the spec you already downloaded, don't re-fetch

An OpenAPI document you have on disk is a **map of the whole service**, including the parts the
application never calls. Mine it offline before spending another live request:

* **the write surface** - every operation with a `requestBody`, grouped by prefix, with the body
  schema's *property names* as a ready-made probe body. Build the probe body from the schema, not
  from `{}` - a `{}` body is rejected by validation and tells you nothing about authz;
* **the read surface with path parameters** - `/customer/name/{name}`, `/login/externalId/{id}`,
  `/individual/familyName/{name}` are **name/enumeration endpoints** and are usually the first
  thing to leak across a tenant boundary;
* **the security posture per operation** - `security: NONE` operations are anonymous by design and
  deserve an immediate live probe, especially `admin`, `maintenance`, `stop`, `metrics` and
  `proxy` paths;
* **the parameterised hints** - a parameter literally named `internalKey` ("additional
  authentication key to be able to call this particular endpoint") tells you the endpoint has a
  **second auth factor** you do not have. Before hunting for that key in the bundles, confirm the
  key exists client-side at all: `internalKey` appearing **nowhere** in the JS, while `graphql`
  strings in the bundle turn out to belong to a *third-party payment SDK*, is a dead end worth
  closing early.

Print the spec to a **compact table** (prefix -> count -> operations -> body schema) rather than
reading raw JSON - a 650 KB spec has ~161 schemas and reading it whole costs more than the mapping
is worth.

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

### L-UADENYLIST - a User-Agent gate is a denylist of signatures, not browser detection

Never write "a browser User-Agent is rejected" because a `User-Agent` string check that *looks*
like browser detection is almost always a **denylist of specific signatures**. Measured on one
target over 24 distinct headers:

* **Blocked:** the exact `Chrome/<1xx>.0.0.0` + `(KHTML, like Gecko)` + `Safari/537.36` family
  (including macOS Chrome, Edge and Opera, which embed a Chrome token, and Android Chrome when the
  `Mobile` token is absent), plus an empty or whitespace-only header.
* **Allowed (200):** Firefox, desktop Safari, iOS Safari, mobile Chrome, Samsung Internet, `curl`,
  `wget`, `python-requests`, `Go-http-client`, `Java`, `Dalvik`, `okhttp` - and near-misses like
  `Chrome/<v>.<v>` (two-part version), `Chromium/`, `Chrome/9.0.0.0`, `Edg/` without `Chrome/`.

**Why this is worth the measurement:** the two possible claims have opposite failure modes. Write
"browsers are blocked" and a reviewer reproducing with Chrome sees a 403 and closes the report as
N/A; write it and a reviewer with Firefox sees a 200 and concludes the report over-claimed. The
accurate claim - *"current desktop Chrome/Edge/Opera signatures are rejected; Firefox, Safari,
mobile browsers and plain curl are served"* - is **stronger**, because it shows the control
provides neither the mobile-only restriction it appears to intend, nor CSRF protection against a
browser (a browser's default header is one the gate accepts).

**Method that works:** build a matrix of at least 20 strings - the major browsers desktop *and*
mobile, their branded variants, the common HTTP clients, empty, whitespace, and **near-miss variants
that differ by a single token** (`Chrome/` vs `Chromium/`, 3-part vs 2-part version,
`Safari/537.36` vs `Safari/537.35`, `Mobile` present vs absent). Two repetitions each, then an
**8-repetition interleaved run** on the decisive route to prove determinism, then isolate the
discriminating token by single-field mutation. Always distinguish the two layers: an app-layer 403
with a JSON body and a constant `errorId` versus a lower-layer (nginx) HTML 403 for an empty
header.

### L-UASTABLE - the "the header is mandatory" instruction can be wrong

If a report tells the triager to set a specific header, **verify that header is actually
necessary**, and verify a browser header is actually refused. A reproduction note that says "send
`okhttp/4.9.3`" when Firefox works unchanged adds friction and invites the reviewer to think the
finding depends on the header. State the *precise* rule instead, and mention that the default
`curl` header already passes.

### L-CONFIGDISC - an unauthenticated config endpoint is a reconnaissance multiplier

Platform BSS/console apps commonly serve a client configuration document from a public route
(`/api/v1/config`, `/apiui/v1/config`, `/config.json`) with **no credential**. It is rarely a
"secret" leak, but it is a **high-value reconnaissance multiplier** and should be reported at a
moderate score, not dismissed.

What it usually discloses, and why each matters:

* the **canonical/internal base URL** - often a *different hostname* from the one you tested, and
  frequently **NXDOMAIN from the internet**, i.e. an internal-only name. `nslookup` it: if it does
  not resolve publicly, the disclosure is internal topology, and that is the point.
* the **tenant's identity and its third-party stack** - a Zendesk/intercom URL names the customer
  (`acme-telco-demo`) and hands over a live, tenant-branded phishing target.
* **OAuth client ids and redirect URIs** - a client id is public by design; **a client secret is
  not**. Scan for the secret before you score it; if there is none, say so, because claiming
  "OAuth credentials leaked" over a client id is a rejection reason.
* **business-logic bounds** - feature limits (e.g. `{"min":100,"max":2000}` on a goodwill-credit
  feature) and **state-machine tables** (which source states permit which action). These are the
  invariants an attack has to satisfy, published to anonymous callers.

Score it `C:L` with `I:N`/`A:N` and say plainly what is **not** in the document - no key, no
secret, no customer data. A report that enumerates the 19 keys and explicitly clears the document of
secrets is far more likely to be accepted than one that calls it "credential leakage".

### L-SHOWDEBUG - `showDebug` in a config is not a stack-trace source

A `showDebug: "true"` flag in a config document looks promising and usually is not. Prove it with
**hostile inputs rather than a debug-endpoint guess**: wrong types, wrong JSON shapes, 100 KB
strings, non-object bodies, SQL-ish path parameters, `filters=` with broken JSON, and absurd
enumeration values, across every tier. A stack trace needs a *handler* that throws - malformed input
usually produces a clean 400 with a JSON body, and the framework's error page is disabled. If no
500 with a stack trace appears, do not report verbose errors on the strength of the flag alone.

## General lessons (2026-11-06, third block - live routes, protocol-native probing, stale corpora)

_First seen on the page apex_hunter._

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

## General lessons (2026-11-06, round 4 - the spec is the map, and it is not filtered)

_First seen on the page apex_hunter._

### L-SPECNOTAUTH - fetch every OpenAPI spec TWICE (with and without a JWT) and diff it

A live OpenAPI document is a **free, complete route inventory** - and most targets serve it
**without authentication**. Two mistakes are common, and both cost entire findings:

**Mistake 1 - assuming a spec only documents its own path prefix.** A spec served at
`/<svc>/v1/v3/api-docs` often lists paths from *several* prefixes of the same service, including a
`/<svc>/private/v1/**` tree that a normal sweep never reaches. **Print every path in the document**
and sort them; do not filter to the prefix you expected. A tree that looked "undocumented" may in
fact have been sitting in plain sight in a spec you had already downloaded.

**Mistake 2 - trusting that the spec shows only what you can reach.** Many gateways serve the same
document with and without credentials. **Fetch it twice and diff the path sets:**

```bash
curl -s  'https://host/<svc>/v1/v3/api-docs' -o /tmp/spec_anon.json
curl -s  'https://host/<svc>/v1/v3/api-docs' -H "Authorization: Bearer $TOK" -o /tmp/spec_auth.json
python - <<'PY'
import json
a=set((json.load(open('/tmp/spec_anon.json')).get('paths') or {}).keys())
b=set((json.load(open('/tmp/spec_auth.json')).get('paths') or {}).keys())
print("only-with-auth:", sorted(b-a))
print("only-anon     :", sorted(a-b))
PY
```

- **Identical sets** => the spec is **not auth-filtered**. It is publishing the *whole* surface,
  including routes that are only reachable for privileged callers. That is itself worth noting, and
  it means **every path in it is worth probing** - some will be open.
- **Different sets** => the gateway filters the document by role. The difference itself maps the
  privileged surface.

Read the parameters of every path, not just the path list. The `parameters` block is often the only
description of a request shape that no client bundle and no other spec reveals - required query
parameters, path variables, and the request-body schema. The single highest-value thing a spec
gives you is the **exact shape of a body you could not guess**.

### L-VALIDORDER - a 400 is not an auth bypass; a 400 on every shape means validation, not authorization

This ordering trap produces both false positives and wasted hours:

- If a route returns **400/412 with a semantic `errorCode`**, only the **validation** layer ran.
  Supplying the missing field often turns it into **403** - which is the *correct* answer and
  **proves nothing was bypassed**.
- If a route returns **400 for every body shape you try**, you have not found the bypass - you have
  not found the body. Keep working the shape; do not write it up.
- Conversely, a route that returns **403 for its siblings but 400 for one shape** means the
  validation layer runs **before** the authorization layer on that shape. That is a *lead*, not a
  finding - the moment you find a shape that returns 2xx you have the bypass.

**Always run the negative control before claiming an auth gap**: send a deliberately malformed body
to a route you already *know* is protected. If it also returns 400, then 400 means nothing. A
route that 400s while its protected siblings 403 is a *different* signal - dig there, but do not
report it until you have a 2xx.

## General lessons (2026-11-06, round 4 - event buses are usually the least protected surface)

_First seen on the page apex_hunter._

### L-SSEBUS - hunt the event bus: subscribe, publish, list

Real-time endpoints (SSE, WebSocket, long-poll, "emitter"/"channel"/"topic" APIs) are the **least
protected surface in most SaaS backends**, because they are bolted onto the app layer instead of
the auth filter, and their access control is a channel name rather than a permission. Three
operations to look for:

| Operation | Typical shape | What it proves |
|---|---|---|
| **subscribe** | `GET /…/initSse/{channel}` or `GET /…/subscribe/{channel}` or `ws://…/{channel}` | unauthenticated read of a live stream |
| **publish** | `POST /…/trigger/{channel}/…` or `POST /…/publish/{channel}` | unauthenticated **write** into someone else's session |
| **list** | `GET /…/sse` or `GET /…/channels` | unauthenticated **enumeration** of live channels - the targeting primitive that makes publish reachable |

A finding in this family is usually a **chain**, and each link must be proven separately:

1. **Enumerate** - does the list endpoint need a credential? Does it include channels owned by
   *other* tenants/users?
2. **Target** - can you name a channel you do not own? Is the name guessable, or handed out by the
   list endpoint?
3. **Publish** - does the publish endpoint need a credential? Does it accept an **arbitrary body**,
   and is that body reflected verbatim into the delivered event?
4. **Deliver** - does the forged event actually reach a **victim who is authenticated**? (See
   L-CHANNELOWNER for how to test this without over-claiming.)

**Reflections worth checking in the publish request**: a path parameter that becomes the event
`id:`/`key`, and a JSON body that becomes the event `data:`/`payload`. If both are caller-controlled,
the attacker authors the entire message the victim's client will act on - and the server will
happily wrap it in its own framing ("Progress : 10% Order Validation", a `complete` event, ...),
which makes the forgery look entirely legitimate to the victim.

**Always measure rate limiting separately** (`for i in $(seq 1 60)`): an unthrottled publish into
another user's stream is both an integrity finding and an availability one, and the count is much
more persuasive to a triager than a single 202.

### L-TWINPROOF - the protected twin is the proof of the auth gap

When you find an endpoint that appears to be missing authentication, the strongest evidence is its
**identical twin on another tier**. Multi-service backends expose the same function under two
base prefixes, and the two copies drift apart:

```
GET  /<svcB>/private/v1/thing/{id}    -> 403   (protected)
GET  /<svcA>/private/v1/thing/{id}    -> 200   (open)
```

Both copies are usually documented in their own service's spec, so the report can show the
platform *knows* about the protected version. It converts "the dev probably meant this to be
private" into "the platform ships a protected version of this exact function, and this copy is
missing the check". Use it as the negative control **and** as the core of the Impact section.

### L-CHANNELOWNER - establish the owner semantics before claiming read OR write

An event channel usually has exactly one owner (the session that opened it), and that fact decides
what you may claim:

- **Unauthenticated publish reaches an authenticated subscriber's channel** => a genuine
  **cross-session WRITE** (integrity). Prove it repeatedly; report it as a write.
- **A second subscriber attaches to a channel that already has one** => delivery usually breaks
  for **both** streams. This is **not** a read primitive, and you must not claim eavesdropping.
  Three separate attempts (same user, different user, anonymous) all returning zero bytes is the
  evidence that kills the read claim.
- **The channel id is discovered from an unauthenticated list endpoint** => that list is itself a
  finding (session enumeration) and the mechanism that makes the write reachable.

State the negative explicitly in the report ("no cross-tenant read was demonstrated; a channel
takes a single owner and a second subscriber breaks delivery"). Triagers trust a finding that names
its own boundary; they close one that quietly implies more.

## General lessons (2026-11-06, round 4 - never brute-force a live account)

_First seen on the page apex_hunter._

### L-ACCTLOCK - a failed-login counter makes password spraying self-defeating

Most SaaS backends track failed logins **per account** and lock it after a handful of attempts.
The lock is **account-scoped, not IP-scoped**: a freshly created account logs in fine from the same
address, which is why "my IP got blocked" is usually the wrong diagnosis.

**Never password-sweep an account you may need later.** One sweep of nine candidates was enough to
lock three accounts in a single session, including the only working credential for the target. When
a stored credential stops working, treat it as **lost**, not as "one more guess away".

Recover instead of guessing:

1. **Password-reset flow** - request the reset, read the token from the mailbox (temp mail), set a
   new password, log in. This is the only path that does not risk the counter.
2. **Create a fresh account** - the reliable fallback. Keep at least two accounts in different
   tenants: you need two anyway for cross-tenant tests.
3. **If the notification API exposes reset tokens (a real finding), use it** - that turns a
   discovered vulnerability into a working credential and re-validates the finding at the same time.

**Temp-mail fallback chain** (providers go down constantly, and this costs an hour if you do not
know it in advance): `guerrillamail` -> `1secmail` (no signup, address is `anything@1secmail.com`)
-> `dropmail.me` (GraphQL, no signup) -> **`mail.tm`** (`/domains` -> `/accounts` -> `/token` ->
`/messages`, token in `Authorization: Bearer`) -> `mail.gw`. Poll a provider for a *reachable*
mailbox before starting a signup flow, and always create the triPica account **last** - a
registration that never receives its PIN leaves an orphan account and a wasted tenant.

### L-SPECGROUP - the spec may be split by group; a 404 on `api-docs` does not mean "no spec"

Before concluding that a service has no OpenAPI document, fetch **the UI that renders it**. A
Swagger UI page is usually a static shell whose `swagger-initializer.js` names the real spec URL,
and the spec may be **split into one document per API group**:

```bash
curl -s 'https://host/<svc>/v1/swagger-ui/index.html'
curl -s 'https://host/<svc>/v1/swagger-ui/swagger-initializer.js'   # contains: url: "<spec>"
curl -s 'https://host/<svc>/v1/v3/api-docs/swagger-config'          # {"urls":[{"url":".../billing"}]}
```

Then fetch **every** `urls[].url` and merge the documents.

Why this matters: on one target `GET /api/v1/v3/api-docs` returned **404** and the whole customer
tier got recorded as "no spec, must be fuzzed". The tier was fully documented - behind
`/api/v1/v3/api-docs/{group}` (billing, catalog, customer, file, loyalty, network, notification,
party, product, resource, sandbox, usage, voucher). A 404 on the bare path looks exactly like
"undocumented", and "undocumented" gets skipped.

**Also check the swagger-config of a service whose spec you already have.** A 15-group customer
API hiding behind one 404 is a whole tier of routes (login, orders, products, invoices) that a
fuzzer would never reconstruct.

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

### L-JWTEXPIRE - prove your token is alive before you trust a 403

An authenticated sweep run with an **expired** session token is indistinguishable from an
unauthenticated sweep: every protected route returns the same `403`. Hours of "no IDOR found" can
be worthless if the token died mid-run, and the mistake is invisible in the output.

Before drawing any conclusion from a `403`, prove the session works:

```bash
curl -s -o /dev/null -w '%{http_code}\n' "$BASE/api/private/v1/login" -H "Authorization: Bearer $TOK"
```

`200` = the token is live. `403` = it is expired: re-login, save the new token, and **re-run every
sweep**. Do this at the **start** of a sweep and again **after** it - a 1-hour token can expire
mid-run, silently turning the second half of a long test into noise.

The tell-tale sign that this happened: a route that should be session-scoped returns exactly the
same status for *every* input, and a route you know is public also returns `403` on the private
tier. Re-login and re-run before writing "no cross-tenant access found".

## General lessons (2026-11-07, fourth block - observer integrity, tenant boundaries, unadjudicated mutations)

_First seen on the page apex_hunter._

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

### L-THIRDPARTY-TOKEN - a route that hands the client a third-party token is only a finding if the third party accepts it

BFFs often mint a token for an upstream service (a chat provider, a support desk, a payment
gateway) and pass it to the browser. The token *looks* powerful - it is signed by the vendor, it
carries the user's identity, it names the upstream account. It is still only a finding if the
upstream **accepts** it.

Checklist before writing it up:

1. **Decode it** - header (`alg`), payload (`sub`, `email`, `external_id`, `exp`, `jti`). Note the
   algorithm: `HS256` means a shared secret (try to recover it from a known token - a handful of
   common secrets is cheap), `RS256` means the vendor's private key signed it (the client cannot
   forge, and neither can you).
2. **Present it to the upstream** on every plausible host, with every plausible auth style
   (`Authorization: Bearer`, the vendor's own header e.g. `X-Vendor-Jwt-Token`, `?jwt_token=`), and
   on the endpoints that matter (tickets, users, orders, payments). Look for `200`, and for a `200`
   that contains **another tenant's** data.
3. **Read the identity it carries** - if the token is scoped to the caller, the impact is at most
   "the caller gets their own upstream token", which is the intended design.
4. **Check the reachability of the upstream from outside** - a support-desk or chat host that is
   internal-only (TLS handshake refused, port 80 answering `409 Conflict` behind a CDN) is not
   exploitable from the internet, whatever the token says.

The most common outcome is a boring one: the token is rejected (`401`), the upstream is
unreachable, or it only ever represents the caller. Say so, and show the rejected response - a
measured "the upstream refuses it" is a much stronger section than a speculative impact paragraph.

### L-LEDGER - account for every 2xx: sweep the specs, then make a ledger

A hunt is finished when you can say **"here is every route, here is what each one returns, and
here is why every 2xx is either a finding or a known-benign read"**. Build that ledger mechanically
rather than by memory:

1. **Collect the specs of every service.** A service may publish its OpenAPI document in several
   places: a single document (`/api/v1/agent/v3/api-docs`), a **per-group split** behind a
   `swagger-config` (`/api/v1/v3/api-docs/swagger-config` -> `urls[].url`), or not at all. Fetch the
   UI (`/swagger-ui/swagger-initializer.js`) to find the real URL. Merge the documents into one
   route map.
2. **Sweep every route** with each auth context that matters: no credential, a customer token, and
   (if you have one) a privileged token. Build the path from the spec - substitute path variables,
   supply the **required** query parameters and a body generated from the request schema.
3. **Diff against a benign allowlist** (catalogue reads, health, ping, generated ids). Everything
   else that returns 2xx is either a finding or a bug in your sweep.
4. **Re-run it on every host in scope** and diff the two sets - the *difference* between two tenants
   is often the finding (one tenant with an open route, the other with it closed).

Print the ledger as `host -> routes swept -> new 2xx -> disposition`. That table is what a triager
wants to see, and it is also what stops you re-testing the same thing next session.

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

### L-CONSOLEMAP - the target's own landing page is a map of the entire platform

Before concluding that an API surface is mapped, **read the root page and every script it
references**. Admin/console landing pages routinely link *every* other web app, *every* swagger
root and *every* microservice of the platform - often the only place that list exists.

What to extract from the landing page:
- every `<script src>` and `<link href>` -> the app bundles (each one is its own JS surface)
- every internal `href` -> the other web applications
- every absolute URL -> CDN origins, SSO providers, third-party integrations
- the swagger roots -> the complete API inventory (see L-SWAGGERCFG)

A Vite/React build splits into **lazy chunks**; the main bundle is only a loader and the real
API calls live in the per-route chunk files. Enumerate the chunk list (`__vite__mapDeps` in a
Vite bundle) and fetch **every** chunk, not just the entry file.

The same applies to an Apache-AngularJS "portal" app: read the small `/shared/js/*.js` files -
they are the auth helper and the API wrapper, and they tell you how the platform expects
credentials to be presented.

### L-SWAGGERCFG - when a spec is split into groups, the group list IS the inventory

A single-service OpenAPI document is not the whole surface. Springdoc splits by group and
publishes the index separately:

```
GET /{prefix}/v3/api-docs/swagger-config   ->  {"urls":[{"url":"/{prefix}/v3/api-docs/{group}",...}]}
```

Fetch **every** group, not just the merged `/v3/api-docs` document - the merged document is
usually the union and can hide the per-service boundaries. Conversely, the **group index is the
most complete inventory of the platform's services**: on one target, the apiui spec's
`maintenance` request parameter declared an enum of **30 internal microservices** - the internal
service map, published by accident in a request schema.

Also read the swagger **initializer** (`/swagger-ui/swagger-initializer.js`) - it names the
spec URL, which is often the only way to find a service's spec at all (e.g. the adaptor
service's spec was only reachable through `/apiadaptor/v1/swagger-ui/`).

Do **not** trust a spec as an auth oracle: a spec served without a credential lists the same
private paths, so "the spec is public" says nothing about whether the routes are. Sweep the
routes themselves.

### L-HELPERTRUNC - your own HTTP helper will silently lie to you

Two bugs that each produced a completely wrong conclusion about a target:

1. **A response-body cap.** `x.read(900000)` in a shared helper truncated a 2.97 MB SPA bundle
   to 900 KB - and the truncated file *looked* like a valid bundle, so the API paths in its
   lazy chunks were never found and the surface looked empty. Always compare the bytes you
   received against `Content-Length`; raise the cap; and fetch large assets with a tool that
   streams to a file.
2. **A resolver fallback that never took effect.** The helper "resolved" the host and cached
   the IP, then handed the *hostname* to urllib, which re-resolved and failed anyway. The
   cached address was never used. Add a second client with a different resolver/TLS stack
   (curl) as a fallback rather than trusting one resolver.

And the one that costs the most time: **a curl wrapper that forgot to append the URL** returns
0 bytes and is indistinguishable from a blocked host or a dead network. Four hosts "returned 0
bytes" for a whole round before a single `curl -v` proved they were fine. **Smoke-test every
helper against a known-good URL before you interpret a run of zeros.**

### L-APEXLOCK - triaging an Oracle APEX app: what to test and what "locked" looks like

Oracle APEX apps are a common high-tier target and have a small number of decisive checks.

1. **Establish a session.** `GET /ords/{path}/f?p={APP}:0` returns 302 + `Set-Cookie:
   ORA_WWV_APP_{APP}=...`. Keep the cookie jar for every later request.
2. **Enumerate pages 1..N *with* the session** and compare each body to the login body.
   * A page whose body is **byte-identical** to the login page is gated - it redirected.
   * A page with **different** content is a public page; an interactive report on it is a data
     leak. Then try the export requests on it: `?p=APP:SESSION:PAGE:CSV`, `...:PRINT`, `...:XLS`.
3. **Test the ORDS REST surface**: `/ords/{path}/apex/`, `/apex/{app}/`, `/apex/{app}/_apex/`,
   `/apex/r/`, `/apex/admin/`, `/static/`, `/html/`. A 404 on all of them is normal for an
   app with no REST services.
4. **Read the login page's own JavaScript.** APEX pages carry their logic in the page: the
   form's item names reveal the auth scheme, and dynamic actions reveal the server-side
   process - e.g. `NATIVE_EXECUTE_PLSQL_CODE` with binds `#P101_USERNAME,#P101_PASSWORD,#APP_ID`
   shows that a client-triggered PL/SQL block mints the OTP.
5. **Post with the real session id** in the URL (`f?p=APP:{session}:{page}`). Posting to
   `f?p=APP:0:{page}` with a `p_instance` from another session returns "Your session has
   expired" and looks like a silent failure.

An app whose every page redirects to `LOGIN_DESKTOP` is correctly locked. Say so and stop.

### L-BUCKETLOCK - when you find a CDN, go and find its origin bucket, then its siblings

A corporate site serving assets from `<id>.cloudfront.net` is sitting on top of an S3 bucket.
Identify the bucket and test it properly:

1. **Name the bucket**: the CloudFront distribution id is often *not* the bucket name. Probe
   `https://{guess}.s3.amazonaws.com/?list-type=2` - a bucket that exists answers
   `AccessDenied` (403) with S3 XML, while a non-existent one answers `NoSuchBucket` (404).
   That 403-vs-404 difference is a clean existence oracle.
2. **Test the bucket's subresources**: `?acl ?policy ?cors ?tagging ?website ?location
   ?logging ?versioning ?lifecycle ?notification ?publicAccessBlock` and every listing form
   (`?list-type=2`, `?prefix=`, `?delimiter=/`). All must be 403.
3. **Test an anonymous write**: PUT a single tiny object to a random key; if it succeeds, GET it
   (to prove it is publicly served, including through the CDN), then **DELETE it immediately**.
   Nothing should be left behind.
4. **Sweep the sibling buckets** - `name-dev`, `name-uat`, `name-staging`, `name-test`,
   `name-backup`, `name-media`, `name-files`. A locked production bucket says nothing about
   the dev bucket, and a dev bucket often holds config files, dumps, backups or source.
5. **Try real object keys** against each bucket, using the key layout observed on the CDN
   (e.g. `assets/files/files/...`) plus the usual suspects: `.env`, `config.php`, `config.json`,
   `credentials`, `.aws/credentials`, `database.sql`, `backup.zip`, `.git/config`.

Also: a `robots.txt` that points at a dev host (`dev.<domain>`) is a lead - check whether it
resolves and serves something the production host does not.

### L-VERSIONLEAK - deployment-metadata endpoints leak the exact source revision

Always fetch `/version.json`, `/version`, `/build-info.json`, `/api/version` and the equivalent
under any web app prefix. Watch for **more than a version string**: some platforms publish the
build's **git commit SHA**, the **release branch**, the **build number** and the client SDK
version:

```json
{"version":"2607.2","sha1":"cd2c364af7c719aefebb75b49bfe785a4a4a5a02",
 "branch":"origin/V-2607.2","build":"3","date":"${env.BUILD_TIMESTAMP}"}
```

An unexpanded `${env.BUILD_TIMESTAMP}` is itself a build bug worth mentioning. The commit SHA
is the valuable part: it pins the exact revision, so an attacker (or you, during triage) can
diff the code between releases and target that specific build.

**Severity honesty**: this is normally a Medium (CVSS 5.3) information disclosure, i.e. below
the P1/P2 bar, and it is the same class as a configuration-disclosure report. Do not inflate it
into a separate "critical" report - but do record it, and fold it into an existing
configuration-disclosure report if one is still open.

### L-JWTCONTROL - a forgery test without a valid control token proves nothing

The most common way to waste an hour: run a JWT-forgery matrix, get 403 on every forged token,
and conclude "the JWT is secure". If the **control** (the genuine token) also returned 403, the
test proved nothing - the token had simply expired.

Rules for a JWT / auth-token test:

1. **Re-login immediately before the run** and print the token's `exp`/`iat` against the clock.
   Many platforms issue **one-hour** tokens; a long hunt will outlive them. If a login returns
   `401 PIN_REQUIRED` or similar, the credential path needs a workaround - find another one
   rather than testing with a stale token.
2. **Always include the control in the same output block** so a reader can see the positive
   case next to the negatives. If the control is not 200, the whole matrix is void.
3. **Find an identity oracle first** - an endpoint that returns the caller's own identity
   (`/me`, `/customer/connected`, `/session`). With it you can tell "rejected" from
   "authenticated as somebody else" by reading the response, not by guessing from the status.
4. **Do not assume the JWS signature is the integrity mechanism.** Some platforms put the real
   integrity check in a custom claim (a blob, a nonce, a server-side HMAC) and leave the JWT
   signature cosmetic. Test each claim separately:
   * change a claim and keep the real signature → if 403, that claim is covered;
   * if it returns **200 with a byte-identical body**, the claim is *not* covered - then check
     whether the server validates it separately (change it to a wrong value: if that 403s, the
     claim is validated but not integrity-protected - usually harmless, but say so precisely).
   * a tampered claim that yields **200 with a different body** is a real forgery.
5. Try the classic set: `alg:none` / `None` / `NONE`, empty signature, `alg=HS256` (algorithm
   confusion), `kid` header pointing at a public file, added privilege claims
   (`authorities`, `roles`, `isAdmin`), and `iss`/`aud`/`exp` changes.

### L-BROWSERWAF - when a WAF blocks curl but the site loads in a browser, drive the requests from inside the page

Akamai/Imperva/Fastly bot managers key on the **TLS and HTTP/2 fingerprint**, not just the
User-Agent. Plain curl gets a 365-byte "Access Denied" page; a real Chrome gets the site.

**The move that matters:** don't just browse the page - make the API calls **from inside the
page**, so they inherit Chromium's TLS fingerprint, the cookies Akamai set, and the correct
Origin/Referer:

```python
page.goto("https://target/", wait_until="domcontentloaded")
page.wait_for_timeout(8000)          # let the bot-check JS run and set its cookies
res = page.evaluate('''async ([m,u,b]) => {
    const o = {method:m, credentials:'include', headers:{}};
    if (b) { o.headers['Content-Type']='application/json'; o.body=b; }
    const r = await fetch(u,o); return {status:r.status, body:(await r.text()).slice(0,3000)};
}''', ["GET", apiUrl, None])
```

Three things this buys you:
1. **The API surface.** Intercepting `response` events on the page gives you every XHR/fetch
   the app makes - which is how you discover API hosts that no amount of URL guessing finds
   (this is how `ecomapi.zales.com` was found).
2. **Akamai rules are usually path-specific.** The same host returns 200 for some paths and 403
   for others. Always test **each path from the browser**, not from curl.
3. **Read the API errors.** A real application's JSON error ("Full authentication is required",
   "Access is denied") proves you reached the app and learned its auth model - a bare 403 from
   the WAF teaches you nothing.

Also capture the `response` bodies of the app's own calls: they reveal the API's data model,
and any endpoint that returns data without a token is your next test.

### L-OCC - Salesforce Commerce Cloud (Demandware) cart abuse checklist

`/occ/v2/{site}/users/anonymous/**` is the anonymous-shopper API of an SFCC storefront; the
authenticated namespace is `/occ/v2/{site}/users/current/**`.

**Learn the real routes from the storefront's own traffic first** - do not assume the textbook
paths. A real capture of "add to bag" showed:

```
POST /occ/v2/{site}/users/anonymous/carts?fields=FULL&lang=en&curr=USD   (Content-Type: text/plain)
     -> 201 { "guid": "<uuid>", ... }
POST /occ/v2/{site}/users/anonymous/carts/{guid}/entries?lang=en&curr=USD
     body {"product":{"code":"<productCode>"},"quantity":1}
     -> 200 { "addedProducts":[...], "entry":{...}, "quantityAdded":1 }
GET  /occ/v2/{site}/users/anonymous/carts/{guid}?fields=FULL&lang=en&curr=USD
```

Two things that cost an hour when guessed wrong:
* **the route is `/entries`, not `/items`** for the write, and the standard update route
  (`PATCH .../items/{itemId}`) is a different path again;
* **`?fields=FULL` is mandatory on the read** - without it the DTO silently omits the line
  items and the cart looks empty, so you conclude "the add did not work" when it did.

Checks that matter, in order:

* **Is the price client-controlled at creation?** Add the item with
  `"price":{"value":0.01,"currencyCode":"USD"}` and read the cart back. If the server computes
  its own price (`basePrice`/`salePrice`/total unchanged), the create path is safe - most
  SFCC deployments are, because the server re-prices against the catalogue. **Only then** go
  after the update path.
* **Coupon/promotion injection:** put a code in `additionalAttributes.entry[key=
  promotionsOrderEntryCoupon].value`, in `couponCode`, in `promotionId`/`promotionIds`, and
  check `appliedVouchers` / `appliedProductPromotions` / the total after each. If they stay
  empty and the total is unchanged, the client values are discarded.
* **The update path:** `PATCH /carts/{guid}/entries/{id}` and `PATCH /carts/{guid}/items/{id}`.
  The cart-item id is often **not** in the readable DTO (`itemId` may be absent while
  `entryPk` is the order-entry pk); a `400 CartEntryError "Entry not found"` means the route
  exists but you have the wrong id - it does **not** mean the write is rejected for policy.
  Always **read the cart back** and compare the price: a 200 on the PATCH is not proof.
* **The authenticated namespace must answer `401 InsufficientAuthenticationError`.** Note that
  `401 "Access is denied"` (on `/carts`) and `401 "Full authentication is required"` (on
  `/users/current`) are *different* checks - read the message, do not collapse them.
* **Expect a CDN in front.** On these hosts Akamai's rule is **path-based**: `/carts` and
  `/carts/{guid}/entries` pass while `/cart`, `/items*` and `/coupons` are blocked, for a plain
  client *and* for a real browser. Slowing requests down does not help - it is not a rate rule.
  Drive the calls from inside a loaded page (see L-BROWSERWAF) so the requests carry the
  browser's TLS fingerprint and cookies.
* **Anonymity check on a live storefront:** creating a cart and adding one product is exactly
  what a shopper does - that is fine. **Do not place an order** and do not try to defeat a CDN
  ACL more aggressively than needed: if the mutating route is blocked, report "not demonstrated"
  rather than escalating.

## General lessons (2026-11-07, fifth block - app identity, pre-existing accounts, per-journey policies, auth levels)

_First seen on the page apex_hunter._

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

## General lessons (2026-11-07, sixth block - Oracle APEX as a target: the WAF key, the URL grammar, the JSON envelope, the throttle, the admin app)

_First seen on the page apex_hunter._

### L-APEXPATH - an APEX/ORDS instance behind a path-scoped WAF is bypassed by changing the CASE of the module segment

Oracle APEX is served through ORDS at `/ords/<schema>/f?p=...`, where `f` is the APEX module
name. When an operator fronts that with a WAF or load-balancer rule, the rule almost always
matches the **raw path string, case-sensitively** - while ORDS resolves the module name
**case-insensitively**. Changing one character - `/ords/public/f` -> `/ords/public/F` - slips
past the rule and reaches every application on the instance. `/ords/public//f` (a doubled
slash) usually works too; `/ords/public/./f` and percent-encoded segments usually do not
(ORDS does not decode them, so they 404).

**What the bypass buys you:** a rule written as "only application 92013 may be served" is
revealed as *exactly* that - and everything else on the box is one character away. On the
target this exposed the **APEX instance administration console** (app 4550), which the
operator had deliberately removed from the public internet, plus two further business
applications.

**Do this first when an ORDS instance is in scope:** probe the rule's *shape* before probing
its depth - is it keyed on the path, on the application id, or on a query-string token? Test
`/ords/public/f?p=<id>` for several ids, then the same with a changed-case module segment.
A rule that answers `403` for eleven application ids and `200` for one is telling you
exactly what the operator is protecting, and that the protection is the vulnerable thing.

### L-APEXGRAMMAR - the APEX `p=` grammar is app:PAGE:session:request, and a wrong grammar still returns 200

`f?p=<APP>:<PAGE>:<SESSION>:<REQUEST>:<DEBUG>:<CLEAR>:<ITEMS>:<VALUES>:<PRINT>`.
The **page id is the second slot**; the session is the third. Getting it backwards
(`p=92013:LOGIN_DEFAULT:101`) produces a **200** page that says
`Application "92013" Page "LOGIN_DEFAULT" not found` - i.e. **a wrong grammar looks like a
successful render**. Always read the error text, never the status code alone. A redirect
(`Location: .../f?p=92013:LOGIN_DESKTOP:<session>:`) is the app bouncing you to its login
page: `LOGIN_DESKTOP` is the "locked" marker.

To render a page, request it **with** a page id and **without** a session:
`/ords/public/f?p=92013:101:::` renders it; `/ords/public/f?p=92013` redirects to the
default page.

### L-APEXJSON - APEX 19.2 form posts carry the items inside a `p_json` envelope, not as flat form fields

A hand-built APEX post-back that sends `P101_USERNAME=...&P101_PASSWORD=...` **silently drops
the items**. The page answers "Please enter a workspace name", "Email cannot be blank" or
"Invalid email address" - which reads exactly like the endpoint rejecting your input, and
sends you hunting for a validation flaw that is not there. This one mistake invalidated
several rounds of testing before it was spotted.

The real format (the one the browser sends):

```
POST /ords/<schema>/wwv_flow.accept
Content-Type: application/x-www-form-urlencoded

p_flow_id=<APP>&p_flow_step_id=<PAGE>&p_instance=<...>&p_page_submission_id=<...>
&p_reload_on_submit=A&p_request=<REQUEST_NAME>
&p_json={"pageItems":{"itemsToSubmit":[{"n":"<ITEM>","v":"<VALUE>"}],
         "protected":"<value of input id=pPageItemsProtected>",
         "rowVersion":"","formRegionChecksums":[]},
         "salt":"<value of input id=pSalt>"}
```

`p_request` is the button's own request name - read it from the button's `onclick`
(`apex.submit({request:'LOGIN'})` -> `LOGIN`; the workspace sign-in uses `LOGIN_BUTTON`; the
admin console's reset page uses `resetpassword`). The **form-post endpoint
`/ords/<schema>/wwv_flow.accept` is not app-scoped**, so it is also the way to reach a page
whose canonical URL is behind a WAF rule. Dynamic actions instead use
`/ords/<schema>/wwv_flow.ajax` with `p_request=PLUGIN=<ajaxIdentifier>` and the same
`p_json` envelope.

### L-APEXTHROTTLE - APEX's login throttle is 20-45 s and GROWS with consecutive failures, so back-to-back credential tests prove nothing

APEX's native failed-login throttle returns `Invalid Login Credentials` for a wrong password
and `The login attempt has been blocked` while the throttle is active. The window is not a
fixed 25 s - it is randomised and it increases with each consecutive failure (measured
20 s, 21 s, 25 s, 30 s, 35 s, 40 s, 45 s).

**Consequence:** a loop of 25 password attempts tests exactly one password and then reports
25 throttles. Pace attempts **at least 50 s apart**, treat "has been blocked" as *no result*
rather than as a negative, and say so in the report - a credential test that never got past
the throttle is not a credential test. This applies to every APEX login page, including the
custom ones, because the throttle is enforced by the shared authentication layer.

### L-NOTIFB64 - APEX returns its message base64 in `notification_msg`, chunked with literal separators

APEX puts the page's message in a `notification_msg` query parameter as base64 **split with
literal `.` and `,` characters**. `base64.b64decode()` on the raw value raises, and the
fallback prints base64 gibberish that you will misread as a distinct error. Strip every
character outside `[A-Za-z0-9+/]` before decoding, then re-pad. Decoded, it is the cleanest
signal in the whole protocol: the exact server message ("Invalid Login Credentials", "The
login attempt has been blocked", "Kode OTP tidak ditemukan atau sudah kadaluarsa").

### L-APEXADMINAPP - on any ORDS instance, look for the APEX administration application - it is the highest-value target on the box

The standard `apex_admin` application is usually mounted as **app 4550** and is reachable at
the same `/ords/<schema>/f?p=4550:...` URL. Its live pages are:

| page | what it is |
|---|---|
| 1 | **Workspace Sign-In** (workspace + username + password) for the whole instance |
| 4 | **Find My Workspace** (e-mail address) |
| 7 | **Reset Password** (e-mail address + workspace) |
| 8 | Logout Confirmation |
| 10 | **Sign in to Administration** (the instance admin console) |

Also enumerate the **other application ids** on the same instance - they are one `?p=<id>`
away, and each may be a separate business application with its own login. Enumerate pages of
each app (1..320 is cheap) and read the **page titles**: they are a free, unauthenticated map
of the platform's business logic - bidding rounds, approval workflow, currency conversion,
supplier e-mail resend, user and privilege administration.

**Bound honestly:** page 4 does **not** disclose workspace names in the response - it mails
them ("If <address> exists in our records, we will send the workspace names associated with
this email address"), identical for every address. So it is not an enumeration oracle, and
the report must say so. Page 7 rejects a hand-built post with `Page protection violation`
because the per-page `protected` checksum covers the item values - drive it with a real
browser.

### L-SHAPEPROBE - enumerate by shape, not by guessing: probe the allowlist's key, not its depth

Before concluding that a target is locked, establish **what the control is keyed on**. Here it
was the application id in the query string, and one probe family (same path, different case)
collapsed the whole control. Cheap probes, in order: same resource with different case;
same resource with a doubled/dot path segment; same resource with an extra query parameter
carrying the token the rule looks for; same resource with the token in a different parameter
name. A rule that answers 403 for eleven ids and 200 for one is a *shape*, and shapes are
what you break.

### L-NOENUM - when a control is uniform, say so in the report - it is a negative control, not a finding

A lockout or lookup endpoint that returns the **same** response for existing and
non-existent identifiers discloses nothing, and saying so in the report removes the
information-disclosure angle a reviewer would otherwise assume you are claiming. It also
converts the endpoint into a *DoS* finding (uniform trigger) instead of an oracle, which is
the honest framing. State the negative control explicitly, with the two or three addresses
you tested.

### L-APEXJSON2 - APEX 19.2 submits page items in a p_json envelope, and the protected hash covers the WHOLE item set

Flat form fields are silently dropped by APEX 19.2. The items travel inside:

```json
{"pageItems":{"itemsToSubmit":[{"n":"P101_USERNAME","v":"alice"},
                               {"n":"P101_LABEL","v":"Label","ck":"<checksum>"}],
                "protected":"<pPageItemsProtected>","rowVersion":"<pPageItemsRowVersion>",
                "formRegionChecksums":[]},
 "salt":"<pSalt>"}
```

Three traps, all of which look like "the endpoint ignored my input":

1. **Omitting an item breaks the hash.** `pPageItemsProtected` is computed over *every* page
   item the page renders, including the decorative ones (a label item, a hidden flag). Submit
   only your two fields and APEX answers **"Page protection violation"**. Build
   `itemsToSubmit` from **all** `<input name=...>` elements on the page, override only the
   ones you are changing, and attach the `ck` from the matching
   `<input type="hidden" data-for="ITEMNAME" value="...">` element.
2. **`salt` is mandatory** even when the page renders no visible salt field.
3. **Attribute order is not fixed.** APEX emits some hidden inputs as
   `<input type="hidden" value="..." id="pSalt"/>` - **value before id**. A regex written as
   `id="X"[^>]*value="Y"` silently yields the empty string, the request goes out with an empty
   `p_instance`, and the app answers by re-rendering the page instead of running the process.
   Parse the whole `<input>` tag and pull `value=` out of it, whatever the order.

Assert on the **page you get back** ("did the process run?") before reading any verdict.

### L-APEXCASE2 - APEX redirects to a lowercase module segment; a case-sensitive edge rule 403s the result page

APEX's post-process redirect is `/ords/public/**f**?p=APP:PAGE:SESSION:...`. An ALB/edge rule
keyed on the literal `f` (or on the lowercase path) answers that redirect **403 Forbidden**,
so every post-submit check reads "403" and no result is ever seen. Two fixes, both correct:

* the session is keyed by the `<instance>` in the URL, so re-request the **same URL with the
  uppercase module segment** (`/ords/public/F?p=...`) and the page renders normally;
* when driving it with a browser, **do not rely on a route handler** - a redirect followed
  internally does not go back through the routing layer. Capture the `Location` response
  header and `goto()` the uppercased URL yourself.

Getting this wrong invalidates whole campaigns: every credential attempt, every injection
payload and every oracle probe silently returns the same 403.

### L-APEXPLSQL - an "Execute PL/SQL Code" dynamic action is an unauthenticated PL/SQL endpoint

A page button that calls `apex.da.executePlSqlCode` posts to
`/ords/public/wwv_flow.ajax` with `p_request=PLUGIN=<ajaxIdentifier>` (the identifier is
**regenerated on every page render** - fetch a fresh page per attempt) plus a `p_json` envelope
carrying the bound items. Any anonymous visitor can therefore run server-side PL/SQL with
attacker-chosen values and read the returned error.

Two things to check, in order:

1. **Is the bound data interpolated or bound?** With binds, injection payloads change nothing
   and you get the same `ORA-20100` (which is `raise_application_error(-20000, ...)` raised by
   the app itself, not a SQL error). A genuine injection surfaces as a **different ORA**
   (ORA-01756 / ORA-00933 / ORA-00904) or as a changed answer.
2. **`p_debug=YES` / the DEBUG slot in the URL** sometimes dumps the PL/SQL source and the
   generated SQL - it is normally restricted to developers, but always try it on an anonymous
   session; when it works it is the fastest route to the exact query.

A uniform `ORA-20100` for every input is a **negative control** - state it, and do not report
"unauthenticated PL/SQL" as an injection.

### L-APEXJSONESC - a JSON escape carries a quote past a WAF that looks for a literal quote

When the edge rule matches a literal `'`, the quote can travel as the **valid JSON escape
`\u0027`**: the edge sees six ordinary characters, the JSON parser decodes it back to `'`
before it ever reaches PL/SQL.

**The rule set differs per path.** On one POST endpoint the escape slipped past
`quote + UNION` and `quote + ||` but not `quote + OR`; on another endpoint the edge decoded the
escape and blocked all of them. Map the rules per path, do not generalise from one.

### L-WAFRULESET - map the rule set, then use a separator the rule does not normalise

When a WAF blocks SQL metacharacters, characterise the rule before looking for a bypass. A
real rule set observed on an ALB in front of an Oracle APEX app:

```
quote + optional space + (OR|AND)          -> blocked
quote + space + UNION                      -> blocked
quote + ||                                 -> blocked
/**/  is normalised to a space              -> so it is not a separator
```

Oracle's lexer only needs a **non-identifier** character to delimit a keyword, and
`;` `,` `)` `/` all qualify while most WAFs normalise only whitespace and comments. Payloads
built on those separators (`x';OR;'1'='1`, `x')UNION(ALL)(SELECT(NULL)FROM(DUAL)--`) passed
the edge and reached the database. Always finish the test by proving the **verdict changed** -
a payload that is merely *not blocked* is not yet an injection.

### L-APEXLOCK - the APEX admin console answers three different ways; read the message

`f?p=<app>:<admin-login-page>` answers, distinctly:

* `Invalid username or password` - the account exists, the password is wrong;
* `The account is locked.` - the account exists **and is locked** (previous failed attempts);
* `The login attempt has been blocked. Please wait N seconds to login again.` - the per-session
  throttle, with N growing on every attempt.

These three answers are a **username oracle** and a **throttle meter**. Stop hammering a
locked production administrator account: a lockout on the instance admin is a self-inflicted
availability incident on the customer's box, and the finding is already made.

## General lessons (2026-11-08, sixth block - packaging, citation resolution, secret redaction, identifier provenance)

_First seen on the page apex_hunter._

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

## General lessons (2026-11-08, seventh block - generated numbers, provenance of rewritten values, document layout)

_First seen on the page apex_hunter._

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

## General lessons (2026-11-08, eighth block - the render, and the whole-line anchor)

_First seen on the page apex_hunter._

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

## Rust/Blockchain Source Code (Hard-Won Lessons)

_First seen on the page bb_local_toolkit._

**Panic paths: encoding vs decoding** -- `.unwrap()` on an encoding path is NOT attacker-triggerable. Only panics on deserialization/decoding of network input are exploitable.

**"Known TODO" is not a mitigation** -- A comment like `// Votes are not signed for now` doesn't mean safe.

**Pattern-based hunting from confirmed findings** -- If `verify_signed_vote` is broken, check `verify_signed_proposal` and `verify_commit_signature`.

```bash
# Rust dangerous patterns (network-facing)
grep -rn "\.unwrap()\|\.expect(" --include="*.rs" | grep -v "test\|encode\|to_bytes\|serialize"
grep -rn "if let Ok\|let _ =" --include="*.rs" | grep -i "verify\|sign\|cert\|auth"
grep -rn "TODO\|FIXME\|not signed\|not verified\|for now" --include="*.rs" | grep -i "sign\|verify\|cert\|auth"
```

## Learning

_First seen on the page bb_local_toolkit._

## Learning
- [PortSwigger Web Academy](https://portswigger.net/web-security) -- Free vuln labs (best)
- [HackTricks](https://book.hacktricks.xyz) -- Attack technique reference
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) -- Payload reference
- [Solodit](https://solodit.cyfrin.io) -- 50K+ searchable audit findings (Web3)
- [ProjectDiscovery Chaos](https://chaos.projectdiscovery.io) -- Free subdomain datasets

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page blf_hunter_agent._

**For this skill specifically:** business-logic chains break when one link's precondition is silently consumed by
an earlier probe — re-run each link against a fresh account.

## L-CIAMTREE - a CIAM journey tree is a menu, and every branch must be walked

_First seen on the page blf_hunter_agent._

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

## L1 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

_First seen on the page blf_hunter_agent._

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

### L3 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

## L-PKGID - a facet/app id computed from the signing certificate is a hard boundary

_First seen on the page blf_hunter_agent._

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

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page bountyforge._

**For this skill specifically:** when a chain's final step is unreachable, score on the proven impact and say what
remains; do not sell the chain.

## L-UAF - A UAF/FIDO final challenge is a structured object, not the raw challenge

_First seen on the page bountyforge._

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

## L1 - Dual-tier API shadowing - a route that 403s may exist under a second base prefix

_First seen on the page bountyforge._

### L2 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

### L4 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

### L5 - Check CORS on every unauthenticated endpoint before you call it a browser attack

Send `OPTIONS` with an `Origin` header and read the response headers.

* `Access-Control-Allow-Origin` absent or not reflecting the origin -> a hostile web page
  **cannot** read the response. The finding is a server-side attack by any HTTP client
  (curl, a script, a mobile app), not a drive-by browser attack.
* `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` ->
  the endpoint is readable **cross-origin from any website**, which raises the finding from a
  client-side curiosity to a remote data leak and may raise the severity.

State the CORS result either way in the report. Over-claiming a browser-exploitable endpoint
that sends no CORS headers is the fastest way to have an otherwise good report closed.

### L6 - File the control-plane write you proved, not the downstream impact you assume

## General lessons — 2026-11-24 (the credential-in-a-bundle session) — report-writing side

_First seen on the page bountyforge._

### L-SAY-WHAT-YOU-MEASURED, NOT-WHAT-YOU-EXPECTED

Three findings in one session changed shape *because* a measurement was taken before the
report was written. In each case the measurement was the opposite of the expectation:

| the expectation | the measurement | what the report then said |
|---|---|---|
| "the production app sends its operator credentials to the stage backend" | the stage API's preflight returns **no ACAO** for the production origin, so the browser **blocks** the POST | the credential **never leaves the browser**; the environment mix is a **functional** defect, and the report says so in its own §"what is not claimed" |
| "the bundle contains a telemetry key" | the key's **payload** was rejected with `400` because the field name was invented | the `400` was the **event's** allow-list, not an auth failure; with a known-good payload the key returned **`204`** |
| "a credential in a bundle is high impact" | the corpus scan found **0 secrets and 0 customer PII** | `C:L`, `5.3` — with the scan's counts quoted in the report |

**Rule: measure the impact before writing the impact sentence.** Every one of those three
would have been a *better* report if written the way the first draft was written — and each
was wrong in the triager's eyes.

### L-THE-LADDER-BELONGS-IN-THE-REPORT

For a published credential, the report should carry the ladder, because the ladder *is* the
finding:

```
no key    -> 401 missing_api_key
wrong key -> 403 bad_api_key
THE key  -> 204
```

and the scope lines next to it: `403 "Read-only key"` on writes, `401` on the sibling
environment, `404` on the other resources. A triager who sees the ladder does not have to
re-derive the severity.

### L-STATE-THE-BOUNDS-AS-THE-PART-YOU-WON

The "what is **not** claimed" section is what keeps a report alive. In this session it
carried: no telemetry data was read (the read side wants a separate bearer), no write was
performed (writes were probed with an empty body), no other tenant's content was reachable,
the redirect is not client-controllable, one record was read in full and the rest counted.
A report that says what it did **not** do is much harder to close as "not a vulnerability".

### L-A-SIBLING-AS-CONTROL-IS-A-STRENGTH,-NOT-A-WEAKNESS

When the sibling application behaves correctly, say so **in the report** and name the
difference — the manager portal's relative `Location` versus the admin portal's absolute
one; the admin bundle's `pk_` credential versus the customer bundle's absence of it. A
triager reading "this app does X, the sibling app does not" sees a precise, fixable defect;
a triager reading "the platform does X" sees a vague claim they must scope themselves.

### L-THE-CONTRACT-AS-THE-DEFENDANT -- let the service argue for itself

The most persuasive access-control report is one where **the service documents the check it
failed to apply**. Here the service's own OpenAPI declared `401 "The user is not logged
in"` on 18 routes, and the artifact routes answered `200` with a 379 MB archive of the
company's internal fork. The report's lead sentence needs no interpretation:

> The service's own contract documents a `401` on this route. The route answers `200`.

This is stronger than an inferred misconfiguration because it forecloses the two objections
that close reports: "the endpoint was intended to be public" (no -- the contract says
otherwise) and "there is no impact" (the download is real, and the content is proven to be
the company's own code, not an upstream open-source release).

Then **bound the claim with the refusals**: the write route answers `405`, the data route
answers `401 Incorrect API key`, the scope-limited proxy answers `403 ... Allowed scopes:
['@aie']`. Naming the controls you found turns "the service is wide open" into "these two
routes are open and here is the fix", which is what a triager can act on.

### L-A-LIST-OF-LIVE-IDENTIFIERS-IS-NOT-A-ROSTER

The report that reads "a page lists 2,900 identity providers" is a Low. The report that
reads "a page lists 2,900 **live** identity-provider registrations -- nine of them named
after individuals -- and **every tenant's client accepts every one of them**" is a High,
and the difference is three measurements:

* the **live check** on an item from the list (303 vs 200 vs 400),
* the **individual check** on the names (a person's name is not a company),
* the **two-tenant check** (the list is identical, so the boundary is absent).

Put all three in the harness as PASS/FAIL checks and quote their numbers in the report.
The triager is reading a measurement, not a story.

### L-ARTIFACT-CREDENTIALS -- the registry, the chart, and the `| default`

**A credential published inside a distributed artifact is a stronger finding than one
leaked in a public repo**, because the organisation *chose* to distribute it and every
consumer inherits it. Three patterns to hunt:

1. **The `| default` in a Helm chart** -- `{{ .Values.x.key | default "<literal>" }}`. The
   default is the *normal* path; the override is the exception. A chart with a credential
   default leaks on every pull.
2. **The literal in a deployment template** -- `value: "<literal>"` next to a
   `valueFrom.secretKeyRef` that was available two lines above and simply not used.
3. **The `.git/config` inside an image** -- a CI token in the remote URL.

Severity discipline: a key that only reaches a **billable third-party API** is a quota /
billing finding, not a data breach -- score it on what you measured and say so. A key that
reaches **data** is a different report. Always **map the scope with a dead-key control**,
and **never exhaust the victim's quota** to prove the impact.

### L-DEAD-CONTROL -- one made-up credential per probe, in the same run

Every credential claim carries a control that is *the same shape but wrong*: a made-up API
key, a made-up token, a made-up project id. If the control's answer equals the credential's
answer, the credential is dead and the finding is closed -- **publish the negative**. The
control is also what turns a list endpoint into a verdict: a `200` from a public list says
nothing, while the *difference* between the credential and the control on a **private**
resource path says everything.

### L-CHART-COMMENT-IS-A-CLAIM -- measure, do not quote

Documentation about a credential's scope is a **hypothesis**. Quote the measurement.

### L-RECORD-INTEGRITY -- the report is not the deliverable until the index agrees with it

A finding is not delivered until **every** record names it: the batch index, the validation
record, the hunting checklist, the session summary, the memory file and the skill lessons.
That is six writes, usually in one script -- and one script writing six files is where a
silent overwrite hides.

**Never share one path variable across the writes.** Use a distinct name per target, print
the absolute path and the byte count after each write, and **read each file back** to
confirm the marker is present. A write that leaves the byte count unchanged is a failure,
not a no-op.

And if a record file is destroyed anyway: **the session transcript holds every `Write` and
every `Edit`**, so it can be replayed exactly -- the rows are literals inside the script
bodies, and the prose is the `Edit` new_strings.

### L-READ-BEFORE-WRITE -- opening a file for writing in the same expression that reads it DESTROYS the file

This destroyed a 200 KB hunting checklist **twice in one session**, and it is a one-character
mistake:

```python
# WRONG -- the write handle opens FIRST, so the file is TRUNCATED TO ZERO
#         before the read on the right-hand side ever runs.  The read returns "".
io.open(P, 'w').write(io.open(P).read() + NEW_BLOCK)

# RIGHT -- read into a variable, then write once
body = io.open(P).read()
io.open(P, 'w').write(body.rstrip() + '\n' + NEW_BLOCK)
```

Python evaluates the **method-call receiver before the argument**, so `open(P,'w')` has
already truncated the file by the time the argument is evaluated. The symptom is
deceptively quiet: the script prints a success message and the file is now a few kilobytes
of the tail.

The rules that prevent it:

1. **Read into a named variable first, always** -- never read a file inside the expression
   that writes it.
2. **Print the byte count BEFORE and AFTER every write**, and treat a *shrinking* file as a
   failure, not a no-op.
3. **Keep a copy of every record file you are appending to** (`copy.md`) in the working
   directory, and restore from it rather than re-deriving the content from the transcript.
   Recovery from the transcript works, but it costs an hour; a copy costs one `cp`.
4. When you append a block whose text lives in a **record script**, extract that literal
   from the script (it is a triple-quoted string) rather than re-typing it -- then the
   script and the file can never drift apart.

The tell that you have the bug: the file's size drops to roughly the size of the block you
were adding.

## 2026-11-29 — the WAF-bypass lessons from an estate-wide sweep that found ZERO bypasses

_First seen on the page bountyforge._

**A 8 624-request sweep over 46 hosts with 15-19 canonicalisation variants found ZERO real
bypasses — and every false positive had a NAMED CAUSE, which is the reusable part.**

**1. THE VERDICT IS THE BODY, AND IT must CARRY WHAT THE PATH PROMISED.** Three answers that are
**not** bypasses, each with the reason a triager will use:
  * **the edge's own 400/404** — the edge rejected the malformed path EARLIER IN THE PIPELINE.
    **The gate did not open; the request never reached the thing behind it.**
  * **the upstream's 502** — the request reached the application and the application FAILED.
    **Still no content. A 502 is a signal to chase, not a finding.**
  * **the application's own 404** — **the edge rule WAS bypassed and the app WAS reached**, but if
    the thing you wanted is not there (the realm name is **not case-folded**), **the console was
    not reached and there is no finding.**

**2. THE MODERN PRODUCT MAY ALREADY HAVE FIXED THE TRICK YOU ARE ABOUT TO WRITE A REPORT ON.**
Keycloak deployments that validate their own request path answer:
`{"error":"invalidCharacter","error_description":"Request path contains invalid character ';'"}`
and `{"error":"missingNormalization","error_description":"Request path not normalized"}`.
**So the classic "matrix parameter bypasses the deny rule" finding is DEAD on every deployment
that validates its own path — and the modern deployments are the majority. CHECK THE DEPLOYMENT
GENERATION BEFORE YOU BUILD A REPORT ON A CANONICALISATION TRICK, AND SAY IN THE REPORT WHICH
DEPLOYMENTS STILL CARRY THE OLD BEHAVIOUR.**

**3. FOLLOW THE REDIRECT, AND A REDIRECT BACK TO THE BLOCKED PATH IS NOT A BYPASS.** **A 3xx IS
A STEP IN THE FLOW, NOT THE END.** The dot-segment forms answered `302` with an empty body
pointing back at the canonical (blocked) path — **and following it returns the same 403.** **A
harness that compares only the FIRST response counts two "bypasses" that are in fact the edge
normalising the request and then blocking it.**

**4. A SIGNAL THAT DOES NOT REPRODUCE IS NOT A SIGNAL.** The single anomaly in that sweep — a
backslash form answering `502` where the control answered `403` — **became a consistent `403` on
the re-run: transient upstream flakiness.** **Re-run every anomaly at least twice, on a different
connection, before it is allowed to become a lead.** **A one-shot 502/503/timeout is the most
common false positive in edge-rule work.**

**5. THE HOST-HEADER FORM, WHICH THE WAF TABLES USUALLY OMIT — AND WHICH IS HARDER TO SEE BECAUSE
THE EDGE ANSWERS THE SAME WAY.** A client-supplied `X-Forwarded-Host` can reach the application's
own redirect target. **THE VERDICT must SURVIVE THREE FALSE POSITIVES:** a page that **dumps the
request headers** (so the marker must be **the HOST of a URL**, not an attribute or a parameter —
**an attribute pattern matches the header dump and manufactures a finding**) · a page that
**already contains the string** (so a **control** request with no header must not contain the
marker) · a signal that **reproduces once** (so **two distinct markers**). **AND MARK WITH AN
RFC 2606 `.invalid` NAME**, so nothing is ever sent to a third party.

## 2026 learning — source/CI archive extraction is an attack surface

_First seen on the page bug_bounty._

During repository and CI-action audits, trace every `git archive`, `tar::Archive::unpack`, `shutil.unpack_archive`, `unzip`, or equivalent extraction path. If reviewed content can contain symlinks or hard links, test a mode-`120000` relative link that escapes the destination and have a harmless fake consumer read it. Destination-path checks alone do not constrain link targets. Report only the proven file-read boundary; do not escalate it to RCE without code execution.

## Field learnings — 2026-12-12 (Dutch government NCSC-NL CVD)

_First seen on the page bug_bounty._

- **Government register scope is per-host, not per-wildcard.** The Rijksoverheid register lists 1,721 exact hostnames. A `www.` entry does not authorize `ingelogd.` or `api.` siblings. Check the register before touching any subdomain; the policy also says non-central-government owners must be contacted first.
- **Provider-fronted takeover false positives.** Subzy/subjack hits on Pleio, Azure App Gateway (`cloudapp.azure.com`), and GitHub Pages are mostly false positives. Verify: DoH CNAME -> provider; fetch the CNAME target root; compare the provider 404 body. A live org's GitHub Pages 404 is normal project-page behavior, not a claimable user site.
- **Hasura GraphQL triage.** Introspection enabled with anonymous `select` is not a finding by itself. Test `/v1/metadata` (`export_metadata`) and `/v2/query` (`run_sql`) with no `x-hasura-admin-secret`: `access-denied : admin only` means the admin plane is closed. Public content tables (stories, vacancies, FAQ) are public-by-design.
- **Liferay triage.** `/api/jsonws` returning 200 with `location.href='/'` is the disabled-portal redirect, not exposed jsonws. `/o/js_bundle_config` and `/o/js_loader_config` are normal static config. Don't report.
- **JustitieConnect object API.** `GET /api/v2/<app>/object/<type>/` serves public content types without auth (`configuratie`, `teksten`, `biblioFaqs`). The private portal lives on a separate `ingelogd.` host; if that host is not in scope, do not test it.
- **Drupal theme debug** (`THEME DEBUG` comments on 404) reveals template names/paths but has no confidentiality/integrity impact — hygiene, not reportable under most CVD policies.
- **CCBR / AVG registers.** Search forms that require surname + DOB may enforce only client-side; server-side antiforgery (double-submit cookie mirrored to `__RequestVerificationToken`) blocks naive replay. Do not attempt wildcard/surname-only searches against real people's data; one dummy query is enough to map the API.
- **Angular/React SPA API mapping.** Read the bundle for `apiPrefix`, `runtime-config.json`, and literal `/api/` paths; then send single GETs. Public reference APIs (NZa product data, WOZ values, BAG) are intended public — impact requires an auth/data boundary, not just an open endpoint.
- **Playground ≠ introspection.** A GraphQL Playground page at `/graphql` is not a finding. POST `{__schema{queryType{name}}}` once; `introspection is disabled` plus a Django-403 on `/api/graphql` closes the surface. Do not Dictionary-attack field names.
- **Upload forms and CAPTCHA.** Scan the form page's JS for `/captcha/refresh/` and `id_captcha_` before planning a file-upload test. A CAPTCHA-gated upload is out of bounds under most CVD policies; close it instead of crafting bypasses.
- **Sequential download endpoints need an ownership decision.** `document_download.php?type=upload&id=N` on a foundation-owned portal is out of bounds even when the host is in a government register; check the footer/contact domain first and route to the owner.
- **ASP.NET WCF bootstrap calls.** `AuthenticatieService.svc/getConfigSettings` and `getCurrentUser` are common anonymous bootstrap endpoints. They usually disclose only IdP flags and an `IsAuthenticated:false` placeholder — verify fields before escalating.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page bug_chaining._

**For this skill specifically:** chain steps are only chain steps once each link is *completed and shown*. A
step you could not finish because of network egress, a vendor attestation, or a device requirement belongs in a
"what remains" paragraph, never in the impact section.

## TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (triPica / multi-tenant SaaS API)

_First seen on the page bug_chaining._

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

## L17 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

_First seen on the page bug_chaining._

### L18 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

### L19 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

### L20 - File the control-plane write you proved, not the downstream impact you assume

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page bug_report_writer._

**Where the identity travels is a separate axis from what the identity is.** A server may read the subject id from a
raw HTTP header while the shipped client sends the same value as a query parameter (or the reverse). Test the value
in every plausible carrier — header, query, body, path — before concluding an endpoint is closed. Copying the
client's request shape is not the same as reproducing what the server actually reads.

**Then check the CLIENT's carrier too, and write both into the report.** A report that says "the server honours the
header" and leaves the client's shape unstated invites a reviewer to open the APK, find the client uses something
else, and discount the whole submission. Prove the client's carrier from the decompiled source (on Android, identify
the obfuscated Retrofit annotation: `@Header` carries member `allowUnsafeNonAsciiValues`, `@Query` carries
`encoded()`; the obfuscated `RequestFactory` dispatch order is upstream Retrofit's
`@Url→@Path→@Query→@QueryName→@QueryMap→@Header→@HeaderMap→@Field→@FieldMap→@Part→@PartMap→@Body`), then state
plainly which carrier the client uses. **If the two match, say so in the Impact section** — the exploit request is
then the app's own request with a different id in it, and "our client does it differently" is not available to the
vendor. If the two differ, say that too, and explain why the request still works.

**A carrier differential in the report needs four rows, not two.** "header → 200, query → 401" is dismissible. Add:
the query form against a subject that was already registered by the first row (**must fail at identity resolution,
never reach the "already exists" check**) and the header form against the *query-target* subject (**must succeed,
proving the rejected form had no side effect**). That pair is what makes the claim "the query string is not an
alternative transport" instead of "the query string failed once".

**Quote the target's own error vocabulary.** When the app ships an enum mapping opaque server codes
(a vendor-specific `ERR_IAM_1xx_xxx`) to its own journey-node names (`CustomerAlreadyRegistered`), quote it. It converts an
unexplained error string into a citation-grade statement of what the server was doing, and it is the fastest way to
name a failure precisely instead of guessing.

**For this skill specifically:** put the carrier matrix in the Evidence section (header vs query vs
body), show the fresh-jar control, and keep the "not claimed" paragraph verbatim — a triager who sees an honest
boundary keeps reading; one who sees an inflated chain stops there.

**If you correct a report after delivering it, re-deliver it and mark it as superseding.** Say which file it
replaces and what changed, in the message preamble. And when you fix a factual claim in a *shipped* artifact, fix
it in **every** artifact that carries the claim — the report, the findings register, the notes, the session
checklist — or the next session will read the stale one and re-derive the wrong version. A mechanical cross-verifier
script (cited-file-exists / no-orphan-files / no-stale-values-without-a-marker) makes this cheap to verify.

## L-DELIVER - Know the delivery channel's limits before you send

_First seen on the page bug_report_writer._

Discord webhooks: message content **max 2000 characters** (`400 "Must be 2000 or fewer in
length."`) and **max 10 attachments** per message (`30015`). Split a long headline into paragraphs
of at most 1900 characters, post the attachments in separate messages, and check every response
code (`204` accepted, `200` ok). Never treat a `4xx` as sent - re-post the failed chunk and confirm
it.

## L-INERT - "the second identity field is inert" needs both halves proven

_First seen on the page bug_report_writer._

## L1 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

_First seen on the page bug_report_writer._

### L2 - File the control-plane write you proved, not the downstream impact you assume

## General lessons (2026-11-08, sixth block - the commands must do what the prose says, and the matrix must be read right)

_First seen on the page bug_report_writer._

### L-CLAIMMATCH - every command in the report must do what the report says it does

A report that asserts *"every request above carries the programme's mandated
`User-Agent` suffix"* while its 29 `curl` commands send no `User-Agent` at
all is a **report defect**, not a cosmetic one. A triager who copy-pastes the
command sends curl's default UA, gets a different-looking request in their
proxy, and discounts the whole reproduction.

The defence is mechanical, not editorial:

1. **Generate the copy-paste artefact from the report.** Write a small builder
   that reads the report, extracts every fenced block containing a `curl`, and
   writes (a) a Markdown list of the steps and (b) one runnable shell script.
   The copy then cannot drift from the report - and a step that sends no
   request is emitted **flagged**, never silently dropped.
2. **Assert the properties in your gate.** "Every curl block defines the UA and
   every curl carries the header" is a checkable assertion. Fold it into the
   same gate that already checks cited paths exist, the template order, the
   banned phrases and the CVSS vector - a gate that only runs at the end finds
   the defect too late to matter.
3. **Verify the shell syntax with a real `bash -n`.** On Windows, a Python
   `subprocess` call to `bash` cannot resolve the interpreter and reports
   **every** block as a syntax error - a false alarm that reads like a broken
   report. Write the blocks to `.sh` files and loop `bash -n` from Git Bash.
4. **Keep the working files in step order.** The steps share files in the
   working directory (`resp1.json` -> `payload.json` -> `step4_body.json`).
   Say so in the deliverable: *run them in order, from a clean directory*.

### L-ONESHOTMATRIX - a matrix of identical errors is one verdict plus noise, not N verdicts

When a challenge is one-shot per identity, the **second and later attempts are
never evaluated** - they fail a parse/consumption check and return the same
error as a malformed payload. A matrix that reports *"5 variants x
`401 invalid_challenge`"* has measured **one** verdict and four artefacts.

Two rules:

* **One fresh synthetic account per attempt.** If the matrix is N variants, it
  needs N accounts. Anything less and rows 2..N are noise.
* **Read the matrix for the odd row.** If four variants return
  `invalid_challenge` and one returns `200`, the *first* attempt carried the
  real verdict. Reading that matrix as "the payload is wrong" ships a
  materially false claim - and it is the kind that a triager cannot detect,
  because the report looks internally consistent.

Corollary for the report: if a matrix exists in the evidence, **state the
attempt order and say which attempt carried the verdict**. A reviewer cannot
reconstruct that from a table of statuses.

### L-EXTENSIONBUNDLE - a payload's "obviously required" part may be a subset of what is required

When a signed blob carries a bundle of extensions, building the *capture*
subset is the obvious first attempt and it fails with a generic error, because
the signed digest covers the **whole** bundle. The client appends device-state
extensions after the capture ones, in a fixed insertion order; a shorter bundle
produces a mismatched digest and the signature check fails.

Build the variant matrix **one field at a time**: correct-identifier +
full-bundle / correct-identifier + subset / wrong-identifier + full-bundle.
The arm that flips to `200` names the culprit, and the arm that stays `200`
with everything else changed tells you what the server does not check - which
is itself reportable.

The same discipline applies to any server-advertised identifier list: **the
list the server accepts is not the list the client can produce.** Cross-check
the accepted set against what the shipped client can actually construct, and
say so - it is a finding about the client's reach, not a guess about the
server.

### L-GENERATE - the deliverable is an output, not a document

The copy-paste artefact, the findings register, the checklist and the report
are four views of one set of claims. Maintaining them by hand guarantees they
disagree. Generate the mechanical ones (the command list, the evidence map)
from the source, and keep the gate pointed at every one of them so a
disagreement fails loudly instead of shipping.

## Evidence discipline — the two lessons that keep a session's own machinery from eating its evidence (added 2026-11-09)

_First seen on the page bug_report_writer._

### L-HARVEST - a credential with a short lifetime is harvested, never pasted

Access tokens, id tokens, one-time authorization codes and session cookies expire in
minutes. A value pasted into a chat transcript, a note, a ticket or a command line is a
**dead value** the moment it is written down: the reviewer arrives hours later, pastes
it, and gets a 401 that looks like a broken exploit.

**Harvest it instead.** Ship an environment file that reads the values out of the files
the run itself wrote (`tokens.json`, `resp*.json`, the response headers), exports them
under the names the reproduction uses, and prints how long they have left. The reviewer's
first command becomes `source env.sh`, not "find the token in the transcript". If there is
no run to harvest from, the file says so and names the command that produces one.

Two rules make it work:

* **Name the credentials apart.** A run that produces a *taken* token and the *account's
  own* token must export them under different names (`ACCESS` vs `OWNER_ACCESS`). Two
  variables that look alike in a write-up are one confused reviewer and one wrong claim.
* **Offer the refresh.** The env file should carry a function that re-runs the chain and
  re-harvests, because the token will have expired by the time it is used.

Report the harvest mechanism as part of the reproduction, not as a convenience: "every
command below runs as-is against the environment this file sets" is a stronger sentence
than "replace `<token>` with your own".

### L-IMPORT - an import is not a run, and a duplicated module is N modules

**A module must never open an evidence file for writing at import time.** The pattern

    LOGF = open(r"...\evidence.log", "w", encoding="utf-8")

at module scope truncates the file the moment *anything* imports it. If a helper anywhere
in the project imports that module - and a payload builder three directories away does -
then running an unrelated command silently destroys the evidence, and nothing in the output
says so. It surfaces later as a 0-byte file in the archive, or worse, as an empty log that
still "exists" and passes an existence check.

Fix it at the source: open the log **lazily**, and truncate it in `main()` so a real run
still starts fresh while an import leaves the file untouched. Then prove the fix with the
action that used to break it - re-run the whole workflow, and check the log's size
afterwards. An import-based test proves less than the real run does.

**And when the module is duplicated, a fix applied to one copy fixes only that copy.**
Every dated evidence directory carries its own copy of the tooling so the bundle is
self-contained. The script a workflow actually imports is usually the copy **beside it**,
not the one at the project root - so a root-only fix looks complete, passes review, and the
log empties again an hour later. Before patching, find every copy:

    grep -rl "the offending line" _analysis/

patch the list, not the first hit, and make the patcher refuse to touch a file that is
already fixed so it can be re-run safely.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page dependency_confusion._

**For this skill specifically:** package-manifest lookups are commonly fronted by a gateway filter — an empty-body
`403` on a name you know exists is a filter, not a negative result.

## L-STORE - Prune only what no finding cites

_First seen on the page dependency_confusion._

Long hunts accumulate bulk. When you delete from an evidence tree (decompile, capture corpus,
logs), remove **third-party boilerplate** - framework runtimes, stdlib, bundled vendor SDKs - and
keep (a) every target package, (b) every SDK referenced by a finding, (c) every raw artefact the
report cites. Verify the cited paths still resolve **after** pruning, and keep every drive above
its floor.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page graphunt._

**For this skill specifically:** GraphQL op-discovery must include fields the *client never selects* — an
unselected field on a public collection is a common leak; and a GraphQL `400 UNKNOWN_ERROR` means the request
reached the backend (useful) while `MISSING_AUTH_HEADERS` means it did not.

## The P1-phase lessons, part 2 (2026-12-01) -- the count, the owner, the library, the hosted UI

_First seen on the page hunt_api_misconfig._

**The page size is not the count.** A list that answers with a `statistics` block
(`{"pageSize": 5}`) and a `next` link has given you **one page**. A filed report's "5 objects"
was the **default page size**; the paged read showed **21 objects across 15 other principals**,
which made the prior report's own "**the lists are empty**" disclaimer false -- and correcting a
filed report's premise is a finding.

**The ownership filter is a per-person lookup.** `?owner=<email>` returns **that person's**
objects; the controls are the attacker's own address (**0**) and an address that does not exist
(**0**). A real address returning rows is an account-existence oracle over the directory.

**The role name states the intended scope.** `ROLE_..._OWN_ADMIN` means own-scoped; if the list
endpoint returns other principals' objects anyway, the defect is that the endpoint does not apply
the scope the role already implies -- a one-line, precise fix.

**A parameter name found in JavaScript is not a parameter.** Measured false positives: `file` in
the `xlsx` writer and in **wow.js**, `device_id` in the **Countly SDK**, `xml`/`url` as **Vuetify**
component props. A candidate parameter counts only when it is tied to a **request construction**.

**A literal string check on an obfuscated bundle is a false negative.** Obfuscator-style bundles
hide the credential in a rotated string array + custom-alphabet base64 + RC4. Decode it -- that
decode *is* the proof that no secret is needed.

**An `app_key` is a public identifier, not a credential.** Issue the same request **with and
without** it: identical answers mean it changes nothing.

**Your own malformed request is a void.** An IdP's hosted UI answers 400 until the full parameter
set is supplied; the corrected shape answers 200. And the hosted UI's own "Create account" link is
the cheapest proof of whether self-registration is enabled.

**A bare HTML 403 is the edge, not the application.** A structured JSON error is the app's own
verdict; a generic `403 Forbidden` page is a filter rejection that says nothing either way.

The full lesson set is in `lessons-2026-12-01-the-p1-phase-part-2-lessons.md` in this skill folder. The ids:

`L-PAGINATION`, `L-CANONICALHOST`, `L-COUNTDIFF`, `L-OWNERSTR`, `L-OWNERPIVOT`, `L-OWNSCOPE`, `L-OBFUSCATED`, `L-LIBPARAM`, `L-PUBLICID`, `L-SCOPEBOUND`, `L-SAMESPREAD`, `L-CONTROLVOID`, `L-HOSTEDUI`, `L-EDGEDENY`, `L-COUNTPROOF`

<!-- 2026-12 P1-PHASE PART-3 LESSONS -->

## The P1-phase lessons, part 3 (2026-12-01) -- the OAuth route, the cookie, the IdP, the agent's gap

_First seen on the page hunt_api_misconfig._

**The trailing-slash form of the same path is the perfect control.** `/login/callback` and
`/login/callback/` are the same application, the same host, the same client_id, the same
redirect_uri, one character apart -- so when they differ, the difference is a **choice on that
route**, not a routing artefact. Pair it with a sibling route that emits the parameters
correctly and the omission becomes a fixable root cause.

**The error-text order reveals what a callback checks.** `?code=X` -> 400, `?code=X&state=` -> 400,
`?code=X&state=anything` -> 401: the callback requires a **non-empty** `state` and then fails on
the code. It checks the **presence** of a `state`, never its value -- and an application that never
issued one has nothing to compare against, so the CSRF binding is **structurally absent**.

**Rule out the cookie-based binding before claiming the parameter is missing.** An app that omits
the OAuth `state` may set a `signature` cookie instead. Test the app's own cookie, its
percent-decoded form, a wrong one and none, against the cookie-less control: if none differs, the
cookie does not participate. (And a cookie value is only the part **before the first `;`** --
sending the attributes makes the test silently prove nothing.)

**Ask the IdP whether it cares.** Compare the client's own stateless authorize URL against the
same URL **plus** a state **plus** a PKCE challenge. If both are accepted identically, the
omission is entirely the application's. The IdP's first gate is usually a **session cookie** --
without it every form answers "cookie not found", which is a void, not a verdict.

**One void cell is reported as a void** -- not averaged in, not dropped silently, and not turned
into a second finding.

**An undemonstrated impact is stated in three places:** the severity line, a "why it is not rated
higher" section, and a "not claimed" list.

**A subagent's candidate is a hypothesis, and its matrix holds the gap.** Re-measure it yourself,
then ask **"what did it never try?"** -- here the callback matrix was entirely cookie-less, and
that untried case was the one alternative that would have refuted the finding.

The full lesson set is in `lessons-2026-12-01-the-p1-phase-part-3-lessons.md` in this skill folder. The ids:

`L-SIBROUTE`, `L-STATEPRESENCE`, `L-SIGCOOKIE`, `L-COOKIEATTR`, `L-IDPACCEPTS`, `L-VOIDREPORTED`, `L-BOUNDARYSTATED`, `L-AGENTADJUDICATION`

<!-- 2026-12 P1-PHASE PART-4 LESSONS -->

## The P1-phase lessons, part 4 (2026-12-01) -- the config block, the generated client, the exact path

_First seen on the page hunt_api_misconfig._

**The runtime config object is the app-s own map of itself.** A Vite build bakes its environment
into the bundle as ONE literal object, and it answers, without a single guess: the app-s own
first-party API base (the path an endpoint list does not contain), the identity provider-s realm,
the SPA-s client id, every feature flag, and the third-party keys. Find it by the ASSIGNMENT and
read that whole region -- it is often the only place the backend base appears, because the rest
of the bundle reaches it through a getter. **An application whose API base is in no endpoint list
is not an application with no API -- it is an application whose API was never looked up.**

**A generated API client enumerates the whole surface in one readable run.** One line per method,
each naming the path, the method and the body shape -- so it is complete, method-accurate,
body-typed, and it shows **which segment is the identifier** (the template literal /api/customer/${t}
names the customer id, i.e. the tenant scope). Read the region; do not reduce it to a set of strings.

**Probe the application-s own paths, not a guessed plural.** A sweep that guesses tries
/api/customers; the app calls /api/customer. And note the trailing slash: GET /backend is the SPA
catch-all, GET /backend/ is the API. That difference must not be flattened.

**A client-side boolean in the user slice is an authorisation surface, until proven otherwise** --
and when no token is obtainable, it is a LEAD WITH ITS REASON, not a finding.

**"No account" is a measurement.** The registration endpoint (200 = enabled, 400 = not), the
direct-access grant-s error text (invalid_grant = it ran, unauthorized_client = it is off,
invalid_client = that client does not exist here), and the master realm-s admin-cli grant. When
all three are closed, the whole authenticated class is a measured VOID -- not a gap.

**Two third-party credentials in one bundle must be judged separately.** A Mapbox pk. token whose
own metadata says usage:pk, and whose account lists answer 404, is a public identifier (VOID); a
tile-server key is judged by the service-s own answer with and without it. And a token published
BY AN IN-SCOPE APPLICATION for the purpose of being sent to a third-party API is probed by making
the application-s own outbound call -- read-only, the app-s own value, no state changed.

The full lesson set is in `lessons-2026-12-01-the-p1-phase-part-4-lessons.md` in this skill folder. The ids:

`L-CONFIGBLOCK`, `L-GENERATEDCLIENT`, `L-EXACTPATH`, `L-FLAGNOTENFORCED`, `L-SELFREGOFF`

<!-- 2026-12 P1-PHASE PART-5 LESSONS -->

## The P1-phase lessons, part 5 (2026-12-01) -- the search API, the company key, the client-side minimum

_First seen on the page hunt_api_misconfig._

**A client-side minimum is not a server-side minimum.** A search UI that refuses to fire below
three characters has two rules and only one of them is on the server -- so a ONE-character query
returns the whole matched corpus (90 documents, 628 585 bytes) with their full text, while the
client never makes that request. **Every limit the UI enforces is a limit to re-check at the API.**

**A parameter that names a tenant is a tenant pivot.** The component read it straight off the page
(`dataset.company`), so `category` IS the company -- and the API served TWO companies from one index
(two 200s, five 404s). **The server validates the category against a list; the list simply contains
every tenant.** The fix is one line: refuse every category except the deployment's own.

**The index may be a view of the published pages, and then it is not a finding** -- so the BROWSER
leg is mandatory for a client-rendered site (a GET answers 200 with a shell and the content arrives
by script).

**The disclosure is "the API is the only route", and it needs three things**: the API's own text
(verbatim, for an exact comparison), the rendered DOM of the document page on EVERY candidate URL
(including the page's own link, the trailing-slash and double-slash variants), **and THE CONTROL** --
the same browser, the same technique, the same host, one page later, on the host's OWN tenant's
document, which must render with its text present. **Without the control, "the page was empty" could
just mean "the browser did not render anything".**

**An integrity check must compare the right set of rows.** A file holding six rows (four candidate
URLs, an index page and a control) breaks a `len(rows) == 4` check, and a `max(bytes)` over all rows
compares the control against itself. **Split the rows by role first.**

**A name-space probe is a fixed list, never a loop** -- derived from the target's own naming -- and
the non-existent names are the control that proves the server is VALIDATING the parameter rather
than ignoring it.

The full lesson set is in `lessons-2026-12-01-the-p1-phase-part-5-lessons.md` in this skill folder. The ids:

`L-QUERYMINIMUM`, `L-CATEGORYPIVOT`, `L-SEARCHISPUBLIC`, `L-SEARCHONLYWAY`, `L-ROWSPLIT`, `L-FIXEDLIST`

<!-- 2026-12 P1-PHASE PART-6 LESSONS -->

## The P1-phase lessons, part 6 (2026-12-01) -- the redirect_uri validation, the cross-client control, and the harness that must be able to say "unvalidated"

_First seen on the page hunt_api_misconfig._

**The control must be a DIFFERENT CLIENT ON THE SAME ENDPOINT.** A `200` login page is what a
VALID request also produces, so one request against the subject proves nothing. The control is the
same realm, the same server, the same endpoint, the same request shape -- **only the `client_id`
changes** -- and it is a client whose registered URI you know: the built-in `account` client
**refuses** a bogus URI with a `400 "Invalid parameter: redirect_uri"`, while the subject client
**accepts** it. **And the control needs its own control**: the same `account` client with **its own**
registered URI must return the login page, or the `400` could be a broken probe.

**A permissive answer is only a finding when a near-identical request to a near-identical object is
refused.** The same shape as the existence control for a file read and the null control for an
injection pair. **One control, three classes.**

**A redirect-following client turns a `302` into a silent void.** `urllib.request.urlopen` follows
redirects by default, so a `302` to a host that does not resolve surfaces as **status 0** -- which
reads as "the endpoint is broken" and is really "your client followed the redirect" -- and the
request **leaves for the target**, which may be out of scope. Use an opener that refuses to follow:
`redirect_request` returns `None`. **Then every 3xx is data**: the `Location` is read and never
traversed, and **a `302` is a finding-shaped answer -- the redirect target is the payload.**

**The error text is not always in the body.** A `302` has an EMPTY body, so the message lives in the
`Location` header (`error_description=Missing+parameter%3A+code_challenge_method`). Search
`body + location`. And when the body is an HTML error page, **extract the message from the RENDERED
TEXT** -- a themed page puts it in a `<p>`, an attribute or a `<title>`, and the German theme says
*"Ungültiger Parameter: redirect_uri"* where the English one says *"Invalid parameter:
redirect_uri"*.

**The same page has different markers on different realms.** `passkeys.ftl` in one theme,
`kc-form-login` in another, `id="username"` in a third -- a detector that checks ONE marker
produces a false negative on a sibling realm, which reads exactly like "that one is fine". Detect
with several.

**A zero-printing harness must be proven able to print the positive.** "0 unvalidated clients" is
worthless until the same harness says the opposite on a case where the answer is KNOWN -- here
another report's already-filed finding: a second client, on the same identity provider, in a sibling
realm, already proved to accept any `redirect_uri`. **Every zero a harness prints must be backed by
a run of the same harness on a known-positive.**

**A token endpoint is a client-existence oracle, so a fixed list becomes an inventory.** A Keycloak
token endpoint answers `invalid_client` (the client does not exist), `unauthorized_client` (it
exists, the grant is not allowed) or `invalid_grant` (it exists and the grant ran). So a **fixed
list** of candidate client ids becomes a real client inventory without admin access -- and only the
clients that pass the existence test need the second, more expensive probe.

The full lesson set is in `lessons-2026-12-01-the-p1-phase-part-6-lessons.md` in this skill folder. The ids:

`L-CROSSCLIENTCONTROL`, `L-LOGINPAGEISNOTVERDICT`, `L-NOREDIRECT`, `L-ERRLOCATION`, `L-THEMEDETECT`, `L-POSITIVECONTROL`, `L-TOKENASEXISTENCEORACLE`

<!-- 2026-12 P1-PHASE PART-7 LESSONS -->

## The P1-phase lessons, part 7 (2026-12-01) -- the two-stage session, the rate limiter as a state changer, and the app's own CSRF flow

_First seen on the page hunt_api_misconfig._

**A `200` on the session route is not an authenticated session.** A login that answers `204` and
sets a cookie may only set a **validation session** (user id only) while every data route still
answers `401`. **Read the session-s own flags** (`is_authenticated`, `is_registered`, `role`,
`scope`) -- **not the status code** -- and **read the cookie names**, because they are the
architecture in one line.

**A `429` in one half of a pair voids the pair.** A differential measured across a server-state
change is not a differential: the first request answers `204`, the rate limiter fires, the second
answers `429` -- and the `429` reads exactly like "this address does not exist". **Measure the
limiter first, space the pair inside its window, INTERLEAVE it (A, B, A, B), and repeat it.** When
the window is longer than your time, the honest answer is a **VOID, not a negative**.

**The rate limiter tells you its own window.** A `429` with a `Retry-After: 504` is a measurement:
the limit is seven failed logins and an eight-minute window. And the decider for "is this endpoint
rate-limited?" is **the `429` itself** -- a lockout is a `401` with a lockout message and is a
DIFFERENT (and better) control. **The reportable defect is an endpoint with NO limit at all.**

**The app's own CSRF helper is the way past a global origin filter.** A filter that answers `403`
on EVERY `POST` proves nothing about the route. The application always ships its own way through:
**fetch the CSRF token, keep the cookies, send the token header and the `Origin`** -- and carry
**the same POST without the token** as the control.

**A bundle-s "parameters" are often a library-s option names** -- `html:` in select2 is a render
callback, `html`/`url` in DOMPurify are its configuration. **A candidate parameter counts only when
it is tied to a request construction.**

**An empty body to a REGISTRATION endpoint cannot create anything**, and its rejection names the
schema -- a free oracle. **And the registration route-s own payload is in the bundle**: read it,
do not guess it. **A field the client deliberately DROPS (here `affiliation`) is a field the server
must DERIVE** -- and that is where a mass-assignment test belongs.

The full lesson set is in `lessons-2026-12-01-the-p1-phase-part-7-lessons.md` in this skill folder. The ids:

`L-VALIDATIONSESSION`, `L-RATELIMITSTATE`, `L-RETRYAHEADER`, `L-RATELIMITDECIDER`, `L-APPCSREFFLOW`, `L-LIBPARAM`, `L-EMPTYBODYWRITE`

## The P1-phase verdict and gate lessons (2026-12-01)

_First seen on the page hunt_idor._

**Every verdict needs a CONTROL and a DOCUMENT — a status code alone is a hypothesis.**
The full lesson set is in `lessons-2026-12-01-the-p1-phase-verdict-and-gate-lessons.md` in this skill folder. The ids:

`L-BLOCKMARKDOWN`, `L-BROWSERNAV`, `L-BROWSERPATH`, `L-BUNDLESEAMWIDE`, `L-CARRIERNOTREAD`, `L-CERTSANNS`, `L-CONCATHOST`, `L-CONTROLACCEPT`, `L-CONTROLVOID`, `L-DUPHEADER`, `L-ERRCODE`, `L-HARNESSHANG`, `L-INCREMENTAL`, `L-JSDERIVE`, `L-MALFORMEDJAR`, `L-METHODMATRIX`, `L-NAMECAP`, `L-ORFAMILYGAP`, `L-PERCLIENT`, `L-PREFIXCHECK`, `L-RELATIVESRC`, `L-ROOTPATHVOID`, `L-SELFSET`, `L-STRICTPARAM`, `L-TENANTEXISTS`, `L-TENANTSCOPED`, `L-VERDICTBYTEXT`

<!-- 2026-12 P1-PHASE PART-2 LESSONS -->

## Estate-wide lessons (2026-11-29) — the host-header form, and the login-page distinction

_First seen on the page hunt_open_redirect._

**THE HOST-HEADER FORM OF AN OPEN REDIRECT IS NOT HARDER TO FIND THAN THE `?url=` FORM — AND IT
IS FAR MORE DANGEROUS, BECAUSE THE TARGET IS A LOGIN PAGE.**

**WHEN AN APPLICATION BUILDS A REDIRECT TARGET FROM A CLIENT-SUPPLIED HOST HEADER**
(`X-Forwarded-Host`, `X-Host`, `Forwarded: host=`, `X-Original-Host`, `X-Forwarded-Server`),
**THE CLIENT CHOOSES WHERE THE BROWSER GOES.** **IF THE REDIRECT TARGET IS THE APPLICATION'S OWN
LOGIN PATH, THAT IS A PHISHING PRIMITIVE — THE VICTIM CLICKS A TELEKOM URL AND ENDS UP ON THE
ATTACKER'S HOST, TYPING THEIR TELEKOM CREDENTIALS INTO THE ATTACKER'S COPY OF THE FORM.**

**THE PROOF THAT THE HOST PORTION IS THE CLIENT-SUPPLIED PART: THE APPLICATION'S OWN PORT IS
STILL IN THE URL.** An application that builds `scheme://<host>:<its own port><path>` leaves the
port alone — so **a changed host with an unchanged port can only mean the host was the client's.**
**And the scheme half is the same defect: `X-Forwarded-Proto: http` downgrades a redirect to
cleartext.**

**THREE FALSE POSITIVES, THREE RULES:**
  1. **A PAGE THAT DUMPS THE REQUEST HEADERS** (a debug page, an error page that echoes the
     request as JSON) reflects the marker and proves nothing. **THE MARKER must BE THE HOST OF
     A URL** — `http://MARK`, `https://MARK`, `//MARK`, `host=MARK`. **An attribute-or-parameter
     pattern matches the header dump and MANUFACTURES A FINDING.**
  2. **A PAGE THAT ALREADY CONTAINS THE STRING** — **the control** (the same request with no
     header) must not contain the marker.
  3. **A SIGNAL THAT REPRODUCES ONCE** — **two distinct markers**, and both must be followed.

**AND MARK WITH AN RFC 2606 `.invalid` NAME** — it can never resolve, so **nothing is ever sent to
a third party**, and the `Location` header alone proves the defect.

**AND CHECK THE BODY FOR A SECOND DELIVERY MECHANISM** — a `<meta http-equiv="refresh">` to the
attacker's host survives a client that ignores `Location`, so **a fix that patches only the
`Location` leaves the meta refresh live.**

**AND READ THE FAMILY.** The defect is usually per-application, so the siblings must be probed
too — **and the ones that do NOT carry it are recorded, so the boundary of the finding is known
rather than assumed.**

## Estate-wide lessons (2026-11-29) — the allow-list is a filter, not a close, and five traps

_First seen on the page hunt_sqli._

**A VALIDATOR IS NOT A SQLi CLOSE. A VALIDATOR IS A FILTER, AND FILTERS HAVE HOLES.** The
Status Dashboard v2 API (`status.otc-service.com`, 1 142 incidents unauthenticated) allow-list
validates all eight of its filters, and the matrix of holes below still has to be worked:

  1. **THE UNANCHORED-REGEX HOLE** -- if the value is accepted by a *substring* test rather than a
     whole-value test, **`status=resolved' OR '1'='1`** passes the validator **because the value
     CONTAINS `resolved`**. **This is the first payload, because it is the one that works on a
     plain enum check.**
  2. **THE COMMA-LIST HOLE** -- `type` is documented as *"a comma-separated list"*: if the
     validator splits and checks each element but the query builder joins the **raw** string, a
     second element carries the injection.
  3. **THE DUPLICATE-PARAMETER HOLE** -- **Gin's `c.Query("type")` READS THE FIRST VALUE AND
     `c.QueryArray("type")` READS THEM ALL**, so a request carrying the same parameter twice can
     have **the validator look at one value and the query use another**. **TRY BOTH ORDERS --
     WHICH ONE THE APPLICATION READS IS NOT KNOWN.**
  4. **THE ARITHMETIC HOLE** -- an integer validator that parses permissively accepts `2-1`,
     `2+0`, `2||1`.
  5. **THE ENUM-OF-STRINGS HOLE** -- an enum checked by a *search* rather than a *match* accepts a
     value that merely CONTAINS an allowed one.
  6. **THE ENCODING HOLE** -- `%27`, `%2527` (double-encoded), and the Unicode modifier apostrophe
     `U+02BC`: **a validator that decodes once and a query builder that decodes twice see
     different characters.** **THIS IS ALSO THE WAF BYPASS: A WAF THAT MATCHES THE RAW BYTES AND
     AN APPLICATION THAT DECODES ONCE ARE NOT LOOKING AT THE SAME STRING.**

**AND ON THIS HOST THE HOLES YIELDED NOTHING, AND THE REASON IS WORTH KNOWING: THE APPLICATION
READS THE *FIRST* VALUE FOR BOTH THE VALIDATION AND THE QUERY** (the record count with the
unvalidated second value was identical to the baseline in all 12 parameter positions -- the
tautology would have returned all 1 142 incidents, and it never did).

**THE FIVE TRAPS THIS HUNT PAID FOR IN ITS OWN HARNESSES -- EVERY ONE OF THEM MADE A FALSE
POSITIVE, AND EVERY ONE OF THEM IS NOW A RULE:**
  1. **A boolean pair is compared with ITS OWN OTHER HALF, never with the baseline** -- a
     *rejection* differs from the baseline, and a rejection is not a differential.
  2. **`j.get('data', [])` returns `0` for a missing key** -- so every error response read as
     "zero records" and the detector fired on the 400s. **A missing key must return `None`.**
  3. **The payload echo comes back RAW, URL-ENCODED and DOUBLE-ENCODED** -- remove all three, or
     every echo app is a finding.
  4. **The per-request identifiers** -- the AWS `RequestId`/`HostId`, the APIGateway `request_id`,
     the WAF's support ID, the TYPO3 error page's CSP nonce and `Request: <hex>`, the `nocache`
     timestamp. **A body that differs only by one of these is not a differential.**
  5. **The control must be the same path with a benign value of the same parameter, not the root**
     -- adding a parameter can change the page from 200 to 404, and then "the payload changed
     something" is meaningless.

**AND THE WAF QUESTION, WHICH IS THE OTHER HALF OF THE HUNT: A WAF THAT BLOCKS A PAYLOAD IS NOT
A FINDING; A WAF THAT BLOCKS THE PLAIN PAYLOAD AND PASSES AN OBFUSCATED ONE IS.** **The
verdict is the body: a 200 carrying the APPLICATION's content is a bypass; a 200 carrying ANOTHER
block page, a 404, a 500 or an empty body is the WAF's refusal wearing a different hat.**

**AND ONE MORE MEASUREMENT TRICK THAT MATTERS: AN INTEGER PATH PARAMETER IS NOT A STRING SINK.**
`/v2/events/1' OR '1'='1` -> **`400 {"errMsg":"strconv.ParseInt: parsing \"1' OR '1'='1\":
invalid syntax"}`** -- **and the error message NAMES THE PARSER, WHICH IS THE DISCRIMINATOR: A
`strconv.ParseInt` REFUSAL IS A VALIDATION, NOT A VULNERABILITY, AND IT MEANS THERE IS NO STRING
SINK IN THAT PATH AT ALL.**

## Cross-cutting lessons (2026-11-29 — the estate-wide SQLi screen, closed with proof)

_First seen on the page hunt_sqli._

### L-ECHOFORM — the echo's encoding list is never finished; use the FORM-INDEPENDENT test instead

The single largest source of false positives in a boolean-pair sweep is **an application that
echoes the query string back into its response.** You strip the echo, and the two halves stop
differing. **But the echo comes back in more encodings than any list anticipates**, because the
form depends on **how many times the value was decoded** AND on **whether the space became
`%20` or `+`**. Observed in one estate: raw, URL-encoded (`%20`), double-encoded (`%20`),
form-encoded (`+`), double-form-encoded (`+`), HTML-escaped (`&#39;`), JSON-escaped (`\'`), and
backslash-escaped.

**Do not keep extending the list. The list is never finished.**

**THE FORM-INDEPENDENT TEST.** **The two payloads of a boolean pair differ in exactly ONE
character** (`x' AND '1'='1` against `x' AND '1'='2`). **So: if the two response bodies differ
only in that character, the difference is the echo -- whatever encoding carries it.** Compare the
diff regions against the set of characters that differ between the two payloads; if every
differing region is confined to that set, it is an echo.

**The rule this replaced.** The first version looked for the literal text `'1'='1` inside the
diff region. **That produced 122 false survivors whose diff region was literally the character
`1` against the character `2`** -- the surrounding context was already equal, so the payload's
own text never appeared in the region at all.

### L-OBSERVER3 — a probe that returns status 0 for everything makes every candidate read as "identical"

**The most dangerous output a harness can produce is a clean zero.** A probe that raises on
every request returns an empty body; two empty bodies compare equal; equal halves mean "no
differential"; and the sweep prints a confident **0 findings** over 100 000 requests.

The cause in one session: a SNI-aware connection helper set its `_ip` attribute on **one**
connection object and then built a **different** object of the same class, so the attribute was
missing on the object actually used -- every request raised `AttributeError`, was swallowed, and
became status 0.

**THE CONTROL IS ONE REQUEST TO A HOST YOU KNOW ANSWERS, AND THE STATUS must not BE 0.** Run
it once, before the sweep, and again after any change to the probe. A sweep that has never
produced a non-zero status has not observed anything.

### L-NOISE3 — the control against ITSELF is the last discriminator

After the echo is removed, what remains is usually **a per-request identifier**: a correlation
UUID, a random hex token, a status digit, a nonce. **A per-request identifier differs between
ANY two requests, including two identical ones** -- so it can never be the verdict, and no amount
of known-artefact regexes will cover them all.

**THE DECISIVE TEST: REQUEST THE CONTROL TWICE AND COMPARE THE TWO CONTROL RESPONSES WITH EACH
OTHER.** If the control differs from itself in the same region as the candidate does, **the
region is the host's own noise** and the candidate is dead. If the control is stable and the
payload response still differs, then the difference is the application's answer to the payload --
and that is worth looking at.

### L-WAFSIG2 — the WAF signature window, the status set, and the header

Three things make a WAF-block page read as an application response:

1. **THE WINDOW.** A block page can be **30 KB**, and its identifying text can sit at **byte
   2 000**. A search of the first 500 or 1 500 bytes finds nothing, and the block page then
   reads as "the application's answer".
2. **THE STATUS CODE.** **`418` is a WAF status code** (and so are 444, 451, 493, 520-524).
   A status set that only knows 403/406 turns a block into `OTHER-418`.
3. **THE HEADER.** **Some WAFs name themselves only in the `Server` header** and never in the
   body. **The header is part of the evidence.**

### L-WAFREPRO — a bypass that happens once is not a bypass

A WAF-bypass stage that reports "the plain payload is blocked and an obfuscated form reaches the
application" must **re-request the obfuscated form**. In one session a host answered `200` with
the application's own document for the backslash-escaped form **once**, and `418` with the same
block page **on every repeat**, with and without a preceding block and with and without a
cooldown -- and a second host produced the same false verdict.

**A signal that reproduces once is a signal, not a finding.** Require the obfuscated form to
reach the application **twice**, and require the plain payload to be blocked **twice**.

### L-NEWHOST3 — three discovery sources disagree, so run all three

A fresh subfinder pass, a fresh certificate-transparency pull, and a certificate-SAN sweep over
every live host produced **three completely different sets** of names not in the corpus.

**The certificate SAN vector is the one that finds siblings nobody named** -- because a name-based
enumeration cannot find a host that nobody enumerated, while a certificate names every host it
serves. **And it is the vector most often left unused**: in one estate the SAN harvest read a
**23-host** list out of a **6 826-host** corpus, and running it over the whole estate produced
**47 names no source had found** -- including three instances of a git-hosting product, a SAML
IdP, and a device family no name-based source had ever named.

**Always run all three, and always check the SAN vector's coverage before assuming it has been
done.**

### L-WILDCARD — test the wildcard before you spend the requests

A fresh passive pass is mostly **wildcard DNS noise** -- the shape is unmistakable
(`123456789abcdefghijklmnopq.cx.infinity.ee.m2m.telekom.com` is what a wildcard
`*.m2m.telekom.com` produces). **Resolve one random label under every distinct parent domain
first**: a zone that answers for a random name is wildcarded and every name under it is noise.
Do this **before** any request reaches a target.

**AND PARALLELISE IT.** The sequential version of exactly this loop took **thirteen hours**;
parallelised at 32 workers it took **97 seconds**. **A loop that makes one request at a time
against a remote service scales with the timeout, not with the work.** Cache the result to disk
so a re-run does not repeat it.

### L-PREFIX2 — a 404 at the root is not the end of the host

A host that answers `404` at `/` may still serve a real application under a path prefix, and a
root-path screen will never reach it. **Probe the prefixes** -- `/auth`, `/api`, `/api/v1`,
`/graphql`, `/swagger`, `/openapi.json`, `/admin`, `/-/sign_in`, `/-/health` -- and **judge the
document, not the status**: a prefix that answers with a document the root does not is the
signal.

**A concrete instance:** a host that answered `404` at the root served a full REST API at
`/rest`; another served a complete git-hosting API at `/api/v4/...` while its root `404`ed; and
a third served an OIDC discovery document at `/.well-known/openid-configuration` with a `404`
root.

### L-PARALLEL-REMOTE — one request at a time against a remote service is a throughput bug

Sequential loops against a remote service scale with the **timeout**, not with the work. The
same rule applies to every per-host handshake, sweep and probe in this skill: **resolve in
parallel, probe in parallel, and cache the results.**

## Lessons appended 2026-11-29 (second block) — the WAF differential, the missing loop, and the URL that was passed to a host prober

_First seen on the page hunt_sqli._

### L-WAFDIFF — a "WAF blocked it" verdict is a DIFFERENTIAL, not a status code

**A sweep that classifies a host as "WAF-blocked" and skips it has created a blind spot.** In
one estate the screen classified **865 hosts** as WAF-blocked — **and for 722 of the 865 the
CONTROL answers `403` too.** Those hosts refuse everything; **refusing is an access control,
not a WAF blocking a payload.** The genuine set — **the control is the application AND the
payload is blocked** — was **sixteen hosts**.

**THE RULE: A WAF VERDICT IS A DIFFERENTIAL BETWEEN THE CONTROL AND THE PAYLOAD.**
**A host that answers the control and the payload identically has told you nothing about a WAF
either way.**

**AND THE READER ITSELF HAS TO BE RIGHT, AND TWO OF ITS FAILURES ARE COMMON:**
  * **the signature window** — a block page can be **30 KB** with its title at **byte 2 000**,
    so a 500- or 1 500-byte search misses it entirely;
  * **the status code** — **`418` is a WAF status code**, and a set that only knows 403/406 turns
    a block into an unrelated value;
  * **the `Server` header** — **some WAFs name themselves only there**, never in the body.

### L-GO-THROUGH — when you find a bypass, THE SWEEP must GO THROUGH IT

**A WAF bypass is not a finding until you have asked what is behind it.** The sequence that
settles it, in this order:
  1. **prove the bypass reproduces** (twice, both halves of the claim);
  2. **ask whether the parameter reaches anything at all** — send two different values and a
     nonsense parameter name and compare the responses: **if every parameter returns the
     identical document, there is no sink**;
  3. **and if there IS a sink, re-run the whole class THROUGH the bypass**, because the WAF was
     blinding the original sweep on exactly those hosts.

**A bypass of a rule that protects a static page has nothing behind it to protect** — so it is
an observation, not a vulnerability, and saying so plainly is the whole value of the step.

### L-MISSINGLOOP — a loop that never runs produces the same output as a loop that finds nothing

**The reproduction step was missing from the harness file.** The counter therefore read
`x.get('reproduced')`, which was always `None`, so it printed **zero** — **a clean number that
measured nothing** — over sixteen hosts and 200 requests.

**THE RULE: A CLEAN COUNT IS A CLAIM ABOUT THE CODE, AND THE CODE must BE READ.** **Assert that
the loop exists** — print the number of rows the loop was supposed to touch, and fail loudly if
it is zero. **AND THE OBSERVER CONTROL FOR EVERY STAGE IS ONE REQUEST THAT must PRODUCE A
NON-ZERO RESULT** — the same rule as "one request to a host you know answers".

### L-URLSPLIT — a prober that takes (host, path) must never be given a URL

**A helper whose signature is `probe(host, path)` was called with a full URL**, so every fetch
resolved a hostname that was actually a URL, every request failed, and the miner reported **"0
parameters"** across 704 hosts that carry 98 script surfaces.

**THE RULE: SPLIT THE URL BEFORE YOU PROBE IT** (`urllib.parse.urlsplit` → `netloc` and
`path+query`), **and run one fetch as a control before the batch** — **the control must return a
body of non-zero length.**

### L-STDIN — a `curl` inside a `while read` loop eats the loop's own input

**The crawl reached one of forty-one hosts** and the parameter miner that depended on it found
nothing, because `curl` had consumed the loop's stdin.

**THE RULE: EVERY COMMAND IN A `while read` LOOP GETS `</dev/null`** — `curl`, and every crawler
that reads stdin. **AND THE CONTROL IS THE MARKER COUNT: a loop over 41 hosts must produce 41
markers, not one.**

## Lessons appended 2026-11-29 (third block) — the parameter surface is the hunt's real limit

_First seen on the page hunt_sqli._

### L-JSSURFACE — a screen with eight guessed parameter names is a screen over eight guesses

**The estate-wide screen used eight parameter names: `id`, `q`, `search`, `filter`, `sort`,
`name`, `user`, `order`.** **The bundles of the newly-discovered hosts named 586 distinct
parameter names across 50 hosts** -- and the top of the ranked list is `Q`, `dir`, `email`, `id`,
`ids`, `name`, `offset`, `project`, `q`, `query`, `state`, `status`, `type`, `username`, `value`,
`directoryId`, `dataType`, `itemName`, `blockid`, `cacheID`, `client_id` -- **and, on a ServiceNow
instance, `sysparm_query`, `sysparm_name`, `sysparm_sys_id` and `sysparm_ref_list_query`,
WHICH ARE EXACTLY THE PARAMETERS A QUERY IS BUILT AROUND.**

**SO: MINING THE BUNDLES IS NOT A SIDE-CHANNEL FOR SQLi -- IT IS THE PARAMETER MAP.** **A
parameter the application never sends is still a parameter it might accept, but a parameter it
DOES send is a parameter it certainly accepts.** **The bundle is where the sort, the filter and
the id parameters live, and those are the ones a query is assembled from.**

**THE MINER'S FIVE EXTRACTION SHAPES** (a bundle spells a parameter five different ways, and a
miner that knows one of them under-reports):
  1. **`?name=` and `&name=`** -- the literal query string;
  2. **`params: {name: ...}`** -- the axios/fetch options object;
  3. **`URLSearchParams` / `searchParams.set|append("name", ...)`** -- the DOM API;
  4. **a template literal** -- `` `${BASE}/x?q=${v}` ``;
  5. **`{name}` in a path** -- `/api/v1/items/{id}` -- **A PATH PARAMETER IS THE MOST CLASSIC SQLi
     SINK OF ALL**, and it is invisible to a query-string sweep.

**AND RANK THE RESULT, do not FILTER IT.** A name that sorts, filters, searches or identifies is
a query parameter; a name that is a timestamp or a locale is not. **The full list is kept** --
a low-ranked name is still a name the application sends.

### L-ONEAPP — the path-mounted application, and the crawl that found it

**A HOST THAT ANSWERS `404` AT THE ROOT MAY STILL SERVE A REAL APPLICATION UNDER A PREFIX**, and
**the crawl finds those prefixes where a root-path screen never looks.** **One of the newly
discovered hosts yielded 1 208 crawled URLs, and every one of them was a path -- including
`/api/provider/data`, `/api/provider/groups`, `/api-token/reporting-api` and
`/admin/switchUser`.** **BUT THE SERVER ANSWERS `404` FOR ALL OF THEM** -- they are **CLIENT-SIDE
ROUTES** in a single-page application's router table, not server endpoints. **SO THE CRAWLED PATH
LIST IS A HYPOTHESIS AND THE SERVER IS THE JUDGE** -- and probing each one is what turned
1 208 client routes into a clean negative.

**AND THE PARAMETER NAMES IN THE CRAWLED URLs ARE THE SURFACE EVEN WHEN THE PATHS ARE NOT:**
**a URL with `?a=1&b=2` tells you the application's parameter names even when the URL itself
404s.**

## Lessons appended 2026-11-29 (fourth block) — the bypass path needs the block-page check too

_First seen on the page hunt_sqli._

### L-WAFPATH — a "get past the WAF" path still has to RECOGNISE the WAF

**The harness had two paths: the normal sweep, and a `--waf` path that re-sent the boolean pair
in the obfuscated forms that get past a WAF.** **The `--waf` path had NO WAF CHECK** — because
the whole point of that path is to get past the WAF, the author (me) removed the check from it.

**THE CONSEQUENCE: 120 FALSE CANDIDATES.** On the hosts whose WAF blocks the obfuscated forms too,
**both halves of the pair came back as the WAF's BLOCK PAGE**, and **the block page carries a
per-request artefact — the CloudWAF "FALSE ALARM ID", `02-55-47-20261129141629-fe4a1319` — which
differs between the two requests.** **So the two block pages differed, and the harness said
DIFFERENTIAL.** **120 of them, over nine hosts.**

**THE FIX IS TWO THINGS, AND BOTH ARE GENERAL:**
  * **THE BLOCK-PAGE ARTEFACT BELONGS IN THE NOISE SET** — it is a per-request identifier like
    any other, and a normaliser that does not know about it manufactures a differential out of a
    block page;
  * **AND THE PATH THAT IS MEANT TO GET PAST THE WAF must STILL RECOGNISE THE WAF**, because
    **on most hosts the WAF blocks the obfuscated forms as well**, and that is the answer.

**THE ORDER THAT MATTERS: THE WAF CHECK COMES BEFORE THE ERROR CHECK AND BEFORE THE
DIFFERENTIAL.** A block page that also contains the word "error" must read as a block page.

**AND THE OBSERVER CONTROL FOR THIS CLASS IS SPECIFIC: A HOST KNOWN TO BLOCK THE PAYLOAD must
READ `WAF` (OR `STILL-BLOCKED`) AND never `DIFFERENTIAL`.** **A HARNESS THAT READS A KNOWN
BLOCK PAGE AS A DIFFERENTIAL HAS NO WAF CHECK, AND EVERY CANDIDATE IT PRODUCES AFTER THAT IS
NOISE.**

## Lessons appended 2026-11-29 (fifth block) — the parameter names were GUESSED, and the host list was the CORPUS, not the SCOPE

_First seen on the page hunt_sqli._

### L-PRECISIONPARAM — a sweep that GUESSES parameter names tests the attacker's imagination

**The estate-wide sweep used EIGHT parameter names: `id`, `q`, `search`, `filter`, `sort`, `name`,
`user`, `order`.** **Those are the names I GUESSED.** **WordPress's own search parameter is `s`
and its REST dispatcher is `rest_route` — and NEITHER IS AMONG THE EIGHT.** **`author`, `p`,
`cat`, `tag` and `m` are not either.** **A sweep that guesses parameter names tests the
parameters the ATTACKER imagined, not the ones the APPLICATION reads — and the classic
WordPress SQLi reports all use `s`.**

**THE FIX IS TO MINE THE APPLICATION'S OWN VOCABULARY AND SEND THOSE.**
  * **THE BUNDLE NAMES THE PARAMETERS**: minify-free a JS bundle and read the query strings it
    builds — `fetch('/api/x?search=' + v)` names the parameter, and the endpoint it is sent to.
  * **THE RANKED LIST IS THE VOCABULARY, NOT THE RAW LIST.** In this estate the miner recovered
    **586 distinct parameter names across 50 hosts** and the **ranked top** was `Q`, `dir`,
    `email`, `id`, `ids`, `name`, `offset`, `project`, `q`, `query`, `state`, `status`, `type`,
    `username`, `value`, `directoryId`, `dataType`, `blockid`, `cacheID`, `client_id` — **and on the
    ServiceNow instances `sysparm_query`, `sysparm_name`, `sysparm_sys_id` and
    `sysparm_ref_list_query`, WHICH ARE THE PARAMETERS A QUERY IS BUILT AROUND.**
  * **AND THE PRODUCT'S OWN SPECIFIC PARAMETERS ARE NOT GUESSABLE**: `s` and `rest_route` for
    WordPress, `sysparm_query` for ServiceNow, `search` for the GitLab/Gitea REST APIs,
    `order_by` for GitLab's sort allow-list. **Read the product's API documentation, or its own
    `/swagger.json`, and take the parameter names from there.**
  * **THE PRODUCT-SPECIFIC PATH MATTERS AS MUCH AS THE NAME**: `?rest_route=/wp/v2/posts&search=<P>`
    reaches a DIFFERENT CODE PATH from `?s=<P>`, and the REST route is the one with a typed,
    parameterised query behind it.

**MEASURED HERE: 46 hosts x 313 mined parameter names = 565 pairs = 1 130 requests → ECHO 379,
SELF-VARYING 121, WAF 65, DIFFERENTIAL 0, ERROR-SIGNATURE 0.** **AND THE WORPRESS PASS: THE
ESTATE'S EIGHT PARAMETER NAMES PLUS THE SEVEN THAT WERE MISSING (`s`, `rest_route`, `author`, `p`,
`cat`, `tag`, `m`) ON EVERY WORDPRESS HOST IN THE CORPUS → 0.**

**THE GENERAL RULE: A CLASS-SWEEP THAT IS CLOSED ON GUESSED PARAMETER NAMES IS NOT CLOSED. IT
IS CLOSED ON THE PARAMETER NAMES THE APPLICATION USES.**

### L-SANDEAD — a certificate SAN is a NAME, not a HOST

**The certificate-SAN vector is the best sibling-finder there is — and it produces NAMES THAT DO
NOT RESOLVE.** A shared or long-lived certificate carries the names of services that have been
decommissioned, and the names stay in the certificate long after the DNS records go.

**MEASURED HERE: 47 SAN names that no name-based source had → 9 RESOLVE, 38 ARE NXDOMAIN.** The
three `gitea*.eco.tsi-dev.otc-service.com` names and `saml-idp05.tsi-dev.otc-service.com` are
**SANs on the certificate of the LIVE host `alerts.eco.tsi-dev.otc-service.com`** — and **none of
them resolves; the zone is not wildcarded** (a random name in the same zone also returns nothing).
**The hunt had recorded them as "brand-new live hosts", and they are not live at all.**

**THE RULE: RESOLVE EVERY SAN NAME BEFORE CALLING IT A HOST, AND KEEP THE COUNT OF BOTH.**
**"47 names" is not "47 hosts" — and a report that says "47 new live hosts" when 38 of them are
NXDOMAIN is a report that gets closed.** **This also means the SAN vector's yield is much smaller
than the name count suggests — 9 of 47 here — so the vector's real value is that it finds
siblings NO NAME-BASED SOURCE CAN FIND, not that it finds hosts.**

### L-SCOPEGATE — the CORPUS FILE IS NOT THE SCOPE

**The host corpus file held 27 819 names; only 6 826 of them are in scope.** The rest are the
`*.reverse.open-telekom-cloud.com` namespace and `*.lila.dih.telekom.com` — **explicitly OUT of
scope.** **A new harness that read the corpus file directly and started requesting it would have
sent 20 993 requests to out-of-scope hosts** — and it did, until it was caught and stopped.

**THE RULE: EVERY HARNESS THAT READS A HOST LIST APPLIES THE SCOPE GATE ITSELF, AT LOAD TIME,
BEFORE THE FIRST REQUEST — and the gate is a SEPARATE, IMPORTED FUNCTION, not a line of code
copied from a sibling harness.** **A harness that inherits "the corpus is already filtered"
from a sibling file inherits the sibling's assumptions, not the programme's scope.**

### L-HARNESSHASH — the harness can change UNDER a parallel run, and the output then describes a file that no longer exists

**A WAF check was added to the harness at 18:56. Four parallel sweep workers had ALREADY been
launched against the 18:41 file.** **Their first pass produced 240 DIFFERENTIAL rows that were
ALL FALSE POSITIVES** — because the old `--waf` path had no WAF check and the CloudWAF block page's
per-request alarm id read as a differential. **One of the workers detected the change itself,
re-probed every one of its 240 rows by hand, proved all 240 false, re-ran the whole batch against
the current file, and recorded the SHA-256 of the file it used.**

**THE RULE: WRITE THE HARNESS'S SHA-256 INTO ITS OWN OUTPUT, AND WHEN A PARALLEL RUN SPANS A
HARNESS EDIT, SAY WHICH FILE THE NUMBER DESCRIBES.** **Two runs of "the same" harness are two
runs of two different harnesses, and the only way a reviewer can tell is the hash in the output.**
**Corollary: a worker that notices the harness changed under it should RE-RUN, not report the old
numbers — and it must prove the old numbers were false before discarding them, not assume it.**

### L-MINEDNOISE — the mined parameter list is mostly MINIFIED IDENTIFIERS

**The miner's output was dominated by single characters and bracket notation** — `n`, `e`, `o`,
`i`, `c`, `d`, `l`, `t`, `u`, `s`, `S`, `O`, `e[0]`, `c[1]`, `n[a]`, `r[o]` — **which are not
parameters at all, they are minified local variables that happen to be concatenated onto a query
string by a regex.** **A one-letter name is not a parameter.** Filter them out — and keep the
meaningful names, which are the ones with two or more characters and a word-like shape.

**THE FILTERING IS A COVERAGE QUESTION, NOT A TIDINESS ONE: IF THE FILTER IS TOO AGGRESSIVE IT
SILENTLY DROPS THE PARAMETER THAT WAS THE FINDING.** **The priority list is applied FIRST (the
product's known parameter names, `sysparm_*`, `rest_route`, `s`), THEN the word-like names, and
only THEN is the tail cut — so the cut can never remove a name that was ranked high.**

### L-PATHMOUNT — a root-level sweep tests a page that does not exist

**A host that answers `404` at the root may serve a whole API under a prefix** — and the estate's
prefix probe found **7 411 endpoints across the 294 application-bearing hosts**, of which **522
answer `200` and 133 answer `401`** — **655 endpoints that answer, over 65 hosts.** **Every one
of those 655 was invisible to a sweep at the root**, because at the root the answer is `404`.

**THE RULE: WHEN THE CLASS IS CLOSED AT THE ROOT, RE-RUN IT AT THE ENDPOINTS THE PREFIX PROBE
FOUND — and the prefix probe judges the DOCUMENT, not the status code, because a `403` on a
prefix can be the gateway and a `200` can be the SPA shell.**

## Lessons appended 2026-11-29 (sixth block) — the FOURTH channel, and the one that no sweep sends

_First seen on the page hunt_sqli._

### L-TIMINGCHAN — a class closed on the DIFFERENTIAL and the ERROR is not closed

**THE SQLi CLASS HAS FOUR CHANNELS, AND A SWEEP THAT EXERCISES THREE OF THEM HAS NOT CLOSED
IT:**

| # | the channel | what it shows | what it needs |
|---|---|---|---|
| 1 | **the DIFFERENTIAL** | the two halves of a boolean pair differ | two requests, and a comparison |
| 2 | **the ERROR SIGNATURE** | a DBMS error string in a body | one request |
| 3 | **the WAF** | the payload was blocked before it reached anything | one request, and the control |
| **4** | **THE TIMING** | **the response arrived 4 s late** | **a stopwatch, and the control timed too** |

**CHANNEL 4 PRODUCES NO DIFFERENTIAL AND NO ERROR -- IT PRODUCES A DELAY, AND only A DELAY.**
**SO A HOST WITH A BLIND TIME-BASED INJECTION READS AS `ECHO` IN EVERY DIFFERENTIAL SWEEP, AND
`ECHO` IS INDISTINGUISHABLE FROM A CLEAN HOST.** **A differential sweep over a time-based-only
injection is a sweep that measured nothing.**

**THE FIX, AND IT IS CHEAP -- `SLEEP` / `pg_sleep` / `WAITFOR DELAY` / `DBMS_PIPE.RECEIVE_MESSAGE`
COST FOUR EXTRA REQUESTS PER (HOST, PARAMETER) AND FIND WHAT NOTHING ELSE CAN.**

**BUT THE VERDICT IS A DIFFERENTIAL IN TIME, AND BOTH HALVES must HOLD:**
  * **THE CONTROL must BE TIMED TOO.** A payload is only interesting against ITS OWN host's
    baseline, because a slow host is slow for every request. **A payload time compared against a
    global average is not a measurement.**
  * **THE THRESHOLD IS THE SLEEP.** **A 4-second sleep means a candidate is a payload at least
    3.0 s slower than the control** -- and the margin has to clear the sleep, not just clear the
    noise.
  * **AND EVERY CANDIDATE IS RE-MEASURED** -- three payload repeats and three control repeats --
    **and it survives only if the SLOWEST CONTROL IS STILL FASTER THAN THE FASTEST PAYLOAD.**
    **A DELAY THAT HAPPENS ONCE IS NOT A DELAY.** **This is the same reproduction requirement the
    WAF bypass stage learned the hard way, applied to time.**
  * **A WAF THAT BLOCKS THE PAYLOAD IS RECORDED AS A WAF, NOT AS A TIMING CANDIDATE** -- the
    block page comes back instantly, so it is never slow. **AND THE WAF THAT BLOCKS THE SLEEP IS
    A BLIND SPOT OF ITS OWN: A TIME-BASED INJECTION BEHIND A WAF THAT BLOCKS `SLEEP` IS
    INVISIBLE TO THE TIMING CHANNEL TOO** -- so the timing channel's WAF hosts must be re-tried
    with the OBFUSCATED FORMS, exactly as the differential channel was.

**AND THE TIMER must not INCLUDE THE DNS.** **Resolve the host once before the clock starts, or
the first request's timing measures the resolver rather than the server.** **A cold DNS lookup
on a slow resolver is itself a multi-second "delay" that would read as a finding.**

### L-CHANNELCOVERAGE — count the channels, not the requests

**A class-closure claim should say WHICH CHANNELS were exercised, in numbers, per channel.** A
report that says "the class is closed" while listing one harness, one parameter set and one
verdict chain has not said which channels were covered -- and the reader cannot tell whether the
missing channel was covered by another harness or not covered at all. **A harness sweep that
lists only its own requests cannot establish that the class is closed.**

**THE FIX IS ONE LINE OF PROSE AND IT IS THE MOST important LINE IN THE CLOSURE:** **"The
differential channel, the error-signature channel, the WAF channel and the timing channel were
each exercised, with N requests each, over M hosts."** **A reviewer can then see exactly which
channel is missing -- and if one is, the closure is not a closure.**

## Lessons appended 2026-11-29 (seventh block) — the timing channel's noise floor is the CONTROL'S OWN SPREAD

_First seen on the page hunt_sqli._

### L-NOISEFLOOR — a single control is not a baseline; a host's own spread IS the baseline

**THE TIMING CHANNEL PRODUCED EXACTLY ONE CANDIDATE IN THE ESTATE, AND IT WAS A FALSE POSITIVE
THAT THE RE-MEASUREMENT KILLED. THE REASON IS WORTH MORE THAN THE FINDING.**

**THE CANDIDATE: `rec.telekom.com?search=` -- the control `200` in 2.42 s, the MySQL sleep
payload `200` in 5.56 s, a delta of +3.14 s, which clears the 3.0 s threshold.**

**THE RE-MEASUREMENT: three payload repeats and three control repeats. THE CONTROL TIMES WERE
8.453 s, 4.812 s AND 1.172 s -- THREE IDENTICAL REQUESTS, SPREADING BY SEVEN SECONDS. THE MARGIN
(min payload − max control) WAS −7.19 s.**

**THE HAND MEASUREMENT, SIX IDENTICAL REQUESTS EACH:**

| | the range | the spread |
|---|---|---|
| **six IDENTICAL CONTROLS** | 2.890 s .. 6.750 s | **3.860 s** |
| **six IDENTICAL SLEEP PAYLOADS** | 1.563 s .. 9.156 s | **7.593 s** |

**min(payload) − max(control) = −5.19 s. AND THE MEDIAN PAYLOAD (4.00 s) IS FASTER THAN THE
MEDIAN CONTROL (5.52 s).**

**SO THE RULE IS: THE TIMING CHANNEL'S THRESHOLD must CLEAR THE HOST'S OWN NOISE FLOOR, AND THE
HOST'S NOISE FLOOR IS MEASURED BY THE SPREAD OF THE CONTROL -- NOT BY A SINGLE CONTROL.**

**THE SINGLE-CONTROL COMPARISON WAS WORTHLESS BECAUSE THE HOST IS SIMPLY SLOW AND VARIABLE, AND A
4-SECOND SLEEP SITS INSIDE A 3.9-SECOND CONTROL SPREAD.**

**THIS IS THE TIMING CHANNEL'S EXACT EQUIVALENT OF THE CONTROL-AGAINST-ITSELF TEST, AND IT must BE
BUILT THE SAME WAY:**
  * **THE DIFFERENTIAL CHANNEL'S CONTROL-AGAINST-ITSELF** compares two controls for a DIFFERENCE in
    CONTENT -- it kills the per-request identifiers (a UUID, a CSRF token, a correlation id).
  * **THE TIMING CHANNEL'S CONTROL-AGAINST-ITSELF** compares the SPREAD of several controls for a
    DIFFERENCE in TIME -- it kills the slow host, the cache miss, the backend's own variance and
    the network's variance.
  * **AND THE VERDICT must BE `min(payload) − max(control)`, never `payload − control`.** A single
    payload against a single control is a measurement of the two slowest things in the system.

**THE FIX IS ONE EXTRA LINE AND IT MAKES THE CHANNEL USABLE:**
  * **MEASURE THE CONTROL'S SPREAD FIRST** -- three identical controls -- **AND SET THE THRESHOLD
    ABOVE IT.** A host whose control spreads by 3.9 s cannot be judged by a 3.0 s threshold at
    all; it needs a longer sleep, or it needs to be excluded from the timing channel with the
    reason recorded.
  * **OR USE A SLEEP LONG ENOUGH TO CLEAR THE NOISE** -- but that costs wall-clock on every
    request, so the noise floor has to be measured first to know how long is long enough.

**AND THE CANDIDATE'S REFLECTION WAS WORTH READING, BECAUSE IT SHOWS WHY THE PARAMETER MATTERS NOT
AT ALL: THE MARKER APPEARED 48 TIMES, AND EVERY OCCURRENCE WAS THE PARAMETER ROUND-TRIPPED
THROUGH A LOCALE LINK'S `href` (`href="https://rec.telekom.com/?search=MARKERRC9&amp;locale=cs_CZ"`)
-- IT IS ECHOED BACK INTO THE PAGE'S OWN LINKS, NOT SENT TO A DATABASE.**

### L-WAFBLINDTIMING — the WAF blocks the SLEEP, and that is a blind spot of its own

**THE TIMING PASS'S VERDICT TABLE, OVER 2 172 REQUESTS: NO-SIGNAL 1 140, WAF 488, CANDIDATE 1.**
**SO 22 % OF THE SLEEP PAYLOADS never REACHED THE APPLICATION AT ALL.**

**AND THE WAF'S RULE IS LEXICAL, NOT SEMANTIC: THE UNICODE MODIFIER APOSTROPHE FORM, WHICH GETS
THE BOOLEAN PAIR THROUGH ON SEVEN HOSTS, IS BLOCKED ON EVERY ONE OF THEM WHEN THE PAYLOAD CARRIES
THE WORD `SLEEP` -- SO THE WAF MATCHES THE `SLEEP` KEYWORD EVEN WHEN THE QUOTE IS OBFUSCATED. THE
DOUBLE URL-ENCODING GETS THE WHOLE PAYLOAD THROUGH ON SIX OF THE EIGHT BYPASS HOSTS -- AND THERE IS
STILL NO DELAY (32 TIMED REQUESTS, 0 CANDIDATES).**

**SO THE TIMING CHANNEL HAS TO BE RE-RUN THROUGH THE BYPASS, EXACTLY AS THE DIFFERENTIAL CHANNEL
WAS, AND THE ANSWER IS THE SAME: THE CLASS STAYS CLOSED.**

## Lessons appended 2026-11-29 (eighth block) — a boolean pair whose two halves are the SAME STRING is not a boolean pair

_First seen on the page hunt_sqli._

### L-DEGENERATEPAIR — never DERIVE the second half of a boolean pair by string-replacing the first

**THE BOOLEAN PAIR'S TWO HALVES must BE TWO DIFFERENT STRINGS, AND THE HARNESS must PROVE IT.**

**THE DEFECT, FOUND BY ONE OF THIS HUNT'S OWN PARALLEL WORKERS: THE `waf_bypass()` PATH BUILT THE
SECOND HALF WITH `.replace("'1'='1", "'1'='2")`.** **AND THAT REPLACE IS A NO-OP FOR THREE OF THE
FOUR OBFUSCATION FORMS:**
  * **the unicode modifier apostrophe** carries `U+02BC` (`ʼ`), never an ASCII `'`;
  * **the double URL-encoding** carries `%27`, never an ASCII `'`;
  * **the backslash escape** carries `\'`, never a bare `'`.

**SO FOR THOSE THREE FORMS THE "BOOLEAN PAIR" WAS THE SAME STRING SENT TWICE.**

**AND A PAIR THAT IS THE SAME STRING SENT TWICE PRODUCES TWO IDENTICAL REQUESTS -- AND THE HOST'S
OWN PER-REQUEST NOISE (a correlation id, a CSRF token, a per-request cookie) THEN MAKES THEM
DIFFER, SO THE HARNESS REPORTS A DIFFERENTIAL WHERE THERE IS NONE.** **THIS IS A FALSE POSITIVE
GENERATOR BUILT OUT OF A ONE-LINE DEFECT, AND IT LOOKED LIKE A FINDING.**

**THE FIX IS TWO THINGS, AND BOTH ARE GENERAL:**
  * **WRITE THE SECOND HALF OUT, EXPLICITLY, FOR EVERY FORM.** **A tuple of forms carries its own
    B half: `('the unicode modifier apostrophe', A, B, headers)`.** **A derived half is a half
    that silently degenerates the moment the spelling changes.**
  * **AND ASSERT THAT THE TWO HALVES DIFFER, IN THE HARNESS.** **If `a == b`, the row is not a
    verdict at all -- it is `DEGENERATE-PAIR`, and it is counted separately so it can never be read
    as a candidate.** **THIS IS THE SAME DISCIPLINE AS THE CONTROL-AGAINST-ITSELF TEST, APPLIED TO
    THE REQUEST INSTEAD OF THE RESPONSE.**

**THE RE-RUN AFTER THE FIX, ON THE EIGHT BYPASS HOSTS x 4 FORMS x 8 PARAMETERS = 256 ROWS:
NO-SIGNAL 148, STILL-BLOCKED 108, DIFFERENTIAL 0.**

**AND THE GENERAL RULE FOR ANY OBFUSCATION LIST: THE LIST AND ITS PAIR must BE WRITTEN AS ONE
STRUCTURE, never AS A BASE STRING AND A RULE FOR MUTATING IT.** **A base plus a mutation rule is
two things that have to agree, and they will stop agreeing the first time somebody adds a form
whose spelling does not contain the rule's literal.**

### L-DERIVEDPAIR — the same class of defect, and the general test

**THE GENERAL TEST FOR "IS THIS ACTUALLY A PAIR?": PRINT THE TWO HALVES AND LOOK AT THEM.** **A
pair whose halves differ in EXACTLY ONE CHARACTER is a well-formed boolean pair** -- and that is the
same one-character property the echo test relies on, so **the same check serves both.** **A pair
that differs in zero characters is not a pair; a pair that differs in the WRONG character (the
parameter name, an encoding) is not a pair either.**

**SO: THE ASSERTION BELOW COSTS ONE LINE AND IT IS WORTH IT, BECAUSE THE FAILURE MODE IS A
FINDING THAT LOOKS REAL.**
```python
if a == b:
    row['verdict'] = 'DEGENERATE-PAIR'   # NOT a candidate, NOT a negative -- a defect in the test
    continue
```

## Lessons appended 2026-11-29 (sixth block) — the block page has MORE THAN ONE token format, and the normaliser must cover the WHOLE body

_First seen on the page hunt_sqli._

### L-WAFTOKENFORM — a WAF block page's per-request id is NOT ONE FORMAT

**The CloudWAF "FALSE ALARM ID" was documented as `02-55-47-20261129141629-fe4a1319` and the
normaliser's pattern was written for exactly that shape:**

```python
(re.compile(r'\d{2}-\d{2}-\d{2}-\d{14}-[0-9a-f]{6,10}'), '<WAFID>')
```

**On `prometheus-mon.zuul.otc-service.com` the SAME block page emits a token with a literal
alphabetic segment in the middle:**
`90-inst-62-20261129150303-36cb4017`  -- `--inst-` where the pattern expects digits. **THE
PATTERN DOES NOT MATCH IT**, so the normaliser leaves the token in and **the block page's own
per-request id reads as a DIFFERENTIAL.**

**THE FIX IS TO WIDEN THE PATTERN, NOT TO PIN IT TO THE ONE SAMPLE:**
```python
(re.compile(r'\d{2}(?:-[a-z]+)?-\d{2}-\d{14}-[0-9a-f]{6,10}'), '<WAFID>')   # matches BOTH formats
```

**THE GENERAL RULE: A NOISE PATTERN WRITTEN FROM ONE OBSERVED SAMPLE IS A PATTERN FOR THAT
SAMPLE. WRITE IT TO COVER THE SHAPE, AND WHEN A NEW FORMAT SHOWS UP, WIDEN IT -- Do not ADD A
SECOND ONE-EXCEPTION RULE.**

### L-BLOCKPAGEBODY — A BLOCKED HOST IS BLOCKED ON EVERY PATH, AND THAT IS THE CHEAPEST PROOF

**THE FULL PROOF OF "THIS IS THE WAF, NOT THE APPLICATION" IS ONE LINE: REQUEST SEVERAL
DIFFERENT PATHS AND SHOW THAT THEY ALL RETURN THE SAME BLOCK PAGE.** On
`prometheus-mon.zuul.otc-service.com`, twelve paths were requested -- `/`, `/?id=1`, `/?id=1'`,
`/?id=1 AND 1=1`, `/?q=1`, `/index.html`, `/api/v1/query?query=up`, `/api/v1/series?match[]=up`,
`/healthz`, `/metrics` -- **and EVERY ONE ANSWERED `418` WITH A BYTE-IDENTICAL 1 695-BYTE BODY
(except the token), AND NOT ONE OF THEM ECHOED THE PAYLOAD.**

**A HOST THAT IS BLOCKED ON `/metrics` IS NOT SERVING A QUERY. THERE IS NO SINK TO INJECT INTO,
SO NO DIFFERENTIAL SURVIVES.**

**AND THE BYTE-LEVEL TEST THAT SETTLES IT IN ONE COMMAND:** normalise only the token out of the
four responses and compare -- **if A == B == C1 == C2, then the payload changed NOTHING**, which
is the harness's `PAYLOAD-CHANGED-NOTHING` verdict, reached directly and without trusting the
harness's own code path. **THE DIFF REGION must BE PROVEN TO BE THE only DIFFERING REGION, AND
THEN THE SAME REGION must BE SHOWN TO DIFFER IN CONTROL-AGAINST-CONTROL.** Here the differing
byte offsets between A and B were `[269, 273, 274, 277, 278]`, all inside the token span
`245..279`, and the control differed from ITSELF in the same span.

**THE ORDER OF THE CHECKS MATTERS, AND IT IS THE ORDER THE HARNESS must USE:**
`status 0?` -> `WAF?` -> `DBMS error signature?` -> `normalised A == B?` -> `control vs control?`
-> `re-reproduce?` -> `payload changed nothing?` -> `DIFFERENTIAL`.
**THE WAF CHECK COMES SECOND, BEFORE THE ERROR CHECK, BECAUSE A BLOCK PAGE CAN CONTAIN THE WORD
"error" AND A STATUS THAT IS NOT IN THE WAF SET (418 IS NOT A 403).**

### L-FLEETVHOST — A 404 AT THE APEX IS NOT THE FLEET

**`*.zuul.otc-service.com` is a monitoring fleet, and the apex and the members answer
DIFFERENTLY:** the apex `zuul.otc-service.com` answers `404` (548 bytes), while **FIVE of its
members -- `alertmanager-mon`, `grafana-mon`, `loki-mon`, `prometheus-mon`, `vm` -- are behind a
CloudWAF that answers `418` with the SAME 1 695-byte block page on EVERY path.** **A sweep that
probes the apex and concludes "the fleet is clean" has never reached the application that matters;
and a sweep that probes the members and concludes "the fleet has SQLi" is reading a WAF page.**

**THE RULE: A MONITORING, TELEMETRY OR PER-SERVICE FLEET must BE PROBED MEMBER BY MEMBER, AND A
PARENT'S STATUS CODE IS never EVIDENCE ABOUT ITS CHILDREN.**

## Lessons appended 2026-11-29 (ninth block) — a WAF verdict that can fire on the CONTROL is not a verdict

_First seen on the page hunt_sqli._

### L-WAFHEADER — the edge header is a LABEL; the verdict is a differential against the control

**THE RULE THIS HUNT ALREADY HAD, IN ONE SENTENCE: "A 'WAF blocked it' VERDICT IS A
DIFFERENTIAL: THE CONTROL must BE THE APPLICATION AND THE PAYLOAD must BE BLOCKED."**

**AND THEN THE HARNESS IMPLEMENTED IT WRONG, IN THE MOST NATURAL WAY POSSIBLE.**

**THE HARNESS HAD A PER-RESPONSE HELPER, `is_waf(status, body, headers)`, AND IT CONTAINED THIS
LINE:**
```python
if 'cloudwaf' in (hdrs.get('server', '') or '').lower():
    return True
```

**AND THAT LINE IS EXACTLY BACKWARDS, AND MEASURED LIVE:**
  * **CLOUDFRONTING FRONTS *EVERY* RESPONSE OF A FRONTED HOST -- INCLUDING THE SUCCESSFUL `200`
    APPLICATION DOCUMENTS.** Measured on `blog.test.tsi-if.otc-service.com`: **the control answers
    `200` with 15 154 bytes of the application's own page and `Server: CloudWAF`; the payload
    answers `418`.** **SO THE HEADER CHECK CLASSIFIED THE CONTROL AS A WAF -- WHICH MEANS THE
    BOOLEAN PAIR WAS never COMPARED, AND THE HOST WAS SILENTLY EXCLUDED FROM THE SWEEP.**
  * **AND THE REAL BLOCK PAGES do not CARRY THE HEADER AT ALL.** **THE CLOUDFRONTED BLOCK PAGE
    ARRIVES WITH `Server: elb` AND PUTS `CloudWAF` IN THE PAGE'S OWN
    `<meta name="Server" content="CloudWAF">` -- so the header check fired on the APPLICATION
    RESPONSE AND NOT ON THE BLOCK PAGE.**

**THE CONSEQUENCE IS THE MOST PAINFUL SHAPE A HARNESS DEFECT CAN HAVE: IT EXCLUDED PRECISELY THE
HOSTS THAT MATTER MOST.** **THE CLOUDFRONTED HOSTS ARE EXACTLY THE ONES WHERE A WAF BLOCKS THE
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

**A VERDICT THAT CAN FIRE ON THE CONTROL IS NOT A VERDICT -- IT IS A LABEL.** **AND A VERDICT
THAT INHERENTLY REQUIRES TWO RESPONSES (THE CONTROL AND THE PAYLOAD) CANNOT BE COMPUTED BY A
HELPER THAT IS GIVEN ONE RESPONSE.**

**SO SPLIT THE HELPER IN TWO:**
  * **THE PER-RESPONSE HELPER MAY only CLASSIFY THE RESPONSE** -- "this document is a block page",
    "this document is the application", "this status is a redirect". **It must never return a
    verdict about the PAIR.**
  * **THE PAIR VERDICT IS COMPUTED WHERE BOTH RESPONSES ARE IN HAND** -- `if is_block(payload) and
    not is_block(control): verdict = 'WAF'`.

**AND THE ASSERTION THAT CATCHES IT: RUN THE HELPER ON THE CONTROL.** **IF `is_waf(control)` IS
TRUE FOR A HOST WHOSE CONTROL IS THE APPLICATION'S OWN DOCUMENT, THE HELPER IS WRONG.** **THIS IS
THE PER-REQUEST EQUIVALENT OF THE OBSERVER CONTROL, AND IT COSTS ONE LINE.**

**AND THE SAME RULE APPLIES TO EVERY OTHER PER-RESPONSE VERDICT IN A SWEEP:** **AN ERROR-SIGNATURE
CHECK must LOOK AT THE PAYLOAD, NOT AT THE CONTROL; A "THE PARAMETER IS IGNORED" CHECK must COMPARE
TWO DIFFERENT VALUES OF THE PARAMETER; AND NONE OF THEM MAY BE TRUE OF A SUCCESSFUL APPLICATION
RESPONSE.**

**THE OBVERSE IS ALSO WORTH WRITING DOWN, BECAUSE IT IS THE TEMPTATION: IT IS VERY TEMPTING TO
TREAT "THE EDGE'S HEADER SAYS CLOUDFRONTED" AS "THE EDGE BLOCKED THIS". **THE HEADER SAYS WHERE
THE RESPONSE CAME FROM; IT SAYS NOTHING ABOUT WHETHER THE REQUEST WAS ALLOWED.** **THE STATUS AND
THE DOCUMENT SAY WHETHER THE REQUEST WAS ALLOWED.**

## Lessons appended 2026-11-29 (tenth block) — the THREE-WAY REGION TEST, which replaces the list

_First seen on the page hunt_sqli._

### L-THREEREGION — classify every DIFFERING REGION, do not compare the whole body

**THE ECHO NORMALISER IS A LIST OF KNOWN ENCODINGS, AND THE LIST IS never FINISHED.** **THE
WORDPRESS PASS PROVED IT ON A REAL ESTATE: 38 "DIFFERENTIALs" OVER 13 HOSTS, EVERY ONE OF THEM
THE PAYLOAD ECHOED BACK IN AN ENCODING THE LIST DID NOT COVER** -- a Nuxt 404 `<title>`, an ASP.NET
`access_denied.aspx` `sURL` inside an `href`, a Next.js flight payload's `urlParts`, a
`<meta http-equiv="refresh">` URL. **ALL THIRTEEN WERE CORRECTLY ESCAPED AND NONE WAS A FINDING.**

**AND THE CONTROL-AGAINST-ITSELF TEST CANNOT CATCH THAT CLASS**, BECAUSE **THE CONTROL DOES NOT
CARRY THE PAYLOAD -- SO THE CONTROL'S STABILITY SAYS NOTHING ABOUT WHETHER THE DIFFERENCE IS THE
ECHO.**

**THE COMPLETE TEST CLASSIFIES EVERY DIFFERING REGION, AND IT IS THREE PARTS:**

  1. **THE ECHO REGION -- the region's differing characters are a SUBSET of the two payloads'
     differing characters.** **A BOOLEAN PAIR DIFFERS IN EXACTLY ONE CHARACTER, SO THIS SET IS
     TINY AND KNOWN, AND THE TEST IS INDEPENDENT OF HOW THE ECHO IS ENCODED.**
  2. **THE NOISE REGION -- the region's differing characters are also in the diff between TWO
     IDENTICAL CONTROLS.** **THAT IS THE HOST'S OWN PER-REQUEST VALUE (A CACHE-BUSTER, A NONCE, A
     CORRELATION ID), AND IT IS NOT EVIDENCE OF ANYTHING.**
  3. **THE UNKNOWN REGION -- neither.** **THAT IS THE only KIND OF REGION THAT IS A CANDIDATE.**

**AND THE VERDICT IS: IF EVERY REGION IS AN ECHO REGION OR A NOISE REGION, IT IS AN ECHO. IF ANY
REGION IS UNKNOWN, IT IS A DIFFERENTIAL AND IT IS LOOKED AT BY HAND.**

**WHY THIS IS BETTER THAN EVERYTHING ELSE: IT IS A MEASUREMENT OF WHAT ACTUALLY DIFFERS, NOT A
GUESS ABOUT HOW THE ECHO IS ENCODED.** **THE LIST-BASED NORMALISER IS A GUESS; THIS IS A
MEASUREMENT. **AND THE NOISE REGION IS FOUND AUTOMATICALLY -- NO LIST OF PER-REQUEST IDENTIFIERS
NEEDS TO BE MAINTAINED, BECAUSE THE CONTROL MEASURES THE NOISE DIRECTLY.**

### L-SCOPE-LIST — AUDIT THE HOST LIST AGAINST A FRESH RESOLUTION BEFORE CLAIMING ESTATE-WIDE COVERAGE

**THE ESTATE SWEEP RAN OVER `full_live.txt` (27 826 NAMES, 6 826 IN SCOPE). THE AUDIT RESOLVED
THE FRESH HARVEST'S 61 656 NAMES (18 902 LIVE) AND COMPARED EVERY ONE WITH THE CORPUS: 203 LIVE
HOSTS WERE MISSING, 38 OUT OF SCOPE, AND 165 IN SCOPE AND never SWEPT.**

**SO THE ESTATE-WIDE CLAIM WAS 6 826 OF ~6 991 -- A 2.4 % HOLE THAT NOBODY MEASURED.** **A CORPUS
FILE IS A SNAPSHOT OF ONE SESSION'S ENUMERATION, AND THE ENUMERATION IS never FINISHED.**

**THE AUDIT IS CHEAP (ONE DoH RESOLUTION PER NAME, PARALLEL) AND IT IS THE DIFFERENCE BETWEEN "THE
CLASS IS CLOSED ESTATE-WIDE" AND "THE CLASS IS CLOSED ON THE LIST I HAPPENED TO HAVE."**

### L-LINEARDIFF — a quadratic diff on a 60 KB body is an hour of CPU for nothing

**`difflib.SequenceMatcher(None, a, b, autojunk=False)` IS QUADRATIC, AND A SWEEP THAT COMPARES
TWO 54-75 KB PAGE BODIES 150 TIMES WILL BURN AN HOUR OF CPU AND PRODUCE NOTHING.** **IT DID: THE
COMPLETE ARBITER OVER 38 CANDIDATES RAN FOR OVER AN HOUR ON EIGHT CORES AND WAS KILLED, NOT
FINISHED.**

**THE DIFFERENCE BETWEEN TWO HTTP BODIES THAT DIFFER IN A REFLECTED PAYLOAD IS *LOCAL*: A COMMON
PREFIX, THEN THE DIFFERING PART, THEN A COMMON SUFFIX.** **SO THE FAST AND CORRECT ALGORITHM
STRIPS THE COMMON PREFIX AND THE COMMON SUFFIX IN O(n) AND SPLITS only THE (SMALL) MIDDLE.**
```python
def regions(a, b):
    if a == b:
        return []
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    j = 0
    while j < (n - i) and a[len(a)-1-j] == b[len(b)-1-j]:
        j += 1
    ma, mb = a[i:len(a)-j], b[i:len(b)-j]
    if len(ma) <= 4000 and len(mb) <= 4000:
        # **ONLY THE SMALL MIDDLE GOES THROUGH THE SEQUENCE MATCHER.**
        ...
    return [('replace', ma[:300], mb[:300])]
```
**AND A LARGE MIDDLE IS ONE REGION -- AND IT IS NOT AN ECHO REGION, BECAUSE AN ECHO REGION'S
CHARACTERS ARE A SUBSET OF THE PAYLOAD'S OWN TWO CHARACTERS. SO THE FAST VERSION IS NOT LESS
STRICT; IT IS THE SAME TEST WITH THE SAME ANSWER.**

**THE GENERAL RULE: A HARNESS THAT COMPARES WHOLE HTTP BODIES must not USE A QUADRATIC ALGORITHM
ON THEM. AND A HARNESS THAT RUNS FOR AN HOUR WITHOUT PRINTING A RESULT IS A HARNESS THAT IS
STUCK, NOT A HARNESS THAT IS BUSY -- WATCH THE CPU AND KILL IT.**

### L-QUOTEINERT — BEFORE CALLING A PUBLISHED VALUE INJECTABLE, READ HOW IT IS QUOTED

**A VALUE SERVED AS A DOCUMENT CAN BE LIVE OR INERT, AND THE QUOTING DECIDES WHICH — AND THE
DIFFERENCE IS ONE CHARACTER.**

**THE MEASURED CASE.** **A PER-TENANT CONFIG SERVED AS `application/javascript` AND LOADED AS
`<script src=...>`, WITH NO CSP, CONTAINED A CUSTOMER-SUPPLIED FREE-TEXT FIELD:**
```js
window.config = {
  VITE_APP_ORG_NAME: "${orgName}",     <-- DOUBLE QUOTES
  ...
};
```
**EIGHT TENANTS STORED THE LITERAL TEXT `${orgName}`.** **A TEMPLATE EXPRESSION REQUIRES
BACKTICKS. **IN DOUBLE QUOTES IT IS LITERAL TEXT.** **SO THE PLACEHOLDER WAS A **SERVER-SIDE
GENERATION BUG**, NOT A CLIENT-SIDE INJECTION — AND A DOUBLE QUOTE IN THE VALUE WOULD HAVE BROKEN
OUT OF THE STRING ON EVERY VISITOR OF EVERY PAGE, BECAUSE THE FILE IS EXECUTED AND THERE IS NO
CSP.**

**THE GENERAL RULE, IN FOUR STEPS, AND IT IS CHEAP:**
  1. **READ THE SERVED DOCUMENT VERBATIM** — NOT A KEYWORD MATCH, THE WHOLE LINE.
  2. **DOUBLE QUOTES -> INERT.** **BACKTICKS -> LIVE.** **A JSON STRING -> INERT UNLESS THE
     PRODUCER ESCAPES THE QUOTE.**
  3. **AND THEN LOOK FOR THE PRODUCER'S ESCAPING.** **IF THE DOCUMENT IS GENERATED SERVER-SIDE BY
     A TEMPLATE, THE ESCAPING IS THE SERVER'S, AND A CUSTOMER-CONTROLLED VALUE IS A BREAKOUT
     CANDIDATE. **IF IT IS GENERATED BY STRING CONCATENATION INTO DOUBLE QUOTES WITH NO
     ESCAPING, A CUSTOMER-CONTROLLED VALUE IS ALSO A BREAKOUT CANDIDATE — AND THAT IS THE CASE
     THAT NEEDS PROOF.**
  4. **AND A BREAKOUT CANDIDATE IS NOT A FINDING UNTIL A REAL VALUE EXERCISES IT** (see
     `L-BREAKOUTDATA`).

**THE MIRROR RULE, AND IT IS THE SAME RULE READ BACKWARDS: **IF YOU FIND A VALUE IN A SERVED
DOCUMENT THAT *CONTAINS* `${...}` OR `#{...}` OR `<%...%>`, THEN THE VALUE IS EITHER (a) A
GENERATION BUG IN THE PRODUCER — which is a data-quality observation and often the only finding —
OR (b) **A LIVE TEMPLATE EXPRESSION, AND THEN THE PRODUCER IS EVALUATING SOMETHING THE CUSTOMER
CONTROLS.** **SO THE PLACEHOLDER IN THE DATA IS A POINTER TO THE PRODUCER, AND THE PRODUCER IS
WHERE THE ESCAPING LIVES.**

### L-GRAPHQLFILTER — THE GRAPHQL FILTER-INPUT CONTRACT IS THE PARAMETER MAP, AND THE CARRIER IS A
SEPARATE CHANNEL

**A URL SWEEP CANNOT REACH A GRAPHQL ARGUMENT, BECAUSE THE ARGUMENT TRAVELS INSIDE THE QUERY
BODY, NOT IN THE URL.** **SO A GRAPHQL ENDPOINT IS A CHANNEL THAT A PARAMETER SWEEP SILENTLY
SKIPS — AND IT IS THE ONE PLACE WHERE A CLIENT-SUPPLIED STRING IS HANDED TO A QUERY BUILDER.**

**THE ORDER OF WORK THAT WORKS:**
  1. **THE CARRIER SWEEP.** **`GET`/`POST` AT `/graphql`, `/api/graphql`, `/v1/graphql` OVER EVERY
     HOST. **THE ANSWER IS NOT THE STATUS -- IT IS THE ERROR SHAPE, AND THE SHAPE IDENTIFIES THE
     SERVER:**
```
{"errors":[{"message":"Syntax Error: Unexpected <EOF>"}]}                        <- a GraphQL parser
{"errors":[{"message":"Mutations are forbidden in GET requests"}]}                <- GitLab
{"errors":[{"message":"You don't have permission to access this.","extensions":{"code":"FORBIDDEN"}}]}  <- Hasura
{"errors":[{"message":"This operation has been blocked as a potential Cross-Site Request Forgery (CSRF). Please either specify a 'content-type' header ..."}]}  <- Apollo
```
     **A 404 PAGE THAT MERELY MENTIONS "GRAPHQL" IS NOT A SERVER.**
  2. **THE INTROSPECTION — AND READ THE FILTER INPUTS, NOT JUST THE TYPE LIST.**
     **THE INTROSPECTION NAMES EVERY ARGUMENT AND ITS TYPE, AND THE `*WhereInput` OBJECTS ARE
     THE PARAMETER MAP:**
```
input ProductWhereInput { flavor:String  id:ID  ids:[ID]  os:String
                           productCategoryId:Int  productFamilyId:Int  ram:Int
                           search:String  serviceId:Int  vCPU:Int }
input PriceWhereInput  { billingType:String  currency:String  duration:String  region:String }
products(includeHistoricalPrices:Boolean, orderBy:ProductOrderByInput,
         priceWhere:PriceWhereInput, take:Int, where:ProductWhereInput)
```
     **A `where` INPUT WITH A `search: String` IS A TEXT-SEARCH SINK. **THE INTROSPECTION IS
     ALSO THE only PLACE THE `orderBy` ALLOW-LIST ENUM LIVES — AND AN ENUM IS THE APPLICATION'S OWN
     ALLOW-LIST, WHICH IS A CONTROL, NOT A VULNERABILITY — BUT THE ENUM IS STILL THE PLACE A
     COLUMN NAME IS INTERPOLATED.**
  3. **THEN THE ARGUMENT CHANNEL** — THE BOOLEAN PAIR **INSIDE THE ARGUMENT**, WITH EVERYTHING
     ELSE HELD CONSTANT, AND **THE USUAL CONTROL: IF TWO DIFFERENT BENIGN VALUES PRODUCE THE
     IDENTICAL ANSWER, THE ARGUMENT never REACHED A FILTER AND EVERY COMPARISON AGAINST IT IS
     MEANINGLESS.**
  4. **AND CHECK THE INTROSPECTION / DATA ASYMMETRY AS ITS OWN FINDING.** **A SERVER THAT SERVES
     `__schema` TO ANONYMOUS CALLERS WHILE REFUSING EVERY DATA QUERY WITH `Missing bearer token`
     HAS A SPLIT PERMISSION CONFIGURATION. **THAT IS A REAL, IF LOW, DISCLOSURE — AND THE HOST
     SET must BE CHECKED ARITHMETICALLY BEFORE IT IS FILED (see `L-FLEETDELTA`).**

**AND THE `take` ARGUMENT IS A SECOND SINK: AN INTEGER USED AS A `LIMIT`.**

### L-ERRISERROR — AN ERROR SIGNATURE must REQUIRE AN *ERROR* SHAPE

**A NAIVE DBMS-SIGNATURE REGEX MATCHES THE WORD "PostgreSQL" IN A SCHEMA DOCUMENT THAT DESCRIBES
ITS OWN BACKING STORE, AND REPORTS IT AS A SQL ERROR IN A `200`.** **THE MEASURED CASE: A
GITLAB GRAPHQL SCHEMA CONTAINED THE PROSE "Instance wide usage data for events stored in either
PostgreSQL (default) or ClickHouse (when configured)" -- AND THE SIGNATURE FIRED.**

**THE FIX IS NOT TO DROP "PostgreSQL" -- IT IS TO REQUIRE THE *ERROR* SHAPE:**
```
sql syntax error | syntax error at or near | unclosed quotation
you have an error in your sql syntax | PSQLException: | BadSqlGrammar
SQLGrammarException | SQLException: | Invalid column name | Unknown column
Undefined table | relation "..." does not exist | could not determine data type
SQLITE_ERROR | ORA-\d{5} | MySQLSyntaxErrorException | com\.mysql\.jdbc\.exceptions
```
**NOTE THE COLONS AND THE PUNCTUATION: **AN ERROR STRING HAS A SHAPE, AND THE SHAPE IS WHAT THE
REGEX must DEMAND.** **A PRODUCT NAME, A STORAGE-ENGINE NAME, OR A SENTENCE IN A DESCRIPTION IS
NOT AN ERROR.**

**AND THE DEEPER RULE: **AN ERROR SIGNATURE IS A *CHANNEL*, AND A CHANNEL must BE PROVEN ON THE
CONTROL.** **IF THE SAME REGEX FIRES ON A CLEAN REQUEST, IT IS A PATTERN, NOT A SIGNATURE.**

### L-MAPTAIL — A SOURCE MAP'S `sourcesContent` IS AT THE TAIL, AND THE MAP IS THE FASTEST ROUTE TO
THE PARAMETER MAP

**A VITE/WEBPACK SOURCE MAP'S KEY ORDER IS `{"version":3,"file":…,"mappings":"…","sources":[…],
"sourcesContent":[…]}`.**  **THE GIANT `mappings` STRING COMES FIRST AND CAN RUN TO MEGABYTES, SO
**`sourcesContent` IS NOT IN THE FIRST 64 KB AND NOT IN THE MIDDLE** -- A BOUNDED HEAD OR MIDDLE
PROBE CANNOT PROVE IT.

**THE CORRECT PROBES:**
  * **TO PROVE A MAP CARRIES THE ORIGINAL SOURCE, READ **ONE MAP PER DISTINCT BUILD** IN FULL.
    **THE BUILD COUNT IS SMALL (FOUR, FOR 202 TENANTS) AND THE READ IS 8.6 MB INSTEAD OF 525 MB.**
  * **TO LOCATE THE KEYS WITHOUT A FULL READ, PARSE THE JSON -- Do not GREP THE BYTES.**

**AND THE MAP IS THE FASTEST ROUTE TO THE PARAMETER MAP AND TO THE ROUTE TABLE THAT NO CRAWLER
FINDS.** **A VUE/TS SPA'S `src/common/services/api.ts` IS AN OBJECT LITERAL OF EVERY ENDPOINT THE
APPLICATION CALLS, AND A `src/common/util/index.ts` NAMES THE PREFIX OF EACH BACKEND SYSTEM --
SO THE FULL PATH OF EVERY ENDPOINT IS **DERIVABLE**, NOT GUESSED.** **AND THE MAP NAMES THE
SENSITIVE SINK: A `getEnvironmentValue` OBJECT THAT EXPORTS A CUSTOMER-SUPPLIED FIELD, OR A
`v-html` IN A TEMPLATE.**

**AND THE READING RULE FOR A MAP: **COUNT THE `v-html` / `unsafeHTML` / `innerHTML` OCCURRENCES
PER SOURCE AND LOOK FOR THE FIELD YOU CARE ABOUT IN EACH OF THEM.** **A VALUE THAT IS **EXPORTED**
IS NOT A SINK; A VALUE THAT IS **RENDERED** IS.** **AND THE LAZY CHUNKS ARE WHERE THE OTHER
ROUTES LIVE -- AN SPA LOADS ITS ROUTES LAZILY, SO THE CHUNKS ARE NOT OPTIONAL.** **FETCH THEM
FROM THE ENTRY'S OWN DYNAMIC-IMPORT LIST, AND REMEMBER THAT A CHUNK URL IS A **PATH**, NOT A FULL
URL -- A `split('/', 1)[0]` ON A PATH GIVES AN EMPTY HOST AND A CLEAN, CONVENIENT ZERO.**

### L-ROOTPATHVOID — A QUERY PARAMETER SENT AT THE ROOT OF AN SPA IS READ BY NOTHING, AND A SWEEP
THAT DOES IT IS NOT A SQLi TEST

**THIS IS THE MOST important LESSON OF THE PASS, AND IT INVALIDATES THE SCOPE OF EVERY "0
DIFFERENTIALS" THAT WAS MEASURED AT THE ROOT.**

**THE FACT: **A SINGLE-PAGE APPLICATION SERVES THE SAME HTML SHELL FOR EVERY PATH AND EVERY QUERY
STRING.** **SO `GET /?name=<PAYLOAD>` ON AN SPA RETURNS THE SHELL, AND **THE SHELL DOES NOT READ
`name`**.** **THE PARAMETER only REACHES A DATABASE IF THE APPLICATION'S OWN CODE SENDS IT TO AN
API -- AND THAT API IS A **DIFFERENT PATH**, AND **THE PATH IS DISCOVERABLE FROM THE BUNDLE.**

**THE MEASURED CASE: **THE HUNT'S ESTATE-WIDE SWEEP SENT 109 216 REQUESTS -- 6 826 HOSTS x 8
PARAMETER NAMES x 2 HALVES -- ALL AT `/?name=...`.** **AND THE RESULT WAS READ AS "THE SQLi CLASS
IS CLOSED, 0 DIFFERENTIALS."** **IT WAS NOT. **THE 109 216 REQUESTS ESTABLISHED THAT **THE ROOT
DOCUMENT IS PARAMETER-INSENSITIVE** -- WHICH IS AN SPA'S NATURE AND NOT A STATEMENT ABOUT THE
PARAMETERS AT THEIR REAL ENDPOINTS.**

**THE FOUR SWEEPS THAT DID IT, AND THE ONE-LINE MARKER IN EACH:**
```
newdom_precise_sqli.py:104   pa = '/?%s=%s' % (pname, q(a, safe=''))
sqli_timing.py:100           rc, tc = timed(host, '/?%s=1' % pname)
sqli_timing_estate.py:88     r1, t1 = timed(host, '/?%s=1' % pname, ip)
wordpress_sqli.py:174        tasks.append((h, '/?%s=%%s' % p, p))
waf_host_sweep.py:43         p = probe(host, '/?%s' % urllib.parse.quote(PLAIN, safe=''), ...)
```
**AND THE RESULTING 404/200 SHELL ECHOES ARE **NOT** FINDINGS -- THEY ARE THE APP REFLECTING THE
QUERY STRING INTO ITS OWN PAGE.**

**THE RULE, IN THREE STEPS:**
  1. **BEFORE SWEEPING A HOST, FIND THE PATH THE PARAMETER ACTUALLY TRAVELS.** **THE BUNDLE NAMES
     IT: `fetch("/api/...?" + q)`, `axios.get(BASE + "/x", {params: {…}})`, `URLSearchParams`.**
  2. **IF THE PATH IS NOT KNOWN, SAY SO IN THE RESULT.** **"THE PARAMETER WAS SENT AT THE ROOT,
     WHERE AN SPA READS NOTHING" IS A DIFFERENT VERDICT FROM "THE PARAMETER IS NOT INJECTABLE", AND
     THE RECORD must CARRY THE DIFFERENCE.**
  3. **AND A SWEEP'S SCOPE must BE STATED IN THE UNITS THE TEST WAS IN** -- "109 216 requests at the
     root path" and "3 689 adjudicated pairs at 59 real endpoints" are not the same claim, and the
     second is the one that means something.

**THE CHEAP TEST THAT PROVES A SWEEP IS VACUOUS BEFORE IT RUNS:**
**SEND TWO DIFFERENT BENIGN VALUES AT THE ENDPOINT AND COMPARE.** **IF THE ANSWERS ARE IDENTICAL,
THE PARAMETER never REACHED A FILTER AND EVERY COMPARISON AGAINST IT IS MEANINGLESS.** **THIS IS
THE SAME VACUITY GUARD THE HUNT USES EVERYWHERE, AND ON A ROOT-PATH SWEEP IT FIRES ON EVERY SINGLE
REQUEST -- WHICH IS THE SIGNATURE OF A VACUOUS SWEEP.**

### L-MINERQUALITY — A MINED PARAMETER NAME must BE VALIDATED BEFORE IT IS SENT, OR THE MINER IS
SENDING VARIABLES

**A REGEX THAT MATCHES **JS OBJECT-LITERAL KEYS** YIELDS VARIABLE NAMES, NOT QUERY PARAMETERS.**

**THE MEASURED CASE: **THE MINER RECOVERED 586 "PARAMETER NAMES" AND ITS TOP NAMES WERE `e`, `a`,
`c`, `n`, `t`, `r`, `o`, `l`, `s`, `d`, `i`, `null`, `u`, `p`, `m`, `b`, `v`, `f` -- **145 OF THE
586 ARE ONE OR TWO CHARACTERS**, AND **206 ARE ARRAY-INDEX NOTATION** (`e[0]`, `n[a]`).** **Only
**234** ARE REAL-LOOKING (3+ CHARACTERS, PLAIN) AND **Only **34** ARE **ALSO** SQL-REACHABLE.**

**THE VALIDATION, AND IT IS FOUR CHEAP TESTS ON THE MINED SET:**
  1. **LENGTH >= 3** -- a one- or two-character name is a variable, not a parameter.
  2. **NO ARRAY-INDEX NOTATION** -- `e[0]` and `n[a]` are indexed accesses, not names.
  3. **THE CARRIER TAG must BE A REAL CARRIER** -- `query-string`, `urlsearchparams`, `params-object`
     are; a bare object key is not.
  4. **AND THE NAME must BE IN THE APPLICATION'S OWN VOCABULARY** -- a name the app itself sends is
     a parameter; a name the app never sends is a guess.

**AND THE COUNTER-PROOF: **A MINED NAME THAT IS never SENT IS NOT A GAP IN THE COVERAGE -- IT IS A
GAP IN THE MINER.** **SO THE MINER'S OWN YIELD must BE COUNTED AND PUBLISHED: "586 MINED, 234
REAL-LOOKING, 34 SQL-REACHABLE" IS THE HONEST FIGURE, AND "586 PARAMETER NAMES" IS NOT.**

**AND THE FILE-NAME TRAP THAT CAUSED IT: **THE MINER WROTE ITS OUTPUT TO `*_sf.json` AND THE
SWEEP READ `*.json` -- A **2-BYTE `{}`**.** **SO EVERY HOST RECEIVED only THE GENERIC NAMES AND THE
DISTINCT PARAMETER SET OVER ALL 704 ROWS WAS **ONE**.**

**THE RULE: **Never TRUST THAT A FILE THE HARNESS READS CONTAINS WHAT THE HARNESS PROMISES. **
**ASSERT ON THE CONTENT: `assert len(params) > 0`, OR PRINT THE DISTINCT PARAMETER SET COUNT AND
MAKE IT PART OF THE OUTPUT.** **A SWEEP THAT SILENTLY FELL BACK TO ITS GENERIC LIST LOOKED EXACTLY
LIKE A SWEEP THAT FOUND NOTHING.**

### L-ADJUDICATORNOTWEAKER — THE ARBITER'S NOISE LIST must BE THE UNION OF EVERY LIST THE
DETECTORS USE

**THE ADJUDICATOR IS THE LAST LINE OF DEFENCE, SO IT must not BE THE WEAKEST LINK.**

**THE MEASURED CASE: **`sqli_arbiter.py` -- WHICH ADJUDICATES THE FINAL SURVIVORS -- CARRIED **FIVE**
NOISE PATTERNS, WHILE `newdom_param_sqli.py`, WHICH PRODUCED THE CANDIDATES, CARRIED **SEVENTEEN**.**
**THE MISSING TWELVE INCLUDE THE TWO THAT DECIDE A CLOUDFRONTED HOST:**
  * **THE CLOUDWAF BLOCK PAGE'S "FALSE ALARM ID"** -- `02-55-47-20261129141629-fe4a1319`:
    **A TIMESTAMP AND A HEX TOKEN, NEW ON EVERY BLOCKED REQUEST.**
  * **THE CLOUDWAF 418 BLOCK PAGE'S PER-REQUEST IFRAME FRAGMENT** --
    `418.html#0000-0000-0000-13-<32 hex>`: **A RANDOM CORRELATION TOKEN, NEW ON EVERY BLOCKED
    REQUEST, AND IT IS THE *WHOLE* OF THE "DIFFERENTIAL" ON A CLOUDFLAW-BLOCKED HOST.**

**SO THE ARBITER, GIVEN A BLOCKED PAIR, SAW A DIFFERING REGION THAT NEITHER THE ECHO RULE NOR THE
NOISE RULE EXPLAINED -- AND IT MANUFACTURED A SURVIVOR OUT OF THE TOKEN.**

**THE RULE: **IF ANY HARNESS IN THE HUNT MASKS A NOISE SOURCE, THE ARBITER must MASK IT TOO. **
**THE CHEAP WAY: **PUT THE NOISE LIST IN ONE MODULE AND IMPORT IT EVERYWHERE, SO THE UNION IS
AUTOMATIC.** **AND THE COROLLARY: **A SURVIVOR THAT DISAPPEARS WHEN THE ARBITER'S LIST GREW IS
NOT A SURVIVOR AT ALL -- SO EVERY EXISTING CANDIDATE must BE RE-ADJUDICATED WHEN THE LIST CHANGES.**

**AND THE PER-REQUEST-TOKEN TEST, WHICH IS CHEAPER THAN ANY LIST:**
**SEND THE SAME REQUEST TWICE AND DIFF IT. **IF THE DIFFERING REGION MOVES OR ITS CONTENT CHANGES
BETWEEN TWO IDENTICAL REQUESTS, IT IS NOISE -- NO LIST NEEDED.**

### L-UNREACHABLEISNOTUNTESTED — A HOST BLOCKED AT THE CONTROL IS UNREACHABLE, AND A SELF-VARYING
CONTROL MAKES THE PAIR VOID

**TWO KINDS OF "NOT TESTED" LOOK IDENTICAL IN A RESULTS TABLE AND ARE NOT.**

**THE MEASURED CASE: **147 HOSTS WERE CLASSIFIED AS "WAF" AND EXCLUDED FROM THE SWEEP. **BUT
**117 OF THEM ANSWER `403` OR `418` ON THE **CONTROL** TOO** -- 77 x `403` and 40 x `418` -- **SO
THEY WERE **UNREACHABLE**, NOT UNTESTED. **Only **30** HAD A REAL APPLICATION CONTROL.** **AND
THE OTHER VACUITY: **IN THE 11 135-ROW PATH SWEEP, **6 101 ROWS (55 %) ARE `SELF-VARYING`** -- THE
CONTROL VARIES BY ITSELF -- **SO THE PAIR WAS never COMPARABLE.**

**THE RULE: **REPORT THE COVERAGE IN FOUR BUCKETS, never IN TWO:**
  1. **THE ADJUDICATED PAIRS** -- the ones a control and a pair were actually compared.
  2. **THE VOID PAIRS** -- the control varies by itself.
  3. **THE UNREACHABLE HOSTS** -- the control is blocked too.
  4. **THE WAF-BLOCKED HOSTS** -- the control is normal and the payload is blocked.

**AND "0 DIFFERENTIALS OVER 109 216 REQUESTS" IS A DIFFERENT CLAIM FROM "0 DIFFERENTIALS OVER 3 689
ADJUDICATED PAIRS", AND only THE SECOND ONE IS A CLOSURE.**

### L-UNSTABLESURFACE — a surface that is not byte-stable manufactures differentials out of nothing

**SEE `triage-validation`'s `L-SCOPEOFZERO` AND `L-VACUOUSZERO`.**

**THE ONE-LINE VERSION: **A RESPONSE THAT IS NOT BYTE-STABLE -- **THE KEYS OF A JSON DOCUMENT IN
A DIFFERENT ORDER, OR A PER-REQUEST NONCE EMBEDDED IN THE PAGE -- PRODUCES RAW DIFFS THAT ARE
INDISTINGUISHABLE FROM AN INJECTION. **SO CANONICALISE BEFORE DIFFING, AND MAKE THE STABILITY OF
THE SURFACE A GATE: **TWO IDENTICAL CONTROLS THAT DIFFER MEAN NO PAIR ON THAT SURFACE CAN BE
ADJUDICATED.**

**THE MEASURED CASE, IN TWO SHAPES, AND BOTH FROM ONE SWEEP THAT PRODUCED 354 "DIFFERENTIALs" THAT
WERE NOT DIFFERENTIALS:**
  * **THE JSON KEY ORDER.** **20 IDENTICAL REQUESTS PRODUCED **4** DISTINCT RAW BODIES AND **1**
    DISTINCT CANONICAL BODY; **Only 24 % OF THE 190 PAIRS OF IDENTICAL REQUESTS AGREED AT THE RAW
    BYTE LEVEL.** **SO A SINGLE PAIR OF IDENTICAL CONTROLS -- WHICH IS WHAT A NOISE TEST USES --
    FAILS TO ESTABLISH THE NOISE BASELINE **76 % OF THE TIME** -- AND THE ARBITER MANUFACTURED 91
    DIFFERENTIALS OUT OF A KEY PERMUTATION.**
  * **THE PER-REQUEST NONCE IN THE SPA SHELL.** **8 IDENTICAL GETS PRODUCED **8** DISTINCT RAW
    BODIES AND **64** DIFFERING REGIONS, **EVERY ONE OF THEM RANDOM HEX**. **THE 22 KB HTML SHELL
    WAS THE SAME DOCUMENT EVERY TIME.**

**THE FIX, IN TWO LINES OF ARCHITECTURE:**
  * **CANONICALISE.** **A JSON BODY IS RE-SERIALISED WITH ITS KEYS SORTED BEFORE IT IS DIFFED.
    A NON-JSON BODY IS LEFT ALONE -- ITS INSTABILITY IS CAUGHT BY THE GATE BELOW INSTEAD, WHICH IS
    THE HONEST WAY, BECAUSE MASKING THE NONCE IS WHAT THE GATE IS FOR.**
  * **THE STABILITY GATE.** **REQUEST THE CONTROL TWICE **BEFORE** THE INJECTION PAIR. **IF THE
    TWO IDENTICAL CONTROLS DIFFER, THE VERDICT IS `UNSTABLE` -- A VOID, NOT A DIFFERENTIAL AND NOT
    A NEGATIVE.** **THIS IS THE CONTROL-AGAINST-ITSELF TEST PROMOTED FROM A NOISE LIST TO A
    GATE, AND IT IS THE only THING THAT CATCHES BOTH CLASSES AT ONCE.**

**AND THE DECISIVE DISCRIMINATOR, WHICH IS CHEAPER THAN ANY DIFF: **THE PAYLOAD DID NOT APPEAR IN
**ANY** OF THE 354 BODIES.** **IF THE VALUE YOU INJECTED never APPEARS IN THE OUTPUT, THE OUTPUT
CANNOT BE REFLECTING IT, AND THE DIFFERENCE IS THE HOST'S OWN NOISE.**

### L-VACUITYFIRST — THE VACUITY MEASUREMENT IS A **LABEL**, never A SKIP

**Caution CORRECTED IN PLACE (2026-11-30). **THE ORIGINAL FORM OF THIS LESSON SAID THE VACUITY GATE
"DISQUALIFIES THE MAJORITY OF THE SURFACE" AND THAT THE PARAMETER "REACHES NO FILTER" WHEN TWO
BENIGN VALUES AGREE. **THAT IS **WRONG**, AND A **LOCAL KNOWN-VULNERABLE ENDPOINT** IS WHAT
PROVED IT: **AN EXACT-MATCH LOOKUP MISSES ON **BOTH** ARBITRARY BENIGN VALUES, SO THE TWO AGREE,
SO THE PARAMETER LOOKED INERT -- **WHILE IT WAS INJECTABLE.** **SO: **Always SEND THE INJECTION
PAIR, AND NAME THE LABEL FOR WHAT IT SHOWS: **"THIS VALUE MATCHES NOTHING".**

**THE ONE-LINE VERSION: **SEND TWO DIFFERENT BENIGN VALUES AND COMPARE THEM CANONICALLY -- **AND
USE THE RESULT TO LABEL THE ROW, **Never** TO SKIP THE TEST.**

**THE MEASURED CASE OF THE CORRECTION: **ON THE LOCAL KNOWN-VULNERABLE ENDPOINT, **THE
STRING-OR SHAPE RETURNED 88 BYTES AGAINST 35** -- **AND THE PARAMETER HAD BEEN REPORTED AS
"REACHING NO FILTER" BY THE UNCORRECTED GATE.**

### L-STRIPORDER — a set of alternative spellings has no order, and a short form destroys a long one's match

**THE ONE-LINE VERSION: **WHEN YOU STRIP A PAYLOAD FROM A RESPONSE IN EVERY SPELLING IT COULD HAVE
BEEN ECHOED AS, **SORT THE SPELLINGS LONGEST-FIRST** -- BECAUSE A SET HAS NO ORDER, AND A SHORT
FORM APPLIED FIRST (THE MARKER) DESTROYS THE MATCH OF THE LONGER ONE (THE FULL URL-ENCODED
PAYLOAD), LEAVING THE PAYLOAD'S TAIL BEHIND -- **WHICH READS AS A DIFFERENTIAL.**

**THE MEASURED CASE: **THE HUNT'S OWN NEW HARNESS PRODUCED **5** FALSE DIFFERENTIALS BECAUSE OF
THIS ONE-LINE DEFECT. **THE FIX WAS ONE LINE: `sorted(set(forms), key=len, reverse=True)`.**

**AND THE GENERAL RULE: **ANY "REMOVE EVERY SPELLING OF X" STEP must HAVE A DETERMINISTIC ORDER,
AND THE ORDER must BE **LONGEST-FIRST**, BECAUSE THE SPELLINGS ARE NESTED INSIDE EACH OTHER.**

### L-SELFTEST — a harness that prints a zero must be run on an input known to differ

**THE ONE-LINE VERSION: **A CLEAN ZERO FROM A HARNESS IS EVIDENCE OF NOTHING UNTIL THE HARNESS HAS
BEEN SHOWN TO SAY "DIFFERENCE" WHEN THERE IS ONE. **SO WRITE A SELF-TEST WITH **KNOWN RIGHT
ANSWERS** -- IDENTICAL PAIR -> ECHO; PAYLOAD ECHOED -> ECHO; **A REAL VALUE DIFFERING ->
DIFFERENTIAL**; A REAL DIFFERENCE **AND** THE PAYLOAD ECHOED -> DIFFERENTIAL; THE IDENTICAL
CONTROLS DIFFERING -> UNSTABLE; THE SAME JSON REORDERED -> ECHO -- **AND RUN IT BEFORE EVERY
SWEEP.**

**THE MEASURED CASE: **THE SIX CASES ABOVE, AND THE TWO THAT MATTER MOST ARE THE MIDDLE ONES:
**THE HARNESS must STILL REPORT A DIFFERENTIAL WHEN A REAL VALUE DIFFERS, EVEN IF THE PAYLOAD IS
ALSO ECHOED.** **A STRIPPER THAT IS TOO AGGRESSIVE TURNS EVERY CANDIDATE INTO AN ECHO, AND THE
SWEEP PRINTS A BEAUTIFUL ZERO.**

### L-SHAPELADDER — a boolean pair that cannot differ in the context it is sent in is a blind spot, not a negative

**SEE `triage-validation`'s `L-SCOPEOFZERO` AND `hunt-sqli`'s `L-SHAPELADDER`.**

**THE ONE-LINE VERSION: **`X' AND '1'='1` AGAINST `X' AND '1'='2` **CANNOT DIFFER ON AN
EXACT-MATCH OR NUMERIC PARAMETER** -- BOTH HALVES MATCH NOTHING, SO BOTH RETURN THE SAME EMPTY
RESULT, AND THE HARNESS READS THAT AS A CLEAN NEGATIVE. **SO A BOOLEAN SWEEP must CARRY A
**LADDER** OF SHAPES, AND IT must STOP AT THE FIRST ONE THAT DIFFERENCES.**

**THE MEASURED CASE, AGAINST A LOCAL KNOWN-VULNERABLE ENDPOINT (`?artist=` ON A NAIVE SQLITE
CONCATENATION):**
| the shape | the first half | the second half | the result |
|---|---|---|---|
| **THE STRING-AND SHAPE** | `Sq7Z' AND '1'='1` -> 35 bytes | `Sq7Z' AND '1'='2` -> 35 bytes | **IDENTICAL -- AND THE INJECTION IS RIGHT THERE** |
| **THE STRING-OR SHAPE** | `Sq7Z' OR '1'='1` -> **88 bytes** | `Sq7Z' OR '1'='2` -> 35 bytes | **DIFFERENTIAL -- THE INJECTION FOUND** |

**SO THE THREE SHAPES, EACH WITH ITS OWN EXPLICIT B HALF AND ITS OWN MARKER:**
  1. **THE STRING-AND SHAPE** -- `X' AND '1'='1` / `X' AND '1'='2`. **THE CLASSIC ONE.**
  2. **THE NUMERIC-AND SHAPE** -- `1 AND 1=1` / `1 AND 1=2`. **FOR A NUMERIC COLUMN, WHERE THE
     QUOTE IN SHAPE 1 IS A SYNTAX ERROR RATHER THAN A BREAKOUT.**
  3. **THE STRING-OR SHAPE** -- `X' OR '1'='1` / `X' OR '1'='2`. **THE UNIVERSAL ONE: ON AN
     EXACT-MATCH LOOKUP THE FIRST HALF RETURNS EVERY ROW AND THE SECOND RETURNS NONE, SO IT
     DIFFERENCES WHERE THE AND SHAPE CANNOT.**

**AND WHY IT MATTERS MORE THAN IT LOOKS: **THE ENTIRE "0 SQLi ACROSS THE ESTATE" RESULT WAS
MEASURED WITH THE AND SHAPE ALONE -- **WHICH IS BLIND TO THE MOST COMMON INJECTION CONTEXT.** **SO
A CLEAN ZERO FROM AN AND-SHAPE-ONLY SWEEP IS NOT A CLOSURE; IT IS A MEASUREMENT OF ONE SHAPE.**

**AND THE COST IS BOUNDED: **THE LADDER STOPS AT THE FIRST DIFFERENTIAL, SO IT COSTS TWO
EXTRA REQUESTS PER (HOST, PARAMETER) AND NOT TWELVE.**

### L-VACUITYLABEL — the vacuity measurement is a LABEL, never a skip

**THE ONE-LINE VERSION: **TWO DIFFERENT BENIGN VALUES PRODUCING THE SAME DOCUMENT DOES **NOT** PROVE
THE PARAMETER IS INERT -- **AN EXACT-MATCH LOOKUP MISSES ON BOTH ARBITRARY VALUES AND SO LOOKS
IDENTICAL, WHILE THE INJECTION PAYLOAD MATCHES. **SO THE MEASUREMENT LABELS THE ROW; IT never
SKIPS THE INJECTION PAIR.**

**THE MEASURED CASE: **THE FIRST VERSION OF THE HUNT'S CORRECTED HARNESS SENT TWO BENIGN VALUES
AND SKIPPED THE PAIR WHEN THEY MATCHED -- **AND ON A LOCAL KNOWN-VULNERABLE ENDPOINT IT REPORTED
"THE PARAMETER REACHES NO FILTER" FOR A PARAMETER THAT WAS INJECTABLE.** **THE FIX: **Always
SEND THE PAIR, AND RENAME THE LABEL FROM "INERT" TO "**THIS VALUE MATCHES NOTHING**" -- BECAUSE
THAT IS ALL THE MEASUREMENT SHOWS.**

**AND THE GENERAL RULE: **A GATE THAT CAN PRODUCE A FALSE NEGATIVE IS THE MOST DANGEROUS KIND OF
GATE, BECAUSE IT MAKES THE SWEEP PRINT A BEAUTIFUL ZERO. **A MEASUREMENT THAT LABELS A ROW IS
SAFE; A MEASUREMENT THAT SKIPS A TEST IS NOT.**

### L-GENERATORORDER - a generator that truncates from its own marker must be run in ascending order

**SEE `triage-validation`'s `L-GENERATORORDER`.**

**THE ONE-LINE VERSION: **ONE ASSEMBLER IS THE only ENTRY POINT FOR A MULTI-GENERATOR DOCUMENT, IT
RUNS THE GENERATORS IN ASCENDING ORDER, AND IT **VERIFIES** THE ORDERING INVARIANT ITSELF.**

### L-NOISESLOT — the per-request noise is identified BY ITS CONTEXT, not by its value and not by a pattern

**SEE `triage-validation`'s `L-SCOPEOFZERO`.**

**THE ONE-LINE VERSION: **A HOST'S PER-REQUEST VALUE (A NONCE, A TIMESTAMP, A CORRELATION ID) IS
**IDENTIFIABLE BY **WHERE** IT IS** -- **THE SAME PREFIX AND THE SAME SUFFIX SURROUND IT IN EVERY
RESPONSE** -- **AND THAT IS THE only WAY TO MASK IT, BECAUSE **THE CANDIDATE'S OWN COPY OF THE
VALUE IS **DIFFERENT** FROM BOTH CONTROLS'** (THEY ARE RANDOM) **AND A PATTERN IS TOO COARSE.**

**THE THREE APPROACHES, AND ALL THREE WERE MEASURED:**
  * **BY VALUE (MASK THE CONTROLS' LITERAL SPANS):** **IT MASKS NOTHING IN THE CANDIDATE** -- THE
    CANDIDATE'S NONCE IS A DIFFERENT STRING. **MEASURED: THE CANDIDATE STILL READ AS A
    DIFFERENTIAL.**
  * **BY PATTERN (`\b[0-9a-f]{16,}\b`):** **IT MISSES THE SERVICENOW NONCE, WHICH IS **8** HEX
    CHARACTERS LONG** -- **AND A LOOSER RULE WOULD MASK A VALUE THAT MATTERS.**
  * **BY CONTEXT (THE SLOT):** **IT WORKS.** **DIFF THE TWO IDENTICAL CONTROLS, TAKE EVERY SPAN
    THAT DIFFERS **WITH THE 32 CHARACTERS BEFORE AND AFTER IT**, AND MASK THAT SPAN **WHEREVER THE
    SAME CONTEXT APPEARS** IN the candidate bodies.**

**AND THE ORDER IS LOAD-BEARING: **THE SLOTS ARE COMPUTED FROM THE **CANONICALISED** CONTROLS AND
APPLIED TO THE **CANONICALISED** CANDIDATES** -- **BECAUSE A JSON BODY'S CANONICAL FORM
RE-SERIALISES ITS KEYS, SO A CONTEXT LIKE `{"n": "` **DOES NOT APPEAR IN THE RAW BODY** -- **AND
APPLYING IT TO THE RAW BODY MASKS NOTHING.**

### L-RESIDUALVOID — on a surface that was unstable, a residual difference is a VOID, not a differential

**THE ONE-LINE VERSION: **IF THE TWO IDENTICAL CONTROLS DIFFERED, THEN A RESIDUAL DIFFERENCE
AFTER THE NOISE HAS BEEN MASKED **CANNOT BE ATTRIBUTED TO THE INJECTION** -- **SO IT IS A VOID.**

**THE MEASURED CASE: **THE SERVICENOW SPA SHELL **SHIFTS EVERY OFFSET** WHEN ITS RANDOM NONCE
CHANGES LENGTH, SO AFTER MASKING THE NONCE THE RESIDUAL IS "300" AGAINST "299" -- **A DIFFERENCE
THAT IS NOT THE INJECTION AND NOT THE NOISE, BUT A CONSEQUENCE OF THE NOISE.**

**AND THE RULE IS THE ORIGINAL STABILITY GATE, APPLIED **AFTER** THE MASKING HAS RESCUED EVERYTHING
IT CAN: **Only A SURFACE WHOSE TWO IDENTICAL CONTROLS ARE **IDENTICAL** CAN PRODUCE A
DIFFERENTIAL.**

### L-VERDICTCONSISTENT — the summary verdict must agree with every part's verdict

**THE TRIAGE TRAP: **A LADDER OF SHAPES RECORDS EACH SHAPE'S VERDICT, AND THE SUMMARY VERDICT IS
WRITTEN AT THE END OF THE LOOP -- **AND THE SUMMARY VERDICT ("ECHO") OVERWROTE A SHAPE THAT COULD
NOT BE ADJUDICATED ("UNSTABLE")**, SO THE ROW READS "ECHO" WHILE ITS OWN DETAIL SAYS "UNSTABLE."

**THE MEASURED CASE: **THE VERDICT AND THE DETAIL DISAGREED ON THE SERVICENOW SHELL -- **AND THE
FIX IS ONE RULE: **IF ANY PART COULD NOT BE ADJUDICATED, THE SUMMARY IS **NOT** A NEGATIVE.**

**AND THE GENERAL RULE: **A SUMMARY VERDICT must BE **DERIVED** FROM THE PARTS, never WRITTEN
INDEPENDENTLY OF THEM -- **AND THE ASSERTION IS CHEAP: **PRINT THE VERDICT AND THE DETAIL
TOGETHER AND READ THEM AS ONE SENTENCE.**

**AND THE **FIFTH** INSTANCE OF THIS, **MEASURED ON **TWO** REAL ROWS OF THE PREFIX CORPUS**: **THE REPLAY GATE DOWNGRADED A SHAPE FROM `DIFFERENTIAL` TO `NON-REPRODUCING`  -- **AND THE ROW'S VERDICT STILL SAID `DIFFERENTIAL`, **WHILE ITS OWN DETAIL SAID "**THE FIRST PAIR DIFFERED BUT THE REPLAY DID NOT ... **NOT AN INJECTION**".** **THE CAUSE WAS **ONE LINE**: **THE `diff_detail` WAS ASSIGNED **INSIDE** THE `if v == 'DIFFERENTIAL':` BLOCK **BUT AFTER** THE REPLAY HAD ALREADY CHANGED `v`** -- **SO `diff_detail` WAS SET EVEN WHEN THE SHAPE HAD BEEN DOWNGRADED.**

**AND THE FIX, **WHICH IS THE GENERAL RULE: **A DOWNGRADE must **CLEAR** THE RECORDED DIFFERENTIAL** -- **SO THE ROW'S VERDICT CAN never DISAGREE WITH ITS OWN SHAPE VERDICTS.** **AND THE GATE ORDER MATTERS TOO: **THE **SAME-PAYLOAD-TWICE** GATE RUNS **BEFORE** THE REPLAY**, **BECAUSE IT IS **STRICTLY STRONGER** (IT PROVES **CAUSATION**, THE REPLAY PROVES only **REPRODUCIBILITY**) **AND IT IS **ONE** REQUEST AGAINST THE REPLAY'S **TWO**.

### L-GENERATORORDER - make the generators order-independent, and splice the sections from files

**THE ONE-LINE VERSION: **A GENERATOR REPLACES **Only** ITS OWN SECTION, EVERY GENERATOR ALSO WRITES ITS BLOCK TO **ITS OWN FILE**, AND THE ASSEMBLER **SPLICES** THOSE FILES INTO THE DOCUMENT **IN ORDER** -- **SO THE ORDER IS A PROPERTY OF THE ASSEMBLER AND NOT OF THE RUN ORDER.**

### L-AUTHVOID — a 401, or a 400 that does not change with the parameter, is a VOID, not a negative

**THE TRAP, AND IT IS THE FINAL FORM OF THE VOID-ZERO TRAP: **AN INJECTION HARNESS THAT SENDS
ITS PAYLOAD TO AN ENDPOINT AND RECORDS "NO DIFFERENCE" HAS MEASURED **THE AUTH MIDDLEWARE**,
NOT THE PARAMETER. **THE AUTH MIDDLEWARE ANSWERS 401 BEFORE ANY HANDLER RUNS, SO THE PAYLOAD
Never REACHED A QUERY, AND "THE PARAMETER IS NOT INJECTABLE" IS **NOT** WHAT WAS MEASURED.**

**THE TWO SHAPES OF THE VOID, AND THEY must BE SEPARATED BY MEASUREMENT:**
  * **A 401** -- THE AUTH GATE IS DOWNSTREAM OF THE PARAMETER PARSE. **THE PARAMETER WAS never
    REACHED.**
  * **A 400** -- **AND THE 400 IS **THE SAME** FOR EVERY PARAMETER NAME AND EVERY VALUE** --
    THE ENDPOINT REJECTS UNCONDITIONALLY. **IF THE MESSAGE CHANGES WITH THE PARAMETER, THE
    PARAMETER **IS** BEING READ, AND THE SURFACE IS LIVE.**

**AND THE TRAP INSIDE THE TRAP: **AN ERROR PAGE THAT ECHOES THE REQUEST URL MAKES EVERY
PARAMETER LOOK LIKE A HIT, BECAUSE A LONGER PARAMETER NAME MAKES A LONGER BODY. **SO THE
VERDICT must BE **THE `message` FIELD only**, WITH THE URL ECHO STRIPPED -- **NOT A LENGTH
COMPARISON.**

**AND THE RULE: **LABEL IT `VOID` -- **NOT `ECHO`, NOT `CLEAN`, NOT "NO VULNERABILITY".** **A
VOID MEANS THE PARAMETER IS **UNTESTED**, AND THE RECORD must SAY EXACTLY THAT.**

**THE MEASURED CASES THAT PROVED IT:** **A CONSENT API WHOSE `?serviceId=` AND `?clientId=`
ANSWER 401 ON EVERY DATA ENDPOINT; AND A CIBA ENDPOINT THAT ANSWERED **400 "Bad Request"** FOR
**31 DIFFERENT PARAMETER NAMES** OVER **GET** AND **POST** -- **ONE SINGLE DISTINCT OUTCOME --
SO THE PARAMETER NAME WAS never THE ISSUE AND THE SURFACE WAS never REACHED.**

### L-BUNDLEONLYHOST — a host that appears only as a `baseUrl` inside another host's bundle is on
no host list and in no corpus

**THE SEAM: **A MINER THAT EXTRACTS **PATHS** AND **PARAMETER NAMES** FROM A BUNDLE MISSES THE
**HOST** -- AND THE HOST IS OFTEN THE MOST important THING IN THE BUNDLE.** **AN API HOST THAT
IS NAMED only INSIDE ANOTHER HOST'S JAVASCRIPT IS ON NO SUBDOMAIN LIST, IS IN NO RECON CORPUS,
AND HAS never BEEN PROBED.**

**THE FIX IS ONE LINE OF MINING: **EXTRACT THE **ABSOLUTE URLS** FROM EVERY BUNDLE AND DIFF THE
**HOST** SET AGAINST THE KNOWN HOST SET. **THE NEW HOSTS ARE THE GAP.**

**AND THE MINER must READ THE **CLIENT** CODE, NOT only THE ROUTES: **THE API CALLS ARE OFTEN
NOT ROUTES AT ALL, BUT **A FETCH CALL WITH A TEMPLATED PATH** -- `` `${base}/admin/cases/${id}` ``
-- WHICH NO ROUTE-SCRAPER SEES.**

**THE MEASURED CASE: **A NEXT.JS APP NAMED AN ENTIRE API HOST **Only** INSIDE ONE CHUNK, AND
THAT HOST SERVED A NESTJS API WITH **TWO STRING PARAMETERS** ON **GET** -- THE EXACT CONTEXT
WHERE THE BOOLEAN-AND SHAPE IS BLIND AND THE OR SHAPE BITES.**

**AND THE TWO DISCIPLINES THAT KEEP IT HONEST: **THE NEW HOST IS STILL IN SCOPE-CHECKED BEFORE
ANY REQUEST, AND A HOST FOUND only IN A BUNDLE IS **CHARACTERISED**, NOT ASSUMED.**

### L-TOKENVALIDATION — when an API is behind a bearer guard, the decisive question is whether the
signature is verified, and a standard set of cases settles it

**AN API THAT VALIDATES **ENTRA** / **AZURE AD** TOKENS CAN BE FORGED IF IT only **DECODES** THE
JWT.** **AND THE TEST IS CHEAP: **THIRTEEN FORGINGS, ONE REQUEST EACH, AND THE OUTCOME
COUNTED.**

| the case | what it tests |
|---|---|
| `alg: none` | a token with no signature at all |
| `HS256` with a handful of ordinary secrets | the algorithm-substitution probe |
| **`HS256` signed with **THE ISSUER'S OWN JWKS PUBLIC KEY** -- the RS256-to-HS256 confusion, in both the PEM and the raw `n`+`e` encodings, over several keys | the confusion attack that works when the server picks the algorithm from the header |
| a well-formed token with the wrong `aud` | the claim check |

**AND THE ORACLE: **IF EVERY CASE GIVES **ONE** IDENTICAL RESPONSE, THE VALIDATION IS SOUND AND
THERE IS NO INFORMATION LEAK. **IF THE CASES SPLIT INTO TWO OR MORE RESPONSES, THE VALIDATION
LEAKS HOW FAR IT GOT -- AND THAT LEAK IS ITSELF A FINDING.**

**AND TO GET THE ISSUER'S KEY, READ THE **MSAL / OIDC CONFIGURATION OUT OF THE BUNDLE**: THE
CLIENT ID, THE AUTHORITY (WHICH NAMES THE TENANT), AND THE SCOPES.** **THE TENANT'S JWKS IS
THEN A PUBLIC URL.**

**AND THE DISCIPLINE: **THE FORGERY TEST TOUCHES **NO REAL ACCOUNT** AND **NO REAL USER'S DATA**,
AND IT IS only RUN AGAINST AN ENDPOINT THAT HAS ALREADY ANSWERED 401 TO AN UNAUTHENTICATED
REQUEST.**

### L-WAFBYPASSFORMAT — a bypass is proved by "THE EDGE DID NOT SERVE ITS OWN BLOCK PAGE", and a
different carrier is not a bypass at all

**THE MEASURED CLASS, AND THE TWO RULES THAT CAME OUT OF IT.**

**RULE ONE -- THE VERDICT IS A **BODY SIGNATURE**, NOT A STATUS.** **A WAF'S BLOCK PAGE IS
IDENTIFIABLE: **SEND THE PAYLOAD, TAKE THE SIGNATURE OF THE 403 IT RETURNS, AND THEN A
TRANSFORM THAT COMES BACK WITH A **DIFFERENT** SIGNATURE **REACHED THE APPLICATION.** **A
DIFFERENT **403** IS **STILL A 403** -- **AND AN EDGE THAT SERVES A DISTINCT PAGE PER BLOCK
REASON MAKES A NAIVE "THE STATUS CHANGED" TEST PRODUCE FALSE BYPASSES.**

**RULE TWO -- A PAYLOAD MOVED TO A DIFFERENT **CARRIER** IS **NOT** A BYPASS OF THE QUERY-STRING
FILTER.** **PUTTING THE PAYLOAD IN `X-Forwarded-For` TAKES IT **OUT OF THE QUERY STRING** -- THE
EDGE never SAW IT, SO NOTHING WAS EVADED. **IT IS A DIFFERENT **CARRIER**, AND IT MATTERS only
IF THE APPLICATION READS THAT CARRIER INTO A QUERY -- WHICH IS ITS OWN BUG CLASS AND must BE
MEASURED SEPARATELY.**

**AND THE TRANSFORMS THAT **MEASURED** A REAL BYPASS, IN THE ORDER THEY ARE WORTH TRYING:**
  1. **THE INLINE COMMENT** -- `a/**/Nd` -- the first one to work, every time.
  2. **THE TAB** -- `%09` -- a space that is not a space.
  3. **THE NEWLINE** -- `%0a` -- the same.
  4. **THE DOUBLE ENCODING** -- `%2527` -- the edge decodes once, the application twice.
  5. **THE CONCATENATION** -- `||` -- where `OR` is the blocked word.
  6. **THE CASE VARIATION** -- `aNd`.

**AND THE TRANSFORMS THAT **DID NOT** WORK ON A MODERN EDGE:** **THE UNICODE FULLWIDTH QUOTE,
THE PARAMETER POLLUTION, AND THE `X-HTTP-Method-Override`.**

**AND THE TEST THAT must FOLLOW EVERY BYPASS, OR THE BYPASS PROVES NOTHING: **THE **IMPACT
TEST**. **A BYPASS ON A SURFACE WITH NOTHING BEHIND IT IS NOT A FINDING. **SO ASK TWO
QUESTIONS, BOTH MEASURED:**
  * **THE **SPA TEST** -- **IS THE TARGET PATH'S RESPONSE **BYTE-IDENTICAL** TO THE ROOT'S?** **IF
    IT IS, THERE IS NO HANDLER BEHIND THE PATH AND NO DATABASE TO REACH.**
  * **THE **AUTH-GATE TEST** -- **DOES THE APPLICATION ANSWER **401** TO THE BENIGN CONTROL?** **IF
    IT DOES, THE BYPAYLOAD REACHED THE APPLICATION AND THE APPLICATION STILL REFUSED IT FOR
    LACK OF AUTHORIZATION -- **SO THE PARAMETER IS **STILL** never READ.**

**AND THE RULE THAT FALLS OUT: **A BYPASS **WITHOUT** A REACHABLE SURFACE IS **A VOID** -- **AND
THE RECORD must SAY "THE EDGE WAS EVADED AND **NOTHING WAS BEHIND IT**", NOT "A WAF BYPASS WAS
FOUND".**

### L-EXTRACTORBLOCK — a block rule on an identity provider's admin realm is a DEFENCE, and its
bypass is tested with PATH transforms, not query transforms

**AN IDENTITY PROVIDER'S `master` REALM OFTEN ANSWERS **403** ON ITS WELL-KNOWN -- **AND THAT IS
A **DENY RULE IN FRONT OF IT**, NOT KEYCLOAK'S NORMAL 404.** **THE DENY RULE IS A DEFENCE, SO
THE QUESTION IS WHETHER IT CAN BE EVADED -- **AND THE TRANSFORMS THAT EVADE A **QUERY-STRING**
FILTER ARE THE **WRONG** ONES FOR A **PATH** RULE.**

**THE PATH TRANSFORMS, IN THE ORDER THEY ARE WORTH TRYING:**
  1. **THE CASE VARIATION** -- `Master` -- **AND READ THE ANSWER CAREFULLY: **A **404 "Realm does
     not exist"** MEANS **THE REQUEST REACHED THE IDENTITY PROVIDER** (AND THE REALM NAME IS
     CASE-SENSITIVE); **A **403** MEANS THE RULE STILL MATCHES.**
  2. **THE URL MATRIX PARAMETER** -- `;jsessionid=x` -- the classic.
  3. **THE DOUBLE SLASH** AND **THE DOT SEGMENT** -- **AND ON A MODERN KEYCLOAK THESE ANSWER
     **400 `missingNormalization`**, WHICH IS **KEYCLOAK'S OWN PATH VALIDATION** -- **AND THAT
     ANSWER IS THE PROOF THAT THE REPORT-215 BYPASS **DOES NOT** WORK HERE.**
  4. **THE TRAILING SLASH** AND **THE ENCODED SLASH**.

**AND THE COMPANION CLASS: **A REALM MAY HAVE **NO** `admin-cli` CLIENT AT ALL, AND THEN THE
WHOLE "ADMIN-CLI PASSWORD GRANT" FINDING CLASS DOES NOT APPLY TO IT.** **SO THE REALM'S CLIENT
LIST must BE **PROBED**, NOT ASSUMED: **EVERY BUILT-IN CLIENT ID AGAINST THE REALM, AND **THE
ERROR IS THE ANSWER** -- "Client not allowed for direct access grants" (no direct access grants),
"Invalid user credentials" (**the grant IS open** and only the credential is missing), and
"Invalid client or Invalid client credentials" (**the client does not exist, or it is
CONFIDENTIAL**).**

### L-STABLEWINDOW — the stability gate must ask EVERY control sample, because a per-request RANDOM value can COINCIDE

**THE DEFECT, MEASURED ON A REAL SURFACE (`smnow-uat.telekom.net`,
`/service/transaction/cancel`):**

**THE SERVICENOW SPA SHELL EMITS `var g_serverTime = parseInt("22")` -- **AND IT IS **RANDOM**,
NOT A CLOCK** (six consecutive requests gave **22, 20, 21, 30, 20, 28**). **IT ALSO EMITS A
64-HEX `g_ck` NONCE.**

**THE OLD STABILITY GATE ASKED **ONE PAIR** OF IDENTICAL CONTROLS: "DID THEY DIFFER?" **AND IF
THEY DID NOT, IT SILENTLY DISABLED THE RESIDUAL-VOID RULE** (because the rule's precondition was
"the two identical controls differed").

**AND A **RANDOM** VALUE CAN COINCIDE.** **SO THE PAIR (22, 22) -- TWO SAMPLES THAT HAPPENED
TO MATCH -- SILENTLY DISABLED THE only RULE THAT WAS HOLDING THE LINE, WHILE THE TWO HALVES
LANDED ON **31** AND **35** -- **AND THE CLOCK-NOISE DIFFERENCE WAS CALLED A **DIFFERENTIAL**.**

**THREE FALSE DIFFERENTIALS WERE PRODUCED THAT WAY, AND FIVE IDENTICAL REQUESTS PROVED THE
SURFACE UNSTABLE (13-19 DIFFERING REGIONS, EVERY ONE OF THEM THE NOISE).**

**THE FIX, IN THREE PARTS:**

1. **THE CONTROL PAIR must **BRACKET** THE HALVES** -- **ONE CONTROL IMMEDIATELY BEFORE THE TWO
   HALVES AND ONE IMMEDIATELY AFTER** -- **SO ANY PER-REQUEST VARIATION BETWEEN THE HALVES ALSO
   APPEARS BETWEEN THE CONTROLS.**
2. **THE GATE must ASK **EVERY** SAMPLE, NOT ONE PAIR: **IF **ANY** TWO OF THE IDENTICAL
   CONTROLS DISAGREE, THE SURFACE IS `UNSTABLE` -- **A VOID -- AND NO DIFFERENTIAL MAY BE
   RETURNED.** **FOUR SAMPLES SPREAD OVER THE TASK MAKE A COINCIDENCE OF A ~30-VALUE RANDOM
   VARIABLE EFFECTIVELY IMPOSSIBLE.**
3. **AND THE DIFFERENTIAL IS **RECORDED**, NOT RETURNED, AT THE MOMENT IT IS FOUND** -- **THE
   STABILITY DECISION COMES **FIRST**, BECAUSE IT NEEDS THE CONTROL SAMPLE TAKEN **AFTER** THAT
   SHAPE.**

**AND THE ORDER OF THE VERDICTS IS THEREFORE: **THE STABILITY GATE FIRST, THEN THE SHAPES.**

**AND THE GENERAL RULE: **A STABILITY GATE THAT ASKS **ONE** SAMPLE IS NOT A GATE.** **A
PER-REQUEST VALUE CAN BE **RANDOM**, AND **A RANDOM VALUE CAN COINCIDE.** **ANY GATE THAT
DEPENDS ON A SINGLE PAIR must BE **REPLACED** WITH ONE THAT ASKS FOR **AGREEMENT AMONG MANY**.**

### L-BYPASSFORM — a bypass form must SPLIT THE KEYWORD, not surround the operator, and its verdict must reach the record

**THE DEFECT, MEASURED: **THE HARNESS'S "inline-comment" FORM WAS
`X'/**/AND/**/'1'='1`  -- **WHICH REPLACES THE OPERATOR BUT LEAVES THE WORD **"AND"**
**LITERALLY IN THE URL, SO THE EDGE STILL MATCHED IT AND IT WAS STILL BLOCKED.**

**THE FORM THAT ACTUALLY WORKS IS THE **WORD SPLIT**: `X' a/**/Nd '1'='1`  -- **THE EDGE SEES
`a/**/Nd`, WHICH IS NOT THE WORD "AND", AND THE APPLICATION SEES `aNd`.**

**AND THE SAME PRINCIPLE FIXES THE TAB AND THE NEWLINE: **`X' a<TAB>Nd '1'='1`  -- NOT
`X'<TAB>AND<TAB>'1'='1`, WHICH LEAVES THE WORD INTACT.**

**THE MEASURED RESULT: **ON `buzzbingo.devops.telekom.de` AND `spa-dev.tsms.telekom.net`,
THE HARNESS'S OLD FORMS WERE ALL `STILL-BLOCKED`, AND THE WORD-SPLIT, THE TAB, THE NEWLINE AND
THE DOUBLE-URL-ENCODING ALL GOT THROUGH.**

**AND THE SECOND HALF OF THE LESSON, WHICH IS ABOUT THE HARNESS AND NOT ABOUT THE TARGET: **THE
BYPASS STAGE RAN **AFTER** THE SWEEP AND ITS VERDICTS WERE only **PRINTED** -- **SO A BYPASSED
PAYLOAD THAT **DIFFERENTIATED** WOULD HAVE never REACHED THE RESULT FILE.** **THE BYPASSED PAYLOAD
Must BE **SENT**, **ADJUDICATED**, **AND ITS VERDICT must BE **THE ROW'S VERDICT**.**

**AND THE THIRD HALF, ABOUT THE URL QUOTER: **A **DOUBLE-URL-ENCODED** FORM must GO OUT **RAW**,
OR THE HARNESS'S OWN QUOTER ENCODES IT AGAIN** (`%2527` BECOMES `%252527`). **AND A TAB OR A
NEWLINE must BE AN **ESCAPE SEQUENCE** IN THE PAYLOAD STRING, BECAUSE A RAW CONTROL CHARACTER IN
A REQUEST LINE IS REJECTED BY THE HTTP CLIENT -- **THE QUOTER IS WHAT MAKES THEM SENDABLE.**

**AND THE ORDER OF THE TRANSFORMS, AS MEASURED:**
  1. **THE WORD SPLIT** -- `a/**/Nd` -- **THE FIRST ONE TO WORK, EVERY TIME.**
  2. **THE DOUBLE URL ENCODING** -- `%2527` -- **SENT RAW.**
  3. **THE TAB** AND **THE NEWLINE** -- **INSIDE THE WORD.**
  4. **THE CONCATENATION** -- `||` -- where `OR` is the blocked word.
  5. **THE CASE VARIATION** -- `aNd`.

**AND THE ONES THAT **DID NOT** WORK: **THE UNICODE FULLWIDTH QUOTE, THE PARAMETER POLLUTION,
AND THE `X-HTTP-Method-Override`.**

### L-SERVERSTATE — THE SERVER must HAVE ANSWERED THE SAME WAY FOR EVERY REQUEST IN THE PAIR

**THE ARBITER'S JOB IS TO COMPARE TWO BODIES AND DECIDE WHETHER THE DIFFERENCE IS THE INJECTION.
**BUT IF IT never ASKS **WHETHER THE SERVER ANSWERED THE SAME WAY TWICE**, IT WILL COMPARE TWO
DIFFERENT SERVER STATES AND CALL THE DIFFERENCE A DIFFERENTIAL.**

**THIS WAS MEASURED TWICE, ON REAL ROWS, AND IT PRODUCED **FIFTY-NINE** FALSE DIFFERENTIALS:**

| the measured row | the A half | the B half | the truth |
|---|---|---|---|
| **THE EDGE BLOCKED ONE HALF** | `403` -- **THE EDGE'S OWN BLOCK PAGE** | `200` -- **THE APPLICATION'S PAGE** | **the WAF, not the injection** |
| **THE RATE LIMITER FIRED MID-PAIR** | `401` -- **AN XML ERROR DOCUMENT** | `429 {"message":"Rate limit exceeded."}` | **the limiter, not the injection** |

**AND THE FIX IS THE RULE THE HUNT ALREADY HAD, GENERALISED: **"A BYPASS IS PROVED BY '**THE EDGE
DID NOT SERVE ITS OWN BLOCK PAGE**' (BY **BODY SIGNATURE**) -- **NOT BY "THE STATUS CHANGED"**" **THE
GENERAL FORM OF THAT IS: **EVERY REQUEST IN THE PAIR must HAVE GOT THE **SAME** ANSWER.**

**SO THE ARBITER TAKES THE STATUS OF EVERY REQUEST IN THE PAIR -- THE CONTROL BEFORE, THE
CONTROL AFTER, AND THE TWO HALVES -- AND REFUSES TO ADJUDICATE WHEN THEY DISAGREE.** **THE
VERDICT IS `STATE-CHANGED`, WHICH IS A **VOID**, NOT A DIFFERENTIAL.**

**AND THE STATUS GATE must BE CHECKED **BEFORE** ANY BODY COMPARISON, BECAUSE A PAIR THAT CAME
FROM TWO SERVER STATES IS NOT A PAIR.**

**AND THE SECOND HALF: **THE BYPASS STAGE must CHECK **BOTH** HALVES FOR A BLOCK. **ASKING only
"IS THE **A** HALF BLOCKED?" AND THEN COMPARING THE A HALF AGAINST THE B HALF COMPARES **THE
APPLICATION'S PAGE** AGAINST **THE EDGE'S BLOCK PAGE** WHEN THE EDGE BLOCKED THE **B** HALF.**

### L-REPLAY — A DIFFERENTIAL THAT DOES NOT REPRODUCE IS NOT A DIFFERENTIAL

**SOME HOSTS CARRY A **RANDOM** PER-REQUEST VALUE -- **THE SERVICENOW SPA SHELL'S RANDOM HEX IS
THE STANDING EXAMPLE.** **AND A RANDOM VALUE MEANS **TWO** IDENTICAL CONTROL REQUESTS CAN
**COINCIDE** (BOTH CACHE HITS) **WHILE THE TWO HALVES STRADDLE A CACHE MISS.**

**SO THE EVERY-SAMPLE STABILITY GATE **CANNOT** CATCH IT: **THE TWO CONTROL SAMPLES **AGREE**,
AND THAT IS EXACTLY WHAT THE GATE IS LOOKING FOR.**

**THE MEASUREMENT: **ON `cicdpipe.sdx.telekom.net/stats.do?sysparm_id=` THE TWO HALVES DIFFERED IN
**107** REGIONS, **AND EVERY ONE OF THEM WAS A RANDOM HEX** (`6f66bc`, `8899d24c54b159c42`,
`05e22c685c`). **AND THE CONTROL PAIR DIFFERED TOO -- **THE BODY LENGTH ALTERNATED BETWEEN
**21 329** AND **21 341** BYTES.**

**THE FIX SETTLES IT RATHER THAN PROBABILISING IT: **SEND THE PAIR **AGAIN**.**

> **A REAL INJECTION DIFFERENTIALS **EVERY** TIME. **A RANDOM VALUE DIFFERENCES **ONCE**.**

**SO A DIFFERENTIAL THAT DOES NOT REPRODUCE IS `NON-REPRODUCING`  -- **A VOID.** **AND THIS IS
CHEAP: **THE REPLAY COSTS **TWO** REQUESTS AND only RUNS ON THE ROWS THAT ALREADY LOOKED LIKE A
DIFFERENTIAL.**

**AND THE GENERAL FORM: **A DIFFERENTIAL IS **NOT** A FINDING UNTIL IT **REPRODUCES**. **AND A
TRIAGER WILL ASK YOU TO SHOW IT TWICE.**

### L-PIPEDEADLOCK — A CAPTURED-STDOUT SUBPROCESS DEADLOCKS ON THE PIPE BUFFER, AND IT LOOKS EXACTLY
LIKE "THE TARGET HUNG"

**`subprocess.run(..., capture_output=True)` MEANS THE CHILD'S STDOUT IS A PIPE THAT THE PARENT
Only READS **AFTER** THE CHILD EXITS.** **SO ONCE THE CHILD WRITES MORE THAN THE PIPE BUFFER
(**64 KB** ON WINDOWS), **THE CHILD BLOCKS ON `write()` AND never EXITS** -- **AND THE PARENT
WAITS FOREVER.**

**THE SYMPTOM IS **MISLEADING**: **THE CHILD LOOKS HUNG, AND THE NATURAL CONCLUSION IS "A HOST
HUNG"** -- **WHICH IS **ALSO** A REAL FAILURE MODE, **SO THE TWO ARE EASILY CONFUSED.**

**THE FIX IS ONE LINE: **GIVE THE CHILD A **FILE** TO WRITE TO, **NOT** A PIPE.**

```python
with open(logf, 'w', encoding='utf-8', errors='replace') as fh:
    rc = subprocess.call([PY, script, ...], cwd=HERE, stdout=fh,
                         stderr=subprocess.STDOUT, timeout=DEADLINE + 600)
```

**AND THE TELL: **IF THE CHILD'S OUTPUT IS **ALREADY ON DISK** AND COMPLETE -- **THE RESULT FILE
IS THERE WITH ITS FULL CONTENT** -- **THEN THE CHILD DID **NOT** HANG ON THE NETWORK, **IT
DEADLOCKED ON ITS OWN OUTPUT.**

**AND THE SECOND TELL: **A PIPELINE (`| tail`) **ALSO** FILLS THE PIPE** -- **AND `tail` DOES NOT
FLUSH PER LINE**, **SO A BACKGROUND TASK WRITING TO A PIPE CAN LOOK COMPLETELY EMPTY WHILE IT IS
WORKING PERFECTLY.**

### L-VOCABNOISE — A BARE JAVASCRIPT OBJECT KEY IS NOT A PARAMETER, AND THE TERNARY OPERATOR MATCHES
`?name=`

**THE PARAMETER VOCABULARY A HARNESS SENTS DECIDES WHAT IT FINDS, **AND TWO NAIVE EXTRACTORS
SPEND THE WHOLE BUDGET ON NOISE:**

| the naive extractor | what it returns | the truth |
|---|---|---|
| **ANY** `key:` in **ANY** javascript object | `a`, `E`, `M`, `O`, `S`, `_.from`, `a.left` | **BUNDLE CONSTANTS** |
| **`[?&]name=`** over the whole bundle | `A`, `A.type`, `Ct.innerHTML`, `Number.NEGATIVE_INFINITY` | **THE **TERNARY OPERATOR** -- `cond ? a = b : c` CONTAINS `?a=`** |

**AND THE FIXES, IN THE ORDER THEY MATTER:**
  1. **THE QUERY-STRING EXTRACTION must BE SCOPED TO **STRING LITERALS**.** **A REAL QUERY
     STRING NAME LIVES INSIDE A STRING (`"?name="`); **THE TERNARY OPERATOR LIVES IN CODE.**
  2. **THE CONFIG-OBJECT CONTEXT must BE AN **ARGUMENT POSITION** -- **A `{` OR A `,`
     IMMEDIATELY BEFORE `params:`/`query:`/`data:`/`body:`** -- **NOT THE BARE KEY, WHICH IN A
     MINIFIED BUNDLE IS EVERY OBJECT LITERAL.**
  3. **A SINGLE LETTER, OR A LETTER AND A DIGIT, IS A **MINIFIER**, NOT A PARAMETER.**

**AND THE DOTTED-NAME RULE, WHICH IS THE SUBTLE ONE: **A DOTTED NAME IS A PARAMETER **Only IF ITS
PREFIX IS A KNOWN SERVER-SIDE FAMILY** (`sysparm_`, `sys_`, `ni.`, `sp.`, `oid`). **OTHERWISE IT IS
A **JAVASCRIPT PROPERTY PATH** -- `Ct.innerHTML`, `Number.NEGATIVE_INFINITY`, `a.constructor`,
`_.from`  -- **AND THOSE ARE NOT PARAMETERS.** **AND THE EXCEPTION PROVES THE RULE: **SERVICENOW'S
`ni.noecho.user_name` **IS** A PARAMETER, **AND `ni.` IS A KNOWN FAMILY.**

**AND THE THREE PLACES A PARAMETER NAME **REALLY** LIVES, IN ORDER OF TRUST:**
  1. **A QUERY STRING THE APPLICATION ITSELF WRITES** -- **THE SERVER READS IT.**
  2. **A FORM INPUT THE APPLICATION ITSELF RENDERS** -- **THE SERVER READS IT, **AND A FORM IS
     ALSO THE **POST** CANDIDATE.**
  3. **AN API-CLIENT CONFIG OBJECT** IN ITS OWN BUNDLE -- `axios.get(u, {params: {name: v}})`.

### L-SWALLOWEDEXC — A HARNESS THAT SWALLOWS ITS OWN EXCEPTIONS PRODUCES A VACUOUS ZERO WITH A ZERO
EXIT CODE

**`except Exception: pass` AROUND A WORKER'S RESULT TURNED **480** OF **488** HARVES INTO
**NOTHING**, **AND THE SCRIPT STILL EXITED **0** AND PRINTED A CLEAN SUMMARY.**

**THE OUTPUT SAID: "**the kinds: {'DEAD': 8}**" -- **AND THE EVIDENCE FILE WAS **TWO** BYTES OF
JSON.** **A READER WOULD HAVE BELIEVED IT.**

**THE FIX IS BOTH PARTS:**
  * **COLLECT THE FAILURES AND **PRINT** THEM** -- `failed.append((host, repr(e)))`.
  * **AND ASSERT THE COUNT**: **IF THE NUMBER OF RESULTS IS NOT THE NUMBER OF INPUTS, **SAY SO**,
    **AND EXIT NON-ZERO.**

**AND THE GENERAL FORM: **A HARNESS THAT CANNOT FAIL LOUDLY must not BE ALLOWED TO REPORT A ZERO.**

### L-COVERAGEHOSTCOUNT — "ZERO DIFFERENTIALS" WITHOUT THE HOST COUNT IS UNINTERPRETABLE

**THE ESTATE HAD **740** HOSTS WHOSE CONTROL REQUEST REACHED A REAL APPLICATION. **THE SQLi
CORPORA REACHED **68** OF THEM. **AND **672** HOSTS WITH A LIVE APPLICATION RECEIVED **NO** SQLi
TASK AT ALL** -- **OF WHICH **184** ARE STATIC OBJECT STORES, **LEAVING **488** REAL
APPLICATIONS never PROBED.**

**AND THE WORST OF IT: **THE ESTATE-WIDE SWEEP **DID** TOUCH ALL **740** -- **BUT WITH **ONE**
PARAMETER (`id`), **AT **ONE** PATH (`/`), **WITH **ONE** SHAPE, **AND IT READ **THE WAF VERDICT**
OFF IT, **NOT A DIFFERENTIAL.**

**AND THE SECOND COVERAGE LOSS IS INSIDE THE CORPUS: **A CAP OF EIGHT PARAMETER NAMES PER HOST
LEFT **969** MINED NAMES **Never SENT**, **ON **43** HOSTS.**

**AND THE THIRD IS THE **VECTORS**: **A `GET`-PLUS-QUERY-STRING HARNESS **CANNOT** REACH A
**POST BODY**, **A **PATH SEGMENT**, **A HEADER** OR **A COOKIE** -- **AND THE CLASSIC PRODUCT
PARAMETERS (`sysparm_query`, `jql`, `repo=`) **LIVE IN THE **SERVER'S** CODE, NOT IN THE
**CLIENT'S** BUNDLE**, **SO A MINED NAME LIST **Never** CONTAINS THEM.**

**THE RULE: **A NEGATIVE IS only AS GOOD AS THE **COVERAGE** IT IS STATED OVER.** **Always REPORT
THE HOST COUNT, THE PATH COUNT, THE PARAMETER COUNT AND THE VECTOR LIST ALONGSIDE "ZERO
DIFFERENTIALS" -- **AND IF THE COVERAGE WAS THIN, **THE VERDICT IS **"UNCOVERED"**, NOT
"NEGATIVE".**

**AND THE COROLLARY, WHICH IS THE ONE THAT BIT THIS HUNT: **THE ESTATE'S OWN "CLEAN" SQLi
VERDICTS WERE ALL PRODUCED BY **ONE** SHAPE -- **AND THE SHAPE WAS **PROVED BLIND** (THE BOOLEAN-AND
PAIR CANNOT DIFFER ON AN **EXACT-MATCH** OR **NUMERIC** PARAMETER). **SO EVERY "ECHO" FROM EVERY
OLDER SWEEP IS **SUSPECT**, AND THE RE-SWEEP must USE THE **FULL LADDER** -- **STRING-AND,
NUMERIC-AND AND **STRING-OR** -- **NOT JUST THE ONE THAT WORKS ON A LISTING PAGE.**

### L-SEARCHORACLE — A SURFACE THAT REFLECTS THE PARAMETER NEEDS A **NULL CONTROL**, BECAUSE ITS TWO HALVES ARE TWO DIFFERENT TERMS

**THE HUNT'S ARBITER WAS BUILT FOR A **BLIND** ORACLE: **A SURFACE THAT DOES NOT **REFLECT** THE
PARAMETER, **WHERE THE RESPONSE IS THE SAME WHATEVER THE VALUE IS.** **AND ON A SURFACE THAT
**DOES** REFLECT, **THE WHOLE-PAGE COMPARISON IS **STRUCTURALLY VOID**, **AND THE ARBITER WILL
CALL IT A DIFFERENTIAL.**

**WHY: **THE TWO HALVES OF A BOOLEAN PAIR ARE **TWO DIFFERENT SEARCH TERMS**, **SO THEY RETURN
**TWO DIFFERENT RESULT SETS** EVEN WITH **NO** INJECTION AT ALL.** **AND THE SURFACE ALSO
EMBEDS **A HASH OF THE QUERY STRING** -- **TYPO3's `cHash` IS AN HMAC OF IT** -- **SO TWO
DIFFERENT TERMS always PRODUCE DIFFERENT PAGES, AND THE HASH IS A **DETERMINISTIC** FUNCTION OF
THE PAYLOAD, **NOT RANDOM NOISE, **SO THE STABILITY GATE **CANNOT** MASK IT.** **THE GATE
PASSES** (two identical control requests produce the same `cHash`) **AND THE HALVES DIFFER **BY
CONSTRUCTION**.**

**THE NULL CONTROL IS ONE PAIR, AND IT IS DECISIVE:**

> **SEND TWO TERMS WITH **THE SAME SQL TRUTH VALUE** AND **THE SAME LENGTH**:
> * **BOTH TRUE:** `X' AND '1'='1'`  AND `X' AND '2'='2'`
> * **BOTH FALSE:** `X' AND '1'='2'`  AND `X' AND '2'='1'`
>
> **IF THE PARAMETER WERE CONCATENATED INTO SQL, **BOTH** HALVES OF EACH PAIR WOULD RETURN **THE
> SAME** RESULT SET. **SO ANY DIFFERENCE PROVES THE DIFFERENCE IS **THE TERM**, NOT THE SQL.**

**THE MEASUREMENT, ON TWO TYPO3 SEARCH ENDPOINTS:**

| the pair | the A | the B | the delta |
|---|---|---|---|
| **both TRUE** | 46 148 | 46 738 | **+590** -- **DIFFERENT** |
| **both FALSE** | 46 837 | 46 837 | **+0** -- **IDENTICAL** |
| **the OR pair** | 47 198 | 52 416 | **+5 218** -- **THE FALSE HALF IS BIGGER** |

**AND THE SECOND, INDEPENDENT CHECK IS FREE: **THE SIGN. **FOR AN INJECTION, **THE "TRUE" HALF
Must RETURN **MORE** ROWS** -- **SO `OR '1'='1'` Must BE **BIGGER** THAN `OR '1'='2'`.** **IF THE
FALSE HALF IS BIGGER, **IT IS **NOT** AN INJECTION**, **AND NO FURTHER REQUESTS ARE NEEDED.**

**AND THE THIRD: **THE PAGE LENGTH TRACKS **THE RESULT SET**, **NOT THE PAYLOAD** -- **SO THE
TERMS WITH **NO SQL METACHARACTER** RETURN **THE CONTROL PLUS EXACTLY THE ECHO**, **WHILE THE
TERMS WITH A QUOTE RETURN A **DIFFERENT RESULT SET**. **THAT IS A **SEARCH**, **NOT A DATABASE.**

**AND THE RULE: **BEFORE SWEEPING A REFLECTING SURFACE WITH THE LADDER, **FIND OUT WHETHER IT
REFLECTS** -- **IF IT DOES, **RUN THE NULL CONTROL FIRST.**

### L-SYNTAXERROR — RUN THE CHEAPEST DECISIVE TEST FIRST: A SINGLE QUOTE AND AN UNBALANCED PAREN

**THE HUNT-SQLI SKILL'S OWN FIRST STEP IS "**CONFIRM INJECTION: SEND A SINGLE `'` AND LOOK FOR A DB
ERROR**." **AND THE HUNT KEPT REACHING FOR THE **SHAPE LADDER** INSTEAD -- **WHICH COSTS
**SEVEN** REQUESTS PER SHAPE, **CANNOT** DISTINGUISH "THE SERVER CHANGED ITS ANSWER" FROM "THE
INJECTION WORKED" ON A REFLECTING SURFACE AT ALL, **AND IS **THE WRONG ORDER**.**

**THE TWO-REQUEST TEST, AND IT IS **DECISIVE** IN BOTH DIRECTIONS:**

| the probe | if the parameter reaches a SQL parser | if it does not |
|---|---|---|
| `X'` | **A DB ERROR** or a 500 -- the string is unterminated | **NOTHING** -- the value is data |
| `X' AND (` | **A DB ERROR** -- the parenthesis is unbalanced | **NOTHING** |

**AND THE MEASUREMENT ON THE TYPO3 SEARCH: **NEITHER PRODUCED A DATABASE SIGNATURE NOR A **500**,
**ON EITHER HOST, **ACROSS SEVEN MALFORMED TERMS** -- **WHILE THE PARAMETER **DEMONSTRABLY**
REACHED THE APPLICATION** -- **THE VALUE CAME BACK IN THE FORM AND CHANGED THE RESULT SET.**

**AND THE ORDER MATTERS FOR THE COST, TOO: **THE TWO-REQUEST TEST IS **CHEAP** AND **DECISIVE**;
**THE LADDER IS **EXPENSIVE** AND **AMBIGUOUS** ON A REFLECTING SURFACE. **RUN THE CHEAP ONE
FIRST.**

**AND THE GENERAL FORM: **A PARAMETER THAT PRODUCES **NO** ERROR ON **EITHER** MALFORMED PROBE IS
**STRONG** EVIDENCE THAT IT never REACHED A SQL PARSER -- **AND THAT IS A **PROVEN NEGATIVE**,
**NOT A VOID, **BECAUSE THE PARAMETER'S REACH WAS DEMONSTRATED BY THE REFLECTION.**

### L-MARKERINPAYLOAD — THE MARKER must BE **IN** THE PAYLOAD

**THE HUNT'S ECHO STRIPPER TAKES THE MARKER AND THE PAYLOADS AND REMOVES EVERY SPELLING OF THEM
FROM THE BODY, **SO THAT A REGION WHICH IS NOTHING BUT THE ECHO never EXISTS.** **AND A PROBE
THAT PASSED THE MARKER **Only** IN THE ARBITER'S `mk` ARGUMENT -- **WHILE THE PAYLOAD WAS BUILT
FROM SOMETHING ELSE** -- **STRIPS **NOTHING**, **AND THE ARBITER THEN COMPARES TWO WHOLE PAGES
INCLUDING EVERY HASH AND EVERY PER-QUERY TOKEN.**

**THE MARKER IS **THE IDENTIFIER** OF THE ECHO. **IF IT IS NOT IN THE PAYLOAD, **THERE IS NO
ECHO TO STRIP**, **AND EVERY DIFFERENCE THE PAYLOAD CAUSES IS **A DIFFERENCE IN THE RECORD.**

**AND THE HARDER FORM OF THE SAME RULE, WHICH IS WORTH A SEPARATE MENTION: **THE MARKER must BE
IN **EVERY** SHAPE.** **A LADDER WHOSE FIRST SHAPE CARRIES THE MARKER AND WHOSE SECOND DOES NOT
WILL STRIP ONE HALF'S ECHO AND NOT THE OTHER'S, **AND THAT ALONE PRODUCES A DIFFERENTIAL.**

**AND THE ROBUST FORM, WHICH IS BETTER THAN ANY FIXED LIST OF SPELLINGS: **STRIP **THE TOKEN
AROUND** EVERY MARKER OCCURRENCE.** **THE MARKER IS ALPHANUMERIC, **SO IT IS **Never** ESCAPED**,
**AND EVERY SPELLING OF THE PAYLOAD **CONTAINS** IT -- **INCLUDING PHP'S `&#039;`, WHICH IS
**NOT** IN ANY FIXED LIST OF ESCAPINGS** -- **SO A REGEX THAT MATCHES THE **TOKEN** (A RUN OF
NON-WHITESPACE, **OR** AN HTML TAG) **CONTAINING** THE MARKER, **AND REPLACES THE WHOLE TOKEN,
**REMOVES EVERY ESCAPING DIALECT AT ONCE.**

### L-SELFSAME — SEND THE SAME PAYLOAD TWICE. IT IS THE CHEAPEST AND STRICTLY STRONGEST GATE IN THE WHOLE CLASS.

**THE REPLAY GATE SENDS THE **PAIR** TWICE AND ASKS "DOES IT DIFFER AGAIN?"** **AND THAT PROVES
**REPRODUCIBILITY** -- **NOT **CAUSATION**.** **AND ON A SURFACE WITH A **RANDOM** PER-REQUEST
VALUE, **EVERY** PAIR DIFFERS, **SO THE REPLAY always "CONFIRMS" IT AND PROVES NOTHING.**

**THE STRICTLY STRONGER GATE IS ONE REQUEST CHEAPER AND ONE IDEA SIMPLER:**

> **SEND **THE SAME PAYLOAD TWICE** AND COMPARE **THE TWO RESPONSES** TO **EACH OTHER**.**
>
> **IF THE SAME PAYLOAD GIVES **TWO** DIFFERENT BODIES, **THE SURFACE VARIES PER REQUEST AND NO
> PAIR ON IT CAN BE ADJUDICATED** -- **AND THE ROW IS A **VOID**, NOT A DIFFERENTIAL.**

**AND IT IS DECISIVE IN BOTH DIRECTIONS: **A STABLE SURFACE GIVES **TWO** IDENTICAL BODIES, **AND
A REAL DIFFERENTIAL SURVIVES.**

**AND THE MEASUREMENT THAT PROVED IT: **ON THE SERVICENOW SPA SHELL, **THE SAME PAYLOAD CAME BACK
**21 330** BYTES **AND** 21 330 BYTES -- **THE SAME LENGTH AND **DIFFERENT** CONTENT.** **AND THE
TWO **BENIGN** CONTROL VALUES ALSO DIFFERED.** **A SURFACE THAT CHANGES ITS CONTENT WITHOUT
CHANGING ITS LENGTH HAS A **RANDOM** VALUE IN IT, **AND **20** OF THE CLASSIC PROBE'S REMAINING
DIFFERENTIALS CAME BACK `VOID-UNSTABLE` ON THIS TEST.**

**AND WHY THE ARBITER'S MASKING DID NOT CATCH IT: **ITS HEX PATTERNS REQUIRE **SIXTEEN** CONSECUTIVE
HEX CHARACTERS, **AND THE SHELL'S TOKENS ARE **MIXED CASE** WITH SHORT RUNS -- **SO THE MASK never
FIRED.** **THE SAME-PAYLOAD-TWICE TEST IS **STRUCTURAL** AND DOES NOT DEPEND ON KNOWING THE NOISE'S
SHAPE AT ALL.**

**AND THE COST: **TWO** REQUESTS PER SHAPE, **AND IT RUNS **BEFORE** ANY COMPARISON.**

**AND THE RULE: **A STABILITY GATE must ASK **"IS THIS SURFACE EVEN STABLE?"** **AND THE CHEAPEST
WAY TO ASK IS TO **ASK THE SAME QUESTION TWICE**.**

### L-ESCAPEDLENGTH — THE NULL CONTROL must COMPARE **THE ESCAPED** LENGTHS, NOT **THE RAW** ONES

**A SURFACE THAT REFLECTS ITS INPUT **ESCAPES** IT, **AND **THE ESCAPE CHANGES **THE LENGTH**.**

**THE MEASURED CASE: **THE HOST HTML-ESCAPES ITS REFLECTION, **AND **ONE** APOSTROPHE BECOMES
**SIX** CHARACTERS -- **`&#039;`** -- **SO THE REFLECTION IS **FIVE** BYTES LONGER EVEN THOUGH
**THE VALUE** IS THE SAME LENGTH.** **AND A "SAME-LENGTH" NULL CONTROL PRODUCED A **FIVE-BYTE**
RESPONSE DIFFERENCE -- **WHICH LOOKED EXACTLY LIKE A DIFFERENTIAL.**

**THE PROOF, **AND IT IS **PERFECTLY LINEAR**: **THE RESPONSE LENGTH IS EXACTLY `9068 + the
escaped length` ON ONE HOST AND `4038 + the escaped length` ON ANOTHER** -- **AND THE MEASUREMENT
SHOWED **15 → 9 083**, **19 → 9 087**, **20 → 9 088**, **24 → 9 092**, **WITH A DOUBLE QUOTE
(`&quot;`, ALSO SIX CHARACTERS) GIVING EXACTLY THE SAME LENGTH AS THE APOSTROPHE.**

**AND THE RULES THAT FALL OUT:**
  1. **THE NULL CONTROL must COMPARE **THE **ESCAPED** LENGTHS** -- **NOT **THE **RAW** ONES.**
  2. **AND THE STRONGEST FORM OF THE CONTROL IS **THE LINEARITY** ITSELF: **SEND VALUES OF
     **SEVERAL** DIFFERENT ESCAPED LENGTHS AND CHECK THAT THE RESPONSE LENGTH **FOLLOWS** IT.**
     **A DIFFERENTIAL THAT IS A **LINEAR FUNCTION** OF **THE VALUE'S OWN LENGTH** IS **THE ECHO**,
     **AND NOT AN INJECTION.**
  3. **AND THE ROBUST CONTROL IS **ONE** THAT DOES **NOT** DEPEND ON THE ESCAPING AT ALL: **STRIP THE
     ECHO FROM **BOTH** BODIES AND COMPARE **THE RESIDUAL** -- **WHICH IS EXACTLY WHAT THE
     ARBITER'S `strip_echo` DOES, **PROVIDED **THE MARKER IS **IN THE PAYLOAD** (L-MARKERINPAYLOAD).**

**AND THE ESCAPING DIALECTS THAT must BE IN ANY FIXED LIST, BESIDES THE OBVIOUS ONES: **PHP's
`&#039;`**, **`&#39;`**, **`&apos;`**, **`&quot;`**, **and Python's `&#x27;`** -- **and the
MARKER IS ALPHANUMERIC, **SO IT IS **Never** ESCAPED**, **WHICH IS WHY STRIPPING **THE TOKEN
AROUND** THE MARKER HANDLES **EVERY** DIALECT AT ONCE.**

**AND THE MEASUREMENT THAT PROVED IT: **ON THE SERVICENOW SPA SHELL, **THE SAME PAYLOAD CAME BACK
**21 330** BYTES **AND** 21 330 BYTES -- **THE SAME LENGTH AND **DIFFERENT** CONTENT.** **AND THE
TWO **BENIGN** CONTROL VALUES ALSO DIFFERED.** **A SURFACE THAT CHANGES ITS CONTENT WITHOUT
CHANGING ITS LENGTH HAS A **RANDOM** VALUE IN IT, **AND **%d** OF THE CLASSIC PROBE'S REMAINING
DIFFERENTIALS CAME BACK `VOID-UNSTABLE` ON THIS TEST.**

### L-NAMEDPLACEHOLDERS — A LONG POSITIONAL FORMAT CALL IS A TRAP. COUNT THE PLACEHOLDERS, OR USE NAMES.

**THE GENERATORS THAT WRITE THE EVIDENCE SECTIONS FILL THEIR PLACEHOLDERS **POSITIONALLY** --
**AND THE PROSE IS **LONG** AND **THE ARGUMENT LIST IS **LONG**, **SO ADDING ONE PLACEHOLDER
WITHOUT ADDING ONE ARGUMENT RAISES A `StopIteration` DEEP INSIDE THE FORMATTER** -- **WHICH IS
AT LEAST **LOUD**, **BUT ADDING ONE ARGUMENT WITHOUT ONE PLACEHOLDER IS **SILENT**: **EVERY
VALUE AFTER IT SHIFTS BY ONE AND THE SECTION IS WRONG WITHOUT ANY ERROR AT ALL.**

**AND THIS BIT **FOUR** TIMES IN ONE SESSION**, **AND ONCE IT PUT **THE WRONG TABLE** IN A
SECTION** -- **THE CONTROLS TABLE LANDED IN THE PATH-SEGMENT TABLE'S PLACEHOLDER** -- **AND THE
Only THING THAT CAUGHT IT WAS **THE TABLE LINTER** COMPLAINING THAT A ROW HAD **FOUR** CELLS AND
THE HEADER HAD **THREE**.**

**SO THE RULES:**
  1. **COUNT THE PLACEHOLDERS AND THE ARGUMENTS, **AND MAKE THE GENERATOR **ASSERT** THAT THEY
     MATCH** -- **BEFORE** IT WRITES ANYTHING.**
  2. **OR USE **NAMED** PLACEHOLDERS** -- **`%(the_hosts)d`** -- **SO A MISSING ONE IS A
     `KeyError` AND A REPEATED ONE IS IMPOSSIBLE.**
  3. **AND RUN **THE TABLE LINTER** AFTER EVERY GENERATOR** -- **IT IS THE only THING THAT CATCHES
     A VALUE THAT LANDED IN THE WRONG PLACEHOLDER**, **BECAUSE A MISALIGNED TABLE HAS THE **WRONG
     NUMBER OF CELLS** -- **AND A MISALIGNED PROSE NUMBER IS **SILENT**.**

**AND THE PROSE RULE THAT FALLS OUT OF IT: **THE `%` OPERATOR IS **THE WRONG TOOL** FOR PROSE
THAT CONTAINS **LITERAL PERCENT SIGNS** (`%2527`, `%09`, `%0a`) -- **IT MISALIGNS SILENTLY WHEN
A PLACEHOLDER IS ADDED OR REMOVED** -- **AND THE FIX IS A **POSITIONAL** FORMATTER THAT SUBSTITUTES
**IN ORDER** -- **WHICH IS WHAT THE HUNT'S GENERATORS NOW USE.**
---

### L-CONSTANTSURFACE — A SURFACE THAT ANSWERS THE SAME BYTES FOR EVERY VALUE HAS NO DIFFERENTIAL TO CARRY

**A SURFACE THAT ANSWERS **ONE** DISTINCT RESPONSE FOR EVERY VALUE -- **THE SAME STATUS, **THE SAME
LENGTH, **THE SAME BODY** -- **CANNOT BE ADJUDICATED BY **THE BOOLEAN CLASS AT ALL**, **AND **IT IS
NOT A NEGATIVE, **AND **IT IS NOT EVEN A VOID** -- **IT IS A SURFACE WHERE THE BOOLEAN CLASS **HAS
NOTHING TO COMPARE**, **AND **THE ESTATE'S "ZERO DIFFERENTIALS" VERDICT FOR IT IS **A VACUOUS ZERO**
**THAT LOOKS LIKE A CLEAN ONE.**

**THIS WAS MEASURED TWICE IN ONE ROUND, **AND **THE TWO SURFACES ARE **COMPLETELY DIFFERENT
APPLICATIONS**:**

| the surface | what it answers | the boolean class | the clock class |
|---|---|---|---|
| **`/check_access_key`** (a session-key lookup) | **one** 380-byte 404 for **28** key formats | **vacuous** -- **there is nothing to compare** | **closed** -- **5** sleep shapes x **8** rounds, the median delta **+0.01 s** at worst |
| **`/a/publicActions/contactForm`** (a **POST**) | **one** 119-byte `{"status":"success"}` for **every** value | **vacuous** -- **the form is accepted and the reply is constant** | **closed** -- **6** sleep shapes, the elapsed stayed between **0.68 s** and **0.76 s** |

**SO THE RULE IS THREE-PART:**
  1. **IF THE SURFACE IS CONSTANT, **THE BOOLEAN CLASS **CANNOT** BE ADJUDICATED** -- **AND **THAT IS
     NOT A NEGATIVE, **AND **IT must BE **LABELLED** AS SUCH** -- **NOT COUNTED AS A PASS.**
  2. **THE TIME-BASED CLASS **Must BE SENT BEFORE THE CLASS IS CLOSED** -- **BECAUSE **IT IS **THE
     Only** VECTOR THAT WORKS ON A CONSTANT SURFACE**, **AND **THE BOOLEAN CLASS IS **THE ONE THAT
     CANNOT SEE IT.**
  3. **AND THE CLOCK CLASS IS **CHEAP ON A CONSTANT SURFACE**: **THE SIGNAL IS **SECONDS** AGAINST
     **MILLISECONDS**, **SO **ONE REQUEST PER SHAPE SETTLES IT** -- **AND **THAT MATTERS BECAUSE **A
     SUCCESSFUL POST IS **A REAL ENQUIRY** -- **AND **THE COMPANY'S INBOX IS **NOT THE TESTER'S TO
     SPAM.**

### L-EDGE502 — A 502 "PROXY ERROR" IS THE EDGE DYING, NOT THE APPLICATION ANSWERING

**THE PAGE SAYS: `502 Proxy Error -- The proxy server received an invalid response from an upstream
server.` **AND **THAT IS **THE EDGE'S OWN** ERROR PAGE**, **NOT THE APPLICATION'S** -- **AND **THE
HUNT HAS ALREADY MET THIS CLASS IN ANOTHER FORM** (**THE EDGE'S BLOCK PAGE AGAINST THE APPLICATION'S
PAGE**).**

**AND THE TWO HALVES **BOTH** ANSWERING IT IS **THE DANGEROUS CASE**, **BECAUSE **A PAIR THAT COMES
FROM THE SAME 502 PAGE **IS** COMPARABLE -- **AND **THE COMPARISON SAYS "IDENTICAL" -- **AND **THE
VERDICT LOOKS LIKE **A CLEAN NEGATIVE** -- **WHEN IN FACT **THE APPLICATION never ANSWERED**.**

**SO THE RULE: **A **502** FROM THE EDGE IS **A VOID**, **NOT CLEAN** -- **AND **THE CLASS IS only
CLOSED WHEN **A LATER, UNBLOCKED SHAPE** (THE CLOCK CLASS, OR THE OBFUSCATION FAMILY) ALSO COMES BACK
EMPTY.**

**AND THE MEASURED INSTANCE: **ON THE MAPP ENGAGE LOGIN, **THE SINGLE QUOTE ANSWERED **200** AND THE
BOOLEAN PAIR ANSWERED **502** -- **AND **THE PAIR WAS **NOT** COMPARABLE** -- **AND **THE CLASS WAS
CLOSED WITH **THE CLOCK CLASS**, **NOT** WITH THE BOOLEAN ONE.**

### L-WAFVOID — A WAF-BLOCKED SHAPE IS A VOID, NOT A NEGATIVE, AND THE LADDER must CONTINUE PAST IT

**THIS IS THE SHAPE LADDER'S OWN RULE, **AND **IT HAS A NEW INSTANCE.** **ON THE MAPP ENGAGE LOGIN,
THE BOOLEAN SHAPES WERE **KILLED BY THE EDGE** (THE **502**), **AND **THE CLASS WAS **NOT** CLOSED
THERE -- **THE LADDER CONTINUED** **WITH THE OBFUSCATION FAMILY**:**

| the shape | the answer |
|---|---|
| `x' AND SLEEP(6)-- -` | `200`  -- **no delay** |
| `x'/**/AND/**/SLEEP(6)-- -` | **`502`** -- **the edge killed it** |
| `x'\tAND\tSLEEP(6)-- -` | `200`  -- **no delay** |
| `x'\nAND\nSLEEP(6)-- -` | `200`  -- **no delay** |
| `x%2527%2520AND%2520SLEEP(6)--%2520-` | `200`  -- **no delay** |
| `x' AND (SELECT SLEEP(6))-- -` | `200`  -- **no delay** |
| `x' UNION SELECT SLEEP(6)-- -` | **`502`** -- **the edge killed it** |
| `12345 AND SLEEP(6)` | `200`  -- **no delay** |
| `x' AND BENCHMARK(10000000,MD5('a'))-- -` | `200`  -- **no delay** |

**AND **THE RESULT: **THE **MEDIAN** DELTA WAS AT MOST **+0.12 s** AGAINST A **6 s** SLEEP -- **SO
**BOTH** THE BOOLEAN CLASS **AND** THE CLOCK CLASS ARE **CLOSED** ON THAT PARAMETER** -- **AND **THE
CLOSURE IS **A PROOF** -- **AND **IT TOOK **NINE** SHAPES TO GET IT.**

### L-CSRFSESSION — A CSRF TOKEN IS AN IDENTITY, AND AN IDENTITY TRAVELS IN THE SESSION COOKIE

**THE PUBLIC CONTACT FORM ANSWERED `{"status":"error","title":"Security Error","body":"Invalid
security token. Please refresh the page and try again."}` -- **FOR EVERY VALUE** -- **INCLUDING THE
BENIGN CONTROL.** **AND **THE FIRST PROBE HAD ALREADY SENT **THE LIVE TOKEN**, **READ FROM THE PAGE**
-- **AND **IT WAS **STILL** REJECTED.**

**AND THE REASON: **THE HOMEPAGE SETS A `PHPSESSID`, **AND **THE TOKEN IS BOUND TO THAT SESSION** --
**AND **THE POST CARRIED NO COOKIE**, **SO **THE SERVER HAD NO SESSION TO MATCH THE TOKEN AGAINST.**

**AND THE FIX IS ONE LINE: **ONE COOKIE JAR, **AND **THE PAGE AND THE POST BOTH THROUGH IT** -- **AND
**THE DECIDER IS **WHETHER THE "Security Error" GOES AWAY** -- **BECAUSE **UNTIL IT GOES, **EVERY
PROBE IS A VOID** -- **AND **A VOID IS NOT A NEGATIVE** -- **AND **THE HUNT HAS BEEN BURNED BY THAT
BEFORE.**

**AND THE GENERAL FORM: **WHERE THE IDENTITY TRAVELS IS A SEPARATE AXIS FROM WHAT THE IDENTITY IS.**
**A TOKEN IS AN IDENTITY, **SO IT TRAVELS IN EVERY CARRIER THE SERVER READS** -- **THE BODY, **THE
COOKIE, **THE HEADER** -- **AND **PROBING **ONE** CARRIER AND CONCLUDING "THE GATE IS THERE" IS
**WRONG** UNLESS **EVERY** CARRIER WAS TRIED.**

### L-FORMVALIDATION — A PUBLIC FORM'S OWN VALIDATION ERROR ENUMERATES ITS FIELDS

**THE CONTACT FORM'S FIRST COMPLETE POST CAME BACK WITH **THE LIST OF THE MISSING FIELDS**:
`Salutation is required<br>Company is required<br>First Name is required<br>Last Name is required<br>
Email is required<br>Country is required<br>Message is required<br>Consent is required<br>Invalid email
format<br>Consent is required`.**

**AND THAT LIST **IS THE FORM'S OWN VOCABULARY** -- **AND **IT IS **FREE** -- **AND **IT IS **THE
FASTEST** WAY TO LEARN A FORM'S SHAPE** -- **AND **THE HARVEST'S VERSION OF IT **MISSED **TWO** FIELDS
(`contact_salutation`, `contact_message`) **BECAUSE **THEY ARE **A `<select>` AND **A `<textarea>`**,
**AND **THE HARVEST only READ `<input>`S.**

**SO THE RULE: **WHEN A FORM REFUSES A POST, **READ THE REFUSAL** -- **IT IS A FIELD LIST** -- **AND
**FILL IT** -- **AND **THEN THE POST **REACHES THE STORAGE LAYER**, **AND **THE PROBE BECOMES
REAL.**

**AND THE CONSEQUENCE FOR THE HUNT: **A FORM THAT **ACCEPTS** **A POST IS **THE POST-BODY VECTOR** --
**AND **THE ESTATE'S SQLi SWEEP IS **GET-ONLY**, **SO **THIS IS **A CLASS THE SWEEP **CANNOT** REACH.**

### L-POSTBODY — A GET-ONLY SWEEP CANNOT REACH THE POST BODY, AND THE POST BODY HAS ITS OWN VOID TAXONOMY

**THE ESTATE'S SQLi SWEEP IS **GET-ONLY**, **AND **THE POST BODY IS **A SEPARATE VECTOR CLASS** --
**AND **IT COMES WITH **ITS OWN GATES**, **IN ORDER:**
  1. **THE ROUTE** -- **THE FORM'S OWN ACTION** -- **AND **NOT A PATH THE CROSS PRODUCT GUESSED.**
  2. **THE CSRF TOKEN** -- **AND **IT IS **BOUND TO THE SESSION** -- **SEE L-CSRFSESSION.**
  3. **THE VALIDATION** -- **AND **UNTIL EVERY FIELD IS FILLED, **THE VALUE never REACHES THE
     HANDLER** -- **SEE L-FORMVALIDATION.**
  4. **AND THEN THE VALUE IS STORED** -- **AND **THE RESPONSE IS **A CONSTANT** -- **AND **THE
     BOOLEAN CLASS IS VACUOUS** -- **AND **Only THE CLOCK REMAINS** -- **SEE L-CONSTANTSURFACE.**

**AND THE DISCIPLINE THE POST BODY ADDS: **EVERY SUCCESSFUL SUBMISSION IS **A REAL ENQUIRY** -- **SO
**RUN THE CHEAPEST DECISIVE TEST FIRST** -- **A CONTROL AND **ONE SINGLE QUOTE** -- **TWO REQUESTS
PER FIELD** -- **AND **Only ESCALATE ON A FIELD THAT ACTUALLY CHANGED.**

### L-QUERYSTRINGROUTING — AN NGINX `location ~ \.php` RULE MATCHES THE QUERY STRING TOO

**A PARAMETER VALUE ENDING IN `.php` **CHANGES THE UPSTREAM** -- **AND **THE 404 THAT COMES BACK IS
**FROM A DIFFERENT STACK** -- **AND **IT LOOKS LIKE **AN LFI** -- **AND **IT IS NOT.**

**AND THE MEASUREMENT, **WHICH FITS EVERY SINGLE OBSERVATION**:**

| the value | the answer |
|---|---|
| `x`, `x.txt`, `x.js`, `x.css`, `x.html`, `x.json`, `x.xml`, `x.svg`, `x.jpg` | **`200`** -- **the identical page** |
| `x.php`, `nope.php`, `../config/app.php`, `../routes/web.php` | **`404`** -- **18 bytes, "Document Not Found"** -- **THE SPRING BOOT BODY** |
| `x.php5`, `x.phar`, `x.PHP`, `x.php ` (trailing space) | **`200`** -- **the identical page** |
| ` x.php` (leading space) | **`404`** -- **the Spring Boot body** |

**AND THE EXPLANATION: **NGINX'S `location ~` REGEX MATCHES **THE WHOLE REQUEST URI**, **INCLUDING THE
QUERY STRING** -- **SO `/?view=x.php` ENDS IN `.php` AND MATCHES THE PHP LOCATION** -- **AND
**`/?view=x.php ` DOES NOT** -- **AND **THE CASE SENSITIVITY EXPLAINS `x.PHP`.**

**AND THE DECIDER, **WHICH IS **THE ONE THAT COSTS NOTHING**: **THE PAGE IS **BYTE-IDENTICAL** FOR
EVERY OTHER VALUE** -- **SO **IF A PARAMETER VALUE CHANGES THE UPSTREAM, **THE VALUE IS NOT BEING
READ BY THE APPLICATION AT ALL** -- **AND **THERE IS NO LFI.**

### L-APPLICATIONFIRST — READ THE APPLICATION BEFORE THE PROBE, OR THE PROBE IS GUESSING

**THE ROUND PRODUCED **SIX** CLASSES, **AND **THE FIRST PROBE OF EACH **WAS **A GUESS** -- **AND
**EVERY ONE OF THEM **WAS REPLACED BY A READ** -- **AND **THE READS FOUND THE REAL VECTORS:**
  * **THE FORM'S OWN `(action, name)` COUPLE** -- **AND **THE CROSS PRODUCT SENDS `?sysparm_query=` TO
    **A PATH THAT never HAD IT** -- **AND **THE DECLARED PAIRS GO IN **FIRST**.**
  * **THE STACK** -- **FROM THE COOKIE NAME** (`sra_s` = **LARAVEL**, `JSESSIONID` = **JAVA**,
    `PHPSESSID` = **PHP**) -- **AND **FROM THE SERVER HEADER** (`AmazonS3`, `OpenVPN-AS`, `nginx`).
  * **THE GATE** -- **WHETHER THE FORM NEEDS A TOKEN, **A SESSION, **AND **A COMPLETE FIELD SET.**

**AND THE RULE: **A PARAMETER NAME IS NOT A FINDING, **AND **A PROBE SHAPE GUESSED FROM THE HARVEST
IS **A TICKET TO A VOID** -- **AND **THE HARVEST'S **PARAMETER NAMES** ARE **THE STARTING POINT**,
**NOT **THE TEST.**

### L-CHARBYTE — `len(str)` IS CHARACTERS AND `len(bytes)` IS BYTES, AND A UTF-8 PAGE MAKES THEM DIFFER

**THE MEASUREMENT THAT LOOKED LIKE **A USER-AGENT NEGOTIATION**: **THE SAME ASSET CAME BACK **299 979**
"BYTES" FROM ONE READER AND **2 472 631** "BYTES" FROM ANOTHER** -- **AND **THE TWO READERS **SENT THE
SAME URL** -- **AND **THE TWO SHA-256 **WERE IDENTICAL**.**

**AND THE REASON: **ONE READER DECODED THE RESPONSE TO TEXT AND MEASURED **CHARACTERS**, **AND **THE
OTHER MEASURED **BYTES** -- **AND **THE PAGE IS FULL OF **UTF-8** (umlauts, `ü`), **SO **THE RATIO IS
ABOUT **8 : 1**.**

**AND THE RULE: **MEASURE **BYTES** (`len(r.read())`) AND **COMPARE **HASHES** -- **NOT LENGTHS** --
**AND **A "CONTENT NEGOTIATION" FINDING **Must BE PROVED WITH **A HASH DIFFERENCE**, **BECAUSE **A
LENGTH DIFFERENCE CAN BE **A MEASUREMENT BUG**.**

**AND THE ONE REAL UA DIFFERENCE **THIS** ROUND FOUND, **WHICH WAS **NOT** A VULNERABILITY**: **AN
OLD-IE USER-AGENT GETS **A 45-BYTE PLAIN-TEXT** "Microsoft Internet Explorer is not supported."** -- **AND
**THAT IS **A BROWSER GATE**, **NOT **A CONTENT NEGOTIATION FLAW.**
---

### L-ASYMMETRY — WHEN ONE ROUTE IS OPEN AND EVERY SIBLING IS GATED, THE ASYMMETRY IS THE FINDING

**A DISCLOSURE FINDING IS STRONGEST WHEN IT IS AN **ASYMMETRY**: **ONE** ROUTE ON AN API ANSWERS
**200** WITH DATA, **AND EVERY** SIBLING ROUTE ON **THE SAME** API ANSWERS **401**. **AND **THAT
ASYMMETRY **Must BE MEASURED**, **NOT CLAIMED** -- **AND **THE MEASUREMENT IS CHEAP** (ONE GET PER
ROUTE) -- **AND **THE PAYLOAD CLASS **Must BE STATED HONESTLY**, **BECAUSE **A DOCUMENTATION
DISCLOSURE AND **A DATA DISCLOSURE **ARE **DIFFERENT FINDINGS** -- **AND **THE REPORT must not
INFLATE THE FIRST INTO THE SECOND.**

**THE MEASURED INSTANCE: **ONE** ROUTE OF **THIRTY-THREE** ANSWERED WITH DATA** -- **THREE
MEGABYTES**, **SEVEN** CATEGORIES, **TWENTY-NINE** PAGES -- **AND **ONE OF THOSE CATEGORIES WAS
TITLED, **BY THE APPLICATION ITSELF**, **"PART VI: ADMINISTRATION (Admin/Manager Only)"**, **AND **EVERY
PAGE IN IT STATED **ITS OWN** `REQUIRED ROLE: Admin or Manager` **OR** `REQUIRED ROLE: Admin only`
**INSIDE THE TEXT THAT WAS BEING SERVED ANONYMOUSLY.** **AND **THE FOURTEEN SIBLING ROUTES THAT
CARRY DATA ALL ANSWERED **401**.**

**AND THE HONESTY REQUIREMENT, **WHICH IS **WHAT MAKES **THE** REPORT TRUSTWORTHY**: **THE SCAN OF
THAT PAYLOAD FOUND **ZERO** BEARER TOKENS, **ZERO** JWTs, **ZERO** AWS KEYS, **ZERO** CONNECTION
STRINGS, **ZERO** REAL INTERNAL HOSTNAMES (THE DOCUMENT'S HOSTNAMES WERE **REDACTED PLACEHOLDERS**),
**AND ZERO** PERSONAL DATA** -- **AND **SO **THE SEVERITY WAS **LOW-MEDIUM** -- **AND **THE
BOUNDARY WAS PUT **IN THE REPORT'S OWN TABLE**, **NOT** IN A PARAGRAPH **THAT** MIGHT **BE** SKIPPED.**

**AND THE GENERAL FORM: **THE APPLICATION **KNOWS** WHICH OF ITS PAGES ARE ADMIN-ONLY** -- **IT SAYS
SO IN THE TEXT** -- **AND **AN ACCESS RULE **THAT IS WRITTEN INTO THE DOCUMENT AND NOT ENFORCED BY
THE SERVER IS **WORSE** THAN **NO** RULE AT ALL, **BECAUSE **IT READS AS THOUGH IT IS PROTECTED.**

### L-WRITESIDE — PROBE THE WRITE WITH AN INVALID BODY, SO THE PERMISSION IS MEASURED WITHOUT A WRITE

**AN UNAUTHENTICATED READ AND AN UNAUTHENTICATED WRITE ARE **DIFFERENT FINDINGS**, **AND **THE WRITE
SIDE must BE TESTED** -- **AND **IT must BE TESTED **WITHOUT WRITING** -- **AND **THE WAY IS
**ONE REQUEST WITH A DELIBERATELY INVALID BODY**:**

| the answer | the meaning |
|---|---|
| **`401`** or **`403`** | **the view is gated** -- **and there is no anonymous defacement and no anonymous stored-XSS primitive** |
| **`400`** | **the view ACCEPTS the write** -- **and nothing was created, because the body was invalid** -- **and that is itself a finding** |
| **`2xx`** | **a real write happened** -- **and the object is now in the system** |

**AND WHY THIS IS THE RIGHT PROBE RATHER THAN A VALID POST: **A VALID POST **IS** A WRITE** -- **AND
**THE OBJECT **MAY NOT BE DELETABLE BY THE TESTER** (THE DELETE IS AS OFTEN GATED TOO) -- **AND **SO
**A VALID POST **CAN LEAVE A MARK** IN a production system** -- **AND **AN INVALID BODY **MEASURES
THE PERMISSION** -- **THE PERMISSION **IS **WHAT THE REPORT IS ABOUT** -- **AND **THE OBJECT **IS
NOT.**

**AND THE MEASURED INSTANCE: **THE READ WAS **3 MB** OF ADMIN-ORIENTED DOCUMENTATION** -- **AND
WITHOUT **THE WRITE-SIDE** GATE **THE FINDING WOULD HAVE BEEN OVERSTATED** -- **BECAUSE **AN
UNAUTHENTICATED READ OF **A PAGE-CREATION ENDPOINT** **LOOKS LIKE** THE PRECONDITION OF **A STORED
XSS** -- **AND **IT WAS NOT** -- **AND **ALL FOUR WRITE ROUTES ANSWERED **401**.**

### L-PERREQUESTUUID — A PER-REQUEST RANDOM VALUE IS NOT AN ORACLE

**BEFORE COMPARING TWO ANSWERS, **STRIP EVERY PER-REQUEST RANDOM VALUE** -- **A `challenge_token`, **A
`request_id`, **A `nonce`, **A PER-REQUEST UUID.** **IF ONE OF THEM SURVIVES INTO THE COMPARISON,
**WHAT YOU ARE MEASURING IS **THE SERVER'S RANDOMNESS**, **NOT ITS BEHAVIOUR.**

**AND THE HUNT WAS **BURNED BY EXACTLY THIS** **TWICE** IN ONE SESSION:**
  * **ON **THE VEMA SUPABASE, **THE PASSWORD-GRANT ANSWERS **APPEARED** TO BE **THREE** DISTINCT
    ANSWERS** -- **AND **THE **Only** DIFFERENCE WAS **THE RANDOM `request_id`** -- **AND **A
    PER-REQUEST UUID IS **NOT** AN ACCOUNT-EXISTENCE ORACLE.**
  * **ON **THE OTMS RECOVERY FLOW, **THE `challenge_token` IS **DIFFERENT ON EVERY REQUEST** -- **AND
    **THE ACCOUNT-EXISTENCE QUESTION **WAS ANSWERED "NO"** only BECAUSE **THE TOKEN WAS STRIPPED
    FIRST.**

**AND THE RULE: **AN ORACLE IS **A DIFFERENCE IN **THE SEMANTICS**, **NOT **A DIFFERENCE IN **THE
BYTES** -- **AND **THE STRIPPING must BE **PART OF **THE HARNESS**, **NOT **PART OF **THE
ANALYSIS**, **BECAUSE **THE ANALYSIS IS **WHERE THE ERROR** GETS MISSED.**

### L-GENERATORTRUNCATION — A GENERATOR THAT TRUNCATES FROM ITS OWN MARKER DELETES EVERYTHING AFTER IT

**THE PATTERN THAT HAS NOW COST THE HUNT **THREE** SECTIONS **TWICE** AND **TWO** GATES **TWICE**:
```python
if MARK in s:
    s = s[:s.index(MARK)]          # **AND THIS DELETES EVERY SECTION AFTER IT**
s = s.rstrip("\n") + "\n\n" + add  # **AND PUTS ITS OWN AT THE END**
```
**AND **THE FIX **IS NOT** "BE CAREFUL"** -- **THE FIX **IS** A **VERIFIED SPAN**: **REPLACE **Only**
**THE SECTION THE MARKER IDENTIFIES**, **AND **ASSERT** THAT NOTHING UNEXPECTED FOLLOWS IT** -- **AND
**IF THE ASSERTION FIRES, **THE GENERATOR STOPS** INSTEAD OF WRITING.**

**AND THE MEASURED COST IN THIS SESSION: **THE VALIDATION GENERATOR DELETED **GATE 24** AND
**GATE 25** -- **WHICH HAD **NO** GENERATOR OF **THEIR** OWN** -- **TWICE**, **AND **THEY HAD TO BE
RECOVERED FROM **THE TRANSCRIPT** -- **AND **THE RECOVERY TOOL IS **THE HUNT'S OWN**
`dt-skill-file-recovery` LESSON: **THE TRANSCRIPT IS THE SOURCE OF TRUTH**, **AND **A
`toolUseResult.originalFile` HOLDS **THE WHOLE FILE** AS IT WAS.**

**AND THE GENERAL FORM, **WHICH IS **THE** RULE FOR **ANY** GENERATOR IN **ANY** HUNT**: **A
GENERATOR must **Never** TOUCH **A SPAN IT DOES NOT OWN**, **AND **THE SPAN **Must BE VERIFIED**,
**AND **A BACKUP **Must BE TAKEN BEFORE **THE FIRST** WRITE** -- **AND **THE `.bak` FILE **Must BE
**CHECKED FOR **THE CONTENT** THE FIX DEPENDS ON**, **NOT JUST ITS SIZE** -- **BECAUSE **A BACKUP
TAKEN **BEFORE **A FIX** IS **A REGRESSION**, **AND **THIS SESSION'S BACKUP **WAS** ONE** -- **THE
`VALIDATION_2026-11-28.md.bak-lrender` FILE **WAS** **OLDER** THAN **THE TWO GATE ROWS' FIX**, **AND
**RESTORING IT **ROLLED THE FIX BACK** -- **AND **THE TABLE LINTER **CAUGHT IT** -- **WHICH IS **THE
SECOND TIME IN **THIS** HUNT **THAT **THE LINTER WAS **THE **Only** THING THAT **CAUGHT **A
SILENT** REGRESSION**."

### L-DECLCOUPLE — THE APPLICATION'S OWN (ACTION, NAME) COUPLE IS A REAL PARAMETER PAIR

**THE CROSS PRODUCT OF **A HARVESTED** PATH LIST **AND **A HARVESTED** NAME LIST **IS NOT A PARAMETER
MAP** -- **IT SENDS `?sysparm_query=` TO **A PATH THAT never HAD IT** -- **AND **THE APPLICATION'S
OWN **(ACTION, NAME)** COUPLE **IS **A REAL ONE** -- **AND **IT IS **FREE** -- **IT IS **THE FORM
THE PAGE RENDERS.**

**AND THE MEASURED PAYOFF: **THE DECLARED COUPLE IS **WHAT FOUND **THE **REPORT-317** HOST** -- **THE
HARVEST'S OWN PARAMETER VOCABULARY FLAGGED THE HOST AS **AN API**, **AND **THE APPLICATION'S BUNDLE
NAMED **THE WHOLE ROUTE TABLE**, **AND **THE DECLARED COUPLE **IS** WHAT THE FORM RENDERS** -- **SO
**THE DECLARED PAIRS GO IN **FIRST**, **AND **THEY GO IN **BEFORE** THE CROSS PRODUCT.**
### L-ORFAMILYGAP -- A BYPASS FAMILY THAT COVERS ONE OPERATOR LEAVES THE OTHER OPERATOR'S SHAPE BLIND

**THE SHAPE LADDER CARRIES THREE SHAPES: **THE STRING-AND, THE NUMERIC-AND AND **THE STRING-OR**,
**AND THE STRING-OR IS **THE UNIVERSAL ONE** -- **ON AN EXACT-MATCH LOOKUP IT MAKES THE FIRST HALF
RETURN EVERY ROW AND THE SECOND NONE, **SO IT DIFFERENCES WHERE THE AND SHAPE CANNOT.**

**AND THE BYPASS FAMILY, **ON THE MEASURED ESTATE**, **COVERED **Only THE "AND"** OPERATOR:**
**THE WORD SPLIT `a/**/Nd`, **THE TAB, **THE NEWLINE AND THE DOUBLE-ENCODING** -- **AND EVERY
ONE OF THEM SPLITS **THE WORD "AND"** -- **AND NONE OF THEM TOUCHES THE WORD "OR".**

**AND THE CONSEQUENCE, **MEASURED AND NOT ASSUMED: **THE "OR"** SHAPE **WAS BLOCKED BY THE EDGE
ON **771** ROWS, **AND ON **EVERY** ONE OF THOSE ROWS **IT WAS **Never RETRIED IN AN OBFUSCATED
FORM.** **SO AN OR-BASED INJECTION **BEHIND** A WAF IS **INVISIBLE** TO EVERY SWEEP THAT HAS EVER
RUN ON THAT ESTATE** -- **AND THE CLASS WAS CLOSED WITH A ZERO DIFFERENTIALS THAT DID NOT COVER
THE MOST UNIVERSAL SHAPE.**

**THE RULE, **AND IT IS A COVERAGE RULE AND NOT A PAYLOAD RULE:**

> **THE BYPASS FAMILY must BE STATED **PER OPERATOR**, **AND EVERY SHAPE IN THE LADDER must HAVE
> **AT LEAST ONE** OBFUSCATED FORM.** **A FAMILY THAT SPLITS ONE KEYWORD LEAVES THE OTHER KEYWORD
> INTACT, **AND AN INTACT KEYWORD IS THE WORD THE EDGE MATCHES.**

**AND THE CONSEQUENCE FOR THE RECORD: **A CLASS THAT WAS CLOSED WITH A BYPASS FAMILY THAT DID NOT
COVER **ONE** OF THE LADDER'S SHAPES IS **NOT CLOSED** -- **IT IS **PARTIALLY** CLOSED**, **AND
THE RECORD must SAY WHICH SHAPE WAS BLIND.** **THE HUNT'S OWN RULE IS ALREADY THERE IN A
DIFFERENT FORM: **"A CLASS CLOSED ON GUESSED PARAMETER NAMES IS NOT CLOSED"** -- **AND THIS IS
THE SAME CLASS ONE LEVEL UP: **A CLASS CLOSED ON A PARTIAL **PAYLOAD** FAMILY IS NOT CLOSED.**

**AND THE FORMS THAT CLOSE IT: **THE WORD SPLIT FOR **OR** IS `o/**/R`  -- **THE EDGE SEES
`o/**/R`, **WHICH IS NOT THE WORD "OR", **AND THE APPLICATION SEES `oR`.** **AND THE SAME FOR THE
TAB, THE NEWLINE AND THE DOUBLE-ENCODING** -- **AND EACH ONE CARRIES **ITS OWN** B HALF, **BECAUSE
A DERIVED SECOND HALF IS A DEGENERATE PAIR THAT MANUFACTURES FALSE DIFFERENTIALS (L-DEGENERATEPAIR).**

### L-NAMECAP -- A CORPUS THAT CAPS THE PARAMETER NAMES PER HOST IS A CAPPED CLASS, AND THE CAP must BE REPORTED

**THE MEASURED CASE: **THE MINER FOUND **1 334** PARAMETER NAMES ACROSS **50** HOSTS** -- **THE
APPLICATION'S OWN NAMES, **TAKEN FROM THE QUERY STRINGS IT WRITES, **THE FORM INPUTS IT RENDERS
AND THE API-CLIENT CONFIG OBJECTS IN ITS OWN BUNDLES** -- **AND THE CORPUS SENT **EIGHT** OF THEM
PER HOST.** **SO **969** NAMES WERE **Never SENT**, **ON **43** HOSTS**, **AND ONE OF THEM WAS
HOSTED **27** NAMES AND only **8** WENT OUT.**

**AND THE GENERAL RULE: **THE COVERAGE OF A PARAMETER SWEEP must BE STATED AS
`(hosts, paths, parameters, names sent, names NEVER sent)`** -- **AND A CAP IS NOT A COVERAGE
STATEMENT. **A CLASS CLOSED ON **8** OF **27** NAMES IS NOT CLOSED; **IT IS **PARTIALLY** CLOSED,
AND THE RECORD must SAY SO.**

**AND THE COST OF THE CAP IS **NOT** IN THE MISSED NAMES ALONE: **THE **BINDING** OF A NAME TO A
PATH IS WHAT DECIDES WHETHER IT IS READ, **AND A CAP ON THE NAMES PER HOST IS USUALLY A CAP ON
THE (HOST, PATH) COMBINATIONS TOO** -- **SO THE CAP ALSO DROPS THE PAIRS.**

**AND THE FIX IS ONE LINE, **AND IT IS NOT EXPENSIVE: **THE CAP IS A BUDGET, **SO SPEND THE
BUDGET WHERE IT PAYS: **THE APPLICATION'S OWN (ACTION, NAME) COUPLE IS A REAL PAIR, **AND IT IS
FREE, **AND IT GOES IN FIRST** -- **BEFORE THE CROSS PRODUCT** -- **AND THE CROSS PRODUCT OF
A PATH LIST AND A NAME LIST SENDS `?sysparm_query=` TO **A PATH THAT never HAD IT** -- **WHICH
IS THE HUNT'S OWN MOST RECURRING IMPRECISION.**

**AND THE PRODUCT-SPECIFIC NAMES ARE **NOT** IN THE MINED LIST AT ALL: **THE CLASSIC PRODUCT
PARAMETERS (`sysparm_query`, `jql`, `rest_route`, `s`) **LIVE IN THE SERVER'S CODE, **NOT IN THE
CLIENT'S BUNDLE**, **SO A MINED NAME LIST never CONTAINS THEM.** **AND A PRODUCT-SPECIFIC
PARAMETER IS A DIFFERENT CODE PATH: **`?rest_route=/wp/v2/posts&search=<P>` AND `?s=<P>` Do not
REACH THE SAME QUERY BUILDER** -- **SO SEND BOTH.**

### L-BUNDLESEAMWIDE -- THE BUNDLE-ONLY-HOST SEAM, RE-APPLIED ESTATE-WIDE, IS **CHEAP** AND IT IS **ONE** DISCOVERY SOURCE NO ENUMERATION REACHES

**THE SEAM: **A MINER THAT EXTRACTED **PATHS** AND **PARAMETER NAMES** MISSES THE **HOST** --
**AND AN API HOST THAT IS NAMED only INSIDE ANOTHER HOST'S JAVASCRIPT IS ON NO SUBDOMAIN LIST, **IS
IN NO RECON CORPUS, **AND HAS never BEEN PROBED.**

**AND THE ESTATE'S ENUMERATION CANNOT FIND IT EITHER: **SUBFINDER AND THE CERTIFICATE TRANSPARENCY
LOGS FIND **NAMES**, **AND AN API HOST NAMED only INSIDE A BUNDLE IS NOT A NAME ANYWHERE ELSE.**

**AND THE COST OF THE WHOLE SWEEP IS **ONE PASS OVER THE LOCAL FILES** -- **THE MINING IS LOCAL,
AND THE RESOLUTION AND THE PROBING COME LATER, **AND only FOR THE HOSTS THE PASS FINDS.**

**AND THE DIFF must BE AGAINST **THE SQLi CORPORA'S OWN HOST SETS**, **NOT AGAINST A SUBDOMAIN
LIST** -- **SO THE OUTPUT IS PRECISELY "THE HOSTS THAT WERE never SQLi-PROBED"**, **AND NOT
"THE HOSTS WE HAVE never HEARD OF".** **AND THE APEXES must BE FILTERED OUT: **A BUNDLE
REFERENCES ITS OWN APEX ALL THE TIME, **SO `www.telekom.de` AND `telekom.de` COME OUT OF THE
SEAM EVERY TIME, **AND THEY ARE NOT NEW HOSTS.**

**AND THE MEASURED RESULT ON THIS ESTATE: **409 JAVASCRIPT FILES READ, **10 IN-SCOPE HOSTNAMES
MENTIONED INSIDE THEM, **AND **9** OF THEM never TOUCHED BY A SQLi TASK** -- **AND EVERY ONE OF
THE **9** WAS **AN APEX OR AN ALREADY-KNOWN HOST** -- **SO THE SEAM IS **A CLEAN NEGATIVE** FOR
THIS ESTATE **AT THIS CORPUS DEPTH.** **AND A CLEAN NEGATIVE IS A RESULT: **IT IS THE ONE
DISCOVERY SOURCE THAT WAS MEASURED AND FOUND EMPTY, **AND THE NEXT SESSION DOES NOT RE-SPEND IT.**

### L-ORREACHED -- THE SHAPE THAT HAD never BEEN TRIED WAS **REACHED**, AND THE ANSWER WAS CLEAN

**THE MEASURED RESULT, **AND IT IS THE FIRST TIME THE "OR"** SHAPE WAS EVER SENT IN AN
OBFUSCATED FORM ON THIS ESTATE**: **THE "OR"-FAMILY FORMS WERE SENT ON **968** ROWS OVER **54**
HOSTS, **AND THE EDGE WAS EVADED ON **765** OF THEM** -- **THE TAB-SPLIT ("o<TAB>R") REACHED THE
APPLICATION ON **522** ROWS, **THE NEWLINE-SPLIT ("o<NL>R") ON **522**, **THE WORD SPLIT
("o/**/R") ON **158**, **THE DOUBLE-ENCODED OR ON **41**, **AND THE CASE SPLIT ("oR") ON **9**.

**AND ON **EVERY** ONE OF THOSE ROWS THE PAIR CAME BACK CLEAN** -- **"THE BODIES ARE IDENTICAL
ONCE THE ECHOED PAYLOAD IS REMOVED"** -- **AND THE IMPACT TEST SPLIT THEM THREE WAYS: **369** ON
A **LIVE SURFACE** (the bypass reached the application and the application answered), **256** AT AN
**AUTH GATE** (the application answered **401** -- **so the parameter WAS never READ**), **AND 140**
ON AN **SPA SHELL** (the target path's response is byte-identical to the root's -- **so there was no
handler behind the path**).

**AND **ZERO** DIFFERENTIALS.** **SO THE CLASS IS NOW CLOSED OVER THE MOST UNIVERSAL SHAPE, **AND
THE CLOSURE IS A **MEASUREMENT** INSTEAD OF AN ASSUMPTION** -- **AND **THAT IS THE WHOLE POINT
OF SENDING THE SHAPE AT ALL: **A CLOSURE OVER A SHAPE THAT WAS never SENT IS NOT A CLOSURE.**

**AND THE SECOND HALF, **WHICH CORRECTS THE HUNT'S OWN GATE 25: **THE WORD SPLIT IS **NOT** THE
FORM THAT WORKS FIRST, **EVERY TIME** -- **ON THIS ESTATE IT WAS **STILL-BLOCKED ON **804** OF
**963** ROWS**, **WHILE THE TAB GOT THROUGH ON **517**.** **SO THE RANKED ORDER OF THE TRANSFORMS
IS **THE TAB FIRST**, **AND THE WORD SPLIT IS **NOT** AUTOMATICALLY FIRST** -- **AND THE ORDER
Must BE **MEASURED PER EDGE**, **NOT CARRIED OVER FROM ANOTHER ESTATE.**

### L-CARRIERNOTREAD -- A CARRIER SWEEP IS A QUESTION ABOUT THE APPLICATION, AND ITS ANSWER IS A LIST OF NAMES

**THE MEASURED RESULT: **THE HEADER, THE COOKIE AND THE PATH-SEGMENT CARRIERS WERE SENT ON **352**
ROWS OVER **61** HOSTS, **AND EVERY SINGLE ONE OF THE EIGHT HEADERS AND EVERY ONE OF THE EIGHT
COOKIES CAME BACK **NOT-READ** -- **THE APPLICATION IGNORES THEM.** **THE TWO EXCEPTIONS ARE NOT
EXCEPTIONS: **`X-Requested-With` AND `X-Custom-Request-Id` CAME BACK **ECHO** -- **WHICH MEANS
THE CARRIER COMES BACK IN THE RESPONSE** -- **SO IT REACHES **THE RESPONSE** AND NOT **A QUERY**,
**AND AN ECHO IS NOT A FINDING.**

**AND THE PATH SEGMENT: **FOUR ROWS CAME BACK **READ-REFLECTED** (the segment value returns in the
400 body) -- **AND THE CLOCK THROUGH THAT CARRIER RETURNED **NO-DELAY** (the margins were **-0.112 s**
AND **-0.012 s** against a **4 s** sleep)** -- **SO THE SEGMENT REACHES THE RESPONSE AND NOT A
QUERY.**

**AND THE RULE: **A CARRIER SWEEP PRODUCES **A LIST OF THE CARRIERS THE APPLICATION READS**, **AND
THE LIST IS THE FINDING** -- **AND IT IS OBTAINED BY **READING THE APPLICATION'S OWN BUNDLE** --
**BECAUSE **THE BUNDLE NAMES THE HEADERS THE CLIENT SETS** -- **AND THE MEASUREMENT CONFIRMS OR
CONTRADICTS IT.** **AND THE FINDING WAS **A NEGATIVE**, **AND A NEGATIVE LIST IS WORTH AS MUCH AS
A POSITIVE ONE: **IT IS THE LIST OF THE CARRIERS THE NEXT SESSION DOES NOT RE-SEND.**

**AND THE CARRIER IS ALSO **NOT** A BYPASS: **A PAYLOAD MOVED TO A DIFFERENT CARRIER IS **NOT** A
BYPASS OF THE QUERY-STRING FILTER** -- **PUTTING IT IN X-Forwarded-For TAKES IT **OUT OF** THE
QUERY STRING, **THE EDGE never SAW IT, **SO NOTHING WAS EVADED** -- **IT IS A DIFFERENT CARRIER,
AND IT MATTERS **Only IF THE APPLICATION READS THAT CARRIER INTO A QUERY.**

### L-HARNESSHANG -- A SWEEP THAT HANGS ON ONE HOST WRITES NOTHING, UNLESS IT WRITES INCREMENTALLY

**THE MEASURED CASE: **THE OR-FAMILY SWEEP WROTE **963** OF **968** ROWS TO A PARTS FILE, **AND
THEN HUNG** -- **ONE HOST'S THREAD WAITING ON A SOCKET THAT never ANSWERS** -- **AND THE PROCESS
SAT THERE FOR **SIX HOURS** **PRODUCING NOTHING** -- **AND **A HARNESS THAT WRITES only AT THE END
WRITES NOTHING AT ALL IF IT IS KILLED.**

**SO THE RULE HAS TWO HALVES:**
  1. **WRITE EVERY ROW TO THE PARTS FILE **AS IT IS MEASURED**, **AND FLUSH IT** -- **SO THE
     PARTS FILE IS THE RAW RECORD, **AND A KILL COSTS THE LAST ROW AND NOT THE RUN.**
  2. **PUT A HARD TIMEOUT ON **EVERY** REQUEST, **AND A HARD TIMEOUT ON **EVERY** THREAD** -- **A
     THREAD THAT IS STILL ALIVE AFTER ITS BUDGET IS **NOT** A THREAD THAT WILL FINISH.**

**AND THE ASSEMBLY must READ **THE PARTS FILE**, **NOT THE ROWS IN MEMORY** -- **SO THE RESULT
FILE CAN BE REBUILT FROM THE PARTS AFTER A KILL, **AND THE MISSING ROWS CAN BE MEASURED
SEPARATELY WITH A TIMEOUT** -- **WHICH IS EXACTLY WHAT WAS DONE: **THE **5** MISSING ROWS WERE
**ALL** ON **ONE** HOST (`unified.portal.cloud.telekom.net`), **THEY WERE MEASURED, **AND THE
RESULT FILE WAS ASSEMBLED FROM **963** PLUS **5** = **968** ROWS.**

**AND THE GENERAL FORM, **WHICH THE HUNT ALREADY KNOWS IN ANOTHER SHAPE (L-PIPEDEADLOCK): **A
PROCESS THAT IS ALIVE IS NOT A PROCESS THAT IS MAKING PROGRESS** -- **AND THE TELL IS **THE PARTS
FILE STOPPING GROWING** -- **AND THE FIX IS TO **MEASURE THE GROWTH** -- **NOT TO WAIT.**
### L-MASKEDSELF -- THE SELF-SAME GATE must COMPARE **MASKED** BODIES, OR IT VOIDS EVERY SURFACE THAT CARRIES A CSP NONCE

**THE DEFECT, **AND IT IS **A DEFECT IN THE GATE** AND NOT IN THE TARGET: **THE SELF-SAME GATE
ANSWERS "DOES THE SAME PAYLOAD COME BACK THE SAME TWICE?" -- **AND IT COMPARES **THE RAW
BYTES**.** **AND A SURFACE THAT CARRIES A PER-REQUEST VALUE -- **A CSP NONCE, A CSRF TOKEN, A
SESSION KEY** -- **ANSWERS "NO" EVERY TIME** -- **SO THE GATE VOIDS **EVERY** PAIR ON IT** -- **EVEN
WHEN THE VALUE IS **PERFECTLY MASKABLE** -- **EVEN THOUGH THE HARNESS ALREADY MASKS IT** -- **AND
THE MASKING IS never REACHED, **BECAUSE THE GATE RUNS FIRST.**

**THE MEASURED CASE: **`sporttickets.telekom.com` AT `/`  -- **A **LIVE** (200) **LOGIN FORM WITH
`username`, `password` AND `returnUrl`** -- **AND THE PER-REQUEST VALUE IS A **CSP NONCE**:
`nonce="Gageh4Y9ucbmWpbOHlVLodw5S8W02Nv7ybtZ2RC9UvI="` AGAINST
`nonce="f/C/ykZXLBrclXMOwVPLBr5T0w43XjYzJOhdHrCfeVM="`  -- **29 DIFFERING REGIONS, **ALL OF THEM
NONCES** -- **AND THE VOID LEFT THE ROUND WAS **A VOID ON A LIVE SURFACE**, **WHICH IS THE ONE KIND
OF VOID THAT MATTERS.**

**THE FIX IS **ONE LINE** -- **AND IT IS THE SAME IDEA AS `L-NOISESLOT`: **THE COMPARISON must BE
MADE **WHERE THE NOISE IS**, **NOT ON THE RAW BYTES:**
```python
if mask(ba2) != mask(ba):      # **NOT** `if ba2 != ba`
    row['the_verdict'] = 'VOID-UNSTABLE'
```
**AND THE SAME FIX APPLIES TO **THE STABILITY GATE**, **WHICH COMPARES THE TWO IDENTICAL CONTROLS.**

**AND THE DISCIPLINE THE FIX DOES **NOT** RELAX: **ONE COOKIE JAR FOR THE WHOLE PROBE** -- **A CSRF
TOKEN IS AN IDENTITY AND IT TRAVELS IN THE SESSION COOKIE** (L-CSRFSESSION) -- **AND THE MASK IS
**CONTEXTUAL** (THE TOKEN AROUND THE VALUE), **NOT A LIST OF VALUE SPELLINGS** -- **AND THE NULL
CONTROL IS STILL THE DECIDER ON A REFLECTING SURFACE.**

**AND THE NULL CONTROL EARNED ITS PLACE IMMEDIATELY: **THE `returnUrl` PARAMETER **CAME BACK AS A
DIFFERENTIAL** -- **AND **THE NULL CONTROL CAME BACK **AS A DIFFERENTIAL TOO** -- **BECAUSE THE
SURFACE **REFLECTS** THE PARAMETER** -- **AND THE PROOF IS THE PAGE'S OWN FORM:**
`<form method="post" action="/?returnUrl=Sq7Z%27%20AND%20%271%27%3D%271">`  -- **THE only DIFFERING
CHARACTER BETWEEN THE TWO HALVES WAS **'1'** AGAINST **'2'**, **AND IT WAS **THE ECHO** -- **SO TWO
TERMS WITH **THE SAME** SQL TRUTH VALUE MATCH **THE SAME** SET** -- **AND THE PARAMETER IS **NOT**
INJECTABLE** -- **AND THE CLOCK CONFIRMED IT: **THE MARGIN WAS **-0.885 s** AGAINST A **4 s**
SLEEP.**

**AND THE GENERAL FORM: **A VOID IS NOT A VERDICT, **AND A VOID CAUSED BY **THE HARNESS** IS NOT A
VOID AT ALL** -- **IT IS A DEFECT** -- **AND THE TELL IS THE SAME ONE THE HUNT ALREADY HAS:
**THE SAME PAYLOAD CAME BACK WITH **THE SAME LENGTH** AND DIFFERENT CONTENT** -- **AND **THAT** IS
THE SHAPE OF A MASKABLE PER-REQUEST VALUE** -- **AND A MASKABLE VALUE IS NOT A SURFACE, **IT IS A
NOISE.** **SO: **BEFORE A VOID IS ACCEPTED, **ASK WHETHER THE MASK WAS APPLIED** -- **AND IF IT
WAS NOT, **THE VOID IS THE HARNESS'S, **NOT THE TARGET'S.**

<!-- 2026-12 P1-PHASE LESSONS -->

## Estate-wide lessons (2026-11-29) — the discriminator an echo cannot fake

_First seen on the page hunt_ssrf._

**THE CLASS IS ABOUT A FETCH, NOT ABOUT A REFLECTION.** In an estate-wide pass over 6 826 live
hosts, the naive "does the URL come back in the response" test produced a flood of false
positives, and every one of them had the same cause: **an application that echoes the request.**

**THE THREE FALSE POSITIVES AND THEIR RULES.**
  1. **THE ECHO APP.** An application that reflects *every* parameter — including ten names it
     has never heard of — is echoing the request, not fetching it. **DETECT IT BY REFLECTING THE
     MARKER FOR 8 OR MORE OF 10 PARAMETERS AND EXCLUDE THE HOST.**
  2. **THE "REDIRECT" THAT IS NOT ONE.** An application that echoes the request answers `303`
     with a `Location` **on its own host** carrying the marker back:
     `Location: https://<the host itself>/?url=<the marker>`. **THAT IS AN ECHO, NOT AN OPEN
     REDIRECT AND NOT AN SSRF** — read the `Location` before believing the status.
  3. **THE NUMBER SOMEWHERE.** A `STATUS-CHANGED` alone is not a signal.

**THE TWO SIGNALS THAT QUALIFY.** **A FETCH ERROR** — the server attempted the fetch and it
failed (a DNS failure message, `ENOTFOUND`, `could not resolve`, `invalid url`) — **and a
*TARGETED* ECHO** — the marker comes back for one or two parameters only, which is the
link-preview shape.

**AND THE PROOF IS OUT-OF-BAND, BECAUSE NO REFLECTION CAN FAKE A CALLBACK.** Point the parameter
at an `interactsh` domain and **a DNS or HTTP callback to your own domain is proof that the server
fetched a client-supplied URL** — and it reads nothing from the target and sends nothing to any
third party. **THE `.invalid` TRICK MAKES STAGE 1 FREE OF SIDE EFFECTS**: `http://probe.invalid/`
never resolves, so a fetch attempt fails fast, a reflection still shows up, and **no request
leaves the operator's network during the census.**

**AND THE PARAMETER LIST IS THE *FETCH* SET, NOT THE OAUTH SET.** `url`, `uri`, `image`, `img`,
`src`, `link`, `proxy`, `fetch`, `source`, `target` — **`redirect_uri` is a different class
(an OAuth redirect), and it has its own rules.**

## Estate-wide lessons (2026-11-29) — the two false positives that cost 78 bogus findings

_First seen on the page hunt_ssti._

**A CENSUS FIRST, AND A POSITIONAL VERDICT.** Two rules, both learned the hard way:

**1. A PAYLOAD SENT TO A HOST THAT DOES NOT REFLECT IT PROVES NOTHING.** Run a **reflection
census** first — one inert marker, two carriers (a query parameter and a path segment) — and only
then send template expressions. **In one estate-wide pass, 319 of 6 826 hosts reflected the
marker; the other 6 507 were never worth a payload.**

**2. THE VERDICT must BE POSITIONAL: THE RESULT must APPEAR *WHERE THE MARKER WAS*.** The first
verdict — *"the expected result is present in the payload response AND absent from the control
response AND the payload is not echoed literally"* — produced **78 "template injections" out of
319 reflectors, and every single one was junk:**
  * an **object-storage bucket listing** whose XML contained `49` somewhere;
  * a **403 "Access Denied" page** whose *reference number* contained `49`;
  * a **WAF block page**.

**A NUMBER APPEARING SOMEWHERE IN A PAGE IS NOT A TEMPLATE EVALUATION.** Take the bytes that
**precede** the marker in the control response; the payload response must contain **that exact run
of bytes** with the **evaluated result in the marker's place**. **AND THE RESPONSE must BE A
`200`** — a WAF block and an error page are the edge and the application *refusing*, and a refusal
is not a verdict. **With the positional verdict, the same 6 826 hosts yielded ZERO.**

**3. SEND THE WHOLE MATRIX, OR YOU WILL REPORT A CLEAN ESTATE ON HOSTS THAT ARE WIDE OPEN.**

```
{{7*7}}    -> 49        Jinja2 / Twig          ${7*7}   -> 49   Freemarker / Velocity / Mako
{{7*'7'}}  -> 7777777   Jinja2 (Twig coerces)  #{7*7}   -> 49   Freemarker
<%= 7*7 %> -> 49        ERB (Ruby)              *{7*7}   -> 49   Thymeleaf (Spring)
```

**4. A 403 OR A 502 IS NOT A VERDICT.** An edge rule that blocks a payload containing `{` or
`<` is doing its job — **and the control must be asked the same way**, so a WAF block is recorded
as a WAF block and not as "no SSTI".

**5. THE REFLECTED VALUE must BE IN THE MARKER'S SLOT, NOT MERELY SOMEWHERE ON THE PAGE.** An
`<input value="{{7*7}}">` echo contains the string `{{7*7}}` and no `49` at all — **that is
reflection, not evaluation.**

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page idor_ato_hunter._

**Prove the CLIENT's carrier too, then use it as an argument.** Once you know the server honours the header, open
the decompiled app and find the carrier *it* uses for the same field (on Android: identify the obfuscated Retrofit
annotation — `@Header` has member `allowUnsafeNonAsciiValues`, `@Query` has `encoded()`; the obfuscated
`RequestFactory` `instanceof` order is upstream Retrofit's
`@Url→@Path→@Query→@QueryName→@QueryMap→@Header→@HeaderMap→@Field→@FieldMap→@Part→@PartMap→@Body`). If they
match, the exploit request is **byte-identical to the app's own production request** — say that in the report,
because it removes "our client does it differently" from the vendor's defence. If they differ, say that too and
explain why the request still works.

**The carrier differential needs four probes, not two.** "header → 200, query → 401" is dismissible as coincidence.
On two fresh subjects (A = header target, B = query target):
```
1. header = A                -> 200, A bound in the response
2. query  = B                -> 401
3. query  = A (already used) -> 401 AND NOT the "already exists"/slot error
                                 (the query form never resolved A — it failed at IDENTITY RESOLUTION)
4. header = B                -> 200, B bound  (B untouched by probe 2)
```
Probes 3 and 4 are what make it decisive: the rejected carrier is not read as an identity at all, and the rejected
attempt had **no side effect** on the targeted principal.

**A locally-held secret is not a server secret.** In SDK-wrapped auth (passcode / PIN / trust key / keystore
biometrics), the secret usually never leaves the device — only a hardware-signed assertion/attestation does. Do not
write "the server accepts the PIN" because you saw a PIN-shaped string in the flow; trace it to its sink. If it
terminates in a local `crypto.sign()` / keystore call, the thing to break is the **attestation**, and "we need the
PIN" is the wrong next step.

**The OTP may not be a transport at all.** On many apps the OTP never travels as a header or query parameter — it
goes to a mutation, is verified server-side, and the **server** then injects it into the auth tree (substituting it
into a ForgeRock-style `IDToken1` callback). If you hunt for an `otp` header and find none, that is the answer, not
a gap: grep the service layer for the mutation and for the callback-substitution helper.

**Enumerating every session-binding path is the real deliverable.** For "can I get a session bound to another user
without their credential", map **every** flow that can end in a bound session and record for each: the auth
index / journey selector, the exact required headers and body, the origin of every server-verified value
(device-local / server-derived / independently verified), and whether it needs a pre-existing session or a
customer-bound token. The absence of a path is only credible when the enumeration is complete — list the flows you
could not complete and why.

**For this skill specifically:** the state-change proof above *is* the ATO-adjacent impact — a
victim whose device/credential slot is consumed by your request is a demonstrated integrity break, and the
`ERR_*_ALREADY_REGISTERED` replay is the single most persuasive line in the report. Never upgrade it to
"account takeover" without completing the binding handshake.

**A 403 BURST is a rate limiter, not a header requirement.** Fronted by an API gateway that starts answering
`403 Access Denied` after roughly **40 rapid requests**, a fast matrix makes the *later* rows all 403 — and the
tempting conclusion ("that extra header is what flipped 403→200") is wrong. On a live target a parallel session's
burst matrix "proved" a version header was *required*; the paced re-run showed the same request **without** that
header returning `200` with the victim's id bound in. The tell is the ORDER — failures clustering late in the
matrix while early rows succeeded. **Pace requests 3-6 s apart, re-run any 403 row alone after ~60 s, and never
publish "header X is required" from a burst matrix** (a triager will test it and find it false).

**Evidence hygiene — write to a per-run, uniquely-named directory.** A second session on the same target in the
same folder **will** truncate flat filenames like `resp1.json` — sometimes *after* you cited them in a report.
Write to `evidence_YYYY-MM-DD/`, emit a machine-readable `validation.json` (`all_ok` flag) + `validation.log`,
assert every file is non-empty immediately before attaching it, cite the **directory path** in the report, and
send a **correction message with fresh evidence attached** when the evidence changes after delivery.
Discord caps attachments at **10 per message** (`400 / code 30015`).

## L17 - Dual-tier API shadowing - a route that 403s may exist under a second base prefix

_First seen on the page idor_ato_hunter._

### L18 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

### L19 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

### L20 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

### L21 - Demo and staging tenants may synthesize identifiers per request - cross-request enumeration is then impossible

Some multi-tenant demo/staging deployments **generate a fresh identifier on every public
read**. The same resource read twice, or read anonymously versus with a session token,
returns different ids each time.

Consequence: you cannot harvest a stable foreign id, so any chain that depends on "find a
victim's object id, then act on it" cannot be completed on that tenant - no matter how many
requests you make.

**Detect it cheaply:** issue the same public read two or three times and compare the ids. If
they differ, you are on a synthesizing tenant: stop, record it as a hard blocker in your notes,
and move to a tenant that issues stable ids rather than burning a session on it. This is a
target-independent observation about demo deployments - test for it on the first session
that touches one.

### L22 - Validate the authorization ORDER, not just the status code

## General lessons (2026-11-06 — the client-supplied account id in a 2FA / recovery form)

_First seen on the page idor_ato_hunter._

<!-- ably-session-2026-11-06 -->

### L-IDOR-1 — A hidden `user_id` in a 2FA or recovery form is an IDOR primitive
Auth frameworks (Devise, `devise-authy`, and most custom MFA flows) render the challenge form with
the **target account id as a hidden field**:
```html
<form action="/users/auth_two_factor" method="post" id="devise_authy">
  <input type="hidden" name="user_id" value="114272">
  <input type="text" name="token">
</form>
```
If the controller resolves the account from `params[:user_id]` instead of from the pending
session, then **the request chooses whose account is verified and whose account is signed in**.
Consequences to test, in order:
1. **Omit `user_id`** → does the server fall back to the session's account, or sign in nobody?
2. **Set `user_id` to a nonexistent account** → an *identical* error message means no oracle and
   no bypass; a *different* message means the request's account is being consulted.
3. **Set `user_id` to another real account** → with a valid code for your own account, does the
   session land on the *named* account? That is the full takeover and it needs one valid code.
4. **The recovery-code endpoint takes the same `user_id`** (`recovery_code` instead of `token`) —
   probe it identically. Recovery codes are longer, but the *oracle* is the same.
**What to record when you cannot complete a verification:** the exact endpoint, the exact
parameter names, the fact that the account id is client-supplied, and the differential results.
That is a precise, reproducible handoff — and it is the difference between "a hunch" and "the
one request that will close it". A note that names the request is worth more than a guess.
**Do not** present it as a takeover without a demonstrated sign-in as the wrong account.

### L-IDOR-2-2 — Distinguish "the reset does not need the second factor" from "the second factor is gone"
A password-reset flow that accepts only a new password does **not** prove a 2FA bypass. Test the
re-login: if it still returns the challenge, the second factor stands and the finding is only
"the reset path has no step-up".

## L-NOTIFSCOPE - the notification endpoint is a common cross-tenant read

_First seen on the page idor_ato_hunter._

Where a platform has a customer-tier notification endpoint and an agent-tier one keyed by
`customerOuid`, the customer-tier route is normally session-scoped, but the agent-tier route is a
**cross-tenant read for anyone with a staff token**. When you hold a customer token, probe both the
agent-tier read route and any `customerOuid`/`filters` parameter on the customer-tier route. A
parameter that is silently ignored is not a filter - compare the row set, not the status code.

## 2026-11 lessons — public build manifests, prefix gates, client-side auth (target-agnostic)

_First seen on the page idor_ato_hunter._

**L-PUBLICMENU — a micro-frontend "menu config" is the richest free recon artefact there is.**
Before crawling a module-federation/SPA portal, fetch its menu + build artefacts directly: a JSON menu config
(`.../menu/v<N>/config.json`), `window.__ENDPOINTS__` / `window.__ROOT_URLS__` / `__ENVS__` blocks in the shell,
and Next.js `_buildManifest.js` `__rewrites` (pages router) or the action table (App Router). One public menu file
gave 85 micro-frontends, 296 env vars and 138 backend URLs — the complete API map for a portal that answered
`401` on every single one. Parse it into a file and keep it; it is the checklist for the future authenticated pass.

**L-PREFIXGATE — tell a blanket prefix gate from real auth with a nonexistent path.**
Probe `/prefix/zzz-nonexistent/x`: **same status + same byte length** as the real routes ⇒ every path in that
prefix is terminated at the edge, there is no route oracle, stop enumerating. **Different** status ⇒ the origin is
answering and you have an oracle (`401` real route vs `404 page not found` on a misshaped route is exactly that).
Report the negative result in one line; it saves the next session hours. This session: one cluster returned
`401 0 B` for 92/92 known URLs **and** for a nonexistent path (blanket, closed); one host returned
`401 {"code":3,"message":"Empty token"}` for real routes and `404 page not found` for bad ones (oracle, usable).

**L-CLIENTSIDE-GATE — no middleware means the API is the only gate.**
An app whose `/_middlewareManifest.js` is `[]` (or empty) and whose page renders a spinner then redirects
**gates client-side only**. That is not a bug by itself, but it means (a) the entire internal API map is in
`_buildManifest.js`, and (b) any endpoint that forgets the token check is exposed. Always diff the page-level
gate against the API-level gate before concluding "auth is enforced".

**L-NEXT-ORIGIN-XFH — Next.js's server-action Origin check trusts the forwarded host.**
A mismatched `Origin` normally returns an error (often a `502` at the ingress). If the ingress passes the
client's `X-Forwarded-Host` through, then `Origin: https://evil.example.com` + `X-Forwarded-Host: evil.example.com`
is **accepted** and the action runs. That is a CSRF precondition, not a finding: a cross-site `fetch` cannot set
that header while carrying the site's own credential. Still test the cache: fetch the page twice with different
`X-Forwarded-Host`, diff **byte-for-byte**, and read `Cache-Control`/`Vary` — `s-maxage` with `Vary: Accept-Encoding`
only is a poisoning setup *if* the body or a redirect changes. It usually does not — say so and move on.

**L-OTLPPORT — `POST /jaeger` answering `{"partialSuccess":{}}` is an unauthenticated OTLP receiver.**
Telemetry ingest only. Monitoring class, excluded — record it, never write it up.

**L-HTTP433 — a non-standard status with 0 bytes is an edge filter, not an auth verdict.**
`433` (or any impossible code) + empty body + `Server: nginx` means a proxy rule fired. Reach the origin with a
different method: `POST` on the same path returning `308` to the trailing-slash-free URL proves the route exists
and the proxy is method-sensitive. Do not record it as "protected".

**L-TAKEOVER-NEG — read the resolution column, not the host list.**
A 3 000-line "all hosts for takeover" file means nothing until every name is resolved. If every CNAME target is an
A record on the target's own IPs, subdomain takeover is **answered**, and the answer is no — one line, closed.

**L-ACSFINGERPRINT — a payment ACS identifies its vendor in a cookie.**
`CP_ACSv4_JSESSIONID` = Compay ACS v4; `TermUrl`/`MD`/`PaReq` shapes identify others. A uniform, tiny error page
across paths (`400` at `/`, `404` elsewhere, same body) means there is no route oracle; and 3-D Secure flows
handle cardholder data — **fingerprint and stop**, never probe authentication attempts.

## 2026-11 lessons v2 — env maps in bundles · uniform 406 sinks · Keycloak exposure · MFE federation (target-agnostic)

_First seen on the page idor_ato_hunter._

### L-ENVMAP — one regex over an operator/admin bundle yields the whole backend topology
Frontends of internal/operator tools ship their environment map as `KEY:"https://host/"` constants for
stage/prod/geo. Extract with
`grep -ohE '([A-Z][A-Z0-9_]{2,30}):"(https?://[^"]{4,140})"' bundle.js | sort -u`.
Result: one host per microservice (`API`, `AUTH`, `TICKETS`, `SEARCH`, `OFFER`, `CAMERAS`, `INFRA`, `PUSH`,
`TARIFFS`, `DISCOVERY`, `PICKPOINT_DISCOVERY`, `PWH`, …) plus internal k8s ingresses. **Check liveness of the
stage twins once:** on this programme every `*-stage.*` name was NXDOMAIN (internal-only) while the prod twin
was live — the map is still the fastest way to find *which prod vhosts exist* and which are untested.

### L-406SINK — a 406 can be a uniform sink, not an oracle
`406 Not allowed Content-Type` from an ingress often appears on **every** path, including paths that cannot
exist. Two probes settle it: if `/v1`, `/registry`, `/services` and `/zzz-nope` all return the same 406 body,
it is a **sink** — stop enumerating. Re-test the same paths with `Accept: application/json` (or the
content type the gateway expects): the response then becomes the origin verdict (e.g. Go `404 page not found`
19 B vs a real 405/401). Same trick recovered route existence on two different vhosts in one session.

### L-DEVPORT — a DEV build on a production hostname: schema oracle, not a finding
Tell-tales: page title `… DEV`, response header `X-App-Version: DEV`, a live `/health` with a DB status.
These give **validation-before-auth**: `POST <route> {}` returns `400` with the required field list
(`office_name`, `country_code`, `city_name`) *before* the token check. That is a schema oracle — record it,
send the complete payload, and confirm what actually happens (here: 401). A complete-payload 401 means no
write primitive; do not write it up as "unauthenticated write".

### L-XTOKEN — always separate "token present" from "token valid"
WB operator services: no `X-Token` → `401 {"code":"UNAUTHORIZED","message":"Требуются заголовки X-Token"}`;
`X-Token: x` → **`403 ACCESS_DENIED "Неверный токен"`**. The 403 proves the server *validates* the token
(not merely checks presence), which is the correct behaviour and kills the forge path. `X-Token: Bearer x`
is treated as one opaque value — the value is not parsed for a scheme.

### L-KEYCLOAK-DISPO — six checks disposition an exposed Keycloak realm
1. `GET /realms/<realm>/.well-known/openid-configuration` — grants, **registration_endpoint**, scopes.
   Scopes leak internal system names (mattermost/minio/lakekeeper/employee_id) → informational class only.
2. `POST <registration_endpoint>` with `{}` — DCR. A `307`/`403` from the edge means DCR is path-blocked,
   which is the common hardening; a `400`/`401` from Keycloak means DCR reached the app.
3. `GET /realms/<realm>/login-actions/registration?client_id=…` — self-registration enabled? (a
   "we are sorry"/400 page = disabled).
4. **redirect_uri matrix** — registered URI and `/` and `…?x=1` → 200 login form; `evil.com`,
   `client.evil.com`, `client@evil.com`, `/<path>/../evil`, `http://…`, wrong case → must all be 400.
5. `GET /realms/<realm>/broker/<alias>/endpoint/descriptor` for every plausible alias — `404 Identity
   Provider [x] not found` on all = no brokered IdP (no SAML assertion path).
6. `/realms/master/*` and `/admin/` — usually edge-redirected; note the redirect as an edge allowlist.
Correct configuration here was all-negative; the realm/scope metadata is not reportable.

### L-MFE-CORE — three-hop map for Angular Module Federation apps
`main-*.js` (tiny loader) → `assets/federation.manifest.json` (list of MFEs) → each
`/module/<mfe>/remoteEntry.json`, **and** the host `/remoteEntry.json` whose `shared[]` names the core
library file (`_<scope>_<core>.<hash>.js`). **That core file is where `AUTH_CONFIG` (apiPath, loginPath) and
the auth endpoint names live** — the per-MFE chunks do not contain it. Fetch it from the host root *and*
from `/module/<mfe>/` (the copies differ in size). Auth endpoints found this way are then testable directly:
only the one actually routed answered (`get_link` 301), the rest Go-404.

### L-SUBDIFF-CRLF — normalise before diffing host inventories
A Windows-written inventory is CRLF; fresh `subfinder` output is LF. `comm` then reports almost every line
as new (1605/1606 in this session). `tr -d '\r'` both sides first. Also expect permutation noise
(`hostq`, `hosti`, `hosta`) from some sources: resolve before probing, ~98 % of a 390-name diff was NXDOMAIN.

### L-GEOCODER-ECHO — a public geocoder proxy that echoes your query is not XSS
An unauth `/geocode?geocode=<q>` that returns `{"response":{…,"request":"<q>"}}` with
`Content-Type: application/json` is by design: JSON cannot execute, and the key is server-side for the
public feature. Test content-type before claiming reflection; test an internal URL only if the service
demonstrably *fetches* your value (error text changes with an external URL — here it did not).

## Cross-cutting lessons — 2026-11-14e-wb (phone-only ecosystems · header chains · allowlist shape · API-docs sweep)

_First seen on the page idor_ato_hunter._

### L-PHONEONLY — prove the signup method before promising an auth phase
Render the registration page in a real browser and read the **first input** before planning any
authenticated work. A form whose first field is a phone mask (`999-99-99`) means SMS OTP, and no
temp-mail provider can complete it; the same is true of every product that delegates to a central
IdP (`id.<domain>`) with phone login. Check the IdP once for the whole programme, not per product.
If the answer is "phone only", say so early — it saves the time of hunting for an email flow that
does not exist, and it turns "auth blocked" into a characterised boundary rather than an open question.

### L-HEADERCHAIN — a gateway that names its missing headers one at a time is a contract, not a bypass
Some API gateways validate a chain of required headers and answer each miss with a distinct message
(`Required parameter 'wb-bank-access-token' is not present` → after supplying it,
`Required parameter 'device-id' is not present` → after that, `401` with an empty body). That sequence
tells you exactly which headers the real client sends and which middleware verifies the token, and it
stops there: once the chain is satisfied, the token is actually validated and the response is opaque.
Record the final state ("both present, token invalid, no oracle") — it closes the forge path for good.
Also note the **middleware instance name** in the error (`/internal/auth/verify` vs `/authv3/verify`):
two different verifiers on the same gateway mean two different token types, and the one with fewer
required headers is the one to target with a real credential first.

### L-ALLOWLISTSHAPE — an accepted redirect_uri suffix proves nothing unless it can leave the origin
A login endpoint with a `redirect_uri` parameter may accept `https://host/LOGIN?x=1`,
`https://host/LOGIN%3f@evil`, and `https://host/LOGIN#@evil` while rejecting
`https://host.evil.com/…`, `…@evil`, `\@`, `//host`, uppercase host and `%2f..`. The accepted forms all
keep the suffix inside path/query/fragment, so the eventual redirect stays same-origin — there is no
open redirect. Test the **parsed destination**, not the string: if every accepted value resolves to the
same origin, the allowlist is sound and the finding is 400s, not a bug. Report the rejection matrix as a
negative result; it is exactly what the next session needs.

### L-DOCSWEEP — a 200 on `/swagger.json` is usually an SPA catch-all; match on the document shape
Scanning 598 hosts for `/v3/api-docs`, `/swagger.json`, `/actuator/env` returned a wall of `200`s that
were all SPA shells or a feedback catch-all. A real OpenAPI document contains `"openapi"`/`"swagger"`
**and** `"paths"` **and** `"info"` at the top level; a real actuator env contains `"propertySources"` or
`"activeProfiles"`. Match on those keys, not on the status code, and discard anything starting with
`<!doctype`/`<html`. The same rule applies to `/actuator/env` behind a Next.js app: the app answers 200
with its shell for any path.

## Cross-cutting lessons — 2026-11-16 (perimeter-deny bypass + DEV-surface enumeration)

_First seen on the page idor_ato_hunter._

**L-DENYMAP — map the whole deny rule, then diff blocked-vs-restored to find content-serving paths.**
A perimeter deny list is rarely the list of names you happen to know. On a live Exchange deployment the rule
covered **21 paths across seven virtual directories plus two standalone files** — `/owa/healthcheck.htm` was
blocked while `/owa/exhealth.check`, `/owa/serverinfo.aspx`, `/owa/forms/*` and `/owa/owa2/*` were not. That
asymmetry is the proof: the operator blocked *that file* because it discloses the internal host name. So: (1)
enumerate a broad path set (vdirs, vdir sub-paths, standalone files, favicons, metadata endpoints); (2) measure
plain vs bypass for every one; (3) read the *content* of each restored path, not just its status. A restored
`200` with a body is a finding; a restored `401` is only reachability.

**L-HEALTHLEAK — an operator's deny list is a statement about what is sensitive.** When a perimeter filter
blocks a specific health/metadata endpoint, the operator has already decided that endpoint's output is
sensitive. Restoring it converts a "reachability" observation into a concrete information-disclosure
finding with an identifiable data set. Look for: health checks that print internal host names, Autodiscover
metadata documents that print internal `host:port` endpoints plus the tenant's signing certificate and
`x5t`, and logon pages that embed internal server names.

**L-URI-COLON — a uniform error across all URL shapes proves the opposite of SSRF.** A pre-auth SSRF
code path shows a *target-dependent* error (connection refused vs invalid URI vs unknown host). If every
URL-shaped path returns the **identical** error body, the handler is not fetching: a colon-triggered
`System.Uri` parse failure (`UriKind.Relative`) is the usual explanation. Use the colon as the discriminator
first — `foo.bar` / `127.0.0.1/` (no colon) vs `foo:bar` / `http://x/` (colon) — and only call it SSRF if the
responses differ by target.

**L-ANTIBOT-GATE — an antibot/498 page on HTML does not mean the API is gated.** Several deployments return
an anti-bot challenge document for document requests while the JSON API paths on the same host are served by
the origin. Probe API paths with `Accept: application/json` before writing an antibot host off as
unreachable.

**L-DEVBANNER — a build banner is a map of what to enumerate.** Banners like `bert-api DEV`,
`boxes-api DEV`, `pickpoint DEV`, `feature-<branch>-<hash>` identify non-production builds reachable from
production. They are the best candidates for loose auth, leftover debug routes and un-updated route tables.
Enumerate them with a route oracle (404 = absent, 401 = present but gated, 200/405 = present).

**L-ROUTEORACLE — classify every response as absent / gated / present.** For an API sweep, a three-way
classification (404 absent, 401 present-and-gated, 200 data) turns a path list into a map of the real attack
surface. A blanket 405 for every path and every method is a *sink*, not an oracle — it tells you nothing and
must not be read as "the endpoint exists".

**L-SOURCEDELTA — mine the recovered sources for hosts, not just routes.** Extracting every in-scope host from
every source map / extracted source file and diffing it against the live inventory is cheap and repeatedly
surfaces hosts nobody has ever probed (157 new hosts in one pass here). Re-run it after every new bundle
harvest; the delta is the work list.

**L-IDENTITY-FIELD — a client-supplied identifier in a token URL is not an identity.** Token-mint endpoints
that take a client-chosen `device_id` look like an auth bypass until you test them: they are still
authenticated (`401`). Read the minting function in the bundle before assuming.

**L-PATHLITERAL — no path-controlled SSRF when the path segment is a code literal.** A proxy-adapter service
that builds `` `${base}/${t}` `` where `t` comes from a literal in the source cannot be steered into SSRF by
the caller. Read the call site before testing the parameter.

## General lessons (2026-11-28, CIAM account-service session)

_First seen on the page idor_ato_hunter._

### L-OTP-DEST — when a reset/OTP endpoint takes a client-supplied destination, the whole chain is pre-auth
A "forgot password" endpoint that accepts `{email, backup_email}` or `{username, destination}`
sends the one-time code **to the client-supplied address** instead of (or in addition to) the
address on file. That single field turns a normal reset flow into a **pre-auth account takeover**:
enter the victim's identifier, put your own mailbox in the destination field, read the code, POST
the reset. Check it on every identity service you meet — `send_otp`, `password/reset/send`,
`email/send`, `sms/send`.

**How to prove it without a mailbox of your own:** the endpoint's own response is the first
half of the proof. An unconditional `200 {"success":true}` for a **non-existent** username, with
**no rate limit**, proves the destination is a real server-side input that is not validated
against the account. Say plainly that mail delivery is the outstanding step and name what it
needs (a mailbox you can read at a domain the target does not block).

### L-BLOCKED — a domain blocklist at signup changes the whole plan
Before automating a signup, **map the accepted email domains**: send the real registration
request once per candidate domain and record the verdict. Many services reject disposable-mail
domains with a misleading "must be a valid email address" error. `euploading.com`,
`guerrillamail*`, `sharklasers.com`, `spam4.me`, `maildrop.cc`, `meltcoo.com`, `data.email`,
`mats.edu.pl`, `inboxes.com`, `namefake.com` were all rejected; `thisismymail.xyz`,
`heluna.com`, `com.smail.pro`, `example.com`, `zohomail.com`, `fastmail.com` were accepted.
Note the accepted ones are rarely usable: they are often behind an image-grid CAPTCHA, while the
no-CAPTCHA providers are usually the blocked ones. **If the CAPTCHA cannot be beaten, ask the
researcher for an account — do not burn the session on it.**

### L-RLSCOPE — "is there a rate limit?" must be answered per-scope
"3 requests then 429" is not the end of the question. Determine whether the limit is **per-IP,
per-account, or per-endpoint**: interleave requests for *different* targets. In this session
`GET /login/api/v1/methods?email=` was limited to **3 per 60 s per source IP** (`Retry-After: 60`)
— the limit applied across *different* emails, so account enumeration stays inside the excluded
class, and the finding was dropped instead of filed. Capture the `Retry-After` header in the
evidence.

### L-FIELDKEY — a tenant/namespace lookup can leak configuration without leaking content
Some identity services expose `GET /tenant/regions?tenant=<name>` (or equivalent) with **no auth
and no rate limit**, returning `region`, `custom_domains`, a rotating `tenant_state` and a stable
`owner_hashed_email`. The existence oracle is exact-name (a random name returns empty strings), so
the tenant namespace can be swept. **But** the disclosed hash may be an HMAC, not `sha256(email)` —
try a dictionary of plausible emails before claiming it confirms "does this person own a tenant".
If no candidate matches, the value is a stable pseudonymous identifier and the claim must stop at
"tenant existence + configuration disclosure".

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page idor_claude._

**For this skill specifically:** test the subject id in every carrier before concluding a BOLA endpoint is
closed; a header-only reading of the id is easy to miss.

## L5 - Validate the authorization ORDER, not just the status code

_First seen on the page idor_claude._

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page johnwick._

**For this skill specifically:** persist the carrier matrix and the jar-state table in the target's notes file so the
next session starts from the proven shape instead of rediscovering it.

## L4 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

_First seen on the page johnwick._

### L5 - Session tokens expire mid-session - re-login with stored credentials, never re-register

JWTs issued at the start of a session expire during it. When every authenticated call starts
returning 403, the usual first reaction is to register a new account, which burns a mailbox,
a verification code and time, and litters the target with extra rows.

Instead: **decode the `exp` claim** and compare it with the current epoch. If it has passed,
re-authenticate with the credentials you already stored:
```
POST <login-path>  {"email":..., "password":..., "rememberMe": false}
-> { "token": "..." }
```
Keep the credential file, never only the token, and refresh the token in place. The response
is usually `201` with a fresh token; a `403` on this path means the *password* is wrong, not
the token.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page js_recon_agent._

**For this skill specifically:** recovered request shapes are the client's transport, not proof of the server's;
record them as hypotheses and re-test each carrier.

## L15 - A path segment is not LFI by default - prove the segment is resolved to a filesystem path first

_First seen on the page js_recon_agent._

Before trying traversal payloads, establish whether the segment can reach the filesystem at all.
A locale code, a message-bundle key, an enum name, an opaque uuid and a database key do not
become file inclusion just because they sit in a URL path.

If it plausibly can (a locale/bundle/template/attachment/download segment), run a **payload
matrix** of at least 16 families in one pass and read the outcomes:
`../`, `%2e%2e%2f`, `..%2f`, `..;/`, `..%3b/`, double-encoding (`%252e%252e%252f`), `....//`,
backslash chains, `%c0%af` / `%c0%ae`, overlong UTF-8 slash, full-width dot, unicode slash,
null byte, absolute path (`/etc/passwd`), and a sibling framework file (`WEB-INF/web.xml`,
`application.properties`).

Interpret by layer: an edge/WAF **403 HTML** body means the request never reached the app
(lead closed for now); a **400** with a framework error page means it reached the app and the
parser rejected it (also closed, but note the app-level response); a **200/500 with file-like
content** is the finding. A `400` whitelabel page is *not* a stack-trace disclosure unless the
body actually contains one - check, do not assume.

### L16 - Check CORS on every unauthenticated endpoint before you call it a browser attack

## 2026-11 lessons v2 — env maps in bundles · uniform 406 sinks · Keycloak exposure · MFE federation (target-agnostic)

_First seen on the page js_recon_agent._

### L-JSHOSTDIFF — diff every hostname in the JS against your subdomain inventory; the delta is the real frontier
Extract `https?://<label>\.(<every in-scope apex>)` from **all** bundles (not just the ones for that app), lowercase,
sort -u, then `comm -23 js_hosts.txt inventory_lc.txt`. **Normalise the inventory first** — `tr -d '\r'` — or a CRLF
list reports every host as new. Yield on one program: 166 hostnames, 87 absent from subfinder, 5 live and never probed
(a DEV boxes API, a furniture backoffice, a crowd API, a log service, an XC gateway). Rerun the diff after each new
bundle harvest; this is the cheapest way to find hosts that never appear in passive DNS because they have no
public certificate history.

### L-PAYLOADCMS — disposition a Payload CMS in six requests
Payload ships a REST collection per config. Read `GET /api/pages` and `/api/media` (usually public, published-only);
then the six that decide it: `GET /api/users`, `/api/forms`, `/api/form-submissions`, `/api/<coll>/versions`,
`POST /api/users/login`, `POST /api/users/first-register`. If users/forms/submissions/versions are **403** and both
login and first-register are **403**, the admin surface is closed at the edge — stop. Then test for draft leakage with
`?draft=true` and `?where[_status][equals]=draft`; if the count does not move, drafts are not exposed. Custom routes
mounted beside Payload (e.g. `POST /api/tickets` with `disableToken:!0`) are write-only forms — confirm with `GET` on
the collection (405) and `GET /api/<coll>/1` (`Route not found`) **before** submitting anything, because posting real
content is spam-class and off-limits.

### L-PREFIXSINK2 — three more shapes of "uniform response hides routing"
Beyond the blanket-401 prefix: (1) **uniform 403 with a JSON body** (`{"error":"wrong credentials"}` for every param
set on `pvz-tickets …/attachment`) — the guard runs before the router, so no parameter combination is an oracle;
(2) **uniform 400 on GET** (`/api/lk/cameras/*` → `Invalid JSON payload`) — the handler decodes a body regardless of
method, so *every* word under the prefix looks like a hit; the real routes are only findable by POST-with-`{}` and by
reading the client bundle's literal call sites; (3) **uniform 401 with zero bytes** (`pvz-logs`) — size, not body, is
the only signal. In all three, stop enumerating the prefix and mine the bundle instead.

### L-AUTHORDER-DEV — validation-before-auth yields the schema; auth-before-write protects the data
A DEV/go service often validates the request body **before** the token check, so `POST {}` returns a field list
(`shard_id, url, capacity, status, pickpoint_groups`) while the complete payload returns 401. That ordering is
reportable only as schema disclosure (low). The decisive second test is the **complete valid payload** — if that also
401s, and a junk token gives 403 `Неверный токен` (token *validated*, not merely required), the write path is closed
and nothing was created. Always run the full-payload request and state its result; a schema leak alone is not a finding.

### L-429BACKOFF — a 429 is the gateway, not a control; back off, never rotate
When sequential requests tip into `429 Too Many Requests` on an operator API, wait ≥60 s and continue sequentially.
Record it as a reproduction caveat, not as a security control, and never describe a later 403 as "the header is
required" — the gateway limiter answers `403 Access Denied` on its own.

### L-ACCEPTGATE — a 406 "Not allowed Content-Type" usually means *missing Accept*, not the wrong Content-Type
A Go gateway that validates both headers answers `406 Not allowed Content-Type` (25 B, plain text) whenever
`Content-Type` is present but `Accept` is absent — even when `Content-Type` is exactly `application/json`.
Adding **`Accept: application/json`** (or the axios default `application/json, text/plain, */*`) routes the request
and the real status appears (401/400/200). Test `Accept` before you conclude a 406 is a dead service, and before
you fuzz its Content-Type variants — a 406 with no `Accept` hides the entire router behind it.

### L-SHARDMOUNT — the `/s<N>` path prefix is a real, separately-routed mount
Operator/client bundles often build URLs as `${BASE}/s${shard}${path}` (shard number read from localStorage,
e.g. `SHARD_URL`, or from a `/api/v1/get-shard?country=` call). The edge does **not** always proxy both shapes:
`/acceptance/api/...` → nginx 404 while `/acceptance/s1/api/...` reaches the Go app. Always probe the shard form;
it can expose an app banner (`acceptance release-v2-9-9-c3ed338f`), `/ping`, `/health`, `/api/v2/version`, and a
full route oracle that the non-prefixed path never reveals. Enumerate `s1..s50` (and `s0`/`s99` as controls):
`200 + banner` = mounted, nginx 404 = not forwarded. Per-service auth then usually reports the shard it resolved
in an error envelope (`context_data[shard]`), which tells you whether your prefix was parsed at all.

### L-CHATTOKEN — an AI support chat is a 3-hop chain; map every hop before testing
Assistant MFEs ship a chat platform: (a) `POST /api/v1/hash/use {token}` / `POST /auth-api/v3/hash/use {key}`
(36-char uuid selects v3, anything else v1) → access token; (b) `POST /api/v1/refresh` → `{access:{token},
refresh:{token}}`; (c) `GET /api/v1/wb_chat/token?device_id=` → `X-Chat-Access-Token`; (d) the chat API itself
(`/bert-api/api/v1/category_<x>/{message,file,download,client/rate/chat,client/messages}`). Identity is often
carried in **client-supplied headers** (`User-ID`, `Ext-pp-id`) read from localStorage — record that as a post-auth
IDOR lead, not a finding, unless you can mint a token without the product's own credential. Map the route table with
a method matrix (GET 405 + POST 401 = route exists), and note `PUT …/download {file_id}` and multipart upload as the
two places cross-tenant access would live.

### L-VITEMAP — Vite `__vite__mapDeps` is the whole app; download all 546 chunks, then read the route literals
A prod Vite bundle inlines its service catalogue (`VITE_*_URL` constants, sometimes 45 microservices) and
`__vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["chunks/index-XXXX.js",...])))` lists **every lazy chunk**
with hashes. Pull the array out of the 1 MB entry file, download every `chunks/*.js` at ≤8 workers, then extract
route templates with `\.(GET|POST|PUT|PATCH|DELETE)\(\s*[`"']([^`"']+)` across all files — that produces the
authoritative API surface (174 templates on one bank SPA) that no crawler will ever trigger, because those chunks
only load after login. The entry file alone showed 13 routes; the 546 chunks showed 174.
**Do this before any endpoint fuzzing on a SPA** — the answer is already in the bundle.

### L-BANKGATE — RFC-7807 401 with `instance:/internal/auth/verify` = perimeter auth proxy, then a header-gate oracle
A banking API fronted by an nginx `auth_request` answers every service root with
`{"type":"about:blank","title":"UNAUTHORIZED","status":401,"detail":"Required parameter '<header>' is not present.",
"instance":"/internal/auth/verify"}`. Three things to do:
1. **Map the allow-list by differential**: services that answer with the *app's own* framework error (Spring
   `No static resource`, Go 404, an app-level JSON `{"family":"CLIENT_ERROR"}`) are **not** behind the gate; services
   that 401 are. The allow-list is where the bugs are (public proxies, callbacks, OAuth endpoints).
2. **Walk the multi-header gate as an oracle**: add the named header → the detail names the *next* required
   parameter (`device-id`). Two or three rounds and the full required header set is known. Verification only starts
   when all are present; before that the token value is never examined, so a forged JWT proves nothing.
3. **Then test forgeries once**, at the final gate: `alg:none`, HS256 `secret`/company-name, junk — if all give an
   empty 401 while a valid-shaped header gives the same, the verifier is real.
Bypasses worth 10 requests: direct `/internal/auth/verify`, `X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-Uri`,
`//path`, `/allowlisted/../target`, `%2e%2e`, `..;/`, token-as-query. nginx normalises before matching the
allow-list prefix, so `/dadata/../product/...` 401s — don't spend more time there once one shape normalises.

### L-PROXYQUOTA — an unauth proxy to a paid third-party API is Low, not P1; measure what it actually returns
`POST /<prefix>/suggestions/api/4_1/rs/suggest/address|party|email|bank` returning the vendor's raw payload with
no auth means the app's paid API key is being spent on anyone's requests. It is **not** a P1 unless the proxy
(a) reflects key material, (b) accepts a URL/host parameter (SSRF), or (c) returns confidential data. Confirm the
negative controls explicitly — path traversal out of the vendor namespace (`/clean/...` → app 404), `?url=`
ignored, no `X-<Vendor>-*` response headers — then record it as a Low candidate and move on. "Free use of a paid
quota" has no attacker financial gain and no affected user (rule: keys/tokens need practical impact).

### L-TIGHTLIMIT — per-host limiter strictness varies by two orders of magnitude; a 429 is never an auth result
On one bank host an nginx limiter trips after **two** back-to-back requests (429, empty nginx body), while the
partner APIs tolerate 10 rps. When you see a 429: stop, space requests ≥2 s, and re-run the same request once.
Never record 429/403-gateway as "the endpoint is protected" — it is a rate-limit artefact, and a report built on
it gets closed (see report-writer lesson 9).

## Lessons — 2026-11-13s (Flutter web APIs, unauth write vs read split, DTO error oracle)

_First seen on the page js_recon_agent._

### L-FLUTTERAPI — recover a Flutter-web API from `main.dart.js` by reading call sites
Dart compiles every HTTP call into a small async method whose route literal survives as a string
argument to the generated client. Search the bundle for `.vT(` (POST), `.wm(0,` (GET) and
`.b4H("PUT"/"DELETE")`; each hit is one endpoint. Read ±600 chars around each hit — the surrounding
`A.al(["field",…])` maps are the exact request body, and the `J.aY(json,"field")` reads are the
response schema. Route strings built by concatenation (`"task/"+a+"/files"`) mean grep for fragments,
never full paths. Then find the entry point: `A.Dt()` is `Uri.base`, `.ga96().i(0,"id")` is
`queryParameters["id"]`, and a `B.c.b6(path,3)`/`startsWith("id/")` pair reveals the `?id=`/`/id/<id>`
link shape the front-end expects. The API base is usually relative (`/api/`), so the backend is
same-origin — test it directly.

### L-NOAUTHWRITE — a 200-on-write / 500-on-read split on every id is "unchecked handlers", not a bug
When every id — including ones you just created — gets **200 on POST/PUT** and **500 on GET**, the
write handlers never check that the parent object exists and the read handlers dereference a missing
row (Go's default 25-byte `Internal Server Error`). That is a real defect but **not reportable**: the
write goes nowhere observable and the read returns nothing. The decisive test is persistence — upload/
create, then read the collection back and by the returned id. Empty list + 500 on the child id =
nothing was stored. Report only when you can name the id source the app ships to a real user (a link
token, a `urlid`), because then the same handler reads their record with no credential.

### L-DTOORACLE — let the decoder tell you the schema
Go `encoding/json` errors name the struct and the field: `error parsing body: dto.AddRequest.City:
readUint64: unexpected character` tells you (a) the package.DTO name, (b) the exact JSON key, (c) its
type. Send a minimal body and read `"<field> is empty"` to discover required fields one per request.
Two requests give a full schema with no guessing and no fuzzing. The same error often echoes the raw
body back, which is worth noting as a reflection but is not a finding on its own.

## General lessons (2026-11-13t — gateway-gate / auth-layering session)

_First seen on the page js_recon_agent._

Target-agnostic. Distilled from a sweep of ~120 hosts where every result was a negative; the lessons are
about **how to close a surface cheaply and correctly**, which is what keeps the P1 hunt from stalling.

### L-EXACTMATCH — read the allowlist's shape from one extra request
A gateway that answers `/ping` with 200 and **`/ping?x=1` with 401** is matching the **exact URI
including the query string**. That single differential tells you normalisation tricks are futile —
record it and stop. If `/ping?x=1` *also* returns 200, the rule is prefix/segment-based and the
`//`, `..;/`, `%2e`, `X-Original-URL` family becomes worth 20 minutes. **The query-string differential
is the cheapest way to distinguish the two.** Don't run 25 bypass variants before you know which kind
of rule you are up against.

### L-AUTHBEFOREROUTING — a uniform 401 is not a route oracle
When **every** path under a prefix — including ones that cannot exist — returns the identical
`401`, the auth middleware runs **before** the router. Consequences: (a) a 401 tells you nothing
about whether the route exists; (b) path fuzzing that prefix is wasted effort; (c) every route you
found in the JS bundle behind that prefix is equally unknown — build the post-auth test list from the
bundle, not from status codes.

### L-PARENT404 — a framework error that appears *outside* the auth gate is not a bypass
A nested Express app answering `{"message":"Cannot GET /"}` at its root while every real route under
it returns 401 means the router runs *before* the auth middleware **for that one path only**.
It is a routing artefact, not an auth bypass. The auth enforcement is still on every data route.

### L-TWOMIDDLEWARES — different failure bodies = different identity resolution
Two distinct auth failure shapes on one host (`401 Unauthorized` on most routes, `403 no user` on two
"debug" routes) mean two different handlers. The **generic** one is a shared prefix gate — header fuzzing
there is low value. The **specific** one resolves the caller per request from a session/header, so that
is where a carrier matrix belongs. (`403 no user` was the only route with a hand-written user lookup;
15 carriers were still negative, but that is the one worth testing.)

### L-DNSFIRST — resolve before you conclude "dead"
`socket.gethostbyname()` + `nslookup` distinguish **NXDOMAIN** (host does not exist publicly) from
**connection refused / TLS error / 5xx** (host exists, path blocked). An entire dead scope family
should be proven NXDOMAIN once, written into the notes, and never probed again. Conversely, an endpoint
map harvested from a bundle is a *candidate* list: 45 stage/internal hosts resolved NXDOMAIN while only
17 production twins were live — resolve all of them in one pass before spending requests.

### L-ENDPOINTMAP — the auth-SPA bundle is a host inventory, not a reachability claim
A login/portal bundle that maps `public-host → internal-host, stage-host` is the highest-value artefact
in that app: it names every internal service. But **internal hostnames are usually internal-DNS only**.
Treat the map as the candidate set for a bulk resolve, and treat the surviving prod twins as the real
surface. The map also fingerprints the vendor's naming convention (`<svc>.portal-<region>-<env>.<apex>`),
which is worth one guess per service name you later find elsewhere.

### L-WILDCARDROUTE — an identical error envelope on every subpath = no path oracle
`/api/v1/<anything>` returning the same JSON error (e.g. `{"error":true,"errorText":"…authError"}`) for
every value, valid or not, means the auth check runs before routing. Stop enumerating that prefix.

### L-SPRINGSTATIC — read Spring's "No static resource" message as a path-join oracle
`{"message":"No static resource <X>."}` says the request reached the static-resource handler and was
**not** handled by a controller. The `<X>` in the message is the server's own post-rewrite path, so it
tells you exactly how a proxy prefixes/strips the prefix (here: `/api/suggestions.dadata/v1/suggest`
became `api/4_1/rs/suggest/addressv1/suggest`). Use it to understand the proxy; do not treat it as
traversal — Spring normalises `..` before that handler.

### L-IDENTITYHEADERS — an IdP's CORS allow-list is a header-name dictionary
When an identity server's CORS config lists custom headers (`X-Is-Admin`, `X-Role`, `X-Employee-Id`,
`X-User-Id`), those are the headers its *own* clients send — and therefore the headers sibling services
might trust. Test them as a matrix (`X-Is-Admin: true` + `X-Role: admin` + `X-Employee-Id: 1` +
`X-User-Id: 1`) on every gated API you map. This pass was negative on all four services, but it is a
five-request test and it is the fastest way to catch a service that *does* trust them.

### L-DATADADAPROXY — third-party data proxies are a recurring Low, not a finding
Front-end apps repeatedly ship an unauth proxy to a paid third-party API (address suggestions are the
classic). If the upstream data is public (addresses, city lists, dictionaries), the program's
"publicly accessible data" exclusion applies. Record it, check the suffix handling for path control /
SSRF once, and move on — do not submit. Three instances found across this programme so far.

### L-CORSSTARCREDS — `ACAO: *` + `ACAC: true` is browser-inert
Browsers refuse the wildcard when credentials are requested, so a server sending both headers creates
no cross-origin read primitive. Only report CORS when a **specific origin reflection** plus credentials
exists, or when the endpoint is otherwise auth-gated and returns sensitive data to an arbitrary origin.

### L-CLOSEDISATESTPLAN — "closed unauth" means "here is the post-auth list"
Every route map you extract from JS while proving an endpoint is unauth is the exact test plan for the
authenticated phase and for the bypass pass. Write it down as routes + params + response fields, not as
"closed". Example carried forward from this session: a parcel-tracking app's
`/api/v3/parcel/{id}`, transferbox and payment routes are enumerated and become the cross-tenant IDOR
test list the moment an account exists.

## Cross-cutting lessons — 2026-11-13u (CDN inventory + JWT error oracles)

_First seen on the page js_recon_agent._

### L-SHARDMAP — a CDN hostname often publishes its own shard inventory
`GET https://cdn.<domain>/api/v3/upstreams` returned a 19 KB JSON map of every storage shard, with
volume ranges and uuid-shard names (`basket-01..65`, `feedback-01..06`, `wibes-01..08`, `static-basket-*`,
`videonme-*`). Check `/api/v3/upstreams`, `/api/v1/upstreams`, `/api/upstreams`, `/upstreams` on every CDN
edge before concluding "only static baskets". **Then filter by the programme's scope list** — the same map
listed 100+ `*.wbcontent.net` hosts that are *not* in scope, and reporting on them wastes the submission.
New shard hosts are almost always static (nginx 404 / uniform 403); record them and move on.

### L-DEFAULTSERVER — "Welcome to nginx/OpenResty" means *look at the IP, not the host*
A default page is a `default_server` catch-all, not an empty service. Resolve the host, list every other
host on the same IP (`grep <ip> resolved.tsv`), and probe those sibling paths instead — the real app is
usually one vhost over (recommendation fleet, search fleet, etc.). Conversely, a host whose *only* valid
path is one you fuzzed out of an "invalid path" router is a route-map win even when the answer is static.

### L-JWTORACLE — five distinct token errors are a free map of the verifier
A service that answers with different strings for each stage is telling you its whole auth pipeline:

```
(no header)              -> "empty Authorization header"        # header presence
Basic <b64>              -> "no bearer in Authorization header" # scheme check
x / aaa.bbb.ccc          -> "invalid bearer token" / "Not enough segments"  # parse
alg:none, alg:HS512      -> "The specified alg value is not allowed"        # valid-methods list
HS256 + guessed secret   -> "Signature verification failed"                 # signature
parseable claims         -> "access denied for this client id"              # CLAIM allow-list
```

Run this matrix on any 401 with a descriptive body **before** any payload work: it tells you which
algorithms are accepted (HS256 allowed ⇒ a weak HMAC key would be a full forge), whether a JWKS exists,
and whether the verifier reads claims before signature check. Try 10–15 app-specific secrets, never a
dictionary brute force (that is a forbidden brute-force pattern and noisy).

### L-PRECLAIM — a claim check before signature verification is an allow-list oracle, not a bypass
Tokens whose payload carried `client_id:"wb"` were the **only** ones that advanced past
`access denied for this client id` to `invalid token`; `aud:"wb"` alone did not. So the gate parses the
**unverified** payload, compares one claim to an allow-list, and only then verifies. Useful outcomes:
(a) you learn the exact client id the service trusts (gold for the authenticated phase), (b) you learn the
check is pre-signature. It is **not** a bypass on its own — the signature still fails — so do not report it;
carry it as an auth-phase key.

### L-CASEVARIANT — an upper-case path prefix can be a *different upstream*, not a bypass
`/api/admin/users` and `/API/admin/users` on the same vhost were served by two different middleware stacks
(app 401 `Unauthorized` vs a jwt-go 401 `Missing authorization token`), and `/api/ADMIN/users` 404'd while
`/API/admin/users` 401'd. Always send the upper-case/title-case variant of a gated prefix: a different
error body proves a second code path exists. Every variant still denied here — record the two stacks rather
than claiming bypass.

### L-STUBDATA — run the no-identity control before writing "IDOR"
`/api/v1/clusters` returned `{"uclusters":[0]}` for *every* `UserID` value, for garbage, and for **no
header at all**. Identical output with the identity removed means the endpoint answers an anonymous/default
record — there is no object reference to enumerate. **The no-header control costs one request and kills a
false P1**; run it on every "the header selects the object" candidate. Also try a value that cannot exist
(negative, 21-digit, non-numeric): all-200 with identical bodies = static.

### L-FULLRESWEEP — re-resolve the whole inventory before hunting new classes
A 3031-line host file resolved to 1004 live and 598 unique hostnames after dedupe; a single root sweep of
those 598 (`tools/root_sweep.py`) re-established the entire live surface in ~2 minutes and found the one
host (`rec-filters`) and the one service (`personal-clusters`) that the older notes had missed. Do this
before assuming "everything is closed": stale NXDOMAIN entries and newly-live hosts both hide here, and
the cost is DNS + one GET per host.

## Cross-cutting lessons — 2026-11-13v (`Accept` gate · bundle host-delta · MFE env catalogue)

_First seen on the page js_recon_agent._

### L-ACCEPTGATE — a `406 Not allowed Content-Type` may be an `Accept` failure, not a body-type failure
Internal Go/gRPC-gateway services in front of a proto API can reject requests with
`406 Not allowed Content-Type` **before** any auth or routing, purely because the request lacks
`Accept: application/json`. The error text is misleading and sends you down a Content-Type rabbit
hole (`application/json`, `text/plain`, `application/octet-stream`, `application/x-protobuf`,
`application/grpc*`, multipart — all still 406). **Bisect header-by-header**: `Content-Type` alone
unchanged ⇒ 406; `Accept: application/json` alone ⇒ the request reaches the router.

Once the `Accept` header is fixed, the same service becomes a **route oracle**:
present route → `401` with its own auth message; absent route → `404 page not found`;
wrong method → `405` with 0 bytes; malformed `Accept` → gateway `404`. That converts a "closed"
host into a full endpoint inventory for one header.

A `400 Invalid JSON payload` to a **GET** on a POST-only route is a decode-before-auth artefact,
not an unauthenticated handler — always re-test with the real method and a valid `{}` body before
claiming auth is missing.

### L-JSHOSTDELTA — re-run host extraction after every bundle harvest, and strip CR
Bundles inline absolute URLs to sibling services; the easiest new-host discovery is
`grep -ohE 'https?://[a-z0-9.-]+\.<in-scope-suffix>'` over the whole corpus, lower-case, dedupe,
`comm` against the known inventory, resolve the delta, then root-sweep it. On Windows-produced lists
this silently fails: **CRLF turns every hostname into `host\r`, which resolves as NXDOMAIN.**
Always `tr -d '\r'` before DNS. This is how `pvz-map-backend.wildberries.ru` was found after the
inventory had been declared complete.

### L-MFENVCATALOG — module-federation bundles ship the complete per-environment URL catalogue
A single MFE bootstrap (`pfcop_main.js`-style) inlines the environment map — production, stage and
sibling-domain objects each holding `API_URL`, `API_SHARD_URL`, `DISCOVERY_URL`, `GEOCODER`,
`PWH_URL`, plus raw k8s ingress hostnames (`*.k8s.<namespace>`). That is the entire service topology
for free, including names that never appear in DNS/certificate transparency. Harvest it first, then
diff against the resolved inventory: the k8s names are not resolvable and are not in scope, but the
in-scope siblings they map to are.

### L-ERRCONTEXT — a structured error body is a free request-context channel
`{"error":{"code":…,"message":…,"context_data":[{"key":"shard","value":"<nil>"},{"key":"request_id",…},{"key":"time",…}]}}`
tells you (a) the service name, (b) that a shard is resolved per request, (c) MSK time and a request
id you can correlate across services. None of the fields was settable by any guessed header or
`/s{N}/` path prefix, so it was an observability leak, not a routing control — worth recording,
not worth reporting.

## Cross-cutting lessons — 2026-11-14a (UA gate · per-host token bucket · WB ID token gates · hash→token SSO)

_First seen on the page js_recon_agent._

### L-UAGATE — a silent timeout can be an anti-tool header gate
An edge that serves a full browser header set in 1–2 s can return **no HTTP response at all**
(curl 28 / connection timeout) for the *same* URL when the client sends a tool `User-Agent` with
`Accept: application/json`. There is no error body, no 403, no reset — it is indistinguishable from
NXDOMAIN or a dead host, so fast fuzzers record "zero results" and the surface looks clean.
Before declaring a path dead: retry **once** with `User-Agent: Mozilla/5.0 … Chrome/131`,
`Accept: application/json, text/plain, */*`, `Accept-Language: ru-RU,ru;q=0.9,en;q=0.8`.
Also observed: a foreign `Origin` header alone can trigger the drop while a benign origin is served.

### L-TOKENBUCKET — per-host request budgets expire the client, not the route
Some hosts serve ~1–5 requests and then blackhole the client IP for tens of seconds to minutes while
other hosts on the same programme keep answering normally. A timeout therefore says nothing about
the path — it says the bucket is empty. Practical rules: one request per host per window; re-run the
identical request after cooldown before believing a negative; never parallelise a host you have not
yet measured; and log `time_total` so a bucket-empty timeout is visible next to a real 404.

### L-WBID-TOKENGATE — `client_id: "wb"` is the programme-wide allow-list value
Two independent Go services (`user-grade.wildberries.ru`, `r-point.wb.ru/auth-api`) parse the
**unverified** JWT payload, compare `client_id` against an allow-list, and only then run the keyfunc.
`client_id:"wb"` is the value that passes; every other value returns `access denied for this client
id`. The keyfunc returns an **asymmetric** key, so the HS256-with-public-key confusion is refused at
the key-type check (`key is of invalid type: HMAC verify expects []byte`) and `kid`/`iss`/`aud` do
not steer key selection. Treat `client_id:"wb"` as the marker of "this endpoint accepts WB ID
customer tokens" — an auth-phase key, not a bypass.

### L-SSO-HASH — an unauthenticated hash→token exchange is a keyhole, not a finding
A pattern worth recognising early: `GET /api/v1/hash/get` (authenticated, returns a short-lived hash
bound to the caller) plus `POST /api/v1/hash/use {"token": hash}` (**unauthenticated**, returns full
access/refresh tokens). The exchange endpoint validates the hash server-side and answers `500
"could not obtain tokens"` for junk, so there is no validity oracle and no guessing primitive —
but any hash leak (referrer, logs, URL previews, support tickets) is an instant account takeover.
Record it as an ATO amplifier and check the first leg for the disclosure paths that leak credentials
in URLs (see the credential-in-URL class).

### L-COOKIEAUTH-BFF — `withCredentials: true` in the bundle means the "authorization header" error is a fallback
A back-office BFF whose 401 says `"An authorization header is required"` may not use headers at all:
if the shipped client calls it with `withCredentials: true`, the real credential is a **session
cookie** set by the SSO host, and the header message is the no-cookie branch. Read the client's
axios options before designing a header-based bypass — and check that host's CORS
(`Origin` reflection + `Access-Control-Allow-Credentials: true`) since cookie auth plus a permissive
CORS policy is the actual attack surface.

## Cross-cutting lessons — 2026-11-14b (source maps first · body-supplied ids · /ns namespaces)

_First seen on the page js_recon_agent._

### L-SOURCEMAP-FIRST — a `.map` with `sourcesContent` is the whole frontend repo; look for it before reading minified code
An 8 MB `*.map` with `sourcesContent` yields the original TypeScript (335 app files here): environment
configs with every service host, API modules with exact request shapes, enums, and business rules.
Check `js/**/*.map` and `bundle.js.map` on every SPA; when present, extract the non-`node_modules`
sources to a directory and read the API modules (`*/api.ts`, `*ApiStore.ts`, `HttpService.ts`) instead
of grepping minified bundles. It also settles questions that minification hides — e.g. whether an id
comes from the body or the session.

### L-BODYAUTHZ — `{id, update_fields[]}` in the request body is the IDOR shape to look for
When the client sends the object id **and** the list of fields to update (`update_fields:
["contact_info"]`), a missing object-level check is a direct write to another principal's record —
phone/email change (account takeover) or passport/requisite overwrite. Pair it with any
read-by-id endpoint in the same module (`/api/v4/owner/{id}/document`) and the same token. Even when
the endpoint is X-Token-gated, record the pair as the highest-priority auth-phase test; the gate says
"needs a token", not "checks ownership".

### L-NSNAMESPACE — `/ns/<service>/<project>/...` is a namespace router; enumerate it from `window.__ENDPOINTS__`
Seller portals front dozens of microservices with `/ns/<service>/<project>/<route>` paths routed by
nginx. The complete map is usually inlined as `window.__ENDPOINTS__` in `index.html` (and the rest in
the bundle). A uniform `401` with an **empty body** across the whole prefix is an `auth_request` gate
in front of everything — you cannot distinguish routes through it, so test the gate itself
(forwarded-IP / original-URL / internal headers) rather than path enumerating. Retest after cooldown:
these hosts blackhole a client before it answers, so a timeout is not a negative.

### L-STALEFILE — clear the output file before every probe
Reading a stale `/tmp/o` after a `curl` timeout repeatedly produced convincing-but-old bodies
("Internal Server Error", JSON from the previous host). Delete the body/header temp files at the start
of each probe, or use `curl -o -` with the status on the same line, so a timeout cannot masquerade as
a response.

## Cross-cutting lessons — 2026-11-14c (browser network stack · public-by-design subset · POST sweep)

_First seen on the page js_recon_agent._

### L-PWFETCH — `ctx.request` from a real browser beats curl on gated edges
When a host blackholes curl and urllib (no response, even with a full Chrome header set), the block is
TLS/fingerprint based, not IP based. Playwright's **`APIRequestContext`**
(`ctx.request.fetch(url, headers=..., fail_on_status_code=False)`) goes through the browser network
stack and is served normally: on one target, curl was intermittent after ~5 requests while
`ctx.request` completed **1 008 sequential requests with zero transport failures**. Use it as the
default HTTP client on such programmes; keep `page.goto` for pages only (it is slow and unreliable on
SPAs). Verify a host really is down with Playwright before recording it dead — several "timeout"
hosts here turned out to be live and fully routable.
A per-IP ban still blocks Playwright; distinguish the two by trying it.

### L-PUBLICSUBSET — a gated API usually has a small, deliberate public subset; find it with a POST sweep
The internal Go/gRPC-gateway API was 401 on every `/api/v2`/`/api/v3` write route, but the "open a
pickup point" calculator endpoints (`POST /api/v4/tariff`, `/api/v4/tariff_2`,
`/api/v4/check/address`, `GET /api/v4/pickpoint/subsidy`) are fully unauthenticated and validate
input with a REQUIRED-field schema. Method matters: a POST-only public route answers `405` to GET.
So: extract every route from the bundles, replay each with the method the client uses, and the `405`
lines are the ones to POST. That is how the ungated subset is enumerated without fuzzing.
Even the public write-shaped endpoints can then be injection-tested (enum/int validators here; SQL
metacharacters in `country_code` produced an identical empty result, no error, no differential).

### L-DEVDIFF — a `DEV` banner service is still an API, and its routes come from the MFE
`recommend-employ-api DEV` / `onsite-revision DEV` / `write-off v1-25-74-0` banners are not dead
pages: each exposes `/api/v1/...` or `/my-pvz/v2/...` routes taken from the corresponding
module-federation bundle, all answering a gate (`x-token header are required`,
`No token provided`, `X-Token headers are required`). Enumerate them, record the gate wording
(each wording identifies a different middleware), and carry them for the authenticated phase.

## Cross-cutting lessons — 2026-11-14d (CT delta noise · generated-API contract oracle · gate families)

_First seen on the page js_recon_agent._

### L-CTDELTA — a certificate-transparency delta is 95 % noise; resolve before you probe
A fresh `subfinder` pass over 13 apexes returned 2 945 names, 851 "new" — and only **24 resolved**.
The rest are CT-only artefacts: permutation-looking labels (`basket-01c`, `blogc`,
`api-service-suppliersk`), numeric shard hosts (`NN.paywb.com`), and wildcard-cert names. Resolve the
delta with a threaded `gethostbyname` pass first; it takes seconds and prevents days of probing dead
names. The useful signal in the residue is service-named hosts (`global-auth`, `oauth`, `keycloak`,
`manager-hiring-api`, `npos-api`, `card-holder`, `elastic-*`) — probe those, not the permutations.

### L-VALIDATE-FIRST — a 400 asking for a parameter is a contract oracle, not a bypass
Generated servers (go-swagger/ogen) validate parameters and required headers **before** the auth
middleware. Seeing `400 Invalid format for parameter finance_filter: query parameter required`, or
`400 Header parameter AppType is required`, tells you: the route exists, the handler was reached, the
exact parameter names and types, and that auth is next. Supplying the parameter moves to
`401 {"error":"отсутствует токен авторизации"}` — so it is **not** an auth bypass, but it hands you the
full API contract (here: employee balance `finance_filter`, certificate `doc_type_id`, required
`AppType` header) for the authenticated phase. Always complete the 400 and re-test; also try the
documented values of the required header (`AppType: web|wbjob`) in case the server branches on it.

### L-GATEFAMILIES — each gate wording identifies a separate middleware; record it
One programme produced at least six distinct unauth gates in a day: `X-Token headers are required[ 2]`
(Go PVZ core), `missing "x-token" header` / `Отсутствует токен авторизации: пустой заголовок "x-token"`
(pfc-balance), `{"error":"отсутствует токен авторизации"}` vs `{"error":"неверный токен или ключ
авторизации"}` (job.wb.ru Bearer), `403 {"error":"wrong credentials"}` (tickets/attachment),
`401 An authorization header is required` (cookie-auth BFF), `404` with 0 bytes (auth-before-routing).
The wording tells you which token type the service trusts and therefore which auth-phase account/key
unlocks it; it is worth cataloguing per host.

## General lessons — 2026-11-24 (the two-bundle session)

_First seen on the page js_recon_agent._

### L-READ-THE-WHOLE-BUNDLE — a truncated bundle hides the finding and fakes the negatives

The customer bundle of one platform was **5,511,761 bytes**. It was first saved with a
400 kB cap, and the credential at offset ~5.4 MB was simply **not there**. Every downstream
check then "failed" in a way that looked like a negative result — the most expensive kind of
false negative, because it is self-consistent.

Rules:

* **download the whole file** (and if the server sends `Content-Length`, compare it with
  what you saved);
* **print the byte count** in every script that reads a bundle, so a short fetch is visible
  on the transcript;
* a **regex miss is not a negative** until the length is accounted for. This is the JS-recon
  form of `L-A-200-IS-NOT-A-DISCOVERY-DOCUMENT`;
* the *sibling* bundle matters as much: one platform's two apps were **different sizes by
  12×** (440 kB admin vs 5.5 MB customer) and carried **different credentials**. Never
  assume the second app repeats the first.

### L-LIBDEFAULTS-ARE-THE-CREDENTIAL — read the accessor, not the literal

A credential literal in a bundle is a finding only once you know **where it comes from** and
**whether the app overrides it**:

```js
const c2="https://…/telemetry", f2="pk_2fa5bb98…";
function m2(){return globalThis?.__ODS_TELEMETRY_ENDPOINT__||c2}
function g2(){return globalThis?.__ODS_TELEMETRY_API_KEY__||f2}
```

* the literal is the **default of a published library** (`@telekom-ods/react-ui-kit`), not
  the app's own configuration;
* the override (`window.__ODS_TELEMETRY_API_KEY__`) is **never set** — checked in the HTML
  shell (no inline script) and in the bundle (no assignment). So the default **is** the
  configuration;
* the default's endpoint is a **dev** host, so the production app is wired to a non-production
  service.

When you find a secret-shaped literal, **read the accessor and the override variable**, and
then grep the *whole* app (shell + chunks + inline scripts) for the override being set.

### L-SIBLING-APPS-DIFFERENT-CREDENTIALS — diff the bundles of the same platform

Two apps of one platform, one Firebase project, **two different credentials** in two
different bundles. The cheapest check in the whole session: download both bundles and diff
the credential-shaped literals. Each app's credential is then a *separate* finding with its
own scope, and each app's absence of the other's credential is the **control** that proves
the exposure is app-specific rather than platform-wide.

### L-ROUTES-ARE-NOT-AUTH — a client-side route is not a privileged surface

A customer-facing SPA carried the routes `/admin-studio` and `/admin-studio/:pageId` — an
admin section inside the customer app. Before calling it a finding, find **where its data
comes from**: the route was implemented by a third-party studio SDK whose data source is a
**vendor API on another domain**, gated by its own credential. The privilege was in the
*API credential*, not in the route. Read the route's implementation (in the lazy chunk) and
follow the data source before scoring.

### L-ENVIRONMENT-TABLE — an SDK that ships its own environment table tells you the whole
story

```js
J7 = kt("production"),
m6e = { local:     "http://localhost:8200/api/v1/admin",
        stage:     "https://admin-api-stage.wavecxm.com/api/v1/admin",
        production:"https://admin-api.wavecxm.com/api/v1/admin" }
```

One object states the local, stage and production endpoints **and** which one the build
selected. When you find such a table, you have the platform's environment topology for free
— and you know which endpoint to measure the credential against.

### L-GUARD-VIA-BROWSER — confirm a client-side guard by capturing the real requests

A "production" guard written as `!!(typeof process<"u" && process.env.NODE_ENV)` is false in
a browser, so the guarded behaviour runs in production. Capture the app's outbound requests
in a headless browser and **count** them (14 telemetry POSTs on one page load here). The
capture is the evidence; the source reading is the hypothesis.

### L-READ-THE-PACKAGE-TOO -- the org's own registry entries carry the config defaults

The design-system package `@telekom-ods/react-ui-kit` was not a bundle to scan -- it was
**the configuration of every app that used it**: its defaults were `pk_2fa5...` and a
**dev** collector URL, overridable only through a `window.__...` variable the apps never
set. Two production apps inherited it.

The same pattern, one layer out: the organisation's **published packages** (`npm search
@telekom`) name the platform's hosts, the model gateway, the plugin registry and the
plugin marketplaces. When a bundle points at a gateway, read the organisation's package for
that gateway -- the package may carry a *different* (unmasked) copy of the credential, and
it may name the platform's internal topology.

Corollary: **a credential that is a library default is a distribution-channel problem, not
a one-app problem.** Say that in the report: fixing the one bundle is a patch, fixing the
package is the fix, and every other consumer of the package inherits the same value.

### L-CONFIG-FILES-ARE-JS-FRAGMENTS -- read the deployment template like a bundle

The `js-recon-agent` discipline applies unchanged to **non-JS configuration**, and the
highest-yield place is a deployment template, because that is what a container actually
ships. Treat `values.yaml`, `templates/*.yaml`, `Dockerfile`, `entrypoint.sh` and
`.env` the way you treat a bundle:

* **read the file end to end**, not a grep line -- the decisive question for a credential
  is its **context**: is it a `| default` (shipped to everyone), a `value:` literal
  (shipped to everyone), or a `valueFrom.secretKeyRef` (shipped to nobody)?
* a **comment is a claim, not a fact**. A chart that says a key "is limited to accessing
  google's billing API" can be wrong, and only a measurement settles it -- here the billing
  API refused the key and a *different*, billable API accepted it.
* **the same literal often appears in several files** -- the deployment template, a shared
  `_helpers.tpl`, and a subchart's secret template. Report all of them; one is enough to
  make the finding and the others show the pattern.
* a **credential-shaped string in an upstream chart's README** is documentation. Read the
  surrounding lines before you write it up.

The general form of the lesson: **a configuration artifact is a client bundle with a
different syntax** -- the same taint map applies (source -> sink -> what the artifact
actually ships), and the same rule applies that a grep hit is never the finding.

### L-THE-MICRO-FRONTEND-SHELL -- the main bundle may be only the LOADER

A "single page app" that is actually a **module-federation** micro-frontend serves a shell
whose `main.<hash>.js` is the **federation runtime**, not the application. The tell-tales
are all in the bundle: `__webpack_modules__`, `federation.bundlerRuntime`,
`initializeExposesData.moduleMap`, `remoteEntry`, and `react.dev/errors` inside it -- while
the **application's own strings are absent**.

The consequence for recon: **the enabled-app list and the remote map are usually NOT in the
bundle**. Read the runtime config files first (`/env.js`, `/telemetry.config.js`,
`/config.json`, `/runtime-config.json`, `/manifest.json`), because those name the apps and
the endpoints; then locate the remote map -- it is usually fetched at runtime, so the
**remote origin is the real attack surface** (the shell executes whatever the remote
serves).

And the discipline that comes with it: a shell that answers **200 with the same
`index.html` bytes for every path** is a **catch-all**, not an API. Compare the body
byte-for-byte with `/` before believing any route under it. `403` on `/config.json`
against `404` on the neighbours is a **path rule**, not a permission gate.

### L-A-PUBLIC-BUNDLE-NAMES-THE-ESTATE -- the most common high-value leak is a HOSTNAME

A 3 MB public bundle almost always contains the **names of the internal services the
application talks to**: a CI server, a GitLab, a Grafana, an auth service, a reporting
service, a status page. That is CWE-200 with a very concrete consequence, because the
names usually **resolve from the public internet** -- and often to **the same public IP as
the application that leaked them** (the application is a CNAME into that zone).

So the recon step is: extract the hostnames, **resolve them in DNS (passive)**, and compare
their addresses with the application's own. If they match, the disclosure points at the
public edge, not at a private network -- and a **dashboard UID** in a deep link is one step
short of the dashboard.

**And the scope discipline that goes with it:** if the leaked zone is not in the scope list,
resolve it and **record it**; do not probe it. Put the names in the report with an
explicit "these hosts were resolved in DNS only and never probed" line, and name the
decision the reader has to make.

### L-A-MICRO-FRONTEND-IS-N-APPLICATIONS -- sweep every remote, and read each remote's OWN chunk map

A module-federation shell is **N applications**, and the shell's bundle is only the loader.
The apps' code is in **remote modules**, and each remote's code is found through **that
remote's own webpack chunk map**:

```
GET /remotes/<app>/remoteEntry.js        -> 200, and it CONTAINS the chunk map
     __webpack_require__.u = e => "" + (6362===e ? "__federation_expose_App" : e)
                                       + "." + ({id:"contenthash", ...})[e] + ".js"
GET /remotes/<app>/<id>.<contenthash>.js  -> 200, the app's code
```

Two traps:

1. **The chunk map's shape varies.** The shell's is `""+e+"."+({...})[e]+".js"`; a remote's
   is `""+(6362===e?"...":e)+"."+({...})[e]+".js"`. A regex that expects one shape finds
   **zero** chunks in the other and looks like "the app has no code".
2. **The chunks may be served at the root or next to the remoteEntry.** Try
   `/remotes/<app>/<id>.<hash>.js` **and** `/<id>.<hash>.js`.

Why it matters here: **the four apps published a live production credential that the shell
did not publish** -- the shell overrode it, the apps shipped it as the library's default.
**Sweep every remote, not just the shell.**

### L-ENV-VALUES-ARE-IN-THE-PAGE - a Next.js app publishes its own runtime config in the RSC payload, not in the JS chunks

The `NEXT_PUBLIC_*` NAMES appear in the client bundle; the **VALUES** are injected by a server
component and are therefore only in the **server-rendered payload of the page** (the RSC /
flight data inside the HTML). Reading only the `.js` files finds the names and none of the
values - and the names alone are a map of what to look for.

```
GET https://<app>/<any-route>/
  -> the HTML carries: "jsonMap":{"NEXT_PUBLIC_SUPABASE_URL":"https://...","NEXT_PUBLIC_..._KEY":"..."}
```

The quotes inside that JSON are **backslash-escaped**, so a parser must tolerate
`\":\"`. Finding the map is often the fastest route to a whole backend estate: one Supabase
URL, one API base, one IdP. See [[dt-dev-roc-estate]].

### L-POWERAPPS-CUSTOM-DATA-ROUTES - `/_api/` is not the whole portal

Power Apps portals often ship custom JavaScript that calls `/data/user`, `/data/notification?id=<GUID>` or similar routes. These endpoints are not in Swagger and may return full records even when direct Dataverse Web API fields are denied. Extract every quoted `/data/...` string from authenticated-page bundles, then test one real GUID under two low-privilege accounts plus an anonymous control. Compare owner/current-physician IDs and keep only redacted field-presence evidence.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page jsmax._

**For this skill specifically:** when you recover a request shape from a JS bundle, remember the bundle shows the
*client's* carrier — always re-test the value in the other carriers too.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page omni_killchain._

**For this skill specifically:** in the killchain, insert a `fresh jar + fresh account` checkpoint before every
branch that is about to be recorded as blocked — it is the cheapest way to convert a false negative into a live
finding.

## L21 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

_First seen on the page omni_killchain._

### L22 - File the control-plane write you proved, not the downstream impact you assume

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page p1_unauth_recon_agent._

See §3.18 for the carrier-placement and fresh-jar-per-probe harness.

## Session lessons (appended 2026-11-05 — published-credential / P0-class session)

_First seen on the page p1_unauth_recon_agent._

### L-PUBKEY — A credential published by the vendor is NOT a finding by itself

Most programmes exclude credentials that are **intentionally published** in interactive docs,
demos or sandboxes ("exposed by design"). A finding that consists only of "this vendor serves an
API key from a public route" is therefore excluded before severity is even considered. Recognise
this early — it is the most expensive kind of wrong turn, because the whole hunt rests on it.

Two things turn an excluded design choice into a reportable defect. You need **both**:

1. **Over-privilege relative to the vendor's own baseline for the same class of credential.**
   Find a second credential the vendor publishes for the same purpose and compare what each one
   actually grants. When one published credential carries two operations and the other carries
   fifteen, the vendor has published its own standard and the wider one fails it. That comparison
   is the finding: it is a *misconfiguration*, not a design choice, and it is provable from the
   vendor's own behaviour rather than from your opinion.
2. **Binding to a live production application that carries other users' data.** A credential
   scoped to an empty sandbox exposes nothing. A credential that reaches a production app with
   real users in it turns "credential possession" into **cross-user impact**: reading other
   people's data, injecting into channels they are watching, impersonating them.

The framing that survives triage is therefore: *"the published credential is bound to a live
application and its capability set is far wider than the demo requires, and here is the
cross-user impact that follows."* Never: *"a key is published."*

### L-PUBKEY2 — Prove the exposure re-opens, or "we rotated the key" ends the report

A vendor that serves a rotating credential answers the triager's first question with "we
rotate it". Two measurements defeat that answer:

- fetch the route several times over a few minutes and show a **different key name each time**,
  each one valid at the moment it is served;
- if the disclosed value is a **signing** secret, mint a long-lived token from it and show that
  the token **outlives the rotation**.

Then the remediation is unambiguous: the route has to stop returning the secret, and revoking
one key is not a fix. If you cannot demonstrate the re-opening, your finding is "one leaked
credential" and must be scored as such.

### L-PUBKEY3 — Bound the impact by what the server actually executed

A capability list is what the authorizer allows; a second server-side feature flag can still
refuse the operation at execution time. Common shapes: per-resource feature toggles, per-object
flags, protocol-version gates, mutation paths that only exist in one API surface.

Record three separate states for every claimed capability and let the report say which is which:
**demonstrated** (executed, with the raw response) / **granted but not executable** (quote the
server's refusal) / **not tested** (say why). Presenting a granted-but-blocked operation as
working tampering is the fastest route to an inflated-severity closure that takes the genuinely
proven parts down with it. An explicit "what the granted capability does *not* give you"
section is worth more than a higher score.

### L-PUBKEY4 — A capability set is the ceiling, so assess it by asking for everything

When the server intersects a requested capability with the key's own capability, the key's own
capability is the ceiling. Do not try to "request root" and read the failure as a wall — request
a broad capability from the key itself and read what actually comes back. That single request is
the capability inventory, and it is what your report compares against the vendor's baseline.

## Cross-cutting lessons — 2026-11-14d (form contracts · constant resets · lookup fields · missing tenants)

_First seen on the page p1_unauth_recon_agent._

### L-FORMCONTRACT — read the form's own markup before you post to it

A legacy HTML form's **request contract is written in the page**, and it is usually not the one
you would guess:

* the **submit button's `name`/`value`** is often the *action discriminator* —
  `<button type="submit" name="action" value="ResetPassword">` means the endpoint serves
  several actions and the button chooses one;
* a **hidden input** can carry the same name with a default value, and a **button's
  `onclick`** can rewrite it — `onclick="document.resetPasswordForm.action.value='ResetPassword'"`
  means the hidden field reads `Abbrechen` until the click;
* the **endpoint may be shared** by the login and the reset (`POST /doLogin.do` served both
  on one host, with `/resetPassword.do` on the other).

Post without the discriminator and the servlet takes **another branch** — so the error you
measure belongs to a different action entirely. In the measured case that produced a login
error where a reset error was expected, and a `500` where a `200` was expected; both looked
like the feature was broken. Four harnesses went into guessing a body that one `GET` of the
HTML answered exactly.

**Rule:** one GET of the page, then read `<form>`/`<button>`/`<input>` **verbatim** (print the
tags at full width — a long inline `style` can push `name`/`value` past a truncation
boundary) before writing the POST. Also read the page's own `<script>`: `paramCheck`,
`action.value = …`, `form.submit()` and the jQuery-UI `close:` handler are where the real
contract lives.

### L-CONSTANTRESET — a constant answer closes the reset, even when it is unthrottled

A self-service password reset whose credential model is a **triple** (username + organisation
+ registered e-mail address) and which answers **one** message for every input shape is
**closed on both axes at once**:

* **not an account takeover** — it requires the *registered* e-mail, so knowing a username and
  an organisation is not enough;
* **not an enumeration oracle** — a username that cannot exist, a missing field, an empty
  field and a malformed e-mail all produce the *identical* answer.

Test the shapes, not just one payload: full nonexistent triple, a second nonexistent
username, each field omitted, each field empty, a malformed e-mail, a wrong-format e-mail.
If they collapse to one answer, that is the finding — and it is a *negative* finding.
**No rate limit on that endpoint is not a finding on its own**: without a differential there
is nothing to spray, so record "unthrottled, constant answer" and move on. Do not report
"the reset is not rate-limited" — it is not a vulnerability by itself.

### L-LOOKUPFIELD — a per-field error message is the signature of a lookup, and it is its own SQLi surface

A message that names **one field** — *"Organisation name is wrong!"* — means the application
resolved that field against a store before the credential check. That is a **query surface**,
and it must be SQLi-tested **separately** from the username: an estate record that had
proved "byte-identical answers for a normal and a quote-bearing username" had simply never
looked at the organisation field.

Test **every** field that carries its own error message, on **every** action that resolves
it (login and reset usually resolve different fields). The boolean differential is the one
that decides it and needs no valid tenant and no valid user:

| payload | predicate |
|---|---|
| `zzq-nonexistent` | baseline — false |
| `zzq-nonexistent' AND '1'='2` | false, same as baseline |
| `' OR '1'='1` | **true** — if the answer differs, the field is injectable |

A differing answer is the oracle, and it needs no data to be extracted. Run error-based
(`'` → 500) and time-based (`SLEEP`/`WAITFOR`/`BENCHMARK`) alongside. **A negative on the
username is not a negative on the organisation.**

### L-NOVALUE — an oracle you cannot arm is a boundary, not a finding

An enumeration oracle needs a **positive control**: one value that is known-good, so that the
"known-good answer" and the "known-bad answer" can be compared. When the discriminator is a
tenant / organisation / customer number and **no valid value can be obtained** — no roster in
the bundle, no autocomplete endpoint, no numeric guess, no public page — then:

* the per-field message may still be the **generic** error for that field. Prove that by
  trying a spread of candidates and showing they all collapse to one message;
* the residual question ("does a *valid* organisation answer differently?") is **unanswerable
  from where you stand**, and that is a **boundary to record**, not a finding to report.

Record it exactly: the message, the candidates tried, the count that collapsed, the places
searched for a valid value, and the statement that the differential was **not** demonstrated.
Do not inflate a per-field message into an enumeration oracle without the positive control —
a triager who asks "which organisation did you use?" has no answer, and the report dies
there. The same applies to a dummy credential set the client itself ships: an
`?integration-mode` auto-fill of `username`/`organisation`/`password` is a **dummy**, so try
it once because it is free, then drop it — it is not a credential and not a finding.

### L-SIGPIPE — `| head` kills the producer mid-run

`python harness.py | head -400` closes the pipe after 400 lines, the producer gets SIGPIPE and
**dies before finishing** — silently, with exit code 0 in a pipeline. The output looks
complete and the run is not. A sweep that died at the vendor libraries leaves the
application's own scripts unfetched, and the next harness "finds" nothing where the file was
never requested.

**Rule:** `python harness.py > harness.log 2>&1; echo "exit=$?"` — write to a file, check the
exit code, then read the file in slices. Use `| head` only on a command whose producer you do
not care about.

## Cross-cutting lessons — 2026-11-14e (realm identity vs URL · harvesting candidates from your own estate)

_First seen on the page p1_unauth_recon_agent._

### L-CASEFOLD — a name that differs only in case is the same realm until the document says otherwise

An estate-wide realm enumeration reported a **second realm `Master` (capital M)** next to
`master`, with the password grant running and the admin console exposed. It was one realm.
The routing **case-folds**:

```
GET /realms/master/   -> 200, 614 bytes, "realm":"master", id=…, public_key=…
GET /realms/Master/   -> 200, 614 bytes, "realm":"master", id=…, public_key=…   (the same)
GET /realms/MASTER/   -> the same
GET /realms/mAsTeR/   -> the same
```

**The discriminator is the realm document's own identity, never the URL string.** Compare
three fields: the `realm` field, the internal `id`, and the `public_key`. If all three
match, it is one realm reached through several URLs and there is nothing new. If the
`realm` field echoes the case that was asked for, or the `id`/`public_key` differ, it is a
second realm.

This matters because the two cases are very different findings. A case-fold on a host
**without** a deny rule is worth nothing (the console is open anyway). A case-fold on a host
**with** a deny rule is report 215's class — the rule covers `/realms/master/` and the
variant slips past it. So: measure the fold, then ask what the rule would have hidden.

Corollary for the **newness test** in a sweep: "this realm name is not in my earlier list"
is not evidence of a new realm. The earlier list stored **URLs**; compare **identities**.

### L-REALMINVENTORY — harvest the candidate names from your own estate, and pay for it once

Enumerating realms on an IdP estate is cheap if the candidate list is **harvested rather
than guessed**: every `/realms/<name>` string in your own notes, every hostname, plus each
host's own labels (a realm named after its host — `at` on `at.api`, `cim` on
`keycloak.otc.cim`, `lux` on `account.roaming` — is found without a wordlist). One sweep of
**288 harvested names × 37 hosts** produced the estate's complete realm inventory.

Two rules that make the sweep worth doing once:

* **a candidate is cheap** — `GET /realms/<name>/.well-known/openid-configuration` is one
  request, and the realm document's `issuer` settles the question;
* **the control decides trust** — a non-existent **client id** must answer
  `invalid_client` on the token endpoint, or the instance is degraded and none of its
  answers can be believed (this is the report-216 WAF-corruption signature).

When the sweep comes back with **every hit already reported**, that is a real result: write
the **complete inventory** (host → realms) into the estate note with the line *"do not
re-run this sweep"*, so the next session inherits the closed list instead of repeating it.

## Cross-cutting lessons — 2026-11-14f (the anti-bot's age · the oracle's blind spot · a pass filter that cannot fail)

_First seen on the page p1_unauth_recon_agent._

### L-ANTIBOT-AGE — "Sorry, that was too quick!" is a timing check on a token, and it costs one sleep

A registration that is refused with *"Sorry, that was too quick! Please resubmit."* is
usually **not** missing a cookie or a header. It is a **minimum-age check on a
one-time token**: the anti-bot hands the client a token, and the client must send it back
**after a pause**. The proof is one sleep:

| the same request | answer |
|---|---|
| sent **immediately** | *"Sorry, that was too quick! Please resubmit."* |
| sent **after 3 seconds** | `errors: []` — accepted |

So when a flow refuses you with a time-flavoured message, **do not go looking for a missing
header**: re-send the identical request after 3–10 seconds before changing anything else.
The token usually rides in the mutation's input object as a **nullable** field, which is
why it is invisible to the oracle below.

### L-ORACLE-NONNULL — a GraphQL error oracle only names the NON-NULL fields

The oracle walk is: send an incomplete input, read the field the server says it wanted,
add it, repeat. It is reliable — but it reports only the fields that are **non-null** in
the schema. **Nullable fields never appear**, and a nullable field is exactly where an
anti-bot token, a tenant id or an optional flag lives.

The full recipe that worked, end to end:

```
1  POST the captcha mutation      -> the token
2  WAIT >= 3 s
3  POST the real mutation          -> the token goes in the nullable input field
```

**Also:** a variable declared `Foo!` with a **custom input type** is rejected with
*"Expected value to not be null"* when you send `{"input": {}}` — but accepted when you
send `{"input": {"a": "b"}}`. So the shape has to come from the app's own call site (read
the bundle), not from the error text. And the oracle's recursive form works: the error
carries the **path** of the offending value, so an input tree can be walked one level at a
time, building the whole object from the server's own complaints.

### L-FALSEPASS — a "did it work?" filter that accepts an error is worse than no filter

A harness reported *"the working shape: X"* after a filter of the form
`if 'too quick' not in body and 'errors' in body`. The GraphQL answer it accepted was a
**schema error** — *"Field is not defined on SignInUserInput"* — which contains the word
`errors` and does not contain `too quick`. The filter therefore passed a request the
server had **rejected**.

**Rule:** a success check must require the *positive* shape of the answer — an **empty**
`errors` array, a `200` with the expected body — and must **explicitly exclude** the
error shapes it knows about. A check that can be satisfied by a failure is worse than no
check, because it produces a confident, wrong conclusion (this harness wasted a whole
matrix on it).

### L-DEGRADED-PHASE — a service can be degraded for twenty minutes and then recover

The same platform refused the captcha mutation on **every** call for roughly twenty
minutes, returning *"Expected value to not be null"* and setting **no cookie** — and then
answered correctly with a token on all twelve attempts, with a **distinct ETag each time**.

So: a uniform failure across every request of one shape is **not** proof that the shape is
wrong. Before believing a negative, re-probe the same request a dozen times and look at
the **response identity** (the `ETag`, the request id, the body). Twelve distinct ETags
mean twelve distinct responses; one repeated ETag means one cached error page.

This is the same lesson as the Keycloak census signature (`500 unknown_error` on a
non-existent client id) — a degraded instance reads as a policy. **When a batch fails
uniformly, check whether the failure is identical every time before concluding it is the
answer.**

## Cross-cutting lessons — 2026-11-14g (the prefix first · the name list is the lever)

_First seen on the page p1_unauth_recon_agent._

### L-PREFIXFIRST — a 404 for `/realms/master` means "not at this prefix", not "not an IdP"

An IdP's **path prefix** moves between deployments, and a census that hard-codes one prefix
sees only part of the estate:

```
/realms/            most instances
/auth/realms/       the customer self-service IdPs, keycloak.iotplatform,
                    keycloak.keystone.ai.halo, login.brand-dialog, tua.5g-slicing
/en/realms/  /idp/realms/  /sso/realms/  /keycloak/realms/  /kc/realms/
/oauth2/realms/  /iam/realms/  /api/realms/  /v1/realms/  /v2/realms/  ...
```

Probe **25-30 prefixes** with the one realm that always exists (`master`) and read the
realm document; the prefixes are cheap (one request each) and a host that answers at
*some* prefix is an IdP that a one-prefix sweep would have discarded as "not a Keycloak".

This is the same lesson as the deny-rule gap, one level up: **the rule is written per path
prefix**, so the fix and the census both have to be per prefix.

### L-HARVEST-NAMES — the candidate list is the lever, and the corpus is the list

A sweep's reach is set by its **candidate list**, not by its probing. When a sweep keeps
coming back empty, the list is the thing to fix — and the best list is **everything you
have already written down**:

* your **notes** (realm names you remembered recording), and
* your **reports' evidence** — the harnesses' own output files, the sweep JSONs, the
  downgrade logs. They record realm URLs nobody wrote a note about (`telekom-dpdhl-k2`,
  `mace`, `dtmaceretail`, `roc`, `tmagic-suppliers`).

A 1 700-file / 36 MB corpus yields ~13 000 raw `/realms/<x>` matches, and **that list is
unusable as a generic sweep** (it is mostly path noise from the host harvest). So use it in
two halves:

| half | what it is | how to use it |
|---|---|---|
| **host-specific map** | realm names the corpus records **on a given host** (`<host>/…/realms/<name>`) | probe on that host and its siblings — this is the high-precision half, and it is what finds business realms |
| **generic list** | ~300 names: the notes' realm names + each host's own labels | probe on every host |

That is the difference between a census that reports *"the admin realm is 403"* and one that
reports **a second business realm with the grant on**.

### L-DNSCACHE — resolve once, not once per request

A sweep that calls a DoH resolver *inside* its request function pays a DNS round trip for
every request. 7 710 requests × ~200 ms = **25 minutes**, and the sweep dies of a timeout
rather than of anything interesting. Resolution is a property of the **host**, not of the
request: resolve once, cache it in a dict, and the same sweep finishes in minutes.

And the same sweep needs a **liveness pre-pass**: a handful of hosts are unreachable from the
hunting box (a TCP timeout, not a verdict), and probing 300 names against a host whose
connect times out costs 300 × timeout seconds. One cheap probe per host, drop the dead ones
with the reason recorded, and the sweep finishes. **A dropped host is "unreachable from
here", never a verdict.**

## Cross-cutting lessons — 2026-11-14h (close the class with the harness · the detector that cannot fail · a long session's 302)

_First seen on the page p1_unauth_recon_agent._

### L-BROWSERCLOSE — close a class with the allow-listed harness, not with a hand measurement

A hand measurement ("the value arrives escaped") is evidence, but the **harness verdict** is
what the programme's own method accepts. When a whole class looks negative, run the class's
own harness over **every** candidate and publish the verdicts:

| app | the reflection | the verdict |
|---|---|---|
| `digitalservices.wholesale.telekom.com` (production) | the whole query string, in the Next.js RSC payload | **KILL, tier 2** |
| `dev.digitalservices.wholesale.telekom.com` | the same | **KILL, tier 2** |
| `pangolin.orbit.otc-service.com` | the path and the query string | **KILL, tier 2** |
| `levelup.telekom.com/campus/auth/sign_up` | — | **KILL, tier 2** |
| `levelup.telekom.com/campus/messenger` | — | **KILL, tier 2** |
| `careers.telekom.com` | the query string in a `308 Location` | **KILL, tier 2** (the edge answers 403) |

Six verdicts, `executed_origin` = the target origin in every case, no tier-4 pass → **the
class is closed, and the closure is reproducible**. A class closed by the harness is a result
worth writing down; a class closed by "I looked and saw nothing" is not.

### L-DETECTOR-CANNOT-FAIL — a reflection detector that substring-matches the payload lies

The first detector asked *"is the payload a substring of the body?"*. A page full of HTML
contains `<` and `</script>` by the thousand, so `<` and `</script>` were reported **LITERAL**
when the value was in fact URL-encoded. The only honest detector uses a marker that **cannot
occur naturally** — `zzq9k7v3<zztag>"quote"\mark9f2b` — and then exactly one of these can be
present:

```
RAW         zzq9k7v3<zztag>"quote"\mark9f2b
ESCAPED     zzq9k7v3\u003czztag\u003e\"quote\"\\mark9f2b
URL-ENCODED zzq9k7v3%3Czztag%3E%22quote%22%5Cmark9f2b
```

The same rule applies to every "is X reflected?" question: **the marker has to be
unmistakable**, and the verdict has to be one of a small, exhaustive set of forms.

### L-LONGSESSION-302 — a 302 in a long session is usually an expired CSRF token

A validation endpoint answered **302** for three of seventy addresses, scattered among the
**200s**, which looks like a per-address verdict. It was **not**: with a **fresh CSRF pair**
all three answered **200**. The 302 was the CSRF token expiring mid-run — the same shape as
the missing-header refusal.

**Rule:** a 302 (or any refusal) seen inside a long session is **not a verdict** until it has
been re-issued with a fresh session. And when a matrix runs many requests, **renew the
session** every N calls, or the noise costs you the finding.

### L-HARVESTADDR — the same "harvest it from your own corpus" trick works for identifiers

The realm-name harvest (names from the reports' own evidence) has a twin: **addresses**. 913
distinct e-mail addresses appear in this programme's memory notes and reports; 90 are on a
domain the target accepts. Sending them to a validator is one request each, and the **known-good
address** is the positive control that proves the oracle is reachable at all.

But the corpus harvest only works if the **positive control** exists — and here it did not:
every known-good Telekom Login is on a domain the validator refuses *before* the existence
check. **When the control cannot be reached, the class is a boundary, not a finding** — write
down which check runs first, and what would be needed to arm it.
### 2026-11-14 — the query-string reflection is INERT, verified by the browser harness

The whole query string is reflected on the Next.js front end, in **two** places of the React
Server Components flight payload:

```
0:["$","$L1",null,{"buildId":"…","urlParts":["","?q=<the query string>"], …
…,"props":{"params":{},"searchParams":{"q":"<the value>"}}, …
```

**Both copies are inert**, and the measurement is unambiguous with a marker that cannot occur
naturally (`zzq9k7v3<zztag>"quote"\mark9f2b`):

| reflection point | what comes back |
|---|---|
| `urlParts` | the query string **URL-ENCODED** (`%3Czztag%3E%22quote%22%5C…`) |
| `searchParams` | the value **escaped**: `<` → `<`, `"` → `\"`, `\` → `\\` |

**The hosts:** `digitalservices.wholesale.telekom.com` (**production**) and
`dev.digitalservices.wholesale.telekom.com` both reflect. The other five production apps
(`cpaas`, `rbm`, `5g`, `numbersuniverse`, `identity`) do **not** reflect at all.

**Closed with the xss-hunter harness** (`autopoc.py`, the only allow-listed PoC harness):
**KILL at tier 2** on both WSEL hosts, on `pangolin.orbit.otc-service.com`, on two
levelUP! routes and on `careers.telekom.com` — *"the sink never ran — payload inert
(DOM/text-only/JSON)"*, `executed_origin` = the target origin in every case. Six browser
verdicts, zero tier-4 passes → **the DOM XSS class is closed on this estate**.

**A trap worth remembering:** a reflection detector that looks for the payload as a
**substring** of the body reports "LITERAL" for `<` and for `</script>` — because a page full
of HTML contains both by the thousand. Only a marker that cannot occur naturally gives an
honest verdict.

### 2026-11-14 — the `ALREADY_USED` oracle is still out of reach, and the CSRF token expires

**Which check runs first:** the **domain** check. A *known-good* Telekom Login
(`hilfe@t-online.de`, confirmed by the password-recovery oracle) answers
`EXTMAIL_VALIDATOR_ALIAS_NOT_ALLOWED` — **byte-identical** to a made-up `@t-online.de`
address. So the existence check is never reached for `@t-online.de`, and every known-good
Telekom Login is on that domain. The oracle is therefore **not demonstrable** with the
identifiers that exist. Only `@telekom.de` and `@gmail.com` reach the existence check, and
**70 addresses harvested from this programme's own corpus** (published corporate and service
mailboxes at `@telekom.de`/`@telekom.com`/`@gmail.com`) all answered the generic **200** —
no `EXTMAIL_VALIDATOR_EMAIL_ALIAS_ALREADY_USED`. **The branch may well need a registration
session** (it is a later step of the flow), which needs an e-mail **OTP** — so it is blocked
by the same mailbox wall as everything else.

**The 302 trap.** A long session (70 POSTs) produced three stray **302s** that looked
address-specific. They were **not**: with a fresh CSRF pair every one of the three answers
**200**. The 302 is the **CSRF token expiring** mid-run — the same shape as the missing-header
302 (`/failure?page=null&code=FORBIDDEN`). **Never read a 302 in a long session as a
verdict: re-run it with a fresh CSRF pair.**

**The current request contract** (re-measured): `POST /api/registration/external-email/sendMail`
with **`Content-Type: application/json`** and the body **`{"email": "…"}`** (form-encoded and
text/plain are both **415**). The CSRF pair must come from an **API** call
(`GET /api/appparams/read` sets `XSRF-TOKEN`, `JSESSIONID`, `INGRESSCOOKIE_EG`) — the SPA
shell sets **no** cookie, so a POST without the API's cookie is always refused. The mobile
twin is `{"phoneNumber": "…"}` and accepts the formats **`49123456789`**, `015212345678`
and `0152 12345678` — **not** `+49…` (`PHONE_NUMBER_WRONG_FORMAT`).

**The runtime config on the production host now reads `"version": "local-dev"` and
`"apiBasePath": "http://localhost:4200/api"`**, and its `callbackTrackingUrl` points at a
**test-login** pixel on `ebs04.telekom.de`. That is a hygiene problem, **not** a finding:
the actuator is **not** exposed under any base path (`/`, `/account-manager`, `/api`,
`/account-manager/api` — all 13 actuator paths answer the 46 393-byte SPA shell), there are
no `ngDevMode`/`sourceMappingURL` markers in the bundle, and the built bundle hardcodes
`http://localhost:8080/api` as it always did.

## Cross-cutting lessons — 2026-11-14h (close the class with the harness · the detector that cannot fail · a long session's 302)

_First seen on the page p1_unauth_recon_agent._

```
RAW         zzq9k7v3<zztag>"quote"\mark9f2b
ESCAPED     zzq9k7v3<zztag>\"quote\"\\mark9f2b
URL-ENCODED zzq9k7v3%3Czztag%3E%22quote%22%5Cmark9f2b
```

But the corpus harvest only works if the **positive control** exists — and here it did not:
every known-good Telekom Login is on a domain the validator refuses *before* the existence
check. **When the control cannot be reached, the class is a boundary, not a finding** — write
down which check runs first, and what would be needed to arm it.

## Cross-cutting lessons — 2026-11-15 (per-realm measurement · a closure with a scope · amending your own report)

_First seen on the page p1_unauth_recon_agent._

### L-JWKSORDER — a JWKS is **not** one key, and its array order is **not stable between requests**

A Keycloak realm publishes **several** keys: `mace` and `dtmace` publish three each
(RSA `use=enc`, RSA `use=sig`, EC `use=enc`), `maceretail` and `dtmaceretail` two each,
`master` one. **The order of the `keys` array changes between requests.**

So a script that reads `keys[0]`, or "the first RSA key", **measures a different key on
different runs**. On one real realm this produced a **key rotation that never happened**: the
same realm, the same key store, `use=sig` on one run and `use=enc` on the next. A script that
"finds a rotation" and files it is wrong; a script that "finds no rotation" and closes the
class may be wrong in the other direction.

**Measure key identity in a way that cannot depend on order:**

1. **The realm's own active key** — `GET /realms/<realm>` returns `public_key`
   (a DER `SubjectPublicKeyInfo`). That is Keycloak's record of the realm's *active* signing
   key. Compare it as a **raw string** — no parsing, no ordering, no ambiguity.
2. **The JWKS as a canonical set** — index every key by its `kid`, with a fingerprint of the
   key material (`kty|n|e`), and compare **set to set**. Never compare "the first key".
3. **To prove the published key is the *active* one** (and not an orphan left behind by a
   rotation), extract the RSA modulus from the DER and match it against the JWKS `use=sig`
   key's `n`. Minimal DER walk: `SubjectPublicKeyInfo` → BIT STRING → `RSAPublicKey` →
   INTEGER modulus; compare base64url without padding.

**Corollary for the "one key shared across N deployments" class.** The sharing is usually
**per realm**, not per host: a deployment that hosts five realms on one hostname can be
replicating **five** key pairs, each across nine deployments, and a report that enumerates
"one realm per host" understates the exposure by the number of realms. Enumerate **per
realm**, and report the realm count and the key-pair count separately.

### L-SCOPEDRIFT — a "checked and closed" list has a **scope**, and it is usually narrower than the finding

Every report ends with a list of what was tested and closed. That list is only valid for the
**surface it was run against**. When a later measurement **widens the finding's surface**,
every closure in the list must be re-run against the newly found surface — or it is no longer
a closure.

A real case: a report proved a shared signing key across nine identity providers and closed
the Direct Access Grant with "206 client ids swept, none with the grant on". The sweep had
run against **one** realm, because the report believed the family had **one** realm per host.
Re-enumerating per realm found **five**, and the four new ones had never been swept.

**Rule:** when a finding's surface grows, **re-run every closure in the report against the new
surface**, and say in the report which closures now cover which surface. A closure that is
narrower than the finding is worse than no closure, because it reads as coverage.

**And the sweep itself must carry its control.** The three-valued discriminator
(`invalid_client` = no such client / `unauthorized_client` = exists, grant off /
`invalid_grant` = **the grant RAN**) only yields a verdict if a **non-existent** client id is
probed alongside, on **every** combination. Without the control you cannot distinguish
"the client does not exist" from "the grant is off" — and you will close a class that is
actually open. A realm where the control does not answer `invalid_client` is **unreliable**,
and must be reported as such, never as a negative.

### L-WITHDRAW — when a later measurement contradicts your **own** report, amend it in the open

A report that is later shown to be **under-scoped** does not need a new report, and it must
not be silently left as it was. The correct shape:

1. **A prominent addendum block near the top** of the report, so a triager who reads only the
   first screen sees the correction.
2. **The withdrawn statement, quoted and struck through**, with the correction next to it —
   the triager must be able to see *what* changed, not just be told something changed.
3. **The full addendum section** at the end, with the new measurement, the harness, and the
   corrected remediation.
4. **Say explicitly what does *not* change** (here: the CVSS vector, because the class and the
   vector are unchanged) and what does (the reach, the count of keys to rotate, the closure
   scope). A correction that silently changes the severity reads as inflation; a correction
   that says "the vector is unchanged, the reach is not" reads as measurement.

**Never withdraw a finding you actually proved.** Narrow the claim to what the evidence
supports, keep the part that stands, and mark the part that was wrong. In this case the
finding *strengthened* (five key pairs instead of one, four of them business realms) while one
supporting statement was withdrawn (the realms are not cross-wired) — both belong in the
report, in those words.

## Cross-cutting lessons — 2026-11-16 (the public proxy defeats the internal repository · compare content, not status · a public portal is a target list)

_First seen on the page p1_unauth_recon_agent._

### L-PUBLICPROXY — a public endpoint that re-publishes an internal artefact **defeats that artefact's access control**

A portal on the internet served, anonymously, the **raw content** of four files that live in an
internal Artifactory. The Artifactory itself refused every one of them to an anonymous
caller. The portal had fetched them **server-side**, with its own service credential, and
re-published the bytes.

This is a distinct class from "a document is public": **the repository's access control is
real, and something outside it launders the content out.** The impact is the combination.

**The test that finds it — compare CONTENT, not status codes.** The Artifactory answered
`302` (to the login page) for one request shape and `401` (JSON) for another, so a
status-code comparison gave a false negative. The honest test is to take the artefact's
first bytes *as the public proxy serves them* and search for them in whatever the repository
returns:

```
probe = (the bytes the public proxy served)[:160].strip()
delivered = probe[:60] in (the repository's answer)
```

`4/4 refused, the content delivered by 0` is a finding; `4/4 returned 401` is a *status*; only
the first is a proof.

**Corollary — a public endpoint must never be able to read something the internal repository
refuses.** Whenever a public service fetches from an internal one, that pairing is a finding
surface, and it is worth auditing on its own: the service needs a credential, and the
credential's scope is the trust boundary.

### L-FLAGIGNORED — a parameter that gates content and is ignored means the content is always public

The endpoint had `?includeContent=true` to gate the file body — and returned **byte-identical
229,720 bytes** with and without it. The flag was decoration.

**Rule:** when you see a content-gating parameter, **always fetch both ways and compare the
byte count**, and treat "the flag does nothing" as a finding in its own right — it is the
difference between "an opt-in feature" and "always on". A parameter that does nothing is
worse than no parameter, because a reader of the code will believe the content is gated.

### L-MIRRORNOTLEAK — a public mirror of upstream content is not a finding; look for the internal artifacts *inside* it

A container registry served 1,200+ public repositories with anonymous pulls, and a GitLab
served 10 public projects. Both looked alarming. Both were **deliberate mirror services**:
every GitLab project lived under `public-mirrors/github.com/...`, and the Quay repositories
were upstream images in `MIRROR` state. The internal ones (`caas/*`, `mcsps/*`, `rancher/*`)
were a minority, and their configs and layers contained **no credential**.

**So the discipline is: separate the MIRRORED from the INTERNAL, and read the internal ones.**
`state != MIRROR`; a namespace other than `public-mirrors`; a `visibility` other than
`public`. Then, and only then, ask what an anonymous caller gets. A public mirror of
open-source content is a *feature*; an internal artefact in the same registry is a finding.

**And measure the artefact, not the surface.** For a container image the interesting part is
the **config and the layers**, not the tag list; for a repository it is the **file tree**, not
the project list. Pull with a `Range` header so a 450 MB layer is never fetched in full, and
read enough to prove impact, then stop.

### L-PUBLISHLIST — a public portal's payload is a TARGET LIST; mine it, then probe each target properly

The public developer portal's own JSON payloads named **16 internal hosts** — an Artifactory,
four SonarQubes, a container registry, a GitLab, Confluence, Jira, PlantUML, Shields — every
one of them in scope. That is a free reconnaissance gift: the same list that took a name
harvest to assemble.

**Mine it, then probe each target with its own product's questions**, and expect most to be
closed: the Artifactory API 401s everything, the SonarQubes 401/403 every anonymous API path,
the GitLab exposes only upstream mirrors. The value is in knowing where **not** to look —
and in the one that did answer.

**Two directions from the same portal:** the *internal* list (above) and the *content* it
re-publishes (L-PUBLICPROXY). Both came out of reading the portal's own payloads rather than
guessing paths.

### L-PORTALPAYLOAD — read the portal's own JSON, not just its HTML

The Nuxt and React shells of the portal carried the **entire route table** (`/api/…`), the
OAuth configuration, the per-product sidebar and the spec links — all in the shipped
JavaScript and in the SSR payload. Following that route table turned a guessing game into a
complete enumeration in one pass.

The rule that generalises: **an SPA's bundle is the API map.** Harvest the bundles, extract
the routes, and then probe the routes — rather than fuzzing paths and hoping to hit one.

## Cross-cutting lessons — 2026-11-16 (b) — the duplicate check, and the withdrawal

_First seen on the page p1_unauth_recon_agent._

### L-DUPLICATE-CHECK — before you write a report, grep the **whole** report tree for the host

A full candidate report was written for the `developer.telekom.de` catalogue — 221 KB of
internal Artifactory artefacts, nine production OpenAPI specifications, the internal Grafana
topology, sixteen internal host names — and then **withdrawn as a duplicate**. Every element
of it already existed:

| the candidate claimed | already in |
|---|---|
| the lint rulesets' raw content, the `includeContent` fails-open default | **report 75** (unsubmitted draft, in detail) |
| the product specs' production server URLs and internal token endpoints | **reports 50, 46, 53, 15** |
| the Grafana Cloud tenant, dashboard UID, `tracingLink`, owner mailboxes | **reports 15, 24, 29** |
| the internal host inventory | **reports 46, 82, 145** |
| the internal DevOps estate (Artifactory, SonarQube, Quay, GitLab) | **reports 122, 89, 66, 67, 80, 81** |
| the MCP / AI-agent catalogues | **report 54** |

That estate had been hunted **three times**. The report tree is the only record of that, and it
is not where a newcomer looks first.

**The check, before writing a single line of a report:**

```bash
grep -ril "<the host>" --include="*.md" Reports/ | grep -v "_NEW_BATCH_<today>"
```

and do it for **the endpoint path**, not just the host — and read the `_NEW_UNSUBMITTED`,
`_KILLED` and `_P3_MEDIUM` folders, not just the batch root. A report in `_KILLED` is still a
report somebody wrote and a triager rejected: **the finding may still be valid** (it was
killed as a duplicate, or for scope), and the evidence in it is worth reading.

**And when the candidate turns out to be a duplicate, the useful action is not to file a
smaller version of it.** It is to take the measurements that are genuinely new and **add them
to the existing draft** — here, an *Additional evidence* section on report 75 carrying the
content-equality control against the Artifactory, the proof that the artefact is live and was
rebuilt, and one internal host no companion report named. The queue gets one stronger report
instead of two overlapping ones.

### L-WITHDRAWFILE — withdraw loudly, and leave the evidence

A withdrawn candidate is still a file in a folder, and someone may submit it. So the
withdrawal is not a deletion:

* the **report file** is removed and replaced by a **withdrawal note** that says, in its first
  table row, `WITHDRAWN — duplicate. Do not submit this file.`;
* the note **maps every claim to the report that already covers it** — that mapping is the
  most useful artefact of the whole exercise, because it is the duplicate index nobody else
  has;
* the note keeps the **harness** and the evidence, because that harness is now the evidence
  for the addendum on the existing draft;
* the batch **INDEX** says `0 new reports, 1 withdrawal` and links the addendum.

### L-DIFFERENTIAL-PAIR — compare the tautology against the contradiction, not against the control

An injection sweep printed *"a contradiction — differs from the tautology? YES"* and looked
like a live boolean SQL injection in the catalogue. It was a **bug in the sweep**: the
comparison was made against the *control* body, not against the *tautology* body. Both the
tautology and the contradiction returned **0 rows**; only the control returned 3.

```
control      -> 3 rows
iot'         -> 0 rows
iot AND 1=1  -> 0 rows
iot AND 1=2  -> 0 rows      <- the tautology and the contradiction are IDENTICAL: no injection
```

**The differential in a boolean injection test is tautology-vs-contradiction.** The control
only tells you the parameter is live. And when the sweep prints the comparison, it must
compare the two payloads that are supposed to differ — otherwise the label lies, and a
reviewer who reads the label will believe a false positive.

### L-CODE-ORACLE — when the error message is masked, the error CODE is the oracle

A GraphQL endpoint that masks its errors (`"An error occurred, request ID: …"`) still returns
`extensions.code`, and the code separates the cases:

```
200                              -> the field resolved
GRAPHQL_VALIDATION_FAILED        -> the field does not exist (or introspection is off)
GRAPHQL_PARSE_FAILED             -> a syntax error
UNAUTHENTICATED                  -> the field EXISTS and the resolver refused
```

That last one is the interesting answer: it names a **live root field** that is
authentication-gated. With this oracle, a sweep of 118 candidate root fields produced a
clean, complete answer — 117 do not exist, one exists and requires authentication, **no
unauthenticated data read**. A masked message would have produced nothing.

**The general rule:** when a server masks its error text, look for the machine-readable part
of the response — the code, the extensions, the errno, the status — before concluding that the
endpoint is opaque.

### L-HARNESS-ROBUST — a harness must survive a transient network failure, and must never turn one into a verdict

A harness that was **21/21 PASS** an hour earlier failed on re-verification with a
`ValueError: not enough values to unpack (expected 3, got 2)` — because the helper returned a
2-tuple on its failure path and a 3-tuple on its success path, and one JWKS fetch came back
empty because the DNS on that box is flaky. The run died mid-report, leaving a log that ended
in the middle of a table: **a partial log that looks like a partial result.**

Three rules, all learned from that:

1. **Every helper returns the SAME shape on every path.** A function that returns
   `(kid, fp, modulus)` on success must return `(None, None, None)` on failure — never a
   shorter tuple. Unpack errors in a harness are always a shape bug, and they hide behind a
   network error that triggers them.
2. **Retry the fetch, and treat an exhausted retry as a MISSING measurement.** A transient
   failure must never be recorded as "the realm has no key", "the artefact is not served" or
   "the endpoint is closed". Record it as missing, and **make the check that depends on it
   FAIL** — a partial measurement must never be able to masquerade as a clean one.
   ```python
   # a missing measurement must be visible in the verdict, not absorbed by it
   missing = [h for h in HOSTS if not measured.get(h)]
   check('...', len(pks) == 1 and not missing,
         '%d measurement(s) missing -> %s' % (len(missing), ', '.join(missing)))
   ```
3. **Re-run every harness before you file.** A harness that only ever passed once has not been
   tested against failure. The re-run is what found this.

And the corollary for the evidence itself: **the numbers did not change** — the same five
fingerprints came back — so the *finding* was sound and the *harness* was not. Those are
different things, and only the re-run tells you which one broke.

### L-NEWHOST — the unreported host is found by harvesting the corpus, but filter by the LABEL

The single most productive move in a long hunt is to take **every hostname the project has
ever touched** and ask which of them no report names. The corpus (JS bundles, notes,
reports, logs) is 10 MB+ of text and it yields **55,279** in-scope hostnames — of which
**almost all are noise**: customer placeholder tenants (`*.shared.dih.telekom.com` answers
"T-Systems Connect & Integrate"), IoT device names (`*.ram.m2m.telekom.com`), random ids,
and test rigs.

Filter **by the label**, not by the whole name:

```python
PLATFORM = set("""admin api auth account billing build cloud cms console container control
dashboard db deploy devops dns docs edge enterprise envoy file firewall gateway grafana git
gitlab harbor identity idm infra jenkins jira k8s kafka keycloak kibana kubernetes logs mail
monitoring n8n nginx oauth portal prometheus proxy registry repo reports secret security
server service sso storage support swagger vault velocity vpn webhook wiki workflow""".split())
def is_platform(host):
    return any(label in PLATFORM for label in host.lower().split('.')[:-1])
```

That takes 55,279 → **2,343** platform-shaped → **128 live and unreported** after probing.
Those 128 are a short list of genuinely fresh surfaces — and it is where a fresh *Kibana*,
two *Jira* instances, a *Harbor*, a *Grafana*, an *n8n* and a *log server* came from, all of
which then had to be closed one by one with a control.

Then: **every platform product has its own unauthenticated surface**, and a 403 on `/` says
nothing about it. Probe the product's own API paths — `/api/status` (Kibana),
`/rest/api/2/serverInfo` (Jira), `/api/v2.0/systeminfo` (Harbor), `/api/health`
(Grafana) — and keep the control path of the same shape, because an ingress catch-all 403
is not the product's answer.

### L-SIBLINGNAME — a host that differs from a reported one by ONE label may still be a DIFFERENT server

`5g-slicing.telekom.net` looked like the eleventh instance of a reported defect class whose
list ended at `tua.5g-slicing.telekom.net`. It was not: the two names resolve to
**disjoint address sets** (`35.158.82.131`/`63.178.86.66` vs `18.185.58.35`/`3.120.160.249`),
so it is a separate deployment and a genuine new instance.

**Never assume a near-miss hostname is the same asset — compare the DNS.** One `doh()` call
decides whether a report is a new finding or a duplicate, and it is much cheaper than
drafting the report and withdrawing it later (which happened this session with report 260).

### L-PKCE — a malformed PKCE challenge makes `/authorize` answer 302 with an ERROR redirect

The console's authorization request with a fake `code_challenge` came back:

```
HTTP/1.1 302 Found
Location: https://…/auth/admin/master/console/?error=invalid_request&error_description=Invalid+parameter%3A+code_challenge&state=…
```

That is a 302 to the right place and it **looks** like a live flow. It is an error redirect.
With a real base64url SHA-256 challenge the same request returns **200** with the sign-in
page and its username/password fields.

Always use a well-formed challenge (`base64.urlsafe_b64encode(sha256(verifier))`, `.rstrip('=')`),
and read the `Location` for `error=` before believing a 302.

### L-HEURISTIC-LANG — a heuristic that greps for an English word gives a false NEGATIVE on a German page

"Does this page contain the word *registration*?" returned **True** on the English `master`
realm and **False** on the German `fivegslice` realm — and **True for a client that cannot
exist too**, which is the real tell. The measurement was meaningless.

**Compare the same request against a control** rather than matching a word. A heuristic that
fires on the control is a detector, not a signal.

### L-TENANTECHO — a tenant parameter that is echoed into the page is not a cross-tenant leak

The docs platform is multi-tenant (`?orgId=`, `/branding/:orgId/`, `&vendorId=`). The
responses differed by ~30 bytes between `orgId=deutsche-telekom`, `orgId=vonage` and
`orgId=<a tenant that cannot exist>` — **the same way in all three cases**, because the
value is simply echoed into the SSR payload.

The test that settles it: **the non-existent tenant must differ the same way.** It did
(only the echo), the title never changed, the spec endpoint 404'd for every `vendorId`,
and there was no timing difference at all → the server never fetched the value → no
cross-tenant access and no SSRF.

### L-REG-INCONCLUSIVE — the registration endpoint answering the same page for a real and a fake client proves nothing

`/realms/<r>/protocol/openid-connect/registrations?client_id=account` and the same request
with `client_id=zz-not-a-client` returned **byte-identical 400 login pages**. There is no
signal there in either direction.

**Record it as inconclusive and move on.** An inconclusive measurement that is written up
as a finding is worse than no measurement, because a triager will check it.

### L-CATALOGUE-LIMIT — the whole listing is one request

A paginated catalogue that answers `{"page":1,"total":22,"limit":6}` and needs 22 pages of
6 items returns **everything** in one call: `?limit=100` → 19,332 bytes, 22 subgroups, 59
product entries.

Before walking a listing page by page, try the page-size parameter (`limit`, `per_page`,
`pageSize`, `size`). It turns a 22-request crawl into one, and it reveals the true size of
the exposure — which is exactly the number a report needs.

And the parameter that used to be a bypass may no longer be one: here `?showUnexposed=true`
returned **less** than the plain listing, because the catalogue had simply become fully
public.

### L-DIFFERENTIAL-ORACLE — a differential is only an oracle when the two answers mean DIFFERENT THINGS

This session a 403/404 split looked like a route-table oracle for a Spring Boot service:

```
403  /api/v1/products        135 B  application/json
403  /api/v1/customers       135 B  application/json
403  /api/zz9k7v3-not-a-path 520 B  text/html      <- THE CONTROL, also 403
404  /swagger-ui.html        111 B  application/problem+json
```

The inference "403 = the route exists, 404 = it does not" **was wrong**. The control — a path
that cannot exist — also answers 403. The only difference between the two 403s is the
**body**: the app's own security filter answers with a 135-byte JSON problem, while the
**edge** answers with a 520-byte nginx HTML page. So the split is a **path-prefix filter**
("does this URL start with `/api/`?"), not route existence. One control killed it.

**The rule:** before you read a differential as an oracle, ask **what each answer would be
if the thing you are testing did not exist**. If both answers are the same shape, the
difference is a filter and not a signal.

Two more shapes of the same mistake, both caught this session:

* **The tenant echo.** A multi-tenant page answered ~30 bytes differently for
  `?orgId=deutsche-telekom`, `?orgId=vonage` and `?orgId=<a tenant that cannot exist>` —
  **the same way in all three**, because the value is echoed. Compare against the
  non-existent tenant, not against the page you like.
* **The content heuristic.** "Does this page contain the word *registration*?" was True on an
  English realm and False on a German one, and True for a client that cannot exist too.
  A heuristic that fires on the control is a detector, not a signal.

And the positive form, which is the one worth aiming for: a differential is an oracle when
the two answers **carry different meanings**. `invalid_grant` vs `invalid_client` vs
`unauthorized_client` on one token endpoint is an oracle because each value *means* something
about the server's decision. A status code vs a different status code usually is not.

### L-BUILDFARG — a secret passed to a build as an ARG is baked into the image, and the HISTORY says so

The layer scan found the private key; the **image config** found the root cause:

```
ARG SSH_KEY_FILE
ARG PUB_SSH_KEY_FILE
ARG DEPLOYMENT_REPO
COPY SSH/ssh_key_ceremony-deployment-2023-11-24-32744 /root/.ssh/id_ed25519
COPY SSH/ssh_key_ceremony-deployment-2023-11-24-32744.pub /root/.ssh/id_ed25519.pub
```

and **no later step removes it**. A build ARG is not a secret channel — it lands in the
image config, in the layer and in the registry's stored blobs. **Read the image config's
`history`, not only the layers**: the `COPY`/`ARG` lines are the remediation, and they tell
the maintainer exactly what to change (a BuildKit `--mount=type=secret`, or a removal in the
same `RUN` layer).

Two registry-format traps on the way:
* the manifest format depends on the **Accept header** — Quay serves a **v1** view
  (`fsLayers[].blobSum`, and the image config inside `history[0].v1Compatibility`) with one
  Accept and a **v2** view (`layers[].digest`, a separate `config` blob) with another, and
  the two lists do **not** agree;
* the blob endpoint **302s to the object store**, so a fetch that does not follow the
  redirect gets the redirect page instead of the blob — and a v1 manifest's config is not
  reachable as a blob at all.

### L-KEYCOMMENT — the comment on an SSH key can be a hard-coded label and proves nothing

The key's comment was `scontain.ceo@gmail.com`, which reads like the personal key of a
named individual — and the first candidate report said exactly that. The image's own
generator script says otherwise:

```bash
ssh-keygen -t ed25519 -C "scontain.ceo@gmail.com" -f "$key_file" -N ""
```

The comment is a **constant applied to every key the script generates**. The key was a
per-ceremony **deploy key**, not a person's account key, and the claim about "a named
individual's identity" had to be struck out. **Read the generator, not the comment.**

### L-EXPIRED-CERT — a published private key is not automatically a live credential

The same layer also carried `server_key.pem` and two certificates. Checking their validity
windows changed the finding:

* `CN=ceremony.scone.cloud` (Let's Encrypt R3) — expired **2023-12-11**;
* `CN=cas-init-operator` (self-signed) — expired **2024-09-05**.

So the key material is published, but **these two authenticate to nothing today**. The
honest severity came from the measurement: `C:L` for the SSH key whose trust target's state
cannot be established, `I:N` because nothing was written, and an explicit note that the two
certificates are expired. Claiming "live TLS credential" would have been the kind of
overclaim that gets the whole report closed.

And the **same discipline applies to the target of the SSH key**: the repository it names
answers 404, so the key's registration state is **unknown**, not "live". Say exactly that,
and say that the key was never used.

### L-UPSTREAM-DEFAULT — a "secret" that is also published upstream is a default, not a secret

The same image held `export DCAP_KEY="aecd5ebb…"` and a `subscription_key`. The first
candidate reported them as live secrets. They are **an upstream public default**:
`scontain/SH` publishes `DEFAULT_DCAP_KEY="aecd5ebb682346028d60c36131eb2d92"` in
`master/5.8.0-rc.26/kubectl-provision`, the same constant appears across **33** upstream
releases, upstream's own script prints *"No DCAP API Key specified! Using default — this is
not recommended for production!"*, and upstream later replaced it with all zeros.

The tell is the **inference**: the candidate read "byte-identical in two images" as "this is
the shared deployment secret". Identical across two images **and** across 33 upstream
releases is the signature of a **default**. **Always look for the value in the upstream
project before calling it a secret** — and look for it in the *published source*, not only
in the artefact.

### L-UNLISTED — compare the catalogue with the content endpoints

The registry's public catalogue listed **4,400** repositories and the `osc/` namespace was
**not among them**, yet:

```
/v2/<repo>/manifests/latest   -> 200, 43 layers
/v2/<repo>/blobs/<digest>     -> 200
/v2/<repo-that-cannot-exist>  -> 401
```

So the registry hides a repository from its listing while serving its manifest and every
one of its blobs to an anonymous caller. **A listing is not an access-control boundary** —
always compare the catalogue against the content endpoints, and treat "absent from the list
but downloadable" as its own finding (here: an inconsistent access control, CWE-284).

### L-VERIFY-THEN-BELIEVE — an agent's candidate is a hypothesis, and the adversarial verdict can be wrong too

This session's workflow produced a candidate with an internally inconsistent severity
("Medium - CVSS 3.1 … = 7.1", where 7.1 is High and the stated vector computes to 8.2), and
claimed a named individual owned the key. The adversarial verifier caught a **second**
error in the opposite direction — it refuted the *DCAP* half of the claim by finding the
upstream default — and a third agent independently reproduced the surviving half from a
clean session.

**The only thing that settled it was reading the artefacts myself**: the generator script
(comment), the certificate validity windows, the upstream default, and the target's 404.
The lesson cuts both ways — the agents' work was valuable and the verification phase caught
a false claim — but **the report may only cite measurements this project made itself**.

## Method lessons — 2026-11-20 (whole-scope SQLi / XSS / smuggling sweep)

_First seen on the page p1_unauth_recon_agent._

### Sweep the classes with ZERO coverage, not the ones with forty reports

A class-coverage tally over the whole report corpus (213 files, matched on the file
NAME, not the leading number) showed **DOM XSS: 0 reports, SQLi: 0 reports** while
BAC had 131. The zero is the signal: those classes were named in the brief and never
produced a report. Two classes that had never been touched at all — request smuggling
and the LFI/traversal family — were worth more than another day on the crowded ones.

### A parameter-name sweep needs no discovered parameter; a value sweep does

LFI was the only class that could be swept blind across 1,140 hosts, because the
**parameter name is guessable** (`file`, `path`, `page`, `template`, `include`, `doc`,
`document`, `load`) and the **signal is a differential** against a control value that
cannot exist. SQLi and XSS need a parameter that the application actually reads, so
they need a harvested URL set first.

Harvesting that set when the archive APIs are unreachable: gau and waybackurls both
return nothing here (web.archive.org is not reachable from this egress), so the parameter
set came from the ACTIVE crawl (katana with `-jc` over the app-like hosts) merged with the
local corpora — 2,699 parameterised URLs over 62 hosts. **Check whether the archive
providers are reachable before you spend a pass on them.**

### Reflection is a filter for SQLi, not for DOM XSS

A DOM XSS sink can be fed by `location.hash` and never reach the server, so a
server-side reflection triage cannot see it. But for **SQLi** the reflection triage is
exactly the right first filter: a parameter that is not reflected cannot be injected,
because the value never reaches a statement. 4,210 (url, parameter) pairs were tested
with a marker; 318 reflected; the SQLi grid then ran on those 318 only, which is small
enough to be exhaustive and to read every result.

### Pair every claim with a control that cannot exist

The rule that saved this sweep, repeatedly:
  * a path that cannot exist, on the same host, for "this route is gated";
  * a parameter value that cannot exist, for "this field is not read";
  * a same-length different marker, for "this is an echo, not a result";
  * the smuggled request on its own, for "this is a desync, not a rejection".

Every one of those controls caught a detector that was otherwise manufacturing
candidates. A sweep without controls is a generator of plausible-looking noise.

### Read the error body before scoring the differential

The 500-on-quote lead resolved into "Invalid module name" — a validator doing its job.
The 404-on-quote lead resolved into "no results for this page" — a pagination parameter.
The right first move on any odd status is to read the body and compare it with the
impossible-value control, which takes one request and settles it.

### A public product API is worth its own pass even when the front door is closed

Three products in the untouched set were worth more than the whole parameter sweep:
a **Matomo** analytics instance (visitor IPs in the store; the API answered 401 to every
method, and its own login page shipped an `anonymous` token that unlocked nothing), a
**ServiceNow** instance (every table API 401, the `sysparm_processor` dispatch 302 to
login), and the **Eightfold/PCS-X** applicant-tracking system behind growthhub, whose
route table was recovered from the bundle — including the client-supplied `domain`
tenant selector and a Solr-backed job search whose filter field names turned out to be
an allowlist of four. A bundle read is how you find the identifiers the client chooses;
no blind sweep finds those.

### Recover a file you overwrote from the transcripts, not from the base

`Copy-Item $src $dst` where `$dst` was the skill file and `$src` a lessons file
**replaced** the skill instead of appending to it. The recovery path that worked:
`~/.claude/file-history` holds an exact copy of a file as it stood before each Edit/Write
(snapshots are named by a hash, newest by mtime, identifiable by the YAML `name:` in the
first lines), and the session transcripts hold every append as a shell command. Start
from the newest snapshot, replay only the operations dated after it, and identify the
file by front matter — loose body markers match other skills. `skills.zip` is an OLD
export and is the wrong base.

## General lessons (2026-11-23 — the roaming estate: one customer appliance, five management surfaces)

_First seen on the page p1_unauth_recon_agent._

### L-PREFILLED-LOGIN-FIELD — a form rendered with the account filled in has published that account

A login page that renders `<input type="email" value="someone@corp.example"/>` to an anonymous
visitor publishes the account identity: the person's name, their mailbox, and (read the copy) the
account's **role**. The hard-coded `useState("<email>")` in the public bundle corroborates it. This
is CWE-200/CWE-359 with a concrete target, and it pairs with a bounded credential check whose
negative is reported honestly — the identity is public; the password is not.

**Read the server-rendered HTML of every unauthenticated page, not only the bundle.**

### L-CLEARTEXT-FIRST-CLASS-DOOR — measure three separate facts before filing a cleartext finding

1. Is `http://` a full front door (same status, same length, same body as https://), or does it
   redirect? 2. Is `Strict-Transport-Security` present? Absent ⇒ no browser upgrades the URL, so
   the cleartext path is reachable by a link. 3. Is the **cookie** `Secure`? If it is, do **not**
claim a session downgrade — claim the *credential* crossing the wire, and say the cookie was found
`Secure`. Overclaiming one and under-stating the other is how a cleartext report gets closed.

### L-TIMING-NEEDS-A-HASH — no separation, no claim

A timing measurement proves the server reads a secret only if the malformed request is measurably
cheaper than the well-formed one (the latter triggers the password hash). If both cost the same,
the timing proves nothing — report that as a negative and claim only the transport.

### L-WHERE-THE-ID-COMES-FROM — "the endpoint takes an id" is NOT a BOLA

Read the client's own call first. If the body carries only `{state}` and no identifier, the server
binds the user from the session and **there is no cross-user write to make** — appending
`?userId=…` tests a parameter the server never reads and yields a "closed" that is closed for the
wrong reason. The BOLA question is *where does the server get the principal*, not *does the
endpoint accept an identifier*.

### L-401-IS-THE-BASELINE — the control path must answer identically

`401` on a path that **cannot exist** proves `401` is the API's baseline, and a `200` on one
specific path is then a genuine anonymous read rather than a filter artefact. Conversely `404` for
a nonexistent path while the real routes answer `403` proves the route is mounted. Keep the
control in the harness, printed next to the real answer.

### L-APP-HARDCODES-ITS-REDIRECT-URI — put the parameter on the APP endpoint, and try ten names

The `Location` of an OIDC entry point is already an absolute IdP URL; appending `?redirect_uri=…`
to *that* sends the parameter to the IdP, not to the app, and every answer looks like "the app
ignored it". The request must be `GET /api/auth/oidc/login?redirect_uri=…`. Then try
`redirect_uri, returnTo, return_to, callback, redirect, url, continue, target, dest, next` — the
negative ("the app hard-codes its own redirect_uri; ten names changed nothing") is a reportable
result that closes the finding.

### L-ALL-CHUNKS-NOT-ONE-PAGE — the landing page's bundle is not the route table

SPAs load route chunks lazily. The login page's chunks named 2 endpoints; a crawler
(`katana -jc -jsl`) found the rest — the whole app was 5 endpoints. Read **every** chunk the
crawler found, not the ones the landing page happens to load.

### L-CUSTOMER-PREMISE-IS-NOT-OUT-OF-SCOPE — and the dynamic address is a fingerprint

A `*.telekom.net` hostname CNAMEd onto a customer dynamic-DNS record (`myfritz.net`, TTL 60 s) is
in scope by the hostname; the remediation owner is the customer, so say so. **Do not claim a
takeover** — the record resolves to a live address; the honest claim is the dependency observation
plus the fix (an authenticating control in front of the management surfaces). And the shared CNAME
is a *fingerprint*: every hostname pointing at it is the same appliance, which is how a five-host
slice got mapped in one pass. Different products on one appliance are **different remediation
owners** — file them separately.

### L-ECHOED-PARAMETER-VS-TERMINAL-REDIRECT — an echoed parameter is a lead, not a finding

A redirect flaw needs the parameter honoured **where the browser is sent onward**. An IdP that
copies your `redirect_to` into the request it forwards upstream has echoed a string — and the
upstream usually ignores it. The decisive test is the **terminal redirect**: create the flow
(`GET /auth/v1/authorize?provider=…&redirect_to=<attacker>` → note which parameter carries the
attacker's host), then consume it with a **fake code**
(`GET /auth/v1/callback?code=<fake>&state=<that state>`) and compare three answers — the
attacker's flow, the site's own flow, and a random state (the control). Here the attacker's
flow terminated on the **site's own URL**, exactly like the site's own flow, while the random
state answered `bad_oauth_state` — the server **falls back to SITE_URL**, so there is no code
interception and no open redirect.

**Trace an echoed parameter to the terminal redirect before writing anything.**

### L-SIGNUP-TRANSACTION-ROLLS-BACK — three answers prove a failed signup created NO account

When a signup fails *after* it probably inserted the user (a mailer that cannot send the
confirmation is the classic case), three cheap probes settle whether an account exists: the
**second** signup for the same address ("already registered" ⇒ it committed); the **password
grant** (`email_not_confirmed` ⇒ the user exists but is unconfirmed; `invalid_credentials` ⇒
**no user was committed**); and a **deliverable mailbox** (the confirmation arrives ⇒ the flow
works end to end). An API that answers `invalid_credentials` for a freshly "signed-up"
address proves the **transaction rolled back** — the account is never created and no session
is reachable by signing up. That upgrades a weak "we could not sign up" into a firm "no
account is ever created", and it stops a later session re-running the same dead end.

**Use a real, deliverable mailbox (mail.tm, mail.gw), not a disposable provider whose domain
may be on a blocklist** — the two produce completely different answers, and the difference
decides the finding.

### L-FORGED-JWT — the control is a garbage token, and the secret list is short on purpose

To test whether an API's JWT secret is weak, sign `{"role":"service_role"}` with a list of
well-known secrets and send it. **The control is a garbage token, and it must produce the same
refusal** (`PGRST301 "None of the keys was able to decode the JWT"`) as every forged token.
A different answer for the garbage token would mean the refusal is about something else. 27
candidates is enough to close the class: a Supabase instance whose secret is one of the
well-known values would have been found by the first three.

### L-403-IS-A-PATH-RULE — a 403 on every path is not "nothing here"

A host that answers 403/404 on every path you try is a **path rule in front of something**,
not an empty host. The productive follow-ups: look for the **siblings of the family** (they
often reveal the real service by their redirect); read the 403 body; try the paths the product
actually uses (`/realms/<realm>/.well-known/openid-configuration` for a Keycloak, not `/`);
and check the control — if a path that cannot exist answers identically, the refusal is a
blanket answer, not a per-route decision.

### L-SELF-REGISTRATION-NEEDS-THE-CLIENTS-OWN-REDIRECT-URI

Testing self-registration with a **foreign** `redirect_uri` answers `400`, which reads like
"registration refused" and tells you nothing — the endpoint requires the client's OWN
registered `redirect_uri`. With the right one, `We are sorry... Registration not allowed` is
a real policy answer, and a rendered `kc-form-register` means registration is ON. (The
account REST API's `401` is a session requirement, not the registration path — the console
builds its registration URL in JS.)

### L-PLACEHOLDER-CREDENTIALS — read the VALUE before calling it a credential

A public bucket can hold a credential-SHAPED string that is a literal placeholder
(`access_key="your ak"`, `project_id="projectID"`). Read the value before naming it a
credential, check the surrounding file for template markers, and for a key archive read the
ENTRY TAGS, never the key material — a Java `.jks` tag of 1 is a private key and 2 is a
trusted certificate, so a `client.truststore.jks` with only tag-2 entries is public CA
material, not a secret.

### L-REFRESH-THE-BASELINE — a passive harvest goes stale, and the diff is the work list

Re-run the enumeration and **diff it against the baseline**: filter to scope FIRST, then
diff, then resolve with DoH (the box's DNS is flaky). The diff is what turns a stale list
into a work list — and the baseline file must be kept, because it is what makes the next
session cheap.

### L-PROBE-THE-PATH-PREFIX — an IdP behind a prefix looks DEAD

A Keycloak published under a path prefix answers `404` for every realm path at the root, so it
reads as dead. One instance of the `admin-cli`-ROPC class was missed for exactly that reason
and was live at **`/auth`** with two public realms and a public administration console.

**Always probe these prefixes on a host that looks like an identity provider:**
`''  /auth  /keycloak  /realms  /sso  /id  /iam  /oauth` — and the discovery path under each.
The prefix is **per deployment**, so a census that only probes the root is incomplete.

### L-A-200-IS-NOT-A-DISCOVERY-DOCUMENT — check the body, not the status

A catch-all SPA answers **200 for every path**, so a realm census built on the status code
counts every invented realm name as public. The tell is the body: a discovery document has an
`issuer` field (matching the host), a catch-all does not. **200 *and* an issuer in the body**
is the rule.

### L-A-GATEWAY'S-REDIRECT-IS-A-POINTER — the consumer names the real IdP

When an IdP is only reachable through a gateway, the gateway's authorization request names it —
its `Location`, its `issuer`, its `client_id`. Two OAuth gateways that 303 everything to
`/oauth/authorize` revealed an IdP (and its path prefix) that guessing never would have. **The
client of an IdP is the cheapest way to find the IdP.**

<!-- 2026-11-24 lessons: the fresh-enumeration sweep (a whole new host list, 326 titles) -->

### L-SWEEP-THE-NEW-HOST-LIST-THREE-WAYS — one probe per class, not one per host

A fresh enumeration (subfinder → scope filter → diff against the baseline → DoH → httpx) can
yield hundreds of live hosts that no earlier session has seen. One probe per class over the
whole list finds more than a hand-picked tour, and it costs minutes:

| the class | the one probe | what it finds |
|---|---|---|
| identity providers | `/.well-known/openid-configuration` (the root!) **and** `/realms/<r>/.well-known/openid-configuration` under 8 prefixes | every OIDC provider, Keycloak or not — the root form finds the ones that are **not** Keycloak |
| cleartext | `GET http://host/` (port 80) — a 200 that is not a redirect to https | a login or an app served in the clear (report 286's class) |
| contract disclosure | `GET /openapi.json`, `/swagger.json`, `/api-docs` | the whole API map of a FastAPI/Spring service |
| exposed services | `/api/v5/status` (EMQX), `/+CSCOE+/logon.html` (Cisco ASA), `/bin/querybuilder.json` (AEM), `/v1/metrics` (OTEL) | the classic exposed panels |

Three rules that decide the output:

* **the root discovery document and the `/realms/` one are different surveys.** A Keycloak
  at a path prefix answers only the second; a Spring Authorization Server / ZITADEL / BoxyHQ
  answers only the first. Sweeping only one shape misses half the estate.
* **a 200 is not a discovery document** — check for the `issuer` in the body (see
  L-A-200-IS-NOT-A-DISCOVERY-DOCUMENT).
* **a 307 is a route; a 404 is not** (see L-A-307-IS-A-ROUTE).

### L-AN-OPENAPI-SPEC-NAMES-ROUTES-NO-GUESS-FINDER-DID — read it before you probe

A FastAPI service that publishes `/openapi.json` gives you the **exact route table, every
parameter and every id-taking shape** — and, crucially, the **security model**: which
operations carry `security` and which do not. One 26 KB spec turned "36 unknown routes" into
a precise attack surface (thread/element/file ids = BOLA shapes; `/auth/header` = a header
auth that might trust a client-supplied identity; `/auth/jwt` = the session-minting endpoint).

Then read the **open-source framework's source** if the app is built on one. A Chainlit app's
entire authentication contract — the session cookie's attributes, the CSRF exposure of
`POST /set-session-cookie`, the exact construction of the OAuth redirect — lives in the
framework's `server.py`, not in the app's bundle. Fetching it turns an inference into citable
evidence.

### L-A-THE-APP-MAY-BE-AN-OPEN-SOURCE-FRAMEWORK — name it, then read it

When the bundle names a framework's client API (`stickyCookie`, `jwtAuth`, `headerAuth`,
`passwordAuth` → Chainlit; `scale-*` components → the Sveltia scale kit; `cid`/`pocopilot`
→ an OpenID product), the framework's own source is the fastest route to the app's real
authentication behaviour — and it is public. Do that **before** guessing at the app's logic:
it answers "is the session cookie validated?", "is there CSRF protection?", "where does the
post-login redirect point?" without a single request.

### L-THE-DIFFERENCE-BETWEEN-A-DEV-AND-A-PRODUCTION-SIBLING

A host found by the enumeration is often the **test** deployment of a family whose **production**
sibling has a different name (`test.pulsechat.telekom.net` ↔ `pulsechat.telekom.net`). The
production sibling is where a finding counts, and it is often **not** in the enumeration
(it is in the older baseline). **Always try the production form of the name** before you write
a report about a dev host — and note that the two can differ: the test deployment redirected
to a **preprod** origin, the production one to the default App Service hostname.

## General lessons — 2026-11-24 (the credential-in-a-bundle session)

_First seen on the page p1_unauth_recon_agent._

### L-LIBDEFAULTS-ARE-THE-CREDENTIAL — a design-system package is a credential-distribution channel

Two live credentials in one session were **not** the app's own configuration. They were the
**defaults of a published internal library**, inlined into the bundle next to an accessor:

```js
const c2 = "https://…/telemetry",
      f2 = "pk_2fa5bb98…";                       // the credential
function m2(){ return globalThis?.__ODS_TELEMETRY_ENDPOINT__ || c2 }
function g2(){ return globalThis?.__ODS_TELEMETRY_API_KEY__ || f2 }
```

The app **never sets the override**, so the defaults win. When a bundle carries a
credential-shaped literal, ask:

1. **Is it a default of a library?** Look for the neighbouring `const …="…"` pair and the
   `globalThis?.__X__ || default` accessor. If the override variable is never set anywhere in
   the app (check the HTML shell for an inline script, and the bundle for the assignment),
   the default **is** the configuration.
2. **Whose environment does the default point at?** A `dev.`/`stage.`/`localhost` default in a
   production bundle is an environment mix — the app is calling a non-production service.
3. **Whose environment does the credential belong to?** The same credential may be accepted
   by the dev collector and refused by the production one (or the reverse). That tells you
   both that the credential is live **and** which environment it is scoped to.

The blast radius of such a finding is "every app that embeds the library", which is bigger
than the app you found it in — but only the app you can demonstrate may be claimed.

### L-CRED-LADDER — the status ladder is what separates a shape from a credential

| request | answer | proves |
|---|---|---|
| no credential | `401` | the endpoint is gated |
| a wrong credential | `403` | the answer is key-dependent |
| the credential from the bundle | `2xx` | **it is live** |

Three requests. A report that says "the bundle contains a key" without the ladder is
asserting a shape, not a finding.

### L-SCOPE-THE-GRANT — the grant sets the severity, so measure it

For every published credential, measure: **live** (the ladder), **read-only** (write probes
with an empty body — `403 "Read-only key"` vs `404 Cannot PUT /path` vs `2xx`), **environment
-scoped** (the same credential against the sibling environment), and **resource-bounded**
(the other resources on the same API). Then scan **what the read returns** with counts
only. A credential that reads one content corpus with no secrets and no PII is `C:L`; the
same credential on an admin resource with user records is not.

### L-CONTENT-LENGTH — a truncated download is not an absence of findings

A credential sat at offset ~5.4 MB of a **5.5 MB** bundle; a 400 kB read made it look absent
and turned a positive finding into a series of plausible-looking negatives. Read the file
**whole**, **print its length** in the harness, and never report a regex miss as a negative
without checking the length first. The same applies to the *sibling* bundles: a chunk list
that came back empty because the pattern expected a leading `/` is a pattern bug, not an
absence.

### L-CROSSORIGIN-CORS-IS-THE-GATE — for a third-party API in the bundle, measure the CORS
before claiming egress

A production app that calls a third-party API with `withCredentials: true` looks like a
credential-egress finding until you read the preflight:

```
OPTIONS <third-party>  Origin: https://<the production origin>
  ACAO: <the production origin>  -> the browser WILL send the POST (and the credentials)
  (no ACAO)                      -> the browser BLOCKS it; nothing leaves
```

Both answers were observed in one session: the dev telemetry collector reflected **any**
origin, while the stage Gold Club API reflected **only** `http://localhost:3000`. The first
gave an integrity finding; the second **removed** the credential-egress claim that would
otherwise have been the headline.

### L-BROWSER-IS-THE-PROOF — when the app's behaviour is guarded by a client-side flag, prove
it with a browser, not with the minified source

A guard written as `!!(typeof process<"u" && process.env.NODE_ENV)` is **false** in a browser
(`"undefined" < "u"` is false), so a production build that relies on it silently runs the
"development" behaviour. Capture the real requests in a headless browser and count them —
that capture is citable evidence in a way a source reading is not.

## General lessons — 2026-11-24 (the CNAME-takeover sweep)

_First seen on the page p1_unauth_recon_agent._

### L-CLAIMABILITY-BEFORE-TAKEOVER — a dangling CNAME is not a takeover until you check the IDENTIFIER

A CNAME whose target no longer resolves is a **dangling DNS record**. It is a **takeover**
only if a third party can **register the resource at that name** — and for half the
providers, they cannot:

| provider | the identifier | claimable by a third party? |
|---|---|---|
| S3 bucket | the bucket name | **YES** |
| Heroku app | the app name | **YES** |
| Azure App Service | `<name>.azurewebsites.net` | **YES** |
| GitHub Pages | `<org>.github.io` | **YES** |
| Netlify | `<site>.netlify.app` | **YES** |
| Firebase Hosting | `<site>.firebaseapp.com` | **YES** |
| Elastic Beanstalk | `<name>.<region>.elasticbeanstalk.com` | **YES** |
| Shopify / Atlassian / Bitbucket / Pantheon / Ghost / Surge | the site name | **YES** |
| **AWS ELB / ALB** | `<name>-<generated id>.elb.amazonaws.com` | **NO — the id is generated and never reissued** |
| **CloudFront** | `d<hash>.cloudfront.net` | **NO — the hash is server-generated** |
| **AWS API Gateway** | `d<id>.execute-api.<region>.amazonaws.com` | **NO** |

So the sweep must **classify** each dangling record, not count it. In this sweep: 215 pairs,
7 dangling candidates, **0 claimable** — the honest outcome, and the reason the class is
closed rather than reported. A "takeover" claim on a provider-generated identifier is the
classic false positive of this bug class.

### L-TWO-RESOLVERS — one resolver's NXDOMAIN can be a glitch

Before declaring a target dead, confirm with **two** resolvers (e.g. Cloudflare DoH and
dns.google). A dead target is `NOERROR` with **no answer** (the name exists, the resource
does not) or `NXDOMAIN` (the name is gone) — and a single resolver's answer is not proof.
On a box whose own resolver is unreliable (this one), DoH is mandatory, and the *second*
DoH provider is what makes the "the resource is gone" claim safe.

### L-PARALLELISE-THE-SWEEP — a serial DNS sweep never finishes

215 pairs × one DoH resolution each × a 12 s timeout = an hour of wall clock and no result.
The same sweep with **12 threads and an 8 s timeout** finishes in minutes. Do the
resolution phase in parallel first (one task per **distinct** target, not per pair), then
the HTTP fingerprint phase only on the targets that resolved.

### L-STALE-RECORDS-LEAK-THE-ACCOUNT-ID — the residue of a dangling record

A dangling CNAME to `frontend-alb-16708360.eu-central-1.elb.amazonaws.com` publishes the
**AWS account id** in clear text, plus the internal load-balancer naming convention and the
region. That is **informational** (an account id is not a credential), but it is worth
recording: it tells an attacker how many accounts and regions the estate spans and how the
infrastructure is named — and it is a cheap way to enumerate the estate's AWS footprint from
public DNS alone.

### L-PUBLISHED-PACKAGE-IS-A-DEPLOYMENT-MAP -- read the vendor's own artifacts

Passive DNS and certificate transparency find what is **certified**. A published package
finds what is **deployed**, including the parts that never got a public certificate:

* `npm search @<org>` / `npm view <pkg> readme` -- the README names the auth endpoint, the
  plugin registry, the model gateway and the plugin marketplaces.
* The `package.json` `repository` field and the `homepage` field name the source host.
* **GitHub orgs**: `identity-iris-keycloak-charts` in the `telekom` org documented the whole
  Keycloak estate's own HAProxy deny-listener + admin-ingress pattern and named a realm
  (`rover`) that no realm sweep had found. The `values.yaml` defaults are the operator's
  own template.
* **Helm charts / docker-compose / terraform modules** shipped in the org's repos show the
  internal service names, ports and config keys.

Two rules: (a) **scope-check every host a README names**; (b) **the defaults in a chart are
usually placeholders** (`changeme`, `not_secure_pwd`) -- a placeholder default is not a
credential, and a report that claims it is gets closed. But the chart's *structure* is
still a map: which realm is exposed, which ingress is denied, which client has which grant.

### L-CLAIMABILITY-BEFORE-TAKEOVER -- a dangling CNAME is only a takeover if the id is user-chosen

A dangling CNAME to a cloud provider is **not** a finding by itself. The resource
identifier at the target must be **user-chosen** for the record to be claimable:

* **CLAIMABLE:** S3 bucket names, Heroku app names, Azure apps/sites, GitHub Pages repos,
  Netlify sites, Firebase projects, Elastic Beanstalk apps, Shopify, Atlassian.
* **NOT CLAIMABLE:** an AWS ELB's numeric id (`frontend-alb-16708360`), a CloudFront
  distribution hash, an API Gateway id, a GCP project number.

Sweep the estate, find the dangling ones, then **classify each target's identifier** before
writing a word. In this estate: 215 CNAME pairs, 150 distinct targets, 7 dangling
candidates, 6 confirmed dead with two resolvers -- and **0 claimable**. The honest report is
"0 takeovers; the residue is five AWS account ids in public DNS". Recording that negative is
worth more than a false positive: it stops the next session from re-sweeping and from filing
a takeover that will be closed as N/A.

### L-THE-VENDORS-OWN-CHART-IS-A-MAP-OF-THE-ESTATE-IDENTITY-LAYER

The published Helm charts of a large platform name its realms, its client ids, its
internal hosts and its deny-rule pattern -- and they are on GitHub before they are in the
program's scope list. In one hunt, `gateway-kong-charts` and `identity-iris-hydra-charts`
named the realms (`rover`, `default`, `team-default`) with their **nids**, and the
`kong-plugin-jwt-keycloak` source showed the JWT validator's rules (including that it
**never checks `aud`**).

Read a target's own charts, values.yaml and templates the way you read its bundles: the
hosts, the realms, the admin-ingress pattern and the credentials are all in them. A
`values.yaml` that says `password: changeme` is a placeholder -- but the *structure*
around it (which realm is exposed, which ingress is denied, which client has which grant)
is the roadmap.

### L-MAKE-THE-PUBLISHED-ITEMS-ANSWER

The catalogue pattern generalises past DNS: **a published inventory, a published
directory, a published map of anything** is only a list until you make its entries
behave differently from non-entries. Then, if the target is multi-tenant, compare the
same request on **two tenants of different customers**: identical behaviour means the
tenant boundary does not exist, and that is a finding a triager can act on.

### L-THE-GRANT-MATRIX-OF-A-REALM

When you find a realm (a Keycloak, a Hydra, an Ory), **read its discovery document for
the grant list and the client inventory** and then run the matrix. Three things it hands
you that nothing else does:

1. **`scopes_supported` leaks the service-account inventory.** A realm that lists
   `dih-sa-prod-<tenant>-<hash>-cs` and `dih-ca-TEST-<hash>-cs` publishes its own M2M
   identities -- and a **test identity in production** is worth a note on its own.
2. **`token_endpoint_auth_methods_supported` without "none"** means every client needs
   authentication -- which tells you, before a single request, that the public-client
   path is the only interesting one.
3. **The HS256 entry in `id_token_signing_alg_values_supported`** is a standing
   invitation to run the alg-confusion test -- on the **IDP side** AND on the
   **jwt-bearer grant**, where the assertion is validated against the realm's own key.

And the **scope of the test matters**: the realm's own realm-list may be served by a
*tenant proxy* (`/api/swagger-ui/idp/1/`), which can be **WAF-blocked on some tenants and
open on others** -- so probe the proxy on several tenants before concluding that the
realm is unreachable. An edge control is not an auth verdict.

## RECON LESSONS — 2026-11-28 (an estate-wide sweep of 118,367 names)

_First seen on the page p1_unauth_recon_agent._

### L-CN-MAP -- the CNAME chain is a map of SHARED infrastructure, and it is where the fan-out is

Resolve with the CNAME chain, not just the address, and **group the hosts by their
CNAME target**. On one estate a single CNAME target carried **261 hosts** -- 261
separately permissioned objects behind one endpoint, each of them a separate finding
surface. **The next-largest targets were a shared load balancer (41), a shared ingress
(40) and a shared identity edge (39).**

**One CNAME target == N surfaces.** That is a better ratio than any wordlist.

### L-SCOPE-GATE-THE-LIVE-LIST -- a "live host list" built from DNS is not a live list

**72% of the resolved hosts on one estate were in an OUT-OF-SCOPE namespace** and were
therefore never a surface at all. The real in-scope live surface was **6,923 hosts**,
not 27,496. **Apply the scope filter to the RESOLVED SET, before it becomes a work
list** -- and put the gate **before the first request**, because a sweep will find an
out-of-scope host that is genuinely interesting (one did: a real Keycloak on
`*.reverse.open-telekom-cloud.com`), and **a discovered out-of-scope host is a host you
must not touch.**

### L-UDP-DNS-BEATS-DOH -- and the NXDOMAIN rule matters more than the speed

A DoH resolver answered **118,367 names at 4.3 names/second** -- **seven hours** -- because
every query opens a new TLS connection and a name that does not resolve costs three round
trips (the retry). **A single A-query over raw UDP to `1.1.1.1` answers in ~20 ms with no
handshake**, and the whole corpus resolved in **43 minutes**.

**THE RULE THAT MAKES IT FAST, AND IT IS THE PART PEOPLE GET WRONG:** a **clean NXDOMAIN
from every resolver is AUTHORITATIVE** -- four independent recursive resolvers agree the
name does not exist -- and it must **NOT** fall back to DoH. **Only a network error (a
timeout, a truncated answer, a malformed packet) means "I do not know", and *that* is what
falls back.** With the wrong rule every one of the ~85% dead names pays for a DoH round
trip.

### L-DEAD-HOST-SHORT-CIRCUIT -- stop at the first silent request on a host

A sweep that asks all N paths on every host costs **2N requests per host** (each with its
control), and a host whose TCP connection is accepted but never answers **burns the full
timeout on every one of them**. **Stop at the first request that gets no HTTP answer at
all** -- one request instead of 2N. **A dead host is a REACHABILITY FACT, not a security
verdict**: record it as unreachable, never as "safe".

### L-IDENTITY-PROVIDERS-HIDE-BEHIND-PATH-PREFIXES -- probe every prefix

On the same estate **half of the identity providers lived behind a path prefix** (`/auth`,
`/keycloak`), and every root-only probe in that hunt's history had missed them. Probe
`/`, `/auth`, `/keycloak`, `/kc`, `/idp`, `/sso`, `/oidc`, `/iam` -- and **ask the control
at EVERY prefix**, because a per-host catch-all test throws the whole host away.

### L-HARVEST-THE-ESTATES-OWN-CONFIGURATION -- IT FINDS HOSTS, NOT JUST CLIENT IDS

A **name-based inventory is blind to a namespace that appears only inside other hosts'
pages.** On one estate a **57-host namespace was missing from a 6 923-host live inventory
and from a 58-instance identity-provider fleet** -- and it was found by **harvesting the
client ids the estate publishes in its own `config.js`, portal bundles and swagger
initialisers**: one of them carried the redirect_uri
`https://auth.devops.telekom.de/auth/realms/Workbench/account/`, and that origin named a
host the fleet had never heard of.

**SO THE HARVEST IS NOT only A SECRET HUNT -- IT IS A HOST ENUMERATION TECHNIQUE.**
For every `client_id` / `redirect_uri` / `authority` / `issuer` / `api_base` the estate
publishes, extract **the ORIGIN** it names and **resolve it**; a published origin is a host
that exists, whether or not any name list ever contained it.

**THE SAME HARVEST IS THE INPUT TO THE `redirect_uri` CLASS.** A `redirect_uri` enumeration
needs a **real client id** (a made-up one is answered "Client not found."), and the estate
publishes its own client ids -- **so the harvest that finds the clients IS the one that
finds the vulnerable registration.**

### L-THE-CLIENT-EXISTENCE-ORACLE -- the realm answers before it authenticates

A Keycloak realm's authorization endpoint answers **three different ways** for a client
that exists, a client that does not, and a redirect that does not match -- **pre-auth, with
no credential and no state created**. That makes **client enumeration** and
**`redirect_uri` enumeration** possible **without an account**, which is the one thing the
OAuth discovery document does not give you (it lists endpoints, never clients).

**USE THE PAIRS, NOT THE STATUS.** A single request per (client, redirect) is enough:
the **"Client not found."** page is the control, the **"Invalid parameter: redirect_uri"**
page proves the client is in the realm and the redirect was rejected, and a **200 login
page with the attacker's own redirect** proves the redirect was accepted.

### L-ASSERT-THAT-YOUR-HARNESS-CAN-SEE -- before you believe a negative

A negative result is only as good as the instrument that produced it. **Before recording a
class as CLOSED, prove the instrument was awake on the cases that SHOULD have fired.**
The cheapest proof: **run the same check against a case you know the answer to** -- a
registered `redirect_uri` that is accepted (it answers `302` to the registered origin) and
a made-up client (it answers `400 "Client not found."`). **If the harness cannot tell
those two apart, it cannot tell a rejection from an acceptance either.**

**AND PRINT THE RAW VALUE OF EVERY FIELD THE VERDICT DEPENDS ON.** A table where the
discriminating column is empty on every row is not a clean result -- it is a broken
instrument that happens to produce a clean-looking table.

### L-A-SWEEP-ROW-NEEDS-ITS-OWN-CONTROL - and the void count belongs in the report

When one request is fired against many hosts or realms, **each row carries its own
control** -- a made-up client id, a made-up realm, a made-up path -- **and the row is only
reported when the control discriminates.** A host that answers `302` to its own login page
for **every** authorization request produces rows that are indistinguishable from a real
realm's rows in the output; those rows are **void**, and **the count of void rows must be
reported with the result** ("248 client registrations across **58** realms of 212"), because
"across 212 realms" is a different and false claim.

### L-SWEEP-THE-ESTATES-LIVE-ENDPOINTS - not the files you already have on disk

A secret hunt that greps the **files already downloaded** finds what a *previous* session
saved. **It does not find what the estate publishes.** Two different things.

**The technique: ask every in-scope host for the paths an application publishes its
configuration on** — `/config.js`, `/configuration/config.js`, `/config.json`,
`/assets/config.json`, `/env.js`, `/assets/env.js`, `/settings.json`, `/runtime-config.js` —
and read the **small** `200` bodies (a configuration document is a few hundred bytes to a few
kilobytes; **skip anything over ~40 KB and it is not a config**).

**What it found in one pass on a German telecom estate: 6 072 in-scope hosts x 6 paths =
36 432 requests, and exactly ONE document carried a credential** — a staff training platform's
public `config.json` with a third-party analytics API key, two Sentry DSNs and their project
ids, a feature-flag client id, and its **end-to-end test configuration aimed at production**.
**The same sweep is also a host-enumeration technique** — it is what surfaced a 57-host
namespace that no name-based inventory had.

**THE RULES THAT MAKE IT CHEAP AND CORRECT:**
* **the scope gate runs BEFORE the first request** — this sweep is 36 432 requests, and one
  out-of-scope host in there is one avoidable mistake;
* **the script filters, the reader does not** — the script prints the hits with their context
  and counts everything else; **never read 36 432 bodies into a context window**;
* **a configuration document is the only thing to read in full** — one document per host, and
  the keys and values, not the file;
* **check the value before calling it a credential** — a placeholder (`"clientSecret":"secret"`),
  a masked string, a vendor's own demo key, and a value the vendor publishes by design (a
  Sentry DSN's public half, a LaunchDarkly *client* id) are **four different things** and
  only one of them is a finding.

**AND THE VALUE OF A KEY must BE MEASURED, WHICH OFTEN CANNOT BE DONE AT ALL.** If proving a
key is live requires **one write to a third party's production service**, then **do not write**
— say the key is published and that its reach was not proven, and score the finding on what
was proved. **The validation that issues no token: a CORRECT secret with a BOGUS scope
answers `invalid_scope`, while a WRONG secret answers `invalid_client`.**

### L-THE-RESOLVER-MUST-PROVE-ITSELF-BEFORE-YOU-BELIEVE-ITS-YIELD

**When a sweep resolves tens of thousands of names, the resolver is an INSTRUMENT, and an
instrument that was never proved against a control is a source of plausible fiction.**

**THE FAILURE THAT ACTUALLY HAPPENED.** The resolver's output loop was
`zip(cands, ex.map(doh_a, sorted(cands)))` -- **`cands` was a SET and the map iterated a
SORTED COPY**, so every name was paired with another name's answer. It printed **"1 266
live hosts"**; a second resolver returned **NXDOMAIN for every one of them**. **The number
was specific, actionable, and entirely false** -- and it was two minutes from being written
into a report as data.

**THE THREE MOVES, IN ORDER:**
1. **THE CONTROL FIRST.** Resolve a name that must resolve and a name that must not.
   **If the control does not discriminate, stop -- a broken instrument produces no data.**
2. **ONE ORDERED LIST ON BOTH SIDES.** `order = sorted(cands)`, then
   `zip(order, ex.map(fn, order))`. **A set on one side and a sorted copy on the other is a
   guess dressed as a pairing.**
3. **RE-VERIFY EVERY HIT ON ITS OWN.** Re-query each survivor singly, outside the map, and
   **drop the ones that do not survive.** This catches the entire "the answer belonged to
   something else" class regardless of cause.

**AND THE GENERAL RULE FOR EVERY SWEEP IN THIS SKILL: A HIT THAT WAS NOT RE-CHECKED
INDEPENDENTLY IS NOT A HIT.** It is a **lead** -- and leads get chased, not filed.

### L-A-DEAD-NAME-IS-A-NEGATIVE-RESULT-ONLY-IF-YOU-CHECKED-TWO-RESOLVERS

**A name that came out of a passive harvest does not resolve, often enough that "NXDOMAIN"
is the normal case, not the interesting one.** Passive corpora are years deep: a harvest of
120 367 names included `moodle.t-systems.com`, `kanboard-isp.telekom.de` and
`servicenow-prod.t-systems.com` -- **all three products whose owner has published CVEs** --
**and all three are dead.** Chasing a dead advisory host is time spent for nothing, and the
deadness is itself a fact worth recording.

**BUT: "THE BOX'S RESOLVER SAID NXDOMAIN" IS NOT A VERDICT.** Flaky DNS has produced
NXDOMAIN for hosts that resolve. **A negative DNS result is only real when two independent
resolvers agree** -- Cloudflare DoH and Google's DoH, or DoH plus a UDP query to a
known-good nameserver. **And a resolver with no control in the same run has not been proved
to say anything at all.**

### L-THE-VENDORS-OWN-ADVISORY-LIST-IS-A-PRODUCT-INVENTORY-AND-A-VERSION-ORACLE

**When the target publishes its own security advisories, that page is worth more than most
recon tools -- because it names the products the target OPERATES and the versions it
patched.** A 52-row advisory list of one operator named: a PHP CMS (reflected XSS), a
learning platform (reflected XSS), a project-management app (path traversal, default
`admin:admin`, and a **database-download feature that turns an admin session into the whole
dataset**), an LDAP account manager (unauthenticated RCE), an asset manager (XXE), a
ticketing platform (privilege escalation), a video platform (deserialisation RCE).

**TWO THINGS TO TAKE FROM IT:**
* **THE ADVISORY NAMES THE PRODUCT, SO THE HARVEST GETS A TARGET LIST FOR FREE.** Grep the
  passive corpus for the product names and the vendor names -- **but expect the named hosts
  to be DEAD.** The advisory is about a product in general; the harvested name is a
  historical hostname. **Resolve before you probe.**
* **THE ADVISORY NAMES THE FIXED VERSION, WHICH IS THE PAYLOAD.** "Fixed in 4.4.3" plus a
  live host running 4.4.1 is a pre-auth finding. **Do not guess the version -- read it out
  of the advisory and then read it out of the host.**

**AND THE BLOG IS ALSO A TECHNIQUE LIBRARY.** The same site carried a post on **smuggling
HTTP headers through reverse proxies** -- *"some of these methods were used to bypass
authentication for critical internal applications"* -- which is a **direct instruction to
test the estate for client-supplied identity headers** (`X-Forwarded-User`,
`X-Auth-Request-User`, `X-SSL-Client-S-DN`): **if a proxy sets an identity header and fails
to strip a client-supplied copy, the client becomes whoever it says it is.**

**AND A LOCAL PRIVILEGE ESCALATION IS NOT A REMOTE FINDING.** Several of those advisories
were local privescs (a D-Bus method, a setuid helper, a storage daemon socket). **Read the
prerequisite line before chasing the CVE** -- "any *local* user" means the finding needs a
shell on the box, and no HTTP endpoint will ever reach it.

### L-THE-CERTIFICATE-NAMES-THE-HOSTS-THE-HARVEST-NEVER-SAW

**When every passive source is exhausted, the estate's own TLS certificates are still a
source of host names — and they are a source the passive APIs cannot reach.**

**WHY.** A certificate carries the SANs of the **sibling hosts on the same certificate**,
and those siblings include the `admin.`, `api.`, `auth.`, `jupyterhub.` and `costagent.`
names that a name-based inventory never sees, because a passive corpus holds whatever
somebody happened to look up. **A SAN sweep is one TLS handshake per host — no HTTP request
at all.**

**THE MEASURED YIELD, ON AN ESTATE WHOSE PASSIVE SOURCES WERE ALREADY EXHAUSTED:** 6 072
live hosts, 3 927 handshakes answered, **3 357 distinct SANs**, and **10 names the hunt had
never seen, 9 of which resolved** — each arriving with its certificate's whole SAN set, which
named several more.

**THE TWO TRAPS, AND BOTH OF THEM ARE THE SAME TRAP AS THE SNI BUG:**
* **`getpeercert()` RETURNS `{}` UNDER `CERT_NONE`** — the certificate is not parsed at all
  and `cert.get('subjectAltName', ())` is **silently empty**. **The first run of this sweep
  shook 3 925 hands and collected ZERO SANs and looked like a clean negative.** **THE DER
  HAS TO BE PARSED BY HAND** (`cryptography.x509.load_der_x509_certificate`).
* **PROVE THE SWEEP ON A CONTROL FIRST** — one handshake against a host whose SANs you
  already know, and **print them**. A sweep that collects nothing must say whether it
  collected nothing or whether it is broken.

**AND THE DISCOVERED NAMES ARE A TARGET LIST, NOT LEADS.** The sweep's output is only
useful when each name is recognised: `auth.qa.gsus` was instantly recognisable as **the
sibling of a host already on a filed report**, and that recognition *was* the finding.

### L-AN-ENUMERATION-THAT-KEEPS-ONE-FLAVOUR-MISSES-THE-OTHERS

**A host inventory built from ONE label shape is not an inventory of the estate.** The
`gsus` identity estate publishes three authentication hosts — `auth.sand.gsus`, `auth.qa.gsus`
and `auth.dev.gsus` — and **a census that only ever met the `sand` flavour filed one host and
missed two, with the identical defect still running on them.**

**THE GENERAL RULE:** before believing that a class is closed on an estate, **enumerate the
estate's FLAVOURS, not its hosts.** The flavour is the first label (`sand`, `qa`, `dev`,
`prod`, `preprod`, `uat`, `test`, `review`, `stable`, `canary`) and the same deployment is
usually published under several of them. **The remediation gap is the finding**: a ticket
that names one hostname fixes one hostname.

**AND THIS IS ALSO THE ANSWER TO "IS THIS A DUPLICATE?"** For a class the programme has
already filed, the question is not *"is the class new?"* (it never is) but **"are these HOSTS
new?"** — and the way to answer it is to grep the filed report for the host string
directly, which takes seconds and is decisive. **A finding on a host that no report names,
of a class a report has already filed, is a legitimate new report** — and the report must say
which report it is a sibling of, and exactly how the earlier report's remediation would miss
it.

### L-A-SWEEP-THAT-RETURNS-ALL-ZEROS-IS-SUSPECT-UNTIL-ITS-OWN-REQUEST-BUILDING-IS-PROVEN

**Before you write "0 of N hosts were vulnerable", prove your sweep was capable of finding
one.** A sweep whose every row is a zero is the signature of a harness that asked nothing.

**THE THREE CHECKS, IN ORDER:**
1. **THE DURATION.** `N` requests at a `t`-second timeout across `c` threads cannot finish in
   less than `N x t / c`. A sweep that finishes **faster than its own arithmetic allows** did
   not make the requests.
2. **THE ERROR DISTRIBUTION.** Print `status` + error text for every row *before* any
   verdict. Rows that all carry the same exception message are a harness failure, not a
   target verdict — and that message is usually sitting in the very field the verdict filter
   throws away (`status == 0` rows are invisible to a "did it answer X?" filter).
3. **THE POSITIVE CONTROL.** Point the same code path at a host **already known to exhibit
   the behaviour** and confirm it comes back. A harness that cannot reproduce its own
   known-good case cannot be used to publish a negative.

**AND THE CHANNEL IS PART OF THE HARNESS.** When the verdict is an out-of-band callback,
prove the channel live *before* the sweep — a positive control that must call back and a
negative control that must not — and read the OOB domain off the **running client's own
startup output** rather than assuming it. **"0 callbacks" read from a stale log is a dead
channel, not a negative**, and it is indistinguishable from the real answer.

**THE GENERAL FORM: A NEGATIVE IS A CLAIM ABOUT THE TARGET AND IT COSTS EXACTLY AS MUCH
EVIDENCE AS A POSITIVE.** Without the positive control, the negative has not been earned.

**AND BUILD THE URL, THEN ENCODE IT.** `'...url=https%3A%2F%2F%s'` is not a format string —
`%3A` is read as a conversion spec and raises `unsupported format character 'A'`, so every
request dies before it is built, and the swallowed exception is indistinguishable from an
unreachable host. `urllib.parse.quote(url, safe='')` on the finished URL, passed as a `%s`
argument.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page pii_hunter._

**For this skill specifically:** when probing an endpoint for a subject id, test the id in every carrier — the
PII endpoint may only answer to the header form and will look closed otherwise.

## TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (triPica / multi-tenant SaaS API)

_First seen on the page pii_hunter._

### L15. PII surfaces specific to this class of platform
* `POST .../login/reset/password` returning the whole `Login` object is a **schema disclosure**,
  and the `email` you supplied comes back - but it is NOT PII of other people unless the row
  belongs to an existing account. Confirm with a non-existent address.
* The `Customer` object echoes `fullName`, `gender`, `birthdate`, `nationality` - check whether
  an endpoint returns another customer's party data before claiming PII exposure.
* Agent-AI DTOs (`/apiui/private/v1/agent/ai/customer/{customerOuid}`) are the classic PII sink.
  Test them **anonymously first**: if they return 403 with no credential, they are not a PII
  finding; only the ones that return customer data unauthenticated count.

## L16 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

_First seen on the page pii_hunter._

### L17 - Demo and staging tenants may synthesize identifiers per request - cross-request enumeration is then impossible

### L18 - Validate the authorization ORDER, not just the status code

### L19 - Check CORS on every unauthenticated endpoint before you call it a browser attack

## General lessons (2026-11-13 - comment/feedback surfaces: excess fields, opaque tokens, and the impact gate)

_First seen on the page pii_hunter._

### L-EXCESS-FIELD - a field nobody reads is exposure, not a finding

An unauthenticated JSON list routinely carries more than the UI consumes: an
internal numeric `user_id` of the *commenter*, an `email_avatar_url`, a
`team_id`, a `share_password` key. None of that is a vulnerability on its own.
Three gates decide it, and **all three must pass** before it is reportable:

1. **Is it absent from the surface the program already publishes?** If the
   same value is rendered on the public page (e.g. the SSR payload embeds the
   same object), the program has already published it - kill the finding on
   that ground alone. Check the *rendered* page and the JSON, not the API alone.
2. **Does the value unlock anything?** Take the leaked identifier and feed it
   back in as an input on every read route (`?user_id=`, `?author_id=`,
   `/api/user/{id}/...`, `/api/media?owner_id=`). If every route either 401s,
   404s, or returns *your own* record (the parameter is ignored), the id is
   inert - it is a label, not a key. Inert identifiers are Info at most.
3. **Is the derivation provable?** A field named `email_avatar_url` invites the
   claim "that is a hash of the e-mail, so it is an e-mail oracle". If you
   cannot produce the derivation, the claim is a theory and the finding is
   `needs-verification`, not `live-positive`. Do not let a suggestive field
   name carry the weight of a proof.

Gate 2 is the one hunters skip, and it is the one that decides severity. An
identifier that unlocks nothing has no impact, no matter how sensitive its
name looks.

### L-CROCKFORD - 8-char tokens that exclude I, L, O, U are Crockford Base32

An opaque id or filename of 8 lowercase alphanumerics whose alphabet is
`0123456789abcdefghjkmnpqrstvwxyz` (note the absent `i`, `l`, `o`, `u`) is
**Crockford Base32**: 8 chars x 5 bits = 40 bits = exactly 5 bytes. Decode it
and you can compare raw bytes instead of guessing string encodings.

Two practical consequences:

* **A truncated digest shows up as a byte-window.** Decode the token to 5
  bytes, then search for those bytes inside every digest (md5/sha1/sha256/
  sha3/blake2) of every plausible input, **at every offset**. A truncated hash
  keeps its surviving bytes contiguous, so a window hit identifies the whole
  construction even if you never guessed the right prefix.
* **A 20-bit field is too short to brute-force.** If you split the token and
  try to crack only half of it, expect **false positives**: roughly
  `trials / 2^20` random hits (a 100k-trial search over 19 separate targets
  gives ~1.3 expected random hits). When an offline cracker prints a "match"
  for a candidate that is obviously nonsense (a random base64 blob scraped
  from your own notes, a token-shaped string), that is the expected random hit
  of the search, not a break. **Always sanity-check the candidate address
  before believing the match.**

### L-CHECK-ORDER - probe a write route's authorisation with a MALFORMED body

You often need to know whether a write route enforces a privacy gate, but the
programme forbids writing to a third party. You do not have to choose between
knowing and violating: **send a body that fails validation**, so nothing can be
inserted, and read the status code to learn the ORDER of the checks.

* `403` (resource-level refusal) -> the gate runs **before** validation, so a
  well-formed body would also be refused. The write is unreachable on that
  resource. **Conclusion is safe.**
* `422` (field-level validation) -> validation runs first; a well-formed body
  would have reached the insert. The write is reachable. **Conclusion: the
  gate was NOT tested - say so.**

This is the only way to test a write route's authorisation without writing, and
it is honest: the 422 case tells you the gate was never evaluated.

### L-NEGATIVE - "not found" vs "unauthorized" is only an oracle if the list is private

When a route answers `404` for a foreign id and `403` for an id you own, that
distinction looks like an existence oracle. Check the parent: if the parent's
listing is already publicly readable, the oracle discloses nothing you did not
already have. Record the three-way decision (`401` / `404` / `403`) as
**correct enforcement** and note that the oracle is inert, rather than
inflating it into a finding.

Always close the loop with an **integrity re-read**: capture the full resource
list before, re-read it after every phase, and diff. If you never sent a
successful mutation, the diff must be empty - and printing "ALL INTACT: True"
is what turns a negative into a defensible result.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page prompt_inj_v2._

**For this skill specifically:** prompt-injection payloads sent through a gateway often come back as an empty-body
`403` from the input filter rather than from the model — re-run on a fresh jar before calling it a refusal.

## L1 - Test mass assignment on every unauthenticated write, and read back after every write

_First seen on the page prompt_inj_v2._

An unauthenticated write endpoint is a candidate for mass assignment: if the request body binds
more than the documented fields, the attacker may set a role, a tenant, a base URL, a key or a
callback. Extra fields that are *not* bound are a useful negative control; a field that *is*
bound is an escalation.

Method: for each candidate field (`enabled`, `role`, `authorities`, `tenantId`, `apiKey`,
`baseUrl`, `endpoint`, `url`, `scope`, `isAdmin`, `ownerId`) POST it and then **GET the object
back** and diff the persisted shape against what you sent.

Restore the original value after each attempt and verify the restore - and state the restore
in the report, because a report that leaves the tenant modified is a report that gets
rejected on process grounds as well as on impact.

### L3 - Check CORS on every unauthenticated endpoint before you call it a browser attack

### L4 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page race_condition_hunter._

**For this skill specifically:** a race harness must open a fresh client/jar per iteration, otherwise the
session cookie from iteration *n* is what iteration *n+1* authenticates with and your results are noise.

## L-RACE - One-shot slots and state windows create false negatives

_First seen on the page race_condition_hunter._

If a resource is one-shot per identity, your own earlier probe consumed the slot and the next
identical request now fails - the failure looks exactly like a control. Re-verify every "blocked"
result against a fresh, reporter-created principal, and give each variant its **own** synthetic
principal so that no variant consumes another variant's slot.

## TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (triPica / multi-tenant SaaS API)

_First seen on the page race_condition_hunter._

### L14. Rate-limit / write-amplification measurement
To substantiate "no rate limiting", issue N consecutive identical unauthenticated writes from one
client and record: all N status codes, the number of **distinct persisted objects** created, and
the elapsed time. Quote the numbers ("20 calls -> 20 distinct row pairs in 12.57 s").
For a true race, first establish that the endpoint is reachable unauthenticated and that the
effect is observable (a row, a counter, a credit); only then look for a concurrency window.

## L15 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

_First seen on the page race_condition_hunter._

### L16 - Validate the authorization ORDER, not just the status code

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page recon_hunter._

**For this skill specifically:** when fingerprinting an API gateway, determine which *request-shape*
variable the gateway's filter reacts to by diffing a fresh-jar request against a reused-jar request; the delta is
the gateway's input filter, and it is invisible if every probe shares one session object.

## Session lessons (appended 2026-11-05 — a sweep that tripped an edge rate-limit)

_First seen on the page recon_hunter._

### L-RATELIMIT — A burst of parallel agents will get your IP banned, and the ban fills your evidence with 403s

Running several agents against the same host at once tripped a temporary Cloudflare ban on the
web tier. What it looked like, and how to recognise it:

- **Every** request to that host starts answering `403` with a **4-byte body** (`Forbidden`) —
  *not* a Cloudflare challenge page, and the response still carries the **origin's own headers**
  (Heroku/router `via:`, `x-request-id:`, `cf-cache-status: BYPASS`). A real application 403
  looks nothing like this.
- **Other hosts on the same vendor keep answering 200.** That asymmetry is the tell: an
  application-level block would not selectively affect one hostname.
- **The ban is temporary and needs no action** — it expired after roughly 5-8 minutes of quiet
  traffic and every path returned 200 again, including the ones that had been 403.

Consequences, and the rules that follow:

1. **A 403 in your evidence is not a result.** Never report "the endpoint blocked the payload",
   never treat it as a closed door, and never let it stand as evidence of anything. Every
   conclusion resting on a 403 must be re-tested after the pause.
2. **Detect the ban before you act on it.** Re-probe a **known-good path** (one that reliably
   returns a specific body). If that path also 403s, you are rate-limited: stop all traffic to
   that host, sleep ~3 minutes, then re-probe. If it returns 200 again, the original 403 was
   real.
3. **Budget the host globally, not per agent.** If several agents share a host, the host's
   request budget is shared too. Give each agent a **1-request-per-6-seconds** allowance, and
   run the agents in **sequential batches** rather than all at once.
4. **Re-verify the earlier sweep.** The 403s in the evidence files collected during the ban
   window have to be labelled as rate-limit artefacts and the affected probes re-run — otherwise
   a false negative ("the endpoint is blocked") silently replaces a true result.
5. **Keep per-host evidence separate.** The hosts that were *not* banned (the API tier in this
   case) produced valid results throughout and did not need re-testing. Know which is which
   before discarding work.

### L-WAFCTRL — Always send the same payload WITHOUT the token the WAF blocks

A Cloudflare WAF that blocks a payload gives you no information about what the origin would do.
The control that recovers it: **re-send the same request with only the offending token removed**
and see how far it gets.

In this session, an XML body containing `<!DOCTYPE` was answered `403` by the WAF on every
`ably.com` route. Re-sending a **plain** XML body with no DOCTYPE returned the origin's own
validation error (`422 reCAPTCHA verification failed`) — proving the app does not parse those
bodies as XML and that the WAF, not the app, was the only thing in the way.

Without that control you cannot distinguish three very different situations:

- the app parsed it and was **vulnerable**;
- the app parsed it and **rejected it safely**;
- the **WAF** stopped it and the app's behaviour is **unknown**.

The same trick works for SQL-ish payloads: send the payload with the comment, the quote and the
keyword removed, and see whether the origin's error changes shape.

## L15 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

_First seen on the page recon_hunter._

### L16 - Session tokens expire mid-session - re-login with stored credentials, never re-register

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page reverse_engineer_anything._

**Decisive transport matrix — a 200-vs-401 pair is NOT proof.** A single "header → 200, query → 401" comparison
leaves the reviewer thinking the query form failed for an unrelated reason. Run the **four** tests instead, on two
fresh subjects (A = header target, B = query target):

| # | carrier | subject | expected | what it proves |
|---|---|---|---|---|
| T1 | header | A | `200` + subject id bound into the response | the header carrier works |
| T2 | query | B | `401` | the query carrier is not honoured |
| T3 | query | **A** (already consumed by T1) | `401` **and NOT the "already exists"/slot error** | the query form never resolved the subject at all — it failed at *identity resolution*, never reaching the state check |
| T4 | header | **B** | `200` + B bound | B was **untouched** by the T2 attempt — the query form changed nothing |

T3 and T4 are the load-bearing tests: together they show the rejected carrier is not merely "failing" but is
**never read as an identity**, and that the rejected attempt had **no side effect** on the targeted principal.
Without them you have a two-row differential a triager can dismiss.

**Prove the client's OWN wire shape, then say so in the report.** Once you know the carrier the server honours,
go back to the decompiled client and determine the carrier **the client actually uses**. If they match, the exploit
request is byte-identical to the app's own production request — the report gets *stronger*, because "our client does
it differently" is not available to the vendor as a defence. If you only assert "the server honours the header" and
leave the client's shape unstated, a reviewer who checks the APK can catch an inversion and discount the whole
report. **Never publish a transport claim you have not read from the source.**

**Mapping obfuscated Retrofit annotations (Android APKs).** R8/ProGuard renames the annotation classes, so
`@i("username")` tells you nothing until you identify it. Three independent checks, cheapest first:

1. **Shape.** `@Header` = `{ boolean allowUnsafeNonAsciiValues() default false; String value(); }` (`@Target(PARAMETER)`);
   `@Query` = `{ boolean encoded() default false; String value(); }`; `@HeaderMap` = `{ boolean allowUnsafeNonAsciiValues() default false; }`;
   `@Headers` = `{ boolean allowUnsafeNonAsciiValues() default false; String[] value(); }` (`@Target(METHOD)`).
   `allowUnsafeNonAsciiValues` exists **only** on `@Header`/`@HeaderMap`/`@Headers`; `encoded()` only on `@Query`/`@Field`.
2. **Dispatch order** in the obfuscated `RequestFactory` (upstream Retrofit order, each branch is an `instanceof` on
   the annotation type): `@Url` → `@Path` → `@Query` → `@QueryName` → `@QueryMap` → **`@Header`** → `@HeaderMap` →
   `@Field` → `@FieldMap` → `@Part` → `@PartMap` → `@Body`. Find the branch that reads `allowUnsafeNonAsciiValues()`
   and returns a header parameter handler.
3. **Internal cross-check inside one interface** — the cheapest and the most convincing: an interface that uses
   *both* annotation kinds on the *same* method. The ones whose values appear literally in the `@GET`/`@Path` query
   string (e.g. `?authIndexType=…&authIndexValue=…`) are `@Query`; the ones that vary per request (`requestid`,
   `username`, `idToken`, `transaction-id`, journey selectors) are `@Header`. Quote that in the report.

**The app often ships the server's own error vocabulary.** Banking/identity apps embed an enum mapping opaque server
codes (a vendor-specific `ERR_IAM_1xx_xxx`) to human journey-node names (`CustomerAlreadyRegistered`). Recovering it turns an
unexplained error string into a citation-grade statement of what the server was doing — worth more to a triager
than any amount of prose. It is also the fastest way to name a failure precisely instead of guessing.

**For this skill specifically:** when you recover a Retrofit/axios annotation, note that `@Query`/`@Body`/`@Header`
tell you what the *client* sends — they do not tell you what the *server* reads. Always confirm the server's carrier
empirically. **And do the reverse too:** once you know what the server reads, go prove the client sends it that
way, and put that in the report — see "Prove the client's OWN wire shape" above.

**Locally-held secrets are not server secrets.** In SDK-wrapped auth (passcode / PIN / trust-key / keystore
biometrics), the secret itself frequently never leaves the device — only a hardware-signed *assertion* or
*attestation* does. Do not write "the server accepts the PIN" because you see a PIN-shaped string going into a
request. Trace the value to its sink: if it terminates in a local `crypto.sign()` / keystore call, it never reaches
the network. This changes the whole attack model: the thing to break is the *attestation*, not the secret, and
"we need the PIN" is the wrong next step.

**The OTP may not be a transport at all.** On many apps the OTP never travels as a header or query parameter — it
goes to a GraphQL/REST mutation, is verified server-side, and the *server* then injects it into the auth tree
(e.g. substituting it into a ForgeRock `IDToken1` callback). If you hunt for an `otp` header and find none, that is
the answer, not a gap: grep the service layer for the mutation and for the callback-substitution helper. Then map
**every** auth-tree callback value to its origin (device-local vs server-derived vs server-verified) — that map is
the real deliverable of an auth-surface review, and it is what proves no path exists to a bound session without the
user's real credential.

**Enumerating every session-binding path.** For "can I get a session bound to another user without their
credential", the rigorous method is: enumerate **every** flow that can end in a bound session, and for each one
record (a) the auth index / journey selector, (b) the exact required headers and body, (c) the origin of every
server-verified value (device-local / server-derived / independently verified), and (d) whether it needs a
pre-existing session or a customer-bound token. The absence of a path is only credible when the enumeration is
complete — so also record the flows you *could* not complete and why.

## L-MOBILE - On mobile, read the interface, not the intercepted traffic

_First seen on the page reverse_engineer_anything._

The app's request shape is the oracle. The same id sent as a raw HTTP **header** (Retrofit
`@Header`) and the same id sent as a `@Query` parameter can change the verdict entirely. When you
rebuild a request from an intercepted bundle, keep the header/query distinction exactly, and
enumerate both carriers.

When you rebuild an APK for analysis, keep every package that a finding references. Framework
runtimes, stdlib and bundled vendor SDKs are boilerplate; the target's own packages and the SDKs
that produced your evidence are not.

## L14 - Demo and staging tenants may synthesize identifiers per request - cross-request enumeration is then impossible

_First seen on the page reverse_engineer_anything._

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page sqli_hunter_agent._

**For this skill specifically:** a `403` with an empty body on a SQL parameter is the classic gateway
filter false-negative. Re-run on a fresh jar before concluding the parameter is filtered.

## Session lessons (appended 2026-11-05 — WAF-blocked injection sweep)

_First seen on the page sqli_hunter_agent._

### L-WAF403 — A WAF 403 on your payload is NOT a verdict, in either direction

This is the single most common false conclusion in injection testing. A web application firewall
that rejects SQL-shaped or script-shaped input returns a **403 block page** that often *mentions*
the thing it blocked ("a SQL command", "malformed data"). That page is a **filter rejection**,
and it tells you nothing about whether the payload is dangerous behind the filter.

- **It does not prove safety.** The WAF may be missing an encoding, a case variant, a unicode
  escape, a comment syntax, or a parameter the rule does not cover.
- **It does not prove vulnerability.** There is no injection here — a firewall blocked it.
- **The block page is not evidence for the report.** Quoting a WAF block page in a report reads
  to a triager as "the tester saw an error page and wrote it up". Never quote one.

What to do instead:

1. **Re-test through the transforms the WAF usually misses**: double URL-encoding, unicode /
   overlong encodings, mixed case, inline comments, alternative whitespace, and the same payload
   split across two parameters.
2. **Compare against a baseline** for the same endpoint. A response that is identical in status,
   length and body to the control request is a *filter* verdict. A response that differs in
   body, errors differently, or takes a different amount of time is a *lead* worth digging into.
3. **Assert on the response body, never on the status code.** A `500` is a lead, not a finding —
   open it and look for a query fragment, a stack trace, or a changed row count. A `200` is a
   lead too — a `200` with an empty list is not a data read.

### L-WAFREF — Record the reflection context, not just that a value is reflected

If a parameter's value comes back in the page, the length of the response changes with the
payload. That is a cheap way to find live reflection points, and it also separates routes:

- **reflected** (length varies with the payload) — the value reaches the response;
- **not reflected** (length constant for every value) — the value is consumed server-side and
  never rendered, e.g. it is used to look up state and the result is a fixed page.

Knowing which is which prevents two silly outcomes: chasing a reflection that is not there, and
reporting a reflection that is only in a `canonical`/`og:url` meta tag, which is escaped and
therefore not a bug.

### L-WAFSIG — Compare response signatures, not response bodies, at scale

For a sweep of dozens of payloads across a dozen endpoints, the efficient unit of comparison is
a **signature** — `(status, content-type, length)` — plus a marker scan for error/injection
keywords. Print only the rows whose signature differs from that endpoint's baseline. This keeps
a large sweep readable, and it makes the "everything came back identical to the control" result
obvious, which is itself a finding worth recording as a clean negative.

## L13 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

_First seen on the page sqli_hunter_agent._

### L14 - Validate the authorization ORDER, not just the status code

## Lessons appended 2026-11-29 — an estate-wide SQLi screen, closed with proof

_First seen on the page sqli_hunter_agent._

**The full worked lessons live in `hunt-sqli/SKILL.md` and `triage-validation/SKILL.md`. The six
that change how this skill's own steps are executed:**

1. **THE ECHO'S ENCODING LIST IS never FINISHED -- USE THE FORM-INDEPENDENT TEST.** The two
   payloads of a boolean pair differ in **exactly one character**, so **a response that differs
   only in that character is an echo**, whatever encoding carries it. **Do not extend the
   encoding list; the list is never finished.** (A list-based normaliser produced 122 false
   survivors whose diff region was literally `1` against `2`.)
2. **THE CONTROL AGAINST ITSELF IS THE LAST DISCRIMINATOR.** **Request the control twice.** If
   the two control responses differ in the same region as the candidate, that region is the
   host's own noise -- a correlation UUID, a random hex token, a status digit, a CSRF token --
   and the candidate is dead.
3. **A PROBE THAT RETURNS STATUS 0 FOR EVERY REQUEST MAKES EVERY CANDIDATE READ AS "IDENTICAL",
   AND THE SWEEP PRINTS A BEAUTIFUL ZERO THAT IS COMPLETELY VOID.** **THE CONTROL: ONE REQUEST
   TO A HOST YOU KNOW ANSWERS, AND THE STATUS must not BE 0.**
4. **A WAF SIGNATURE SEARCHED IN A TOO-SMALL WINDOW FINDS NOTHING.** A block page can be 30 KB
   with its title at byte 2 000. **Search the whole body, know that `418` is a WAF status, and
   read the `Server` header** -- some WAFs name themselves only there.
5. **A BYPASS THAT HAPPENS ONCE IS NOT A BYPASS.** **Re-request the obfuscated form.** One host
   answered `200` for it once and the block page on every repeat.
6. **THREE DISCOVERY SOURCES, THREE DISAGREEING SETS -- AND THE CERTIFICATE-SAN VECTOR IS THE ONE
   THAT FINDS SIBLINGS NOBODY NAMED.** It is also the one most often left unused (in one estate
   it had covered **23 hosts out of 6 826**). **Run it over every live host.** And **test the
   wildcard zones with a random label before spending any request on a target.**

**AND THE PATH-MOUNTED RULE, WHICH THE SQLi STEP DEPENDS ON:** **A HOST THAT ANSWERS `404` AT
THE ROOT MAY STILL SERVE A REAL API UNDER A PREFIX** -- one host served a complete
git-hosting REST API at `/api/v4/...` while its root `404`ed, and another served an OIDC
discovery document at `/.well-known/openid-configuration` with a `404` root. **PROBE THE
PREFIXES AND JUDGE THE DOCUMENT, NOT THE STATUS.**

## Lessons appended 2026-11-29 (fifth block) — the closure was on guessed parameter names, and the "new hosts" were names

_First seen on the page sqli_hunter_agent._

**THE SEVEN POINTERS THIS HUNT LEARNED, EACH ONE OF WHICH CHANGED A NUMBER:**

1. **A CLASS CLOSED ON GUESSED PARAMETER NAMES IS NOT CLOSED.** The estate sweep used eight names
   (`id`, `q`, `search`, `filter`, `sort`, `name`, `user`, `order`). **WordPress's `s` and
   `rest_route`, ServiceNow's `sysparm_query`, and GitLab's `order_by` were not among them.**
   **Mine the application's own vocabulary from its bundles and send THOSE** -- 586 names across
   50 hosts here, ranked: `Q`, `dir`, `email`, `id`, `ids`, `name`, `offset`, `project`, `q`,
   `query`, `state`, `status`, `type`, `username`, `value`, `directoryId`, `dataType`, `blockid`,
   `cacheID`, `client_id`, and on ServiceNow `sysparm_query`, `sysparm_name`, `sysparm_sys_id`,
   `sysparm_ref_list_query`. **A product's own parameter names come from its own specification,
   not from a guess.**
2. **A PRODUCT-SPECIFIC PARAMETER IS A DIFFERENT CODE PATH.** `?rest_route=/wp/v2/posts&search=<P>`
   and `?s=<P>` do not reach the same query builder. **Send both.**
3. **THE MINED LIST IS DOMINATED BY MINIFIED IDENTIFIERS.** `n`, `e`, `o`, `i`, `c[1]`, `n[a]` --
   a one-letter name is not a parameter. **But the filter must be applied AFTER the priority
   list, or it silently drops the name that was the finding.**
4. **A CERTIFICATE SAN IS A NAME, NOT A HOST.** **47 SAN names -> 9 resolve, 38 NXDOMAIN** --
   the names of decommissioned services still carried on a shared certificate. **Resolve every
   SAN name before calling it a host, and keep both counts.**
5. **THE CORPUS FILE IS NOT THE SCOPE.** It held 27 819 names of which 6 826 are in scope.
   **Every harness re-applies the scope gate itself, at load time, before the first request.**
6. **WRITE THE HARNESS'S SHA-256 INTO ITS OWN OUTPUT.** A WAF check was added mid-session while
   four parallel workers were already running against the older file; their first pass produced
   240 DIFFERENTIAL rows that were ALL false positives (the old `--waf` path had no WAF check, so
   the block page's per-request alarm id read as a differential). **One worker caught it, re-proved
   all 240 by hand, re-ran, and recorded the hash. Two runs of "the same" harness are two runs of
   two different harnesses.**
7. **A ROOT-LEVEL SWEEP TESTS A PAGE THAT DOES NOT EXIST.** The prefix probe found 7 411
   endpoints over the 294 application-bearing new hosts; **522 answer `200` and 133 answer `401` --
   655 answering endpoints over 65 hosts, every one of them invisible to a sweep at the root.**
   **Judge the DOCUMENT, not the status.**

**AND THE MEASURED RESULT OF ALL SEVEN: the estate's eight parameters (109 216 requests) -> 0
differentials; the 313 mined parameters (1 130 requests) -> 0; the seven product-specific
parameters on every WordPress host -> 0; the 655 path-mounted endpoints x 17 parameters -> 0;
512 requests sent THROUGH the WAF on the sixteen hosts the WAF had blinded -> 0.**

## Lessons appended 2026-11-29 (sixth block) — the FOURTH CHANNEL: THE TIMING ONE, WHICH NO SWEEP SENDS

_First seen on the page sqli_hunter_agent._

**THE SQLi CLASS HAS FOUR CHANNELS. A SWEEP THAT EXERCISES THREE HAS NOT CLOSED IT.**

| # | the channel | what it shows |
|---|---|---|
| 1 | **the DIFFERENTIAL** | the two halves of a boolean pair differ |
| 2 | **the ERROR SIGNATURE** | a DBMS error string in a body |
| 3 | **the WAF** | the payload was blocked before it reached anything |
| **4** | **THE TIMING** | **the response arrived 4 s late** |

**CHANNEL 4 PRODUCES NO DIFFERENTIAL AND NO ERROR -- IT PRODUCES A DELAY, AND only A DELAY.** **SO
A HOST WITH A BLIND TIME-BASED INJECTION READS AS `ECHO` IN EVERY DIFFERENTIAL SWEEP, AND `ECHO` IS
INDISTINGUISHABLE FROM A CLEAN HOST.** **In this estate `SLEEP` / `pg_sleep` / `WAITFOR DELAY`
appeared in NO harness: not the estate sweep (109 216 requests), not the per-host harness, not the
path-aware sweep, not the precision sweep.**

**THE FIX COSTS FOUR EXTRA REQUESTS PER (HOST, PARAMETER):** `1' AND SLEEP(4)-- -` (MySQL),
`1'; SELECT pg_sleep(4)-- -` (PostgreSQL), `1'; WAITFOR DELAY '0:0:4'-- -` (MSSQL),
`1' AND DBMS_PIPE.RECEIVE_MESSAGE('a',4)-- -` (Oracle).

**THE VERDICT IS A DIFFERENTIAL IN TIME, AND BOTH HALVES must HOLD:**
  * **THE CONTROL must BE TIMED TOO** -- against ITS OWN host's baseline, never a global average.
  * **THE THRESHOLD IS THE SLEEP** -- a 4 s sleep means a candidate is a payload at least 3.0 s
    slower than the control.
  * **AND EVERY CANDIDATE IS RE-MEASURED** -- three payload repeats and three control repeats --
    **and it survives only if the SLOWEST CONTROL IS STILL FASTER THAN THE FASTEST PAYLOAD.**
    **A DELAY THAT HAPPENS ONCE IS NOT A DELAY.**
  * **A WAF THAT BLOCKS THE SLEEP IS A BLIND SPOT OF ITS OWN** -- a time-based injection behind a
    WAF that blocks `SLEEP` is invisible to the timing channel too, so the WAF hosts must be
    re-tried with the OBFUSCATED FORMS.
  * **THE TIMER must not INCLUDE THE DNS** -- resolve once before the clock starts, or a cold
    lookup on a slow resolver is itself a multi-second "delay" that reads as a finding.

**AND THE CLOSURE LINE THAT MAKES THE COVERAGE AUDITABLE: "The differential channel, the
error-signature channel, the WAF channel and the timing channel were each exercised, with N
requests each, over M hosts." A reviewer can then see exactly which channel is missing -- and if
one is, the closure is not a closure.**

## L-QUOTEINERT — read the quoting before you call a served value injectable

_First seen on the page sqli_hunter_agent._

**SEE `hunt-sqli`'s `L-QUOTEINERT` AND `triage-validation`'s `L-QUOTEINERT`.**

**THE ONE-LINE VERSION: **A VALUE SERVED IN **DOUBLE QUOTES** IS INERT; **IN BACKTICKS IT IS
LIVE.** **AND A `${...}` FOUND IN STORED DATA IS A POINTER TO THE PRODUCER, NOT A FINDING BY
ITSELF.**

**THE MEASURED CASE: `VITE_APP_ORG_NAME: "${orgName}",` IN A PER-TENANT `config.js` SERVED AS
`application/javascript`, LOADED BY `<script src>`, WITH **NO CSP**. **THE INJECTION PATH WAS
OPEN AND THE VALUE AS SERVED WAS INERT -- SO THE LEAD WAS A **SERVER-SIDE GENERATION BUG** AND
NOT A CLIENT-SIDE INJECTION.**

### L-GRAPHQLFILTER — the GraphQL carrier is a channel a URL sweep silently skips

**SEE `hunt-sqli`'s `L-GRAPHQLFILTER`.**

**THE ONE-LINE VERSION: **A GRAPHQL ARGUMENT TRAVELS INSIDE THE QUERY, SO A PARAMETER SWEEP
Never REACHES IT -- AND THE `*WhereInput` OBJECTS IN THE INTROSPECTION ARE THE PARAMETER MAP,
WITH EVERY FILTER FIELD NAMED.** **AND THE SERVER IS IDENTIFIED BY ITS **ERROR SHAPE**, NOT BY
THE WORD "GRAPHQL" IN A 404 PAGE.**

**SEE `hunt-sqli`'s `L-ERRISERROR` AND `triage-validation`'s `L-ERRISERROR`.**

**THE ONE-LINE VERSION: **A REGEX THAT MATCHES "PostgreSQL" WILL FIRE ON A SCHEMA DOCUMENT
THAT DESCRIBES ITS OWN BACKING STORE. **DEMAND THE COLON, THE PUNCTUATION, THE ERROR PHRASE.**

### L-MAPTAIL — the source map is the fastest route to the parameter map, and its `sourcesContent`
is at the tail

**SEE `hunt-sqli`'s `L-MAPTAIL`.**

**THE ONE-LINE VERSION: **A VITE MAP'S KEY ORDER PUTS THE GIANT `mappings` STRING FIRST, SO
`sourcesContent` IS **NOT** IN THE FIRST 64 KB -- READ ONE MAP PER DISTINCT BUILD IN FULL. **AND
THE MAP'S `src/common/services/api.ts` IS THE APPLICATION'S OWN OBJECT LITERAL OF EVERY ENDPOINT
IT CALLS, WHICH IS HOW A 39-ENDPOINT API MAP WAS DERIVED INSTEAD OF GUESSED.**

### L-ZEROSWEEP — a clean zero from a sweep must be checked against a known-good request

**SEE `triage-validation`'s `L-ZEROSWEEP`.**

**THE ONE-LINE VERSION: **A CHUNK SWEEP PRINTED A PERFECT ZERO BECAUSE A PATH WAS SPLIT AS IF IT
WERE A URL. **EVERY ZERO-PRINTING SWEEP must BE RUN ONCE ON A REQUEST KNOWN TO ANSWER.**

### L-PAIRMATRIX — a single crossed request is not the test for a binding between two values

**SEE `triage-validation`'s `L-PAIRMATRIX`.**

**THE ONE-LINE VERSION: **MEASURE THE MATRIX OF (FIRST HALF, SECOND HALF), AND READ THE ERROR
TEXT -- "invalid redirect_uri" AND "invalid client" ARE DIFFERENT VERDICTS.**

### L-ROOTPATHVOID — a query parameter at the root of an SPA is read by nothing

**SEE `hunt-sqli`'s `L-ROOTPATHVOID` AND `triage-validation`'s `L-SCOPEOFZERO`.**

**THE ONE-LINE VERSION: **AN SPA SERVES THE SAME SHELL FOR EVERY PATH AND EVERY QUERY STRING, SO
`GET /?name=<PAYLOAD>` READS NOTHING -- **FIND THE PATH THE PARAMETER ACTUALLY TRAVELS (THE BUNDLE
NAMES IT) BEFORE SWEEPING**, AND never REPORT A ROOT-PATH ZERO AS A CLOSURE.**

### L-MINERQUALITY — validate a mined parameter name before you send it

**SEE `hunt-sqli`'s `L-MINERQUALITY` AND `triage-validation`'s `L-MINERQUALITY`.**

**THE ONE-LINE VERSION: **A REGEX MATCHING JS OBJECT-LITERAL KEYS YIELDS VARIABLES (`e`, `a`,
`n`), NOT PARAMETERS -- SO VALIDATE THE MINED SET (LENGTH, NO ARRAY-INDEX NOTATION, A REAL CARRIER
TAG) AND PUBLISH HOW MANY SURVIVED, AND ASSERT THAT THE FILE THE SWEEP READS IS NOT EMPTY.**

**SEE `hunt-sqli`'s `L-ADJUDICATORNOTWEAKER` AND `triage-validation`'s `L-ADJUDICATORNOTWEAKER`.**

**THE ONE-LINE VERSION: **THE ADJUDICATOR WAS THE WEAKEST LINK (5 NOISE PATTERNS AGAINST THE
DETECTOR'S 17), AND IT MANUFACTURED SURVIVORS OUT OF THE CLOUDWAF PER-REQUEST TOKEN -- SO PUT THE
LIST IN ONE MODULE, IMPORT IT EVERYWHERE, AND RE-ADJUDICATE EVERY CANDIDATE WHEN IT CHANGES.**

### L-UNREACHABLE — report the coverage in four buckets

**SEE `triage-validation`'s `L-UNREACHABLE`.**

**THE ONE-LINE VERSION: **117 OF 147 "WAF" HOSTS WERE BLOCKED **AT THE CONTROL** -- UNREACHABLE,
NOT UNTESTED -- AND 6 101 OF 11 135 PAIRS WERE VOID BECAUSE THE CONTROL VARIES BY ITSELF, SO THE
COVERAGE must BE REPORTED AS ADJUDICATED / VOID / UNREACHABLE / WAF-BLOCKED.**

**SEE `hunt-sqli`'s `L-UNSTABLESURFACE` AND `triage-validation`'s `L-SCOPEOFZERO`.**

**THE ONE-LINE VERSION: **CANONICALISE BEFORE DIFFING (A JSON BODY WITH ITS KEYS SORTED), AND MAKE
THE SURFACE'S STABILITY A GATE (TWO IDENTICAL CONTROLS THAT DIFFER -> THE VERDICT IS `UNSTABLE`, A
VOID). **AND THE CHEAPEST DECISIVE TEST: **IF THE INJECTED PAYLOAD never APPEARS IN THE OUTPUT,
THE DIFFERENCE IS THE HOST'S OWN NOISE.**

### L-VACUITYFIRST — two benign values first, and the result is a LABEL, never a skip

**SEE `hunt-sqli`'s `L-VACUITYFIRST` AND `L-VACUITYLABEL`.**

**Caution CORRECTED IN PLACE (2026-11-30): **THE ORIGINAL FORM OF THIS LESSON SAID THE PARAMETER
"REACHES NO FILTER" WHEN TWO BENIGN VALUES AGREE. **THAT IS **WRONG** -- **AN EXACT-MATCH LOOKUP
MISSES ON BOTH ARBITRARY VALUES, AND A LOCAL KNOWN-VULNERABLE ENDPOINT PROVED IT: THE
PARAMETER LOOKED INERT WHILE IT WAS INJECTABLE. **SO: **Always SEND THE INJECTION PAIR, AND NAME
THE LABEL "THIS VALUE MATCHES NOTHING".**

**THE ONE-LINE VERSION: **SEND TWO DIFFERENT BENIGN VALUES AND COMPARE THEM CANONICALLY -- **AND
USE THE RESULT TO LABEL THE ROW, **Never** TO SKIP THE INJECTION PAIR.**

### L-STRIPORDER — sort the spellings longest-first

**SEE `hunt-sqli`'s `L-STRIPORDER`.**

**THE ONE-LINE VERSION: **A SET OF THE PAYLOAD'S SPELLINGS HAS NO ORDER, AND A SHORT FORM APPLIED
FIRST DESTROYS A LONGER ONE'S MATCH -- **SO SORT LONGEST-FIRST, always.**

### L-SELFTEST — run the harness on an input known to differ, before every sweep

**SEE `hunt-sqli`'s `L-SELFTEST`.**

**THE ONE-LINE VERSION: **A HARNESS THAT PRINTS A ZERO must BE PROVEN ABLE TO SAY "DIFFERENTIAL"
WHEN A REAL VALUE DIFFERS -- **SIX CASES WITH KNOWN RIGHT ANSWERS, AND THE HARD ONE IS THE REAL
DIFFERENCE **ALONGSIDE** THE ECHOED PAYLOAD.**

### L-SHAPELADDER — a boolean sweep needs a LADDER of shapes, not one pair

**SEE `hunt-sqli`'s `L-SHAPELADDER`.**

**THE ONE-LINE VERSION: **`X' AND '1'='1` AGAINST `X' AND '1'='2` **CANNOT DIFFER ON AN
EXACT-MATCH OR NUMERIC PARAMETER** -- BOTH HALVES MATCH NOTHING -- **SO THE LADDER CARRIES THREE
SHAPES (THE STRING-AND, THE NUMERIC-AND AND **THE STRING-OR, WHICH IS THE UNIVERSAL ONE**) AND
STOPS AT THE FIRST DIFFERENTIAL.**

### L-VACUITYLABEL — a measurement may label a row; it may not skip a test

**SEE `hunt-sqli`'s `L-VACUITYLABEL`.**

**THE ONE-LINE VERSION: **TWO BENIGN VALUES GIVING THE SAME DOCUMENT DOES **NOT** PROVE A PARAMETER
IS INERT -- **AN EXACT-MATCH LOOKUP MISSES ON BOTH -- **SO always SEND THE PAIR, AND NAME THE
LABEL "THIS VALUE MATCHES NOTHING".**

### L-GENERATORORDER - one assembler is the only entry point for a multi-generator document

**THE ONE-LINE VERSION: **A GENERATOR THAT TRUNCATES FROM ITS OWN MARKER TO THE END must BE RUN IN ASCENDING ORDER, AND **ONE ASSEMBLER** RUNS THEM, ORDERS THE BLOCKS AND **VERIFIES** THE INVARIANT ITSELF -- **BECAUSE RUNNING ONE OUT OF ORDER SILENTLY DELETES THE SECTIONS THAT FOLLOW.**

### L-NOISESLOT — the per-request noise is identified BY ITS CONTEXT

**SEE `hunt-sqli`'s `L-NOISESLOT` AND `L-RESIDUALVOID`.**

**THE ONE-LINE VERSION: **MASK THE PER-REQUEST NOISE **WHERE** IT IS (THE SAME PREFIX AND SUFFIX
SURROUND IT), **NOT** BY ITS VALUE (THE CANDIDATE'S IS RANDOM AND DIFFERENT) **AND NOT** BY A
PATTERN (THE SERVICENOW NONCE IS 8 HEX CHARACTERS). **AND A RESIDUAL ON A SURFACE WHOSE CONTROLS
DIFFERED IS **A VOID, NOT A DIFFERENTIAL**.**

**SEE `hunt-sqli`'s `L-VERDICTCONSISTENT`.**

**THE ONE-LINE VERSION: **IF ANY SHAPE OF THE LADDER COULD NOT BE ADJUDICATED, THE ROW IS **NOT** A
NEGATIVE -- **AND THE ASSERTION IS TO PRINT THE VERDICT AND THE DETAIL TOGETHER.**

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page tommy_v1._

**For this skill specifically:** keep the "not claimed" boundary in the report body, not only in the chat summary —
triagers read the report.

## 2026 learning — CLI/CI findings use a command-level Q1, but the same proof bar

_First seen on the page triage_validation._

For an in-scope CLI or CI action, Q1's "exact request" is the exact local command plus fixture, not an HTTP request. Confirm the official release binary, run the smallest scratch-repository PoC, and show the concrete outside-boundary effect in captured output. A fake consumer is valid when the root cause is extraction/link creation and the consumer only demonstrates normal filesystem resolution. State separately what was not tested: real vendor sandbox behavior, real secrets, RCE, and production CI execution.

## General lesson (2026-11-28, CIAM / account-service session) — an echo is not a disclosure

_First seen on the page triage_validation._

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

_First seen on the page triage_validation._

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
reproduces the filed report's figures, before the new instances are read against it. A
reader can then see, in one command, that the harness is measuring the same thing the
earlier report measured — and that the new rows are therefore comparable to it.

**WHAT IT CAUGHT IN PRACTICE.** The first version of the harness measured
**`/admin/master/console/`** (403) and the report was nearly written with *"the
administration console is NOT exposed"* — **while the filed sibling report measured the
`admin` REALM's console (`/admin/admin/console/`), a path that was never requested.** One
request later it answered **200**, and the finding changed from "grant only" to the filed
report's exact two-part shape. **Always MEASURE THE PATH THE FILED REPORT NAMES, NOT only
THE OBVIOUS ONE.**

**AND THE THREE-ROW SHAPE OF A GOOD HARNESS FOR THIS CLASS:**
1. **the already-reported control instance** — it must reproduce the filed numbers;
2. **the new instances** — the same assertions;
3. **a control that discriminates the verdict** — for an OAuth grant, the made-up client id
   (`invalid_client`) against the real one (`invalid_grant` = the grant ran) and the client
   that exists but may not use it (`unauthorized_client`).

**AND THE SCORE must not BE INFLATED BEYOND WHAT WAS PROVED.** When the new instance is
*weaker* than the filed one — here the `master` realm's console was `403` where the filed
report's host had it open — the score is the **class score the programme already uses**, and
the difference is stated in the report rather than argued away.

### L-A-VERDICT-READ-FROM-A-DEAD-CHANNEL-IS-NOT-A-NEGATIVE

**An out-of-band channel is an INSTRUMENT, and an instrument that is not proven live produces
negatives that look exactly like positives' absence.**

**THE TRAP.** A sweep of 6 072 hosts reported *"the hosts that FETCHED the URL I named: 0 of
6072"* — and the reason was not the hosts. The harness read an interactsh log file that was a
**stale snapshot from ten minutes earlier**, whose owning client had already exited; the live
client had meanwhile registered a **DIFFERENT** domain. Every callback went to a domain the
harness was no longer reading. The sweep's "0 fetched" was a **dead channel, not a negative.**

**THE MOVE — PROVE THE CHANNEL BEFORE THE SWEEP, WITH TWO CONTROLS:**
- the **positive control** — a host already *shown* to make the callback must call back;
- the **negative control** — a host already *shown* to refuse must not call back.

**If the positive control does not call back, the sweep does not run.** A sweep that reports
"0 of N" over a dead channel is indistinguishable from one over a live channel, and the
second is a result while the first is a measurement failure.

**AND THE DOMAIN IS NOT AN ASSUMPTION.** Read the OOB domain off the **running client's own
startup output**, and point the reader at **the file that client is writing** — not at a log
copied earlier "for convenience". Two clients were running with two different domains in the
same session; the harness was reading the wrong one.

**THE SAME RULE FOR EVERY OOB VERDICT:** *the callback is the verdict, and a callback that
cannot arrive is not evidence of absence.*

### L-A-PERCENT-FORMAT-ON-A-URL-LITERAL-MAKES-A-SWEEP-ASK-NOTHING

**`'/_next/image?url=https%3A%2F%2F%s%s'` is not a format string.** `%3A` is read by
`%`-formatting as a conversion spec and raises `ValueError: unsupported format character
'A'` — so **every request in the sweep dies before it is built.**  The `except` clause caught
it and returned `status=0`, which is **exactly what an unreachable host returns** — so 6 072
probes read as "6 072 hosts that answered nothing", in eight seconds.

**THE TWO RULES:**
1. **BUILD THE URL FIRST, THEN PERCENT-ENCODE IT** — `urllib.parse.quote(url, safe='')`
   applied to the finished URL, and the *encoded* value passed as a `%s` **argument**, never
   embedded in the format literal.
2. **A SWEEP THAT FINISHES FASTER THAN THE TIMEOUT ALLOWS HAS NOT RUN.** 6 072 probes at an
   8-second timeout cannot complete in 8 seconds. **A duration far below `N x timeout /
   concurrency` is the tell** — and it is worth checking the harness's own request
   construction before believing a single one of its rows.

**AND THE ERROR TEXT WAS IN THE DATA THE WHOLE TIME:** the harness stored the exception
message in the row it then filtered out (`status == 0` rows were invisible in every bucket).
**Print the error distribution before printing any verdict.**

### L-A-STATUS-CHANGE-IS-NOT-A-GATE-OPENING-THE-GATE-IS-THE-BODY

**"The status changed" is not "the gate opened".** A sweep that reports *"the request was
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

**THE VERDICT IS THE BODY, AND THE BODY must CARRY WHAT YOU ASKED FOR.** The right
instrument is not the status code at all — it is **the marker**: does the response contain the
unique value I put in the request? Across **72 864 requests** the marker appeared **zero**
times. A fixed allowlist, a WAF block page, a redirect and a 200-with-an-error-page all
change the status; **only a reflection changes the content.**

**SO THE TWO RULES:**
1. **CLASSIFY ON CONTENT, never ON STATUS.** Store the body's fingerprint and a marker
   search, and let the *diff* between the plain request and the modified request decide. A
   status-only classifier will manufacture findings out of WAF pages — and it will manufacture
   them at scale, because the WAF's block page is often a **200** carrying a rejection
   message.
2. **THE PLAIN REQUEST IS ITS OWN CONTROL.** Re-request the *same* path with *no* spoofed
   header and compare the two bodies. If the plain request is the one that gets the real
   page, the header made things *worse*, not better.

**AND THE SCREENING HEURISTIC THAT CAUGHT IT.** Flag a candidate when the status changes,
then **re-verify every flagged candidate by hand** before it becomes a row. The flag is a
*screening* step, not a verdict — and here **15 of 15 flags were false positives**, which is
the point: the screen is cheap and the verdict is not.

**AND THE SAME RULE GOVERNS CORS.** `Access-Control-Allow-Origin` being *present* is not the
bug — an allowlist is correct behaviour. **The bug is the origin being REFLECTED.** Send
**two invented origins** (on the reserved `.example` TLD) and only a host that echoes
*both* reflects; one that echoes a fixed vendor origin is an allowlist and must be recorded
as such. And `ACAO: *` with `ACAC: true` is a misconfiguration browsers refuse, while a
**reflected** origin with `ACAC: true` is exploitable — different findings, scored
differently, and the report must say which one it is.

### L-MEASURE-THE-INTERMEDIARY-BEFORE-YOU-MEASURE-THE-TARGET

**Whenever your request passes through something you did not choose — a redirector, a CDN, a
WAF, a caching proxy, a shortener — that intermediary has its OWN behaviour, and its
behaviour can masquerade as the target's.**

**WHAT IT LOOKED LIKE.** A test sent an SSRF endpoint at a public redirector, pointed the
redirector at a private address, and got a *different answer* from the target than it got
for a public target — which read as **"the target treats a redirect to a private address
differently"**, i.e. a real finding. **But the redirector had its own SSRF filter**: it
answered **`403 Forbidden redirect URL`** for the private destination and a **302** for the
public one. **The difference in the target's answers was the REDIRECTOR's policy, not the
target's.** The whole escalation path was an artefact.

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
own default response. **None of them is the target, and none of them answers your question.**
**Whenever the answer comes from something other than the target, measure that thing.**

### L-A-HARNESS-THAT-REPLACES-STDOUT-SILENTLY-BUFFERS-ITS-OWN-LOG

**`python -u` sets the buffering on the ORIGINAL `sys.stdout`. A script that replaces it —
`sys.stdout = io.TextIOWrapper(sys.stdout.buffer, …)` — installs a wrapper with its OWN
8 KB block buffer, and `-u` no longer applies to it.**

**THE SYMPTOM IS ALARMING AND EASY TO MISREAD:** the job is running, the process exists, the
requests are going out — **and the log file is ZERO bytes** for minutes. The natural
conclusion is *"the probe is slow"* or *"the hosts are timing out"*, and both are wrong.

**THE FIX:** `io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace',
line_buffering=True)` — or `sys.stdout.reconfigure(…, line_buffering=True)` for the
`reconfigure` form.

**AND THE RULE BEHIND IT: A LONG RUN must BE OBSERVABLE WHILE IT RUNS.** A harness whose
output only appears at the end cannot be steered, cannot be diagnosed, and **cannot be
resumed** — see the next lesson.

### L-A-LONG-SWEEP-MUST-WRITE-ITS-WORK-AS-IT-GOES

**A session teardown, an OOM, or a Ctrl-C destroys every result a sweep is holding in
memory.** Two sweeps in this session were lost that way: one after its control and before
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

**AND COUNT THE RESUMED ROWS ONCE.** Reading the checkpoint twice — once for the resume
map and once for the index — **counts every resumed host twice**, and a count that is off by
the number of resumed hosts is a number nobody can audit. **Read the checkpoint ONCE, at the
end, and derive both the count and the index from that single pass.**

### L-A-GREP-MUST-ACCOUNT-FOR-ABBREVIATED-HOST-LISTS

**"Grep the filed reports for the host string" is only decisive when the reports spell the
host in full. A report that lists its hosts in ABBREVIATED FORM is INVISIBLE to the check,
and a host that is invisible to the check reads as "on no report."**

**WHAT IT LOOKED LIKE.** A report listed twelve affected hosts as **bare labels** — `hub`,
`spark`, `trino`, `iceberg`, `kafka`, `minio`, `vault`, `grafana`, `flink`, `customsvc1`,
`customsvc2`, `customsvc3` — with the suffix stated once in prose: *"all on
`*.pluto-ai-nt.halo.telekom.net`"*. **A GREP FOR `grafana.pluto-ai-nt.halo.telekom.net`
FOUND NOTHING**, and the host appeared to be brand new.

**THE MOVE — MATCH THE LABEL, NOT only THE FULL NAME.** For every candidate host, take its
**first label** and search the corpus for that label **plus** the domain suffix, and read
the report's **affected-hosts row** rather than searching its body. **Then the count has to
come back right:** a label-aware re-census reproduced the filed report's own number exactly
(**twenty deployments, fifteen claimed**), which is what proves the re-census is measuring
the same thing.

**AND THE OPPOSITE ERROR IS JUST AS EXPENSIVE: "MENTIONED" IS NOT "CLAIMED".** A host can
appear in a report's body **in the sentence that EXCLUDES it** — and a report's *affected
hosts* row and its *title* are what it claims. **Search the header block, not the prose.**

### L-A-DEPLOYMENT-LABEL-IS-NOT-A-SCOPE-RULE

**A scope rule is a rule about WHO OWNS THE ASSET and WHICH DOMAIN IT IS ON. A deployment
label — `dev`, `stg`, `test`, `uat` — is a fact about the ENVIRONMENT, and it does not take
an in-scope apex out of scope.**

**WHAT IT LOOKED LIKE.** A filed report's own census identified five affected hosts and then
set them aside *"by the scope rules"*, because their labels were `-dev`/`-stg`. **The scope
file contained no such rule** — it was a list of domains, and every one of the five was on
`*.telekom.net`. **The report had answered a question nobody asked (is this production?)
with an instrument that was pointed somewhere else (is this domain in scope?).**

**THE MOVE — READ THE SCOPE FILE LINE BY LINE BEFORE YOU APPLY IT TO A HOST.** And when a
filed report's scope reading disagrees with the scope file, **say so in the new report and
quote both** — because a reader who accepts the earlier report's premise will otherwise read
the new finding as a duplicate.

**AND THE FLAVOUR GAP IS THE FINDING.** A remediation scoped to the hosts of the earlier
report leaves the excluded ones running. This is the shape of **report `280`** (226's fix
missed 17 tenants), **report `309`** (the other two `gsus` flavours) and **report `311`** (the
`-dev`/`-stg` flavours of a platform whose own census had found them).

### L-MEASURE-WHAT-CONTENT-CAN-COME-BACK-BEFORE-YOU-SCORE-C:H

**"An unauthenticated SSRF that returns the response" and "an unauthenticated SSRF that
returns the response" are not the same sentence. The CONTENT-TYPE POLICY of the fetching
component decides how much data actually crosses the boundary — and it is often much
narrower than the fetch itself.**

**WHAT IT LOOKED LIKE.** The optimizer fetched an arbitrary URL and returned **16 870 bytes
of the target's own ICO**, byte-identically — a genuine server-side read. **AND IT
REFUSED SVG** with a fourth, distinct message: *"image type is not allowed"*. **SVG IS
TEXT.** So the endpoint could reach an internal host and read its **raster image assets**,
but **could NOT exfiltrate an internal endpoint's JSON, HTML or SVG** — **and those are
where the data would be.**

**THE MOVE — BEFORE YOU SCORE `C:H`, ASK WHAT THE BYTES CAN BE:**
* **what content types come back?** (a PNG is not a credential; a JSON document is)
* **is there a TEXT format the component would pass through?** (SVG, XML, JSON, plain text —
  **test the text format explicitly**, because the fetch succeeding says nothing about it)
* **and what does the component do with a body that is not the type it expects?**

**AND THE BOUND BELONGS IN THE REPORT.** The honest statement is *"the endpoint discloses
the **existence**, the **status** and the **raster image assets** of the hosts it can reach —
**not arbitrary internal data**"* — and the rating then rests on the **proven capability**,
with the sample that was actually read named explicitly. **A capability rating is legitimate;
a rating that quietly implies a data breach nobody demonstrated is not.**

### L-A-WILDCARD-ACAO-IS-NOT-THE-SAME-BUG-AS-A-REFLECTED-ACAO

**`Access-Control-Allow-Origin: *` and `Access-Control-Allow-Origin: <the request's origin>`
are different findings, and only the second is exploitable with credentials.**

**THE BROWSER'S RULE.** When the request's credentials mode is `include`, the Fetch
specification requires the `Access-Control-Allow-Origin` value to be **the request's own
origin** — **the wildcard is REFUSED**, so the response is not exposed to the attacker's page.
**So `ACAO: *` with `ACAC: true` is a misconfiguration, and a REFLECTED origin with
`ACAC: true` is the vulnerability.**

**AND THE MEASUREMENT must THEREFORE CLASSIFY ON THE VALUE, NOT ON THE PRESENCE OF THE
HEADER.** A fixed allowlist is **correct behaviour** — so send **two invented origins** and
require **both** to be echoed. A host that echoes neither is an allowlist and must be
recorded as such: in the sweep that produced this lesson, **eight hosts echoed a fixed vendor
origin, and an instrument that treated "ACAO is present" as the bug would have filed eight
false positives.**

**AND THE CREDENTIAL TYPE DECIDES THE IMPACT.** A **bearer token in `localStorage`** is
readable only by the origin's own script, so a cross-origin page cannot use it — a host with
`ACAC: true` and a bearer-token auth is **not** exploitable. An **IAP / SSO session cookie**
is sent automatically by the browser on a credentialed cross-origin request, so the
attacker's page needs only the **response** to be readable. **Check which one the host uses
before claiming `C:H`.**

## General lessons (2026-11-29 — the estate-wide screen that closed a class, and what made the zero trustworthy)

_First seen on the page triage_validation._

### L-ZERO — a clean zero is the output most likely to be wrong, so it needs its own proof

**A sweep that finds nothing has produced the one result that no reviewer will check.** A
reviewer reads "0 findings" and moves on; a false zero survives forever. **So a zero must carry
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

**Read the chain, not the headline.** "204 → 25 → 0" is a proof. "0 findings" is a claim.

### L-OBSERVER4 — a control that errored has not observed

**A probe that returns status 0 for every request makes every pair of halves compare EQUAL**, so
every candidate reads as "no differential", and the sweep prints a confident zero over 100 000
requests. **This is not a rare edge case: it is what a one-line helper bug does** -- a SNI-aware
connection that set its target-IP attribute on one object and then built a different object of the
same class, so every request raised and every body came back empty.

**THE CONTROL IS ONE REQUEST TO A HOST YOU KNOW ANSWERS, AND THE STATUS must not BE 0.** Run it
before the sweep and again after any change to the probe. **A sweep that has never produced a
non-zero status has observed nothing**, whatever its output says.

**AND THE RELATED RULE:** *a finding is only as good as the harness that produced it* -- so the
harness's own artefacts (the per-request identifiers, the encodings, the self-varying pages)
deserve the same rigour as the finding.

### L-DIFFREGION — read the differing region, not the verdict

When two responses differ, **the diff region is the evidence**, and it must be classified before
the pair is called a differential. In one sweep, 204 candidate pairs produced regions that were:
the payload's own echo (in four different encodings); a **correlation UUID**; a **random hex
token**; a **status digit** (`0` against `8`); and the **CSRF token** of a Rails sign-in page.

**Two general tests settle all of them:**

1. **THE FORM-INDEPENDENT ECHO TEST.** The two payloads of a boolean pair differ in exactly ONE
   character, so **a response differing only in that character is an echo**, whatever encoding
   carries it. (Comparing against a list of encodings instead produced 122 false survivors whose
   diff region was literally `1` against `2`.)
2. **THE CONTROL-AGAINST-ITSELF TEST.** **Request the control twice.** If the two control
   responses differ in the same region as the candidate does, **that region is the host's own
   noise** -- a correlation id, a nonce, a timestamp -- and the candidate is dead.

**A "differential" whose diff region is a UUID is not a differential.**

### L-REPRO — a result that happened once is not a result

**A WAF-bypass stage reported a bypass on a host; every repeat of the same request answered with
the block page.** A second host produced the same false verdict the same way. **Require the
result to reproduce** -- twice, for both halves of the claim: the thing that must be blocked has
to be blocked every time, and the thing that must get through has to get through every time.

**This is the same discipline as "a signal that reproduces once is a signal and not a finding",
and it applies to every technique that produces a verdict from a single observation.**

## General lessons (2026-11-29, second block) — the clean count that measured nothing

_First seen on the page triage_validation._

### L-CLEANCOUNT — a count of zero is a claim about the code, not about the target

**A harness printed `0` for "the obfuscations that reached the application" over sixteen hosts
and 200 requests, and the zero was beautiful.** **The loop that was supposed to set the flag
was MISSING FROM THE FILE** — so the counter read a key that was never written, and every row
was skipped.

**THE RULE: A CLEAN COUNT IS A CLAIM ABOUT THE CODE.** **Assert the loop exists** — count the
rows it was supposed to touch and fail loudly if it is zero — **and give every stage an observer
control that must produce a NON-ZERO result.** **The control for a parameter miner is one known
JS file that must return a body of non-zero length; the control for a bypass stage is one known
host whose bypass must reproduce; the control for a probe is one known host that must answer.**

**A LOOP THAT never RUNS PRODUCES THE SAME OUTPUT AS A LOOP THAT FINDS NOTHING, AND THAT IS WHY
THE OUTPUT CANNOT BE READ AS A NEGATIVE.**

### L-WAFDIFF — "the WAF blocked it" is a differential, and 865 became 16

**A sweep that classifies a host as WAF-blocked and skips it has created a blind spot, and the
classification has to be a DIFFERENTIAL.** **865 hosts were classified; for 722 the CONTROL
also answered `403`**, so those hosts refuse everything — **and refusing is an access control,
not a WAF.** **The genuine set -- the control is the application and the payload is blocked --
was 16.**

**AND THE IMPACT OF A BYPASS IS WHATEVER IS BEHIND IT, SO MEASURE THAT:** **if every parameter
returns the identical document, there is no sink**, and **if there IS a sink, the whole class
must be re-run THROUGH the bypass**, because the WAF was blinding the original sweep on exactly
those hosts.

### L-URLSPLIT — a helper that takes (host, path) must never be given a URL

**A fetch helper whose signature is `probe(host, path)` was called with a full URL**, so every
request resolved a hostname that was actually a URL, every fetch failed, and the stage reported
**"0 parameters"** across 704 hosts carrying 98 script surfaces. **SPLIT THE URL FIRST, AND
RUN ONE FETCH AS A CONTROL THAT must RETURN A NON-ZERO BODY.**

### L-WAFPATH — the path that is MEANT to get past the WAF must still RECOGNISE the WAF

**The harness had a `--waf` path that re-sent the boolean pair in the obfuscated forms which get
past a WAF. It had NO WAF CHECK -- because the whole point of that path is to get past the
WAF.** **THE CONSEQUENCE WAS 120 FALSE CANDIDATES:** on the hosts whose WAF blocks the obfuscated
forms too, both halves came back as the WAF's **block page**, and the block page carries a
per-request artefact -- **the CloudWAF "FALSE ALARM ID", `02-55-47-20261129141629-fe4a1319`** --
which differs between the two requests. **So two block pages differed, and the harness said
DIFFERENTIAL.**

**TWO GENERAL RULES:**
  * **A per-request artefact on a BLOCK PAGE belongs in the NOISE SET** -- it is a per-request
    identifier like any other, and a normaliser that does not know about it manufactures a
    differential out of a block page;
  * **and the order of the checks matters: THE WAF CHECK COMES BEFORE THE ERROR CHECK AND
    BEFORE THE DIFFERENTIAL**, because a block page that also contains the word "error" must read
    as a block page.

**THE OBSERVER CONTROL FOR THIS CLASS IS SPECIFIC AND CHEAP: A HOST KNOWN TO BLOCK THE PAYLOAD
Must READ `WAF` (OR `STILL-BLOCKED`) AND never `DIFFERENTIAL`.** **A harness that reads a known
block page as a differential has no WAF check, and every candidate it produces after that is
noise.**

## Lessons appended 2026-11-29 (fifth block) — four ways a "closed class" can be closed too early

_First seen on the page triage_validation._

### L-ZERONOTCLOSED — a class closed on GUESSED parameter names is NOT closed

**The gate question "did you check this?" has a hidden second question: "did you check it with the
parameter the application actually reads?"** **A sweep over eight GUESSED parameter names
(`id`, `q`, `search`, `filter`, `sort`, `name`, `user`, `order`) proved nothing about WordPress's
`s` or `rest_route`, about ServiceNow's `sysparm_query`, or about GitLab's `order_by`.**

**THE TEST FOR A CLASS-CLOSURE CLAIM: THE PARAMETER NAMES must BE TRACEABLE TO THE APPLICATION.**
  * **THEY COME FROM THE APPLICATION'S OWN BUNDLE** (the mined list — 586 names across 50 hosts
    here), **OR**
  * **THEY COME FROM THE PRODUCT'S OWN SPECIFICATION** (`s` and `rest_route` for WordPress,
    `sysparm_query` for ServiceNow, `order_by` for GitLab), **OR**
  * **THEY COME FROM A DOCUMENTED ALLOW-LIST** the application's own error message names.

**A closure that names only the eight guessed names is a closure of the ATTACKER'S vocabulary, and
a triager who knows the product will say so in one line.** **This is the same failure mode as
L-CLEANCOUNT: a count of zero is only as wide as the vocabulary that produced it.**

### L-NAMENOTHOST — a certificate SAN is a NAME until it resolves

**A report or a session note that says "N new hosts" when the N came from a certificate's SAN
list is wrong unless every name was resolved.** **Measured: 47 SAN names → 9 resolve, 38 NXDOMAIN.**
**The 38 are the names of decommissioned services still carried on a shared certificate — and a
host that answers `404` at the root may still serve a real API under a prefix, so "NXDOMAIN" is
the only test that settles it.**

**THE VALIDATION QUESTION: FOR EVERY HOST THE CLAIM CALLS NEW, WAS IT RESOLVED AND WAS IT
REQUESTED?** **A name in a certificate is evidence that the CERTIFICATE covers it, not evidence
that the SERVICE exists.**

### L-SCOPEGATE — the request count is also a scope count

**A harness that reads the shared host corpus without re-applying the scope filter sent 20 993
requests to hosts the programme EXCLUDES.** **The scope gate is not a property of the corpus
file — it is a property of the programme, and every harness must carry it.**

**THE VALIDATION QUESTION: CAN YOU ACCOUNT FOR EVERY REQUEST YOUR HARNESS MADE BY HOST, AND IS
EVERY HOST IN SCOPE?** **A harness that prints its own request count but not its own scope
filter cannot be audited by anyone reading the output.**

### L-HARNESSHASH — the number describes a FILE, and the file can change

**A WAF check was added mid-session; four parallel workers were already running against the older
file; their first pass produced 240 DIFFERENTIAL rows that were ALL false positives; one worker
caught the change, re-proved every row by hand, re-ran, and recorded the SHA-256 of the file it
used.**

**THE VALIDATION QUESTION FOR A PARALLEL RUN: WHICH VERSION OF THE HARNESS PRODUCED THIS
NUMBER?** **If the output does not carry the hash, it does not carry the answer.** **And the
worker that notices the change must PROVE the old numbers were false before discarding them —
"the harness changed, so I am re-running" is not the same as "the harness changed, so the old
numbers were wrong".**

### L-WORDPRESSPARAM — the product's own parameter names are the ones worth the extra pass

**Four names carry most of the risk and none of them is guessed:** `s` and `rest_route`
(WordPress), `sysparm_query` (ServiceNow — it is the QUERY LANGUAGE, not a filter), `order_by`
(GitLab — an allow-listed column name), `search` (the GitHub/Gitea/GitLab REST APIs). **A
product-specific parameter is a **different code path** from a generic one, and the generic sweep
never reaches it.**

## L-LINEARDIFF — the same, for the triage side

_First seen on the page triage_validation._

**`difflib.SequenceMatcher(..., autojunk=False)` ON TWO 60 KB HTTP BODIES IS QUADRATIC.** **THE
TRIAGE OF 38 CANDIDATES RAN FOR OVER AN HOUR ON EIGHT CORES AND WAS KILLED.** **THE FIX IS O(n):
STRIP THE COMMON PREFIX AND THE COMMON SUFFIX, AND SPLIT only THE SMALL MIDDLE.** **A DIFF THAT
TAKES AN HOUR PER CANDIDATE IS NOT A TRIAGE, IT IS A HANG — AND A TRIAGE THAT CANNOT FINISH
PRODUCES NO VERDICT AT ALL, WHICH IS THE SAME FAILURE AS A HARNESS THAT PRINTS A CLEAN ZERO.**

### L-QUOTEINERT — "THE VALUE IS SERVED AS A DOCUMENT" IS NOT "THE VALUE IS EXECUTED"

**THE TRIAGE TRAP: A FINDING CLAIMS THAT A CUSTOMER-SUPPLIED VALUE IS SERVED AS EXECUTABLE
JAVASCRIPT, AND THE TRIAGER READS THE SERVED DOCUMENT AND FINDS THE VALUE IN **DOUBLE QUOTES** --
WHICH MEANS IT IS LITERAL TEXT AND THE WHOLE FINDING FALLS.**

**THE MEASURED CASE: `VITE_APP_ORG_NAME: "${orgName}",` -- EIGHT TENANTS STORED THE LITERAL
PLACEHOLDER. **A TEMPLATE EXPRESSION NEEDS BACKTICKS.** **THE INJECTION PATH WAS OPEN (THE
FILE IS `application/javascript`, LOADED BY A `<script src>`, WITH **NO CSP**) -- BUT THE VALUE AS
SERVED WAS INERT.**

**THE FOUR-QUESTION TRIAGE GATE:**
  1. **HOW IS THE VALUE QUOTED IN THE SERVED DOCUMENT? READ IT VERBATIM.** **DOUBLE QUOTES ->
     INERT. BACKTICKS -> LIVE. A JSON STRING -> INERT UNLESS THE PRODUCER ESCAPES THE QUOTE.**
  2. **WHO GENERATED THE DOCUMENT, AND DOES IT ESCAPE?** **IF IT IS A TEMPLATE OR A CONCATENATION
     WITH NO ESCAPING, A CUSTOMER-CONTROLLED VALUE IS A REAL BREAKOUT CANDIDATE.**
  3. **IS THERE A SINK?** **THE VALUE must BE **RENDERED** SOMEWHERE. **AN EXPORTED VALUE IS NOT
     A SINK.** **AND THE RENDERING IS IN THE TEMPLATES AND IN THE LAZY CHUNKS, WHICH ARE IN THE
     SOURCE MAP AND THE CHUNK LIST -- NOT IN THE ENTRY BUNDLE.**
  4. **CAN A REAL VALUE EXERCISE IT? (SEE `L-BREAKOUTDATA`.)**

**AND THE MIRROR READING, WHICH IS HOW THE LEAD WAS FOUND AT ALL: **A `${...}` INSIDE STORED DATA
IS A POINTER TO THE PRODUCER.** **EITHER IT IS A GENERATION BUG IN THE PRODUCER -- WHICH IS A
DATA-QUALITY OBSERVATION AND OFTEN THE only FINDING -- OR IT IS A LIVE TEMPLATE EXPRESSION, IN
WHICH CASE THE PRODUCER EVALUATES CUSTOMER-CONTROLLED DATA AND THE FINDING IS SERIOUS.**

### L-BREAKOUTDATA — A MISSING ESCAPE IS NOT A FINDING UNTIL A REAL VALUE EXERCISES IT

**THE TRIAGE GATE THAT KILLS THE MOST FALSE POSITIVES IN THIS CLASS: **SHEER THE STORED DATA
BEFORE CALLING THE DEFECT LIVE.**

**THE MEASURED CASE: THE FLEET HELD **151 DISTINCT CUSTOMER-SUPPLIED LEGAL NAMES**, AND EXACTLY
**ONE** CARRIED AN HTML METACHARACTER: `&` IN `"Meleghy & Cie. Automotive GmbH"`. **AN
AMPERSAND IS NOT A BREAKOUT. **AND THE REQUEST-INFLUENCE TEST HELD: NO HEADER AND NO QUERY
PARAMETER REACHED THE FIELD.**

**THE GATE, IN THREE STEPS:**
  1. **SHEER THE FLEET.** **COLLECT THE ACTUAL STORED VALUES AND COUNT THE ONES THAT CARRY THE
     BREAKOUT CHARACTER.** **IF NONE DOES, THE DEFECT IS **LATENT**, NOT LIVE.**
  2. **CAN ANY REQUEST PATH CHANGE THE VALUE?** **IF THE VALUE IS STORED DATA AND NO REQUEST
     INFLUENCES IT, THEN THE ATTACKER NEEDS AN ACCOUNT THAT WRITES IT -- AND THAT IS A PREREQUISITE
     THAT must BE **ESTABLISHED**, NOT ASSUMED.**
  3. **AND IF THE WRITE PATH CANNOT BE ESTABLISHED, THE HONEST VERDICT IS A **CLOSURE**, NOT A
     REPORT** -- WITH THE MEASUREMENT RECORDED SO THE NEXT SESSION DOES NOT RE-OPEN IT.**

**THE GENERAL RULE: **A MISSING ESCAPE WITH NO EXPLOITABLE INPUT IS A HARDENING OBSERVATION. **A
MISSING ESCAPE WITH AN EXPLOITABLE INPUT IS A FINDING. **THE DIFFERENCE IS THE DATA, AND THE
DATA must BE MEASURED.**

### L-PAIRMATRIX — WHEN A BINDING BETWEEN TWO VALUES IS THE QUESTION, A SINGLE CROSSED REQUEST IS
NOT THE TEST

**THE TRIAGE TRAP: A SINGLE CROSSED REQUEST SAYS SOMETHING AMBIGUOUS, AND THE AMBIGUITY GETS
REPORTED AS A FINDING.**

**THE MEASURED CASE: EVERY TENANT OF A MULTI-TENANT PLATFORM PUBLISHED ITS OWN OIDC `client_id`
AND ITS OWN `redirect_uri`, ALL TENANTS PROXIED THE SAME REALM, AND A PRIOR REPORT HAD ALREADY
PROVED THE REALM'S **ALIAS SET** WAS NOT TENANT-SCOPED. **THE HYPOTHESIS WAS GOOD: IF A
TENANT'S CLIENT IS NOT BOUND TO ITS OWN ORIGIN, A TENANT CAN COMPLETE AN AUTHORIZATION_CODE FLOW
FOR ANOTHER TENANT'S CLIENT AND RECEIVE THAT TENANT'S DATA.** **THE FIRST MEASUREMENT WAS 42x
`200` AND 78x `400` -- AMBIGUOUS.**

**THE MATRIX THAT RESOLVED IT -- 3 x 184 x 3 = 1 656 REQUESTS:**

| the cell | the first half | the second half | the verdict |
|---|---|---|---|
| **C2** | **A's own client** | **B's origin** | **552/552 -> `400 invalid redirect_uri`** |
| **C3** | B's client | B's origin | 303 accepted |
| **C4** | B's client | A's origin | 552/552 -> `400` |
| the control | a bogus client | anything | `400 invalid client` |
| the control | the tenant's own | the tenant's own | `200` |

**THE AMBIGUITY WAS THE BENIGN CASE: **THE REALM SERVES THE LOGIN PAGE FOR ANY VALID PAIR,
**WHATEVER TENANT'S PROXY THE REQUEST CAME THROUGH**. **THE PROXY HOST IS NOT THE BOUNDARY; THE
BACKEND'S OWN REGISTRATION IS.**

**THE GATE: **WHEN THE QUESTION IS "IS VALUE A BOUND TO VALUE B", MEASURE THE MATRIX OF (A, B),
NOT THE SINGLE CROSSED CELL. **AND READ THE ERROR TEXT -- "invalid redirect_uri" AND "invalid
client" ARE DIFFERENT VERDICTS AND THEY ARE THE PROOF OF WHICH CHECK FIRED.**

### L-FLEETDELTA — A FLEET GROWS, AND A REPORT'S HOST LIST IS A SNAPSHOT

**THE TRIAGE TRAP: A NEW FINDING NAMES A HOST THAT A PRIOR REPORT OF THE SAME CLASS ALSO COVERS,
AND THE TRIAGER CLOSES IT AS A DUPLICATE -- OR THE HUNTER FILES IT AND IT IS CLOSED AS ONE.**

**THE ARITHMETIC IS THE only ANSWER, AND IT IS CHEAP:**

| | the count |
|---|---|
| the prior report's host set | 149 |
| the same fleet, measured today | **202 of 202** |
| **the DELTA** | **+53 TENANTS** |

**THE GATE: **COMPUTE `|new_hosts − prior_hosts|` EXPLICITLY, AND SAY SO IN THE REPORT.** **AND
RE-MEASURE THE FLEET RATHER THAN TRUSTING THE OLD NUMBER -- THE OLD NUMBER IS A SNAPSHOT OF ONE
DAY'S ENUMERATION.**

**AND THE MEASUREMENT must BE HONEST ABOUT ITS OWN BOUNDS: **THE MAP'S HASH IS **PER TENANT**,
SO THE MAP NAME IS DISCOVERED FROM EACH TENANT'S OWN `index.html` AND never GUESSED; THE READ IS
**BOUNDED TO A `Range` REQUEST** (202 UNBOUNDED READS OF A 2.6 MB MAP WOULD MOVE 525 MB); AND
**ONE MAP PER DISTINCT BUILD IS READ IN FULL** TO PROVE `sourcesContent` RATHER THAN ASSUME IT --
BECAUSE A MAP'S KEY ORDER PUTS THE GIANT `mappings` STRING FIRST, SO A HEAD OR MIDDLE PROBE CANNOT
PROVE `sourcesContent` AT ALL.**

**THE TRIAGE TRAP: A HARNESS PRINTS A CLEAN ZERO, AND THE ZERO IS BELIEVED, AND THE ZERO IS
VOID.**

**THE MEASURED CASE: THE CHUNK SWEEP FETCHED **0 OF 452 CHUNKS** -- A PERFECT ZERO -- BECAUSE
`host = url.split('/', 1)[0]` WAS APPLIED TO A VALUE THAT WAS **Only A PATH**, AND THE FIRST
ELEMENT OF A PATH IS THE EMPTY STRING.** **THE FIX WAS ONE LINE, AND THE 454 CHUNKS ARE WHAT
PROVED THE APPLICATION'S SENSITIVE FIELD IS **Never RENDERED** -- THE FINDING THE HUNT WAS AFTER.**

**THE GATE: **EVERY SWEEP THAT PRINTS A ZERO must BE RUN ONCE AGAINST A REQUEST KNOWN TO
ANSWER.** **IF IT PRINTS ZERO THERE, THE ZERO IS VOID.** **AND THE DEFECTS THAT PRODUCE CLEAN
ZEROS ARE THE DANGEROUS KIND, BECAUSE THEY LOOK LIKE A RESULT.**

**THE FOUR THIS HUNT HAS NOW FOUND: (i) A URL BUILT BY SPLITTING A PATH; (ii) A STATUS-0 RETURN
THAT PRINTS A CLEAN ZERO; (iii) A RESPONSE-BODY WINDOW TOO SMALL TO HOLD THE MARKER; (iv) A
VERDICT HELPER THAT CAN FIRE ON THE CONTROL.**

### L-ERRISERROR — AN ERROR SIGNATURE must REQUIRE AN *ERROR* SHAPE, AND A SCHEMA DOCUMENT
DESCRIBING ITS OWN BACKING STORE IS THE WORST FALSE POSITIVE

**THE TRIAGE TRAP: A DBMS-SIGNATURE REGEX MATCHES THE WORD "PostgreSQL" IN A TYPE DESCRIPTION
AND THE CANDIDATE IS REPORTED AS A SQL ERROR IN A `200`.**

**THE MEASURED CASE: A GITLAB GRAPHQL SCHEMA CONTAINED "Instance wide usage data for events stored
in either PostgreSQL (default) or ClickHouse (when configured)" -- AND THE SIGNATURE FIRED ON IT.**

**THE GATE: **THE SIGNATURE must DEMAND THE ERROR'S SHAPE -- THE COLON, THE PUNCTUATION, THE
PHRASE THAT only APPEARS IN AN ERROR STRING:**
```
sql syntax error | syntax error at or near | unclosed quotation | PSQLException: |
BadSqlGrammar | SQLGrammarException | SQLException: | Invalid column name |
Unknown column | Undefined table | relation "..." does not exist | could not determine data type |
SQLITE_ERROR | ORA-\d{5} | MySQLSyntaxErrorException | com\.mysql\.jdbc\.exceptions
```
**A PRODUCT NAME, A STORAGE-ENGINE NAME OR A SENTENCE IN A DESCRIPTION IS NOT AN ERROR. **AND
THE SIGNATURE must ALSO BE PROVEN ON THE CONTROL, BECAUSE A SIGNATURE THAT FIRES ON A CLEAN REQUEST
IS A PATTERN AND NOT A SIGNAL.**

### L-SCOPEOFZERO — "0 DIFFERENTIALS" must BE STATED IN THE UNITS THE TEST WAS IN

**THE TRIAGE TRAP: A REPORT (OR A CLOSURE NOTE) SAYS "0 SQLi ACROSS 109 216 REQUESTS", AND THE
TRIAGER ACCEPTS IT, AND THE 109 216 WERE **ALL SENT AT THE ROOT PATH**, WHERE A SINGLE-PAGE
APPLICATION READS NOTHING.**

**THE MEASURED CASE: **THE SWEEP SENT `/?name=<PAYLOAD>` ON EVERY HOST. **AN SPA SERVES THE SAME
SHELL FOR EVERY PATH AND EVERY QUERY STRING, SO EVERY ONE OF THOSE 109 216 REQUESTS ESTABLISHED
Only THAT **THE ROOT DOCUMENT IS PARAMETER-INSENSITIVE** -- WHICH IS AN SPA'S NATURE.**

**THE GATE, IN THREE QUESTIONS, AND THEY must ALL BE ANSWERABLE FROM THE RESULT FILE:**
  1. **AT WHAT PATH WAS THE PAYLOAD SENT?** **"AT THE ROOT" AND "AT THE APPLICATION'S OWN API
     PATH" ARE DIFFERENT TESTS AND THE SECOND IS THE ONE THAT MEANS SOMETHING.**
  2. **HOW MANY OF THE PAIRS WERE **ADJUDICATED** -- COMPARED, WITH A STABLE CONTROL?** **NOT HOW
     MANY REQUESTS WERE SENT.**
  3. **HOW MANY OF THE PAIRS WERE AGAINST AN ENDPOINT THAT **ACTUALLY EXISTS**?** **A NEGATIVE
     AGAINST A 404 SHELL OR A 401 GATE IS VACUOUS, AND IT must BE COUNTED AS VACUOUS.**

**THE HONEST FORM OF THE CLAIM: **"0 DIFFERENTIALS ACROSS **3 689 ADJUDICATED PAIRS AT 59 REAL
ENDPOINTS OVER 65 HOSTS**, PLUS **N** AT THE MINED NAMES ON THE DEEP ENDPOINTS" -- AND **"6 101
PAIRS WERE VOID (the control varies by itself), 145 HOSTS WERE UNREACHABLE (blocked at the
control), AND 1 345 WERE WAF-BLOCKED."****

**THE GENERAL RULE: **A COUNT IS NOT A COVERAGE STATEMENT. **A COUNT PLUS THE UNIT IT WAS
MEASURED IN IS.**

### L-VACUOUSZERO — A ZERO AGAINST A SURFACE THAT READS NOTHING IS NOT A CLOSURE

**THE TRIAGE TRAP: A SWEEP PRINTS A CLEAN ZERO, THE ZERO IS READ AS A CLOSURE, AND THE SURFACE
WAS ONE THAT COULD NOT HAVE PRODUCED A DIFFERENTIAL.**

**THE MEASURED CASE, IN TWO SHAPES:**
  * **THE VACUOUS PATH.** **A PREFIX-LEVEL ENDPOINT LIST (`/api`, `/api/v1`, `/api/v2`) RESOLVED BY
    A PREFIX PROBE CONTAINS **PREFIXES, NOT ENDPOINTS**. **AND WHEN THE SWEEP'S OWN NAMES WERE PUT
    ON THEM: **1 554 PAIRS, 100 % "NO EFFECT"** -- AND OF THE 398 PAIRS AGAINST A `200`, THE
    ENDPOINTS WERE `/health`, `/openapi.json`, `/docs`, `/.well-known/openid-configuration` AND
    `/index.html` -- **NOT ONE A DATA API.** **A 100 % VACUITY RATE IS THE SIGNATURE OF A SURFACE
    THAT CANNOT ANSWER.**
  * **THE VACUOUS CARRIER.** **A PARAMETER SENT AT THE ROOT OF AN SPA IS READ BY NOTHING** (see
    `L-SCOPEOFZERO` above).

**THE GATE: **A NEGATIVE IS only A CLOSURE IF THE SURFACE **COULD HAVE** ANSWERED DIFFERENTLY.**
**AND THE PROOF THAT IT COULD HAVE IS THE CONTROL: **TWO DIFFERENT BENIGN VALUES must PRODUCE
DIFFERENT ANSWERS BEFORE THE INJECTION PAIR IS EVEN SENT.** **IF THEY do not, THE PARAMETER never
REACHED A FILTER, AND THE NEGATIVE IS VACUOUS BY CONSTRUCTION.**

**AND THE TELL: **IF THE VACUITY GUARD FIRES ON **EVERY** REQUEST, THE SWEEP IS WRONG, NOT THE
TARGET.**

### L-UNREACHABLE — REPORT THE COVERAGE IN FOUR BUCKETS, never IN TWO

**THE TRIAGE TRAP: "147 HOSTS WERE EXCLUDED AS WAF" READS AS "147 HOSTS WERE CONSIDERED AND
FOUND NOTHING". **IN THE MEASURED CASE, **117 OF THE 147 ANSWERED `403` OR `418` ON THE
**CONTROL** TOO** -- 77 x `403` AND 40 x `418` -- **SO THEY WERE **UNREACHABLE**, NOT UNTESTED, AND
Only **30** HAD A REAL APPLICATION CONTROL.**

**THE FOUR BUCKETS, AND EVERY CLOSURE must REPORT ALL FOUR:**
| the bucket | the meaning |
|---|---|
| **the ADJUDICATED PAIRS** | a control and a pair were actually compared |
| **the VOID PAIRS** | the control varies by itself, so the pair was never comparable |
| **the UNREACHABLE HOSTS** | the control is blocked too |
| **the WAF-BLOCKED HOSTS** | the control is normal and the payload is blocked |

**AND THE CONSEQUENCE: **"0 DIFFERENTIALS OVER 109 216 REQUESTS" AND "0 DIFFERENTIALS OVER 3 689
ADJUDICATED PAIRS" ARE NOT THE SAME CLAIM, AND only THE SECOND IS A CLOSURE.** **AND A TRIAGER
WHO ASKS "HOW MANY PAIRS WERE ACTUALLY COMPARED?" SHOULD NOT HAVE TO READ THE HARNESS TO ANSWER.**

### L-ADJUDICATORNOTWEAKER — RE-ADJUDICATE EVERY CANDIDATE WHEN THE ADJUDICATOR CHANGES

**THE TRIAGE TRAP: A CANDIDATE IS RE-EXAMINED BY HAND, IT IS WRITTEN UP AS AN ECHO, IT IS THEN
MACHINE-ADJUDICATED BY AN ARBITER, AND THE ARBITER'S NOISE LIST IS **WEAKER** THAN THE DETECTOR
THAT PRODUCED IT -- SO THE ARBITER CANNOT REPRODUCE THE DETECTOR'S OWN READING OF "NOISE".**

**THE MEASURED CASE: **THE ARBITER CARRIED **FIVE** NOISE PATTERNS AND THE DETECTOR CARRIED
**SEVENTEEN** -- **AND THE TWELVE MISSING ONES INCLUDE THE CLOUDWAF "FALSE ALARM ID" AND THE 418
BLOCK PAGE'S PER-REQUEST IFRAME FRAGMENT, WHICH ARE **THE WHOLE** OF THE "DIFFERENTIAL" ON A
CLOUDFRONTED HOST.**

**THE GATE: **WHEN THE ADJUDICATOR'S LIST CHANGES, **EVERY EXISTING CANDIDATE must BE RE-JUDICATED
-- AND THE COUNT OF CANDIDATES THAT DISAPPEAR IS THE MEASURE OF HOW BAD THE OLD ADJUDICATOR WAS.**
**AND THE ARBITER'S LIST must BE THE **UNION** OF EVERY LIST ANY DETECTOR USES, BECAUSE **THE
ADJUDICATOR must never BE WEAKER THAN THE DETECTOR**.**

**AND THE CHEAPER TEST, WHICH NEEDS NO LIST AT ALL: **SEND THE SAME REQUEST TWICE AND DIFF IT.**
**IF THE DIFFERING REGION MOVES OR ITS CONTENT CHANGES BETWEEN TWO IDENTICAL REQUESTS, IT IS
NOISE.**

### L-MINERQUALITY — A MINED NAME THAT WAS never SENT IS A GAP IN THE MINER, NOT IN THE COVERAGE

**THE TRIAGE TRAP: A CLOSURE CLAIMS "THE APPLICATION'S OWN 313 MINED PARAMETER NAMES WERE SENT".
**THE MEASURED CASE: **THE MINER PRODUCED 586 NAMES, BUT **145 WERE ONE OR TWO CHARACTERS** (`e`,
`a`, `c`, `n`) **-- THE PRODUCT OF A REGEX MATCHING JS OBJECT-LITERAL KEYS -- AND 206 WERE
ARRAY-INDEX NOTATION**, **LEAVING 234 REAL-LOOKING AND only **34** SQL-REACHABLE.** **AND `keep[:26]`
SILENTLY DROPPED 262 MORE.**

**THE GATE: **BEFORE A MINED SET IS CLAIMED AS COVERAGE, PUBLISH THE SET'S QUALITY: **HOW MANY,
HOW MANY ARE REAL-LOOKING, HOW MANY ARE SQL-REACHABLE, AND HOW MANY WERE ACTUALLY SENT.** **AND
THE FILE-NAME TRAP: **THE MINER WROTE `*_sf.json` AND THE SWEEP READ `*.json` -- A **2-BYTE
`{}`** -- SO EVERY HOST RECEIVED only THE GENERIC NAMES AND **THE DISTINCT PARAMETER SET OVER ALL
704 ROWS WAS **ONE**.**

**THE GENERAL RULE: **Never TRUST THAT A FILE THE HARNESS READS CONTAINS WHAT THE HARNESS
PROMISES. **ASSERT ON THE CONTENT, AND MAKE THE DISTINCT PARAMETER SET COUNT PART OF THE OUTPUT.**

### L-SCOPEOFZERO — THE FOUR BUCKETS, AND THE FIFTH ONE THAT IS NOT A NEGATIVE

**Caution CORRECTED IN PLACE (2026-11-30): **THE "IGNORED" BUCKET **Must not BE A SKIP.** **A LOCAL
KNOWN-VULNERABLE ENDPOINT SHOWED THAT **AN EXACT-MATCH LOOKUP MISSES ON BOTH BENIGN VALUES**, SO
THE "IGNORED" TEST FIRES ON AN INJECTABLE PARAMETER. **SO THE BUCKET IS A **LABEL** ON THE ROW
("THIS VALUE MATCHES NOTHING"), AND **THE INJECTION PAIR IS always SENT.**

**THE TRIAGE TRAP: **A CLOSURE SAYS "0 DIFFERENTIALS ACROSS 354 SURVIVORS", AND EVERY ONE OF
THOSE 354 WAS **NOT** A DIFFERENTIAL AT ALL -- IT WAS **THE SAME DOCUMENT WITH ITS KEYS IN A
DIFFERENT ORDER**, OR **THE SAME PAGE WITH A DIFFERENT PER-REQUEST NONCE.**

**THE MEASURED CASE, IN TWO SHAPES:**
  * **THE JSON KEY ORDER.** **20 IDENTICAL REQUESTS -> **4** DISTINCT RAW BODIES, **1** DISTINCT
    CANONICAL BODY. **Only 24 % OF THE 190 PAIRS OF IDENTICAL REQUESTS AGREED RAW.**
  * **THE PER-REQUEST NONCE.** **8 IDENTICAL GETS -> **8** DISTINCT RAW BODIES AND **64** DIFFERING
    REGIONS, ALL RANDOM HEX.**

**AND THE DECISIVE FACT, WHICH IS THE CHEAPEST TEST IN THE WHOLE CLASS: **THE INJECTED PAYLOAD
APPEARED IN **0** OF THE 354 BODIES.** **IF THE VALUE never APPEARS IN THE OUTPUT, THE OUTPUT IS
NOT REFLECTING IT, AND THE DIFFERENCE IS THE HOST'S OWN NOISE.**

**THE FIVE BUCKETS, AND EVERY CLOSURE must REPORT ALL FIVE:**
| the bucket | the meaning |
|---|---|
| **ADJUDICATED** | a stable surface, the control and the pair compared |
| **IGNORED** | two benign values give the same document, so **the parameter reaches no filter** -- **not a negative about SQLi** |
| **VOID** | the two identical controls differ, so the surface is not byte-stable |
| **UNREACHABLE** | the control is blocked too |
| **WAF-BLOCKED** | the control was the application and the payload was blocked |

**AND THE GATE: **BEFORE THE INJECTION PAIR, ASK WHETHER THE SURFACE IS BYTE-STABLE, BY REQUESTING
THE CONTROL TWICE.** **IF THE TWO IDENTICAL CONTROLS DIFFER, **NO PAIR ON THAT SURFACE CAN BE
ADJUDICATED** -- AND A TRIAGER WHO ASKS "HOW MANY PAIRS WERE ACTUALLY COMPARED?" must not HAVE TO
READ THE HARNESS TO ANSWER.**

### L-SELFTEST — a harness that prints a zero must be shown to see a difference first

**THE TRIAGE TRAP: **THE FIXED HARNESS PRINTS A PERFECT ZERO, AND THE ZERO IS READ AS A CLOSURE --
WHILE THE HARNESS'S OWN STRIPPER COULD HAVE BEEN SO AGGRESSIVE THAT IT WOULD CALL **EVERY**
CANDIDATE AN ECHO.**

**THE MEASURED CASE: **THE HARNESS'S ECHO STRIPPER USED A **SET** OF THE PAYLOAD'S SPELLINGS, AND
A SET HAS **NO ORDER** -- **SO THE SHORT MARKER FORM WAS SOMETIMES STRIPPED BEFORE THE FULL
PAYLOAD FORM, WHICH DESTROYED THE FULL FORM'S MATCH AND LEFT THE PAYLOAD'S TAIL BEHIND, WHICH READ
AS A DIFFERENTIAL.** **THE FIX WAS ONE LINE (`sorted(..., key=len, reverse=True)`).**

**THE GATE: **A HARNESS THAT PRINTS A ZERO must BE RUN ON AN INPUT KNOWN TO DIFFER -- **AND THE
SELF-TEST must INCLUDE THE HARD CASE: **A REAL VALUE DIFFERING **WHILE THE PAYLOAD IS ALSO
ECHOED** -> THE VERDICT must BE `DIFFERENTIAL`.** **A STRIPPER THAT IS TOO AGGRESSIVE TURNS EVERY
CANDIDATE INTO AN ECHO, AND THE SWEEP PRINTS A BEAUTIFUL ZERO.**

**AND THE ORDERING RULE: **ANY "REMOVE EVERY SPELLING OF X" STEP must HAVE A DETERMINISTIC ORDER,
AND THE ORDER must BE **LONGEST-FIRST** -- BECAUSE THE SPELLINGS ARE NESTED INSIDE EACH OTHER.**

### L-SCOPEOFZERO — THE SHAPE OF THE BOOLEAN PAIR IS PART OF THE SCOPE OF THE ZERO

**THE TRIAGE TRAP: **A CLOSURE SAYS "0 DIFFERENTIALS ACROSS 13 652 TIMING ROWS AND 3 689 ADJUDICATED
PAIRS", AND EVERY ONE OF THOSE PAIRS USED **ONE** BOOLEAN SHAPE -- `X' AND '1'='1` AGAINST
`X' AND '1'='2` -- **WHICH CANNOT DIFFER ON AN EXACT-MATCH OR NUMERIC PARAMETER AT ALL.**

**SO THE GATE, IN ONE QUESTION: **CAN THE PAIR ACTUALLY DIFFER IN THE CONTEXT IT WAS SENT IN?**
**AND THE THREE SHAPES A CLOSURE must NAME:**
  1. **THE STRING-AND SHAPE** -- `X' AND '1'='1` / `X' AND '1'='2`.
  2. **THE NUMERIC-AND SHAPE** -- `1 AND 1=1` / `1 AND 1=2`.
  3. **THE STRING-OR SHAPE** -- `X' OR '1'='1` / `X' OR '1'='2`.

**AND THE CONSEQUENCE: **A ZERO MEASURED WITH ONE SHAPE IS NOT A CLOSURE -- IT IS A MEASUREMENT OF
ONE SHAPE, AND THE CLOSURE must SAY SO.** **AND THE COST IS BOUNDED, BECAUSE **THE LADDER STOPS AT
THE FIRST DIFFERENTIAL** -- TWO EXTRA REQUESTS PER (HOST, PARAMETER), NOT TWELVE.**

### L-VACUITYLABEL — a gate that can produce a false negative is the most dangerous kind of gate

**THE TRIAGE TRAP: **A HARNESS SENDS TWO BENIGN VALUES AND **SKIPS** THE INJECTION PAIR WHEN THEY
MATCH -- **AND ON AN EXACT-MATCH LOOKUP BOTH ARBITRARY VALUES MISS, SO THE PARAMETER IS REPORTED AS
"REACHING NO FILTER" WHILE IT IS INJECTABLE.** **THE SWEEP THEN PRINTS A BEAUTIFUL ZERO.**

**THE MEASURED CASE: **THE HUNT'S OWN CORRECTED HARNESS DID EXACTLY THIS, AND THE **LOCAL
KNOWN-VULNERABLE ENDPOINT** WAS THE THING THAT CAUGHT IT.**

**THE GATE: **A MEASUREMENT MAY **LABEL** A ROW; IT MAY NOT **SKIP** A TEST. **AND THE LABEL
Must BE NAMED FOR WHAT IT SHOWS: **"THIS VALUE MATCHES NOTHING" -- NOT "THE PARAMETER IS
INERT", BECAUSE THE MEASUREMENT CANNOT SUPPORT THE SECOND CLAIM.**

**AND THE GENERAL RULE: **A GATE THAT CAN PRODUCE A FALSE NEGATIVE IS THE MOST DANGEROUS KIND OF
GATE, BECAUSE IT MAKES THE SWEEP PRINT A CLEAN ZERO. **WHEN A GATE IS UNDER DOUBT, MAKE IT A
LABEL.**

**THE ONE-LINE VERSION: **A CLOSURE must NAME THE BOOLEAN SHAPES IT USED, AND A ZERO MEASURED
WITH ONE SHAPE IS A MEASUREMENT OF ONE SHAPE, NOT A CLOSURE. **`X' AND '1'='1'` AGAINST
`X' AND '1'='2'` **CANNOT DIFFER ON AN EXACT-MATCH OR NUMERIC PARAMETER** -- BOTH HALVES MATCH
NOTHING -- **SO THE SHAPES ARE: THE STRING-AND, THE NUMERIC-AND (`1 AND 1=1`) AND **THE
STRING-OR (`X' OR '1'='1`), WHICH IS THE UNIVERSAL ONE**.

### L-UNSTABLESURFACE — a surface that is not byte-stable manufactures differentials

**THE TRIAGE TRAP: **A CANDIDATE LIST IS FULL OF "DIFFERENTIALs" THAT ARE **THE SAME DOCUMENT
WITH ITS KEYS IN A DIFFERENT ORDER**, OR **THE SAME PAGE WITH A DIFFERENT PER-REQUEST NONCE.**

**THE MEASURED CASE: **20 IDENTICAL REQUESTS PRODUCED **4** DISTINCT RAW BODIES AND **1** DISTINCT
CANONICAL BODY -- **Only 24 % OF THE 190 PAIRS OF IDENTICAL REQUESTS AGREED RAW.** **AND 8
IDENTICAL GETS PRODUCED **8** DISTINCT RAW BODIES AND **64** DIFFERING REGIONS, ALL RANDOM HEX. **AND
THE INJECTED PAYLOAD APPEARED IN **0** OF THE 354 CANDIDATE BODIES.**

**THE GATE: **THE CHEAPEST DECISIVE TEST IS **"DID THE PAYLOAD APPEAR IN THE OUTPUT AT ALL?"** **IF
NOT, THE OUTPUT IS NOT REFLECTING IT AND THE DIFFERENCE IS THE HOST'S OWN NOISE.** **AND THE
STRUCTURAL FIX: **CANONICALISE (SORT THE JSON KEYS) AND MAKE THE SURFACE'S STABILITY A GATE --
TWO IDENTICAL CONTROLS THAT DIFFER MEAN THE VERDICT IS `UNSTABLE`, A VOID, NOT A DIFFERENTIAL AND
NOT A NEGATIVE.**

### L-STRIPORDER — THE ECHO STRIPPER'S ORDER IS PART OF THE ADJUDICATION

**THE TRIAGE TRAP: **A HARNESS REMOVES THE PAYLOAD FROM A RESPONSE IN EVERY SPELLING IT COULD HAVE
BEEN ECHOED AS, USING A **SET** -- **AND A SET HAS **NO ORDER**, AND A SHORT FORM APPLIED FIRST
DESTROYS THE MATCH OF A LONGER ONE, LEAVING THE PAYLOAD'S TAIL BEHIND, WHICH READS AS A
DIFFERENTIAL.**

**THE MEASURED CASE: **THE HUNT'S OWN NEW HARNESS PRODUCED **5** FALSE DIFFERENTIALs THIS WAY. **THE
FIX WAS ONE LINE: `sorted(..., key=len, reverse=True)`.**

**THE GATE: **ANY "REMOVE EVERY SPELLING OF X" STEP must HAVE A **DETERMINISTIC ORDER**, AND IT
Must BE **LONGEST-FIRST**, BECAUSE THE SPELLINGS ARE NESTED INSIDE EACH OTHER.**

**THE TRIAGE TRAP: **THE FIXED HARNESS PRINTS A PERFECT ZERO, AND THE HARNESS'S OWN STRIPPER OR
GATE COULD HAVE BEEN SO AGGRESSIVE THAT IT WOULD CALL **EVERY** CANDIDATE AN ECHO.**

**THE GATE: **A HARNESS THAT PRINTS A ZERO must BE RUN ON AN INPUT KNOWN TO DIFFER -- **AND THE
SELF-TEST must INCLUDE THE HARD CASE: **A REAL VALUE DIFFERING **WHILE THE PAYLOAD IS ALSO
ECHOED** -> THE VERDICT must BE `DIFFERENTIAL`. **AND THE STRONGEST FORM OF THE PROOF IS **AN
END-TO-END RUN AGAINST A **LOCAL** KNOWN-VULNERABLE ENDPOINT** (A `http.server` BACKED BY SQLITE
CONCATENATING THE PARAMETER INTO THE SQL) -- **BECAUSE A PUBLIC TEST SITE THAT IS UNREACHABLE
ANSWERS `STATUS 0`, **WHICH IS THE "A PROBE THAT RETURNS 0 MAKES THE SWEEP PRINT A COMPLETELY VOID
ZERO" TRAP.**

### L-GENERATORORDER — a generator that truncates from its own marker must be run in ascending order, and nobody should be able to run it out of order

**THE TRIAGE TRAP: **A DOCUMENT IS BUILT BY SEVERAL SECTION GENERATORS, EACH OF WHICH **TRUNCATES
THE DOCUMENT FROM ITS OWN MARKER TO THE END** AND RE-APPENDS ITS OWN SECTION -- **SO THE SECTIONS
CAN BE REGENERATED IN ANY ORDER. **AND RUNNING THEM IN THE WRONG ORDER **DELETES THE SECTIONS
THAT FOLLOW** -- **AND THE DELETION IS SILENT, BECAUSE THE GENERATOR PRINTS A SUCCESS LINE.**

**THE MEASURED CASE: **THE EVIDENCE FILE HAD **31** SECTIONS AND **§21.30 WAS MISSING** AFTER A
FULL "FINALISE" RUN -- **AND THE CAUSE WAS THAT ONE GENERATOR RAN OUT OF ORDER AND TRUNCATED FROM
ITS OWN MARKER, DELETING §21.31 AND §21.32, WHICH A LATER GENERATOR RE-ADDED BUT THE ONE THAT
DELETED THEM DID NOT.** **AND THE CHECKLIST'S THREE NEW BLOCKS ENDED UP OUT OF NUMERIC SEQUENCE
FOR THE SAME REASON: **EACH GENERATOR APPENDS ITS OWN AND NOTHING ORDERS THEM.**

**THE FIX, AND IT IS THREE PARTS:**
  * **ONE ASSEMBLER, AND IT IS THE only ENTRY POINT.** **IT RUNS THE GENERATORS IN ASCENDING
    ORDER, REORDERS THE BLOCKS INTO NUMERIC ORDER, **AND THEN **VERIFIES** THAT THE SECTIONS ARE
    IN ORDER AND THAT NO BLOCK IS DUPLICATED.**
  * **AND THE VERIFICATION IS PART OF THE ASSEMBLER, NOT A SEPARATE STEP** -- **BECAUSE A CHECK
    THAT IS NOT IN THE ASSEMBLER IS A CHECK SOMEBODY WILL SKIP.**
  * **AND THE BLOCK DETECTOR must REQUIRE THE HEADER **AT COLUMN 0**:** **AN INDENTED CONTINUATION
    LINE THAT HAPPENS TO START WITH "AG127)" IS **THE TAIL OF THE PREVIOUS BLOCK**, NOT A BLOCK
    HEADER -- **AND A DETECTOR THAT STRIPS THE LINE FIRST CALLS IT A DUPLICATE AND DELETES A REAL
    ENTRY.**

**THE GENERAL RULE: **A DOCUMENT THAT IS BUILT BY SEVERAL GENERATORS HAS AN ORDERING
**INVARIANT**, AND THE INVARIANT must BE ENFORCED BY THE ONE THING THAT WRITES THE DOCUMENT -- **NOT
BY THE GENERATORS, WHICH CANNOT SEE EACH OTHER.**

### L-SCOPEOFZERO — THE NOISE IS IDENTIFIED BY ITS CONTEXT, AND A RESIDUAL ON AN UNSTABLE SURFACE IS A VOID

**THE ONE-LINE VERSION: **A HOST'S PER-REQUEST VALUE IS IDENTIFIED BY **WHERE** IT IS (THE SAME
PREFIX AND SUFFIX SURROUND IT EVERY TIME), **NOT** BY ITS VALUE (THE CANDIDATE'S COPY IS RANDOM AND
DIFFERENT) **AND NOT** BY A PATTERN (THE SERVICENOW NONCE IS **8** HEX CHARACTERS AND A 16-CHARACTER
RULE MISSES IT). **AND ON A SURFACE WHOSE TWO IDENTICAL CONTROLS DIFFERED, A RESIDUAL DIFFERENCE
AFTER THE MASKING IS **A VOID, NOT A DIFFERENTIAL** -- **THE SERVICENOW SHELL SHIFTS EVERY OFFSET
WHEN ITS NONCE CHANGES LENGTH.**

### L-SCOPEOFZERO — THE SUMMARY VERDICT must AGREE WITH EVERY PART'S VERDICT

**THE TRIAGE TRAP: **A ROW READS "ECHO" WHILE ITS OWN DETAIL SAYS "UNSTABLE", BECAUSE THE LOOP'S
FINAL VERDICT OVERWROTE A PART THAT COULD NOT BE ADJUDICATED. **THE GATE: **IF ANY PART COULD NOT
BE ADJUDICATED, THE SUMMARY IS **NOT** A NEGATIVE -- **AND THE ASSERTION IS TO PRINT THE VERDICT
AND THE DETAIL TOGETHER AND READ THEM AS ONE SENTENCE.**

**AND THE **FIFTH** INSTANCE, **MEASURED ON **TWO** REAL ROWS: **A ROW READS "**DIFFERENTIAL**"
WHILE ITS OWN DETAIL SAYS "**NOT AN INJECTION**", **BECAUSE A **DOWNGRADE** GATE CHANGED THE
PART'S VERDICT BUT **DID NOT CLEAR** THE RECORDED DIFFERENTIAL.** **AND THAT IS **THE MOST
DANGEROUS** OF THE FIVE, **BECAUSE A ROW THAT SAYS "DIFFERENTIAL" IS WHAT A TRIAGER READS FIRST.**

**AND THE RULE: **A DOWNGRADE must **CLEAR** THE RECORDED DIFFERENTIAL** -- **SO THE ROW'S
VERDICT CAN never DISAGREE WITH ITS OWN SHAPE VERDICTS** -- **AND THE ASSERTION IS THE SAME
ONE: **PRINT THE VERDICT AND THE DETAIL TOGETHER AND READ THEM AS ONE SENTENCE.** **A ROW THAT
SAYS "DIFFERENTIAL" AND "NOT AN INJECTION" IS **SELF-CONTRADICTORY** -- **AND A SELF-CONTRADICTORY
ROW IS **NOT** A FINDING, **IT IS A BUG IN THE HARNESS.**

### L-GENERATORORDER — THE ADDENDUM: **MAKE THE GENERATORS ORDER-INDEPENDENT, AND SPLICE THE
SECTIONS FROM FILES**

**SEE THE `L-GENERATORORDER` ABOVE. **THIS IS THE STRONGER FORM, AND IT WAS MEASURED THE HARD WAY:
**§21.30 AND §27.26 **BOTH VANISHED TWICE** -- **ONCE BECAUSE A GENERATOR TRUNCATED FROM ITS OWN
MARKER TO THE END, AND ONCE BECAUSE THE SECTION HAD never BEEN INSERTED AND WAS THEREFORE APPENDED
AT THE END, OUT OF ORDER.**

**THE THREE-PART FIX:**
  1. **A GENERATOR REPLACES **Only** ITS OWN SECTION** -- **THE SPAN FROM ITS MARKER TO THE **NEXT**
     `### ` HEADING AT COLUMN ZERO** -- **AND LEAVES EVERYTHING ELSE EXACTLY WHERE IT IS.**
     **AND THE "NEXT HEADING" IS FOUND BY A RULE THAT REQUIRES THE HEADING AT **COLUMN ZERO**,
     BECAUSE A PARAGRAPH THAT MERELY STARTS WITH `###` INSIDE A PROSE BLOCK IS NOT A HEADING.**
  2. **EVERY GENERATOR ALSO WRITES ITS BLOCK TO **ITS OWN FILE** (`sec_2130.md`, ...).**
  3. **AND THE ASSEMBLER **SPLICES** THOSE FILES INTO THE DOCUMENT **IN ORDER** -- **SO THE ORDER IS
     A PROPERTY OF THE ASSEMBLER AND NOT OF THE RUN ORDER.**

**AND THE POINT OF ALL THREE: **THE ORDERING INVARIANT must not BE A TRAP THAT A SINGLE
MIS-ORDERED RUN CAN SPRING.** **THE FIRST FORM OF THE FIX (THE ASSEMBLER ALONE) STILL LOST TWO
SECTIONS, BECAUSE A GENERATOR RUN **BY HAND**, OR A GENERATOR RUN BY AN OLD SCRIPT, STILL DELETED
ITS NEIGHBOURS.**

**AND THE ESCAPING LESSON, WHICH COST FOUR BROKEN PATCHES IN ONE SESSION: **A BACKSLASH-N INSIDE
A HEREDOC IS RE-INTERPRETED BY SOMETHING IN THE CHAIN, AND **A PATCH THAT WRITES PYTHON SOURCE must
BUILD ITS ESCAPES FROM `chr(92)`** -- **OR, BETTER, **THE PATCH must BE WRITTEN AS A FILE AND RUN
AS A FILE**, WHICH IS THE SESSION'S OWN STANDING RULE.**

## 2026 learning — archive extraction symlink escape

_First seen on the page web2_vuln_classes._

Source-review and CI tools that export attacker-controlled commits with `git archive` and then call a tar unpacker must reject symlink and hard-link entries before extraction. Validating only the destination parent does not validate the link target: a committed mode-`120000` entry such as `leak -> ../../../outside-marker` is created inside the reviewer clone but resolves outside it. Prove the boundary with a scratch repository, a synthetic outside marker, and a fake reviewer that reads the link and returns the marker in its report. This is a file-read primitive, not RCE. A same-repository CI branch can score High (`AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N`); the local user-assisted review is Medium.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page web2_vuln_classes._

**For this skill specifically:** add a class — *missing authorization on a CIAM/device-registration journey*
(the identity arrives in a client-supplied header and the server only checks existence) — see
`p1-unauth-recon-agent` §3.17-3.18.

## L20 - Check CORS on every unauthenticated endpoint before you call it a browser attack

_First seen on the page web2_vuln_classes._

### L21 - A path segment is not LFI by default - prove the segment is resolved to a filesystem path first

## General lessons (2026-11-06 — the CORS class needs a credential analysis, and the Accept header can fake a 404)

_First seen on the page web2_vuln_classes._

### CORS — decide the class by the CREDENTIAL, not by the header
The published form of this class is "reflects any Origin with `Access-Control-Allow-Credentials:
true`". That is a *misconfiguration*; the vulnerability needs an **ambient credential** a
cross-origin page can make the browser attach. The decision tree, per host:
* **No `Set-Cookie` on the reflecting host** → nothing to ride; the API authenticates by bearer
  token / `?key=` / Basic, which a page cannot obtain ⇒ **not exploitable**, hardening note only.
* **Cookies set** → read `SameSite`. `Lax` (and `Strict`) **blocks the cookie on cross-site
  sub-requests**, so a credentialed cross-origin `fetch()` does not carry it even if `ACAO` is
  reflected. Only `SameSite=None; Secure` rides. `HttpOnly` is irrelevant to this class.
* **Host-only vs `Domain=`** — a host-only cookie for the web app does not ride to its API host,
  and vice versa.
* **`ACAO: *` with no `ACAC`** → the browser refuses to expose the response; `*` is safe only
  because credentials are not allowed.
Evaluate **each host separately**: the marketing site and the data plane are usually different
cookie scopes, and it is common for the data plane to set no cookies at all.

### The `Accept:` header can manufacture a fake 404
Rails' `respond_to` raises `UnknownFormat` → **404** for a request whose `Accept` matches no
declared format, and many apps answer a **redirect** instead. A route that 404s under
`Accept: application/json` and renders under `Accept: text/html` (or in a browser) is a **live
route**, and recording it as closed on the strength of the JSON probe is a false negative that
costs the whole hunt. Probe framework pages with the `Accept` the browser sends, and with the
`X-CSRF-Token` header the app's own SPA sends.

## General lessons (2026-11-06, round 5 — protocol adapters, and the rule they forget)

_First seen on the page web2_vuln_classes._

### THE ADAPTER RULE-ENFORCEMENT DIFFERENTIAL — a new, high-yield class

Real-time platforms expose the **same channel** through several wire protocols (MQTT,
SSE, AMQP, STOMP, WebSocket, and compatibility adapters for other vendors). Each adapter
is a **separate implementation of the same authorisation model**, written at a different
time by a different team, and **they do not enforce the same rules**.

The class is: **a per-channel security rule that the primary transport enforces and one
adapter does not.** Concrete instance worth generalising — a channel rule that requires
an *identified* client (an app-level concept: "this namespace is only for clients that
have proved an identity") is enforced by the native realtime endpoint and the native REST
endpoint, while an adapter that binds an identity from a **transport-native field** lets
any client acquire one silently.

**Why it is a genuine finding and not "the attacker could claim an identity anyway":**
the whole point of such a rule is that a shared or anonymous credential must not be able
to touch the namespace at all. If the transport lets the client supply the identity
field itself — as MQTT does with its `ClientID`, which exists only to label a session —
then the rule is satisfied by a value the client chose without ever intending it as an
identity claim. The native transport requires an **explicit, visible** claim
(`?clientId=`); the adapter makes it **implicit**.

**How to hunt the class:**
1. Enumerate **every** adapter/transport, including the compatibility ones and the
   non-obvious ones. A previous session in the same hunt believed the target shipped four
   adapters; it shipped six, and two of the missed ones had never been tested at all.
   Read the vendor's own protocol-adapter documentation page for the authoritative list.
2. For each adapter, identify its **auth model** separately: what is the username, what
   is the password, is a token accepted where a key is expected, is a key accepted where
   a token is expected, and which of those are refused.
3. Take **one credential** and **one channel that the rule protects**, and run it
   through **every** adapter, with the **native transport as the control**. The control
   must be in the same run: a refusal on the native transport is what proves the rule is
   enabled and that the adapter is the outlier.
4. Test **both** directions — read AND write — and record where the write landed, by
   reading the history back through the native API.
5. Probe the **narrowest** credential first. A rule bypass that works with a
   *wildcard* token but not with an unidentified one is a precise, defensible finding;
   a bypass that works with the API key alone is a different and larger one. State
   exactly which credential class the bypass needs.
6. Check whether the transport's identity field is **bound to the credential**. If a
   fixed-identity token is honoured and the transport's field is ignored, then there is
   **no identity impersonation** — say so, because it removes the most obvious objection
   a triager will raise.
7. Check the **cleartext** port as well as TLS, and record a token accepted there as an
   aggravating factor rather than as a separate finding.

**Also check the transports for the features that make them attractive to attackers:** a
WebSocket form of the adapter on :443 means the bypass is reachable from a browser and
from an XSS payload, which materially raises the impact.

### A RULE CANNOT BE ENFORCED BY A STRING CHECK ALONE — but this one was

Where a customer-supplied URL is fetched by the platform's servers, the classic SSRF
question is whether internal addresses can be reached. **Resolve-then-check is the right
design** and it is implementable: resolve the hostname, check every resolved address
against the disallowed ranges, and refuse the whole thing otherwise. A validator that
does this defeats a long list of naive-parser bypasses at once, because the bypasses
mostly work by disguising the *string*, not by changing the *resolved address*.

Test the validator in three layers, and expect the third layer to be the one that
matters: direct and shorthand address forms; **DNS names that resolve to internal
addresses** (the `<ip>.nip.io` / `localtest.me` family — these defeat a string check and
survive a check that never resolves); and exotic parser-defeating forms (alternative
IPv6 spellings, IPv4-mapped IPv6, hex-dotted and octal and decimal integers,
internationalised digits and fullwidth separators, percent-encoded separators, userinfo
and fragment confusion, trailing dots, uppercase schemes).

**Also test whether the fetcher follows redirects.** If it does, then the validator's
resolved-address check applies to the *first* hop only, and a public redirector aimed at
an internal address defeats it completely — so the redirect behaviour is the whole
finding. If the fetcher does **not** follow redirects, the chain is closed and the
validator stands. **Run a positive control before recording either answer** (see
`bb-methodology`).

## General lessons (2026-11-07, round 6 — OAuth scope enforcement, and the two ways it fails)

_First seen on the page web2_vuln_classes._

### 1. The scope-not-enforced class (CWE-863 / CWE-269 / CWE-732)

**The shape.** An OAuth 2.0 authorisation server that accepts a `scope` parameter and
then issues a token that carries **more authority than was requested**. The two
sub-flavours are worth separating, because only one of them is a security defect:

| | What the server does | Is it a bug? |
|---|---|---|
| **Unvalidated scope** | Accepts and stores a scope string it does not recognise (`scope=nonexistent-scope-xyz` → `200`) | **Yes** — the parameter is decorative |
| **Unenforced scope** | Accepts a *valid* scope, echoes it back, and issues a token that is not restricted to it | **Yes, and worse** — the caller is told it got least-privilege |

**How to prove it — the three measurements, in this order:**

1. **The claim.** What did the token endpoint say? (`scope` in the response.)
2. **The fact.** What does the resource server report the token can do?
   (`GET /me`, `GET /introspect`, `GET /userinfo`, a `/tokeninfo` route, the
   `scope`/`permissions`/`capabilities` claim decoded from a JWT — **but see §2**.)
3. **The proof.** Perform the operation the scope was supposed to forbid.

**The escalation that turns it from Medium into High:** a token that was supposed to be
read-only must not be able to **mint a new, more-privileged credential**. If a
read-scoped token can create an API key with `write`/`publish` capability and receive
that key's secret, the finding is not "read became write" — it is **"read became a
durable write credential that outlives the token"**. That also makes the *leak* scenario
concrete, which is what a triager actually cares about: a "read-only" token in a CI
variable is an account-wide write credential.

### 2. Caution never trust a scope/role claim — from the token response OR from the token itself

Two separate traps, both hit in the same session:

* **The token endpoint echoed the requested scope back.** `{"scope":"read:app"}` for a
  token holding `write:key`. A tester (or a script) that reads the token response to
  decide what the token can do will conclude the scoping works. **The echo is the
  server repeating the caller's own input.** Prove the scope by **acting**, never by
  reading.
* **A self-describing token can lie.** If the token is a JWT and the capability list is
  only in a claim the server signs, decoding the claim proves nothing either — the
  server's *enforcement* is what is in question. **The resource server's own
  introspection endpoint is a stronger signal than a claim**, but even that is only a
  fact about what the server *says*; the **write attempt is the proof.**

**The one measurement that is always conclusive:** attempt the forbidden operation and
record the status code. `201` vs `401`/`403` settles it.

### 3. The consent screen is part of the finding

A scope that is accepted but never disclosed is worse than one that is merely unenforced,
because the **human who approves the request cannot consent to what will happen**. In
this case the consent screen read only *"Authorize the Ably CLI / The Ably CLI is
requesting access to your account…"* — no scope, no capability, no expiry. Capture the
screen verbatim (text + screenshot) for every scope in your matrix: if the screen is
scope-blind for one scope, it is scope-blind for all of them, and the report can say so
with evidence instead of inference.

### 4. Build the A/B control — it is what separates "report" from "suspicion"

For any authorisation defect, find the **other way to obtain the same credential** and
run the **same operation** through it:

```
dashboard-issued token   (least privilege)  ->  POST /write  ->  401  {code: 40100}
oauth-issued token       (scope=read:app)   ->  POST /write  ->  201  CREATED
```

Same platform. Same API. Same operation. One enforced, one not. **That table is the
report.** Without it you have "the token seems powerful"; with it you have a defect in
the *token minting path* specifically — which also makes the remediation advice precise
(the enforcement layer is fine; carry the requested capabilities into the issued token).

### 5. Grading it honestly

* **Does an unauthenticated attacker get a token?** If the flow needs the resource owner
  to approve in their own browser, and every other grant type returns
  `unsupported_grant_type` / `invalid_grant`, then **`PR:L` is correct** — say so in the
  report rather than reaching for `PR:N`. An honest `PR:L` finding is easier to
  believe than an inflated one.
* **`UI:N`** is right when the excess authority is granted automatically at issuance and
  nothing further is required of the user afterwards — the approval click is not a
  *further* step, it is part of obtaining the credential.
* **Check the grant types you did not use.** Listing the rejected ones
  (`client_credentials`, `password`, `authorization_code`, `implicit` →
  `unsupported_grant_type`) is what makes `PR:L` defensible instead of assumed.

### 6. Cleanup is part of the report's credibility

A PoC that leaves a live, over-privileged token on the account is a liability, and a
triager who tries to reproduce it will find the account in a different state than the
report describes. Revoke everything the test created — including the *dashboard* tokens
used as the control — and say in the report that you did.

### 7. Related classes this rounds out

* **Unenforced OAuth scope** (this section) sits next to **missing capability checks**:
  both are "the authorisation decision is not made where it should be".
* The **mirror-image bug** is worth checking too: a token that is issued with *less*
  authority than the resource server actually honours (a token whose scope is ignored in
  the *narrowing* direction) is the same defect with a different blast radius.
* **Token minting** is a first-class attack surface. Once you have a session, the
  surfaces to enumerate are: every grant type, every scope value (including an
  **unrecognised** one, to separate "not validated" from "not enforced"), the consent
  screen's contents, the refresh path, and the **other issuing path** (dashboard UI,
  CLI, CI provider, service account) that you can compare against.

## General lessons (2026-11-07, sixth block - WAF path matching, form post-backs, response state, captchas that are not enforced)

_First seen on the page web2_vuln_classes._

### L-WAFPATH - a WAF that matches the raw path is bypassed by path normalisation, and the bypass shape tells you what the rule protects

Rules that filter on a **literal path substring** are defeated by any difference between the
raw path and the normalised one. Cheap probes against a blocked path:

| probe | typical result |
|---|---|
| `/path` -> `/Path` (case change of one segment) | often passes - many engines match case-sensitively while the origin resolves case-insensitively |
| `/path` -> `//path` (doubled slash) | often passes |
| `/path` -> `/./path` | sometimes passes |
| `/path` -> `/x/../path` | usually normalised away first, so often still blocked |
| `/path` -> `/%70ath` (percent-encoded) | usually **404** rather than a bypass - the origin does not decode |

Percent-encoding producing a 404 is a useful signal: it separates "the rule blocked it" from
"the origin cannot route it". Do not report an encoding as a bypass unless the resource
actually comes back.

**Probe the rule's shape before its depth.** A rule that answers 403 for eleven resources and
200 for one is keyed on a specific token - find out whether that token is the path, a query
parameter's *name*, or its *value*. When the rule is keyed on a query parameter, adding that
token as an *extra* parameter often satisfies it (`?p=<blocked>&app=<token>`), which tells you
the rule is a naive substring match rather than a parse.

### L-ASPXPOST - an ASP.NET WebForms post-back without the submit button in the body silently does nothing

ASP.NET raises a button's `Click` event only when the button's **name and value are present in
the post-back body**. Omit it and the server re-renders the page with **no authentication
attempt and no error message** - which is indistinguishable, from the outside, from "the
endpoint ignored me", and reads like a clean negative result.

Always enumerate the form's `<input>` tags first and post **hidden fields and submit buttons
together**. A response with **no error message** is a broken test, not a clean result.

### L-MASKMSG - when a response carries several state markers, match all of them - the first match hides the escalation

A login page that shows "The credentials provided are not valid" *and*, further down,
"You have one login attempt remaining" is a **two-state response**. A matcher that returns the
first hit it finds reports only the first state, and the escalation becomes invisible for the
whole run - which produces a confidently wrong conclusion ("this endpoint never escalates").

Scan for **every** marker and report the set. Two states that appear together are themselves
the signal: the second one is the control's own warning.

### L-APSXCAPTCHA - a reCAPTCHA widget in the HTML is not evidence that the captcha is enforced

A page can render `<div class="g-recaptcha" data-sitekey="...">` from the third failed login
and still count every attempt, because the server never checks the token.

The test is cheap and decisive: **does the form emit a `g-recaptcha-response` field, and does a
request that carries no captcha answer still get processed?** Here the form emitted **no**
response field at all, the server returned a *password* error (not a captcha error) and the
attempt was still counted - the widget is decorative. When that is true, the lockout counter is
the only real control, and its threshold is the finding.

### L-NOENUM - a control that is uniform across existing and non-existing identifiers is a negative control, and the report should say so

When an endpoint answers **identically** for a registered identifier and an unregistered one,
it discloses nothing. Say that explicitly in the report - it removes the information-disclosure
claim a reviewer would otherwise assume, and it reframes the finding correctly (for example, a
lockout that fires for *every* identifier is a denial-of-service primitive, not an oracle).
State the two or three identifiers you compared so the reviewer can check the claim.

### 8. Round 6b — the finding is usually about ALL the token paths, not one

The first pass found one path that ignores the scope. The second pass found a **second**
one, and the moment there are two, the finding changes shape — from "this endpoint is
buggy" to "**the capability model is enforced by exactly one code path**", which is a
much bigger and much more actionable claim.

**So: enumerate EVERY way to obtain the credential.** For an API with a scoped-token
model, that is usually at least three:

| path | how it is normally found |
|---|---|
| the **UI** | click it in the browser and read the request |
| the **first-party API** | the SPA's own `XHR` — capture the request while clicking the real button |
| the **auth server's** flow | OAuth / OIDC / device-code / CLI login |

**Capture the UI's own request rather than guessing its contract.** Interception is
cheaper and more accurate than reverse-engineering a form: it yields the exact field
names, and it **tells you which fields the client is trusted to set** — which is where
mass-assignment bugs live.

**Then the control is the *scriptable* version of the good path.** If the good path
only works by clicking a button, you have not shown the platform *can* restrict a token;
you have only shown the UI does. Replaying the captured request proves the good path is
scriptable, which makes the bad paths look like defects rather than design.

**And re-read your own old notes before claiming novelty.** The same flow had been
exercised months earlier — but always with `full_access`, so the gap was invisible.
*A test that never asked for less than it wanted could never have found the bug.*

### 9. Route inventories: GET and PATCH are safe to enumerate, DELETE is not

Enumerating routes by method is legitimate and productive — it finds routes the vendor's
own client never calls. **But a `DELETE` in the probe list will destroy a live
resource**, because a route that exists answers `204` and the enumeration cannot tell
you that apart from "the route exists" without acting on it.

* Probe `GET` and `PATCH` freely; for `DELETE`, use a **nonexistent id** so the answer
  is `404 "could not find X"` — that proves the route exists without destroying
  anything.
* Keep a throwaway app for the enumeration and delete it at the end.
* **Record a self-inflicted destructive probe in your own ledger.** A hunt that hides
  one of its own mistakes cannot be trusted on the ones it reports.

### 10. The error messages are the schema

A service that validates bodies against a JSON Schema will usually say so in the
error, and the message names the schema and the property path:

```
"#/components/schemas/app_patch does not define properties: appId"
"#/components/schemas/key_post/properties/tlsOnly expected boolean, but received String"
```

That is a **free schema enumeration oracle**, and it settles three questions with one
request per field:

* "does not define properties" -> the field does not exist;
* "expected `<type>`, but received" -> the field EXISTS and its type is named;
* `200` / `422` -> the field exists and the value was accepted.

So a write API that refuses unknown properties is **not** mass-assignable — but a write
API you have never probed *might* be. Enumerate the schema first, look for a field that
carries a URL or a credential, and only then decide whether it is worth testing. On
Ably this closed two candidate SSRF classes in twenty minutes.

**Corollary — a write API with a strict schema is usually closed for mass assignment,
so the interesting bugs are elsewhere:** in *which* fields exist (a credential field
that is write-only and never read back), in *who* the object belongs to (a client-set
owner id), and in *what the platform does with* the value later (a URL it fetches, a
file it loads, a webhook it calls).

### L-TOKENTRANSCRIBE - never hand-transcribe a JWT; one wrong character fakes an authorization result

A JWT signature is base64 over an HMAC. Change **one** character and the server answers `403` —
exactly the answer you would get if the endpoint genuinely enforced authorization. On a finding
whose whole point is "this route does not check credentials", a mistyped token produces `403`
and looks like *disproof*.

**Rules:** pipe tokens out of a file or mint them in the same shell, never retype them; when a
credential-bearing request returns an unexpected `403`, **decode the token and compare it
character-by-character with the source** before drawing any conclusion about the server's
behaviour; and when reproducing, prefer
`TOKEN=$(curl ... | python -c "import sys,json;print(json.load(sys.stdin)['token'])")`
over a pasted literal. Also print `len(TOKEN)` — a length mismatch catches a truncation
immediately.

### L-RESTOREPAIR - pair a live write with its restore in the SAME command, and re-read to confirm

When a probe mutates production state, the write and the restore must be one indivisible block,
and the confirmation must be a **read** of the same resource. A separate "is it still x?" probe
is itself a second mutation, and a second mutation is a second chance to leave the target dirty.

```bash
# write + restore + verify, one block, nothing left behind
curl -sS -o /dev/null -w 'write  -> %{http_code}
' -X POST "$URL" -H 'Content-Type: application/json' -d "$ATTACK"
curl -sS -o /dev/null -w 'restore-> %{http_code}
' -X POST "$URL" -H 'Content-Type: application/json' -d "$ORIGINAL"
curl -sS "$URL" | head -5      # read back: must equal $ORIGINAL exactly
```

Do the restore even when the write "failed" — a 4xx can still have persisted a partial change.
And if the probe used a *different* body from the real one (a minimal `{"x":"y"}` instead of the
documented default), it is still a mutation of a live setting; restore it exactly, and verify
byte-for-byte, not field-by-field.

## General lessons (2026-11-10, ninth block - line-oriented protocols, gateway tokens, device-bound logins)

_First seen on the page web2_vuln_classes._

### L-SSEFRAME - CRLF in a PATH parameter forges a whole Server-Sent Event frame

Server-Sent Events is a **line-oriented wire protocol**: `id:` / `event:` / `data:` lines separated
by CRLF, a frame terminated by a blank line. Any endpoint that copies a caller-supplied value
into one of those lines without stripping CR/LF lets the caller write **arbitrary framing**, not
just a forged value: the event **type** the client dispatches on, the frame id, the payload, and
the frame boundary itself.

**Where the vector usually is: the path parameter, not the body.** A JSON body is re-escaped by the
serialiser (`"\n"` stays `"\n"`), so a newline inside a JSON *string value* never breaks the frame;
the same newline **percent-encoded into a path segment** does. Test both and say which one worked.

The escalation ladder is: (1) unauthenticated write into another tenant's stream, (2) forge the
platform's own terminal event type (`event: complete`) with an attacker payload, (3) the client
renders the injected payload as authoritative state - which is what turns 7.2 into 9.3, and which
you may NOT claim unless you found the renderer.

Proof shape that survives triage: a negative control with the CRLF removed (one well-formed frame),
a negative control with the CRLF in the body instead (no frame break), the protected twin route on
the other service tier (403/403), and the victim's stream dumped to a file showing the attacker's
frame as a **standalone event**, not as a value inside the platform's frame.

### L-GUESTTOKEN - a gateway that returns an `Authorization` header is often platform design

An API gateway in front of a multi-tenant platform will mint a **guest token** and hand it back in
the response `Authorization` header on *every* response - because the registration flow consumes
that header as the next bearer token. On one target every anonymous response carried
`Authorization: Bearer <HS512 token, sub: TripicaToken, aud: [triPicaCustomer]>`.

**Do not report this as a leak before replaying it.** Differential the whole surface with and
without it: if the private tier answers 403 either way, the token grants nothing, and the honest
statement is "the platform's guest token, not part of this finding". Put that in the report's
evidence block as a note, so the reviewer is not left wondering whether you missed a token leak.

### L-DEVICEAUTH - device/biometric logins bind the tenant to the device, and their status code is the oracle

A "login with your phone's biometric" endpoint (`POST /login/digitalIdentity`) looks like a
passwordless ATO, because the client signs a payload with a hardware key. Measure its decision
function before claiming anything - the status code told me exactly what the server does:

- `403` = *the email resolves in the tenant that owns the registered device* **and** the signature
  check was reached and failed.
- `204 No Content` = *either* the email does not resolve in that tenant *or* no identity is
  registered for that device.

So the **tenant is derived from the registered device identity**, not from the payload - which means
cross-tenant login is blocked by construction, and the only reachable variant is a *sibling account
inside the same tenant*. Register a device on your own account (that needs a session) and you can
then test whether a payload naming a different account of your own tenant is honoured.

Generate the key with the platform's own curve (`cryptography` EC SECP256R1) and sign the exact
bytes the client signs: `JSON.stringify({deviceId, email, payloadDate})` with no spaces, DER ECDSA
over the UTF-8 bytes, base64. Sweep the plausible variations - all six key orders, payloadDate as
number/string/seconds, compact vs spaced JSON, DER vs raw r||s, X.509-SPKI vs raw-point key
encoding - before concluding the signature is enforced. If every combination yields 403 while a
control with the right email yields 204, the verification is real: report the enumeration oracle at
most, and say the signature could not be forged.

## Cross-cutting lessons — 2026-11-22 (Securitas CIAM/API surface session)

_First seen on the page web2_vuln_classes._

### L-CORS-SUBDOMAIN-SCOPE — a subdomain-scoped CORS wildcard is narrower but still dangerous

The common CORS misconfiguration is `*.target.com` reflecting all subdomains. But apps also
use `*.my.target.com` — scoped to a subdomain family. This is still exploitable:

**Testing subdomain-scoped CORS:**
```bash
# Test: does *.my.target.com reflect?
curl -si -H "Origin: https://evil.my.target.com" https://api.target.com/api/v1/users/me
# → Access-Control-Allow-Origin: https://evil.my.target.com ← reflected!

# Test: does *.target.com also reflect? (might be more restricted)
curl -si -H "Origin: https://evil.target.com" https://api.target.com/api/v1/users/me
# → (not reflected) ← scoped to *.my.target.com only

# Test: does evil.target.com.evil.com reflect? (should not)
curl -si -H "Origin: https://target.com.evil.com" https://api.target.com/api/v1/users/me
# → (not reflected) ← regex correctly anchors at start
```

**Attack chain:**
1. Find dangling DNS for any `*.my.target.com` subdomain (run `subzy -list <subdomain_list>`)
2. CNAME it to attacker-controlled cloud host (GitHub Pages, Netlify, etc.)
3. Host a page with `fetch('https://api.target.com/api/sensitive', {credentials:'include'})`
4. CORS allows it because the origin is `*.my.target.com`

**What to look for:**
- `advisor.my.target.com` — no DNS record but no takeover protection
- `static.my.target.com` — might be an S3 bucket
- `dev.my.target.com` / `staging.my.target.com` — cloud-hosted staging environments

**Severity:** CORS wildcard alone is Medium; combined with a confirmed subdomain takeover it escalates to High/Critical (credential-bearing API access from an attacker-controlled origin).

### L-BOLA-200-SIGNAL — a 200 (not 401) for a foreign UUID is the BOLA confirmation signal

For user-scoped query-param endpoints, the distinction between "properly secured" and "BOLA" is:
- **Properly secured**: 401/403 when `userId` in query doesn't match token's user claim
- **BOLA present**: 200 with empty result `{}` — server did a database lookup but never verified ownership

```bash
# BOLA confirmed: same token, fake UUID → 200 not 401
GET /api/v1/applications?userId=00000000-0000-0000-0000-000000000001
→ 200 {}   ← no auth check, just "not found" silently

# Properly secured: same test → 401
GET /api/v1/services?userId=00000000-0000-0000-0000-000000000001
→ 401 Unauthorized
```

The `?userId=` query param is especially prone to this because developers add it as a "filter"
parameter and forget that it should be validated against the token's claims.

### L-SPA-TEMPLATE-LITERAL-ENDPOINTS — extract API endpoints from minified SPAs using template literal regex

Minified React/Vite/RTK Query bundles don't have plain string literals for API paths — they use
template literals. Standard string grep misses them entirely.

```python
import re

# Find template literals containing API paths in a minified JS bundle
with open("index.js", "r", encoding="utf-8") as f:
    content = f.read()

# Pattern: template literals with API path patterns
patterns = [
    r'`[^`]{0,30}/(?:api/|v\d/)[^`]{0,120}`',       # template literals with API paths
    r'`[^`]{0,30}\$\{[^}]+\}[^`]{0,80}`',            # template literals with interpolation
    r'"(?:api/v\d|/api/v\d)[^"]{0,120}"',            # regular string API paths
]

for pat in patterns:
    for m in re.findall(pat, content):
        print(m)
```

This technique extracted 12 endpoint patterns from a 3MB RTK Query bundle that grep for
`/api/` found nothing in. The key insight: Vite/webpack compiles template literals differently
from string literals, and the backtick delimiters survive minification.

**RTK Query / Redux state pattern** — when you see `state.access.accessToken` in a bundle,
the app uses Redux for auth state. The access token is in `localStorage` or `sessionStorage`
under a Redux persist key. Look for `createApi` calls to find the full endpoint definition.

### L-JUSTITIECONNECT-OBJECT-API — `/<app>/object/<type>/` public content endpoints

Government portals built on JustitieConnect expose an object API:
`GET /api/v2/<app>/object/<type>/` (list) and `GET /api/v2/<app>/object/<type>/<uuid>/` (object).
`configuratie`, `teksten`, `biblioFaqs` are frequently world-readable site content; private
portals live on a separate `ingelogd.` host. Confirm the type is public content and check that
the `ingelogd.` host is in the authorized scope before testing; do not call an open content
API a BOLA without a private type or a user-scoped object.

### L-PLEIO-GRAPHQL — Playground served != introspection enabled

Pleio (and similar Django+React platforms) may serve GraphQL Playground at `/graphql` while
rejecting introspection with `400 {"errors":[{"message":"Cannot query '__schema': introspection is disabled."}]}`.
Check `/api/graphql` separately (often Django-403). Playground exposure alone is not a finding.

### L-CAPTCHA-GATE-IN-JS — detect the gate before planning upload tests

For Django upload forms, search the frontend JS for `/captcha/refresh/` and `id_captcha_`.
If present, the server enforces a CAPTCHA on the upload POST. Do not bypass it; close the
surface unless an anonymous, non-CAPTCHA API exists.

### L-LARAVEL-LOGIN-TRIAGE — 6 requests settle most Laravel portals

For a Laravel login page (`/login`, Livewire asset, `/up`): GET `/.env`,
`/storage/logs/laravel.log`, `/_ignition/health-check`, `/telescope`, `/horizon`, `/register`.
All 404 + stock `/up` + no `/register` = no anonymous Laravel surface; password-reset
enumeration is the only remaining path and needs a known-valid address to compare against.

### L-UPLOAD-ID-DOWNLOAD — `?type=upload&id=N` needs an ownership check first

Endpoints like `api/document_download.php?type=upload&id=440` return sequential files. Before
calling more than one ID, decide who owns the asset: if the register entry belongs to a
foundation/contractor (not the program owner), the program's policy usually routes the report
to that owner first — treat it as out of bounds and close it rather than enumerate IDs.

### L-WCF-SVC-CONFIG — `.svc/getConfigSettings` leaks flags, rarely secrets

ASP.NET WCF JSON services often expose `getConfigSettings` and `getCurrentUser` anonymously.
`getConfigSettings` typically returns IdP enablement flags and portal URLs (not secrets);
`getCurrentUser` returns `IsAuthenticated:false` plus an opaque session reference. Verify each
field for sensitivity before reporting; these are usually intentional bootstrap calls.

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page websocket_skill._

**For this skill specifically:** WebSocket upgrades do not carry a cookie jar per handshake in the same way;
open a fresh connection per probe so a prior handshake's session cookie cannot leak into the next.

## L-WS - Long-lived connections usually re-read identity per message

_First seen on the page websocket_skill._

The stateless/steerable pattern (L-STATS) is common on WebSockets and per-message APIs: the
identity rides in the handshake, in the first frame, or in a per-message field, and is re-resolved
on every message rather than pinned to the connection. Test the same entry=A -> continue=B
steering over the socket, and use the per-message echo as the read-out.

## Realtime-protocol lessons (appended 2026-11-05 — realtime messaging service session)

_First seen on the page websocket_skill._

General rules for any bidirectional realtime service (Ably, PubNub, Pusher, Socket.IO, MQTT).
Identifiers below are placeholders.

### L-RTPROTO — Find the *current* protocol version, and read the frame schema from the SDK source

Realtime protocols version their wire format and **reject old versions**. A client library pinned
to an old version fails with an explicit "protocol version N is no longer supported" error, and
hand-crafted frames using the old schema fail with "unable to parse protocol message". Two
consequences for a hunt:

- A PoC written against an old protocol version **stops reproducing** the moment the vendor ships
  a new one. Before submitting, re-run the PoC and repair it — a stale PoC is read as "not
  reproducible" and gets the whole report closed.
- The version usually appears in the client SDK source (`Defaults.protocolVersion` in a
  TypeScript SDK, a `PROTOCOL_VERSION` constant, a `?v=` query parameter). Read the SDK source,
  not the docs: the docs lag the wire.

### L-RTFRAME — The frame schema is in the SDK's serializer, not in the docs

Most realtime protocols moved from **positional JSON arrays** to **JSON objects** in newer
versions. A frame like `{"action":10,"channel":"X"}` and `[10,"X"]` are the same message in two
different protocol generations, and only one of them parses. Find the serializer function
(`serialize`, `encodeBody`, `toJSON`) and read it. Also enumerate the **action/opcode table** —
the numeric constants and their names — because you will need the exact number for attach,
publish, presence and error frames.

### L-RTSERIAL — Publishing usually needs a monotonically increasing serial per connection

Many realtime protocols require every publish (message *and* presence) to carry a per-connection
sequence number. Omitting it is not a soft validation error: the server kills the connection with
a fatal protocol error. Symptom to recognise: *"message published without msgSerial"*-style
errors, or a connection that dies immediately after the first publish.

### L-RTCURL — `curl` can open a WebSocket but usually cannot drive its frames

`curl -sN wss://...` (curl 8.x) completes the handshake and prints the server's opening frames,
which makes it a fast way to prove "this credential is accepted by the realtime host". But curl's
WebSocket client **does not deliver post-handshake client frames** to the application — a
deliberately malformed frame gets no reply, which is a curl limitation, not a server behaviour.
Any step that needs a client frame must use a real WebSocket client library
(`websocket-client` in Python, `wscat`, `websocat`). Say this explicitly in the report so the
triager does not conclude the frame steps are unreproducible.

### L-RTGRANT — A granted permission is not a working operation

A capability list is what the authorizer *allows*; a second, independent server-side feature
flag can still refuse the operation at execution time (per-resource feature toggles, per-object
flags, protocol-version gates). A common shape: the token carries `message-delete-any` and
`message-update-any`, and the server still answers every mutation attempt with
*"can only update/delete/append on channels with X enabled"*.

The honest reporting rule: **report the grant as a grant, and the executed operation only when
you executed it.** Claiming "attacker can delete any message" from a capability list alone is
overclaiming; claiming "attacker can delete any message" from a *live* mutation is a P1. Record
the grant in an explicit *what the granted capability does not give you* subsection so the
triager can see the boundary was tested rather than missed.

### L-RTMODE — "You did not request mode X" means find how the mode is ENCODED, not guess the field

When a write is refused with an error naming a **mode** ("*client did not request the
OBJECT_PUBLISH mode when attaching*"), the obvious reading of the fix — adding a `"modes":
["OBJECT_PUBLISH"]` array to the ATTACH frame — can be **silently ignored**. In Ably the mode is
a **bit in the frame's `flags` field**: `OBJECT_PUBLISH = 1<<25`, `OBJECT_SUBSCRIBE = 1<<24`,
and the SDK does `attachMsg.encodeModesToFlags(modes)` → `setFlag` → `flags |= flags[MODE]`.
A `"modes": [...]` frame attached fine and was still refused.

Two failed attempts were spent before the SDK source gave the encoding. **Read the client SDK's
transport code to learn the wire format** — it tells you which fields exist at all, and it is
the same source you already need for the frame schema. The server's error message is the
cheapest lead you will get: it usually names the exact mode you must request.

Also note the SDK's own remediation text: *"the server grants only the modes the key or token
capability permits and silently drops the rest on attach"*. So a mode you requested and did not
get is a **capability** answer, not a protocol bug — check the granted flags in the ATTACHED frame
(`flags` minus the non-mode bits) before concluding anything.

### L-RTTRANSPORT — A capability refused over REST may be fully executable over the realtime protocol

In Ably the LiveObjects write is closed over REST on every verb (`405 "method not allowed"`) yet
the same capability **succeeds over the realtime websocket** — and the write is not merely stored,
it is **broadcast to every other subscriber of the channel**. A report that had stopped at the
REST result would have said "granted but not executable" and been wrong.

**So for any capability you are about to call "granted" or "exploitable", try BOTH transports,
and the write as well as the read.** Prove the transport, then prove the verb, then prove the
object-level scope. The three-step chain that flipped the verdict was: REST write → `405`;
realtime frame with no mode → `40165`; realtime frame with the mode **bit** → ACK + broadcast +
readable via REST.

### L-RTIMPERSONATE — The client picks its own identity; check what the server binds

In most realtime protocols the connection's identity (`clientId`, `connectionId`, `uid`) is
supplied by the client, either in the handshake or in the token. Test two distinct questions:

1. **Can you claim an identity that belongs to someone else?** (stealing an existing
   `clientId`/`uid` so the server hands you their queued state, their presence slot, or their
   message stream)
2. **Can you claim a *new* identity and present arbitrary user-facing attributes under it?**
   (a fresh `clientId` carrying a display name, avatar URL or colour of your choosing)

Question 2 is usually possible by design — the client is expected to supply its own label — but
when the service renders that label to other users, it becomes **presence impersonation**: the
attacker appears in the participant list, and in any client UI, as a named participant of the
victim's channel. That is a genuine integrity and spoofing impact, and it is usually reported as
"impersonation / spoofing of other users", not as "account takeover" — the attacker did not
authenticate as the victim. Keep the two claims apart; conflating them is the fastest way to get
a report closed for overclaiming.

### L-RTROTATE — If the endpoint re-issues the credential, "revoke this key" is not a fix

Where a service publishes a short-lived credential from a public route, the route keeps serving a
*different but equally valid* credential after every rotation. Two consequences:

- **The remediation must remove the route, not revoke one key.** Say so explicitly, or the
  triager will close the report with "we rotated the key".
- **An attacker-minted long-lived token outlives the rotation.** If the disclosed secret is a
  signing key, a token minted from it with a long TTL keeps working after the key it came from is
  revoked. Measure the maximum accepted TTL and include it.

### L-RTMINT — Distinguish server-minted tokens from client-signed tokens

Many APIs expose two token-mint shapes on the same path:

- **server-side mint** — the caller passes a *scope* and the server issues a token carrying the
  key's own capability. Nothing to escalate: the caller cannot widen the grant.
- **client-signed** — the caller supplies a `capability` plus a `mac` computed with the key
  secret, and the server verifies the MAC. This is where capability escalation would live.

Identify which shape the endpoint implements *before* testing escalation. Sending a `capability`
to a server-mint endpoint is silently ignored; sending only a `scope` to a client-signed endpoint
may be ignored or may grant the key's full capability.

### L-RTMAC — Read the canonical string from the SDK, byte for byte

A signature-scheme mismatch is silent and costs hours. The canonical string for one real
implementation was:

    keyName + "\n" + ttl + "\n" + capability + "\n" + clientId + "\n" + timestamp + "\n" + nonce + "\n"

Note the **trailing newline**. Without it the MAC is wrong and the server answers "request mac
does not match". Also note the encoding: this one is **standard base64 with padding**, not
base64url. Get both right by reading the SDK's `createTokenRequest` / `mac` helper, and prove
the mint with a live `201` before building anything on top of it.

### L-RTCAPINT — Requested capability is intersected with the key's own

When a client asks for a capability, the server grants the **intersection** with the key's own
capability and rejects an empty intersection with a distinct error ("intersection of key
capabilities and requested token capabilities is empty"). This means a narrow token cannot be
widened by asking for more — good. It also means **the key's own capability is the ceiling**, so
when you are assessing a disclosed key, the question is not "can I request root?" but "what does
this key's own capability already allow?". Assess that by requesting a broad capability from the
key and reading what comes back.

### L-RTUNSUB — Verify the unsubscribe: presence that outlives the socket is a finding

A forged presence entry that is **removed when the socket closes** is a transient impersonation.
A presence entry that **survives** in the channel's presence set and is still served to later
subscribers (and to the REST presence endpoint) is durable — a stronger impact, and one that
survives your own teardown. Check the REST presence view after closing the connection before
writing the report, and report the durability honestly.

## L1 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

_First seen on the page websocket_skill._

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

_First seen on the page xss_hunter._

**For this skill specifically:** the same filter trap applies to reflection tests — an empty-body `403` can be
the WAF, not the app. Confirm a WAF verdict by reproducing it on a known-harmless payload.

## L-RESPSINK — A query-parameter sweep CANNOT reach a sink fed by a server response

_First seen on the page xss_hunter._

A 456-real-browser-load DOM XSS sweep over `?param=` payloads proved 0 executions - and the
page's only HTML injection was fed by a **POST response body**, which no query-parameter load
can reach. `element.html("We've got your results: <strong>" + response.uuid + "</strong>")`
never sees a URL, so a URL sweep is structurally incapable of testing it.

**Enumerate the sinks first, then ask what feeds each one; only then choose the payloads.**
Classify every sink by its source:
- URL / query / fragment / referrer -> sweep with URL payloads
- **server response body -> poison the RESPONSE** (POST/PUT bodies, JSON fields, API replies)
- websocket / SSE frame -> drive the socket
- third-party script / iframe -> out of your control

For response-fed sinks the test is: can the attacker influence the field the server sends back?
Ably's `POST /debug-result` answers `{"uuid":"<16 hex>"}` — a random value the attacker cannot
influence, so the sink is safe even though it is a genuine `.html()`. Ten hostile request bodies
(all fields poisoned) established that no field of the response is attacker-controlled.

Related: a **partial fix leaves a sibling path open**. Ably's Rails form handler escaped every
per-field error with `textContent` but passed the top-level `response.message` to the same
unescaped `.html()` sink. When you find one escaped sink in a file, read every other sink in it.

## L1 - Check CORS on every unauthenticated endpoint before you call it a browser attack

_First seen on the page xss_hunter._