---
name: dependency_confusion
description: Elite dependency-confusion / package-substitution hunting skill for authorized bug bounty, pentests, and supply-chain audits. ALWAYS activate for dependency...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# DEPENDENCY-CONFUSION — Package Substitution Hunter (npm + cargo/crates)

> Finds the one condition that matters: a package the build pulls **by name**
> that is **not claimed on the public registry** and **not pinned to a private/
> local source**. If an attacker can register that name publicly with a higher
> version, the next `npm install` / `cargo build` runs attacker code.
>
> Engine: `scripts/depconf.py` (stdlib-only, Python 3.7+). Two modes:
> **audit** a checkout, or **recon** claimable names out of public artifacts.

When invoked, do NOT preamble. Run Phase 1 and emit the surface snapshot.

---

## Rule 0 — Authorization & ethics (non-negotiable)

- Only test targets you are authorized to (in-scope bounty / pentest / CTF).
- **Never register a public name you do not own** to "prove" confusion against
  someone else's build. That is a live supply-chain attack on third parties.
- Prove it the safe way: ownership check + a benign, non-executing PoC package
  under a name the program **invited** you to claim, or a passive callback
  (DNS/HTTP from a `preinstall` you control on YOUR test install). See
  `references/manual-techniques.md`.

## Rule 1 — Kill list (instant reject — do not report)

- Package **exists** on the public registry → not confusion (that's just a public dep).
- Scoped `@org/pkg` where the **scope is reserved** by an org on npm → attacker
  can't publish under it. LOW/informational only.
- Dep pinned to `file:` / `link:` / `git+` / `path =` / tarball URL → explicit source, safe.
- Monorepo **workspace/local** package (in-repo `name`, `workspace:` protocol,
  Cargo workspace member) → resolved locally, not from a registry.
- "The name *looks* internal" with no registry check → not a finding. **Confirm 404 or kill.**
- Typosquatting / similar-name (`expres` vs `express`) → that's typosquatting, a
  different bug class. Confusion = the **exact** internal name is unclaimed.

## Rule 2 — What we hunt (valid classes)

| Class | Condition | Default severity |
|-------|-----------|------------------|
| **npm unscoped confusion** | bare name, unclaimed on npmjs, default registry not overridden | HIGH |
| **npm lockfile-proven internal** | name resolved from a private host in `package-lock.json` AND unclaimed publicly | HIGH |
| **npm unclaimed scope** | `@scope/pkg` where the **scope itself** is unclaimed on npm (attacker creates the org) | HIGH |
| **npm recon leak** | internal name scraped from a public JS bundle / `.map` / HAR, unclaimed publicly | HIGH (unscoped) / triage (scoped) |
| **cargo crates.io confusion** | bare crate (no `registry`/`path`/`git`), unclaimed on crates.io | HIGH |
| **cargo alt-registry ambiguity** | `registry = "alt"` dep whose name can also be shadowed on crates.io (rust-lang/cargo#9162) | LOW/REVIEW |
| **npm private-default** | unscoped unclaimed, but `.npmrc registry=` is private (proxy-dependent) | MEDIUM |

## Rule 3 — No hallucination

Every HIGH must be backed by an actual registry response (HTTP 404 from
`registry.npmjs.org/<name>` or `crates.io/api/v1/crates/<name>`). The engine
records it in `exists_public`. If the registry was unreachable → REVIEW, not HIGH.

---

## The pipeline (run in order)

### Phase 1 — Harvest candidate names
Two inputs, use whichever you have:
- **You have the code** (repo, leaked archive, `.git` dump, exposed `/package.json`):
  point the engine at the directory.
- **You only have the live target**: collect public JS, `*.js.map` sourcemaps
  (the `sources[]` array leaks `node_modules/<name>` and `webpack://@scope/pkg`),
  HTML, and a Burp/HAR export → feed to `--recon`. ~5% of assets leak claimable
  internal names this way.

### Phase 2 — Classify source & check claimability  (the engine does this)
```bash
# audit a checkout (npm + cargo, lockfile-aware)
python3 scripts/depconf.py /path/to/repo

# hunt from outside — scrape names from artifacts and test them
python3 scripts/depconf.py --recon bundle.js app.js.map index.html traffic.har --ecosystem npm

# one-off: is a single name claimable?
python3 scripts/depconf.py --name @acme/widgets --ecosystem npm
python3 scripts/depconf.py --name acme_internal_crate --ecosystem cargo

# JSON for chaining; --offline to classify without network
python3 scripts/depconf.py /path/to/repo --json
```
What it inspects: `package.json` (all dep fields) · `.npmrc` + `.yarnrc.yml`
(default + per-scope registry) · `package-lock.json`/`npm-shrinkwrap.json`
(resolved-host = proven-internal) · `Cargo.toml` (all dep tables, `registry`/
`path`/`git`/`workspace`, renamed `package=`) · `Cargo.lock` (`source =` →
crates.io vs alt vs local). Scoring model & false-positives: `references/triage.md`.

### Phase 3 — Verify ownership before any PoC
For each HIGH, confirm the name is genuinely **unowned** (not an npm security
holder placeholder, not a recently-unpublished name). See `references/manual-techniques.md`.

### Phase 4 — Safe PoC
Demonstrate resolvability/precedence without attacking third parties. Passive
callback from a `preinstall`/`build.rs` on **your own** authorized install, or a
program-blessed name. Capture install logs + callback proof.

### Phase 5 — Report
Impact-first: confusion → arbitrary code execution on dev/CI machines and
build artifacts (supply-chain RCE). Use `references/report-template.md`.

---

## Quick reference — is it confusable?

```dot
digraph d {
  rankdir=LR; node[shape=box,fontsize=10];
  "dep pulled by name" -> "explicit source?\n(file/link/git/path/tarball/workspace)" ;
  "explicit source?\n(file/link/git/path/tarball/workspace)" -> "SAFE" [label="yes"];
  "explicit source?\n(file/link/git/path/tarball/workspace)" -> "exists on public registry?" [label="no"];
  "exists on public registry?" -> "SAFE (public dep)" [label="yes"];
  "exists on public registry?" -> "scoped @org/pkg?" [label="no (404)"];
  "scoped @org/pkg?" -> "scope reserved on npm?" [label="yes"];
  "scope reserved on npm?" -> "LOW" [label="yes"];
  "scope reserved on npm?" -> "HIGH (claim org)" [label="no"];
  "scoped @org/pkg?" -> "HIGH (classic)" [label="no (unscoped)"];
}
```

## Common mistakes
- Trusting the name pattern instead of the 404. Always check the registry.
- Reporting a reserved-scope package as HIGH. Reserved scope = attacker can't publish.
- Forgetting build/dev deps and **transitive** internal names in lockfiles — those install too.
- Hammering crates.io: it asks for ~1 req/sec + a UA. The engine serializes crate checks.
- Treating an alt-registry-pinned crate as safe without checking crates.io shadowing.

## Defensive note (for fix recommendations in reports)
Reserve your org scope publicly; pin a per-scope private registry in `.npmrc`
(`@org:registry=`); use scoped names internally; for Cargo always specify
`registry =` (or `path`/`git`) and avoid bare internal crate names; commit
lockfiles; monitor public registries for your internal names.

## References
- `references/triage.md` — full risk model, severity matrix, false-positive killers
- `references/manual-techniques.md` — recon sources, ownership verification, safe PoC, defenses
- `references/report-template.md` — submission-ready template + impact language
- `scripts/depconf.py` — the detection/recon engine (`--help`)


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

**For this skill specifically:** package-manifest lookups are commonly fronted by a gateway filter — an empty-body
`403` on a name you know exists is a filter, not a negative result.

## General lessons (2026-11-04 - CIAM stateless-identity session)

General, target-agnostic rules distilled from a deep mobile-CIAM hunt. They apply to any programme; the identifiers in the lessons are placeholders.

### L-EVID - Keep the evidence in the project, not in a temp transcript

Raw output written to a task's temporary output file can vanish mid-session, leaving you citing a
file that no longer exists. Redirect every long-running probe's output straight into a project
log (`> name.log`), and keep a checker that asserts **every path cited in the report exists**
before you send it. A report citing a missing file gets closed as unreproducible, and the
reproduction steps go with it.

### L-STORE - Prune only what no finding cites

Long hunts accumulate bulk. When you delete from an evidence tree (decompile, capture corpus,
logs), remove **third-party boilerplate** - framework runtimes, stdlib, bundled vendor SDKs - and
keep (a) every target package, (b) every SDK referenced by a finding, (c) every raw artefact the
report cites. Verify the cited paths still resolve **after** pruning, and keep every drive above
its floor.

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

> Page cut at 24000 characters. The full text is in the sandbox at `/workspace/eva-skills/dependency_confusion.md` (70339 characters).
