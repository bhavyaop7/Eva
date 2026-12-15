> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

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

> ⚠️ **CORRECTED 2026-11-04.** An earlier revision of this section claimed the shipped client sends the id as a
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

See §3.18 for the carrier-placement and fresh-jar-per-probe harness.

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

---

## Session lessons (appended 2026-11-05 — published-credential / P0-class session)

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

## A. MASS SWEEPS MUST MATCH A CONTENT SIGNATURE, NOT A LENGTH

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
## Cross-cutting lessons — 2026-11-14d (form contracts · constant resets · lookup fields · missing tenants)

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
ESCAPED     zzq9k7v3<zztag>\"quote\"\\mark9f2b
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

## Cross-cutting lessons — 2026-11-15 (per-realm measurement · a closure with a scope · amending your own report)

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

---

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

## Method lessons — 2026-11-20 (whole-scope SQLi / XSS / smuggling sweep)

### Sweep the classes with ZERO coverage, not the ones with forty reports

A class-coverage tally over the whole report corpus (213 files, matched on the file
NAME, not the leading number) showed **DOM XSS: 0 reports, SQLi: 0 reports** while
BAC had 131.  The zero is the signal: those classes were named in the brief and never
produced a report.  Two classes that had never been touched at all — request smuggling
and the LFI/traversal family — were worth more than another day on the crowded ones.

### A parameter-name sweep needs no discovered parameter; a value sweep does

LFI was the only class that could be swept blind across 1,140 hosts, because the
**parameter name is guessable** (`file`, `path`, `page`, `template`, `include`, `doc`,
`document`, `load`) and the **signal is a differential** against a control value that
cannot exist.  SQLi and XSS need a parameter that the application actually reads, so
they need a harvested URL set first.

Harvesting that set when the archive APIs are unreachable: gau and waybackurls both
return nothing here (web.archive.org is not reachable from this egress), so the parameter
set came from the ACTIVE crawl (katana with `-jc` over the app-like hosts) merged with the
local corpora — 2,699 parameterised URLs over 62 hosts.  **Check whether the archive
providers are reachable before you spend a pass on them.**

### Reflection is a filter for SQLi, not for DOM XSS

A DOM XSS sink can be fed by `location.hash` and never reach the server, so a
server-side reflection triage cannot see it.  But for **SQLi** the reflection triage is
exactly the right first filter: a parameter that is not reflected cannot be injected,
because the value never reaches a statement.  4,210 (url, parameter) pairs were tested
with a marker; 318 reflected; the SQLi grid then ran on those 318 only, which is small
enough to be exhaustive and to read every result.

### Pair every claim with a control that cannot exist

The rule that saved this sweep, repeatedly:
  * a path that cannot exist, on the same host, for "this route is gated";
  * a parameter value that cannot exist, for "this field is not read";
  * a same-length different marker, for "this is an echo, not a result";
  * the smuggled request on its own, for "this is a desync, not a rejection".

Every one of those controls caught a detector that was otherwise manufacturing
candidates.  A sweep without controls is a generator of plausible-looking noise.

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
an allowlist of four.  A bundle read is how you find the identifiers the client chooses;
no blind sweep finds those.

### Recover a file you overwrote from the transcripts, not from the base

`Copy-Item $src $dst` where `$dst` was the skill file and `$src` a lessons file
**replaced** the skill instead of appending to it.  The recovery path that worked:
`~/.claude/file-history` holds an exact copy of a file as it stood before each Edit/Write
(snapshots are named by a hash, newest by mtime, identifiable by the YAML `name:` in the
first lines), and the session transcripts hold every append as a shell command.  Start
from the newest snapshot, replay only the operations dated after it, and identify the
file by front matter — loose body markers match other skills.  `skills.zip` is an OLD
export and is the wrong base.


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

`GET /actuator` answering 200 is the *start* of the check, not the finding.  Spring Boot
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
that is **mounted under a path**.  Sweep the signature under the plausible mount points as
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

## General lessons (2026-11-23 — the roaming estate: one customer appliance, five management surfaces)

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

---

## General lessons — 2026-11-24 (the credential-in-a-bundle session)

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

---

## General lessons — 2026-11-24 (the CNAME-takeover sweep)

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


## 3.12 — Public container registries and Helm charts as a credential surface

A public OCI/Docker registry that hosts an organisation's **own deployment artifacts** is a
credential-dense surface, and it is systematically under-hunted because it is not "a web
app".  The artifacts that leak credentials are the ones that *configure* something:

* a **Helm chart image** -- the chart's `values.yaml`, its `templates/`, and especially any
  `| default "<literal>"` or a bare `value: "<literal>"` in a deployment template.  A chart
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
5. **Sweep the whole surface once and write the negatives down.**  A registry sweep that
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
   report `299` (the `cost-analyzer` chart's live Google API key).  Sweep the chart
   registry for `value:` and `| default` literals, not just for the credential shapes.
2. **The chart's default is not necessarily what is deployed.**  Before you claim it, send
   the chart's value and a wrong value to the same gated route and compare.  For this estate
   the answer was "identical on every host" -- the gate held, and the lead was CLOSED with a
   proof rather than filed on the strength of a public repository.

---

## RECON LESSONS — 2026-11-28 (an estate-wide sweep of 118,367 names)

### L-CN-MAP -- the CNAME chain is a map of SHARED infrastructure, and it is where the fan-out is

Resolve with the CNAME chain, not just the address, and **group the hosts by their
CNAME target**.  On one estate a single CNAME target carried **261 hosts** -- 261
separately permissioned objects behind one endpoint, each of them a separate finding
surface.  **The next-largest targets were a shared load balancer (41), a shared ingress
(40) and a shared identity edge (39).**

**One CNAME target == N surfaces.**  That is a better ratio than any wordlist.

### L-SCOPE-GATE-THE-LIVE-LIST -- a "live host list" built from DNS is not a live list

**72% of the resolved hosts on one estate were in an OUT-OF-SCOPE namespace** and were
therefore never a surface at all.  The real in-scope live surface was **6,923 hosts**,
not 27,496.  **Apply the scope filter to the RESOLVED SET, before it becomes a work
list** -- and put the gate **before the first request**, because a sweep will find an
out-of-scope host that is genuinely interesting (one did: a real Keycloak on
`*.reverse.open-telekom-cloud.com`), and **a discovered out-of-scope host is a host you
must not touch.**

### L-UDP-DNS-BEATS-DOH -- and the NXDOMAIN rule matters more than the speed

A DoH resolver answered **118,367 names at 4.3 names/second** -- **seven hours** -- because
every query opens a new TLS connection and a name that does not resolve costs three round
trips (the retry).  **A single A-query over raw UDP to `1.1.1.1` answers in ~20 ms with no
handshake**, and the whole corpus resolved in **43 minutes**.

**THE RULE THAT MAKES IT FAST, AND IT IS THE PART PEOPLE GET WRONG:** a **clean NXDOMAIN
from every resolver is AUTHORITATIVE** -- four independent recursive resolvers agree the
name does not exist -- and it must **NOT** fall back to DoH.  **Only a network error (a
timeout, a truncated answer, a malformed packet) means "I do not know", and *that* is what
falls back.**  With the wrong rule every one of the ~85% dead names pays for a DoH round
trip.

### L-DEAD-HOST-SHORT-CIRCUIT -- stop at the first silent request on a host

A sweep that asks all N paths on every host costs **2N requests per host** (each with its
control), and a host whose TCP connection is accepted but never answers **burns the full
timeout on every one of them**.  **Stop at the first request that gets no HTTP answer at
all** -- one request instead of 2N.  **A dead host is a REACHABILITY FACT, not a security
verdict**: record it as unreachable, never as "safe".

### L-IDENTITY-PROVIDERS-HIDE-BEHIND-PATH-PREFIXES -- probe every prefix

On the same estate **half of the identity providers lived behind a path prefix** (`/auth`,
`/keycloak`), and every root-only probe in that hunt's history had missed them.  Probe
`/`, `/auth`, `/keycloak`, `/kc`, `/idp`, `/sso`, `/oidc`, `/iam` -- and **ask the control
at EVERY prefix**, because a per-host catch-all test throws the whole host away.

### L-HARVEST-THE-ESTATES-OWN-CONFIGURATION -- IT FINDS HOSTS, NOT JUST CLIENT IDS

A **name-based inventory is blind to a namespace that appears only inside other hosts'
pages.**  On one estate a **57-host namespace was missing from a 6 923-host live inventory
and from a 58-instance identity-provider fleet** -- and it was found by **harvesting the
client ids the estate publishes in its own `config.js`, portal bundles and swagger
initialisers**: one of them carried the redirect_uri
`https://auth.devops.telekom.de/auth/realms/Workbench/account/`, and that origin named a
host the fleet had never heard of.

**SO THE HARVEST IS NOT ONLY A SECRET HUNT -- IT IS A HOST ENUMERATION TECHNIQUE.**
For every `client_id` / `redirect_uri` / `authority` / `issuer` / `api_base` the estate
publishes, extract **the ORIGIN** it names and **resolve it**; a published origin is a host
that exists, whether or not any name list ever contained it.

**THE SAME HARVEST IS THE INPUT TO THE `redirect_uri` CLASS.**  A `redirect_uri` enumeration
needs a **real client id** (a made-up one is answered "Client not found."), and the estate
publishes its own client ids -- **so the harvest that finds the clients IS the one that
finds the vulnerable registration.**

### L-THE-CLIENT-EXISTENCE-ORACLE -- the realm answers before it authenticates

A Keycloak realm's authorization endpoint answers **three different ways** for a client
that exists, a client that does not, and a redirect that does not match -- **pre-auth, with
no credential and no state created**.  That makes **client enumeration** and
**`redirect_uri` enumeration** possible **without an account**, which is the one thing the
OAuth discovery document does not give you (it lists endpoints, never clients).

**USE THE PAIRS, NOT THE STATUS.**  A single request per (client, redirect) is enough:
the **"Client not found."** page is the control, the **"Invalid parameter: redirect_uri"**
page proves the client is in the realm and the redirect was rejected, and a **200 login
page with the attacker's own redirect** proves the redirect was accepted.

### L-ASSERT-THAT-YOUR-HARNESS-CAN-SEE -- before you believe a negative

A negative result is only as good as the instrument that produced it.  **Before recording a
class as CLOSED, prove the instrument was awake on the cases that SHOULD have fired.**
The cheapest proof: **run the same check against a case you know the answer to** -- a
registered `redirect_uri` that is accepted (it answers `302` to the registered origin) and
a made-up client (it answers `400 "Client not found."`).  **If the harness cannot tell
those two apart, it cannot tell a rejection from an acceptance either.**

**AND PRINT THE RAW VALUE OF EVERY FIELD THE VERDICT DEPENDS ON.**  A table where the
discriminating column is empty on every row is not a clean result -- it is a broken
instrument that happens to produce a clean-looking table.

### L-A-SWEEP-ROW-NEEDS-ITS-OWN-CONTROL - and the void count belongs in the report

When one request is fired against many hosts or realms, **each row carries its own
control** -- a made-up client id, a made-up realm, a made-up path -- **and the row is only
reported when the control discriminates.**  A host that answers `302` to its own login page
for **every** authorization request produces rows that are indistinguishable from a real
realm's rows in the output; those rows are **void**, and **the count of void rows must be
reported with the result** ("248 client registrations across **58** realms of 212"), because
"across 212 realms" is a different and false claim.

### L-SWEEP-THE-ESTATES-LIVE-ENDPOINTS - not the files you already have on disk

A secret hunt that greps the **files already downloaded** finds what a *previous* session
saved.  **It does not find what the estate publishes.**  Two different things.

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
* **a configuration document is the ONLY thing to read in full** — one document per host, and
  the keys and values, not the file;
* **check the value before calling it a credential** — a placeholder (`"clientSecret":"secret"`),
  a masked string, a vendor's own demo key, and a value the vendor publishes by design (a
  Sentry DSN's public half, a LaunchDarkly *client* id) are **four different things** and
  only one of them is a finding.

**AND THE VALUE OF A KEY MUST BE MEASURED, WHICH OFTEN CANNOT BE DONE AT ALL.**  If proving a
key is live requires **one write to a third party's production service**, then **do not write**
— say the key is published and that its reach was not proven, and score the finding on what
was proved.  **The validation that issues no token: a CORRECT secret with a BOGUS scope
answers `invalid_scope`, while a WRONG secret answers `invalid_client`.**

### L-THE-RESOLVER-MUST-PROVE-ITSELF-BEFORE-YOU-BELIEVE-ITS-YIELD

**When a sweep resolves tens of thousands of names, the resolver is an INSTRUMENT, and an
instrument that was never proved against a control is a source of plausible fiction.**

**THE FAILURE THAT ACTUALLY HAPPENED.**  The resolver's output loop was
`zip(cands, ex.map(doh_a, sorted(cands)))` -- **`cands` was a SET and the map iterated a
SORTED COPY**, so every name was paired with another name's answer.  It printed **"1 266
live hosts"**; a second resolver returned **NXDOMAIN for every one of them**.  **The number
was specific, actionable, and entirely false** -- and it was two minutes from being written
into a report as data.

**THE THREE MOVES, IN ORDER:**
1. **THE CONTROL FIRST.**  Resolve a name that MUST resolve and a name that MUST NOT.
   **If the control does not discriminate, stop -- a broken instrument produces no data.**
2. **ONE ORDERED LIST ON BOTH SIDES.**  `order = sorted(cands)`, then
   `zip(order, ex.map(fn, order))`.  **A set on one side and a sorted copy on the other is a
   guess dressed as a pairing.**
3. **RE-VERIFY EVERY HIT ON ITS OWN.**  Re-query each survivor singly, outside the map, and
   **drop the ones that do not survive.**  This catches the entire "the answer belonged to
   something else" class regardless of cause.

**AND THE GENERAL RULE FOR EVERY SWEEP IN THIS SKILL: A HIT THAT WAS NOT RE-CHECKED
INDEPENDENTLY IS NOT A HIT.**  It is a **lead** -- and leads get chased, not filed.

### L-A-DEAD-NAME-IS-A-NEGATIVE-RESULT-ONLY-IF-YOU-CHECKED-TWO-RESOLVERS

**A name that came out of a passive harvest does not resolve, often enough that "NXDOMAIN"
is the normal case, not the interesting one.**  Passive corpora are years deep: a harvest of
120 367 names included `moodle.t-systems.com`, `kanboard-isp.telekom.de` and
`servicenow-prod.t-systems.com` -- **all three products whose owner has published CVEs** --
**and all three are dead.**  Chasing a dead advisory host is time spent for nothing, and the
deadness is itself a fact worth recording.

**BUT: "THE BOX'S RESOLVER SAID NXDOMAIN" IS NOT A VERDICT.**  Flaky DNS has produced
NXDOMAIN for hosts that resolve.  **A negative DNS result is only real when two independent
resolvers agree** -- Cloudflare DoH and Google's DoH, or DoH plus a UDP query to a
known-good nameserver.  **And a resolver with no control in the same run has not been proved
to say anything at all.**

### L-THE-VENDORS-OWN-ADVISORY-LIST-IS-A-PRODUCT-INVENTORY-AND-A-VERSION-ORACLE

**When the target publishes its own security advisories, that page is worth more than most
recon tools -- because it names the products the target OPERATES and the versions it
patched.**  A 52-row advisory list of one operator named: a PHP CMS (reflected XSS), a
learning platform (reflected XSS), a project-management app (path traversal, default
`admin:admin`, and a **database-download feature that turns an admin session into the whole
dataset**), an LDAP account manager (unauthenticated RCE), an asset manager (XXE), a
ticketing platform (privilege escalation), a video platform (deserialisation RCE).

**TWO THINGS TO TAKE FROM IT:**
* **THE ADVISORY NAMES THE PRODUCT, SO THE HARVEST GETS A TARGET LIST FOR FREE.**  Grep the
  passive corpus for the product names and the vendor names -- **but expect the named hosts
  to be DEAD.**  The advisory is about a product in general; the harvested name is a
  historical hostname.  **Resolve before you probe.**
* **THE ADVISORY NAMES THE FIXED VERSION, WHICH IS THE PAYLOAD.**  "Fixed in 4.4.3" plus a
  live host running 4.4.1 is a pre-auth finding.  **Do not guess the version -- read it out
  of the advisory and then read it out of the host.**

**AND THE BLOG IS ALSO A TECHNIQUE LIBRARY.**  The same site carried a post on **smuggling
HTTP headers through reverse proxies** -- *"some of these methods were used to bypass
authentication for critical internal applications"* -- which is a **direct instruction to
test the estate for client-supplied identity headers** (`X-Forwarded-User`,
`X-Auth-Request-User`, `X-SSL-Client-S-DN`): **if a proxy sets an identity header and fails
to strip a client-supplied copy, the client becomes whoever it says it is.**

**AND A LOCAL PRIVILEGE ESCALATION IS NOT A REMOTE FINDING.**  Several of those advisories
were local privescs (a D-Bus method, a setuid helper, a storage daemon socket).  **Read the
prerequisite line before chasing the CVE** -- "any *local* user" means the finding needs a
shell on the box, and no HTTP endpoint will ever reach it.

### L-THE-CERTIFICATE-NAMES-THE-HOSTS-THE-HARVEST-NEVER-SAW

**When every passive source is exhausted, the estate's own TLS certificates are still a
source of host names — and they are a source the passive APIs cannot reach.**

**WHY.**  A certificate carries the SANs of the **sibling hosts on the same certificate**,
and those siblings include the `admin.`, `api.`, `auth.`, `jupyterhub.` and `costagent.`
names that a name-based inventory never sees, because a passive corpus holds whatever
somebody happened to look up.  **A SAN sweep is one TLS handshake per host — no HTTP request
at all.**

**THE MEASURED YIELD, ON AN ESTATE WHOSE PASSIVE SOURCES WERE ALREADY EXHAUSTED:**  6 072
live hosts, 3 927 handshakes answered, **3 357 distinct SANs**, and **10 names the hunt had
never seen, 9 of which resolved** — each arriving with its certificate's whole SAN set, which
named several more.

**THE TWO TRAPS, AND BOTH OF THEM ARE THE SAME TRAP AS THE SNI BUG:**
* **`getpeercert()` RETURNS `{}` UNDER `CERT_NONE`** — the certificate is not parsed at all
  and `cert.get('subjectAltName', ())` is **silently empty**.  **The first run of this sweep
  shook 3 925 hands and collected ZERO SANs and looked like a clean negative.**  **THE DER
  HAS TO BE PARSED BY HAND** (`cryptography.x509.load_der_x509_certificate`).
* **PROVE THE SWEEP ON A CONTROL FIRST** — one handshake against a host whose SANs you
  already know, and **print them**.  A sweep that collects nothing must say whether it
  collected nothing or whether it is broken.

**AND THE DISCOVERED NAMES ARE A TARGET LIST, NOT LEADS.**  The sweep's output is only
useful when each name is recognised: `auth.qa.gsus` was instantly recognisable as **the
sibling of a host already on a filed report**, and that recognition *was* the finding.

### L-AN-ENUMERATION-THAT-KEEPS-ONE-FLAVOUR-MISSES-THE-OTHERS

**A host inventory built from ONE label shape is not an inventory of the estate.**  The
`gsus` identity estate publishes three authentication hosts — `auth.sand.gsus`, `auth.qa.gsus`
and `auth.dev.gsus` — and **a census that only ever met the `sand` flavour filed one host and
missed two, with the identical defect still running on them.**

**THE GENERAL RULE:** before believing that a class is closed on an estate, **enumerate the
estate's FLAVOURS, not its hosts.**  The flavour is the first label (`sand`, `qa`, `dev`,
`prod`, `preprod`, `uat`, `test`, `review`, `stable`, `canary`) and the same deployment is
usually published under several of them.  **The remediation gap is the finding**: a ticket
that names one hostname fixes one hostname.

**AND THIS IS ALSO THE ANSWER TO "IS THIS A DUPLICATE?"**  For a class the programme has
already filed, the question is not *"is the class new?"* (it never is) but **"are these HOSTS
new?"**  — and the way to answer it is to grep the filed report for the host string
directly, which takes seconds and is decisive.  **A finding on a host that no report names,
of a class a report has already filed, is a legitimate new report** — and the report must say
which report it is a sibling of, and exactly how the earlier report's remediation would miss
it.

### L-A-SWEEP-THAT-RETURNS-ALL-ZEROS-IS-SUSPECT-UNTIL-ITS-OWN-REQUEST-BUILDING-IS-PROVEN

**Before you write "0 of N hosts were vulnerable", prove your sweep was capable of finding
one.**  A sweep whose every row is a zero is the signature of a harness that asked nothing.

**THE THREE CHECKS, IN ORDER:**
1. **THE DURATION.**  `N` requests at a `t`-second timeout across `c` threads cannot finish in
   less than `N x t / c`.  A sweep that finishes **faster than its own arithmetic allows** did
   not make the requests.
2. **THE ERROR DISTRIBUTION.**  Print `status` + error text for every row *before* any
   verdict.  Rows that all carry the same exception message are a harness failure, not a
   target verdict — and that message is usually sitting in the very field the verdict filter
   throws away (`status == 0` rows are invisible to a "did it answer X?" filter).
3. **THE POSITIVE CONTROL.**  Point the same code path at a host **already known to exhibit
   the behaviour** and confirm it comes back.  A harness that cannot reproduce its own
   known-good case cannot be used to publish a negative.

**AND THE CHANNEL IS PART OF THE HARNESS.**  When the verdict is an out-of-band callback,
prove the channel live *before* the sweep — a positive control that MUST call back and a
negative control that MUST NOT — and read the OOB domain off the **running client's own
startup output** rather than assuming it.  **"0 callbacks" read from a stale log is a dead
channel, not a negative**, and it is indistinguishable from the real answer.

**THE GENERAL FORM: A NEGATIVE IS A CLAIM ABOUT THE TARGET AND IT COSTS EXACTLY AS MUCH
EVIDENCE AS A POSITIVE.**  Without the positive control, the negative has not been earned.

**AND BUILD THE URL, THEN ENCODE IT.**  `'...url=https%3A%2F%2F%s'` is not a format string —
`%3A` is read as a conversion spec and raises `unsupported format character 'A'`, so every
request dies before it is built, and the swallowed exception is indistinguishable from an
unreachable host.  `urllib.parse.quote(url, safe='')` on the finished URL, passed as a `%s`
argument.

## L-A-SWEEP-THAT-RETURNS-ALL-ZEROS-IS-SUSPECT-UNTIL-ITS-OWN-REQUEST-BUILDING-IS-PROVEN (2026-11-28)

**A sweep that returns 0 rows has usually not proved a negative — it has proved that its own
requests were never built.**  `'...url=https%3A%2F%2F%s%s'` is not a format string: `%3A` is
read as a conversion spec and raises `unsupported format character 'A'`; the exception is
swallowed into `status = 0`; and a `status = 0` row is invisible to a "did it answer X?"
filter — so the sweep reports a clean zero over a corpus it never touched.

**PROOF THE REQUEST-BUILDING FIRST:** print one finished URL and fetch it by hand before
reading any result table.  **And a percentage sign in a URL literal makes a sweep ask
nothing at all** — build the URL, then `urllib.parse.quote(url, safe='')`, then pass it as a
`%s` argument.

## L-A-A-SUBSET-OF-A-PRIOR-REPORT-S-HOST-SET-IS-NOT-A-NEW-FINDING (2026-11-28)

**A finding is a set of ASSETS, not a set of numbers.**  Before a report gets a number,
compute `|new_hosts − (prior_report_hosts ∪ …)|` against the **closest prior report** — and
**read the prior host lists from their own machine-readable files** (the census, the
harness, the JSON result), not from memory.

**If the difference is zero, the finding is filed.**  A draft that re-measured 153 hosts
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
an UNREAD verdict**.  A verdict function that looked for markers matched **none of its own
markers**, because the platform rendered the message inside its own themed template
(*"Registration not allowed"*).  **Strip the markup, collapse the whitespace, and read the
sentence a human would see.**  The same applies to a control flow, a WAF page, and a
framework's error document.

**And a GENERIC error message cannot tell a sound gate from a broken one** — four forged
tokens (not-a-token, `alg=none`, `HS256` with a wrong secret, and a **well-formed `RS256`
with a wrong key**) all answered the same `403 "Failed to decode token"`.  **The
discriminator is the forgery that is structurally PERFECT**: it reaches the signature path,
so the same error proves the signature **is** checked.  **Always include a well-formed token
signed with the wrong key in the matrix** — without it, a broken gate and a sound gate look
identical.

## L-A-AN-UNTHROTTLED-PASSWORD-GRANT-CHAIN-NEEDS-THE-REGISTRATION-ENDPOINT (2026-11-28)

An unthrottled password-grant surface on a realm with a **published** user directory is a
*blind* attack until something tells the attacker **which usernames exist** — and **the only
source of that is self-registration.**  **Probe the registration endpoint before writing the
chain**, on **both** the realm and **any in-scope proxy** for it, and read the page's prose:
the registration form (usable) · *"Registration not allowed"* (closed) · *"Invalid
parameter"* (**the parameter was wrong — not a verdict on the policy**, so re-probe with a
client id that exists in that realm before concluding anything).

## L-A-A-PATH-MOUNTED-APPLICATION-IS-INVISIBLE-TO-A-ROOT-PATH-CENSUS (2026-11-28)

**AN APPLICATION MOUNTED UNDER A PATH PREFIX ANSWERS 404 FOR EVERY ROOT PATH** — so a census
that probes `/realms/master`, `/api/v1/…` or `/swagger.json` concludes "nothing here" and
moves on.  **THE CLASS HAD NEVER BEEN SWEPT ESTATE-WIDE**, and the sweep (263 hosts × 23
prefixes = 12 361 requests) left **exactly one** instance unaccounted for.

**THE METHOD: PROBE THE PREFIXES.**  Take the host set, take a prefix list, and join every
prefix to the two paths that answer on a real instance — **plus a ROOT CONTROL on every
host**, so a root-mounted instance is told apart from a path-mounted one.  **THE VERDICT IS
THE BODY: A GENERIC JSON ERROR IS NOT A PRODUCT SIGNATURE** (a Spring Boot app answers
`{"error":"Unable to find matching target resource method"}` for EVERY unknown path — **305 of
332 raw hits were Spring**).  **THE STRICT SIGNATURE IS THE PRODUCT'S OWN** (`"HTTP 405 Method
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

**A CLAIM THAT "THIS IDENTIFIER EXISTS" MUST BE TESTED AGAINST AN IDENTIFIER THAT CANNOT
EXIST** — the negative control.  **WITHOUT IT, A CONTROL BUILT ON A MALFORMED REQUEST (A BAD
CSRF, A MISSING FIELD, A WRONG CONTENT-TYPE) READS AS "THE IDENTIFIER DOES NOT EXIST"**, and
the finding becomes a measurement artefact.  **THE REFUTED CASE, MEASURED:** the marker
element was emitted for **every** alias; the next-stage form was served for **any** alias,
including one that cannot exist; the timing did not separate them (**1.09×**); and the
next-stage answer was identical for all four aliases.  **THE REAL DISCRIMINATOR WAS THE CSRF
TOKEN** — and the "invalid identifier" control had been an **invalid-CSRF request**.

**AND COMPARE WITHIN THE SAME DEPLOYMENT:** the three deployments answered the same page at
**549 / 553 / 555** bytes, so **the length tracked the DEPLOYMENT, not the USERNAME** — and
comparing across deployments manufactures a false "three shapes".

---

## L-A-A-A-WAF-BYPASS-VERDICT-IS-THE-BODY-NOT-THE-STATUS (2026-11-29)

**An edge rule that returns `403` is not a wall, it is a STRING MATCHER.**  Every path-canonicalisation
disagreement between a proxy and an origin is a potential bypass — the classic set is **realm-name
case variation**, **the URL matrix parameter (`;`)**, **the encoded slash**, **the backslash**,
**the double slash**, **the dot-segment**, **the encoded dot**, **the null byte**, and **the
trailing semicolon-parameter**.

**THE VERDICT IS THE BODY, AND THE BODY MUST CARRY WHAT THE PATH PROMISED.**  A bypass is a path
that returns **the application's own answer** — the console page, a Keycloak document, a token
endpoint that evaluates the credential.  **A 400, a 403, a 404 and a 502 are ALL NOT-BYPASSES,
however interesting they are** — and the reason matters, because it is the reason the triager will
give:

* **the edge's own 400/404** — the edge rejected the malformed path EARLIER IN THE PIPELINE.  It
  carries none of the content the path promised.  **The gate did not open; the request never got
  to the thing behind it.**
* **the upstream's 502** — the request REACHED the application and the application FAILED.  Still no
  content.  **A 502 is a signal to chase, not a finding.**
* **the application's own 404** — **this is the interesting one: the edge rule WAS bypassed and the
  application WAS reached.**  But if the thing you wanted is still not there (the realm name is
  **not case-folded**, so `/realms/Master/` reaches the app and the app says "Realm not found"), then
  **the console was not reached and there is no finding.**

**AND THE HARDENING IS REAL — DO NOT REPLAY A BYPASS THE VENDOR HAS FIXED.**  Modern Keycloak
deployments **validate the path themselves** and answer:
`{"error":"invalidCharacter","error_description":"Request path contains invalid character ';'"}`
and `{"error":"missingNormalization","error_description":"Request path not normalized"}`.
**A report-215-style "the matrix parameter bypasses the deny rule" is DEAD on every deployment that
validates its own path** — and the modern deployments are the majority.  **Check the deployment's
generation before you build a report on a canonicalisation trick.**

## L-A-A-A-THREE-STRIKES-ON-A-FLAKY-SIGNAL (2026-11-29)

**A 502 that becomes a 403 on the re-run was never a signal.**  In an 8 624-request bypass sweep the
only host whose answer differed from its control was a **leading-backslash form that returned
`502 "Server Error"`** on the three `pasm.gc` hosts — which reads exactly like "the edge no longer
answers this path, the upstream does".  **A RE-RUN ANSWERED A CONSISTENT 403: THE FIRST 502 WAS
TRANSIENT UPSTREAM FLAKINESS.**

**THE RULE: a signal that does not reproduce is not a signal.**  Re-run every anomaly at least
**twice**, and on a **different worker and a different connection**, before it is allowed to become a
lead.  **A one-shot 502/503/timeout is the most common false positive in edge-rule work**, because
an upstream that is momentarily unhealthy answers exactly as if a gate opened.

## L-A-A-A-FOLLOW-THE-REDIRECT-BEFORE-CALLING-IT-A-BYPASS (2026-11-29)

**A 3xx IS A STEP IN THE FLOW, NOT THE END.**  The dot-segment and dot-dot forms answered
**302 with an EMPTY body**, pointing back at the canonical (blocked) path — **and following the
redirect returns the same 403.**  So the harness that only compared the FIRST response would have
counted two "bypasses" that are in fact the edge normalising the request and then blocking it.

**Follow the redirect, and record the FINAL status AND the FINAL body.**  **A redirect that lands
back on the blocked path is not a bypass either** — the gate held.

## L-A-A-A-A-VOCABULARY-THAT-IS-THE-WRONG-NOUN-IS-NOT-A-SWEEP (2026-11-29)

**A 99 959-name corpus of HOSTNAME LABELS (`reverse`, `trap`, `uat-trap`, `caas-t3413`) is not a
realm-name vocabulary.**  Feeding it to a realm census means 26 hosts x 100 000 requests of noise
and a budget that dies before the first real realm is found.

**The right vocabulary is what the ESTATE ITSELF NAMES:** the realm names in the filed reports,
the realm names in the live corpus (paths like `/realms/<name>`), and the built-ins — **50 names
instead of 99 959, every one of them a realm the estate actually names.**  **When you harvest a
corpus, CHECK WHAT NOUN IT IS BEFORE YOU SPEND IT.**

## L-A-A-A-A-CENSUS-NEEDS-A-UNIVERSE-SHAPED-CONTROL (2026-11-29)

**A census that has no control that CANNOT EXIST has not been proven to discriminate.**  The realm
census must include one name shaped like a realm but impossible (`zzz-realm-does-not-exist-9x7`)
and that name **must not appear**.  **The same goes for the client probe:** a made-up `client_id`
(`zzctrl-no-such-client-9f2b`) proves the realm is real and the path is right before any real
client is asked about.

**AND THE THREE-VALUED VERDICT IS WHAT MAKES A PER-CLIENT POLICY READABLE:**
`invalid_grant` = **the grant RAN** · `unauthorized_client` = **the client EXISTS but may not use
the grant** · `invalid_client` = **the client does not exist**.  **In Keycloak the OAuth2 password
grant is a PER-CLIENT policy**, so a sweep that only asks about `admin-cli` learns nothing about a
realm's own business clients — and **`unauthorized_client` is the ONLY answer that proves a client
exists.**

## L-A-A-A-A-A-CENSUS-IS-ONLY-AS-WIDE-AS-ITS-VOCABULARY (2026-11-29)

**A REPORT THAT SAYS "I CHECKED N NAMES" HAS PROVED NOTHING ABOUT THE NAMES IT DID NOT CHECK.**
A filed report stated that a Keycloak instance carried **one** realm, with the note *"21 realm
names probed"*.  **Re-running the census with 22 003 names and a control name found THREE
realms** — the third with its own signing key, a public administration console and a running
password grant.

**SO BEFORE FILING ANY CENSUS-BASED NEGATIVE, ASK WHAT THE LIST WAS AND WHETHER A WIDER ONE
EXISTS.**  The hunt's harvested corpus is two to three orders of magnitude larger than a
hand-written list.  **AND PUT A UNIVERSE-SHAPED CONTROL IN EVERY CENSUS** — one name shaped like
the thing that cannot exist — **and assert it does not appear.**

**THE DISCRIMINATOR IS THE BODY, NOT THE STATUS**: a realm that does not exist answers
`404 {"error":"Realm does not exist"}`; a client that does not exist answers
`401 {"error":"invalid_client"}`.  **On some hosts every client answers `unauthorized_client`,
and there that error proves NOTHING** — so the state is *unmeasurable* and no claim may be made.

## L-A-A-A-A-A-THE-REDIRECT-TARGET-IS-THE-APPLICATION-S-OWN-LOGIN-PAGE (2026-11-29)

**When an application builds a redirect target from a client-supplied host header, the client
chooses where the browser goes — and on a LOGIN PAGE that is a phishing primitive, not an open
redirect.**  **THE PROOF THAT THE HOST PORTION IS THE CLIENT-SUPPLIED PART IS THE APPLICATION'S
OWN PORT STILL BEING IN THE URL**: an application that builds `scheme://<host>:<its own
port><path>` leaves the port alone, so a changed host with an unchanged port can only mean the
host was the client's.

**THREE FALSE POSITIVES, THREE RULES:** a page that **dumps the request headers** → the marker
must be **the HOST of a URL** (`http://MARK` / `https://MARK` / `//MARK` / `host=MARK`), because
**an attribute-or-parameter pattern matches the header dump and manufactures a finding**; a page
that **already contains the string** → **the control** (no header) must not contain the marker; a
signal that **reproduces once** → **two distinct markers**.

**MARK WITH AN RFC 2606 `.invalid` NAME** — it can never resolve, so nothing is ever sent to a
third party.  **AND CHECK THE BODY FOR A SECOND DELIVERY MECHANISM** — a
`<meta http-equiv="refresh">` to the attacker's host survives a client that ignores `Location`.

## L-A-A-A-A-A-A-NUMBER-APPEARING-SOMEWHERE-IN-A-PAGE-IS-NOT-A-TEMPLATE-EVALUATION (2026-11-29)

**THE FIRST SSTI VERDICT IN A CLASS SWEEP PRODUCED 78 "INJECTIONS" OUT OF 319 REFLECTORS, AND
EVERY ONE INSPECTED WAS JUNK** — an object-storage bucket listing whose XML contained `49`, a
403 "Access Denied" page whose *reference number* contained `49`, a WAF block page.

**THE VERDICT MUST BE POSITIONAL**: take the bytes that PRECEDE the marker in the control
response; the payload response must contain **that exact run of bytes** with the **evaluated
result in the marker's place**.  **AND THE RESPONSE MUST BE A `200`** — a WAF block and an error
page are the edge and the application *refusing* the request.

**AND THE ENGINE MATRIX MUST BE SENT IN FULL** — `{{7*7}}` does nothing on Freemarker,
Velocity, ERB or Thymeleaf, so a sweep that only sends one syntax reports a clean estate on
hosts that are wide open:

```
{{7*7}}    -> 49        Jinja2 / Twig          ${7*7}   -> 49   Freemarker / Velocity / Mako
{{7*'7'}}  -> 7777777   Jinja2 (Twig coerces)  #{7*7}   -> 49   Freemarker
<%= 7*7 %> -> 49        ERB (Ruby)              *{7*7}   -> 49   Thymeleaf (Spring)
```

**AND THE REFLECTION CENSUS COMES FIRST** — a payload sent to a host that does not reflect it
proves nothing.  **AND THE REFLECTED VALUE MUST BE IN THE MARKER'S SLOT**, not merely somewhere
on the page.
