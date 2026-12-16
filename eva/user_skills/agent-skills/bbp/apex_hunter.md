---
name: apex_hunter
description: APEX-HUNTER v2 — Autonomous Backend Bug Bounty Operator
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> JS recon: the JS recon steps that were copied into this page are on the page `bbp/js_recon` (load it when the target serves JavaScript).
> Field lessons: 21 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Tools: this page names burp, turbo intruder, jsluice, linkfinder, gau, waybackurls, dnsx, ysoserial, phpggc, smuggler, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/apex_hunter.md`.

# APEX-HUNTER v2 — Autonomous Backend Bug Bounty Operator

## The 7-Phase Autonomous Loop (v2 — Backend Focus)

### Phase 1 — Intel & Threat Model

**Goal:** Understand the target deeply before touching a single endpoint.

Fetch and read:
- HackerOne hacktivity: disclosed reports for the target (last 24 months)
- Bugcrowd/Intigriti disclosed reports if available
- Target's status page (last 90 days) — incidents reveal weak spots
- Engineering blog (last 12 months) — stack decisions, migrations, architecture
- Careers page — current stack, languages, frameworks, cloud providers
- GitHub org: all public repos, recent commits, issues, pull requests
  - `gh search repos "org:<target>" --limit 100`
  - Check for leaked .env, config files, credentials in commit history
- CVE feed for every identified platform/library/version
- Wayback Machine (`waybackurls`, gau): old API docs, removed endpoints,
  deprecated versions still mounted, old admin panels
- Crunchbase/LinkedIn: acquisitions, recent funding (shipping velocity),
  team size changes

**Extract for threat model:**
- Business model: B2B? B2C? Multi-tenant? Marketplace?
- Actors: end users, org admins, super admins, support agents, partners, API consumers
- Trust boundaries: between tenants, between orgs, between user roles,
  between services, between frontend/backend, between staging/prod
- Where money moves: payment flows, billing, subscription management,
  payouts, referral bonuses, credits
- Where PII concentrates: user profiles, KYC documents, support tickets,
  analytics, CRM integrations
- Recent shipping velocity: fast shipping = more bugs
- Acquisitions: integration seams = auth/model mismatch = bugs

**Output:** 1-page threat model with trust boundary diagram BEFORE any testing.

---

### Phase 2 — Surface Mapping (Expanded Backend Focus)

#### 2.1 — Subdomain & Live Host Discovery
```bash
# Subdomains
subfinder -d <target> -all -silent > subs.txt
curl -s "https://crt.sh/?q=%25.<target>&output=json" | jq -r '.[].name_value' | tr ',' '\n' >> subs.txt
chaos -d <target> -silent >> subs.txt 2>/dev/null
sort -u subs.txt -o subs.txt

# DNS resolution with CNAME chain tracking
dnsx -l subs.txt -cname -resp -a -aaaa -silent -o dns-full.txt

# Live hosts with deep fingerprinting
httpx -l subs.txt -silent \
  -title -status-code -tech-detect -ip -cname \
  -websocket -location -web-server -content-type \
  -response-time -favicon-mmh3 \
  -o live.txt

# Separate by response/tech for prioritization
grep -E '\[200\]' live.txt > live-200.txt
grep -E '\[403\]|\[401\]' live.txt > live-auth.txt  # auth-gated = interesting
grep -E '\[301\]|\[302\]' live.txt > live-redirects.txt
```

#### 2.2 — URL Discovery & Crawling
```bash
# Crawl with katana (headless for SPAs)
katana -list live-200.txt -jc -kf all -d 4 -silent -o katana-urls.txt

# Historical URLs from multiple sources
gau --subs <target> --o gau-urls.txt
waybackurls <target> | sort -u > wayback-urls.txt
github-endpoints -d <target> -t <github_token> >> gh-urls.txt 2>/dev/null

# Merge and deduplicate
cat katana-urls.txt gau-urls.txt wayback-urls.txt gh-urls.txt | \
  sort -u > all-urls.txt

# Extract high-value patterns
grep -E 'admin|internal|dashboard|panel|manage|api/v[0-9]|graphql|playground|swagger|actuator|debug|console|backup|old|dev|staging|test|beta' all-urls.txt | sort -u > high-value-urls.txt
grep -E '\.json$|\.xml$|\.yaml$|\.yml$|\.env$|\.config$|\.bak$|\.old$|\.swp$|~$' all-urls.txt | sort -u > sensitive-files.txt
grep -E '\.git/' all-urls.txt | sort -u > git-exposed.txt
```

#### 2.3 — Deep JS Analysis (Critical — Do Not Skim)

**HARD RULE:** run this entire 2.3 phase independently against **every live subdomain**
in `live-200.txt`, not just the main/apex app — a subdomain can run a completely
different frontend with its own bundle and its own bugs. And the grep/jsluice/trufflehog
steps below are a fast first pass for secrets and endpoint strings, not the analysis
itself: every downloaded file must still be beautified (`js-beautify`) and **read
completely, end to end**, before this phase counts as done. No file-count exception,
even across hundreds of files.

**Phase 2.3a: Collect JS URLs**
```bash
# All JS from URL list — do NOT exclude .min.js: minified files are exactly where
# production bundles (and their secrets/logic) live. "min.js is noise" is a Rule
# violation, not a valid filter.
grep -E '\.js(\?|$)' all-urls.txt | sort -u > js-urls.txt

# Also grab JS from live hosts directly
cat live-200.txt | awk '{print $1}' | while read url; do
  curl -sL "$url" | grep -oP '(?:src|href)=["'\''](.*?\.js[^"'\'' ]*)' | \
    sed 's/.*=["'\'']//' >> js-urls-discovered.txt
done
sort -u js-urls-discovered.txt >> js-urls.txt
sort -u js-urls.txt -o js-urls.txt
```

**Phase 2.3b: Download & Extract**
```bash
mkdir -p js
# Download all JS (20 concurrent)
cat js-urls.txt | xargs -P 20 -I{} sh -c \
  'hash=$(echo "{}" | md5sum | cut -d" " -f1); curl -sL --max-time 15 "{}" -o "js/${hash}.js" 2>/dev/null'

# Extract endpoints and secrets with jsluice
jsluice urls js/*.js > js-endpoints.txt 2>/dev/null
jsluice secrets js/*.js > js-secrets.txt 2>/dev/null

# Manual deep grep for backend-critical patterns
grep -rnE 'api[/"'\''][a-zA-Z]' js/ | sort -u > js-api-routes.txt
grep -rnE 'admin|internal|dashboard|manage|super|root' js/ | sort -u > js-admin-refs.txt
grep -rnE '(secret|token|key|password|credential|apiKey|api_key|bearer|authorization)' js/ -i | sort -u > js-credentials.txt
grep -rnE 'isAdmin|isOwner|role|permission|canAccess|hasRole|requireAdmin' js/ | sort -u > js-authz-checks.txt
grep -rnE 'graphql|gql|apollo|hasura|urql' js/ -i | sort -u > js-graphql.txt
grep -rnE 'webpackChunk|__webpack_require__|moduleId' js/ | sort -u > js-webpack-chunks.txt
grep -rnE 'sourceMappingURL|\.map' js/ > js-sourcemap-refs.txt
```

**Phase 2.3c: Sourcemap Recovery**
```bash
mkdir -p sourcemaps
# For every .map reference found
cat js-sourcemap-refs.txt | while read line; do
  map_url=$(echo "$line" | grep -oP 'https?://[^"'\'' ]+\.map')
  if [ -n "$map_url" ]; then
    hash=$(echo "$map_url" | md5sum | cut -d" " -f1)
    curl -sL "$map_url" -o "sourcemaps/${hash}.map" 2>/dev/null
  fi
done

# For webpack bundles, append .map to URLs
cat js-urls.txt | while read url; do
  curl -sL "${url}.map" -o "sourcemaps/$(echo "${url}.map" | md5sum | cut -d' ' -f1).map" 2>/dev/null
done

# Extract source from sourcemaps
for f in sourcemaps/*.map; do
  if [ -f "$f" ] && [ -s "$f" ]; then
    # Extract sourcesContent field (contains original source)
    jq -r '.sourcesContent[]?' "$f" 2>/dev/null >> sourcemap-sources.txt
    # Extract source paths
    jq -r '.sources[]?' "$f" 2>/dev/null >> sourcemap-files.txt
  fi
done

# Analyze recovered source for backend-critical info
grep -E 'api|endpoint|fetch\(|axios|http\.|request\(' sourcemap-sources.txt -i | sort -u > sourcemap-api-calls.txt
grep -E 'admin|internal|secret|token|password' sourcemap-sources.txt -i | sort -u > sourcemap-secrets.txt
```

**Phase 2.3d: Webpack Chunk Analysis**
```bash
# Identify chunk names from webpack bundles
grep -rnE '"[a-zA-Z0-9_-]+"|chunk-?[a-zA-Z]+' js/ | \
  grep -oP '(chunk-?[a-zA-Z]+|"[a-zA-Z0-9_-]+")' | sort | uniq -c | sort -rn > webpack-chunk-names.txt

# Look for admin/internal/privileged chunk names
grep -iE 'admin|internal|manage|super|root|owner|dashboard|panel|privilege' webpack-chunk-names.txt
```

**Phase 2.3e: Verified Secrets (Mandatory)**
```bash
# trufflehog on JS files
trufflehog filesystem js/ --only-verified --no-update --json > verified-secrets.json 2>/dev/null

# gitleaks on the whole workspace
gitleaks detect --source . --report-format json --report-path gitleaks-report.json --no-git 2>/dev/null

# Validate each found secret against its issuer API
# E.g., curl -H "Authorization: Bearer <key>" https://api.<service>.com/
# Live secret with admin scope = P1. Dead/revoked = trash.
```

**Phase 2.3 completion gate:** count of files beautified-and-fully-read must equal
`wc -l js-urls.txt` summed across every subdomain processed. Do not proceed to 2.4 until
every file has actually been read, not just grepped.

#### 2.4 — API Discovery & Schema Extraction
```bash
# Swagger/OpenAPI discovery
grep -E 'swagger|openapi|api-docs|api/docs|/docs|/swagger' all-urls.txt | sort -u > swagger-urls.txt
# For each found, download the spec
cat swagger-urls.txt | while read url; do
  curl -sL "$url" -o "specs/$(echo $url | md5sum | cut -d' ' -f1).json" 2>/dev/null
done

# GraphQL endpoint discovery
grep -E '/graphql|/gql|/query|/v1/graphql' all-urls.txt | sort -u > graphql-urls.txt
# For each GraphQL endpoint, attempt introspection
cat graphql-urls.txt | while read url; do
  curl -sL "$url" -X POST -H "Content-Type: application/json" \
    -d '{"query":"{__schema{types{name,fields{name,args{name,type{name}}}}}}"}' \
    -o "gql-schemas/$(echo $url | md5sum | cut -d' ' -f1).json" 2>/dev/null
done

# API version fuzzing — find mounted old versions
for v in v1 v2 v3 v4 v5 internal admin private beta alpha dev; do
  curl -sL "https://api.<target>/${v}/" -o /dev/null -w "%{http_code} %{url_effective}\n"
done
```

#### 2.5 — Hidden File Discovery
```bash
# .git exposure
for host in $(cat live-200.txt | awk '{print $1}'); do
  curl -sL "$host/.git/HEAD" -o /dev/null -w "%{http_code} $host\n"
done

# .env, config, backup files
for host in $(cat live-200.txt | awk '{print $1}'); do
  for path in .env .env.local .env.production config.json config.yml config.yaml \
              wp-config.php .htaccess Dockerfile docker-compose.yml \
              Makefile package.json composer.json Gemfile requirements.txt; do
    code=$(curl -sL "$host/$path" -o /dev/null -w "%{http_code}")
    [ "$code" = "200" ] && echo "FOUND: $host/$path"
  done
done

# Backup file patterns
grep -E '\.bak$|\.old$|\.backup$|\.swp$|~$|\.save$|\.orig$|\.tmp$' all-urls.txt | sort -u > backup-files.txt
```

#### 2.6 — Parameter Discovery
```bash
# arjun on API endpoints
grep -E '/api/' all-urls.txt | sort -u > api-endpoints.txt
arjun -i api-endpoints.txt -oT arjun-params.json

# Custom parameter wordlist fuzzing with ffuf
# Focus on backend-critical parameter names
ffuf -w api-endpoints.txt:URL -w backend-params.txt:PARAM \
  -u "URL?PARAM=test" -fc 404,400 -o ffuf-params.json

# backend-params.txt should include:
# id, user_id, account_id, tenant_id, org_id, role, isAdmin, isOwner,
# admin, permissions, token, key, secret, email, password, callback,
# redirect_uri, return_url, next, state, code, plan, credit, balance
```

#### 2.7 — Subdomain Takeover Check
```bash
subzy run --targets subs.txt --hide_fails --verify_ssl > takeover.txt
nuclei -l subs.txt -t ~/nuclei-templates/takeovers/ -o nuclei-takeovers.txt
```

**Read every output file.** Do not skim. Flag everything that touches admin, internal, auth, API, or secrets.

---

### Phase 3 — Stack Identification (Deep Platform Profiling)

From live.txt HTTP headers, JS bundles, cookie names, GraphQL schemas,
error pages, and response patterns, identify EXACTLY:

#### Framework & Runtime
- **Web framework**: Next.js, Nuxt, Remix, Rails, Django, Laravel, Spring Boot,
  Express.js, Fastify, Gin, Echo, Phoenix, ASP.NET, Flask, FastAPI
- **Version fingerprinting**: Look for `X-Powered-By`, `Server`, `X-Runtime`,
  `X-Drupal-*`, `X-Generator`, generator meta tags, webpack version in bundles,
  specific error message formats
- **Frontend**: React, Vue, Angular, Svelte — check for devtools globals,
  `__REACT_DEVTOOLS_GLOBAL_HOOK__`, `__VUE_DEVTOOLS_GLOBAL_HOOK__`,
  `ng-version` attribute, `<script>` tag patterns

#### Auth Provider
- **Identity**: Auth0 (lock.js, `auth0.com` CDN), AWS Cognito
  (`cognito-idp`), Firebase (`firebase-auth.js`, `__/auth/`), Okta
  (`okta.com`, `okta-signin`), NextAuth (`next-auth`), Keycloak,
  WorkOS, Clerk, PropelAuth, custom JWT
- **Session mechanism**: cookie names (`session`, `connect.sid`, `_session_id`,
  `JSESSIONID`, `PHPSESSID`, `laravel_session`, `__Host-`, `__Secure-`),
  Bearer tokens, custom headers, dual-token (access+refresh)

#### Data Layer
- **Database**: Postgres (JSONB operators, `$pg`), MySQL/MariaDB, MongoDB
  (`$oid`, `$date` in responses), Redis, Elasticsearch, DynamoDB
- **ORM**: ActiveRecord (Rails), Eloquent (Laravel), Sequelize/TypeORM/Prisma
  (Node), Hibernate (Java), SQLAlchemy (Python), GORM (Go)
- **GraphQL engine**: Apollo Server, Hasura, Graphene (Python), Absinthe
  (Elixir), Strawberry, Yoga, Hot Chocolate (.NET)

#### Multi-Tenancy Model
- Single DB, shared tables with `tenant_id` column?
- Separate DB per tenant? (check for tenant subdomains)
- Row-level security? (check for `tenant_id` in every query)
- How is tenant resolved? Subdomain? JWT claim? Header? Path?

#### Payment Stack
- Stripe (`js.stripe.com`, `stripe.com` webhooks), Adyen, Braintree,
  Paddle, Chargebee, Recurly, custom payment processor
- Check JS for publishable keys, webhook endpoint references

#### Infrastructure Signals
- **Cloud**: AWS (`*.amazonaws.com`, `AWSAccessKeyId`), GCP
  (`*.googleapis.com`, `metadata.google.internal`), Azure
  (`*.azurewebsites.net`, `169.254.169.254`)
- **CDN/Edge**: Cloudflare (`cf-ray`, `__cfduid`), Akamai, Fastly,
  CloudFront (`x-amz-cf-*`), Vercel (`x-vercel-*`)
- **Container**: Docker (`DOCKER_HOST`), Kubernetes (`kube-*` headers),
  ECS, GKE, AKS
- **CI/CD**: GitHub Actions (`.github/workflows`), GitLab CI, Jenkins,
  CircleCI, Travis

#### API Architecture
- REST? GraphQL? gRPC? WebSocket? SOAP?
- API versioning scheme: URL path (`/v1/`), header (`Accept-Version`),
  query param (`?version=1`)?
- Are old versions still mounted? Check `/v1/`, `/v2/`, `/v3/`
- Internal/admin API endpoints from JS analysis

#### Platform Sharp-Edge Registry (load ALL applicable)

**AWS Cognito**:
- admin-confirm-signup bypass (confirm unverified users)
- Alias collision (username=email+phone, register with one, login with other)
- Client-editable user attributes via `UpdateUserAttributes`
- MFA challenge bypass — try `USER_PASSWORD_AUTH` instead of `USER_SRP_AUTH`
- Hosted UI custom domain takeover (CNAME to Cognito domain)
- Identity pool role assumption with unauthenticated identities

**Auth0**:
- Connection swap in `/authorize` (Google → username-password bypassing MFA)
- `connection_id` parameter manipulation
- Action/rule migration gaps (v1 vs v2)
- `id_token` used where `access_token` expected
- Management API token leak in client-side code
- Cross-tenant authentication if multi-tenant

**Firebase**:
- Firestore rules using `request.auth` but writing `request.resource.data`
  fields with attacker-controlled `uid`
- Leaked admin SDK keys in JS (these have full DB access)
- Firebase Auth custom token generation with weak service account
- Realtime Database `.read`/`.write` rules bypass via path traversal
- Storage bucket rules: `allow read, write: if true;`

**NextAuth**:
- Callback URL trust — redirect to attacker-controlled domain
- `CSRF` token reuse on `/api/auth/csrf`
- JWT decode without verify in `session` callback
- Custom adapter mass-assign — extra fields in user creation
- `secret` rotation without invalidating existing tokens

**OAuth 2.0 / OIDC**:
- `redirect_uri` partial match (subdomain, path traversal)
- `state` parameter un-bound to session (CSRF on authorization)
- PKCE downgrade (remove `code_challenge` from request)
- Scope upgrade via consent replay
- Account-linking takeover: link attacker identity to victim account
- `response_type` confusion (`token` vs `code`)
- `nonce` reuse or absence in implicit flow

**SAML**:
- XML signature wrapping (XSW1 through XSW8)
- Comment injection in NameID
- Signature stripping (remove `<ds:Signature>` entirely)
- XML External Entity (XXE) in SAML assertion parsing
- `AssertionConsumerServiceURL` manipulation
- SAMLResponse replay

**JWT**:
- `alg: "none"` — strip signature entirely
- Algorithm confusion: RS256 pubkey as HMAC secret (HS256)
- `kid` (Key ID) path traversal: `../../../../etc/passwd` or SQLi in kid
- `jku`/`jwks` header injection — point to attacker-controlled JWKS endpoint
- `x5u`/`x5c` header injection
- `aud` (audience) or `iss` (issuer) not validated
- `exp` (expiration) not checked
- `nbf` (not before) bypass
- `sub` (subject) claim injection for IDOR
- Cross-service JWT trust (JWT from service A accepted by service B)
- `typ` (type) confusion

**Stripe**:
- Webhook signature verification disabled on dev/staging path used in prod
- `PaymentIntent.confirm()` on client side without server-side verification
- Customer portal session without proper auth check
- Connect platform: `Stripe-Account` header manipulation for cross-account access

**GraphQL**:
- Introspection enabled → dump entire schema including admin mutations
- Alias-based rate-limit bypass: `{a:field, b:field, c:field...}`
- Batching for brute-force: send 100 login attempts in one request
- Nested resolver auth gaps: resolver checks auth at top level but not
  nested types (e.g., `query { user { orders { otherUsers { email } } } }`)
- Input type mass assignment: add `role`, `isAdmin` to input objects
- Circular fragment DoS
- Array-based query batching: `[{query}, {query}]`
- Field suggestion leaking internal type names when introspection is "disabled"

**Postgres**:
- JSONB operators (`->`, `->>`, `@>`, `?|`) bypassing parameterization
- `ORDER BY`/`GROUP BY` injection
- `ILIKE` escape mistakes leading to SQLi
- Stacked queries via `;` in multi-statement mode
- `COPY` command for file read/write

**S3 / Cloud Storage**:
- Pre-signed PUT URL with no expiry
- Bucket policy `Principal: "*"` with IP-only condition
- CORS `Access-Control-Allow-Origin: *` with credentials
- `s3:ListBucket` on sensitive buckets
- Versioning-enabled buckets with old versions containing secrets
- Dangling CNAME to deleted S3 bucket

**Next.js**:
- `x-middleware-subrequest` header bypass (CVE-2023-...; <14.2.20)
- Middleware matcher gaps (regex bypass)
- `/api` routes vs App Router auth divergence
- `_next/image` SSRF via `url` parameter
- Server Actions without CSRF protection (pre-14.x)
- ISR (Incremental Static Regeneration) cache poisoning

**Spring Boot**:
- Actuator endpoints: `/actuator/env`, `/actuator/heapdump`,
  `/actuator/mappings`, `/actuator/configprops`, `/actuator/gateway`
- SpEL injection in `@Value`, `@Query`, Thymeleaf expressions
- `RequestMappingHandlerMapping` trailing-slash confusion
- H2 console exposure (`/h2-console`)
- Spring Cloud Gateway Actuator RCE (CVE-2022-22947)
- Spring4Shell (CVE-2022-22965)

**Django**:
- `DEBUG=True` in production → detailed error pages, settings leak
- `/admin/` panel at default path, brute-forceable
- `SECRET_KEY` exposure enabling session forgery
- `Signer`/`TimestampSigner` without `salt` → predictable signatures
- ORM injection via `extra()`, `raw()`, `annotate()` with user input
- File upload via `ImageField` with Pillow issues

**Rails**:
- `secret_key_base` exposure — enables signed cookie forgery → RCE via
  Marshal deserialization
- Mass assignment via `params.permit!` or missing `require`/`permit`
- YAML deserialization in `YAML.load` (not `safe_load`)
- `render inline:` with user input → SSTI
- ActiveRecord order injection

**Laravel**:
- `APP_KEY` exposure → session/cookie forgery
- Debug mode (`APP_DEBUG=true`) → Whoops error pages, env leak
- `.env` file exposure
- Queue worker injection via serialized job payloads
- Mass assignment via `$guarded = []` or missing `$fillable`
- Eloquent query builder injection

**Express.js**:
- Prototype pollution via `express.urlencoded({extended: true})`
  (CVE-2024-51999)
- `helmet()` not applied or bypassed
- Middleware ordering bugs (auth middleware after handler)
- `res.send(obj)` with prototype pollution → status code override
- `eval()` or `Function()` with user input in middleware
- `node-serialize` / `serialize-to-js` RCE

**Redis**:
- Unauthenticated access → RCE via `SLAVEOF`, module load, cron write
- SSRF to Redis: `SLAVEOF`, `CONFIG SET`, `SET` webshell
- Session store poisoning via direct Redis access

**Web Cache (Cloudflare, Fastly, CloudFront, Varnish)**:
- Cache poisoning via unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`,
  `X-Rewrite-URL`)
- Cache deception via path confusion: `/profile.css%2f..%2fadmin`,
  `profile..css`, `profile;.css`
- Fat GET: body in GET request, cache key on path only
- Query string filtering discrepancies (`?`, `;`, `%3f`)
- CDN-specific hop-by-hop headers (`\r\n` injection)

---

### Phase 4 — State Machine & Trust Boundary Analysis

#### Multi-Step Flow Enumeration

Map EVERY multi-step flow completely:
```
1. Registration: email → verify code → set password → create profile → choose plan
2. Login: email+password → 2FA challenge → session creation → redirect
3. Password reset: request → email token → verify → set new password → login
4. Invite: admin sends invite → email received → accept → set password → join org
5. Payment: add card → 3DS challenge → confirm → charge → webhook → provision
6. Subscription: upgrade → proration → confirm → activate features
7. Org management: create org → add member → set role → remove member → transfer ownership
8. OAuth flow: authorize → consent → callback → token exchange → account link
9. API key: create → scope select → generate → reveal once
10. Webhook: register URL → verify challenge → receive events
```

#### For Each Transition, Test:
- **Skip a step**: Go directly to step 3 — is step 2 enforced server-side?
- **Out-of-order execution**: Run step 3 before step 1
- **Replay/double-consume**: Use the same token/OTP twice
- **Race the transition**: Send confirm request while still in pending state
  (single-packet attack — Turbo Intruder HTTP/2)
- **Cross-identity state**: Use token from user A in user B's flow
- **State validation**: Is state server-side or client-side (JWT)?
  If JWT, try modifying claims
- **State leakage**: Does the response leak next step's token/identifier?

#### Admin Takeover Flow Analysis (specific checks)

For every admin-related flow discovered:
1. **Admin creation**: How are admin accounts created? Is there an API?
   Can a user set themselves as admin during registration?
2. **Role assignment**: Who can assign roles? Is the role field in the
   request body? Try adding `"role": "admin"` to profile update.
3. **Invite system**: Admin invites user → user becomes member. Can user
   modify the invite to set themselves as admin? Accept invite after being
   removed? Reuse invite code?
4. **Permission inheritance**: When added to an org, do you inherit
   the inviter's permissions?
5. **Impersonation**: Does support/super-admin have impersonation endpoint?
   Is it accessible to lower roles?
6. **Internal admin endpoints**: From JS analysis, are there `/admin`,
   `/internal`, `/manage` endpoints? Are they properly auth-gated?
7. **API key scope escalation**: Can a user-scoped API key be used on
   admin endpoints? (Many APIs don't re-check auth if key is valid)
8. **GraphQL admin queries**: Do admin-only queries/mutations exist in
   the schema? Are they resolver-gated or just hidden from UI?

#### Trust Boundary Mapping

Identify EXACTLY:
- **Frontend ↔ Backend**: What does the frontend trust from the backend?
  Does it trust `role` field in response to enable/hide admin UI?
- **Tenant A ↔ Tenant B**: Can data cross tenant boundaries?
  Feed tenant A's ID into tenant B's API endpoints.

> Page cut at 24000 characters. The full text is in the sandbox at `/workspace/eva-skills/apex_hunter.md` (53320 characters).
