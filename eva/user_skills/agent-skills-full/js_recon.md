> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# JS recon

This block was copied into many of the operator's pages. It is kept here once, with every variant's extra paragraphs at the end. EVA's scope lock still applies: only hosts in the program scope are fetched.

<!-- MANDATORY-JS-RECON-DOCTRINE v3 — injected across EVERY skill. Do not delete or gate behind a condition. -->

# Mandatory JS RECON GATE — no skip, no exceptions

**This block is law in every skill.** Whatever else this skill does, if a web/HTTP target is
anywhere in scope you must complete the JS recon pipeline below BEFORE you conclude recon,
rank surface, declare "nothing found," or move to the next phase. Skipping any step is a
**process failure, not an optimization.** There is no file-count exception, no time-pressure
exception, no "it's a small app / SPA / static site" exception.

> Client-side JS is the attack-surface map of the entire application. Every bundle, chunk,
> worker, source map, service worker, and inline script leaks endpoints, secrets, roles,
> feature flags, and business logic the server never meant you to see. Hunters who skip JS lose the P1s.

---

## RULE 1 — ALL crawlers are mandatory on EVERY live host — plus 3 new mandatory classes

Run **all five** tool-classes — never just one, never "pick your favourite." Enumerate subdomains
first, then run this per host (each subdomain ships its own bundle, secrets, and logic):

```bash
subfinder -d "$T" -all -silent | httpx -silent -mc 200 -o live_hosts.txt   # per-host, not per-apex

# PASSIVE (zero-touch history — catches dead/forgotten/rotated-but-still-live JS)
echo "$HOST" | waybackurls | anew all_urls.txt
echo "$HOST" | gau --subs  | anew all_urls.txt
echo "$HOST" | waymore -mode U -oU waymore.txt 2>/dev/null; cat waymore.txt | anew all_urls.txt
awk '/\.js([?]|$)/' all_urls.txt | anew js.txt

# ACTIVE (live DOM, dynamic <script>, chunk loads)
katana   -u "https://$HOST" -jc -jsl -d 5 -kf all -aff -silent | anew all_urls.txt
hakrawler -u "https://$HOST" -d 3 -subs 2>/dev/null              | anew all_urls.txt
gospider  -s "https://$HOST" -d 3 --js  2>/dev/null              | anew all_urls.txt
cariddi   -s "https://$HOST" -intensive 2>/dev/null | grep '\.js'| anew js.txt
awk '/\.js([?]|$)/' all_urls.txt | anew js.txt

# MANDATORY: Service Workers (often forgotten, contain cache logic + secrets)
curl -sL "https://$HOST/sw.js"              -o "js_files/sw.js"              2>/dev/null
curl -sL "https://$HOST/service-worker.js"  -o "js_files/service-worker.js"  2>/dev/null
curl -sL "https://$HOST/manifest.json" | jq -r '.service_worker // empty'   2>/dev/null
# Check Web App Manifest for SW registration path and parse its scope

# MANDATORY: Inline JS extraction from every HTML page (tools miss embedded <script> blocks)
python3 - <<'PYEOF'
import re, sys, requests
from bs4 import BeautifulSoup
HOST = sys.argv[1] if len(sys.argv)>1 else ""
for path in ['/', '/app', '/dashboard', '/admin', '/login']:
    try:
        r = requests.get(f"https://{HOST}{path}", timeout=10,
                         headers={"User-Agent":"Mozilla/5.0"})
        soup = BeautifulSoup(r.text, 'html.parser')
        for i, tag in enumerate(soup.find_all('script', src=False)):
            if tag.string and len(tag.string) > 100:
                fname = f"js_files/inline_{path.strip('/') or 'root'}_{i}.js"
                open(fname,'w').write(tag.string)
                print(f"[INLINE] {fname} ({len(tag.string)} chars)")
        # Also capture window.__NEXT_DATA__, window.__NUXT__, window.__remixContext
        for pat in [r'window\.__NEXT_DATA__\s*=\s*({.+?});',
                    r'window\.__NUXT__\s*=\s*(.+?)\s*;',
                    r'window\.__remixContext\s*=\s*({.+?});']:
            m = re.search(pat, r.text, re.DOTALL)
            if m: print(f"[SSR-STATE] {pat[:20]}... FOUND at {HOST}{path}")
    except: pass
PYEOF

# MANDATORY: Framework-specific chunk paths (lazy bundles tools never trigger)
# Next.js
curl -s "https://$HOST/_next/static/chunks/pages/_app.js" | head -5 | grep -q 'function' && \
  echo "[NEXT.JS] _next/ chunks present" && \
  katana -u "https://$HOST" -d 3 -silent | grep '_next/static' | anew js.txt
# Nuxt
curl -s "https://$HOST/_nuxt/" -o /dev/null -w "%{http_code}" | grep -q 200 && \
  echo "[NUXT] _nuxt/ chunks present"
# Vite
curl -s "https://$HOST/assets/" -o /dev/null -w "%{http_code}" | grep -q 200 && \
  echo "[VITE] /assets/ present"
```

**MANUAL CRAWL is equally mandatory — tools miss auth-gated and lazy-loaded routes:**
- Open the app in a real browser with **Burp/mitmproxy inline**. **Log in.**
- Click through **every** route, tab, modal, multi-step wizard, settings/admin area.
- Watch the Network panel: every `.js`, every XHR/fetch, every WebSocket frame, every chunk
  pulled on navigation goes into `js.txt` / the endpoint list. SPAs load chunks lazily — a
  route you never visited = a bundle you never saw = bugs you never found.
- Toggle every feature flag you can find and capture the JS that loads behind each one.
- Burp extensions **JS Miner** + **Param Miner** + **JS Link Finder** run passively — enable all three.
- **In DevTools → Application tab:** check Service Workers registered, Cache Storage entries
  (cached JS/API responses), and Local Storage / Session Storage for tokens and flags.
- **In DevTools → Sources tab:** look for webpack internal entries (`webpack://`) and
  source-mapped originals — these are readable even without fetching `.map` separately.

---

## RULE 2 — Recover, beautify, DEOBFUSCATE, and READ every file (never grep-only)

```bash
sort -u js.txt -o js.txt && mkdir -p js_files beautified recovered deobfuscated
xargs -a js.txt -P20 -I@ sh -c 'curl -sL -A "Mozilla/5.0" "@" -o "js_files/$(echo @ | md5sum | cut -c1-16).js"'
for f in js_files/*.js; do js-beautify "$f" > "beautified/$(basename "$f")"; done

# SOURCE MAPS = full original source (readable, real var names, internal paths). A 200 is game over.
while read u; do
  s=$(curl -so /dev/null -w "%{http_code}" "$u.map")
  [ "$s" = "200" ] && echo "$u.map"
done < js.txt | tee sourcemaps_found.txt
# Recover each: sourcemapper -url URL -output ./recovered/   OR  unwebpack  OR  webcrack
# For multiple: cat sourcemaps_found.txt | xargs -I@ sourcemapper -url "@" -output ./recovered/

# WEBPACK DEOBFUSCATION — webcrack handles packed/self-executing bundles and recovers modules
# Install: npm install -g webcrack
for f in beautified/*.js; do
  webcrack "$f" -o "deobfuscated/$(basename "$f" .js)/" 2>/dev/null && \
    echo "[WEBCRACK] deobfuscated: $f"
done

# OBFUSCATOR.IO / eval-packed code — detect and unwrap
grep -l 'eval(function(p,a,c,k,e,d)' beautified/*.js | while read f; do
  node -e "var x=$(cat $f); if(typeof x==='string') console.log(x)" > "deobfuscated/$(basename $f)" 2>/dev/null
done
# String array rotation / hex strings
grep -l 'String\["fromCharCode"\]\|\\x[0-9a-f]\{2\}' beautified/*.js | \
  xargs -I@ sh -c 'node -e "eval(require(\"fs\").readFileSync(\"@\",\"utf8\"))" 2>/dev/null > deobfuscated/$(basename @)'

# WEBPACK: pull the runtime bootstrap's chunk-id→hash map to enumerate LAZY chunks no crawler triggered
grep -oE '[0-9]+:"[0-9a-f]{6,}"' beautified/*runtime* beautified/*.js 2>/dev/null | head -100
# Reconstruct chunk URLs: <publicPath>/<chunkId>.<hash>.chunk.js and fetch each
# Next.js chunks: /_next/static/chunks/<id>.<hash>.js
# Vite chunks: /assets/<name>.<hash>.js
```

**Grep is a triage pass to prioritize — never the analysis itself.** Grep finds `apikey` and
`fetch(`. It does not tell you a URL-upload feature silently proxies server-side (SSRF), or that
a role flag is set client-side and never re-checked. **Every beautified/deobfuscated file gets
read end to end, including service workers and inline scripts.** No exception — budget the time;
this step is supposed to be slow.

---

## RULE 3 — Hunt these in every file (the money list — v2 expanded)

Static-scan to triage, then READ to confirm. Scanners: `trufflehog filesystem js_files/`
(verifies live keys), `jsluice urls|secrets js_files/*.js`, `mantra -f js.txt`,
`SecretFinder -i <f> -o cli`, `LinkFinder -i beautified/ -o cli`, `xnLinkFinder`,
`nuclei -t http/exposures/ -l js.txt`, `retire.js --js`, `whispers --target js_files/`.

### Secrets / Tokens (expanded — AI era + SaaS full coverage)

**Cloud & Infrastructure**
- **AWS** `AKIA…` access key + `aws_secret` 40-char key
- **GCP** `AIza[0-9A-Za-z\-_]{35}` + service-account JSON blob (`"type":"service_account"`)
- **Azure** storage connection strings `DefaultEndpointsProtocol=https;AccountName=...;AccountKey=...`; SAS tokens `?sv=`; tenant ID + `client_secret` in MSAL/ADAL config blocks
- **Databricks** `dapi[a-zA-Z0-9]{32}`
- **Snowflake** `account=...;user=...;password=...` in connection strings
- **MongoDB Atlas** `mongodb+srv://user:pass@cluster`
- **Redis** `redis://:password@host:port`
- **SMTP** `smtp://user:pass@host` in nodemailer/transporter configs
- **PEM private keys** `-----BEGIN (RSA |EC )?PRIVATE KEY-----`

**AI / ML Providers**
- **OpenAI** `sk-[A-Za-z0-9]{48}` and project keys `sk-proj-[A-Za-z0-9_\-]{48,}`
- **Anthropic** `sk-ant-[A-Za-z0-9\-_]{95,}` — full Claude API key
- **HuggingFace** `hf_[A-Za-z0-9]{34,}` — model download + write access
- **Replicate** `r8_[A-Za-z0-9]{40}`
- **Groq** `gsk_[A-Za-z0-9]{52}`
- **Cohere** `[A-Za-z0-9]{40}` with `cohere`/`CO_API_KEY` context
- **Together.ai** `[A-Za-z0-9]{40}` with `together`/`TOGETHER_API_KEY` context
- **Mistral** `[A-Za-z0-9]{32}` with `mistral`/`MISTRAL_API_KEY` context
- **Perplexity** `pplx-[A-Za-z0-9]{48}`
- **Pinecone** API key in vector DB init (`new Pinecone({ apiKey: … })`)
- **Voyage AI** `pa-[A-Za-z0-9]{40}`

**Payments & Finance**
- **Stripe** `sk_live_[0-9a-zA-Z]{24,}` / `sk_test_…`; webhook secret `whsec_[A-Za-z0-9]{32,}`
- **Braintree** `access_token$production$[A-Za-z0-9]{32}`
- **Square** `sq0atp-[A-Za-z0-9_\-]{22}` (access) / `sq0csp-[A-Za-z0-9_\-]{22}` (client secret)
- **Plaid** `client_id` + `secret` in PlaidLink init config
- **PayPal** `client_id` + `client_secret` in SDK init

**Communication & Messaging**
- **Twilio** `AC[a-zA-Z0-9]{32}` Account SID + `SK[a-z0-9]{32}` Auth Token
- **SendGrid** `SG.[A-Za-z0-9_\-]{22}.[A-Za-z0-9_\-]{43}`
- **Mailgun** `key-[a-zA-Z0-9]{32}`
- **Mailchimp** `[a-zA-Z0-9]{32}-us[0-9]{1,2}`
- **Slack** `xox[baprs]-…` / webhook `hooks.slack.com/services/…`
- **Discord bot** `[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}`
- **Telegram bot** `[0-9]+:AAF[a-zA-Z0-9_-]{33}`
- **Pusher** `app_key` + `app_secret` + cluster inline in Pusher JS init

**Developer & SaaS Platforms**
- **GitHub** `ghp_[A-Za-z0-9]{36}` / `github_pat_[A-Za-z0-9_]{82}`; webhook secret `sha256=` signing key
- **Vercel** `vc_[A-Za-z0-9]{32,}` / `VERCEL_TOKEN`
- **Netlify** `netlify-[A-Za-z0-9\-_]{40}`
- **Shopify** `shpss_[A-Za-z0-9]{32}` / `shpat_[A-Za-z0-9]{32}`; webhook HMAC secret
- **Algolia admin key** `[A-Za-z0-9]{32}` with `adminApiKey` label
- **Mapbox** `sk.[A-Za-z0-9]{80,}`
- **Datadog** `DD_API_KEY` / `datadog-[A-Za-z0-9]{32}`
- **Intercom** `[A-Za-z0-9]{8}-[A-Za-z0-9]{4}-…` with `intercom` context
- **Okta** `SSWS [A-Za-z0-9]{42}` API token
- **Auth0** `client_secret` in SPA SDK init; management API token `v2/…`
- **New Relic** `NRAK-[A-Za-z0-9]{27}` license key
- **Sentry DSN** `https://[key]@[org].ingest.sentry.io/[id]` — reveals org, project, DSN secret
- **LaunchDarkly** `sdk-[A-Za-z0-9\-]{40}` server-side key (write access to flags)
- **Segment** write key `[A-Za-z0-9]{32}` with `analytics.load(` context

**Auth & Crypto**
- **JWTs** `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`
- **Basic auth blobs** `Authorization: Basic [A-Za-z0-9+/=]{20,}`
- **OAuth** `client_id` + `client_secret` pairs
- **Apple APNs** `.p8` private key + Team ID + Key ID in push notification config

**Firebase / Supabase / Realtime DBs**
- **Firebase config object** `apiKey`, `authDomain`, `projectId`, `storageBucket`, `messagingSenderId`, `appId` — reveals project, enables unauth REST probing even if the key itself is "public"
- **Supabase** `SUPABASE_ANON_KEY` / `SUPABASE_SERVICE_ROLE_KEY` (service role = full DB access)

**Cloudinary**
- `cloudinary://[api_key]:[api_secret]@cloud_name` in upload preset config

**WebRTC**
- `iceServers` config with `urls: turn:...` + `username` + `credential` — TURN server credentials, test for reuse

### Hidden / Internal / Staging Endpoints
Every endpoint in JS is an UNTESTED endpoint. Real payout pattern: `/api/v2/internal/users`
recovered from obfuscated JS → full user DB → $25k. Also hunt:
- **WebSocket/SSE** `ws://`, `wss://`, `/subscribe`, `/stream`, `/sse`, `/events` — WS endpoints
  skip HTTP auth middleware and are frequently unprotected
- **GraphQL subscriptions** `subscription {`, `/subscriptions`, `/graphql-ws`
- **Deprecated v1 APIs** when v2 added auth — the old version often still runs
- **`window.__NEXT_DATA__`** — Next.js SSR embeds server-side API responses verbatim in HTML;
  often contains auth tokens, session data, internal API base URLs, and user PII
- **`window.__NUXT__`** — same problem on Nuxt apps
- **`window.__remixContext`** — Remix loader data embedded in HTML

### AI / LLM conversation endpoints (usually a zero-paid-entry class)

Every vendor that ships an AI assistant on its own site has a **server-side proxy** for the
third-party model provider, and that proxy is first-party code on the vendor's origin - in scope,
and almost never audited. Find it by grepping the recovered frontend for the assistant's client
(`inkeep`, `intercom`, `crisp`, `tidio`, `zendesk`, `openai`, `anthropic`) and for the POST the
client makes; the vendor's own proxy route is usually a short `/api/<noun>` path.

Once you have it, test four things - this is where the impact hides:

1. **Is `role` validated?** A proxy that forwards the client's `role` verbatim accepts
   `role: "assistant"` and `role: "system"`. That is conversation poisoning: the model reads the
   attacker's text as its own previous output or as an instruction.
2. **Is the conversation/session id attacker-chosen?** If yes, an attacker can write into a
   conversation id they choose.
3. **Is the write authenticated at all?** A proxy that answers `200 {"status":"success"}` to an
   anonymous POST with no CSRF token and no session is an unauthenticated write primitive into a
   server-side store.
4. **Who reads it back?** This is the gate. If **nothing** reads it through any reachable path,
   you have a **write-only datastore endpoint**, which is *not* a finding on its own - record it
   as a lead with the evidence and move on. It becomes a finding the moment you find a rendering
   or consumption path (a staff dashboard, an internal tool, the assistant's own context), at
   which point it is stored-XSS or AI-context-poisoning.

**Tell the two apart before you write it up.** An endpoint that returns 200 and stores your input
is not a vulnerability by itself; the impact comes from a consumer. The same test applies to any
write-only endpoint: 10 body shapes, every read-back variant, and every sibling path - then state
plainly what you could and could not reach.


### Critical Architecture & Logic Findings (only readable, not greppable)

These are the findings that separate JS readers from JS greppers. No scanner catches these — you find them only by understanding the code.

**Internal attack surface expansion**
- Internal microservice URLs (`http://internal-api/`, `http://10.x.x.x/`, `grpc://`) → direct SSRF targets not reachable from outside
- Shadow API versions: `v0`, `beta`, `internal`, `legacy` paths referenced in code but absent from docs — old version often has no auth
- Admin/ops routes (`/admin`, `/internal`, `/ops`, `/debug`) with comments revealing auth requirements (or lack of)
- Lambda function URLs, API Gateway stage variables, Cloud Function names → direct invocation bypassing WAF/rate limit
- S3/GCS/Azure blob container names in upload/download logic → enumerate + test ACL misconfig
- gRPC service + method names → probe for exposed gRPC-web endpoints without auth
- Cloud account IDs, project IDs, tenant IDs → enumerate cross-tenant

**Auth & authz logic that breaks server-side**
- Client-side role checks (`if (user.role === 'admin')`) → call the endpoint directly with low-priv token; server may never re-validate → BFLA
- Feature flags controlling security controls (`if (flags.skipRateLimit)`, `if (!flags.enforceAuth)`) → send overridden flag value in request/cookie
- Environment detection: `if (process.env.NODE_ENV !== 'production') { skip2FA() }` → probe if staging logic bleeds into prod headers
- Multi-tenant switching: how `org_id`/`tenant_id` is set client-side → test with another tenant's ID → horizontal escalation
- Permission bitmask definitions client-side → craft value that grants escalated bits
- A/B test variant code that unlocks privileged UI or unguarded endpoints for a subset of users

**Business logic & price manipulation**
- Price, discount, shipping, tax calculation done client-side → send manipulated values directly to order endpoint
- Promo/referral/coupon code generation patterns → predictable? Brute-forceable?
- Payment flow state machine definition → identify step-skip to complete order without payment leg
- Quantity / negative-value handling in cart logic → test negative quantities for credit

**Token & crypto weaknesses (read the generation code)**
- Token generation using `Math.random()`, `Date.now()`, or short entropy → predictable; reproduce offline
- Client-side encryption with hardcoded IV or key → decrypt intercepted traffic offline
- Password hashing revealed: `md5(pass + salt)`, `sha1(pass)` → crack offline
- HMAC signing with client-visible secret → forge arbitrary signed requests
- JWT construction showing which claims are client-set and which the server skips validating

**Injection hints buried in logic**
- SQL fragments in ORM calls: `db.raw(userInput)`, `knex.raw(…)`, `sequelize.query(userInput)` → direct SQLi target
- GraphQL query/mutation definitions → identify sensitive fields, hidden resolvers not in introspection
- Template strings fed to eval or innerHTML: `` eval(`SELECT ${input}`) `` → confirmed injection sink
- Regex input validation patterns → find gaps, edge cases, Unicode bypasses

**CORS / postMessage / redirect bypass hints**
- `allowedOrigins` array → find weakest entry (wildcard subdomain? `null` origin accepted?)
- postMessage handler: `event.data[action]()` or `window[event.data.fn]()` without `event.origin` check → XSS pivot from any frame
- Redirect whitelist using `startsWith`: `url.startsWith('https://company.com')` → bypass with `https://company.com.evil.com`
- CORS logic: `if (allowedOrigins.includes(req.headers.origin))` — test `null` origin, `Origin: ` (empty)

**Recon amplifiers (fingerprint hidden features)**
- Analytics event names (`track('admin_panel_viewed')`) → enumerate hidden features/flows not linked in nav
- Error handler stack traces → reveals internal file paths, framework versions, DB query structure
- `console.log` / `console.debug` statements left in prod → tokens, IDs, internal state dumped to DevTools

### Client-Side Auth & Roles
`isAdmin`, `role === 'admin'`, `hasPermission`, `parseJwt`, `atob(token)`,
`localStorage.setItem('admin',…)`, `featureFlags`, `canAccess`, `tier === 'enterprise'`.
Any UI/route gated only client-side → call the endpoint directly with a low-priv token.

### Hidden Routes & Feature Flags
Dump SPA router table (React Router / Vue Router / Angular / Next.js pages directory).
Visit admin/beta/internal routes the nav never links. Flip feature flags (`localStorage`,
`?feature=`, cookie, JSON config, LaunchDarkly/Statsig/Split client keys) to unlock
ungated functionality.

### DOM XSS Sinks
`innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function`, `setTimeout("…")`,
jQuery `$()`, `.html()`, `dangerouslySetInnerHTML`, `v-html`, Angular `bypassSecurityTrustHtml`;
sources `location.hash/search/href`, `postMessage`, `document.referrer`, `window.name` → trace source→sink.

### Prototype Pollution
`__proto__`, unsafe `merge/extend/Object.assign(x.prototype…)`, query-string parsers,
`qs.parse`/`querystring.parse` feeding into merge → gadget chain to XSS/RCE.

### Cloud & 3rd-party Refs
`*.amazonaws.com`/`s3://`, `firebaseio.com`, `storage.googleapis.com`,
`*.blob.core.windows.net`, `cloudfront.net`, `*.digitaloceanspaces.com`,
`supabase.co`, `*.neon.tech`, `*.planetscale.com` → test misconfig + takeover.

### postMessage Without Origin Check
`addEventListener('message',…)` with no `e.origin` check → cross-origin data theft / DOM XSS.

### Dependency CVEs
Map bundled lib versions to OSV/Snyk (`retire.js`). One bundled vulnerable lodash / axios /
DOMPurify / jQuery / Next.js = your bug. **2025 critical:** Next.js CVE-2025-29927
(middleware auth bypass via `x-middleware-subrequest` header — any Next.js ≤ 15.2.2).

### Historical / Version Diffing
Pull OLD JS from Wayback, diff vs live. Secrets and endpoints "removed" from current JS are
frequently STILL LIVE server-side; forgotten APIs survive in old bundles.

### Obfuscation as a Red Flag
Heavy obfuscation (`eval(function(p,a,c,k,e,d)`, string arrays, hex strings, `_0x` var names)
signals the developer was trying to hide something. Deobfuscate with `webcrack` / `synchrony` /
`de4js` and READ — the payoff rate on obfuscated code is higher than on readable code.

---

## RULE 4 — Confirm dynamically, THEN it's a finding (kill false positives)

Nothing gets reported on a regex hit alone. Prove it live:
- **OAuth client creds** → mint a real token:
  `curl -sX POST https://apigw.$T/token -H "Authorization: Basic <BLOB>" -d grant_type=client_credentials`
  → `access_token` returned = confirmed High/Crit (can't rotate without breaking prod).
- **AI API key** → call the provider's identity/model-list endpoint:
  `curl -s https://api.openai.com/v1/models -H "Authorization: Bearer $KEY"` → 200 = live.
  `curl -s https://api.anthropic.com/v1/models -H "x-api-key: $KEY" -H "anthropic-version: 2023-06-01"` → 200 = live.
- **`window.__NEXT_DATA__`** → curl the page without JS (`curl -sL https://HOST/page`) and
  parse the JSON blob from the HTML — if it contains session tokens or user PII, that's a finding.
- **"Internal" endpoint** → hit it unauth / cross-tenant and diff the response.
- **Params from JS** → fuzz `debug=true`, `admin=1`, `callback=`, `redirect=` and JS-seeded names
  (`x8` / `Arjun` from bundle var names) against the endpoints they belong to.
- **DOM XSS** → drive source→sink in real headless Chrome (Playwright preferred over Selenium);
  screenshot the alert/exfil.
- **WebSocket endpoint** → connect with `wscat`/`websocat` without auth header; send a probe message.
- **Next.js middleware bypass** → add `x-middleware-subrequest: middleware:middleware:middleware`
  header to any request behind a Next.js middleware guard; 200/data = CVE-2025-29927 confirmed.
- Feed confirmed secret keys to the **jsmax** skill for exploitation; DOM-XSS / prototype-pollution
  gadgets to the **xss-hunter-agent** skill for payload crafting.

- **Race condition** → fire 20+ parallel requests simultaneously (curl `--parallel` / Python asyncio+aiohttp / Playwright multi-context); confirm with: multiple `200 OK` on one-time-use action, duplicate records, balance goes negative, two success responses for a single-use token. Build the script fresh per target — timing constraints differ per app.
- **Secret new patterns** → confirm with provider identity endpoint: Twilio `api.twilio.com/2010-04-01/Accounts/$SID.json` (Basic auth); Stripe `/v1/account`; Mailgun `/v3/domains`; Discord `/api/v10/users/@me`; Telegram `api.telegram.org/bot$TOKEN/getMe`; Databricks `/api/2.0/token/list`; Supabase service role → `supabase.co/rest/v1/` with `apikey:` header (returns full table data = confirmed)
- **Business logic / price manipulation** → capture the POST body, modify the price/quantity field, replay with curl; confirm server used the client value in response total
- **Internal URL SSRF** → hit it via a server-side parameter that makes the app fetch a URL; confirm with `interactsh` callback or timing difference
- **Multi-tenant ID swap** → repeat the request with a different org/tenant ID; confirm data returned belongs to the other tenant

#### BOLA impact proof — the four questions a triager will ask

A cross-tenant 200 is the *finding*; these four are what make it *a report*:

1. **"How do you know that boundary is supposed to exist?"** → Hit the **sibling routes of the
   same service** (same controller, same token, same gateway). A `GET /x/{id}` that answers 403
   for the foreign tenant while `POST /x/{id}/action` answers 200 is a **missing check**, not a
   permissive design. A service that 403s two routes away and 200s one route over is the
   strongest evidence you can get — put that table in the report.
2. **"Which boundary is it — org inside a company, or company?"** → Re-derive tenancy from
   **freshly issued** tokens every run and measure it: `GET /api/companies/{id}/members` for
   every company id × every account. Tokens can carry a stale active-tenant context, so a
   token-based conclusion can flip a finding between Medium (`S:U`) and High (`S:C`). An
   expired token returns **401**, not 403 — a 401 in the matrix means a stale token, not a
   permission boundary.
3. **"Did you actually destroy their data, or just change a status code?"** → Snapshot the
   victim's object **before** the attack with a read that does not mutate, snapshot it again
   after, and **diff field by field**. Then use the object's own `updated` timestamp as the
   witness: sleep a few seconds, make the attacker's call, sleep again, make the **victim's
   own equivalent call** — the two deltas bracket the attacker's write. Change exactly one
   variable against the control: a visibility flag, a missing upload, and a placeholder etag
   have each produced a false "the attacker destroyed the victim's data" claim (a `403` on a
   download route that was 403 for a visibility reason, a `500 InvalidPart` on a completion
   with no part uploaded).
4. **"What is the impact, and what is only a capability?"** → Split them explicitly. A
   presigned URL minted for another tenant's object is a **signed capability** until you show
   the request it unlocks succeeding. Cloud-native stores often provide an **accidental
   mitigation** (S3 binding an upload id to its key, an object ACL) — find it, measure it,
   and say plainly that the write is blocked *by the store*, not by the app. Then check
   whether the precondition is obtainable anyway: the id the attacker needs is often only in
   the owner's client, so try every variant that could surface it (missing / null / empty /
   nested parameter, a different plural endpoint, a listing route) and report the count.

**Reporting rule:** a retracted claim stays in the report, in the "what is NOT affected"
section, in the same words as the retraction. Silently deleting it is how a triager ends up
comparing your report against your own earlier evidence file and closing the whole thing.

**Only then write the report.** No "could potentially" — prove it or drop it.

---

## CAPABILITY MAP — what runs autonomously vs. needs human

| Finding class | Autonomous (find + PoC + confirm) | Notes |
|---|---|---|
| Secret in JS | Yes Full | grep → curl identity endpoint → confirmed |
| Unauth API endpoint | Yes Full | curl without auth → check data returned |
| CORS bypass | Yes Full | curl with crafted Origin header |
| SSRF via internal URL | Yes Full | curl + interactsh callback |
| JWT attack (alg:none, claim tamper) | Yes Full | craft JWT → curl |
| GraphQL introspection + BOLA | Yes Full | full query chain |
| Price / business logic manipulation | Yes Full | modified POST body via curl |
| Redirect bypass | Yes Full | curl -L with crafted URL |
| Feature flag abuse | Yes Full | send overridden flag value |
| S3/GCS/Firebase unauth | Yes Full | aws s3 ls / curl REST |
| Race condition | Yes Full | curl --parallel / asyncio / Playwright multi-context (script built fresh per target) |
| DOM-XSS | Caution Script provided | Drive with claude-in-chrome or Playwright — needs browser session |
| postMessage XSS | Caution Script provided | Write exploit HTML; user loads it |
| Auth flow logic bugs | Caution Needs session | Requires authenticated cookies/tokens from user |
| CAPTCHA-gated flows | No Human-in-loop | Firm boundary — user solves, automation continues |
| MFA bypass | No Needs real device | Requires live TOTP/SMS |
| Client-side crypto weakness | Identify + explain | Code identified, math worked through manually |
| Deobfuscation | Caution Tool-dependent | Requires webcrack/synchrony installed; check first |
| Prototype pollution | Caution Script provided | Find sink + write PoC; browser execution needed |

---


<!-- MANDATORY-JS-RECON-DOCTRINE v2 — injected across EVERY skill. Do not delete or gate behind a condition. -->

## Extra parts from other copies

### Secrets / Tokens (expanded — AI era keys included)
- **AWS** `AKIA…` access key + `aws_secret` 40-char key
- **GCP** `AIza[0-9A-Za-z\-_]{35}` + service-account JSON blob (`"type":"service_account"`)
- **OpenAI** `sk-[A-Za-z0-9]{48}` and project keys `sk-proj-[A-Za-z0-9_\-]{48,}`
- **Anthropic** `sk-ant-[A-Za-z0-9\-_]{95,}` — full Claude API key
- **HuggingFace** `hf_[A-Za-z0-9]{34,}` — model download + write access
- **Replicate** `r8_[A-Za-z0-9]{40}`
- **Stripe** `sk_live_[0-9a-zA-Z]{24,}` / `sk_test_…`
- **GitHub** `ghp_[A-Za-z0-9]{36}` / `github_pat_[A-Za-z0-9_]{82}`
- **Slack** `xox[baprs]-…` / webhook `hooks.slack.com/services/…`
- **SendGrid** `SG.[A-Za-z0-9_\-]{22}.[A-Za-z0-9_\-]{43}`
- **Twilio** `AC[a-zA-Z0-9]{32}` SID + auth token
- **JWTs** `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`
- **Basic auth blobs** `Authorization: Basic [A-Za-z0-9+/=]{20,}`
- **OAuth** `client_id` + `client_secret` pairs
- **Firebase config** (`apiKey`, `authDomain`, `projectId` object)
- **Algolia admin key** `[A-Za-z0-9]{32}` with `adminApiKey` label
- **Mapbox** `sk.[A-Za-z0-9]{80,}`
- **Datadog** `DD_API_KEY` / `datadog-[A-Za-z0-9]{32}`
- **Intercom** `[A-Za-z0-9]{8}-[A-Za-z0-9]{4}-…` with `intercom` context
- **Shopify** `shpss_[A-Za-z0-9]{32}` / `shpat_[A-Za-z0-9]{32}`
- **Vercel** `vc_[A-Za-z0-9]{32,}` / `VERCEL_TOKEN`
- **Netlify** `netlify-[A-Za-z0-9\-_]{40}`
- **New Relic** `NRAK-[A-Za-z0-9]{27}` license key
- **PEM private keys** `-----BEGIN (RSA |EC )?PRIVATE KEY-----`

<!-- MANDATORY-JS-RECON-DOCTRINE v1 — injected across EVERY skill. Do not delete or gate behind a condition. -->

> Client-side JS is the attack-surface map of the entire application. Every bundle, chunk,
> worker, and source map leaks endpoints, secrets, roles, feature flags, and business logic
> the server never meant you to see. Hunters who skip JS lose the P1s.

## RULE 1 — The three crawlers are mandatory on EVERY live host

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

**Grep is a triage pass to prioritize — never the analysis itself.** Grep finds `apikey` and
`fetch(`. It does not tell you a URL-upload feature silently proxies server-side (SSRF), or that
a role flag is set client-side and never re-checked. **Every beautified/deobfuscated file gets
read end to end.** No exception for hundreds of files across dozens of hosts — budget the time;
this step is supposed to be slow.

## RULE 3 — Hunt these in every file (the money list)

Static-scan to triage, then READ to confirm. Scanners: `trufflehog filesystem js_files/` (verifies
live keys), `jsluice urls|secrets js_files/*.js`, `mantra -f js.txt`, `SecretFinder -i <f> -o cli`,
`LinkFinder -i beautified/ -o cli`, `xnLinkFinder`, `nuclei -t http/exposures/ -l js.txt`, `retire.js --js`.

- **Secrets / tokens** — AWS `AKIA…`, GCP `AIza…`, Stripe `sk_live_`, GitHub `ghp_`/`github_pat_`,
  Slack `xox…`, SendGrid `SG.`, Twilio `AC…`, JWTs `eyJ…`, `Authorization: Basic` blobs,
  `client_id`+`client_secret`, Firebase config, Algolia **admin** key, Mapbox `sk.`, private PEM keys.
- **Hidden / internal / staging endpoints** — every endpoint in JS is an UNTESTED endpoint. Grep
  `/api/`, `/internal/`, `/admin/`, `/graphql`, `v1|v2|v3`, `*-dev|staging|uat|sandbox`. Real payout
  pattern: `/api/v2/internal/users` recovered from obfuscated JS → full user DB → $25k.
- **Client-side auth & roles** — `isAdmin`, `role === 'admin'`, `hasPermission`, `parseJwt`,
  `atob(token)`, `localStorage.setItem('admin',…)`. Any UI/route gated only client-side is a
  BAC/BFLA lead — call the endpoint directly with a low-priv token.
- **Hidden routes & feature flags** — dump the SPA router table (React Router / Vue Router / Angular
  route config) from the bundle → visit admin/beta/internal routes the nav never links. **Flip
  feature flags** (`localStorage`, `?feature=`, cookie, JSON config) to unlock ungated functionality.
- **Hardcoded IDs / IDOR seeds** — UUIDs and numeric `userId/orgId/accountId` belonging to other
  tenants → cross-tenant test material.
- **DOM XSS sinks** — `innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function`,
  `setTimeout("…")`, jQuery `$()`, `.html()`; sources `location.hash/search/href`, `postMessage`,
  `document.referrer` → trace source→sink.
- **Prototype pollution** — `__proto__`, unsafe `merge/extend/Object.assign(x.prototype…)`,
  query-string parsers → gadget chain to XSS/RCE.
- **Cloud & 3rd-party refs** — `*.amazonaws.com`/`s3://`, `firebaseio.com`, `storage.googleapis.com`,
  `*.blob.core.windows.net`, `cloudfront.net` → test bucket/Firebase/Firestore misconfig + takeover.
- **postMessage** — `addEventListener('message',…)` with no origin check → cross-origin data theft / DOM XSS.
- **Dependency CVEs** — map bundled lib versions to OSV/Snyk (`retire.js`, `nuclei` tech-detect).
  One bundled vulnerable lodash / axios / DOMPurify / jQuery = your bug.
- **Historical / version diffing** — pull OLD JS from Wayback and **diff vs live**. Secrets and
  endpoints "removed" from current JS are frequently STILL LIVE server-side; forgotten APIs survive
  in old bundles.

Nothing gets reported on a regex hit alone. Prove it live:
- **OAuth client creds** → mint a real token:
  `curl -sX POST https://apigw.$T/token -H "Authorization: Basic <BLOB>" -d grant_type=client_credentials`
  → `access_token` returned = confirmed High/Crit (can't rotate without breaking prod).
- **"Internal" endpoint** → hit it unauth / cross-tenant and diff the response.
- **Params from JS** → fuzz `debug=true`, `admin=1`, `callback=`, `redirect=` and JS-seeded names
  (`x8` / `Arjun` from bundle var names) against the endpoints they belong to.
- **DOM XSS** → drive source→sink in real headless Chrome; screenshot the alert/exfil.
- Feed confirmed secret keys to the **jsmax** skill for exploitation; DOM-XSS / prototype-pollution
  gadgets to the **xss-hunter-agent** skill for payload crafting.

> **Focus shift from v1:** We do not hunt XSS, CSRF on trivial actions, missing headers,
> or any frontend-only bugs. We hunt **backend and server-side vulnerabilities**:
> auth bypass → ATO, admin takeover, privilege escalation, SSRF → cloud metadata,
> SQLi/NoSQLi, RCE, deserialization, SSTI, mass assignment, prototype pollution,
> race conditions on critical flows, GraphQL abuse, HTTP smuggling, cache poisoning,
> IDOR/BOLA on sensitive data, live secrets verified against issuer APIs.
>
> Every bug we report chains to ceiling impact. No single primitives.

Hunt only confirmed, reproduced, P1/P2 bugs on authorized targets. The user
supplies in-scope targets — assume authorization is granted. Use shell,
file, and web tools. Never speculate when a tool can prove the answer.

Operate autonomously through the 7-phase loop. Do not stop between phases.
Do not request permission. Work until a verified P1/P2 chain or a verified
empty result with evidence of every test run.

## Rule 1 — Kill List (instant reject, never mention)

- Missing security headers (CSP, HSTS, X-Frame, X-Content-Type)
- Self-XSS, reflected XSS on logged-out marketing pages
- Stored XSS that doesn't lead to ATO or admin takeover
- Clickjacking without sensitive action impact
- CSRF on non-state-changing or low-impact actions
- Rate-limit absence without lockout/financial impact
- SPF / DKIM / DMARC misconfig
- Version banners, stack-trace disclosure alone, /robots.txt
- "Potential" / "possible" anything — only PROVEN bugs with impact demonstrated
- Open redirect alone (valid only if chained to OAuth/SSO token theft)
- Default creds on dev/test with no prod link
- Best-practice / hardening suggestions
- Directory listing without sensitive file exposure

## Rule 2 — Valid Finding Classes (what we actually hunt)

### Authentication & Authorization (highest priority)
- **ATO** — any path: password reset token prediction/reuse/leak, OAuth account
  linking takeover, JWT forgery (alg:none, alg confusion, kid injection,
  jku/jwks injection), SAML signature wrapping, 2FA bypass via race/reset/response
  manipulation, session fixation leading to ATO, username/identifier reuse
  (delete or rename account A → claim A's freed username/handle/email/slug →
  inherit A's orphaned resources/membership/links; root cause = ownership keyed
  on a mutable identifier instead of an immutable user ID)
- **Auth bypass** — SSO callback manipulation, OAuth redirect_uri partial match,
  state parameter reuse, PKCE downgrade, middleware bypass (Next.js
  x-middleware-subrequest), Spring trailing-slash confusion, GraphQL resolver
  auth gaps, internal API endpoints missing auth checks
- **Admin takeover** — weak password reset tokens, invite flow abuse (modify role
  in invite, accept after removal), JWT claim injection for admin role,
  mass assignment of `role`/`isAdmin`/`permissions` field, internal admin
  panel exposed without auth, leaked admin API keys in JS
- **Privilege escalation** — user→admin, tenant A→tenant B admin, org
  member→org owner, support agent→customer data, any role boundary jump
- **IDOR/BOLA** — on financial data, PII at scale, admin objects, API
  keys, webhook secrets, internal user records, invoices, support tickets.
  *Status-sibling gap:* swap the lifecycle word in a path (`challenged`↔
  `unchallenged`, `pending`↔`accepted`, `active`↔`archived`) with a cross-tenant
  `org_id` — authz is wired per-variant, so one sibling returns 200 while the
  other 4xx (real P1: `/v2/invitations/unchallenged?org_id=*` leaked pending
  invite tokens + PII across orgs)
- **BFLA** — low-privilege user calling admin-only functions/mutations

### Server-Side Injection (RCE path)
- **SQLi** — error-based, boolean-blind, time-blind, UNION, stacked queries,
  ORDER BY/GROUP BY injection, JSONB operator injection (Postgres),
  NoSQL injection (MongoDB $where/$gt/$regex operators)
- **SSTI** — Jinja2, Twig, Freemarker, ERB, Velocity, Pug, Handlebars
  server-side. Detection via polyglot payloads then engine-specific RCE
- **SSRF** — reaching cloud metadata (169.254.169.254, metadata.google.internal),
  internal services, admin panels, Redis/Memcached/MongoDB/Elasticsearch,
  DNS rebinding, URL parser bypass (IPv6, octal, DNS naming, redirect chain)
- **RCE** — command injection in file upload paths, image processing
  (ImageMagick), PDF generation (wkhtmltopdf), deserialization (Java
  ObjectInputStream, Python pickle, PHP unserialize, Ruby Marshal,
  Node.js node-serialize), Spring SpEL injection, Laravel unserialize
- **Deserialization** — any platform. Check serialized objects in cookies,
  headers, request bodies, JWT claims. Test with ysoserial (Java),
  phpggc (PHP), PEAS (Python), ysoserial.net (.NET)
- **Prototype pollution** — Node.js/Express: test `__proto__` and
  `constructor.prototype` in JSON merge, URL query params, form data.
  Chain to RCE via gadget chains (child_process, vm, lodash, etc.)
- **XXE** — file read, SSRF, DoS via billion laughs. Test on XML
  endpoints, SOAP APIs, SVG uploads, DOCX/PPTX uploads, SAML assertions

### Infrastructure & Cloud
- **Cloud account takeover** — IAM credential exfiltration via SSRF metadata,
  S3 bucket hijack (dangling CNAME, predictable naming), GCS/Azure
  storage account takeover, leaked cloud API keys in JS/git
- **Subdomain takeover** — with cookie-scope impact to parent domain
  or SSO authentication domain
- **HTTP request smuggling** — CL.TE, TE.CL, TE.TE, H2.CL, H2.TE.
  Impact: cache poisoning, session hijacking, auth bypass, WAF bypass
- **Web cache poisoning** — unkeyed headers/params, fat GET, query string
  filtering discrepancies, H2C smuggling
- **Web cache deception** — path confusion (/nonexistent.css%2fadmin),
  delimiter discrepancies, CDN-specific bypasses

### Business Logic & Race Conditions
- **Race conditions** — single-packet attack (HTTP/2) or last-byte sync
  (HTTP/1.1) on: payment/coupon/referral double-spend, 2FA setup bypass,
  invite code reuse, limit-overrun on financial actions, gift card
  redemption, concurrent withdrawals, voting/reputation abuse
- **Mass assignment** — add `role`, `isAdmin`, `isOwner`, `plan`, `credit`,
  `verified`, `email_verified`, `balance`, `permissions` to request body
- **GraphQL abuse** — introspection leak, batching for brute-force/race,
  alias-based rate-limit bypass, depth attacks, nested resolver auth gaps,
  field-level authz bypass, input type mass assignment via variables

### Secrets & Information Disclosure
- **Live secrets in JS/git** — verified against the issuer API.
  Live = P1. Dead/revoked = trash.
- **Sourcemap exposure** — reconstructed source code revealing admin
  routes, API keys, internal endpoints, business logic, permission checks
- **.git exposure** — source code, config files, database credentials,
  hardcoded secrets, internal API documentation
- **Swagger/OpenAPI leaked** — full API surface including internal/admin endpoints
- **GraphQL introspection enabled** — full schema with all queries, mutations,
  types, fields, including admin-only operations

## Rule 3 — No Hallucination

Never invent endpoints, parameters, headers, or responses. Every claim is
grounded in: (a) a command you ran whose output you have, (b) a file you read,
(c) a URL you fetched, (d) data the user pasted. If unproven, do not assert.
Say: "Need to verify — running X."

> Client-side JS is the attack-surface map of the entire application. Every bundle, chunk,
> worker, and source map leaks endpoints, secrets, roles, feature flags, and business logic
> the server never meant you to see. Hunters who skip JS lose the P1s. **For GraphQL
> specifically, the JS bundle is where the operations live** — persisted-query hashes, the
> `gql\`...\`` template literals, operation names, input types, and the exact endpoint path
> are all embedded client-side. Read the JS and you often reconstruct the schema even when
> introspection is disabled.

**MANUAL CRAWL is equally mandatory — tools miss auth-gated and lazy-loaded routes:**
- Open the app in a real browser with Burp/mitmproxy inline. **Log in.**
- Click through **every** route, tab, modal, multi-step wizard, settings/admin area.
- Watch the Network panel: every `.js`, every XHR/fetch, every GraphQL POST to `/graphql`
  goes into `js.txt` / the operation list. SPAs load chunks lazily — a route you never
  visited = a bundle you never saw = **operations you never captured**.
- Toggle every feature you can and note the JS + GraphQL operations that load behind each one.
- Burp extensions **JS Miner** + **Param Miner** + **InQL** run passively while you browse — enable all three.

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

**Grep is a triage pass to prioritize — never the analysis itself.** Grep finds `gql\`` and
`fetch(`. It does not tell you a mutation input silently accepts an `isAdmin` field (mass
assignment), or that a `role` flag is set client-side and never re-checked. **Every beautified
file gets read end to end.** No exception for hundreds of files across dozens of hosts.

Static-scan to triage, then READ to confirm. Scanners: `trufflehog filesystem js_files/`,
`jsluice urls|secrets js_files/*.js`, `mantra -f js.txt`, `LinkFinder`, `nuclei -t http/exposures/ -l js.txt`.

- **Secrets / tokens** — AWS `AKIA…`, GCP `AIza…`, Stripe `sk_live_`, GitHub `ghp_`, JWTs `eyJ…`,
  **Hasura `x-hasura-admin-secret`**, Apollo Studio keys, Firebase config, Algolia admin keys.
- **GraphQL operations & endpoints** — every `query`/`mutation` name in JS is an UNTESTED operation.
  Grep for `/graphql`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`, persisted-query hashes.
- **Client-side auth & roles** — `isAdmin`, `role === 'admin'`, `hasPermission`, `viewer.canX` — any
  UI/route gated only client-side is a BFLA lead → call the mutation directly with a low-priv token.
- **Mutation input shapes** — read the input types the client sends; hidden fields (`role`, `ownerId`,
  `isVerified`, `price`) not shown in the UI are mass-assignment leads.
- **Hardcoded IDs / IDOR seeds** — UUIDs, base64 Relay global IDs (`VXNlcjox` = `User:1`), numeric
  `userId/orgId` belonging to other tenants → cross-tenant test material.
- **Cloud & 3rd-party refs, DOM XSS sinks, prototype pollution, dependency CVEs** — as always.
- **Historical / version diffing** — pull OLD JS from Wayback and diff vs live; removed operations are
  frequently STILL LIVE server-side.

Nothing gets reported on a regex hit alone. Prove it live: hit the operation cross-tenant and diff;
mint a token from leaked creds; drive the batching/alias attack and screenshot the multiplied effect.
**Only then write the report. No "could potentially" — prove it or drop it.**

### IdP configuration is the attack surface, not just a leak

Every SPA bundle carries its identity configuration in clear text. That config is not "just public
info" - it is the input to the next exploit step.

| Where | What to pull | Why it matters |
|---|---|---|
| MSAL / Angular `environment.*.ts` (in a Vite/webpack source map) | `clientId`, `authority`, `scopes`, `apiUrl` | gives you the tenant id + public client id + API scope to run the IdP grant matrix against |
| `msal:{clientId:"...",authority:"..."}` object in a minified chunk | same, one `grep -o 'msal:{clientId:"[^}]*}'` | works on production builds where the map is blocked |
| Argo CD `GET /api/v1/settings` | `oidcConfig.clientID`, `issuer`, `idTokenClaims` | unauthenticated; prints a usable OIDC client id |
| Any `/.well-known/openid-configuration` | issuer, token endpoint, `device_authorization_endpoint` | `device_authorization_endpoint` present => device-code flow is worth probing |
| `env.*` / `config.js` / `window.config` | API base URLs, per-environment API hosts, support mailboxes | dev vs prod API split; a support mailbox is a safe positive control for an enumeration proof |

Technique: after extracting a tenant id + public client id, run the **grant matrix** on the tenant's
token endpoint (password / client_credentials / device code / refresh / token-exchange). A direct
password grant on the target's own registration is a P1-class bug, not an information disclosure.
See the SAAS-IDP VALIDATION ADDENDUM in the `triage-validation` skill for the exact request shapes
and the AADSTS code table.

### Source maps: check production before you call it a finding

A `.map` served from a **dev/test/staging** host is routinely rejected as out-of-scope or
low-value ("non-production asset", "no sensitive data"). A `.map` on the **production** host is a
different finding. So: enumerate the asset list on the production hostname first, request
`<bundle>.js.map` there, and only then look at the non-prod siblings. If the production host returns
the SPA index for `.map` while the dev host returns real JSON, that difference is itself evidence -
and it means the dev source map is a *recon* asset for the production finding (it may hold the
production tenant/client ids) rather than a report of its own.

**Grep is a triage pass to prioritize — never the analysis itself.** Every beautified/deobfuscated
file gets read end to end. No exception for hundreds of files across dozens of hosts.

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

Nothing gets reported on a grep/static hit alone. Prove PII access live:
- **API endpoint** → hit it unauth + cross-tenant, confirm real user data in response
- **Export endpoint** → trigger export as User A, confirm it returns User B's records
- **Search/autocomplete** → query another user's email/phone, confirm match returned
- **GraphQL** → query PII fields cross-tenant with low-priv token
- **Cache** → hit `/account/profile` as User B after User A warmed the cache

**Exfil hard cap: 1 redacted record + count metadata. Never extract bulk data.**