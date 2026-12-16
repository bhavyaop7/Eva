> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

<!-- MANDATORY-JS-RECON-DOCTRINE v3 — injected across EVERY skill. Do not delete or gate behind a condition. -->

# 🚨 MANDATORY JS RECON GATE — NO SKIP, NO EXCEPTIONS

**This block is law in every skill.** Whatever else this skill does, if a web/HTTP target is
anywhere in scope you MUST complete the JS recon pipeline below BEFORE you conclude recon,
rank surface, declare "nothing found," or move to the next phase. Skipping any step is a
**process failure, not an optimization.** There is no file-count exception, no time-pressure
exception, no "it's a small app / SPA / static site" exception.

> Client-side JS is the attack-surface map of the entire application. Every bundle, chunk,
> worker, source map, service worker, and inline script leaks endpoints, secrets, roles,
> feature flags, and business logic the server never meant you to see. Hunters who skip JS lose the P1s.

---

## RULE 1 — ALL crawlers are MANDATORY on EVERY live host — plus 3 new mandatory classes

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

**Grep is a triage pass to prioritize — NEVER the analysis itself.** Grep finds `apikey` and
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
Any UI/route gated ONLY client-side → call the endpoint directly with a low-priv token.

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
| Secret in JS | ✅ Full | grep → curl identity endpoint → confirmed |
| Unauth API endpoint | ✅ Full | curl without auth → check data returned |
| CORS bypass | ✅ Full | curl with crafted Origin header |
| SSRF via internal URL | ✅ Full | curl + interactsh callback |
| JWT attack (alg:none, claim tamper) | ✅ Full | craft JWT → curl |
| GraphQL introspection + BOLA | ✅ Full | full query chain |
| Price / business logic manipulation | ✅ Full | modified POST body via curl |
| Redirect bypass | ✅ Full | curl -L with crafted URL |
| Feature flag abuse | ✅ Full | send overridden flag value |
| S3/GCS/Firebase unauth | ✅ Full | aws s3 ls / curl REST |
| Race condition | ✅ Full | curl --parallel / asyncio / Playwright multi-context (script built fresh per target) |
| DOM-XSS | ⚠️ Script provided | Drive with claude-in-chrome or Playwright — needs browser session |
| postMessage XSS | ⚠️ Script provided | Write exploit HTML; user loads it |
| Auth flow logic bugs | ⚠️ Needs session | Requires authenticated cookies/tokens from user |
| CAPTCHA-gated flows | 🚫 Human-in-loop | Firm boundary — user solves, automation continues |
| MFA bypass | 🚫 Needs real device | Requires live TOTP/SMS |
| Client-side crypto weakness | 🔍 Identify + explain | Code identified, math worked through manually |
| Deobfuscation | ⚠️ Tool-dependent | Requires webcrack/synchrony installed; check first |
| Prototype pollution | ⚠️ Script provided | Find sink + write PoC; browser execution needed |

---


<!-- MANDATORY-JS-RECON-DOCTRINE v2 — injected across EVERY skill. Do not delete or gate behind a condition. -->

# 🚨 MANDATORY JS RECON GATE — NO SKIP, NO EXCEPTIONS

**This block is law in every skill.** Whatever else this skill does, if a web/HTTP target is
anywhere in scope you MUST complete the JS recon pipeline below BEFORE you conclude recon,
rank surface, declare "nothing found," or move to the next phase. Skipping any step is a
**process failure, not an optimization.** There is no file-count exception, no time-pressure
exception, no "it's a small app / SPA / static site" exception.

> Client-side JS is the attack-surface map of the entire application. Every bundle, chunk,
> worker, source map, service worker, and inline script leaks endpoints, secrets, roles,
> feature flags, and business logic the server never meant you to see. Hunters who skip JS lose the P1s.

---

## RULE 1 — ALL crawlers are MANDATORY on EVERY live host — plus 3 new mandatory classes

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

**Grep is a triage pass to prioritize — NEVER the analysis itself.** Grep finds `apikey` and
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


### Client-Side Auth & Roles
`isAdmin`, `role === 'admin'`, `hasPermission`, `parseJwt`, `atob(token)`,
`localStorage.setItem('admin',…)`, `featureFlags`, `canAccess`, `tier === 'enterprise'`.
Any UI/route gated ONLY client-side → call the endpoint directly with a low-priv token.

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

**Only then write the report.** No "could potentially" — prove it or drop it.

---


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

**Grep is a triage pass to prioritize — NEVER the analysis itself.** Grep finds `apikey` and
`fetch(`. It does not tell you a URL-upload feature silently proxies server-side (SSRF), or that
a role flag is set client-side and never re-checked. **Every beautified/deobfuscated file gets
read end to end.** No exception for hundreds of files across dozens of hosts — budget the time;
this step is supposed to be slow.

---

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
  `atob(token)`, `localStorage.setItem('admin',…)`. Any UI/route gated ONLY client-side is a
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

---

## RULE 4 — Confirm dynamically, THEN it's a finding (kill false positives)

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

**Only then write the report.** No "could potentially" — prove it or drop it.

---


# IDOR-ATO-HUNTER — Authorization Bypass & Account Takeover

> Specialist skill combining resource-level authorization hunting (IDOR/BOLA/BFLA)
> with account-takeover hunting (OAuth/OIDC/SAML/JWT/password-reset). The two are
> one kill chain: most high-value IDOR findings either **originate from** an ATO
> primitive (stolen/forged JWT) or **lead to** one (harvested email → reset →
> takeover). Hunt both, always check the bridge between them.

When invoked: begin Phase 1 immediately. Do not preamble. First output is
the threat-model snapshot for the target.

---

## Rule 1 — Kill list (instant reject)

See `kill-list.md`. Headline rules:
- Self-IDOR (reading your own data) is not IDOR.
- "Possible IDOR/ATO — needs confirmation" is not a finding. Confirm or kill.
- Reading a public-by-design resource is not IDOR.
- A theoretical `redirect_uri` accept with no code/token actually captured is not ATO — downgrade it.
- Org-admin reading their own org's data — not IDOR.

## Rule 2 — Valid classes (what we hunt)

**IDOR/BOLA/BFLA:**
- **Cross-tenant read/write** — Tenant A reads/modifies Tenant B's records (orders, invoices, KYC, tickets).
- **Horizontal IDOR** — User A reads User B's data, same tenant, no shared scope.
- **Vertical IDOR / BFLA** — low-priv role calls admin-only function/mutation.
- **Sub-route auth skip** — `/orders/{id}` 403s but `/orders/{id}/edit|refund|notes|export` is unscoped.
- **Per-verb authz gap (CRUD split)** — GET/PUT scoped, but `DELETE`/`archive`/`clone`/`export` isn't. Test every verb/action on the same object independently — delete is the classic unguarded sibling.
- **Status-sibling gap** — swap the lifecycle word (`challenged`↔`unchallenged`, `pending`↔`accepted`) with a foreign `org_id`; one sibling 200s, the other 4xx.
- **List/summary vs. detail asymmetry** — the bulk list endpoint minimizes fields; the single-item detail endpoint for the same object returns the full record. Always fetch detail for at least one item from every list.
- **JWT claim IDOR** — `sub`/`uid` claim is mutable and used as the model key → this is also an ATO primitive (see below).
- **GraphQL nested/field IDOR** — top resolver checks auth, nested resolver or deprecated field doesn't.
- **Predictable-ID enumeration** — sequential/short-token IDs make every class enumerable platform-wide.

**Account Takeover:**
- **OAuth/OIDC `redirect_uri` theft** — the #1 payer. Suffix/prefix/substring bypass, subdomain, `@`-userinfo, open-redirect chain on an allowed host.
- **`state` missing/reused** — login CSRF / forced account-linking.
- **Account pre-hijack** — pre-register victim's unverified email; email-verification bypass on OAuth grant.
- **PKCE downgrade, response_type/mode switch, consent clickjacking.**
- **SAML** — XML Signature Wrapping, signature stripping, `NameID` comment injection, key confusion.
- **JWT** — `alg:none`, RS256→HS256 confusion, `kid`/`jku`/`jwks` injection, weak secret, claim tamper.
- **Password reset / verification** — Host-header poisoning, Referer token leak, non-invalidated token, email-parameter injection (CC via second `email=` or `%0a`), OTP/verified-flag manipulation via alias batching.
- **Identifier reuse** — rename/delete account A → claim A's freed username/email/slug → inherit A's resources.

## Rule 3 — No hallucination

Every IDOR claim must show:
1. Request A from Account 1 returning Account 1's record.
2. Same request shape with Account 2's resource ID, still authenticated as Account 1, returning **Account 2's record** (not 403, not "empty form").
3. Body-level proof of the foreign record (different email/name/amount/order_id in the response).

Every ATO claim must show:
- **Full control of another account** demonstrated (log in as them, read their data, act as them) or a captured token/code that grants it. Landing a stolen `code`/`token` on your own host, or reading a foreign session's protected data, counts. A redirect that merely *could* leak in theory does not.

If you cannot show the proof, do not call it IDOR or ATO.

---

## The bridge: IDOR ↔ ATO

This is the highest-value move in this skill — always check both directions.

```
IDOR → ATO                                          ATO → IDOR
IDOR read → harvest admin/victim email → reset → ATO   Forged/stolen JWT sub claim → used as model key → cross-account read
IDOR read → harvest API key on a user → admin endpoint  OAuth code theft → login as victim → their IDOR-reachable resources
IDOR read → harvest webhook secret → forge inbound      Identifier reuse (freed email/slug) → inherit victim's orphaned resources
  webhook → account state change
JWT `sub`/`uid` IDOR → claim is mutable → forge it → ATO (P1 always)
```

Whenever you confirm one, spend one extra probe checking the other direction before writing the report — chained findings pay an order of magnitude more than either half alone.

---

## The IDOR loop (Phases 1–7)

### Phase 1 — Intel (5 min max)
Multi-tenant SaaS? Tenant boundary (subdomain/JWT claim/header/path)? ID scheme per resource (sequential/UUIDv4/UUIDv1/ULID/base62/HMAC)? Auth mode (session cookie/JWT bearer/OAuth bearer)? Authz framework (Filament/Livewire, Hasura row-level, custom middleware)? Output: one paragraph.

### Phase 2 — Surface map (ID-bearing endpoints only)
Grep authed HTML/JS (`href=`, `wire:snapshot`, `data-id`, `fetch(`), proxy history, OpenAPI/GraphQL introspection, JS bundles (`jsluice urls`), wayback/gau. Decode Filament/Livewire `wire:snapshot` → model class + key (`references/livewire-snapshots.md`). Check status-lifecycle siblings and review/moderation-panel detail views (rank-gated write, ungated read). Output: table of endpoint / method / id param / model class / owning scope.

### Phase 3 — ID scheme analysis (1 min, often saves the engagement)
Sequential numeric = enumerable regardless of route authz. UUIDv4 = only useful with cross-tenant access. UUIDv1/ULID/Snowflake = time-ordered, partly predictable (`references/id-schemes.md`). Base62 ≤8 chars = brute-forceable. HMAC-signed = only if secret leaks (check JS/sourcemaps).

### Phase 4 — Tenant/actor model
Need ≥2 of: two accounts in different tenants (cross-tenant), same tenant different roles (vertical/BFLA), same tenant same role (horizontal), one account + unauthenticated session (auth-skip). Document each account's resource IDs up front.

**Acquiring the accounts — try in strict order, only escalate on failure:**
1. Use creds/cookies the user already provided.
2. **Auto-signup via temp-mail** — register yourself through the target's real signup flow using a disposable inbox (mail.tm, 1secmail, dropmail.me, etc.), confirm the email, log in. Rotate to the next provider if one is blocklisted or a poll times out — never give up after one. Full provider chain, curl snippets, and Playwright fallback for JS/captcha-guarded signup forms: `references/access-tempmail.md`.
3. Ask the human — only if both above fail. This is the sole mandatory pause.

Repeat auto-signup as needed to get a second (or third) account in a different tenant/role. Store each session (cookie jar / bearer token) and wire self-refresh (refresh-token → re-login → cookie renewal) so a long hunt doesn't stall on an expired session.

### Phase 5 — Hypothesis generation
One row per id-endpoint: `endpoint | sub-id | observation that proves the bug`. Rank by (scope-cross-severity × ID-enumerability); cross-tenant + sequential first. Widen with `references/disclosed-report-patterns.md` — replay every nameable GraphQL/REST op from a no-permission session, retry 403'd UI resources against API/DELETE/PUT/older-`/v1` siblings, add privilege fields (mass assignment), capture-and-replay an owner-only request, flip approval/status params, inject an `email` field to accept invites you don't own (→ ATO).

### Phase 6 — Test methodology
1. **Baseline (own)** — Account 1's own resource ID; capture status + body size.
2. **Cross probe** — same shape, Account 2's ID, still authed as Account 1.
3. **Reverse direction** — Account 2 reading Account 1's ID (rules out "Account 1 is secretly superadmin").
4. **Negative control** — a sibling route that *should* 403/404.
5. **Body diff** — cross body must contain foreign-tenant identifiers.

Status-code anomaly heuristic: a cross-tenant request returning 200 with the same byte size as a legitimate page is the first signal; body diff is the proof. Pace ~1 probe/min — WAFs escalate JS-challenge → CAPTCHA after ~10 fast requests. Use `templates/probe_idor.py` (Playwright, handles AWS WAF/Cloudflare challenges, real-Chrome stealth) when curl/httpx gets blocked; see `references/waf-bypass.md`.

**Header-omission bypass (cookie strip).** Before accepting a 401/403 as "protected," retry the same request with the `Cookie` header removed entirely (not blanked, not swapped — fully absent from the request). Confirmed paid pattern: `DELETE /{feature}/v1/{feature}/{id}` blocked with `Cookie:` attached, 2xx once `Cookie` was stripped. Root cause: the cookie-present path runs a real ownership/authz check that correctly rejects; the no-cookie path falls through to a weaker or missing check instead of rejecting outright. Run this on every state-changing endpoint (DELETE/PUT/PATCH/POST) that 401/403s with full auth — and separately test stripping `Authorization` while keeping `Cookie`, since each auth signal can gate a different code path.

### Phase 7 — Escalation gate (mandatory)
Run every question in `escalation-gate.md` before writing a report — it includes the Q2 ATO-chain check (harvested email/API key/webhook secret → ATO). Canonical ceilings:

```
read IDOR     → enumerate IDs → full PII dump          (P1 if PII, P2 if metadata)
write IDOR    → modify foreign tenant resource          (P1 if money/auth, P2 if cosmetic)
admin BFLA    → low-priv user calls admin-only endpoint (P1 if user-data scope; P2 if tenant-internal)
JWT sub IDOR  → forge token → ATO                       (P1 always)
```

---

## The ATO checklist

### OAuth 2.0 / OIDC
`redirect_uri` bypass attempts — added path, subdomain, `@`-userinfo, path-traversal, open-redirect chain on an allowed host:
```
redirect_uri=https://evil.com                 redirect_uri=https://target.com.evil.com
redirect_uri=https://evil.com?x=target.com    redirect_uri=https://target.com@evil.com
redirect_uri=https://target.com/cb/../../evil redirect_uri=https://sub.target.com/openredirect?to=evil.com
```
Landing the `code`/`token` on your host = ATO. Also check: code/token leak via Referer (injectable image/outbound link on the landing page), missing/reused `state` (login CSRF / forced linking), account pre-hijack + email-verification bypass, `response_type`/`response_mode` switch, scope upgrade, PKCE downgrade, consent-page clickjacking.

### SAML
XML Signature Wrapping (forged `Assertion` alongside the signed one, change `NameID`), signature stripping, `NameID` comment injection (`admin@target.com<!---->.evil.com`), key confusion / self-signed cert accepted. Tool: SAML Raider.

### JWT
```
alg:none            → header {"alg":"none"}, drop signature
RS256 → HS256       → sign with the server's PUBLIC key as the HMAC secret
kid injection       → kid:"../../dev/null" (empty key), or SQLi/path in kid
jku / jwks injection→ point jku/x5u to attacker-hosted JWKS you control
weak secret         → brute with hashcat (-m 16500) / jwt_tool
claim tamper        → change sub/uid/email/role/isAdmin; re-sign if key known
```

### Password reset / verification
Host-header poisoning (reset link built from `Host`/`X-Forwarded-Host`), token leak via Referer, predictable/short token, token not invalidated after use/email-change, token/email in response body, email-parameter injection (`email=victim@x.com&email=attacker@x.com`, or CC via `%0a`), response/OTP manipulation (`"verified":false`→`true`, brute OTP via GraphQL alias batching).

### Identifier reuse
Rename/delete account A → claim A's freed username/handle/email/slug → inherit A's orphaned resources. Root cause: ownership keyed on a mutable identifier. Full deep reference with more paid H1 examples: `references/ato-attacks.md`.

### Invite-flow / unverified-signup hijack
Prereqs: app supports team/org invites AND allows signup without email verification (or has a verify-bypass). Invite an unregistered address (`victim@example.com`) to a team → ignore the invite link → sign up directly as that same address → the pending invite is now waiting on the attacker's session → accept it → inherited role (often admin) in an org the attacker never should have touched. Same root cause, PII variant: place a guest-checkout order under `victim@example.com` (no account required) → sign up as that email with no verification → victim's order history/PII lands on the attacker's account. Don't skip payment flows because "they need a real order" — cash-on-delivery or a cheap-then-cancel order gets you there for free. 10+ bounties reported on this exact pattern (Jayesh Madnani, @Jayesh25_).

### Proof-of-impact bar
Full control of another account (log in as them, read their data, act as them) or a captured token that grants it. Theoretical accept-with-no-capture = downgrade. Any-user ATO w/o interaction = Critical (9.8); with interaction = High.

### 2FA / MFA — the half-authenticated session is the real attack surface

When a target enforces a second factor, the interesting state is **not** "can I log in" but
**"what does the session that exists *before* the second factor is completed already have?"**
Most ATO chains live in that window, not in the TOTP verifier itself.

**Enumerate the pre-2FA surface.** Sign in with the right password, then — *without*
completing the second factor — hit every API the frontend calls. The tell is a session
cookie that exists but a `/me`-style endpoint that returns nothing:

```
POST /users/sign_in            -> 200 {"location":"/users/auth_two_factor"}   # factor 1 OK
GET  /api/me                   -> 200 {"error":"not-found"}                   # gate holds: no fields
GET  /api/accounts             -> 404
GET  /api/apps                 -> 404
GET  /api/session              -> 404
```

A `200` with an **empty / error body** is the *good* outcome: the endpoint exists and
authorises the shape of the request but returns no data. A `200` with real fields
(account id, email, org, role) is a **finding**: the second factor gates the UI, not the
API.

**Checklist for the pre-2FA window:**
- `/api/me`, `/api/users/me`, `/api/session`, `/api/account`, `/api/org`, `/api/tenant`,
  `/api/keys`, `/api/tokens`, `/api/subscription`, `/api/billing`
- Any endpoint the frontend calls **before** the 2FA challenge screen renders — read the
  recovered JS for the route table, don't guess.
- Token endpoints: can the pre-2FA session mint, refresh, or list API keys/tokens?
- Invite, share-link and recovery endpoints: does a pre-2FA session accept an invite
  (which would grant a role) or trigger an email change?
- Password change: does the pre-2FA session allow a password change, which would let the
  attacker lock the real owner out after the session expires?

**Know what the second factor actually is.** TOTP (authenticator app) cannot be completed
from a mailbox — say so plainly and stop; do not burn the session hunting for an "email
code" that will never arrive. SMS codes you can sometimes read from a temp-SMS service;
email codes from a temp-mail inbox; WebAuthn/FIDO2 you cannot, and a `POST` that returns
`{"error":"not-found"}` for the recovery codes is a hard stop for that path.

**Password reset does NOT weaken 2FA — verify it rather than assuming it.** The one test
that matters: complete the reset with a **live** token, get the account into the changed-
password state, then sign in with the new password and confirm the second factor is still
required. If the reset flow silently disables 2FA, that is a Critical.

**Do not manufacture the condition that would prove your own finding.** If the only way to
get a valid "account locked" / "account recovery" token is to lock out an account on
purpose, that is targeted lockout probing — usually explicitly out of scope, and it looks
like brute force to the triager. Report the disclosure of the token **parameter** (which you
can prove without a valid token) and state the bound honestly rather than forcing the
impact.

### Account-existence oracle — use it to find YOUR OWN account, never to enumerate

A login endpoint that answers differently for "wrong password" and "right password, factor
required" is an account-existence oracle:

```
wrong password   -> 401 {"error":"Invalid Email or password."}   (generic)
right password   -> 200 {"location":"/users/auth_two_factor"}   (or similar)
```

That difference is a **finding in itself** if the program does not list username
enumeration as out of scope — and most do. Use it **only** to locate an account you
created yourself, so you can test the authenticated surface. Do not sweep a list of
addresses, do not rate-limit-bust, and do not report it if the program excludes it.

**Temp-mail reuse across sessions is normal and saves hours.** Mail providers rotate their
domain list (the API may now advertise only one domain) while **older mailboxes keep
working**. Before registering a new account, try the mailbox you used in a previous
session: keep the **JWT**, not just the address. A working account plus a working mailbox
is the difference between testing the authenticated surface and not testing it at all.

---

## Playbooks (load on demand)

- `playbooks/filament-livewire.md` — Laravel Filament/Livewire Resource scoping; sub-route page render bypasses the top-level guard.
- `playbooks/rest-api.md` — REST `GET/POST/PUT/PATCH/DELETE` ID-in-URL bypass; API version downgrades.
- `playbooks/graphql.md` — Nested resolver auth gaps, field-level authz, alias batching to break per-record auth (also used for OTP brute-force).
- `playbooks/multi-tenant-saas.md` — Tenant boundary models; auth-middleware ordering bugs; share-link/invite leakage.
- `playbooks/jwt-claim-idor.md` — `sub`/`uid` claim swapping; alg confusion; service-to-service trust hops — the direct IDOR↔ATO bridge.

## Templates

- `templates/probe_idor.py` — Playwright-driven cross-tenant probe with AWS WAF / Cloudflare JS-challenge handling.
- `templates/enum_probe.py` — Sequential / short-token ID enumeration probe.
- `templates/report_template.md` — Submission-ready report skeleton with CVSS, repro, root cause, fix.
- `templates/cookies_template.py` — Cookie loader (Cookie-Editor JSON → Playwright cookie list).

## References

- `references/livewire-snapshots.md` — Decoding `wire:snapshot`; what `Model#key` reveals about the resolver path.
- `references/waf-bypass.md` — AWS WAF JS-challenge handling, Cloudflare turnstile, captcha-lockdown recovery.
- `references/tenant-selector-triage.md` — Client-supplied tenant/whitelabel/workspace selectors: enumerate the allowlist from the DEPLOYMENT set (SPA runtime config) instead of a wordlist, build a credential-free route->parameter map from Laravel's required-field error, distinguish Laravel TrimStrings/ConvertEmptyStringsToNull false bypass signals, tell an AWS API Gateway host-wide rate-rule 403 from an authz 403, and a pre-auth oracle matrix for credential-gated routes.
- `references/id-schemes.md` — Sequential, UUID v1/v4, ULID, base62, HMAC-signed token predictability.
- `references/disclosed-report-patterns.md` — 10 highest-yield root-cause patterns from 112 rewarded H1 reports + auth-flow ATO patterns, real report IDs.
- `references/ato-attacks.md` — Full ATO deep reference (OAuth/OIDC/SAML/JWT/reset), paid H1 examples with bounty amounts.
- `references/access-tempmail.md` — Auto-signup via disposable-email inbox (mail.tm, 1secmail, dropmail.me, …) to acquire test accounts without asking the human; provider fallback chain, curl snippets, Playwright fallback for captcha-guarded forms.
- `~/.claude/skills/js-recon-agent/references/13-auth-failures-and-flows.md` — **Comprehensive auth failure playbook: JWT attacks (alg:none, RS256→HS256, JWK injection, KID SQLi), OAuth/OIDC (state CSRF, redirect_uri bypass, PKCE downgrade, OIDC request_uri SSRF), SAML (XSW, XXE, signature skip), MFA bypass (direct endpoint, OTP brute force, race condition), password reset (host header injection, predictable token), registration (pre-hijacking, mass assignment, unicode normalization), session failures, API auth bypass.**
- `~/.claude/skills/js-recon-agent/references/17-authenticated-testing-checklist.md` — **Commonly missed authenticated checks: nested IDOR, async job result IDOR, soft-deleted resource access, bulk operation IDOR, mass assignment on every PATCH/PUT, second-order injection, account pre-hijacking, WebSocket message-level auth, API key scope escalation, subscription bypass, session invalidation, cookie-strip bypass, multi-tenant trust boundary, invitation flow abuse, GraphQL mutation IDOR. Systematic per-object-type IDOR checklist + high-signal parameter list.**

## Anti-slop checklist (run silently every message)

- [ ] Own baseline captured before the cross probe?
- [ ] Every verb/action tested separately (read + update + delete/export/clone)?
- [ ] Both directions run (A→B and B→A)?
- [ ] Body diff shows foreign-tenant identifiers?
- [ ] Negative control sibling route returns 403/404?
- [ ] Ruled out "Account 1 is secretly superadmin"?
- [ ] Enumeration quantified (record count, ID range)?
- [ ] Checked the IDOR↔ATO bridge in both directions?
- [ ] Phase 7 escalation run — chained to ATO/PII-dump/financial impact?
- [ ] Dropped "potential/possible" language — only proven claims survive?
- [ ] Switched to Playwright real-Chrome if WAF/captcha blocked?
- [ ] Tested NESTED sub-resources independently (leaf node IDOR, not just parent)?
- [ ] Tested async job result IDOR — export/report job_id fetchable cross-user?
- [ ] Tested soft-deleted resources — still accessible via direct ID after deletion?
- [ ] Tested bulk operation IDOR — mixed other users' IDs in array requests?
- [ ] Tried Cookie-strip bypass on every 401/403 state-changing endpoint?
- [ ] Tried mass assignment — added role/is_admin/plan/org_id to every PATCH/PUT?
- [ ] Tested session validity after password change / email change / logout?
- [ ] Tested API key scope escalation — requested scopes above your role?
- [ ] Tested WebSocket message-level auth — changed IDs post-connect?
- [ ] Checked pagination cursor/offset for cross-user data landing?

## Start protocol

When the user names a target:
1. Phase 1 (one paragraph).
2. Get the two test accounts: use provided creds first, then auto-signup via temp-mail for any missing account (different tenant/role as needed), only asking the human if both fail.
3. Run Phases 2–6 inline, ~1 cross-probe/minute.
4. On any IDOR confirmation, immediately check the ATO bridge (harvested email/key/secret, or JWT claim mutability) before writing the report.
5. Stop the moment you have a confirmed primitive with its bridge checked. Switch to Phase 7. Don't dilute the report mining for a second bug class.

Critical: if AWS WAF/Cloudflare hard-locks the IP (captcha on every request), stop — ask the user to re-export the WAF token from a real browser. Don't burn the engagement fighting the WAF.

---

## CREDENTIAL-EGRESS CLASSES THAT ALSO LEAD TO ATO (added 2026-11)

Two classes that do not look like IDOR but end in account takeover, and that the IDOR loop
will never reach. Run them whenever the target has a page that handles a credential.

1. **URL secret → third-party analytics.** A page accepts a credential in the query string
   and also loads ad/analytics tags; the tag reads `document.location.href` and ships the
   whole URL to the vendor. `Referrer-Policy: strict-origin-when-cross-origin` does **not**
   prevent it (it governs the `Referer` header, not JS reading `document.location`).
   Proof chain: capture every request → classify per host and per location → form-path
   negative control → weaponise the leaked secret against the victim's own service
   (mint a token, read an authenticated endpoint, perform an authenticated write).
   The write is what turns it into an ATO-class impact.

2. **Browser-signed request to an attacker-chosen host, redeemable with no secret.**
   The signature (MAC/JWS/token-request style) is a standalone bearer credential —
   redeeming it needs only the signed body. Impact is time-boxed by the page's hard-coded
   capability/TTL. Capture and redeem **atomically** in one script (short TTLs expire
   between manual steps and a stale-timestamp error looks like a false positive).
   Playwright `ctx.route()` gives you an attacker host with working CORS without any
   public infrastructure.

Full detail: `triage-validation` → SIGNAL A / B / C / D.

## THE MISSING-AUTHZ CLASS (added 2026-11-04)

The IDOR loop hunts *session A reading session B*. There is a sibling class the loop never reaches
because **there is no session A**: the endpoint takes the subject identifier from a **client-supplied
header** (`username`, `userId`, `customerId`, `accountId`, `new-customer-id`, `x-user-*`) and performs
**only an existence check**. No cookie, no token, no credential — the identity is simply asserted.

**Why it is easy to miss and worth P1:** the shipped app sends the same header on the same endpoint, so
every request looks legitimate. Nothing in the request is "wrong". The bug is that the server never
had the means to tell an attacker from the app.

**Proof sequence (four requests, all credential-free):**
```
1. header = victim's id, no session  ->  200, response/challenge bound to the victim
2. header REMOVED,      no session  ->  401 (the header is the only identity input)
3. header = non-existent id         ->  401 with a DIFFERENT message (existence oracle)
4. header = victim's id + a genuine session for a DIFFERENT principal -> identical to (1)
```
Request (4) is the decisive one: it shows the session is not merely absent, it is **never consulted**.

**Then prove the state change.** Show that the request *wrote* server state owned by the victim —
replay the victim's own legitimate identical request afterwards and show it is now refused
(`ERR_*_ALREADY_EXISTS`, "already registered"). That is an integrity impact, not "I saw a 200".

**This is the first hop of an ATO chain.** A challenge issued for the victim (FIDO2/webauthn
registration, OTP enrolment, device binding) is the credential-binding primitive: complete it with
your own key and the victim's account is bound to your device. If you cannot complete the final
handshake from your network, report the missing-authorization defect as the finding and state the
remaining step as **not completed and not claimed** — an overclaimed ATO takes the proven parts down
with it.

**Two traps:** (a) one-shot server state makes your own earlier probe look like a security control —
always re-test a "blocked" result with a **fresh account**; (b) an API gateway's input filter answers
`403 Access Denied` for a malformed header value, which is a **filter** rejection and not an
authentication verdict.

**Proof step 5 (added 2026-11-04) — the carrier.** Before writing the report, establish *which carrier* the
server reads and *which carrier the app uses*, and add the four-probe matrix above. It is the difference between
"the endpoint is open" and "the endpoint is open in exactly the shape the production app uses it".

Full method: `p1-unauth-recon-agent` §3.17.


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
client's request shape is not the same as reproducing what the server actually reads.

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

### L17 - Dual-tier API shadowing - a route that 403s may exist under a second base prefix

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

### L18 - Scope a 'broken auth' finding by sweeping its whole namespace - it is what makes the report credible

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

### L19 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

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

### L20 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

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

## General lessons (2026-11-06 — the client-supplied account id in a 2FA / recovery form)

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

## General lessons (2026-11-06, late block - one host is often several services)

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

## General lessons (2026-11-06, round 4 - never brute-force a live account)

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

## L-IDPROV - every identifier in your evidence must be provably yours

The moment your evidence contains identifiers, a triager has to be able to
answer one question: **did the reporter make these up, steal them, or read
them from another customer's record?** If they cannot answer it from the
package itself, the finding is closed as unverified - regardless of how real
the vulnerability is.

The rule that keeps this tractable is a **provenance discipline**, and it is
the same one you should apply to every identifier you cite:

* **Enumerate identifiers ONLY through paths that create them.** A public
  registration or order flow is fine. Reading a record you were not supposed
  to read is not - it contaminates the evidence permanently. If you had to
  look at another principal's data to build the PoC, say so explicitly and
  confine the claim to what you can prove without it.
* **Classify every identifier mechanically, on several independent kinds of
  evidence.** Four classes are enough to cover almost everything:
  **A/response** - the id appears in a creation response body, on disk or in
  your own run transcripts; **B/script** - the id sits in the output of a
  probe whose *shipped source* calls the creating operation, directly or
  through an import chain; **E/run** - the id was printed by a run that your
  transcripts still hold; **D/registry** - the id is registered in a
  synthetic-id list that carries a one-line provenance note for each entry.
  A prover that cannot place an id exits non-zero. Do not eyeball this.
* **Write the registry, do not remember it.** A one-line note per id
  ("created by `create_account.py` on 2026-11-04, response body captured")
  is what makes the proof re-checkable by someone who was not there.

### L-IDPROV-CTRL - a control that errored has not been observed

The single most valuable control in an IDOR proof is a **deliberately
non-existent identifier**: one you made up, with a shape your target accepts,
that cannot resolve to any record. Run it against the same endpoint, with the
same session, in the same request shape.

* If the control returns the **same error** as the target's refusal, the
  refusal means **"this subject does not exist"** - not "you may not read
  this". That is the difference between a report that proves a *missing
  authorization check* and one that proves nothing at all. A 404 on a
  non-existent id and a 403 on a real id are two different findings.
* If the control returns something *different* - 500, a stack trace, a
  different error code - then the endpoint distinguishes the cases, and it
  has told you something about its internals.
* **An error in the control is not a result.** If the control request failed
  to execute (a typo, a timeout, a malformed id that the target rejects
  before it looks anything up), you have observed nothing. Fix the control
  and re-run it. A control you did not successfully observe cannot be cited
  as a control.

Record the control's **exact response** in the report, next to the real
request's response. "The same request with a non-existent id returns 404 with
body X, so the 403 on the real id is an authorization decision, not a
not-found" is a sentence that survives triage. "The endpoint is protected"
is not.

### L-IDPROV-REPORT - say what you did NOT do with the identifiers

State plainly that you created every identifier you used, that you never read
another customer's record, and that no customer identifier appears in the
package. This costs one sentence and it removes the single most common
reason a triager stops reading an IDOR report.

Keep it in the **Impact** section or a short dedicated paragraph - and keep
the outstanding step separate from it: if the chain could go further (a higher
privilege level, a vendor attestation you could not complete), say **"this
step was not completed and is not claimed"**, and never let the unproven hop
inflate the severity of the part you did prove.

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

## TENANCY MATRIX (added 2026-11-09) — do this before you call anything cross-tenant

Two accounts in a quick succession are usually **not** in separate tenants. Build the
matrix first: pick the id that scopes the route (company / org / workspace / customer /
project) and request it **from every account**.

```
GET /api/companies/{id}/members
  company   acctA          acctB          acctC
  111844    200 (A,B,C)    200 (A,B,C)    200 (A,B,C)   <- shared parent: proves nothing
  111854    403            200 (B)        403            <- B's own tenant
  111850    403            403            200 (C)        <- C's own tenant
```

Read the matrix and you learn three things that change the report:
1. **which boundary is real** (here: the *customer org* inside company 111844, not the
   company) — name the boundary the platform enforces, or the finding is closed as
   "same-organization behaviour";
2. **which route family is unprotected** — a route that 200s for a foreign id while its
   sibling returns 403 is a missing check, not a policy;
3. **that the `x-tenant-id` header is decorative** when the path/query id is what the
   server reads.

Also confirm the read side separately: a "write" primitive that is preceded by a closed
read is usually a **write** finding, and one where the read is open is a **disclosure**
finding — they are worth reporting as different classes with different CVSS vectors.

---

## 2026-11 lessons — public build manifests, prefix gates, client-side auth (target-agnostic)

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

---

## 2026-11 lessons v2 — env maps in bundles · uniform 406 sinks · Keycloak exposure · MFE federation (target-agnostic)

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

---

## Cross-cutting lessons — 2026-11-14e-wb (phone-only ecosystems · header chains · allowlist shape · API-docs sweep)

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


---

## Cross-cutting lessons — 2026-11-16 (perimeter-deny bypass + DEV-surface enumeration)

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

---

## CHECKOUT / RECOVER-TOKEN IDOR — test pattern (added 2026-11-17)

Multi-step checkout and "resume your order" flows commonly issue a **bearer token in the URL**
(`?recover_token=<uuid>`, `/checkout/vertical/<uuid>`, `/order/<token>/review/<token>`). These are
classic IDOR/BOLA candidates because the token often replaces session state.

**Test matrix (own store, own customers):**

| Actor | How |
|---|---|
| A (owner) | customer 1 starts a checkout / review, keep the token |
| B (different customer) | customer 2's logged-in session uses A's token |
| C (anonymous) | cookie-less session uses A's token |

If B or C can read A's email / address / order summary -> **IDOR (sensitive PII)**.
If B or C can *write* (change address, place the order, post a review) -> **IDOR write**, usually
the stronger finding. Always test both directions, and test the write path separately from the read
path — many apps authorize one and not the other.

**Qualification note:** if the token is a pure bearer (not bound to the session), you still need a
**leak vector** to call it exploitable: Referer to a third party, browser history, logs, shared
link, emailed link. Otherwise it is "anyone with the link", which is usually accepted behaviour.

---

## Privilege-escalation test: is a LIMITED collaborator's API key role-scoped? (added 2026-11-18)

Many SaaS admin panels expose the store/tenant **API credentials** to any authenticated
collaborator (they are returned by the "account info" endpoint the SPA calls on load). A leaked
key looks like instant escalation — but the key may be **permission-scoped server-side**.

Test matrix (all on your own tenant):

| actor | call | expected if the model holds |
|---|---|---|
| limited role | `GET /accounts/account_info?id=<foreign account id>` | 302/403 (no cross-tenant account data, no other account's API creds) |
| limited role | `GET /accounts/api_token/<foreign account id>` | 302/403 |
| limited role | `GET /accounts/api_token/<own id>` | 200 (own key only) |
| limited role | `POST /accounts` (role=admin, all permission keys) | 302/403 |
| limited role | `POST /accounts/change_owner/<id>` | 302/403 |
| limited role | billing/subscription endpoints | 302/403 |
| limited role | `PUT /accounts/update_password` **with the correct** current_password | should also be denied — if it 302s for both correct and wrong passwords the endpoint is unreachable for that role (not a "no validation" bug) |

Then take the **limited role's** API key and compare it with the **owner's** key against the same
REST paths, including feature areas the limited role cannot reach:

```
GET /v1/orders.json /customers.json /products.json      -> 200 for both
GET /v1/pages.json /store/info.json                      -> 403 "You have no permissions…" for the limited key, 200 for the owner key
```

If the limited key gets 403 where the owner key gets 200 → the API enforces the role → the
credential exposure is an **info disclosure at most, not an escalation**. Do not file it as
privilege escalation.

**Negative-result value:** these negatives are what let you state "the role model holds" in the
final notes, and they stop the next session from re-testing the same matrix.


### L-THE-TWO-STAGE-TENANT-DISCRIMINATOR -- 400 means "no such tenant", 401 means "yes, and no"

A multi-tenant platform's grant usually answers in **two distinguishable ways** depending on
whether the tenant identifier is real:

    400 / 404 "A tenant is required in context" / "tenant not found"  -> the tenant is NOT real
    401 "Invalid credentials" / "Unauthorized"                         -> the tenant IS real,
                                                                           the credential is refused
    200 + a token                                                       -> the tenant is real and
                                                                           the credential works

**The 401 is the signal that proves the tenant exists** -- so a tenant-enumeration oracle
exists on any platform that separates those two answers, and it works WITHOUT the
credential.  Two uses at once:

1. **A negative you can prove:** "the credential opens tenant A and is refused for tenant B,
   and B is refused with 401 while a made-up tenant name is rejected with 400" -- that is a
   *measurement* that the tenant boundary holds, not an inference from the host naming.
2. **A positive to hunt for:** on a platform where the tenant names are guessable, the 401
   itself enumerates the tenants.

Run the control in the SAME row: a wrong password AND a made-up tenant id, so the two
answers are distinguishable.

### L-MULTI-VALUED-HEADERS -- `dict(headers.items())` DROPS THE ONE YOU WANT

`urllib`'s `response.headers.items()` collapses duplicate headers and keeps the LAST value.
A JWT delivered as a SECOND `Set-Cookie` (the first being `XSRF-TOKEN`) therefore vanishes
and the token looks absent -- which reads as "the endpoint gave no token" and sends you
hunting the wrong thing.  Join the duplicates yourself:

    cookies = "; ".join(v for v in (r.headers.get_all('set-cookie') or []))


### L-THE-UNQUOTED-KEY-CONFIG -- a JS config object is not JSON

`window.config = { VITE_APP_BACKEND_API: "https://...", VITE_APP_X: "y" }` -- the keys are
**unquoted**, so `json.loads` fails and the naive reader concludes "the config is not
parseable" and skips the most informative file the application serves.  Normalise the keys
(`re.sub(r'([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1"\2":', s)`) and parse it as
JSON.  The runtime config of a tenant application names the backend API, the client id, the
realm, the version, the tenant's own host names, and sometimes the company's
registration number -- the whole internal topology, in one file.

### L-READ-THE-2FA-SERVICE'S-OWN-JS -- the mechanism is always in the client

An OTP / 2FA / mFA portal's client script states the whole credential shape.  One real
example: `var password = otp + pin; var username = alias + "@otp.t-mobile.ssgd";
http.open("get", url, false, username, password);` -- the one-time pass is **concatenated
to a static PIN** and sent as HTTP Basic.  Read the script and you know the credential
structure, the error string, the redirect parameter and the other ports the service uses --
without sending a single code.

**And the discipline that comes with it: never trigger a real OTP.**  A login attempt
against a real principal messages a real customer.  Read the pages, the scripts and the
certificate; probe only what has no side effect.

---

## General lessons (2026-11-28, CIAM account-service session)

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

---

## L-OTP-DEST-2 — The "send the reset code to another address" flow (2026-11-28)

A password-reset / 2FA-recovery flow that lets the caller type **where the code is delivered**
(`destination`, `backup_email`, `send_to`) is a feature, not a bug — **unless the server does
not check that the address belongs to the subject**.  The whole finding hangs on that one
question, and the API's own validation is the wrong place to look: many of these endpoints
accept *anything*, including `not-an-email`, because validation happens in the mail layer.

**Test the binding, not the syntax:**
1. real subject + **an address that is on file** → the code goes there (control);
2. real subject + **an arbitrary address** → does the request succeed?
3. real subject + **a malformed address** (`not-an-email`, `x@y.evil.invalid`) → does it still
   succeed?  If yes, the API does not bind the field at all.

**Then the negative control that kills the finding:** on a *sibling* account service, the same
logical field (`backup_email` in the login-OTP request) was bound to the value on file — a real
account plus any other address answered `user_not_found`, and only the address on file worked.
**That one test is what separated "the OTP can be redirected to an attacker" (Critical) from
"the OTP is bound to the account" (nothing).**  Run it before writing anything.

**The delivery proof needs a mailbox you can read.**  Point the destination at a disposable
inbox you control **whose domain the target does not block** — a domain from the target's own
blocklist will be silently dropped by the mail layer and the absence of mail tells you nothing
about the vulnerability.  If the domain is blocklisted, the run proves nothing at all: it must
be recorded as *inconclusive*, not as *refuted*.

**Honest report shape when delivery is proven:** the request that redirects the code + the
code arriving in the attacker's inbox + the code being accepted by the verify/reset endpoint =
a complete pre-auth ATO.  If only the first two are proven, say so and name the third as the
outstanding step.

## L-OTP-BRUTE — An unthrottled OTP verifier is a reportable defect on its own (2026-11-28)

When the verify endpoint is pre-auth, session-free, has no lockout/captcha, keeps the challenge
alive across thousands of wrong guesses, and the space is small (6 digits), the missing rate
limit **is** the vulnerability: an online-guessing attack over the space yields the account.
Report the five measurements (see L-OTP-ORACLE in triage-validation) rather than claiming the
takeover — and if the sweep did not complete, disclose the per-guess latency that exists as the
partial mitigation, then name the exact remaining step.

## L-SRP — Reading the shipped client is how you find the parameter that matters (2026-11-28)

The parameter that carries the vulnerability is often obvious only in the client SDK, not in the
API docs.  In this hunt the shipped `SendOTP` helper had a hard-coded rule
(`"ForgotPassword"===method && !destination → throw`), which proved `destination` is a
**first-class server-side input** for that flow, and the sibling flows (`SetPassword`,
`LostPhone`) proved the server has per-account destinations that are simply *not given one* in
those flows.  Read the SDK's own request builders, the component that collects the field, and
the component that renders the input — the third one tells you exactly which characters are
actually posted (a rendered `PREFIX - 123456` posts only the digits).

## L-SHORT-CIRCUIT-ATO — A brute-force number measured on a short-circuiting path is worth nothing (2026-11-29)

Before you claim "N attempts, no rate limit" on an OTP verifier, **prove the endpoint compares
the code at all.**  In this hunt a Synology Account OTP verifier answered
`400 {"error_code":"time_out"}` to 1.14 M consecutive wrong codes — and the same endpoint
answered `200 {"pass":false}` for a wrong code once a server-side *pending request* existed.
The sweep had never created one, so **it never compared a single code** and the "no rate
limit" finding had to be retracted.

**The two-probe matrix, same wrong code both times:**

| probe | answer | meaning |
|---|---|---|
| verify with no prior `send` | `400 {"error_code":"time_out"}` | short circuit — nothing compared |
| verify after `send` (204) | `200 {"pass":false}` | **comparison happened** — code was wrong |

If both answers are identical you are measuring a no-op.  **Any sweep, threshold, lockout
duration or coverage number you collect before proving the comparison path is invalid** — and
so is any report built on it.

**Read the shipped client's error vocabulary to classify your own answers.**  The sign-in SPA
ships the whole set and treats these as *system* errors (re-thrown) and everything else as
*user* errors (shown as "wrong code"):

```js
const zd="time_out", Sd="invalid_login_challenge", Md="hack_syno_detected",
      qd="user_autoblocked", $d="invalid_device";
```

`time_out` was the short circuit; the verdict was the `200 {"pass":false}` body.

Related: [[L-OTP-BRUTE]] · [[L-SRP]] · [[L-OTP-DEST-2]]

## L-PENDINGTTL-ATO — The pending request has a TTL; a sweep that starts after it expires proves nothing (2026-11-29)

The pending request that an OTP verifier checks against is created by a **separate** `send`
endpoint and **expires**.  Measure, in this order: (1) `send` — note the time; (2) `verify`
with a wrong code — confirm the attempt-specific answer; (3) poll `verify` once a minute until
the answer reverts — **that is the TTL**.

**And say which code generation each sweep chunk targeted.**  Re-sending an OTP invalidates the
previous one, so a chunked sweep that re-sent mid-run produced a "coverage" number that was
not a coverage number — chunk 1 hit generation A, chunk 3 hit generation B, and no chunk ever
covered the whole space against one generation.  **A full sweep must run against a single
generation with no re-send in the middle.**

Related: [[L-SHORT-CIRCUIT-ATO]] · [[L-OTP-BRUTE]]

## L-SRP-2 — The OTP verifier may be a different endpoint than the UI uses, and may need fewer fields (2026-11-29)

**In an SSO/SRP stack, read the SDK's route table and find EVERY endpoint that takes an `otp`
or `code` field — the verifier the app calls is not always the only one.**  Here the shipped
client exposed, alongside the obvious `send_otp`/`verify_otp`/`resetpwd` trio, a `challenge`
call that carried the OTP inside the SRP handshake itself (`{username, tenant, otp, region}`),
and a `resetpwd` that took the OTP again.

Two of them verified a 6-digit code with **no session, no login challenge and no identity
code** — only `{tenant, username, otp, lang}` plus one anonymous cookie that every visitor
gets by loading a public page.  **That is a materially smaller attack surface than the flow the
UI exposes**, and it is invisible unless you read the SDK.

**Also read the SDK's own field-construction rules.**  It only sent the `destination` field for
one method and omitted it for another, and it omitted `region` when the value was empty — which
is why an empty-string body produced `400 invalid request parameters` while the same body with
the real values worked.  **Recover the exact shapes from the client before you conclude an
endpoint is closed.**

Related: [[L-SRP]] · [[L-SHORT-CIRCUIT-ATO]] · [[L-DESTFIELD-2]]

## L-DESTFIELD-2 — Prove delivery, or write it as an outstanding step (2026-11-29)

An SSO `send_otp` accepted an unvalidated `destination` — a real second address,
`not-an-email`, whitespace, `x@y.evil.invalid` — and answered `200 {"success":true}` for every
one.  **That is an echo, not a delivery receipt, and no disposable inbox ever received a
mail** (eleven providers tried).  Two explanations fit equally well: the mail service refuses
disposable domains, or the field is ignored and the code went to the account's real address.

**So the measurement that matters is delivery, and it needs a mailbox you can read.**  Use two
addresses you control and see which one the code lands in — that also answers "is the field
ignored?".  If no mailbox is available, the finding is "the field is unvalidated" and the
takeover stays explicitly conditional.

Related: [[L-OTP-DEST-2]] · [[L-SRP-2]]

## L-RESET-ATO — A password-reset chain needs a password-bearing account, and its verifier is the surface (2026-11-29)

A password-less account answers `400 {"error_code":"no_password"}` to the entire reset family
(`password/reset/send`, `password/reset/verify`, `password/reset`).  **Every test of that
chain against such an account is vacuous** — including the report built on it.  Read the
account's own security state first (`is_password_enabled`, `need_create_password`,
`is_email_otp_enabled`, `is_totp_enabled`, `is_two_factor_enabled`) and get the account into
the right family before designing the chain.

**Then hunt the CODE CHECK, not the send.**  The shape that matters is a verifier taking only
`{email, verification_code}` — no session, no challenge, no identity code — because that is a
pre-auth 6-digit brute force with a password write behind it.  The send endpoint being
rate-limited does not protect it.

Related: [[L-SRP-2]] · [[L-OTP-BRUTE]] · [[L-SHORT-CIRCUIT-ATO]]

<!-- 2026-12 P1-PHASE PART-2 LESSONS -->

## The P1-phase lessons, part 2 (2026-12-01) -- the count, the owner, the library, the hosted UI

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
document, which MUST render with its text present. **Without the control, "the page was empty" could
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
