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


# RECON-HUNTER — Full Recon + Bug Discovery Pipeline

**One rule: impact first. Only report what an attacker can abuse RIGHT NOW.**
Kill theoretical findings before they reach the list.

---

## PHASE 0 — Setup

```bash
T="target.com"           # apex domain
OUT="~/recon/$T"
mkdir -p $OUT/{subs,urls,js,ports,screenshots,findings}
cd $OUT
```

Set `$T` from whatever scope the user hands you. If a list is given, loop every entry.

---

## PHASE 1 — Passive Subdomain Enumeration (zero-touch)

Goal: maximum breadth before touching target infra.

```bash
# Certificate transparency
curl -s "https://crt.sh/?q=%25.$T&output=json" \
  | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u >> subs/raw.txt

# subfinder (all sources)
subfinder -d $T -all -silent >> subs/raw.txt

# amass passive
amass enum -passive -d $T -o subs/amass.txt 2>/dev/null
cat subs/amass.txt >> subs/raw.txt

# chaos (ProjectDiscovery dataset)
chaos -d $T -silent 2>/dev/null >> subs/raw.txt

# github-subdomains (requires GITHUB_TOKEN env)
github-subdomains -d $T -t $GITHUB_TOKEN -o subs/github.txt 2>/dev/null
cat subs/github.txt >> subs/raw.txt

# cero (TLS SAN scraping)
cero $T 2>/dev/null >> subs/raw.txt

# deduplicate
sort -u subs/raw.txt -o subs/all.txt
wc -l subs/all.txt
```

**Bug signal during enumeration:**
- Subdomains matching `*.s3.amazonaws.com`, `*.pages.dev`, `*.netlify.app`, `*.github.io`,
  `*.azurewebsites.net`, `*.vercel.app` → queue for takeover check (Phase 4)
- `dev-`, `staging-`, `internal-`, `admin-`, `api-` prefixes → high-value targets, prioritize

---

## PHASE 2 — DNS Resolution + Live Host Discovery

```bash
# Resolve all subs to live IPs
dnsx -l subs/all.txt -resp -a -cname -silent -o subs/resolved.txt
cat subs/resolved.txt | awk '{print $1}' > subs/live_hosts.txt

# httpx — full fingerprint pass
httpx -l subs/live_hosts.txt \
  -title -tech-detect -status-code -content-length \
  -ip -cdn -cname -follow-redirects \
  -mc 200,201,204,301,302,307,401,403,404,500 \
  -o subs/httpx.json -j -silent

# Extract live HTTP hosts
cat subs/httpx.json | jq -r '.url' > subs/live_http.txt

wc -l subs/live_http.txt
```

**Bug signals:**
- `401`/`403` on `admin.*`, `internal.*`, `api.*` → queue for 403 bypass
- `500` responses → server errors, potential injection surface
- CDN=false + IP exposed → origin IP bypass candidate
- `tech-detect` shows old versions → CVE check queue

---

## PHASE 3 — Port Scanning + Service Discovery

Run only against non-CDN IPs (CDN scanning is wasteful and often out-of-scope).

```bash
# Extract non-CDN IPs from httpx output
cat subs/httpx.json | jq -r 'select(.cdn==false) | .host' | sort -u > ports/ips.txt

# Fast port scan — top 1000 + common web/service ports
naabu -l ports/ips.txt -top-ports 1000 \
  -p 80,443,8080,8443,8888,9000,9200,9300,5601,3000,3001,4000,5000,6379,27017,5432,3306,2375,2376 \
  -o ports/open.txt -silent

# Service banner + version (nmap on open ports only)
nmap -iL ports/open.txt -sV --open -T4 \
  --script=banner,http-title,http-server-header \
  -oN ports/nmap.txt -oX ports/nmap.xml 2>/dev/null
```

**High-value service signals → immediate bug checks:**

| Service | Port | Check |
|---------|------|-------|
| Elasticsearch | 9200/9300 | `curl http://IP:9200/_cat/indices` — unauth? |
| Kibana | 5601 | `curl http://IP:5601/api/status` — unauth? |
| Redis | 6379 | `redis-cli -h IP ping` — unauth? |
| MongoDB | 27017 | `mongo --host IP --eval "db.adminCommand('listDatabases')"` |
| Docker API | 2375/2376 | `curl http://IP:2375/v1.41/containers/json` |
| Kubernetes | 6443/10250 | `curl https://IP:10250/pods -k` |
| Spring Actuator | 8080/8443 | `curl http://HOST/actuator` |
| Prometheus | 9090 | `curl http://HOST:9090/metrics` |
| Grafana | 3000 | Default admin:admin login |
| Jenkins | 8080 | `curl http://HOST:8080/api/json` |

---

## PHASE 4 — Subdomain Takeover Check

```bash
# nuclei takeover templates against all live hosts
nuclei -l subs/live_http.txt \
  -t ~/nuclei-templates/takeovers/ \
  -severity medium,high,critical \
  -o findings/takeovers.txt -silent

# subjack for CNAME-based takeover
subjack -w subs/all.txt -t 100 -timeout 30 \
  -o findings/subjack.txt -ssl 2>/dev/null

# Manual check for common fingerprints
for host in $(cat subs/live_http.txt); do
  body=$(curl -sk $host)
  for sig in "There isn't a GitHub Pages site here" \
             "The specified bucket does not exist" \
             "NoSuchBucket" \
             "Repository not found" \
             "Project not found" \
             "Fastly error: unknown domain" \
             "This shop is currently unavailable" \
             "Domain not configured" \
             "404 Not Found" \
             "You're Almost There" \
             "a Netlify site"; do
    echo "$body" | grep -qi "$sig" && echo "[TAKEOVER?] $host — $sig" | tee -a findings/takeovers.txt
  done
done
```

---

## PHASE 5 — Historical URL Collection + Secret Hunting in URLs

```bash
# Collect historical URLs — three sources
for host in $(cat subs/live_hosts.txt); do
  echo $host | waybackurls 2>/dev/null >> urls/all.txt
  echo $host | gau --subs 2>/dev/null >> urls/all.txt
  waymore -i $host -mode U -oU /tmp/wm.txt 2>/dev/null
  cat /tmp/wm.txt >> urls/all.txt
done
sort -u urls/all.txt -o urls/all.txt

# Juicy extension filter
grep -iE '\.(bak|backup|sql|db|sqlite|json|xml|yaml|yml|env|config|conf|log|old|gz|zip|tar|7z|rar|pdf|xls|xlsx|doc|docx|csv|pem|key|crt|p12|pfx|jks)(\?|$)' \
  urls/all.txt > urls/juicy_extensions.txt

# Parameter URLs (injection candidates)
grep '=' urls/all.txt | grep -v '\.js\|\.css\|\.png\|\.jpg\|\.gif' > urls/params.txt

# Admin/sensitive paths
grep -iE '(admin|panel|dashboard|manage|config|debug|test|dev|staging|backup|api|graphql|swagger|actuator|metrics|health|console)' \
  urls/all.txt > urls/sensitive_paths.txt
```

**Immediate checks on juicy URLs:**
```bash
# Probe juicy files — are they still live?
httpx -l urls/juicy_extensions.txt -mc 200 -o urls/juicy_live.txt -silent
cat urls/juicy_live.txt   # every hit here is a potential finding
```

---

## PHASE 6 — Active Crawl (per live host)

```bash
while IFS= read -r HOST; do
  echo "[*] Crawling $HOST"
  
  # katana — JS-aware, follows dynamic imports
  katana -u "$HOST" -jc -jsl -d 5 -kf all -aff -silent \
    -o urls/katana_$(echo $HOST | tr '/:' '_').txt 2>/dev/null
  
  # gospider — link extraction
  gospider -s "$HOST" -d 3 --js -q 2>/dev/null \
    | grep -oP 'https?://[^\s"'"'"']+' >> urls/all.txt
  
  # hakrawler
  echo "$HOST" | hakrawler -d 3 -subs 2>/dev/null >> urls/all.txt

done < subs/live_http.txt

# Deduplicate everything collected
sort -u urls/all.txt -o urls/all.txt

# Re-extract JS files
grep -oP 'https?://[^\s"'"'"']+\.js(\?[^\s"'"'"']*)?' urls/all.txt | sort -u > js/all_js.txt
```

---

## PHASE 7 — Directory + Endpoint Fuzzing

```bash
# Use a target-derived wordlist + standard lists
cat urls/all.txt | unfurl paths | tr '/' '\n' | sort | uniq -c | sort -rn \
  | awk '$1>1{print $2}' > urls/custom_wordlist.txt

# ffuf — directory fuzzing on high-value hosts
while IFS= read -r HOST; do
  ffuf -u "$HOST/FUZZ" \
    -w /usr/share/wordlists/SecLists/Discovery/Web-Content/raft-large-words.txt \
    -mc 200,201,204,301,302,307,401,403 \
    -ac -t 40 -timeout 10 \
    -o urls/ffuf_$(echo $HOST | tr '/:' '_').json 2>/dev/null
done < <(head -20 subs/live_http.txt)   # top 20 hosts; expand as needed

# API endpoint fuzzing
ffuf -u "TARGET/api/FUZZ" \
  -w /usr/share/wordlists/SecLists/Discovery/Web-Content/api/api-endpoints.txt \
  -mc 200,201,204,400,401,403,405 -ac -t 30
```

---

## PHASE 8 — JavaScript Analysis + Secret Extraction

```bash
mkdir -p js/files js/secrets

# Download all JS files
while IFS= read -r url; do
  fname="js/files/$(echo $url | md5sum | cut -d' ' -f1).js"
  curl -sk "$url" -o "$fname" 2>/dev/null
done < js/all_js.txt

# Beautify
for f in js/files/*.js; do
  js-beautify "$f" -o "${f%.js}.pretty.js" 2>/dev/null
done

# Secret scanning — trufflehog on JS dir
trufflehog filesystem js/files/ --json 2>/dev/null | tee js/secrets/trufflehog.json

# gitleaks on JS dir
gitleaks detect --source=js/files/ --report-path=js/secrets/gitleaks.json \
  --no-git 2>/dev/null

# Manual grep patterns
grep -rhoP \
  '(sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9_-]{90,}|sk-ant-[a-zA-Z0-9_-]{95,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ghp_[a-zA-Z0-9]{36}|xox[baprs]-[0-9A-Za-z-]{10,}|hf_[a-zA-Z0-9]{34}|sk_live_[a-zA-Z0-9]{24}|r8_[a-zA-Z0-9]{40}|shpss_[a-zA-Z0-9]{32}|vc_[a-zA-Z0-9]{24,}|gsk_[a-zA-Z0-9]{52})' \
  js/files/ | sort -u | tee js/secrets/manual_grep.txt

# Endpoint extraction from JS
cat js/files/*.js 2>/dev/null | grep -oP '["'"'"'`](/[a-zA-Z0-9/_-]{3,})['"'"'"`]' \
  | sort -u > urls/js_endpoints.txt

# SSR state blobs
for host in $(cat subs/live_http.txt | head -20); do
  body=$(curl -sk $host)
  echo "$body" | grep -oP 'window\.__NEXT_DATA__\s*=\s*\{.{0,2000}' \
    && echo "[SSR-NEXT] $host" >> findings/ssr_state.txt
  echo "$body" | grep -oP 'window\.__NUXT__\s*=\s*\{.{0,2000}' \
    && echo "[SSR-NUXT] $host" >> findings/ssr_state.txt
done
```

**Confirm live secrets immediately:**
```bash
# OpenAI
curl -s https://api.openai.com/v1/models -H "Authorization: Bearer $KEY" | jq '.data[0].id'

# Anthropic
curl -s https://api.anthropic.com/v1/models -H "x-api-key: $KEY" -H "anthropic-version: 2023-06-01" | jq '.models[0].id'

# AWS — identity only, never use further
aws sts get-caller-identity --no-cli-pager 2>/dev/null

# GitHub
curl -s https://api.github.com/user -H "Authorization: token $KEY" | jq '.login'

# Stripe
curl -s https://api.stripe.com/v1/charges -u "$KEY:" | jq '.object'
```

---

## PHASE 8b — Third-Party Request Leak Scan (HIGH VALUE, 2026-11)

Most marketing/analytics tags read `window.location.href` and transmit the **entire URL,
query string included**, to the vendor. If a page accepts a credential in a query
parameter (`?key=`, `?token=`, `?apikey=`), that credential is broadcast to every ad
platform on page load. `Referrer-Policy: strict-origin-when-cross-origin` does **not**
prevent it — that header governs the `Referer` header, not JS reading `document.location`.

**Run this against every page that touches a credential** (diagnostic consoles, login
pages, signup pages, dashboards, playgrounds).

```bash
# 1) Find credential-bearing pages first
cat js/all_js.txt recon/urls.txt 2>/dev/null | sort -u > all_urls.txt
grep -oE '\?(key|token|apikey|api_key|secret|auth)=' all_urls.txt | sort -u
```

```python
# 2) Capture EVERY request the page makes and classify per host AND per location
from playwright.sync_api import sync_playwright
import urllib.parse as up
KEY = "APP.KEYNAME:SECRETCANARY"
rec = []
with sync_playwright() as p:
    b = p.chromium.launch(headless=True); ctx = b.new_context(); page = ctx.new_page()
    page.on("request", lambda r: rec.append((r.url, r.post_data or "", dict(r.headers))))
    page.goto(f"https://$HOST/debug?key={KEY}", wait_until="domcontentloaded")
    page.wait_for_timeout(12000); b.close()
sec = KEY.split(":")[1]
hosts = {}
for url, body, hdrs in rec:
    host = up.urlparse(url).netloc
    where = ("URL" if sec in url else "BODY" if sec in body
             else "HEADER" if sec in str(hdrs) else None)
    if where and host != "$HOST":
        hosts.setdefault(host, set()).add(where)
for h, w in hosts.items(): print(h, sorted(w))
```

**Rules:**
- Classify per host **and** per location. A naive "is the secret anywhere in the capture"
  test false-positives, because your own requested URL is embedded inside the vendor URLs.
- **Always run the negative control**: same secret entered into the **form** rather than
  the URL. If the form path is clean, say so in the report — that is what makes the
  finding precise instead of overclaimed.
- Common leak-bearing parameter names: `currentUrl`, `rcu`, `url`, `dl`, `redirect`,
  `page`, `ref`.
- Impact proof is mandatory: use the leaked secret against the victim's own service
  (mint a token, read an authenticated endpoint, perform an authenticated write).

---

## PHASE 9 — Nuclei Automated Bug Scan
```bash
# Full nuclei run — critical + high + medium, all categories
nuclei -l subs/live_http.txt \
  -t ~/nuclei-templates/ \
  -severity critical,high,medium \
  -etags "dos,fuzz,bruteforce" \
  -c 30 -rl 100 \
  -o findings/nuclei_all.txt \
  -json -o findings/nuclei_all.json \
  -silent

# High-value specific template groups
nuclei -l subs/live_http.txt \
  -t ~/nuclei-templates/exposures/ \
  -t ~/nuclei-templates/misconfiguration/ \
  -t ~/nuclei-templates/cves/ \
  -t ~/nuclei-templates/default-logins/ \
  -t ~/nuclei-templates/technologies/ \
  -severity critical,high \
  -o findings/nuclei_priority.txt -silent
```

---

## PHASE 10 — Cloud Storage Enumeration

```bash
# S3 bucket guessing from target name
NAMES=("$T" "${T//./-}" "${T%%.*}" "dev-${T%%.*}" "staging-${T%%.*}" \
       "backup-${T%%.*}" "assets-${T%%.*}" "cdn-${T%%.*}" "static-${T%%.*}" \
       "${T%%.*}-prod" "${T%%.*}-dev" "${T%%.*}-stage" "${T%%.*}-backup")

for name in "${NAMES[@]}"; do
  # AWS S3
  curl -s "https://$name.s3.amazonaws.com/?list-type=2" \
    | grep -q '<Key>' && echo "[S3-PUBLIC] $name" | tee -a findings/cloud.txt
  
  # GCS
  curl -s "https://storage.googleapis.com/$name/?list-type=2" \
    | grep -q '<Key>' && echo "[GCS-PUBLIC] $name" | tee -a findings/cloud.txt

  # Azure Blob
  curl -s "https://$name.blob.core.windows.net/?comp=list" \
    | grep -q '<Container>' && echo "[AZURE-PUBLIC] $name" | tee -a findings/cloud.txt
done

# Firebase — check for unauth read
curl -s "https://${T%%.*}-default-rtdb.firebaseio.com/.json?shallow=true" \
  | grep -v '"error"' && echo "[FIREBASE-UNAUTH] ${T%%.*}" | tee -a findings/cloud.txt
```

---

## PHASE 11 — Source Code + Config Exposure

```bash
# .git exposure check
for host in $(cat subs/live_http.txt); do
  status=$(curl -so /dev/null -w '%{http_code}' "$host/.git/config")
  [ "$status" = "200" ] && echo "[GIT-EXPOSED] $host" | tee -a findings/source_exposure.txt
done

# Common config/backup files
PATHS=("/.env" "/.env.production" "/.env.local" "/config.json" "/config.yaml"
       "/wp-config.php.bak" "/database.yml" "/.htpasswd" "/web.config"
       "/settings.py" "/config.php" "/.DS_Store" "/composer.json"
       "/package.json" "/Dockerfile" "/docker-compose.yml"
       "/actuator/env" "/actuator/heapdump" "/.aws/credentials"
       "/swagger.json" "/openapi.json" "/api-docs" "/graphql")

for host in $(cat subs/live_http.txt | head -50); do
  for path in "${PATHS[@]}"; do
    code=$(curl -so /dev/null -w '%{http_code}' --max-time 5 "$host$path")
    [ "$code" = "200" ] && echo "[EXPOSED] $host$path ($code)" | tee -a findings/source_exposure.txt
  done
done
```

---

## PHASE 12 — CORS Misconfiguration Check

```bash
for host in $(cat subs/live_http.txt | head -30); do
  # Test arbitrary origin reflection
  resp=$(curl -sk -H "Origin: https://evil.com" -I "$host/api/" 2>/dev/null)
  echo "$resp" | grep -i "access-control-allow-origin: https://evil.com" \
    && echo "[CORS] $host reflects arbitrary origin" | tee -a findings/cors.txt
  
  # Null origin
  resp=$(curl -sk -H "Origin: null" -I "$host/api/" 2>/dev/null)
  echo "$resp" | grep -i "access-control-allow-origin: null" \
    && echo "[CORS-NULL] $host accepts null origin" | tee -a findings/cors.txt
done
```

---

## PHASE 13 — SSRF Entry Point Discovery

```bash
# Find URL parameters that could be SSRF entry points
grep '=' urls/params.txt \
  | grep -iE '(url|uri|endpoint|host|server|proxy|dest|destination|redirect|target|src|source|feed|webhook|callback|link|ref|return|path|load|fetch|pull|remote|request)=' \
  | sort -u > urls/ssrf_candidates.txt

wc -l urls/ssrf_candidates.txt
head -20 urls/ssrf_candidates.txt

# If candidates exist, test with collaborator/interactsh payload (manual step)
echo "[MANUAL] Replace PARAM with interactsh URL and check OOB hits"
echo "  interactsh-client -v"
echo "  curl 'CANDIDATE_URL?param=https://YOUR.oast.fun/test'"
```

---

## PHASE 14 — GraphQL Discovery + Introspection

```bash
GRAPHQL_PATHS=("/graphql" "/api/graphql" "/v1/graphql" "/query" "/gql" "/graphiql" "/playground")

for host in $(cat subs/live_http.txt | head -30); do
  for path in "${GRAPHQL_PATHS[@]}"; do
    code=$(curl -so /dev/null -w '%{http_code}' -X POST \
      -H "Content-Type: application/json" \
      -d '{"query":"{__typename}"}' \
      "$host$path" 2>/dev/null)
    [ "$code" = "200" ] && {
      echo "[GRAPHQL] $host$path"
      # Try introspection
      curl -s -X POST -H "Content-Type: application/json" \
        -d '{"query":"{ __schema { queryType { name } types { name fields { name } } } }"}' \
        "$host$path" | jq '.data.__schema.types[].name' 2>/dev/null \
        | tee -a findings/graphql.txt
    } | tee -a findings/graphql.txt
  done
done
```

---

## PHASE 15 — Org Secret Hunt (GitHub / GitLab / npm)

```bash
# TruffleHog — GitHub org scan
trufflehog github --org="$ORG_NAME" --token="$GITHUB_TOKEN" \
  --json 2>/dev/null | tee findings/trufflehog_github.json

# gitleaks — org repos
gh repo list "$ORG_NAME" --limit 200 --json nameWithOwner \
  | jq -r '.[].nameWithOwner' | while read repo; do
    gitleaks detect --repo="https://github.com/$repo" \
      --report-path="findings/gitleaks_$( echo $repo | tr '/' '_').json" 2>/dev/null
done

# noseyparker
noseyparker scan --git-url "https://github.com/$ORG_NAME" \
  -o findings/noseyparker/ 2>/dev/null

# npm package name squatting check
# Extract package names from package.json files found in recon
cat urls/all.txt | grep 'package\.json' | while read url; do
  curl -sk "$url" 2>/dev/null | jq -r '.dependencies // {} | keys[]' 2>/dev/null
done | sort -u > findings/npm_packages.txt
# Check each against npm registry — internal packages not in registry = dep confusion candidate
while read pkg; do
  code=$(curl -so /dev/null -w '%{http_code}' "https://registry.npmjs.org/$pkg")
  [ "$code" = "404" ] && echo "[DEP-CONFUSION?] $pkg not on npm" | tee -a findings/dep_confusion.txt
done < findings/npm_packages.txt
```

---

## PHASE 16 — Screenshot + Visual Triage

```bash
# Screenshot all live hosts for quick visual review
gowitness file -f subs/live_http.txt \
  --screenshot-path screenshots/ \
  --resolution 1280x800 2>/dev/null

gowitness report generate --db-path gowitness.sqlite3 \
  --open 2>/dev/null || echo "Open gowitness report manually"
```

---

## FINDINGS TRIAGE — Ranking & Output

After all phases complete, consolidate and rank:

```bash
echo "=== FINDING SUMMARY ===" > findings/REPORT.txt
echo "" >> findings/REPORT.txt

echo "--- CRITICAL ---" >> findings/REPORT.txt
cat findings/trufflehog_github.json findings/trufflehog.json 2>/dev/null \
  | jq -r '.SourceMetadata.Data.Filesystem.file + " — " + .DetectorName' >> findings/REPORT.txt
grep -h '\[S3-PUBLIC\]\|\[GCS-PUBLIC\]\|\[AZURE-PUBLIC\]\|\[FIREBASE-UNAUTH\]\|\[GIT-EXPOSED\]' \
  findings/*.txt >> findings/REPORT.txt

echo "" >> findings/REPORT.txt
echo "--- HIGH ---" >> findings/REPORT.txt
grep -h '\[TAKEOVER\]\|\[GRAPHQL\]\|\[CORS\]' findings/*.txt >> findings/REPORT.txt
grep 'critical\|high' findings/nuclei_priority.txt 2>/dev/null >> findings/REPORT.txt

echo "" >> findings/REPORT.txt
echo "--- MEDIUM ---" >> findings/REPORT.txt
cat findings/nuclei_all.txt 2>/dev/null | grep 'medium' >> findings/REPORT.txt
grep '\[EXPOSED\]' findings/source_exposure.txt >> findings/REPORT.txt
grep '\[DEP-CONFUSION\]' findings/dep_confusion.txt >> findings/REPORT.txt

echo "" >> findings/REPORT.txt
echo "--- SSRF CANDIDATES (needs manual confirm) ---" >> findings/REPORT.txt
cat urls/ssrf_candidates.txt | head -20 >> findings/REPORT.txt

cat findings/REPORT.txt
```

---

## SEVERITY KILL RULES (apply before writing any report)

- **KILL** — nuclei false positive with no live data exfil
- **KILL** — CORS without `Access-Control-Allow-Credentials: true`
- **KILL** — `.git` exposed but only shows config with no remote URL
- **KILL** — S3 bucket exists but `ListObjects` returns `AccessDenied`
- **KILL** — dep confusion package name not matching internal registry naming pattern
- **DOWNGRADE P1→P2** — secret confirmed live but read-only scope (e.g. viewer token only)
- **KEEP** — any secret that passes `sts get-caller-identity` / auth.test / `/user` endpoint

---

## PROOF-OF-CONCEPT STANDARD

Every finding must ship with a copyable curl command a triager can run in 60 seconds:

```bash
# Template
curl -sk -X GET "https://TARGET/PATH" \
  -H "Origin: https://evil.com" \
  | jq '.' | head -20
# Expected: <describe what to look for in output>
```

Data exfil cap: **50 records max**. Prefer `?shallow=true`, `?limit=1`, `COUNT(*)` over bulk pull.

---

## COVERAGE LEDGER

Check off each phase on completion. Do not declare recon done until all boxes are ticked.

- [ ] Phase 1 — Passive subdomain enum
- [ ] Phase 2 — DNS resolution + httpx fingerprint
- [ ] Phase 3 — Port scan + service discovery
- [ ] Phase 4 — Subdomain takeover
- [ ] Phase 5 — Historical URLs + juicy files
- [ ] Phase 6 — Active crawl
- [ ] Phase 7 — Directory + endpoint fuzzing
- [ ] Phase 8 — JS analysis + secret extraction
- [ ] Phase 9 — Nuclei automated scan
- [ ] Phase 10 — Cloud storage enum
- [ ] Phase 11 — Source/config exposure
- [ ] Phase 12 — CORS misconfig
- [ ] Phase 13 — SSRF entry points
- [ ] Phase 14 — GraphQL discovery
- [ ] Phase 15 — Org secret hunt
- [ ] Phase 16 — Screenshots
- [ ] Triage + ranked report generated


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

**For this skill specifically:** when fingerprinting an API gateway, determine which *request-shape*
variable the gateway's filter reacts to by diffing a fresh-jar request against a reused-jar request; the delta is
the gateway's input filter, and it is invisible if every probe shares one session object.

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

### L-CARRIER - The carrier of an identity matters more than its value

The same id in a header and in a query parameter can produce completely different verdicts
(`200` vs `401`) because the server reads one and ignores the other. Read the client's interface
annotations (Retrofit `@Header` vs `@Query`) to learn what the server actually reads, and test
**every** plausible carrier - header, query, body, path - before concluding an endpoint is closed.

Corollary: when a client sends an unauthenticated, attacker-chosen identifier in a header on a
public flow, that is a **finding surface**, not a broken app - the server is trusting a
client-supplied principal. Copying the shipped client's request shape is not the same as
reproducing what the server actually reads.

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

---

## Session lessons (appended 2026-11-05 — a sweep that tripped an edge rate-limit)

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

### L15 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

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

### L16 - Session tokens expire mid-session - re-login with stored credentials, never re-register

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

## General lessons (2026-11-06, round 4 - the spec is the map, and it is not filtered)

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

---

## Lessons — 2026-11-13s (Flutter web APIs, unauth write vs read split, DTO error oracle)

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

---

## Cross-cutting lessons — 2026-11-13u (CDN inventory + JWT error oracles)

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

---

## Cross-cutting lessons — 2026-11-13v (`Accept` gate · bundle host-delta · MFE env catalogue)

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

---

## Cross-cutting lessons — 2026-11-14a (UA gate · per-host token bucket · WB ID token gates · hash→token SSO)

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

---

## Cross-cutting lessons — 2026-11-14b (source maps first · body-supplied ids · /ns namespaces)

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

---

## Cross-cutting lessons — 2026-11-14c (browser network stack · public-by-design subset · POST sweep)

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

---

## Cross-cutting lessons — 2026-11-14d (CT delta noise · generated-API contract oracle · gate families)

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
