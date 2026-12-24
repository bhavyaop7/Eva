---
name: cache_poison_deception
description: Web cache poisoning and web cache deception, tested only with a cache buster on your own requests so no real user ever gets a poisoned or leaked response.
---

# Cache poisoning and cache deception

Both are P1/P2 when they reach other users. Both can hurt real users if tested carelessly, so the
first rule below is not optional.

## Always use a cache buster

Add a unique query parameter (`?evacb=<random>`) or a unique path where the cache keys on it, so
every test response is cached only under a key nobody else requests. Check that the cache keys on
your buster (two requests with different busters miss; the same buster hits) before any test.
Never test a poisoning payload on an unbusted URL.

## Read the cache first

- Headers: `Age`, `X-Cache`, `CF-Cache-Status`, `X-Served-By`, `Via`, `Cache-Control`, `Vary`.
- What is in the cache key: path, query, which headers (`Vary`), cookies.

## Cache poisoning (unkeyed inputs)

- Unkeyed headers the app reflects or uses: `X-Forwarded-Host`, `X-Forwarded-Scheme`,
  `X-Forwarded-Proto`, `X-Original-URL`, `X-Host`, `Forwarded`. A reflected host in a script
  `src` or a redirect, cached for the busted key, proves poisoning.
- Unkeyed query parameters (utm_*, parameters the cache strips but the app reads), fat GET bodies,
  parameter cloaking (`;` versus `&`).
- Proof: request with the header and buster, then request again with the buster only and show the
  poisoned response served from cache (`Age` > 0 or a HIT).

## Cache deception (private pages cached as static)

- As the victim (EVA's account), request a private page with a static-looking suffix or path:
  `/account/settings.css`, `/account/settings/x.js`, `/api/me;.png`, `/api/me%2f..%2fstatic.js`,
  delimiter tricks the origin ignores but the cache doesn't.
- Then request the same URL with no session. If the victim's private data comes back from the
  cache, it is cache deception. Use a fresh buster in the path for every try.

## Stop and note instead

- Anything that needs an unbusted URL to work.
- Request smuggling or desync: EVA's gateway re-frames requests, so results through it are not
  trustworthy; note it as a lead.

Load `eva/proof_standard` and `eva/report_quality`.
