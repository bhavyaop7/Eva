---
name: hunt_captcha_bypass
description: 'Hunt CAPTCHA Bypass — 6 distinct patterns: (1) CAPTCHA field simply omitted from the request (server-side validation absent), (2) CAPTCHA token replayed from...'
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Original text of this page, unchanged: `/workspace/eva-skills/original/hunt_captcha_bypass.md`.

## Autonomous Testing Priority

**The fastest test: just omit the CAPTCHA field entirely. Most CAPTCHA bypass bugs are client-side-only validation.**

**Pattern 1 — Omit the CAPTCHA field (most common, most automatable):**
1. GET the form/endpoint that shows a CAPTCHA to understand its field name (usually `g-recaptcha-response`, `captcha`, `captcha_token`, `captcha_answer`, `h-captcha-response`)
2. POST the form with ALL fields EXCEPT the CAPTCHA field
3. If the action succeeds (200, redirect, or "success" message) → no server-side CAPTCHA validation
4. Proof: the state-changing action completes without a valid CAPTCHA field (compare against a baseline request that includes it)

**Pattern 2 — Empty or null CAPTCHA value:**
Instead of omitting the field entirely, include it with an empty string, `null`, `0`, or `undefined`:
```
captcha=&email=test@example.com&password=test123
```
Some apps validate field presence but not content.

**Pattern 3 — Replay a previously solved CAPTCHA token:**
1. Complete one legitimate CAPTCHA challenge and capture the `g-recaptcha-response` token
2. Submit a second request immediately with the SAME token value
3. If the second submission also succeeds → token is not single-use (replay attack)
4. A replayed token can be shared across automated requests

**Pattern 4 — Test without CAPTCHA on similar endpoints:**
Some apps add CAPTCHA to the registration form but forget the password reset, API endpoint, or mobile API path (`/api/register` vs `/register`). Try the same action via the API path without any CAPTCHA field.

**Pattern 5 — Rate/throughput-gated "prove you're automated" challenges:**
Some apps define CAPTCHA "bypass" as simply exceeding the rate a human could plausibly sustain —
e.g. "N submissions within T seconds" — checked by a middleware that counts REQUESTS REACHING the
route, not successful outcomes. Garbage/placeholder payloads satisfy this exactly as well as valid
ones, since the counter increments regardless of whether the request's own validation passes.

**Pattern 6 — The alternative-credential path (a second key to the same door):**
A form often offers two ways to satisfy its anti-automation gate: the CAPTCHA *and* an emailed
one-time code (activation code, e-mail confirmation code, "get a code" button). The front-end sends
the e-mail code and attaches the CAPTCHA only when the server asked for one. Test whether the
server enforces the CAPTCHA on that path:
```
POST /api/thing {"activationCode":"000000"}          -> need_captcha  (gate is real)
POST /api/thing {"activationCode":"000000","captcha":"x"} -> wrong_captcha (gate checked first)
```
If the first call returns `need_captcha`, the CAPTCHA is checked before the code and there is no
bypass. If it returns `wrong_code`, the code path bypasses the CAPTCHA entirely — that is a
finding, and it also tells you the CAPTCHA was the only thing standing there.
**Read the front-end bundle** for the exact request shape: the condition that decides whether
`captcha` is attached is the first thing to test, and the *order* the server checks the two
credentials in is the second.

**Pattern 7 — The same resource behind a second, less-guarded entry point:**
A feature gated by a CAPTCHA on its main form may be reachable through a sibling endpoint
(order vs. trial vs. free-tier vs. renewal vs. admin-created-for-you). Enumerate the endpoint
namespace for the *creation* verbs and try each with the CAPTCHA omitted. If `bill/nodes/test`
demands a CAPTCHA but `bill/nodes/order` does not (or vice versa), the cheaper gate wins.
Also probe the "send me a code" helper (`…/sendCode`): it may reveal whether the flow is
deliverable at all (a non-routable account email usually makes it fail with a generic error).

**Timing note (sliding-window counters):** don't solve this one request at a time — a sequential
pace (seconds between each request) structurally cannot land N requests inside a short sliding
window, and issuing more requests serially does not fix it. A typical failing pattern is 12
requests spread across ~250 seconds when the check requires ~10 requests within 20 seconds.
Instead fire the requests **concurrently** (e.g. `"concurrency": N` on a single request call, or
any parallel-request primitive your tooling offers, with N >= the required count) so they arrive
simultaneously and satisfy the sliding window trivially. Check the endpoint's own
required-field validation first (e.g. a `rating` field that can't be null) so the concurrent
payload is at least well-formed enough to reach the counting middleware, even if other fields
(like the CAPTCHA answer itself) are wrong or reused.

**What to skip in automated testing:** Solving real reCAPTCHA/hCaptcha programmatically (OCR, audio bypass) requires external services. Only attempt if patterns 1-4 fail and the test budget allows.

---

## When the CAPTCHA gate is real and you must solve it (reCAPTCHA v2 playbook)

If a CAPTCHA genuinely blocks the only route to a high-impact surface (a free server, an
upload, an admin action), solving it is worth a bounded time-box. The DOM forensics below
are the difference between a solved challenge and an hour of dead ends.

**Get the token from the DOM, not from the network.** After a correct solve Google publishes
the token into the anchor frame's response field:
`#recaptcha-response` / `[name=recaptcha-response]`. Read it from *every* frame after clicking
VERIFY. Intercepting `recaptcha/api2/reload` and regexing `["rresp","<token>"]` also works but
fails silently more often. v2 tokens are valid ~2 minutes and are not action-scoped — a token
solved on a login form verifies on a completely different endpoint.

**Challenge anatomy (v2, both families):**
```html
<td role="button" id="0" class="rc-imageselect-tile">
  <div class="rc-image-tile-wrapper" style="width:126px;height:126px">
    <img src="https://www.google.com/recaptcha/api2/payload?p=…" style="top:0%; left:0%">
    <div class="rc-image-tile-overlay"></div>
  </div>
  <div class="rc-imageselect-checkbox"></div>
</td>
```
* The picture is a **sprite**: one `<img>` per tile, offset by `style="top/left"` inside an
  `overflow:hidden` wrapper. The payload URL is per-tile and **changes when Google replaces a
  picture** → diffing the per-tile `src` between rounds tells you exactly which tile Google
  swapped.
* Selection classes are `rc-imageselect-tileselected` (4×4 dynamic) and
  `rc-imageselect-dynamic-selected` (3×3). Note there is **no hyphen** in `tileselected`; a
  naive `rc-imageselect-tile-selected` regex silently never matches.
* **The blue Yes overlay is NOT a correctness signal** — Google paints it on every tile you
  click, wrong ones included. A round where every unambiguous tile got Yes and the challenge
  still failed means the *set* was wrong (usually incomplete), not that the tiles were wrong.
* Two families: **3×3 static** ("Click verify once there are none left") → on failure Google
  replaces the pictures of the tiles you selected and says *"Please select all matching
  images."*, keeping the selection; **4×4 dynamic** ("If there are none, click skip") → on
  failure it loads a whole new image (payload gains `&id=2`).
* Submit button ids differ: `#rc-button-verify`, `#recaptcha-verify-button`,
  `#recaptcha-next-button` (labelled NEXT/SKIP).
* Clicking an already-selected tile **deselects** it, and the selection **survives** the
  picture refresh → after a refresh your next answer must be the *delta*, not the whole set.

**The two traps that cost the most time:**
1. **The challenge iframe is parked at document y ≈ −9999.** Google positions the `bframe`
   far off-document and repositions it later. Any `scrollIntoView()` on that iframe scrolls
   the page ~10 000 px and shoves the *visible* popup off screen; headless browsers then
   report viewport coordinates of ≈ −9900 and `locator.click()` fails with *"Element is
   outside of the viewport"*. Fix: locate the on-screen iframe, take its
   `getBoundingClientRect()` from the main page, take the tile's `getBoundingClientRect()`
   from inside the frame, and click `iframe.topleft + tile.topleft`. Also pin the iframe with
   `position:fixed` when it is found off-screen.
2. **Tiles are frequently dithered** (per-pixel noise) — that, not misreading, is why a
   round looks wrong. Downscale with `BOX` to ¼ or ⅒, upscale with LANCZOS and apply a median
   filter to recover the picture.

**Judge "select all" sets by *coverage*, not by one pick at a time.** The object usually
**spans tile boundaries** — a traffic light whose housing continues into the tile below, a bus
whose flank fills half a tile. Ground truth counts a tile where the object is only *partly*
visible, so include every tile containing a fragment of the target, not just the tiles where
it is centred.

**Proof:** Any successful state-changing action (account created, login succeeded, form submitted) that completed without a valid CAPTCHA token confirms the bypass.

---

## Vulnerability Classes in This Skill

### 1. Client-Side-Only CAPTCHA Validation
JavaScript hides/disables the submit button until CAPTCHA is solved, but the server never checks the CAPTCHA token. Direct API calls bypass the UI gate entirely.

### 2. CAPTCHA Not Tied to Session or Action
A token solved for login is accepted on the registration endpoint (or any other). The server validates "is this a real CAPTCHA solution?" but not "is this the right solution for THIS action?".

### 3. Single-Use Not Enforced
CAPTCHA tokens (especially reCAPTCHA v2) are meant to be consumed after one use. If the server doesn't revoke them after verification, a single human-solved token becomes reusable for many requests.

### 4. CAPTCHA Added Reactively (Only After N Failures)
Some apps only show CAPTCHA after 3-5 failed login attempts. Before that threshold, no CAPTCHA is required → an attacker can make N-1 attempts per account indefinitely by resetting state between attempts.

### 5. Static or Predictable CAPTCHA
Math CAPTCHAs (`3 + 4 = ?`), simple image CAPTCHAs, or text CAPTCHAs with a finite answer set can be automated. These are custom CAPTCHA implementations, not Google/hCaptcha.

---

## Impact Chain

CAPTCHA bypass alone: **Medium** (enables automation of rate-limited actions)

CAPTCHA bypass + login endpoint = **brute force gate removed** → chain with `hunt-brute-force` → High/Critical

CAPTCHA bypass + registration endpoint = **account farming** → abuse, spam, resource exhaustion

CAPTCHA bypass + password reset = **token flooding** → chain with `hunt-forgot-password`

---

## Related Skills

- **`hunt-brute-force`** — CAPTCHA is often the only rate-limit gate; bypass unlocks brute force
- **`hunt-forgot-password`** — reset endpoints sometimes protected by CAPTCHA only
- **`hunt-race-condition`** — race the CAPTCHA validation window (submit before the token is revoked)
