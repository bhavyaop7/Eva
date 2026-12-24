---
name: business_logic
description: Hunt business logic flaws - prices, quantities, coupons, credits, limits, plan quotas, workflow steps out of order, one-time actions used twice - with EVA's two test accounts and no real money.
---

# Business logic hunting

Scanners and most AI hunters look for payloads. Business logic bugs have no payload: the app does
exactly what it was told, in an order or with values its makers never expected. They are rarely
duplicates, and the ones that move money, bypass a paid plan or act on another account are P1/P2.

## Rules that do not bend

- Only EVA's own test accounts and the objects they made. Writes on anything else are held by the
  gateway (`held:`); note them as leads.
- Never pay real money, never use a real card, never trigger a real payout, transfer, shipment or
  gift card delivery. Use the program's test or sandbox payment mode only if the brief says it
  exists. Stop at the step before money moves and prove the flaw from what the server accepted
  (the total it computed, the order it created in a pending state, the credit it granted).
- Small values and few requests. A race test is a burst of about 5 to 20 requests on your own
  object, never a flood. Stop on 429.
- Undo what you can: cancel the pending order, remove the coupon, delete the test object.

## 1. Map the money and the limits first (reads)

Write `/workspace/flows.md` before you test anything. For each flow, list the steps, the request
at each step, which values come from the client, and what the server should enforce.

- Money: prices, totals, tax, shipping, currency, discounts, credits, wallet balance, refunds,
  payouts, referral rewards, loyalty points.
- Quantities and limits: cart quantity, seats, team members, API quota, storage, file count,
  free-trial length, one-per-user offers, rate limits on sign-up, OTP and invites.
- State: order status, subscription tier, email or phone verified, KYC done, invite accepted,
  account suspended or deleted, 2FA on.
- Ownership: which ids bind an object to a user, a team or a cart, and where they are sent from.

The JavaScript bundles and the API schema (OpenAPI, GraphQL) usually name fields the UI never
shows (`price`, `discount`, `plan`, `trial_days`, `is_paid`, `status`). Load `eva/js_batch_mining`.

## 2. Tests that find P1/P2 logic bugs

Value tampering (one change at a time, on your own cart or object):
- Negative, zero, fractional and huge numbers: `quantity=-1`, `0`, `0.01`, `1e9`, `2147483648`.
- A price, total or discount field sent by the client: lower it, or send it where the UI doesn't.
- Currency or unit mismatch: pay in one currency, get credited in another; rounding on many tiny
  items (`0.004` each).
- Duplicate parameters and arrays (`coupon=A&coupon=A`, `{"items":[x,x]}`), and fields from
  another product added to this cart.

Coupons, credits and one-time actions:
- Apply the same coupon twice, after removing and re-adding it, on two carts, after expiry, or
  one meant for a different product, tier or region.
- Stack offers the UI says can't be stacked.
- Use a one-time token, invite, reset link, gift code or referral twice, or after it was used.
- Refund, cancel or downgrade, then check whether the credit, feature or item stays.

Workflow order:
- Skip a step: call the final step directly (confirm order, activate plan, mark verified) without
  the step before it (payment, email verification, approval).
- Repeat a step, go back a step, or change the cart after the price was locked.
- Act on an object in a state that should forbid it: edit a submitted order, cancel a shipped one,
  use a feature while the trial is over or the account is suspended.

Plan and quota bypass:
- Call a paid feature's API directly from a free account. Exceed a seat, project or storage limit
  through the API, through import, or through a second route (GraphQL, mobile API, older version).
- Start a second free trial with the same account, a changed email case, or a `+tag` address.

Cross-account binding (attacker and victim are both EVA's accounts):
- Apply the attacker's coupon or credit to the victim's cart, accept the victim's invite as the
  attacker, transfer an object between teams by changing a team id, add yourself to a team you
  were only invited to view.

Race windows (on your own object only, small bursts):
- Redeem one coupon, gift code or balance in parallel; accept one invite in parallel; withdraw
  credits in parallel. Count how many succeed. Your pages `bbp/hunt_race_condition` and `bbp/race_condition_hunter`, and the
  knowledge base `class=race_condition`, have more.

## 3. Prove it

- Show the expected rule (from the UI, the docs, the terms or the other path that enforces it),
  then the request that broke it and the server's answer that proves the effect (a total, a
  balance, a feature now on, an object now in the wrong state), each with its evidence id.
- Give the impact in money or access: "a free account gets the Pro export", "a 100% discount on
  any order", "each coupon can be used 8 times by sending them together".
- Re-run from a clean state once. A logic bug that happens once in ten tries is still a finding
  if you show the count, but say so.
- Your page `bbp/hunt_business_logic` has more cases from real reports.
- Load `eva/proof_standard` and `eva/report_quality` before you report.

## Not a finding on its own

- A client-side check that the server still enforces.
- A price change that the server recalculates before payment.
- Limits that only matter to the attacker's own account with no gain (sending yourself 1,000
  invites to yourself), unless it costs the company money or reaches other users.
- Anything that needed a real payment to prove; stop and note it for the operator instead.
