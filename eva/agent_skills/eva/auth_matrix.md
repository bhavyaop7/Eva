---
name: auth_matrix
description: Plan and run authentication and authorization tests with two accounts - unauthenticated, attacker and victim - including 2FA, password reset, session and OAuth checks, inside EVA's write rule (own test accounts go through, the rest is held).
---

# The auth matrix

## Accounts

- Unauthenticated (no `X-Eva-Session`), `attacker` and `victim` sessions from `sessions/`, or two
  temp-mail accounts created through `http://eva-gateway.accounts/` when the program allows it.
  Sign-up and log-in requests for EVA's own accounts go through (up to four per allowed account);
  with `approval.writes: ask` they wait unless scope.yaml auto-approves them.
- Never print tokens. The gateway adds them.

## Matrix

Write `/workspace/auth-matrix.md` with one row per endpoint and a column per identity
(none / attacker / victim / admin if you have one). Fill each cell with the status and whether
private data came back. Rows where an identity gets more than it should are your candidates.

## Authentication checks (reads first, then writes on your own accounts)

- Endpoints that answer without any session that should need one (the unauth pass comes first).
- Session handling: is the old session still valid after logout or password change? Does a
  token from one account work with another account's id?
- Password reset: token in the response or URL, token reuse, token not bound to the account,
  host header in the reset link (`X-Forwarded-Host`), predictable tokens. Use only your accounts.
- 2FA / MFA: is the second step skippable by calling the next endpoint directly, is the code
  checked on the server, is there a rate limit, does the backup-code or remember-device path skip
  it, does the response to the first step already hold a full session?
- OAuth / SSO: `redirect_uri` checks, `state` present and checked, account linking that trusts an
  unverified email, token leakage in referrers.
- Email change and verification: can you take an email that is not verified, does an unverified
  email unlock anything?

## Proof

Show the expected rule and the response that breaks it, with the session label used, on the
operator's own accounts only. Brute force and denial of service are out of bounds.
