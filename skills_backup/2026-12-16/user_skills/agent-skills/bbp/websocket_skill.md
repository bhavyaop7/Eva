---
name: websocket_skill
description: WebSocket bug bounty hunting — CSWSH, IDOR, unauth PTY, h2c smuggling, stored XSS via WS broadcast, multi-tenant subscription IDOR. Load when target uses WS/...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# WebSocket Bug Bounty Skill

Full kill chain: discovery → CSWSH → IDOR → injection → race → report. See `README.md` for file map, then load the relevant numbered file by phase.

## Phase loading

| When | Load |
|---|---|
| Just found a WS endpoint or suspect one | `02_where_to_hunt.md` → `01_vuln_classes.md` |
| Unauth testing (no creds) | `03_hunting_methodology.md` (Phase 1) → `05_curl_commands_cheatsheet.md` |
| Authed testing (have account) | `03_hunting_methodology.md` (Phase 3+) → `04_auth_vs_unauth_matrix.md` |
| Two-account IDOR proof | `03_hunting_methodology.md` (Phase 4) → `06_poc_templates.md` |
| Writing the report | `07_report_templates.md` |

## Hard rules (the WS-specific way to break Rule 3)

1. **Read every file in this folder before declaring the WS surface covered.** `02` lists where; `01` lists what; without both you miss classes.
2. **CSWSH check is mandatory on every discovered WS endpoint.** Cross-Site WebSocket Hijacking is the #1 WS bug — origin check missing = HIGH.
3. **IDOR via WS subscription ID is mandatory on every authed WS.** Send sub-id=A as user B; data leak = P1.
4. **h2c smuggling probe is mandatory on every HTTPS host** that also exposes plain HTTP. h2c upgrade to internal admin = CRITICAL.
5. **Auth header check is mandatory** — many WS gateways skip auth middleware that protects the HTTP path. Connect with `wscat -c ws://host/path` and no cookie.

## Pairing with other skills

- Found WS endpoints → **johnwick** `references/web-misc.md` (CSWSH/CORS/origin) + **auth-attacks.md` (JWT/OAuth over WS)
- Found GraphQL subscriptions (`graphql-ws`, `subscriptions-transport-ws`) → **graphunt** skill
- Found IDOR via WS subscription → **idor-ato-hunter** (escalate to ATO chain)
- Race on subscribe/unsubscribe → **race-condition-hunter**
- Payload crafting for injection over WS → **sqli-hunter-agent** / **xss-hunter**

## Completion gate

Per-target WS surface is "covered" only when ALL of:
- [ ] Discovery: WS endpoints enumerated (DOM, JS, headers, CSP, /ws /socket.io /graphql-ws paths)
- [ ] Unauth probe: connect without cookies, log frames
- [ ] CSWSH probe: connect from attacker origin, log frames
- [ ] IDOR probe (with 2 accounts): subscribe as A, send A's sub-id as B
- [ ] Injection probe: SQL/XSS/path traversal/ssti in message bodies
- [ ] Race probe (if subscription/balance/limit flow): 50× parallel
- [ ] h2c smuggling probe (if HTTP+HTTPS both serve)
- [ ] Findings passed 7-Question validation gate before reporting

Quick-start command reference lives in `05_curl_commands_cheatsheet.md`.
Report templates (CSWSH/Unauth/IDOR) in `07_report_templates.md`.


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

**For this skill specifically:** WebSocket upgrades do not carry a cookie jar per handshake in the same way;
open a fresh connection per probe so a prior handshake's session cookie cannot leak into the next.

## General lessons (2026-11-04 - CIAM stateless-identity session)

General, target-agnostic rules distilled from a deep mobile-CIAM hunt. They apply to any programme; the identifiers in the lessons are placeholders.

### L-WS - Long-lived connections usually re-read identity per message

The stateless/steerable pattern (L-STATS) is common on WebSockets and per-message APIs: the
identity rides in the handshake, in the first frame, or in a per-message field, and is re-resolved
on every message rather than pinned to the connection. Test the same entry=A -> continue=B
steering over the socket, and use the per-message echo as the read-out.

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

---

## Realtime-protocol lessons (appended 2026-11-05 — realtime messaging service session)

General rules for any bidirectional realtime service (Ably, PubNub, Pusher, Socket.IO, MQTT).
Identifiers below are placeholders.

### L-RTPROTO — Find the *current* protocol version, and read the frame schema from the SDK source

Realtime protocols version their wire format and **reject old versions**. A client library pinned
to an old version fails with an explicit "protocol version N is no longer supported" error, and
hand-crafted frames using the old schema fail with "unable to parse protocol message". Two
consequences for a hunt:

- A PoC written against an old protocol version **stops reproducing** the moment the vendor ships
  a new one. Before submitting, re-run the PoC and repair it — a stale PoC is read as "not
  reproducible" and gets the whole report closed.
- The version usually appears in the client SDK source (`Defaults.protocolVersion` in a
  TypeScript SDK, a `PROTOCOL_VERSION` constant, a `?v=` query parameter). Read the SDK source,
  not the docs: the docs lag the wire.

### L-RTFRAME — The frame schema is in the SDK's serializer, not in the docs

Most realtime protocols moved from **positional JSON arrays** to **JSON objects** in newer
versions. A frame like `{"action":10,"channel":"X"}` and `[10,"X"]` are the same message in two
different protocol generations, and only one of them parses. Find the serializer function
(`serialize`, `encodeBody`, `toJSON`) and read it. Also enumerate the **action/opcode table** —
the numeric constants and their names — because you will need the exact number for attach,
publish, presence and error frames.

### L-RTSERIAL — Publishing usually needs a monotonically increasing serial per connection

Many realtime protocols require every publish (message *and* presence) to carry a per-connection
sequence number. Omitting it is not a soft validation error: the server kills the connection with
a fatal protocol error. Symptom to recognise: *"message published without msgSerial"*-style
errors, or a connection that dies immediately after the first publish.

### L-RTCURL — `curl` can open a WebSocket but usually cannot drive its frames

`curl -sN wss://...` (curl 8.x) completes the handshake and prints the server's opening frames,
which makes it a fast way to prove "this credential is accepted by the realtime host". But curl's
WebSocket client **does not deliver post-handshake client frames** to the application — a
deliberately malformed frame gets no reply, which is a curl limitation, not a server behaviour.
Any step that needs a client frame must use a real WebSocket client library
(`websocket-client` in Python, `wscat`, `websocat`). Say this explicitly in the report so the
triager does not conclude the frame steps are unreproducible.

### L-RTGRANT — A granted permission is not a working operation

A capability list is what the authorizer *allows*; a second, independent server-side feature
flag can still refuse the operation at execution time (per-resource feature toggles, per-object
flags, protocol-version gates). A common shape: the token carries `message-delete-any` and
`message-update-any`, and the server still answers every mutation attempt with
*"can only update/delete/append on channels with X enabled"*.

The honest reporting rule: **report the grant as a grant, and the executed operation only when
you executed it.** Claiming "attacker can delete any message" from a capability list alone is
overclaiming; claiming "attacker can delete any message" from a *live* mutation is a P1. Record
the grant in an explicit *what the granted capability does not give you* subsection so the
triager can see the boundary was tested rather than missed.

### L-RTMODE — "You did not request mode X" means find how the mode is ENCODED, not guess the field

When a write is refused with an error naming a **mode** ("*client did not request the
OBJECT_PUBLISH mode when attaching*"), the obvious reading of the fix — adding a `"modes":
["OBJECT_PUBLISH"]` array to the ATTACH frame — can be **silently ignored**. In Ably the mode is
a **bit in the frame's `flags` field**: `OBJECT_PUBLISH = 1<<25`, `OBJECT_SUBSCRIBE = 1<<24`,
and the SDK does `attachMsg.encodeModesToFlags(modes)` → `setFlag` → `flags |= flags[MODE]`.
A `"modes": [...]` frame attached fine and was still refused.

Two failed attempts were spent before the SDK source gave the encoding. **Read the client SDK's
transport code to learn the wire format** — it tells you which fields exist at all, and it is
the same source you already need for the frame schema. The server's error message is the
cheapest lead you will get: it usually names the exact mode you must request.

Also note the SDK's own remediation text: *"the server grants only the modes the key or token
capability permits and silently drops the rest on attach"*. So a mode you requested and did not
get is a **capability** answer, not a protocol bug — check the granted flags in the ATTACHED frame
(`flags` minus the non-mode bits) before concluding anything.

### L-RTTRANSPORT — A capability refused over REST may be fully executable over the realtime protocol

In Ably the LiveObjects write is closed over REST on every verb (`405 "method not allowed"`) yet
the same capability **succeeds over the realtime websocket** — and the write is not merely stored,
it is **broadcast to every other subscriber of the channel**. A report that had stopped at the
REST result would have said "granted but not executable" and been wrong.

**So for any capability you are about to call "granted" or "exploitable", try BOTH transports,
and the write as well as the read.** Prove the transport, then prove the verb, then prove the
object-level scope. The three-step chain that flipped the verdict was: REST write → `405`;
realtime frame with no mode → `40165`; realtime frame with the mode **bit** → ACK + broadcast +
readable via REST.

### L-RTIMPERSONATE — The client picks its own identity; check what the server binds

In most realtime protocols the connection's identity (`clientId`, `connectionId`, `uid`) is
supplied by the client, either in the handshake or in the token. Test two distinct questions:

1. **Can you claim an identity that belongs to someone else?** (stealing an existing
   `clientId`/`uid` so the server hands you their queued state, their presence slot, or their
   message stream)
2. **Can you claim a *new* identity and present arbitrary user-facing attributes under it?**
   (a fresh `clientId` carrying a display name, avatar URL or colour of your choosing)

Question 2 is usually possible by design — the client is expected to supply its own label — but
when the service renders that label to other users, it becomes **presence impersonation**: the
attacker appears in the participant list, and in any client UI, as a named participant of the
victim's channel. That is a genuine integrity and spoofing impact, and it is usually reported as
"impersonation / spoofing of other users", not as "account takeover" — the attacker did not
authenticate as the victim. Keep the two claims apart; conflating them is the fastest way to get
a report closed for overclaiming.

### L-RTROTATE — If the endpoint re-issues the credential, "revoke this key" is not a fix

Where a service publishes a short-lived credential from a public route, the route keeps serving a
*different but equally valid* credential after every rotation. Two consequences:

- **The remediation must remove the route, not revoke one key.** Say so explicitly, or the
  triager will close the report with "we rotated the key".
- **An attacker-minted long-lived token outlives the rotation.** If the disclosed secret is a
  signing key, a token minted from it with a long TTL keeps working after the key it came from is
  revoked. Measure the maximum accepted TTL and include it.

### L-RTMINT — Distinguish server-minted tokens from client-signed tokens

Many APIs expose two token-mint shapes on the same path:

- **server-side mint** — the caller passes a *scope* and the server issues a token carrying the
  key's own capability. Nothing to escalate: the caller cannot widen the grant.
- **client-signed** — the caller supplies a `capability` plus a `mac` computed with the key
  secret, and the server verifies the MAC. This is where capability escalation would live.

Identify which shape the endpoint implements *before* testing escalation. Sending a `capability`
to a server-mint endpoint is silently ignored; sending only a `scope` to a client-signed endpoint
may be ignored or may grant the key's full capability.

### L-RTMAC — Read the canonical string from the SDK, byte for byte

A signature-scheme mismatch is silent and costs hours. The canonical string for one real
implementation was:

    keyName + "\n" + ttl + "\n" + capability + "\n" + clientId + "\n" + timestamp + "\n" + nonce + "\n"

Note the **trailing newline**. Without it the MAC is wrong and the server answers "request mac
does not match". Also note the encoding: this one is **standard base64 with padding**, not
base64url. Get both right by reading the SDK's `createTokenRequest` / `mac` helper, and prove
the mint with a live `201` before building anything on top of it.

### L-RTCAPINT — Requested capability is intersected with the key's own

When a client asks for a capability, the server grants the **intersection** with the key's own
capability and rejects an empty intersection with a distinct error ("intersection of key
capabilities and requested token capabilities is empty"). This means a narrow token cannot be
widened by asking for more — good. It also means **the key's own capability is the ceiling**, so
when you are assessing a disclosed key, the question is not "can I request root?" but "what does
this key's own capability already allow?". Assess that by requesting a broad capability from the
key and reading what comes back.

### L-RTUNSUB — Verify the unsubscribe: presence that outlives the socket is a finding

A forged presence entry that is **removed when the socket closes** is a transient impersonation.
A presence entry that **survives** in the channel's presence set and is still served to later
subscribers (and to the REST presence endpoint) is durable — a stronger impact, and one that
survives your own teardown. Check the REST presence view after closing the connection before
writing the report, and report the durability honestly.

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


> Page cut at 24000 characters. The full text is in the sandbox at `/workspace/eva-skills/websocket_skill.md` (83472 characters).
