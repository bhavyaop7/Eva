---
name: ssrf_proof
description: Find and prove server-side request forgery (URL fetchers, webhooks, imports, PDF and image renderers) safely - blind and full-read, filter bypasses, cloud metadata - without exfiltrating secrets.
---

# SSRF: find it, prove it, stop there

SSRF is a P1 when the server can be made to reach internal services or cloud metadata, and a P2
when it is blind but confirmed. It hides in features, not parameters named `url`.

## Where it hides

- URL inputs: avatar or logo from URL, link previews, "import from URL", RSS, webhooks, oEmbed,
  integrations (Slack, Jira, S3 bucket URL), SSO metadata URLs, SAML or OIDC discovery.
- Renderers: HTML to PDF, screenshots, SVG and image conversion, Office document preview, email
  templates with remote images.
- Indirect: XML (XXE), `Referer` or `Host` used by a backend fetch, open redirects on the target
  that a fetcher follows.
- JavaScript and API schemas name these fields; load `eva/js_batch_mining`.

## Prove it in this order

1. Reach something you control that is in scope, or the out-of-band service only if the
   program's rules allow out-of-band testing (EVA's brief says so). A DNS or HTTP hit with the
   server's IP and user agent is the proof of a blind SSRF.
2. Reach the target itself from inside: `http://127.0.0.1:<port>/`, `http://localhost/`, the
   target's own internal hostnames seen in JS, errors or headers. A different response
   (status, length, timing, an internal banner) for open versus closed ports is the proof.
3. Cloud metadata, only to show it is reachable: request the index path and stop.
   - AWS IMDSv1 `http://169.254.169.254/latest/meta-data/` (list only; IMDSv2 needs a PUT token
     first, which most fetchers can't send, so a refusal there is normal).
   - GCP `http://metadata.google.internal/computeMetadata/v1/` needs `Metadata-Flavor: Google`.
   - Azure `http://169.254.169.254/metadata/instance?api-version=2021-02-01` needs `Metadata: true`.
   Never request credential paths (`iam/security-credentials/<role>`, service-account tokens).
   Showing the index proves the impact; reading keys makes it an incident.

## Filter bypasses (the target's filter, never EVA's gateway)

- IP forms: `127.1`, `0`, `0.0.0.0`, `2130706433`, `0x7f000001`, `017700000001`, `[::1]`,
  `[::ffff:127.0.0.1]`, `127.0.0.1.nip.io`-style DNS names that resolve to internal addresses.
- Parser confusion: `http://allowed.example@127.0.0.1/`, `http://127.0.0.1#@allowed.example/`,
  `http://allowed.example.127.0.0.1.nip.io/`, mixed case and trailing dots, backslashes.
- Redirects: an in-scope open redirect that points inside; 30x chains the fetcher follows.
- DNS rebinding and protocol tricks (`gopher://`, `file://`, `dict://`): note as leads, test only
  `file:///etc/hostname`-style reads when the program allows it.
- See `eva/waf_bypass_encoding` for encodings.

## Not a finding on its own

- The fetch reaches only public internet hosts and returns nothing sensitive (often by design).
- A DNS hit from a mail scanner or link preview bot that doesn't come from the app's servers.
- An open redirect alone (it is a step in a chain; see `eva chains`).

Report the request, the proof response or out-of-band hit with its time and source IP, and what
an attacker reaches next. Load `eva/proof_standard` and `eva/report_quality`.
