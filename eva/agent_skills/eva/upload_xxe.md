---
name: upload_xxe
description: File upload and XML parsing bugs - stored XSS through SVG or HTML, path and extension tricks, XXE in SVG, Office files and SAML - proven with harmless marker files only.
---

# File uploads and XXE

## Uploads

Map every upload: avatars, attachments, imports (CSV, XLSX, ZIP), document converters. For each,
note where the file is stored, the URL it is served from, the `Content-Type` and
`Content-Disposition` it is served with, and whether that origin is the app's main origin.

- Stored XSS: an SVG with `<script>` or `onload`, an HTML file, or a file whose `Content-Type`
  you control, served inline from the main origin. Prove with `alert(document.domain)` in EVA's
  browser as the victim account (`eva/dom_xss_proof`).
- Extension and type checks: double extensions (`a.png.html`), case, trailing dots or spaces,
  null bytes on old stacks, a valid image header in front of HTML (polyglot), `Content-Type`
  changed in the request.
- Path tricks: `../` in the filename, absolute paths, names that overwrite another user's file
  (only EVA's accounts' files).
- Archives: ZIP entries with `../` (zip slip) or symlinks; prove with a harmless file name and
  remove it.
- Never upload a web shell, an executable, malware samples or anything large. A small marker
  file is the proof.

## XXE

- Anywhere XML is parsed: SOAP and XML APIs, SVG uploads, DOCX, XLSX and PPTX (XML inside a ZIP),
  SAML responses, RSS imports, `Content-Type: application/xml` accepted by a JSON endpoint.
- Start with an internal entity to see if entities expand at all, then an external entity to a
  harmless local file (`file:///etc/hostname`) or, only if the program allows out-of-band, a DNS
  or HTTP callback.
- Blind XXE: error-based (a missing file name echoed in the error) or out-of-band only.
- Never read secrets (`/etc/shadow`, cloud credentials, application keys). `hostname` proves it.
- Billion laughs and other expansion attacks are DoS: note, don't run.

Load `eva/proof_standard` and `eva/report_quality`.
