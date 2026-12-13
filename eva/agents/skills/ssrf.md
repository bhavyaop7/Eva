# Skill: SSRF (server-side request forgery)

- The server fetches a URL or host you control: webhooks, URL previews,
  PDF or image renderers, import-from-URL, SSO metadata URLs, proxies.
- Look for parameters named url, uri, link, callback, webhook, feed, image,
  src, dest, host, and for JSON fields holding a URL.
- Safe signal first: a timing or error difference between a reachable and an
  unreachable host, or a fetch of a URL on an in-scope host that the server
  echoes back. An out-of-band callback needs a host the program allows; Eva
  has no callback server of its own.
- Never aim it at cloud metadata, internal admin panels or other people's
  systems unless the program says so in writing. Reading metadata credentials
  is out of bounds on almost every program.
- Not a finding: the fetch only reaches public hosts, or it is the feature
  (a link preview that fetches public pages) with no internal reach shown.
- KB: kb_search bug_class=ssrf, plus tech=aws|gcp|azure for platform notes.
- Deeper guides: kb_search bug_class=ssrf source=strix-skills; your
  operator's own pack: kb_search bug_class=ssrf source=user_skills.
