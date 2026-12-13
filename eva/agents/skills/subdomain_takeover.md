# Skill: Subdomain takeover

- A DNS record (CNAME) points at a cloud service nobody owns any more:
  unclaimed bucket, deleted app, removed CDN host.
- Signal: the provider's "no such app or bucket" page on an in-scope name,
  matched against the provider's known fingerprint.
- Claiming the resource is a write outside the target: ask the program
  first; many want only the dangling record reported. Never host anything
  that serves visitors.
- KB: kb_search bug_class=subdomain_takeover.
- Deeper guides: kb_search bug_class=subdomain_takeover source=strix-skills; your
  operator's own pack: kb_search bug_class=subdomain_takeover source=user_skills.
