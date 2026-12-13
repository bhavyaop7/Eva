# Skill: Web cache poisoning and deception

- Poisoning: an unkeyed header or parameter (X-Forwarded-Host, X-Original-
  URL) changes a cached response that others get. Deception: a private page
  cached because of a static-looking path (/account/x.css).
- Always use a cache buster parameter so only your own requests see the
  poisoned entry. Never poison a shared, real cache key.
- KB: kb_search bug_class=cache_poisoning.
- Deeper guides: kb_search bug_class=cache_poisoning source=strix-skills; your
  operator's own pack: kb_search bug_class=cache_poisoning source=user_skills.
