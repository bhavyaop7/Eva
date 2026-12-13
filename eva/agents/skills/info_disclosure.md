# Skill: sensitive data exposure

- The question is: does this endpoint hand out private data to someone who
  is not logged in?
- Private: other people's email addresses (more than a contact address),
  personal details, password hashes, API keys, tokens, connection strings,
  internal hostnames with credentials.
- The evidence store masks secret-shaped values as [REDACTED] before you see
  them. A mask in an unauthenticated response is a strong signal. Never try
  to recover or use the value.
- Check that the endpoint is not a catch-all: a made-up sibling path should
  not answer with the same data. The validator does this too.
- Public by design is not a bug: product catalogues, public profiles with a
  display name, version or health endpoints, one support address.
- Deeper guides: kb_search bug_class=info_disclosure source=strix-skills; your
  operator's own pack: kb_search bug_class=info_disclosure source=user_skills.
