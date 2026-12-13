# Skill: OAuth, OpenID Connect and SAML

- Flows: authorize -> code -> token. Look at redirect_uri, state, nonce,
  response_type, scope, PKCE, and SAML responses and signatures.
- Checks: redirect_uri accepts other paths or hosts, missing or reusable
  state (login CSRF), code reuse, token leaks through Referer or open
  redirects, implicit flow tokens in URLs, SAML signature wrapping or
  unsigned assertions.
- Use your own test accounts and the browser tool through the gateway. The
  identity provider's host must be in scope or listed as a third party you
  may touch; otherwise stop and note it.
- KB: kb_search bug_class=oauth, tech=saml.
- Deeper guides: kb_search bug_class=oauth source=strix-skills; your
  operator's own pack: kb_search bug_class=oauth source=user_skills.
