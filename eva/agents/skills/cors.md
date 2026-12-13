# Skill: CORS misconfiguration

- The API answers a foreign Origin with Access-Control-Allow-Origin set to
  that origin and Access-Control-Allow-Credentials: true.
- Origins to try, one GET each with an Origin header: an unrelated domain,
  null (sandboxed iframes and file pages send it), a look-alike that starts
  or ends with the real domain (target.com.example.com, example-target.com),
  and a subdomain of the target if any subdomain is in scope.
- A check that compares with a weak pattern (unescaped dot, missing end
  anchor) trusts look-alikes: note which pattern you think it uses.
- Preflight: OPTIONS with Access-Control-Request-Method shows which methods
  and headers are allowed; that is information, not a finding by itself.
- It matters only when the response holds private data or a token for a
  logged-in user AND the browser sends that login by itself (cookies). An
  API that only reads an Authorization header cannot be read this way.
- Not a finding: ACAO * (browsers send no login with it), a reflected origin
  on public data, or a fixed trusted origin.
- Deeper guides: kb_search bug_class=cors source=strix-skills; your
  operator's own pack: kb_search bug_class=cors source=user_skills.
