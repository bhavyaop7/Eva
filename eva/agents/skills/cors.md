# Skill: CORS misconfiguration

- The API answers a foreign Origin with Access-Control-Allow-Origin set to
  that origin and Access-Control-Allow-Credentials: true.
- Check with GET and an Origin header: an unrelated domain, null, a
  subdomain look-alike (target.com.example.com), and a prefix or suffix trick.
- It matters only when the response holds private data for a logged-in user.
- Not a finding: ACAO * without credentials, or reflected origins on public
  data.
- KB: kb_search bug_class=cors.
