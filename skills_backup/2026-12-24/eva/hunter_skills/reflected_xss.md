# Skill: reflected input (XSS markers)

- Use a plain marker with a harmless tag: eva1234<b>, sent URL-encoded as
  eva1234%3Cb%3E. Never a script, never an event handler.
- Reflected raw in a text/html response: a candidate.
- Reflected as &lt;b&gt;: escaped, disproved.
- Reflected in JSON (application/json): not an HTML page; not this bug.
- Name the parameter in submit_candidate. The validator sends its own fresh
  marker and checks the content type, so a stale or cached reflection does
  not count.
- GET first. A POST form is fine on your own account's session; the
  finding's proof still needs a replayable request.
- Deeper guides: kb_search bug_class=reflected_xss source=core-skills; your
  operator's own pack: kb_search bug_class=reflected_xss source=user_skills.
