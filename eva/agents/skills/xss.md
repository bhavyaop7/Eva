# Skill: Cross-site scripting (reflected, stored, DOM)

- Reflected: input comes back in the HTML of the same response. Stored: it
  comes back later to other users. DOM: client JavaScript writes it into the
  page (innerHTML, document.write, location, postMessage handlers).
- Start with a harmless unique marker and see where it lands: HTML body,
  attribute, script block, URL. The context decides the payload.
- Proof is execution, not reflection: a marker that comes back encoded or
  inside a text-only context is not XSS. Stored XSS needs a victim view that
  you own (your second test account), never real users.
- Use alert-free proofs where possible (a DOM change you can see in the
  browser tool) and never send anything that steals cookies or calls out.
- Eva's reflection hunter submits reflected markers on GET only today; the
  rest is reference for you and the browser tool.
- KB: kb_search bug_class=xss, and bug_class=waf_bypass with text xss.
- Deeper guides: kb_search bug_class=xss source=strix-skills; your
  operator's own pack: kb_search bug_class=xss source=user_skills.
