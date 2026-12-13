# Skill: Server-side template injection

- Input lands inside a template: names in emails, preview fields, error
  pages, PDF and invoice generators, marketing text editors.
- First find where the input lands: send a plain marker word and note the
  text just before it. A computed result counts only if it lands in that
  same place, in a 200 response.
- Math probes with unusual numbers (not 7*7, which pages print anyway):
  {{a*b}}, ${a*b}, <%= a*b %>, #{a*b}, *{a*b}. A second probe with fresh
  numbers confirms it; then the same a*b without template syntax must NOT
  be computed (a calculator page is not SSTI).
- A 403, 500 or 502 is not a verdict: a filter or crash says nothing either
  way. Note it and move on.
- Stop at evaluation. No file reads, no command execution, no config dumps,
  no object walking.
- Not a finding: the probe comes back unchanged, escaped, or evaluated only
  in the browser (AngularJS or Vue in the page is XSS, not SSTI).
- Deeper guides: kb_search bug_class=ssti source=strix-skills (engines and
  syntax); your operator's own pack: source=user_skills.
