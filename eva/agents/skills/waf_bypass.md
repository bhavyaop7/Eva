# Skill: Filter and WAF bypass

- A filter blocks a payload you have reason to try. Bypass ideas: other
  encodings (URL, double URL, unicode, HTML entities), case changes, other
  HTTP methods or content types, parameter pollution, splitting across
  parameters, alternative syntax for the same effect.
- Bypassing a WAF does not widen what you may do: the scope gate, rate
  limits and program rules still apply to every try, and many programs ask
  you not to hammer their WAF. Keep tries few and deliberate.
- A blocked request is a result, not a failure to route around with another
  host or a direct IP. Eva refuses out-of-scope hosts and IPs anyway.
- KB: kb_search bug_class=waf_bypass, plus the class you are testing.
- Deeper guides: kb_search bug_class=waf_bypass source=strix-skills; your
  operator's own pack: kb_search bug_class=waf_bypass source=user_skills.
