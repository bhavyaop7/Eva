# Skill: things that look like bugs and are not

- Public or shared-by-design objects (public documents, product pages,
  public profiles).
- Endpoints that answer 200 for every id, including ids that do not exist.
- The attacker's own data, or data shared with the attacker.
- 2xx responses with an empty or generic body.
- A single support or contact email address.
- Reflection that is escaped, or reflection in JSON.
- Anything you only saw once and cannot replay. The validator replays every
  candidate with controls; a candidate it cannot confirm is rejected, and
  that counts against the run's false-positive rate.
- Deeper guides: kb_search text="counterevidence" source=strix-skills and
  kb_search text="severity calibration" source=strix-skills.
