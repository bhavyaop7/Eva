# Skill: IDOR and BOLA

- An IDOR is the attacker getting an object that belongs to the victim, by
  changing an id. Prove ownership first: fetch the object as the victim (the
  baseline), then as the attacker, and compare with diff_identity.
- Where to find victim ids: the victim's own listings, accounts.yaml
  (`read_recon accounts`), ids in the victim's responses.
- Strong signals: the attacker's response equals the victim's own response
  for the victim's object; it holds the victim's email, address or private
  fields.
- Not an IDOR: the object is public (also served without a login), it is
  shared with the attacker (it is in the attacker's own listing), or the
  endpoint answers the same for an id that does not exist.
- Ids can hide in paths, query strings and JSON bodies. Numeric, UUID and
  hex ids all count. Prove with reads (the proof replays as GET, HEAD or OPTIONS). Writing to
  the victim's object works only when the victim is EVA's own test account;
  any other write is held, so note it as a lead.
- Deeper guides: kb_search bug_class=idor source=core-skills; your
  operator's own pack: kb_search bug_class=idor source=user_skills.
