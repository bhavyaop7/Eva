# Skill: Mass assignment

- The API binds every field you send: role, is_admin, owner_id, price,
  verified, balance.
- Read the objects the API returns (GET) to learn field names, then send one
  extra field in an update to your own object and read it back.
- Updates are PUT or PATCH. They go through on your own test accounts'
  objects by default and are held (`held:`) on anything else. Use your own
  accounts and read the object back to prove the field stuck.
- KB: kb_search bug_class=mass_assignment.
- Deeper guides: kb_search bug_class=mass_assignment source=core-skills; your
  operator's own pack: kb_search bug_class=mass_assignment source=user_skills.
