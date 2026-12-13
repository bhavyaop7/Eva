# Skill: Insecure deserialization

- Serialized objects in cookies or parameters: Java (rO0), .NET ViewState,
  PHP (O:), Python pickle, YAML loaders.
- Signal only: an error that shows the object is deserialized, or a
  harmless type change. No gadget chains, no code execution.
- KB: kb_search bug_class=deserialization tech=java|dotnet|php|python.
- Deeper guides: kb_search bug_class=deserialization source=strix-skills; your
  operator's own pack: kb_search bug_class=deserialization source=user_skills.
