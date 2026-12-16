# Skill backup, Dec 16, 2026

A full copy of every skill page EVA shipped before the Opus 5.5 skills update
(repo commit ba7773d on main, the last commit before the update).

- `user_skills/` - your skill pack as EVA shipped it (eva/user_skills)
- `eva/agent_skills/` - EVA's own pages (eva/agent_skills)
- `eva/hunter_skills/` - EVA hunter class notes (eva/agents/skills)
- `eva/hunter_playbook.md` - the hunter playbook (eva/playbook/hunter.md)
- `engine_skills/` - the engine's pages (eva_core/skills, Apache-2.0, see third_party/eva_core/NOTICE.md)

Nothing here is loaded by EVA. To go back to these pages, copy a folder back to
its old place, or take it from that commit: `git checkout ba7773d -- eva/user_skills`.
