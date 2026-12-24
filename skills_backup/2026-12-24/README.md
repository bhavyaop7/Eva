# Skills backup, 2026-12-24

EVA's own skill pages as they were at commit bdef104 on main, before the Dec 24 skills upgrade:

- eva/agent_skills/   EVA's pages for the agent team (eva/...) and its run pages
- eva/hunter_skills/  the short pages the classic hunters load (eva/agents/skills)
- eva/hunter_playbook.md

Your own skill pack (eva/user_skills) was not changed on Dec 24, so it is not copied again; its
backup from before the Dec 16 update is in ../2026-12-16/, and every original page is kept in
eva/user_skills/agent-skills-original/. Nothing here is loaded by EVA.

Restore one file: git checkout bdef104 -- <path>
