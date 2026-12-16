# Agent instructions for PentrAI

Read `CODEX.md` in full before working in this repository and follow its mandatory workflow and security rules.

## Mandatory grilling for development

Use the installed `grilling` skill before starting any development task in this repository. Read its `SKILL.md`, resolve factual questions from the repository, and use the skill to confirm the goal, behavioral decisions, and acceptance criteria with the maintainer before implementing. Also follow the separate Grill Me scope-confirmation requirement in `CODEX.md` when it applies.

## Local manual E2E startup

Before reporting the workspace ready for full manual E2E testing, verify worker readiness and check both source and website assessment availability through `/v1/capabilities`. If either is unavailable, report which tests are blocked. Treat organization authorization as a separate check.

## Repository records

Update [ledger.md](ledger.md) after substantive repository changes. Group additions, removals, and implementation updates by outcome. Update [architecture.MD](architecture.MD) when the actual execution paths or their status change. Record changes to the intended architecture and behavior in [ideal.md](ideal.md) after the maintainer confirms them.

## Mandatory UI skills

For every UI design or implementation task in this repository, use all three installed Codex skills:

1. `interface-design` — establish the product-specific visual direction, hierarchy, and design-system decisions.
2. `vercel-react-best-practices` — apply its React guidance while writing, reviewing, or refactoring UI code.
3. `web-design-guidelines` — review the resulting interface for usability, accessibility, and web design issues.

Read each skill's `SKILL.md` before the relevant work. Apply the three skills together for new UI, changes to existing UI, and UI reviews; do not treat any one as a substitute for the others. Report any skill that could not be used and why.
