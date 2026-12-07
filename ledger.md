# PentrAI change ledger

Add one dated entry per substantive change set. Group additions, deletions, and implementation updates by outcome. Identify the main affected areas, note migrations or compatibility effects, and record the verification actually performed. Leave routine reads, commands, retries, and minor intermediate edits in Git or task history.

## 2026-12-07 · Repository records and development workflow

- Updated [AGENTS.md](AGENTS.md) to require the `grilling` skill before development and keep the repository records current.
- Added this ledger, the [current architecture map](architecture.MD), and the [target architecture and behavior](ideal.md).
- Verification covered Markdown paths, local links, and whitespace. This change set consists of documentation and workflow instructions.

## December 2026 · Source review and static backend retirement

Working-tree changes at the time this ledger was created. The `docs/ASSESSMENT_BACKEND_CHANGE_LEDGER.md` has the detailed file history and prior verification.

- **Added** the source picker for pasted text, files, folders, and ZIPs, a shared ZIP intake module, a bounded source-review MCP server and runner image, and regression tests for intake, evidence, retirement, and browser-side archive packaging.
- **Removed** the `local_static` product backend, its worker and orchestration adapter, its private scanner/report modules, and backend-specific tests. The migration closes eligible unfinished scans and revokes their grants. Tenant-scoped historical reports and outstanding cleanup ownership are preserved.
- **Updated** assessment routing, model and authorization checks, credit reservations, progress, source result provenance, and reports. Moved ZIP handling and standalone dependency analysis to `pentrai_pipeline/`. Local and cluster source-only jobs now use bounded source review.
- **Prior verification** recorded 175 passing Python tests with Docker integration enabled, nine frontend tests, the production web build, a fresh SQLite schema check, and Chromium checks using fixture API routes. Model calls used a fixture.

## Committed baseline · Through `44364ac`

- `5ddf422` introduced the product baseline. `42473e0` added assessment health and stale-job handling. `9b27798` added staged progress and activity recovery. `44364ac` revised PDF rendering.
- See the [assessment lifecycle handover](docs/HANDOVER_2026-11-17.md) and [PDF handover](docs/HANDOVER_2026-11-22.md) for details.
