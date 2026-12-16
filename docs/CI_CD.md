# CI/CD pipeline

PentrAI uses three GitHub Actions workflows in `.github/workflows/`:

| Mode | Workflow | Trigger | Target duration | What runs |
| --- | --- | --- | --- | --- |
| Fast | `ci-fast.yml` | Every push to any branch | 1-2 minutes | Python compilation, whitespace check, 147-test fast backend unit tier (34 modules), frontend unit tests, TypeScript check, and production build. On a feature branch, opens a pull request to the repository default branch when it passes. |
| Merge | `ci-merge.yml` | Pull request opened/updated for the default branch; Fast workflow completion when the pull request was opened with `GITHUB_TOKEN` | About 10 minutes maximum | Complete backend unittest suite (238 tests), fresh SQLite `alembic upgrade head` and `alembic check`, frontend unit tests/build, and Chromium browser E2E. Squash-merges and deletes the branch when every check is green. |
| Nightly | `ci-nightly.yml` | Daily at 02:00 UTC and manual `workflow_dispatch` | About 1 hour maximum | Full backend suite and migrations, frontend tests/build, browser E2E, source-review container smoke test, full HexStrike runner image build, offline fixture suite in the restricted container, and opt-in Docker integration tests. |

The workflows target `github.event.repository.default_branch` rather than a
hard-coded branch name. The repository's current default branch on GitHub is
`master`; if it is renamed to `main`, the workflows follow automatically.

## Setup on GitHub

1. **Allow pull requests.** Use one of these options:
   - **Recommended:** create a fine-grained personal access token for this
     repository with `Contents: Read and write` and `Pull requests: Read and
     write` (Metadata read is automatic), and save it as the repository secret
     `CI_PR_TOKEN` (`Settings > Secrets and variables > Actions`). Pull requests
     created with this token trigger the `pull_request` workflow normally.
   - Or enable `Allow GitHub Actions to create and approve pull requests` under
     `Settings > Actions > General` and leave `CI_PR_TOKEN` unset. The Fast
     workflow then uses `GITHUB_TOKEN` to open the PR, and Merge mode is
     triggered by the `workflow_run` fallback after the Fast workflow succeeds.
2. **Branch protection.** If the default branch is protected:
   - Do not require human approvals; the pipeline merges automatically only
     after the extended tests pass.
   - With `CI_PR_TOKEN`, required status checks can be the merge-mode jobs
     (`Extended backend tests and migrations`, `Frontend tests and production
     build`, `Browser E2E`). With the `GITHUB_TOKEN` fallback, the tests run in a
     `workflow_run` context rather than attached to the PR head, so required
     status checks should not be enabled for that route.
3. **Fork pull requests** are skipped by Merge mode and never receive write
   permissions or secrets.
4. No model provider key, Docker credential, or ACK configuration is required
   for these workflows. Browser and Docker tests use synthetic fixtures and a
   local fake provider endpoint.

## What each tier runs

### Fast (`ci-fast.yml`)

- `backend-fast`: `python -m compileall` over product packages and tests,
  `git diff-tree --check`, and `python scripts/ci_tests.py fast`. The fast tier
  is the curated pure-unit set; slow subprocess, Docker, migration, and
  integration modules are excluded.
- `frontend-fast`: `npm ci --prefix web`, `npm --prefix web test`, and
  `npm --prefix web run build` (`tsc --noEmit` plus Vite production build).
- `open-pr`: after both fast jobs pass on a non-default branch, creates a pull
  request targeting the default branch or reuses an existing open one. The PR
  body carries the `<!-- pentrai-ci-autopr -->` marker used by the fallback
  trigger.

### Merge (`ci-merge.yml`)

- `backend_extended`: complete backend test suite through
  `python scripts/ci_tests.py full`, plus a fresh SQLite migration upgrade and
  drift check with `alembic upgrade head` / `alembic check`.
- `frontend_extended`: frontend unit tests, TypeScript check, and production
  build.
- `browser_e2e`: builds the web app, installs Chromium, and runs the Playwright
  suite in `web/e2e/` against a disposable local control plane
  (`scripts/ci_e2e_stack.py`) with real SQLite migrations, bootstrap, local
  worker heartbeat, and the built frontend. It covers auto-connect, project
  creation, organization assessment authorization, source assessment upload
  and cancellation, findings inbox, support ticket creation, and the developer
  console sign-in page.
- `auto_merge`: verifies the PR is still open, non-draft, targets the default
  branch, and still has the exact tested commit SHA; refuses conflicts; then
  runs `gh pr merge --squash --delete-branch`. If a new commit arrives while
  tests run, the old run does not merge it.

### Nightly (`ci-nightly.yml`)

- Full backend suite and SQLite migration upgrade/check.
- Frontend unit tests, TypeScript check, production build, and Playwright
  browser E2E.
- Builds `runner/Dockerfile.source-review` and smoke-tests the restricted
  container (non-root UID 10001, read-only root, dropped capabilities,
  no-new-privileges, no provider keys).
- Builds the full `runner/Dockerfile` HexStrike runner image, runs
  `scripts/verify_source_review_sandbox.py --image pentrai/hexstrike-runner:local`
  inside the restricted container, and runs the opt-in
  `tests.test_local_hexstrike_docker` integration workflows against the local
  image. The full image build is intentionally the heavy part of the hour.

The nightly workflow does not contact a live model provider, scan external
websites, or deploy to ACK.

## Local commands

From the repository root:

```powershell
# Fast tier
python -m compileall -q control_plane execution_manager pentrai_pipeline runner scripts tests
python scripts/ci_tests.py fast
npm --prefix web test
npm --prefix web run build

# Merge tier backend and migrations
python scripts/ci_tests.py full
$env:PENTRAI_DATABASE_URL = 'sqlite+pysqlite:///.tmp/ci-local.db'
Remove-Item .tmp\ci-local.db -ErrorAction SilentlyContinue
python -m alembic upgrade head
python -m alembic check
Remove-Item Env:PENTRAI_DATABASE_URL

# Full browser E2E (first time: npx --prefix web playwright install chromium)
npm --prefix web run test:e2e
```

The browser E2E defaults to API port `8765` and web port `5173`, matching
`web/vite.config.ts`. If a local dev server is already using those ports, point
the suite at isolated ports without touching the running server:

```powershell
$env:PENTRAI_E2E_PORT = '8876'
$env:PENTRAI_E2E_API_ORIGIN = 'http://127.0.0.1:8876'
$env:PENTRAI_E2E_WEB_PORT = '5174'
npm --prefix web run test:e2e
Remove-Item Env:PENTRAI_E2E_PORT,Env:PENTRAI_E2E_API_ORIGIN,Env:PENTRAI_E2E_WEB_PORT
```

The stack script wipes and recreates only `.tmp/e2e-browser/` before each run
(ignored by Git). Playwright is configured with `reuseExistingServer: false`
so it never connects to an unrelated local server.
