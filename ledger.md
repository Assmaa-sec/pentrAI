# PentrAI change ledger

Add one dated entry per substantive change set. Group additions, deletions, and implementation updates by outcome. Identify the main affected areas, note migrations or compatibility effects, and record the verification actually performed. Leave routine reads, commands, retries, and minor intermediate edits in Git or task history.

## 2026-12-16 · Assessment feedback and pricing diagnostics

- Recorded both reserved model rates in scan creation audits. Split a worker’s model pricing rejection from a missing model so Activity explains the rate mismatch. Covered the existing pre-execution rejection and credit release with an in-process regression test.
- Distinguished service checks, service outages, and model availability in the assessment form. Kept the workspace readable when the model catalog is unavailable and translated known submission and upload errors. The form handles unreadable responses and retains the draft until the assessment ID is confirmed. An accepted assessment stays identifiable if loading its details fails.
- Labelled partial reports in the dashboard and updated assessment terminology and reservation documentation.
- Verified 176 offline Python tests and 70 subtests, 15 frontend tests, the production web build, a fresh SQLite migration and Alembic schema check, and `git diff --check`. The Python runs supplied the installed `dnspython` 2.9.2 to the project environment because the pinned 2.8.0 was unavailable there. The local `pip check` flagged dependency conflicts involving `mitmproxy` and `pyOpenSSL`. Browser, Docker integration, live provider, and the full Python suite were outside this verification.

## 2026-12-16 · Authorization form feedback

- Showed the authorization scope's 20-character minimum next to the field and explained how to correct a short entry. Verified the trimmed minimum and Save button in Edge without submitting the form. The frontend production build passed.

## 2026-12-16 · CI/CD pipeline

- Added three GitHub Actions workflows in `.github/workflows/`: Fast on every branch push (Python compilation, fast unit tier, frontend tests/type-check/build, automatic PR to the default branch), Merge on pull requests (full backend suite, fresh SQLite migrations, frontend build, Playwright browser E2E, verified-SHA squash auto-merge), and Nightly (full suite, browser E2E, source-review and full HexStrike runner image builds, sandbox fixtures, opt-in Docker integration tests).
- Added `scripts/ci_tests.py` for the fast (147 tests / 34 modules) and full (238 tests) backend tiers, `scripts/ci_e2e_stack.py` for a disposable local control plane, and a Playwright browser suite covering auto-connect, projects, authorization, source assessment submission/cancellation, findings inbox, support tickets, and the developer console sign-in page. The workflows target `github.event.repository.default_branch`; the current remote default is `master`. `CI_PR_TOKEN` is optional for PR creation; without it Merge mode runs through a `workflow_run` fallback.
- Documented setup, branch protection, security boundaries, and local commands in [CI/CD pipeline](docs/CI_CD.md). Preserved the maintainer's concurrent authorization-form feedback change in `web/src/App.tsx` and its ledger entry.
- Verified: fast tier passed (147 tests), full backend suite passed (238 tests, 5 environment-dependent skips), frontend unit tests (15) and production build passed, Playwright E2E passed (6 tests) on isolated local ports, fresh SQLite `alembic upgrade head` and `alembic check` passed, Python compileall passed, and `actionlint` passed for all three workflows. Not verified: GitHub-hosted workflow execution (no remote run or PR created), Docker image builds/sandbox fixture job on GitHub, and required branch-protection settings.

## 2026-12-10 · Developer console

- Added the `/admin` console with readiness, support ticket triage and replies, billing credits, model pricing, and operator audit. Customer workspaces now have a Support view.
- Added migration `m2platformadmin` and CLI account provisioning for separate developer login. Applied model pricing to new credit reservations through the existing catalog.
- Added regression tests for developer access, tenant isolation, ticket updates, idempotent grants, model rates, and session revocation. See the [developer console guide](docs/PLATFORM_ADMIN.md).
- Verified 35 targeted backend tests, 9 frontend tests, the production build, and Alembic migration consistency. Checked sign-in, ticket submission and reply, credit grants, model updates, audit, mobile monitoring, and sign-out in Chromium against a local fixture database.
- Added explicit fixture provisioning for the local developer console. The test account can sign in only on HTTP loopback with local development authentication enabled. Both sign-in and session reuse are rejected over HTTPS.

## 2026-12-10 · Product expansion plan

- Added the [architecture and implementation handoff](docs/PRODUCT_EXPANSION_ARCHITECTURE_PLAN.md) for findings triage, assessment comparisons, repository import, exports, dependency inventory, and team controls. This is a proposal. Application code and the current architecture map are unchanged.

## 2026-12-10 · Findings inbox, baselines, comparison, and SARIF

- Implemented the first product-expansion slice (milestones 0–2) and milestone 4's SARIF download. New tables cover durable project issues, observations, activity, fingerprints, and project baseline settings. Added versioned source metadata on findings (`rule_id`, path, line range, symbol, package identity, verification flag, fingerprint) and explicit report `kind`/`partial_reason`/`coverage`.
- New observations are stored at machine status `detected`; the model's validation conclusions remain in the Markdown and separate evidence references. Historical `validated` rows are unchanged. The collector attaches findings to issues transactionally and records the observation activity.
- Added issue listing/detail/triage/comments with optimistic versions, required reasons for acceptance/dismissal/reopening/resolution, owner-only accepted risk, assignee validation, tenant scoping, and member-removal unassignment. Added project baseline selection, coverage-aware comparison (`new_observation`, `recurring`, `not_observed`, `coverage_unknown`), and SARIF 2.1.0 export for verified source locations.
- Added `scripts/backfill_issues.py` for bounded, restartable historical attachment. Added the dashboard inbox, issue detail/triage panel, baseline comparison panel, and SARIF action in `web/src/IssuesWorkspace.tsx`.
- Dependency checks remain model-driven. Per maintainer direction, PentrAI does not run dependency parsers or scanners over submitted customer code; findings may carry model-reported `package_name`/`package_version`.
- Added a local-only `PENTRAI_LOCAL_CODE_ROOT` mount for `control_plane`, `execution_manager`, and `pentrai_pipeline`, so runner-package changes can be tested without rebuilding the full HexStrike image. Increased runner loop budgets to 12/24, 24/64, and 40/128 (Quick/Standard/Deep) so the full catalog can complete.
- Verification: 229 backend tests passed with 5 environment-dependent skips before the final coverage additions; subsequent targeted issue/comparison/SARIF/backfill/API tests passed. Fresh SQLite migration and `alembic check` passed. Frontend progress/source-archive tests passed (6 + 3) and the production build passed. Backfill attached 13 historical findings idempotently. A live DeepSeek Flash Full review of the uploaded TaskFlow CTF folder completed with 18 findings, all 18 carrying verified paths and fingerprints; 31 project issues existed after backfill, the prior run was set as baseline, comparison returned 18 new observations and 13 coverage-unknown historical rows, and SARIF exported 18 results with 0 omitted. All 25 report/tenant/key/cleanup checks passed.
- Not verified: GitHub App import, team summaries/admission caps, ticket delivery, and a rebuilt production runner image. The live run used the local code mount; the pinned image must be rebuilt in the deployment pipeline. A live comparison with two coverage-bearing runs remains to be exercised.

## 2026-12-10 · Partial reports, cancellation recovery, and review budgets

- Added labelled partial reports when a local source run times out or is cancelled. The report is built only from persisted progress, states that no findings are asserted, and explicitly says the partial run does not establish that the software is secure. Timeout handling creates the report before cleanup; the cancel endpoint creates it immediately for a queued run; the local reaper also covers worker loss. The lease reaper now treats a partial report as a failed run while preserving the report and releasing the unused reservation.
- Preserved the model's recorded conclusion for agent findings. `accept_runner_result` validated a `validated` state but dropped it when constructing the finding draft, so a finding with separate validation evidence was stored as `detected`. The state is now forwarded unchanged; evidence hashes still never promote a finding by themselves.
- Added `PENTRAI_PROFILE_CREDITS_JSON` so operators can raise the per-mode reservation without a code change. The documented 20k/80k/200k defaults are unchanged. The full HexStrike catalog costs roughly 30-50k prompt tokens per turn, so the pilot budget is not sufficient for a longer review.
- Confirmed the local sandbox network policy with the maintainer: local source runs keep Docker bridge outbound access so the unrestricted HexStrike catalog remains usable. A temporary `--network none` probe was run and showed IP and DNS egress blocked with loopback still working, then reverted. Cluster source jobs keep the scoped NetworkPolicy as the production egress boundary.
- Verification: 190 backend tests passed with 5 environment-dependent skips; `git diff --check` passed. An uploaded TaskFlow CTF repository folder was reviewed with DeepSeek Flash in Full mode through the real Docker runner and live provider. The report contained 13 findings and covered the six planted weaknesses (SSTI, eval/pyjail, forgeable role cookie, IDOR, hardcoded credentials, information disclosure). All 25 report, evidence, tenant-isolation, key-absence, and cleanup checks passed. An independent local replay of the repository passed 10/10 behavioral checks for the same weaknesses. A separate queued run cancelled through the API produced a partial report, cleaned the container, and released its reservation. The earlier V4 Pro Full run was cancelled after slow reasoning turns; its stale tool budget was the reason for the configurable reservation.
- Not verified: a live timeout at the full 10/30/60-minute wall clock; the timeout path is covered by a simulated deadline test. Live V4 Pro completion quality and cluster deployment remain separately unverified.

## 2026-12-10 · Model-authored validation conclusions

- Updated `CODEX.md` with the shared local assessment lifecycle, intentional outbound networking, website DNS admission, mode deadlines, and current deployment plan.
- Changed report parsing and result collection to store structured detections without promoting them from distinct evidence hashes. Same-run evidence and the original model-authored Markdown are preserved. Older runner payloads remain accepted, and prior stored reports are unchanged. Updated `architecture.MD` and `ideal.md` to describe this behavior.
- Passed 29 report parser, control-plane API, and PDF export tests in a network-disabled container. The regression test cites an unrelated successful output as validation evidence and confirms that the finding stays detected.

## 2026-12-10 · Networked HexStrike and DNS-verified websites

- Enabled outbound networking in local HexStrike sandboxes while retaining host-side provider calls and credentials. Website admission pins a verified public target IP; cluster target egress controls remain unchanged.
- Routed website-only and source-plus-website assessments through the same local agent and HexStrike harness. Added website support to zero-artifact runner intake, polling, result admission, retries, and the explicit `PENTRAI_DYNAMIC_SCANS_ENABLED` release setting.
- Replaced HTTP well-known proof with DNS TXT proof at `_pentrai-verification.<hostname>`. Added bounded `dnspython==2.8.0` TXT lookup, exact-token verification, origin binding, expiry checks, and worker-admission proof revalidation.
- Updated the dashboard to display the DNS record name, TXT value, verification action, and the same Fast/Medium/Full modes for source and website assessments.
- Passed 187 backend tests with 5 environment-dependent skips, Python compilation, 49 packaged sandbox tests, all 4 real Docker workflows, 9 frontend tests, the frontend production build, and `git diff --check`. Real Docker coverage included source upload, DNS-verified website-only execution, mock model exchange, failure cleanup, and retry. DNS/provider responses and public target resolution were mocked; no external website was contacted.
- No live DNS lookup, live provider request, external website scan, clean from-scratch toolchain rebuild, full native-tool execution sweep, new browser screenshot run, or ACK deployment check was performed.

## 2026-12-10 · Agentic HexStrike assessment harness

- Replaced the customer source-review execution path with the maintainer-confirmed unrestricted HexStrike harness. Starting an authorized local assessment now launches the full runner, HexStrike server, 169 native MCP tools, and PentrAI's `publish_report` tool. The shared job agent selects no fixed checklist and includes the customer's description and snapshot identity in the investigation prompt.
- Added agent-authored Markdown publication with structured findings, reproduction details, same-run evidence requirements, and separate evidence for independently validated findings. Empty reports must state their scope/coverage/budget limitation and must not establish security. Legacy hash-only runner results and historical reports remain readable.
- Moved local source assessments to the full HexStrike image with network-disabled execution, non-root restrictions, dropped capabilities, executable job scratch, signed deadlines, and host-held provider credentials. Cluster source jobs now include the HexStrike sidecar as well as the agent. The direct website release and proof-of-control paths were not opened.
- Included validated findings in PDF counts and renamed the count label to recorded findings. Verified tenant-scoped Markdown, PDF, and DOCX downloads and exact agent Markdown persistence.
- Passed 184 backend tests with 4 environment-dependent skips, Python compilation, 9 frontend tests, the frontend production build, and `git diff --check`. Passed all 42 offline tests against the packaged harness in a network-disabled container and all 3 real Docker integration tests. Coverage included authenticated upload through agent-authored reports, full catalog discovery, actual HexStrike command execution, evidence rejection, independent validation, tenant denial, model re-resolution, all three modes and countdowns, cancellation, retry, cleanup, and all report formats.
- Packaged verification layered the current application code onto the existing full HexStrike tool image; a clean from-scratch rebuild of the complete external toolchain was not run. The real fixture executed `execute_command`/`cat` and verified catalog presence for the other native tools, but did not execute all 169 tools. No live provider request, new browser screenshot run, website-release check, or ACK deployment check was performed. Live provider quality, full external-tool coverage, a clean toolchain rebuild, and ACK readiness remain separately unverified.

## 2026-12-10 · Local review timing and tool boundary

- Raised Fast, Medium, and Full to 10, 30, and 60 minutes. Added each run's signed limit and current countdown to every local model request with a final-minute instruction to return findings from existing evidence.
- Recorded that queued local jobs resolve their selected option against the latest worker catalog while retaining the assessment's mode and recorded credit rates. Documented professional tool operation as a separate human workflow.
- Added an offline fixture proving that the source-review job rejects a model-selected tool outside its MCP catalog without calling the private HexStrike bridge.
- Passed all 34 offline backend tests and the desktop/mobile Chromium fixture. The tests verified the three deadlines in the API, model prompts, and reports, including a decreasing countdown across calls to the mock model.
- Expanded the offline command to 40 passing tests, including private model-gateway behavior and the website authorization gate with a fake proof response. The command now checks kernel-reported network, privileges, mount restrictions, and credential separation before running the suite.
- Added packaged-image verification. Rebuilt the source-review runner from an allowlisted build context and passed all 40 offline tests against its packaged code and entrypoint. Updated the local worker's image tag to the verified build.
- Verified the local credential against DeepSeek's model catalog. The direct endpoint now defaults to DeepSeek Flash when a model is unspecified, and Flash and V4 Pro use the local reasoning adapter. The generic proxy default remains compatible. No live completion or source upload was made.
- The expanded 42-test suite passed against both the checkout and the rebuilt runner image. The local worker tag points to the verified image.
- Verified live DeepSeek Flash at low effort with a two-turn synthetic fixture. The host model client kept the provider key outside the network-disabled sandbox. The fixture checked mock tool selection, reasoning replay, the updated countdown, structured JSON output, and usage metadata.

## December 2026 · Source-review pilot scope

- Recorded Alibaba Cloud ACK as the first deployment target and AWS as deferred. The read-only source-review path and the gated website path are separate customer options.
- Added `scripts/verify_source_review_sandbox.py` and an upload-to-report fixture with mock MCP tools and a mock model endpoint.
- Verified 31 tests inside a non-root, read-only Docker container with loopback-only networking. They covered source intake, real and mock read-only MCP, grant and tenant checks, worker protocol and timeout behavior, evidence validation, and report exports. The application fixtures simulated nested runner launch and cleanup.

## December 2026 · Local source-review modes

- Added Fast, Medium, and Full to the local dashboard with signed runner limits of 5, 15, and 30 minutes. The local model catalog can opt into DeepSeek low, high, and max effort. Other model entries retain provider defaults.
- Added the selected mode and signed runner time limit to new local source reports. Older reports retain their result replay behavior. Existing API profile values and cluster defaults are preserved.
- Verified 33 backend tests in the offline sandbox, including the actual runner subprocess and a mock provider. The frontend production build, nine frontend tests, and synthetic Chromium submission checks passed in network-disabled containers.

## 2026-12-09 · Product direction and HexStrike provenance

- Updated the working guide and target architecture for the small and medium-sized business audience, Fast/Medium/Full effort and duration modes, backend-managed provider selection starting with DeepSeek, and reporting as the first release outcome. Moved remediation to the deferred scope.
- Mapped the upstream HexStrike files to their counterparts in the Git checkout and described the distinction between the source-review image and the gated native engine path.
- Updated the README and linked the older product plans to the current target.
- Verified local document links and whitespace. Thirteen existing tests passed across read-only source MCP, report exports, and the fixture assessment lifecycle. The fixture run used no live provider.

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
