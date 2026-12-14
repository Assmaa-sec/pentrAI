# Assessment backend change ledger

The development-only `local_static` application backend was retired. The API
uses the existing native runner modes for new assessments. Historical findings
and reports remain available to authorized users. The standalone pipeline CLI
still has its dependency-analysis code, and the runner still validates ZIP
archives before extraction.

## Additions and moves

| Path | Change |
| --- | --- |
| `control_plane/migrations/versions/7b514f2ce9a1_retire_local_static_scans.py` | Closed unfinished retired scans without an outstanding cleanup lease and revoked their grants. Preserved reports, other scans, and cleanup ownership. |
| `pentrai_pipeline/source_intake.py` | Moved validated ZIP inspection and extraction from `static_worker/intake.py`. |
| `pentrai_pipeline/dependencies/__init__.py` | Added the package for standalone dependency analysis. |
| `pentrai_pipeline/dependencies/osv.py` | Moved the pinned offline OSV adapter from `static_worker/osv.py`. |
| `pentrai_pipeline/dependencies/sbom.py` | Moved SBOM assembly from `static_worker/sbom.py` and updated the intake import. |
| `pentrai_pipeline/dependencies/sca.py` | Moved OSV result normalization from `static_worker/sca.py`. |
| `tests/test_source_intake.py` | Renamed the shared ZIP intake tests from `tests/test_static_intake.py`. |
| `tests/test_dependency_analysis.py` | Renamed the independent dependency-analysis tests from `tests/test_static_sca.py`. |
| `tests/test_retire_local_static_migration.py` | Verified eligible scans close and their grants are revoked while preserving native scans, history, reports, and outstanding leases. |
| `docs/ASSESSMENT_BACKEND_CHANGE_LEDGER.md` | Added this review ledger. |

## Modifications

| Path | Change |
| --- | --- |
| `.dockerignore` | Removed the old package from the build context allowlist. |
| `control_plane/app.py` | Removed static backend selection and per-scan attestation, simplified capability reporting, and exposed retry support for active backends. |
| `control_plane/assessment_progress.py` | Updated progress for retired scans and removed old worker-specific branches. |
| `control_plane/credits.py` | Limited new reservations to active execution backends. |
| `control_plane/models.py` | Centralized the supported execution backend values. |
| `control_plane/scan_creation.py` | Restricted new scans to native backends with organization authorization and model and credit checks. |
| `control_plane/settings.py` | Removed the retired worker's settings and environment flag. |
| `docs/LOCAL_PRODUCT_TESTING.md` | Removed retired commands and documented portable assessment wiring checks. |
| `execution_manager/stage_source.py` | Switched staging to shared ZIP intake. |
| `managed_templates/classifier.py` | Updated the source inventory import. |
| `pentrai_pipeline/stages/analyze_sca.py` | Updated CLI dependency analysis imports. |
| `pyproject.toml` | Removed the retired package from distribution discovery. |
| `runner/Dockerfile` | Removed the retired package copy. The existing pipeline package copy includes shared intake. |
| `tests/test_assessment_progress.py` | Used an active native scan state in the phase progress fixture. |
| `tests/test_control_plane_api.py` | Exercised native readiness and authorization, retirement behavior, and tenant-scoped historical report reads. |
| `tests/test_control_plane_app.py` | Replaced retired settings cases with local native mode constraints. |
| `tests/test_local_hexstrike_docker.py` | Removed the deleted setting and request field from integration setup. |
| `tests/test_managed_flask_classifier.py` | Updated the shared source inventory import. |
| `tests/test_offline_osv_adapter.py` | Preserved integration coverage of the independent CLI dependency components. |
| `tests/test_stage_source.py` | Updated the shared intake error import. |
| `tests/test_upload_grants.py` | Updated scan creation calls for organization-level authorization. |
| `tests/test_web_targets.py` | Updated scan creation calls for the native API. |
| `web/src/App.tsx` | Unified submission around runner availability, model selection, and organization authorization. Added ZIP removal, workspace draft isolation, current-target proof checks, and retired-scan retry visibility. |
| `web/src/api.ts` | Added the scan detail retry support field to the client contract. |
| `web/src/styles.css` | Updated assessment form spacing, archive removal, and source-file feedback. |

## Deletions

| Path | Reason |
| --- | --- |
| `control_plane/local_worker.py` | Retired worker entry point. |
| `control_plane/local_static_run.py` | Retired orchestration and persistence adapter. |
| `static_worker/__init__.py` | Removed the retired package. |
| `static_worker/report.py` | Report generator exclusive to the retired backend. Historical reports were already persisted as Markdown. |
| `static_worker/sast.py` | Source checks exclusive to the retired backend. |
| `static_worker/worker.py` | Workflow exclusive to the retired backend. |
| `tests/test_local_product_e2e.py` | Integration test exclusive to the retired backend. |
| `tests/test_local_static_run.py` | Worker tests exclusive to the retired backend. |
| `tests/test_static_report.py` | Report-generation tests exclusive to the retired backend. |
| `tests/test_static_worker.py` | Scanner workflow tests exclusive to the retired backend. |

The former paths for moved files are listed in the additions and moves table.

## Retirement verification

- Python discovery ran 165 tests. 162 passed and three opt-in Docker integration
  tests were skipped. The passing suite includes the portable upload-to-report
  fixture, history migration, and tenant-bound report access.
- Python compilation and `git diff --check` passed.
- The restarted loopback API passed a fresh SQLite upgrade and schema check.
  The Vite proxy returned healthy status and the two current capability fields.
  The smoke instance used `.tmp/backend-retirement-smoke-0e458397/` with both
  runner modes disabled.
- The dashboard production build and six progress tests passed. A Chromium
  browser test used the actual Vite dashboard and simulated API responses to
  check validation, model and depth selection, the request payload, workspace
  draft isolation, archived retry visibility, report display, and mobile sizing.
- The ignored interactive review is `.tmp/source-assessment-review.html`. Its
  controls, direct edit, comments, and export were verified in Chromium. The
  browser session logs were moved into `.tmp` as
  `console-2026-12-04T14-15-53-161Z.log`, `console-2026-12-04T14-17-52-866Z.log`,
  and `console-2026-12-04T14-19-44-023Z.log`.

The retirement checks used controlled fixtures. Historical report access and
the retirement rules remain part of the provider-free source architecture.

## Provider-free source review

| Path | Change |
| --- | --- |
| `.dockerignore` | Added the source-review Dockerfile and entry point to the build context. |
| `control_plane/hexstrike_findings.py` | Recorded provenance for evidence verified through source review and kept existing legacy finding labels. |
| `control_plane/local_hexstrike_worker.py` | Restricted local runs to the separate source review image and source-only scope. Updated the fixture model and sized the no-execute scratch mount for compressed plus expanded input. |
| `control_plane/report_pdf.py` | Rendered source-review coverage and evidence and labelled the source report cover. |
| `control_plane/runner_results.py` | Validated evidence tool names for new source results and persisted source-specific coverage and provenance. Preserved replay of reports produced with the earlier header. |
| `docs/LOCAL_PRODUCT_TESTING.md` | Updated local build, input, runner, and provider-free verification instructions. |
| `execution_manager/job_agent.py` | Routed source-only jobs to bounded MCP and described the submitted source and scope to the model. |
| `execution_manager/workload.py` | Removed the legacy sidecar and bridge from source-only cluster workloads. |
| `pentrai_pipeline/agents/hexstrike_findings.py` | Described the assessment-specific tools in the findings instruction. |
| `pentrai_pipeline/agents/hexstrike_mcp.py` | Added a source-review stdio client sharing the existing MCP session transport. |
| `pentrai_pipeline/source_intake.py` | Aligned staged paths with the source inventory and rejected raw ZIP member names with control characters or an evaluator answer-key path. |
| `pentrai_pipeline/source_review_mcp.py` | Added read-only staged-file listing, UTF-8 text reads, and literal search, with bounded output, long-line continuation, and stable Windows identity checks. |
| `runner/Dockerfile.source-review` | Added the dedicated container without the legacy server or bridge. |
| `runner/assessment_smoke.py` | Updated the source fixture smoke test to use the bounded source tools. |
| `runner/local_assessment.py` | Routed local source execution through the bounded tool session. |
| `tests/test_assessment_wiring.py` | Used real stdio MCP, a loopback model fixture, and simulated Docker to test report and evidence handling. |
| `tests/test_control_plane_api.py` | Verified source report wording and replay of old report digests. |
| `tests/test_local_assessment_health.py` | Updated worker image readiness fixtures. |
| `tests/test_local_assessment_pipes.py` | Updated the image in subprocess protocol regression tests. |
| `tests/test_local_assessment_protocol.py` | Verified local rejection of the legacy image and website scope before launch. |
| `tests/test_local_hexstrike_docker.py` | Updated real Docker fixture tests for bounded MCP, sanitized model failure, and retry. |
| `tests/test_report_exports.py` | Added source report cover, overview, and finding pagination checks. |
| `tests/test_runner_leases.py` | Verified that source workloads omit the legacy sidecar and that lease-bound source evidence retains its provenance. |
| `tests/test_source_intake.py` | Added coverage for controlled path length and unsafe characters. |
| `tests/test_source_review_mcp.py` | Added real stdio, containment, pagination, and unsupported content tests. |
| `web/src/App.tsx` | Integrated the source inputs with verified upload, guarded the new methods as source-only, and added source review finding provenance. |
| `web/src/SourcePicker.tsx` | Added source methods and retained drafts across method switches. |
| `web/src/sourceArchive.ts` | Added bounded ZIP creation for text, file lists, and folder snapshots with matching path limits. |
| `web/src/styles.css` | Styled source inputs, the locked form during upload, and responsive controls. |
| `web/tests/sourceArchive.test.mjs` | Verified ZIP structure, names, bytes, and archive limits. |

The updated interactive preview remains `.tmp/source-assessment-review.html`.
The source intake browser logs under `.tmp` are
`console-2026-12-04T14-33-41-137Z.log`, `console-2026-12-05T01-28-32-045Z.log`,
`console-2026-12-05T01-29-57-014Z.log`, and `console-2026-12-05T01-31-10-751Z.log`.
The existing MCP runner extra was installed in the local `pentrai-env` for
stdio integration tests. No provider credentials or external model calls were
used.

### Source review verification

- Final Python discovery passed all 175 tests with Docker integration enabled.
  The fresh SQLite schema check and `git diff --check` passed. The ledger covers
  all 73 changed repository paths across both stages of work.
- The restricted source image built as `pentrai/source-review-runner:local`.
  Docker exercised a known source finding, a loopback model exchange, and
  cleanup and retry after a sanitized provider failure.
- Chromium verified all four intake methods with fixture API routes, including
  preserving drafts, disabling controls during upload, excluding websites from
  the new input modes, displaying source review findings, and mobile fit.
  Python intake separately extracted a browser-generated ZIP with a Unicode
  path and binary bytes.
- The web production build, nine frontend tests, and Python compilation passed.
- Independent reviewers inspected the source tools, runner wiring, and UI.
  Follow-up checks resolved the reported coverage, provenance, and form issues.
