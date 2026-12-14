# PentrAI product expansion architecture and implementation handoff

Status: proposed implementation plan. It defines the next product milestones for the existing PentrAI dashboard, API, and storage. Confirm the milestone and open product decisions with the maintainer before implementing.

Implementation status in this worktree: Milestones 0–2 are implemented (report kind/partial metadata, findings inbox and triage, baselines and coverage-aware comparison). Milestone 4's SARIF download is implemented. Milestone 5 is intentionally **not** implemented: the assessment model performs dependency checks, and PentrAI does not run dependency scanners or parsers over submitted customer code. Milestones 3 (GitHub import) and 6 (team summaries/admission caps) remain deferred.

## 1. Product outcome and delivery order

PentrAI serves small and medium-sized companies that lack a dedicated application security team. The first release gives an authorized customer an evidence-backed assessment. The next release should let that customer turn the report into named work and check what changed on the next revision.

| Milestone | Deliverable | Dependency |
| --- | --- | --- |
| 0 | Correct result provenance, report type, timeout behavior, and structured status | Current checkout and fixture tests |
| 1 | Findings inbox, ownership, decisions, and history | Milestone 0 |
| 2 | Project baselines, comparison, and coverage-aware result labels | Milestone 1 |
| 3 | Manual private GitHub import pinned to a commit | Existing source artifact intake. Can proceed independently of milestones 1 and 2 |
| 4 | Ticket handoff and SARIF download | Findings inbox and source location metadata. GitHub import supplies commit identity when present |
| 5 | Source dependency inventory and export | Existing read-only snapshot intake and dependency modules |
| 6 | Team summaries and admission-time budget controls | Findings inbox and credit ledger |
| Later | Approval-based remediation | Separate product phase and design |

**First release slice:** ship milestones 0–2 using existing uploads, local SQLite, and fixture assessments. Support other deployment environments through the shared API and database migrations. Alibaba Cloud ACK is a later deployment milestone. Status labels, issue identity, and submitted scope must behave the same locally and on a server.

## 2. Current code and integration points

| Concern | Current code | Proposed integration |
| --- | --- | --- |
| HTTP, tenancy, roles | [FastAPI app](../control_plane/app.py), [auth](../control_plane/auth.py), [models](../control_plane/models.py) | Register feature routes with the existing dependencies and session handling. Keep role and ownership checks on the server. |
| Assessments and artifacts | [Scan creation](../control_plane/scan_creation.py), [artifacts](../control_plane/artifacts.py), [local store](../control_plane/local_store.py), [source intake](../pentrai_pipeline/source_intake.py) | Treat every completed assessment as a snapshot. Git import produces the same finalized source artifact type as an upload. |
| Reports and finding observations | [Result collector](../control_plane/runner_results.py), [finding persistence](../control_plane/hexstrike_findings.py), [partial reports](../control_plane/partial_reports.py), [lease cleanup](../execution_manager/leases.py) | Attach issue observations transactionally. Keep historical report downloads on their current paths. |
| Billing and events | [Credits](../control_plane/credits.py), [events](../control_plane/events.py), and the existing audit and outbox models | Reuse ledger and transaction boundaries. Persist delivery jobs independently from provider calls. |
| UI | [Dashboard](../web/src/App.tsx), [API client](../web/src/api.ts) | Add a findings inbox and comparison panel within the current workspace. Use focused components for new screens. |
| Dependency inspection | [Dependency modules](../pentrai_pipeline/dependencies), [SCA stage](../pentrai_pipeline/stages/analyze_sca.py) | Check manifest support and output before reusing the parser and inventory code. Existing standalone behavior supplies a starting point. |

Read [current architecture](../architecture.MD) and [intended behavior](../ideal.md) against the working tree before each milestone. The checkout has unrelated work. Start by inspecting status and checking for existing implementations. Preserve local changes. Follow [AGENTS.md](../AGENTS.md) and the development workflow in `CODEX.md`, including grilling and the UI skills when applicable. Keep follow-up verification and repository changes in [ledger.md](../ledger.md).

~~~mermaid
flowchart LR
  A[Dashboard] --> B[FastAPI]
  B --> C[(Tenant-scoped metadata)]
  B --> D[Existing source artifact intake]
  R[Accepted assessment result] --> C
  C --> I[Findings inbox and baseline comparison]
  C --> X[Report and export downloads]
  B --> Q[Import and delivery jobs]
  Q --> G[Approved providers]
  Q --> D
  D --> S[Read-only dependency inventory]
~~~

## 3. Milestone 0 — establish trustworthy results

1. At the collector boundary, preserve the model-authored Markdown and keep machine-stored status at `detected` for imported observations. Successful, distinct same-run hashes establish reference provenance. The model's conclusions about validation belong in the report. Keep parsing older envelopes that carry `validated`, normalize new writes, and retain historical report text and original evidence hashes. Store human triage decisions separately from observations.
2. Classify legacy source-review results through the legacy result envelope and compatibility logic. New source-only agent-authored results retain their actual engine provenance. Cover source-only, website-only, and combined result fixtures, plus a legacy replay with a previously stored report.
3. Persist an explicit report kind on `ScanReport`, for example `complete` or `partial`, and a partial reason of `cancelled` or `deadline` where known. The collector writes complete metadata. The partial report producer writes partial metadata in the same transaction as the report and its audit event. Backfill partial records only when the existing partial-report audit event ties the correct scan and SHA-256 together. Preserve report bytes and digests. Cleanup reads report metadata, so completed reports can use any heading.
4. Create the partial report for expired running jobs through one shared terminalization path. Cancellation and deadline races must produce one report, one terminal state, and one credit release or settlement. Coordinate terminal writes with the existing scan and lease locks in a consistent order. Reuse the state machine and lease cleanup. Restrict the event query to the latest 40 rows, count events in SQL, and present the excerpt in chronological order. Include the approved website when present, a source digest only when a source artifact exists, and an elapsed time with an explicit start reference. A queued cancellation can have zero recorded investigation.
5. Test that two unrelated synthetic outputs cannot promote an observation route, a legitimate Markdown heading cannot change terminal state, a timed-out lease preserves one partial report, and replay leaves report bytes, observations, and credit balance stable.

## 4. Milestone 1 — findings inbox and ownership

### Data model

Use additive Alembic migrations. Names below are proposed. Keep `ScanFinding` as one observation from one scan. Add the durable issue that a customer manages across assessments.

| Table | Main fields and constraints |
| --- | --- |
| `project_issues` | ID, organization, project, canonical title, severity, `triage_state`, nullable assignee membership ID, nullable UTC due date, UTC timestamps, integer version. Index organization/project/status, assignee, due date, and the list sort fields. |
| `issue_observations` | Organization, project, issue ID, scan ID, scan-finding ID, match method, UTC timestamp. Unique scan-finding ID. Use foreign keys and transactional tenant/project checks for every linked object. Index issue and scan. |
| `issue_activity` | ID, issue, actor, event type, allowed before/after fields or a bounded comment, timestamp. Append one entry per successful mutation. Mirror important administrative transitions into the existing audit log without copying comment or evidence text. |
| `issue_fingerprints` | Organization, project, fingerprint scheme version, fingerprint, issue ID. Unique within a project and version. Only store keys derived from supported, normalized metadata. |

Assignee is optional and must be an active membership from the same organization. Unassign or mark the owner unavailable when a member is removed. Use `open`, `in_progress`, `ready_for_review`, `resolved`, `accepted_risk`, and `false_positive` as human triage states. Require a reason for acceptance, dismissal, reopening, and resolution. A human resolution records a decision. A result comparison cannot silently change it. Preserve prior severity and state in history when edited.

If a finding has trustworthy matching metadata, create or attach the issue in the accepted-result transaction. An ambiguous or legacy-only observation becomes its own issue and stays eligible for manual linking. Keep that link operation separate from initial implementation if needed. Make replay idempotent using the unique observation constraint. Backfill historical findings with a bounded, restartable per-project job or command after the schema lands. Process by stable ID chunks, store progress, and use the same attribution rules as new results. Historical IDs, reports, evidence, and API routes remain addressable.

### HTTP and UI

Routes below are relative to `/v1/organizations/{organization_id}/projects/{project_id}`. Lists default to 25 results and cap at 100. Use an opaque cursor with a stable timestamp and ID sort. Validate cursor and filter values.

| Method and path | Behavior |
| --- | --- |
| `GET /issues` | Return summary rows and `next_cursor`. Filter by state, severity, owner, due status, and text. Scope in SQL before filtering or aggregating. |
| `GET /issues/{issue_id}` | Return issue, version, source labels, recent observations, linked scans, and permitted actions. Fetch longer timelines separately. |
| `PATCH /issues/{issue_id}` | Apply allowed fields in one transaction with `If-Match` or an explicit expected version. Return `409` on conflict and the current version for authorized callers. |
| `GET /issues/{issue_id}/activity` | Return a paginated timeline. |
| `POST /issues/{issue_id}/comments` | Accept bounded plain text and an idempotency key. Replay the same response. Reject key reuse with a different request. |

Use existing read access for viewing. Initial mutations belong to owners and security engineers. Use one permission helper for write routes, distinguish inaccessible resources with `404` and known insufficient roles with `403` in line with the current API, and require the same checks for exports. Expose concise triage actions, a source report link, issue history, and empty/loading/error states. Keep evidence references readable without rendering arbitrary HTML or remote report content. Use fixture browser tests for keyboard navigation, stale updates, responsive layouts, and role-specific controls.

## 5. Milestone 2 — compare with a previous assessment

A **baseline** is a completed assessment selected within a project. Store a project baseline pointer, actor, timestamp, and version in a separate project settings record. Keep an explicit baseline selection in URLs so two users can share the same comparison. If a preferred baseline is unset, offer the latest eligible prior assessment and show that selection clearly.

Add `PUT /baseline` with `scan_id` and expected version, and `GET /assessment-comparisons?baseline_scan_id=…&candidate_scan_id=…`. Enforce the same project and tenant for both scan IDs. Return scan identity, source digest or revision, scope type and URL identity where applicable, report kind, comparison eligibility and warnings, grouped counts, and paginated issue summaries.

For new observations, define optional versioned source metadata with `rule_id`, `path`, `start_line`, `end_line`, `symbol`, and structured package identity where relevant. Accept only normalized project-relative paths verified against the corresponding snapshot inventory. Coordinate ranges are positive, ordered, and bounded by the file where line data is available. Record whether a location was verified or merely reported. Retain existing records and connections for observations lacking the new fields. Coverage metadata records the source partitions actually reviewed, skipped, or unknown and the reason if available. Absence of coverage data is an explicit unknown result. Existing reports need no content rewrite.

### Matching and classification

- Stable keys use a versioned rule/category and a normalized, available location anchor. For source findings, use a verified snapshot-relative path plus a stable symbol, manifest package identity, or stable dependency advisory ID where the producer actually supplies it. Do not use titles, line numbers, or raw output hashes as the sole cross-run key. Keep path case and component identity according to repository evidence. Older reports lacking a trustworthy anchor remain unresolved matches.
- Comparison keys and the effective scope signature are separate. Compare structural scope, such as source versus website versus combined, an approved website origin when present, and the comparable source or coverage partitions. Display mode, time, revision, and available coverage independently. Free-text descriptions and changed revision digests alone are insufficient for deciding comparability.
- Use `new_observation`, `recurring`, `not_observed`, and `coverage_unknown`. Emit `not_observed` only when comparable coverage for the relevant location is recorded. For an unsupported or ambiguous match, show uncertainty. Candidate partial reports can expose recorded activity with a prominent partial badge, and cannot imply absence or a fix. No comparison changes human triage state.
- For the first iteration, compare only two selected, bounded result sets. Normalize and match in a set-based query or a keyed map over fetched IDs. Add caching only after measuring performance. Key any later cache by both scan IDs and data versions.

Acceptance: a moved line with the same stable anchor stays recurring, a different category on the same file remains new, different website origins are ineligible, a missing source location stays uncertain, and a partial candidate never turns a baseline finding into a fix. Cover a baseline versus revision workflow from a real browser using synthetic results.

## 6. Milestone 3 — private GitHub snapshot import

**First connector:** GitHub App with repository read permissions and explicit selected repositories. Installation linking occurs as an owner action and uses expiring, one-time state bound to the signed-in organization. The backend verifies installation, repository membership, and the owner session independently of callback query data. Store installation and immutable provider repository IDs. Keep app keys in backend secret configuration. Generate short-lived installation credentials for approved repositories. [GitHub App installation documentation](https://docs.github.com/en/apps/using-github-apps/installing-a-github-app-from-a-third-party)

Add `repository_connections`, `repository_import_jobs`, and `artifact_source_origins`. Job identity includes organization, project, connection, requested reference, resolved commit, bounded status, and optional artifact ID. Keep import attempts and errors redacted. The first import request resolves a chosen branch, tag, or full commit to a verified commit SHA. Every retry fetches that pinned revision. A new import can intentionally resolve a moved ref again.

- `GET /repositories` lists approved repositories for a project.
- `POST /repository-imports` starts one explicit import and returns `202` and a job ID, with replay semantics via `Idempotency-Key`.
- `GET /repository-imports/{id}` returns status, resolved revision, and a source artifact when ready.
- Use a bounded worker job to fetch the provider archive, verify TLS and fixed provider hosts, strip authorization from any allowed cross-host redirect, and enforce archive byte, expansion, file-count, and path limits. Use existing ingestion for finalized artifacts. Reject unsupported links and surface omitted submodule or LFS content. Never execute repository code, Git hooks, or build scripts. Imports respect source intake authorization, and the resulting artifact enters the ordinary assessment form for an explicit start. [GitHub archive API](https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-zip)
- Cover cross-tenant installs, revoked repository access, a moving branch, oversized archives, auth redirects, invalid ZIP entries, duplicate submissions, and cleanup after a failed finalize. Use a fake provider and generated repository archives locally.

## 7. Milestone 4 — tickets and SARIF

Ship two steps. First support a downloadable or copyable ticket draft with a concise title, severity, affected component, sanitized impact, and authorized link. Then add a destination connection for GitHub Issues and one customer-selected ticket system. Keep import read-only credentials separate from destination write permissions.

Store a `finding_deliveries` record containing the issue ID, allowed destination ID, requested-by actor, status, attempts, remote ID/URL, and redacted error classification. Confirm external text and destination before each send. Use a unique internal delivery identity and provider idempotency where available. If a timeout occurs after a provider might have created a ticket, reconcile using a unique marker before retrying. Restrict notifications to tenant-approved recipients. Record successful external actions in the audit log.

Provide `GET /v1/organizations/{organization_id}/scans/{scan_id}/findings.sarif` using the existing scan reader. Start with the download. Export schema-valid SARIF 2.1.0 source results with verified relative locations, stable rule IDs, and compatible fingerprints where available. Include the revision and a count of findings omitted for missing source coordinates in separate API or UI metadata. Exclude raw evidence, secrets, and host paths. Keep website findings in the existing report and ticket channels. Test the schema and a representative GitHub ingestion fixture. [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)

## 8. Milestone 5 — dependency inventory

**Decision:** dependency checks are performed by the assessment model during the authorized review. PentrAI does not run its own dependency parser, SCA scanner, package installation, or registry lookup over submitted customer code. Model-reported dependency findings may carry `package_name` and `package_version` metadata for the inbox, comparison, and SARIF export. This milestone is not part of the current delivery slice.

Make inventory an explicit request for a finalized source artifact. Hash and key it by project, artifact digest, parser version, and export schema version. Store bounded JSON summaries in the database and the generated inventory in the existing authorized artifact store. Store ecosystem, package name, version or range, dependency scope where known, manifest-relative path, and a package URL when resolvable. Maintain warnings for unsupported formats, missing lockfiles, unresolved versions, and skipped paths.

Use `POST /dependency-inventories` and `GET /dependency-inventories/{id}`, with a separate authenticated CycloneDX JSON download. Run the analyzer with read-only input and without package installation, submitted code execution, or external registry access. Export detected dependencies, present omissions clearly, and validate against the chosen pinned CycloneDX schema. Reuse the existing offline advisory modules only once their database provenance and freshness are visible. Compare inventories across two artifacts by normalized component identity and resolved version. [CycloneDX specification](https://cyclonedx.org/specification/overview/)

Acceptance: deterministic output for a fixed artifact and parser version, direct and transitive coverage labeled as available, graceful results for unsupported files, correct addition/removal/version-diff behavior, bounded CPU and storage, and denied cross-tenant downloads.

## 9. Milestone 6 — team summaries and spend controls

Add an organization summary based on existing read models: newly opened cases, overdue cases, latest comparable assessments, partial results, and credits charged or reserved over a UTC period. Keep the first version in-app. Scheduled email or chat digests are opt-in and carry counts and authenticated links without raw evidence or source. Reuse the durable outbox and record one delivery per destination and period.

Add an owner-configured admission cap per organization and UTC calendar month. Explain that credits measure PentrAI usage. Capture the reservation's UTC month when it is created. Calculate admission headroom as period charges plus outstanding maximum holds against that period, applying the same ledger transaction and a consistent lock order for concurrent reservations. Cancellation releases unused reservation capacity. Settlements and late usage adjust the original period. Updates below current commitments prevent new admissions while preserving settlement.

Before submission, expose a quote with mode, selected model, estimated reservation, available balance, period headroom, and an expiry or config revision. Use the same reservation calculation during quote and admission. If configuration changed enough to exceed the displayed reservation, request confirmation using a refreshed quote. Existing token limits, accounting, and invoices remain authoritative. An admission cap is a limit on new holds. A strict maximum on final billed usage would require enforceable provider request ceilings and a separately approved billing policy.

## 10. Deferred remediation

Phase two starts with a suggested patch for a chosen issue and pinned revision. Present the diff for human review and run explicitly permitted verification in an isolated environment. Opening a draft pull request requires a separate repository write grant and explicit user action. The patch policy is a starting point for a future design. This plan ends at triage, handoff, and read-only inventory.

## 11. Verification and release checklist

- **Database:** upgrade a fresh SQLite database and a copy of legacy assessment data. Run `alembic check` and exercise retry, idempotence, and schema compatibility. Verify competing mutations against PostgreSQL before claiming concurrent server behavior. Deploy schema before application readers depend on it. Avoid destructive rollbacks of history.
- **Backend:** exercise public routes using two organizations and at least three existing roles. Test scan/issue/connection/artifact tenant crossover, bad cursors, invalid status transitions, races, and replay. Use fixtures for model responses, evidence references, lease cleanup, DNS or repository providers, billing, and exports.
- **Frontend:** run the production build and changed-area tests. In a local browser with synthetic records, verify inbox, filters, assignment, stale edits, comparison warnings, evidence links, and downloads at desktop and mobile widths. Verify the existing upload and report paths still work.
- **Operations:** retain existing request limits, artifact authorization, and audit events. Measure list and comparison queries on a populated fixture. Track failure rates for imports, deliveries, and accounting with error categories and IDs. Keep provider credentials, customer code, and raw reports out of telemetry.
- **Local acceptance:** a seeded organization can open two assessments, triage a finding, choose a baseline, and see an accurate status difference without cloud services or live security tooling. Each connector and export ships with mock-provider tests before any separately approved integration check.
- **Handoff:** for each completed milestone, record changed paths, migration impact, tests actually run, and remaining verification in `ledger.md`. Update `architecture.MD` once the corresponding paths work and `ideal.md` once the maintainer has approved intended behavior.

## 12. Decisions to confirm at milestone kickoff

1. Confirm milestones 0–2 as the next delivery scope. Suggested default is to ship both inbox and baseline comparison together.
2. Confirm which roles can resolve an issue or accept risk, and whether accepted risk must have an expiry date. Suggested default is owner-only accepted risk with a review date.
3. Confirm GitHub as the first repository provider and whether first-release export means ticket draft, GitHub Issues, or Jira. Suggested default is draft and SARIF first, with one external writer after customer demand is clear.
4. Confirm the monthly cap policy, any digest destination, and the target deployment when milestones 5–6 are scheduled. Suggested default is in-app summaries and admission-time per-organization caps.

## 13. Decisions applied in this worktree

- Delivered milestones 0–2 plus the SARIF download from milestone 4. Issues, baselines, comparison, and SARIF are local-first and use the existing API/database.
- Accepted risk is owner-only. Owners and security engineers may perform the other triage mutations. A reason is required for acceptance, dismissal, reopening, and resolution.
- GitHub import, external ticket delivery, team summaries, and admission caps remain deferred. They require provider credentials and a separate deployment decision.
- Dependency checks are model-driven. PentrAI does not run its own dependency parser or scanner over customer code; no dependency-inventory endpoint or table is present.
- The local runner can mount the working-tree packages read-only with `PENTRAI_LOCAL_CODE_ROOT` for development. Production must rebuild and pin the runner image.
