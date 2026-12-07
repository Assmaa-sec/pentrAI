# PentrAI current architecture

Snapshot of the repository on 2026-12-07, including working-tree changes on top of `master` at `44364ac`. Status describes code wiring and configured defaults. Prior environment checks are recorded in [ledger.md](ledger.md). See [ideal.md](ideal.md) for the maintainer's requested destination.

## Product components

| Component | Responsibility | Entry points and modules |
| --- | --- | --- |
| React and TypeScript dashboard | Workspace, projects, source picker, assessments, findings, reports, and administration | [App](web/src/App.tsx), `web/src/SourcePicker.tsx`, `web/src/sourceArchive.ts`, [API client](web/src/api.ts) |
| FastAPI control plane | Identity, tenant and role checks, authorization, upload, scan creation, credits, events, and report downloads | [ASGI](control_plane/asgi.py), [API](control_plane/app.py), [auth](control_plane/auth.py), [scan creation](control_plane/scan_creation.py), [credits](control_plane/credits.py) |
| Metadata and artifacts | SQLAlchemy models and Alembic migrations. Configured database, local artifact store, source upload grants, and private source retrieval | [models](control_plane/models.py), [migrations](control_plane/migrations/versions), [artifact service](control_plane/artifacts.py), [local store](control_plane/local_store.py), [source broker](control_plane/source_broker.py) |
| Runner services | Admission, signed job grants, isolated source staging and execution, readiness, deadlines, and cleanup | [admission](execution_manager/admission.py), [leases](execution_manager/leases.py), [local worker](control_plane/local_hexstrike_worker.py), [cluster service](execution_manager/service.py) |
| Model access | Approved model options, per-assessment limits, and provider usage accounting. Local calls go through the host worker. Cluster calls go through a private gateway | [model catalog](control_plane/model_catalog.py), [local worker](control_plane/local_hexstrike_worker.py), [model gateway](control_plane/model_gateway.py) |
| Results and reporting | Result admission, structured findings, Markdown report persistence, PDF and DOCX rendering, visible progress, and read-only scan questions | [result collector](control_plane/runner_results.py), [finding persistence](control_plane/hexstrike_findings.py), [exports](control_plane/report_exports.py), [PDF](control_plane/report_pdf.py), [progress](control_plane/assessment_progress.py), [events](control_plane/events.py) |

## Product pipelines

### Shared assessment lifecycle

1. The dashboard submits a bounded ZIP. Pasted text, selected files, and selected folders become ZIP snapshots in the browser. Upload grants and finalization record the artifact's size and SHA-256 identity against the project. Direct private Git import belongs to the separate CLI path below.
2. Scan creation checks project membership and role, active organization authorization, submitted scope, model and profile, backend readiness, and available credits. It stores the scan, audit entry, idempotency record, and outbox event. When neither backend is ready, the API rejects new work.
3. The selected worker takes the job under a lease. Shared source intake validates the snapshot before staging. Tool and model outputs are bounded, and new source-review results carry source evidence provenance.
4. The collector checks grants and results, persists detections and a report, and settles credits. Cleanup reconciles the lease and terminal state. The dashboard reads persisted progress over SSE with replay and offers cancellation, eligible retries, and Markdown, PDF, or DOCX downloads.

### Execution routes

| Route | Status | Flow |
| --- | --- | --- |
| `hexstrike_local` source-only | Wired for local development. Requires development authentication and worker readiness | [Local worker](control_plane/local_hexstrike_worker.py) → one networkless container through the `runner/Dockerfile.source-review` → [local runner entrypoint](runner/local_assessment.py) → shared [job agent](execution_manager/job_agent.py) → `pentrai_pipeline/source_review_mcp.py`. Model requests cross stdio to the host worker, which holds the provider credential. |
| `hexstrike` source-only | Wired behind cluster readiness, containment preflight, and dispatcher heartbeat | [Dispatcher](execution_manager/dispatch_worker.py) → [source staging workload](execution_manager/staging_workload.py) → [runner workload](execution_manager/workload.py) → shared job agent and read-only source MCP → private model gateway and result collector. Source-only workloads omit the native tool sidecar. |
| `hexstrike` website-only and source-plus-website | Implemented behind cluster dynamic release and proof checks. Standard environment settings resolve dynamic scanning to disabled | [Website proof](control_plane/web_targets.py), [capabilities and scan creation](control_plane/app.py), and [cluster admission](execution_manager/admission.py) govern this private runner path. The native HexStrike integration lives behind this boundary. The local worker accepts source-only jobs. |
| `local_static` | Retired from new assessments and retries | The former worker, orchestration module, and product scanner package have been deleted in this worktree. The `control_plane/migrations/versions/7b514f2ce9a1_retire_local_static_scans.py` handles eligible unfinished jobs. Persisted historical findings and reports remain readable through tenant-scoped APIs. |

## Standalone, experimental, and unused paths

| Pipeline or component | Status and relationship to the product |
| --- | --- |
| Standalone Python CLI | [CLI](pentrai_pipeline/cli.py) calls its own [orchestrator](pentrai_pipeline/orchestrator.py). It has folder, ZIP, and Git intake and an isolation-gated development sandbox. Its reconnaissance and validation stage implementations are stubs. Dependency analysis, model-assisted source analysis, synthesis, and report code exist separately. The dashboard neither dispatches through this orchestrator nor inherits its Git intake. |
| Standalone deterministic dependency analysis | [SCA stage](pentrai_pipeline/stages/analyze_sca.py) uses `pentrai_pipeline/dependencies/sbom.py`, `pentrai_pipeline/dependencies/osv.py`, and `pentrai_pipeline/dependencies/sca.py`. These modules survived retirement of the product static backend. The current source-review runner does not automatically run this workflow. |
| Native HexStrike and legacy clients | [Flask tool server](pentrai_server.py), [MCP bridge](pentrai_mcp.py), and [local client configuration](pentrai-mcp.json) support the private engine. [MCP session and adapters](pentrai_pipeline/agents/hexstrike_mcp.py) and the shared job agent also support the separate source-review transport. [Legacy structured harness](pentrai_pipeline/harness/factory.py) and [pipeline tool client](pentrai_pipeline/tools/pentrai_client.py) are independent of dashboard source review. |
| Managed Flask templates | The [classifier](managed_templates/classifier.py) recognizes eligible Flask inventory. A complete managed build, deploy, and validation pipeline is absent from the customer source route. |
| Remediation | The [patch policy](pentrai_pipeline/remediation/patch_policy.py) enforces local patch constraints. The dashboard lacks an end-to-end patch application, clean verification, approval, and delivery flow. |
| Legacy model logging and research | [LLM proxy](hooks/llm_proxy.py), [tool logger](hooks/tool_logger_hook.py), and [prompt generator](prompt_generator.py) are separate developer/research tools. |
| Build and evaluation | [Runner checks and build assets](runner), [portable Python builder](scripts/build_portable_python.py), [internal fixture target](guinea_pig/README.md), and [test suite](tests) support packaging and verification outside customer scan dispatch. |

## Deployment and verification boundaries

The local path uses development authentication, local files, and a configured database such as SQLite. Cluster-side code includes scoped staging, a private model gateway, per-job workloads, network policy, and lease reaping. The approved cloud pilot and its infrastructure and release requirements are described in the [pilot specification](docs/superpowers/specs/2026-08-30-deployable-pilot-design.md) and [release assurance plan](docs/RELEASE_ASSURANCE.md). Their presence in the repository does not attest to a deployed environment. [Local testing guide](docs/LOCAL_PRODUCT_TESTING.md) · [Execution isolation notes](docs/EXECUTION_ISOLATION.md)
