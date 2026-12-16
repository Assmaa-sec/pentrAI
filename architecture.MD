# PentrAI current architecture

Reviewed on 2026-12-10 in the `roma-fix-26-12` worktree. This map includes local implementation changes. Status describes code wiring and configured defaults. Prior environment checks are recorded in [ledger.md](ledger.md). See [ideal.md](ideal.md) for the maintainer's requested destination.

## HexStrike provenance

The engine is kept directly in the root of this checkout. Git commit `eddf893af62f4b08b7c2eb381d4c3abbff218ee9` records the renames from the upstream names. No separate HexStrike checkout was found under the PentrAI workspace, and the Git tree has no submodule for it. [Upstream HexStrike repository](https://github.com/0x4m4/hexstrike-ai)

| Upstream component | Local counterpart | Role |
| --- | --- | --- |
| `hexstrike_server.py` | [pentrai_server.py](pentrai_server.py) | HexStrike engine and server-side tool wrappers. |
| `hexstrike_mcp.py` | [pentrai_mcp.py](pentrai_mcp.py) | MCP-facing bridge for the engine. |
| MCP configuration example | [pentrai-mcp.json](pentrai-mcp.json) | Local client configuration template. |
| External tool dependencies | [runner image definition](runner/Dockerfile) and [runner assets](runner) | Image build and packaging for external binaries. A repository path does not establish runtime availability. |
| PentrAI-specific application orchestration | [job agent](execution_manager/job_agent.py), [control plane](control_plane/app.py), and [result collector](control_plane/runner_results.py) | Owns application job state, authorization, and reporting around runner components. |

Local source assessments use the full HexStrike runner image. The agent can
discover 169 native HexStrike MCP tools plus PentrAI's `publish_report` tool.
The agent chooses the investigation and writes the report; the harness checks
same-run evidence references before persistence. The model records its
validation conclusions in the report.
The earlier lightweight source-review image and MCP module remain as legacy
standalone code, not the customer assessment path.

The dashboard translates `quick`, `standard`, and `deep` into Fast, Medium, and
Full. Local admission sets signed deadlines of 10, 30, and 60 minutes. An
operator-configured DeepSeek catalog entry can opt into low, high, and max
reasoning effort. The managed option defaults to DeepSeek Flash at the official
endpoint, and the direct Flash and V4 Pro entries use the adapter. Prior live
provider checks are recorded in [ledger.md](ledger.md); the current harness
verification uses mock providers. Offline fixtures cover all three efforts.

The local worker refreshes the model's system prompt before every request
with the signed time limit and current remaining seconds. In the final minute
it tells the model to stop investigation and call `publish_report` with the
evidence already gathered. The lease and watchdog enforce the deadline outside
the prompt. If the deadline or a customer cancellation still ends the run, the
harness persists a labelled partial report from recorded progress and releases
the unused credit reservation.

Fast, Medium, and Full use base reservation sizes of 20k, 80k, and 200k tokens.
The reserved credits equal the base size multiplied by the higher of the selected
model’s input and output credit rates. Scan creation records those rates on the
assessment and in its audit entry. A local worker rate mismatch stops the assessment
before execution, records an Activity warning, and releases the reservation.

Because the full HexStrike catalog is large, deployments may set
`PENTRAI_PROFILE_CREDITS_JSON` to raise the reservation for Quick, Standard, and
Deep without changing the model-selected mode or recorded rates.

## Product components

| Component | Responsibility | Entry points and modules |
| --- | --- | --- |
| React and TypeScript dashboard | Workspace, projects, source picker, assessments, findings, reports, and administration | [App](web/src/App.tsx), `web/src/SourcePicker.tsx`, `web/src/sourceArchive.ts`, [API client](web/src/api.ts) |
| Developer console | Separate email and password access, support, monitoring, credits, model pricing, and audit | [Console](web/src/PlatformAdmin.tsx), [API](control_plane/platform_admin.py), [authentication](control_plane/platform_auth.py), [operator guide](docs/PLATFORM_ADMIN.md) |
| FastAPI control plane | Identity, tenant and role checks, authorization, upload, scan creation, credits, events, and report downloads | [ASGI](control_plane/asgi.py), [API](control_plane/app.py), [auth](control_plane/auth.py), [scan creation](control_plane/scan_creation.py), [credits](control_plane/credits.py) |
| Metadata and artifacts | SQLAlchemy models and Alembic migrations. Configured database, local artifact store, source upload grants, and private source retrieval | [models](control_plane/models.py), [migrations](control_plane/migrations/versions), [artifact service](control_plane/artifacts.py), [local store](control_plane/local_store.py), [source broker](control_plane/source_broker.py) |
| Runner services | Admission, signed job grants, isolated source staging and execution, readiness, deadlines, and cleanup | [admission](execution_manager/admission.py), [leases](execution_manager/leases.py), [local worker](control_plane/local_hexstrike_worker.py), [cluster service](execution_manager/service.py) |
| Model access | Approved model options, per-assessment limits, and provider usage accounting. Local calls go through the host worker. Cluster calls go through a private gateway | [model catalog](control_plane/model_catalog.py), [local worker](control_plane/local_hexstrike_worker.py), [model gateway](control_plane/model_gateway.py), [credit reservations](control_plane/credits.py) |
| Results and reporting | Agent report publication, same-run reference checks, structured detections, exact agent Markdown persistence, partial reports after timeout or cancellation, PDF and DOCX rendering, visible progress, and read-only scan questions | [report tool and validation](pentrai_pipeline/agents/hexstrike_findings.py), [partial reports](control_plane/partial_reports.py), [result collector](control_plane/runner_results.py), [finding persistence](control_plane/hexstrike_findings.py), [exports](control_plane/report_exports.py), [PDF](control_plane/report_pdf.py), [progress](control_plane/assessment_progress.py), [events](control_plane/events.py) |
| Findings inbox, baselines, and SARIF | Durable project issues, observations, ownership, optimistic triage history, idempotent comments, project baseline selection, coverage-aware comparison, historical backfill, and SARIF 2.1.0 source export | [issues](control_plane/issues.py), [comparison](control_plane/comparison.py), [SARIF](control_plane/sarif.py), [backfill](scripts/backfill_issues.py), [UI](web/src/IssuesWorkspace.tsx), [migration](control_plane/migrations/versions/m1_expansion.py) |

## Product pipelines

### Shared assessment lifecycle

1. The dashboard submits a bounded ZIP. Pasted text, selected files, and selected folders become ZIP snapshots in the browser. Upload grants and finalization record the artifact's size and SHA-256 identity against the project. Direct private Git import belongs to the separate CLI path below.
2. Scan creation checks project membership and role, active organization authorization, submitted scope, model and profile, backend readiness, and available credits. It stores the scan, audit entry, idempotency record, and outbox event. When neither backend is ready, the API rejects new work.
3. The selected worker takes the job under a lease. Shared source intake validates the snapshot before staging. The runner starts HexStrike and the agent discovers the full native MCP catalog plus `publish_report`. Tool and model outputs are bounded.
4. The agent calls `publish_report` with its own Markdown and structured findings. The collector checks grants, required fields, and same-run evidence references, then persists structured detections and the exact agent report before settling credits. New observations are stored at machine status `detected`; the model's validation conclusions remain in the Markdown and in separate evidence references. The collector attaches observations to tenant-scoped project issues in the same transaction. The report carries an explicit `complete` or `partial` kind and partial reason. Cleanup reconciles the lease and terminal state. If a run times out or is cancelled, a labelled partial report is created from persisted progress, credits are released, and the scan ends as failed or cancelled rather than silently losing the run. The dashboard reads persisted progress over SSE with replay and offers cancellation, eligible retries, Markdown/PDF/DOCX downloads, an issues inbox, baseline comparison, and SARIF export.

### Execution routes

| Route | Status | Flow |
| --- | --- | --- |
| `hexstrike_local` source, website, or combined | Wired for local development. Requires development authentication and worker readiness; website jobs also require the release flag and current DNS proof | [Local worker](control_plane/local_hexstrike_worker.py) → one outbound-networked container through the full `runner/Dockerfile` → [local runner entrypoint](runner/local_assessment.py) starts `pentrai_server.py` → shared [job agent](execution_manager/job_agent.py) → `pentrai_mcp.py` with 169 native tools plus `publish_report`. Model requests cross stdio to the host worker, which holds the provider credential. Website admission pins a verified public target IP. |
| `hexstrike` source-only | Wired behind cluster readiness, containment preflight, and dispatcher heartbeat | [Dispatcher](execution_manager/dispatch_worker.py) → [source staging workload](execution_manager/staging_workload.py) → [runner workload](execution_manager/workload.py) creates HexStrike and agent containers → shared job agent and full native MCP → private model gateway and result collector. NetworkPolicy allows only the private model and collector endpoints for source-only jobs. |
| Website proof and admission | Implemented for local and cluster HexStrike routes behind the explicit release setting | Customers create a TXT record at `_pentrai-verification.<hostname>` using the displayed token. [DNS proof](control_plane/web_targets.py), [capabilities and scan creation](control_plane/app.py), and [admission](execution_manager/admission.py) bind the verified origin to the scan. Local admission rechecks proof and pins a public target IP; cluster NetworkPolicy allows only the resolved target addresses. Dynamic scanning remains disabled unless `PENTRAI_DYNAMIC_SCANS_ENABLED=true`. |
| `local_static` | Retired from new assessments and retries | The former worker, orchestration module, and product scanner package have been deleted in this worktree. The `control_plane/migrations/versions/7b514f2ce9a1_retire_local_static_scans.py` handles eligible unfinished jobs. Persisted historical findings and reports remain readable through tenant-scoped APIs. |

## Standalone, experimental, and unused paths

| Pipeline or component | Status and relationship to the product |
| --- | --- |
| Standalone Python CLI | [CLI](pentrai_pipeline/cli.py) calls its own [orchestrator](pentrai_pipeline/orchestrator.py). It has folder, ZIP, and Git intake and an isolation-gated development sandbox. Its reconnaissance and validation stage implementations are stubs. Dependency analysis, model-assisted source analysis, synthesis, and report code exist separately. The dashboard neither dispatches through this orchestrator nor inherits its Git intake. |
| Standalone deterministic dependency analysis | [SCA stage](pentrai_pipeline/stages/analyze_sca.py) uses `pentrai_pipeline/dependencies/sbom.py`, `pentrai_pipeline/dependencies/osv.py`, and `pentrai_pipeline/dependencies/sca.py`. These modules survived retirement of the product static backend. The current source-review runner does not automatically run this workflow. |
| Native HexStrike and standalone clients | The provenance table lists the engine and MCP bridge used by the product harness. The legacy [source-review MCP](pentrai_pipeline/source_review_mcp.py) and its client adapter remain covered as standalone code but are not selected by the job agent. The [standalone structured harness](pentrai_pipeline/harness/factory.py) and [pipeline tool client](pentrai_pipeline/tools/pentrai_client.py) are independent of dashboard assessments. |
| Managed Flask templates | The [classifier](managed_templates/classifier.py) recognizes eligible Flask inventory. A complete managed build, deploy, and validation pipeline is absent from the customer source route. |
| Remediation | The [patch policy](pentrai_pipeline/remediation/patch_policy.py) enforces local patch constraints. The dashboard lacks an end-to-end patch application, clean verification, approval, and delivery flow. |
| Legacy model logging and research | [LLM proxy](hooks/llm_proxy.py), [tool logger](hooks/tool_logger_hook.py), and [prompt generator](prompt_generator.py) are separate developer/research tools. |
| Build and evaluation | [Runner checks and build assets](runner), [portable Python builder](scripts/build_portable_python.py), [internal fixture target](guinea_pig/README.md), and [test suite](tests) support packaging and verification outside customer scan dispatch. |

## Deployment and verification boundaries

The local path uses development authentication, local files, outbound HexStrike networking, and a configured database such as SQLite. Provider calls remain on the host. Cluster-side code includes scoped staging, a private model gateway, per-job workloads, network policy, and lease reaping. The first deployment target is Alibaba Cloud ACK. AWS is deferred. The [pilot specification](docs/superpowers/specs/2026-08-30-deployable-pilot-design.md) and [execution isolation notes](docs/EXECUTION_ISOLATION.md) describe the required cluster and deployment checks. Local Docker results establish local behavior only. [Local testing guide](docs/LOCAL_PRODUCT_TESTING.md) · [Release assurance plan](docs/RELEASE_ASSURANCE.md)
