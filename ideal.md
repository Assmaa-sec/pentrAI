# PentrAI target architecture and expected behavior

The maintainer's December 9, 2026 direction updates the December 4 scope.
[Current architecture](architecture.MD) maps actual repository behavior.
The earlier [pilot design](docs/superpowers/specs/2026-08-30-deployable-pilot-design.md)
and [release assurance plan](docs/RELEASE_ASSURANCE.md) record deployment constraints.

## Requested product

PentrAI serves small and medium-sized companies that lack a dedicated security
team. IT staff and other authorized staff can submit pasted code, individual
files, whole folders, or repositories and describe the target. A ZIP snapshot
is an intake format. Direct Git provider integration still needs a design.

The requested configuration step chooses a backend-configured AI provider and
one mode. DeepSeek API is the first provider requested. The long-term product
direction supports additional providers selected by the customer. Backend
configuration owns provider credentials.

Developers use a dedicated console with email and password sign-in. The console
shows support tickets, worker readiness, assessment activity, credit balances,
model configuration, and operator audit history. Customer workspace roles
carry no platform permissions. Customers can submit a support request and see
its reply in their own workspace. Model credentials stay with deployment
configuration.

| Mode | Duration | Model effort |
| --- | --- | --- |
| Fast | Up to 10 minutes locally | Low with the DeepSeek adapter |
| Medium | Up to 30 minutes locally | High with the DeepSeek adapter |
| Full | Up to 60 minutes locally | Max with the DeepSeek adapter |

Mode changes affect duration and model effort. Other configured models use
provider-default reasoning and their selected mode still sets the review
budget. Authorization and scope apply consistently across modes.

The maintainer confirmed one agentic HexStrike harness for submitted source and
DNS-verified website targets. Starting an assessment launches a preconfigured
sandbox with outbound tool networking, the HexStrike server, its full
unrestricted MCP tool catalog, and the selected model and mode. The submitted
material and customer's description guide the investigation without a fixed
checklist. The sandbox must contain tool execution and any submitted-code
execution chosen by the agent. Phase one ends with an evidence-backed report
written and published by the agent. Help fixing vulnerabilities is deferred.
Verification uses synthetic input and mock tools in an isolated sandbox.

Professional pentesters use a separate human-operated workflow. Any integrated
professional workspace requires explicit authorization, an operator identity,
an isolated environment, and an audit trail.

## Agentic assessment and reporting requirements

1. **Start an assessment.** After sign-in, choose a project, add source, choose an approved model, review scope and authorization, and start. Choose Fast, Medium, or Full and show the resolved duration and effort for the selected provider. Explain service and model availability beside the submission action and retain the draft if submission fails.
2. **Create a source snapshot.** Convert supported submissions into one project-bound, immutable source artifact. Preserve relative paths and bytes. Show the submission identity and actionable rejection reasons. Validate archive layout and resource limits before staging. Enforce project and tenant boundaries on reads, retries, and downloads.
3. **Record the assessment choices.** Persist the approved source digest, scope, provider option, mode, and reserved cost inputs. When a queued local job starts, resolve its selected option against the latest backend catalog. The selected mode and reserved credit rates remain fixed for that assessment. Keep reasoning effort, tool permissions, and coverage separate.
4. **Run the isolated agentic harness.** After the customer clicks Start assessment, give the selected model the full HexStrike MCP catalog in the job sandbox. Keep provider credentials at the model boundary. Send the total and remaining time with each local model request. Ask the model to stop investigation in the final minute and publish its report from evidence already gathered. Treat source and tool output as untrusted data. The agent chooses tools and records actual observations and limitations.
5. **Publish the agent's evidence-backed report.** The model assesses the evidence and explains what it validated, what remains a detection, and what was inconclusive in its Markdown. PentrAI checks the report format and same-run evidence references, then persists the original Markdown and structured detections. Separate output references preserve attribution without automatically promoting a detection. Provide a durable progress feed, reviewable evidence, and Markdown, PDF, and DOCX reports. If the model validates no findings, the report states that there were no validated findings within the declared scope, coverage, tools, and budget.
6. **Finish or recover.** Scope result submission to the active grant and release resources and credits on completion, cancellation, timeout, or failure. If a run times out or is cancelled, preserve a labelled partial report from the progress already recorded, without asserting findings that were not supported. Retry the recorded source, selected provider option, and mode when eligible, resolving that option again at execution. Keep earlier reports accessible to authorized users.
7. **Turn findings into work and compare revisions.** Attach accepted observations to durable project issues with ownership, triage state, due dates, activity, and idempotent comments. Keep machine observation status separate from human triage. Let a project select a completed assessment as its baseline and compare it with a later candidate using stable metadata, explicit scope compatibility, and coverage-aware labels. A partial candidate never implies absence or a fix. Export verified source findings as SARIF 2.1.0.
8. **Dependency checks stay model-driven.** The assessment model may inspect manifests and report dependency findings. PentrAI does not run its own dependency parser or scanner over customer-submitted code.

## Boundaries and first release

- The browser talks to one FastAPI control plane. The control plane owns identity, roles, authorization, job state, audit, and artifact metadata. Per-job runners own source processing. The artifact broker and model gateway provide scoped access to data and providers.
- Alibaba Cloud is the first deployment target. AWS is deferred. The approved pilot design calls for an isolated deployment per customer in mainland China, with separate control and execution VPCs and ACK clusters, tenant-scoped storage, and a provider-sharing policy.
- For the agentic assessment pilot, the control plane owns RDS metadata and audit records. A scoped broker provides access to encrypted OSS artifacts. A private model gateway owns provider credentials and consent. Review jobs use a dedicated execution cluster with a verified sandbox runtime and default-deny network policy. Runner access is limited to each job's approved private endpoints. See the [execution isolation notes](docs/EXECUTION_ISOLATION.md) for cluster preflight and rollout checks.
- Website-only and source-plus-website assessments use the same agent and HexStrike harness. Customers prove domain control with a TXT record at `_pentrai-verification.<hostname>`. Website admission still requires the explicit release setting, active authorization, valid proof, and public target IP binding. Local verification uses mock DNS and public-IP fixtures without contacting external sites; ACK readiness is separate.
- Remediation is deferred to a later product phase. The pilot blueprint's approval and isolated verification requirements remain relevant to any later patch design.

## Acceptance evidence

- End-to-end tests exercise every supported intake form, model selection, authorization and tenant denial, evidence persistence, downloadable reports, retry, and cleanup.
- A provider-free fixture exercises the assessment lifecycle, including the real HexStrike MCP catalog and the agent's report-publication tool. A later run with the maintainer's selected provider must separately confirm authentication, tool-call compatibility, usage, and error handling.
- Browser tests exercise source input, upload and rejection feedback, progress replay, and report access at desktop and mobile widths.
- Release evidence records actual tool coverage, isolated execution checks, data handling, failure recovery, and remaining gaps.
