# PentrAI target architecture and expected behavior

The maintainer's December 4, 2026 development instructions establish the target for this revision. The [current architecture](architecture.MD) maps the checkout. The [product blueprint](docs/PRODUCT_BLUEPRINT.md), [approved workspace direction](docs/PRODUCT_UX_REDESIGN_PROPOSAL.md), and [approved pilot design](docs/superpowers/specs/2026-08-30-deployable-pilot-design.md) supply product, privacy, and release context.

## Requested product

- Build one complete, agentic assessment workflow. Customers can submit pasted code, one or more files, whole folders, or a full repository. ZIP snapshots remain an intake format. The maintainer requested repository assessment, with direct repository import behavior and credential handling still to be specified.
- Let customers select the model for an assessment. The maintainer requested support for current AI models through an API key or account. The specific live model and provider credentials will be supplied after the architecture is built. Supported account providers and their sign-in flows are open decisions.
- Give the selected model access to the submitted material within the authorized assessment and produce a complete assessment report. The maintainer explicitly requested the full native HexStrike tool catalog through MCP. That records the requested capability. The defensive source-review design below uses bounded, read-only access and records actual coverage.
- Retire the separate `local_static` product workflow and refactor its dependencies into shared code where needed. The pipeline should be usable from the customer UI through report delivery.
- Provide clear UX for every source input and assessment action. Review the implementation for unnecessary complexity, logic flaws, and code that can be simplified. Verify the complete path with end-to-end and browser tests, and summarize substantive repository changes in the [ledger](ledger.md).

## Target flow for defensive source assessment

1. **Start an assessment.** After sign-in, choose a project, add source, choose an approved model, review scope and authorization, and start. Keep the brief default flow and expose Quick, Standard, and Deep as assessment options when the chosen model supports distinct reasoning tiers.
2. **Create a source snapshot.** Convert supported submissions into one project-bound, immutable source artifact. Preserve relative paths and bytes. Show the submission identity and actionable rejection reasons. Validate archive layout and resource limits before staging. Enforce project and tenant boundaries on reads, retries, and downloads.
3. **Make a durable job plan.** Resolve the organization-approved model and its effective reasoning setting. Record the source digest, scope, policy version, model/version, and time, token, and spend limits. Treat reasoning effort, tool permissions, and coverage as separate properties. Require an explicit, visible result when a provider cannot support the selected tier.
4. **Run isolated source review.** Give the selected model read-only, job-scoped access to submitted files through MCP and keep provider credentials at the model boundary. Source is treated as untrusted data and is inspected without execution. Show which files and checks were covered, plus the reasons unsupported content or exhausted budgets left gaps. Use maintained deterministic dependency checks where the product policy calls for them, within the same assessment flow.
5. **Publish evidence and reports.** Store normalized findings with proof tied to the source artifact and review observations. Keep detections, independently validated findings, inconclusive results, and fixed verification distinct. Provide a durable progress feed, reviewable evidence, and Markdown, PDF, and DOCX reports. For an empty validated set, report that there were no validated findings within the declared scope, coverage, tools, and budget.
6. **Finish or recover.** Scope result submission to the active grant and release resources and credits on completion, cancellation, timeout, or failure. Retry the same assessment plan when eligible. Changing the source, model, or reasoning mode creates a new plan. Keep earlier reports accessible to authorized users.

## Boundaries and first release

- The browser talks to one FastAPI control plane. The control plane owns identity, roles, authorization, job state, audit, and artifact metadata. Per-job runners own source processing. The artifact broker and model gateway provide scoped access to data and providers.
- The approved pilot design calls for an isolated deployment per customer in an Alibaba Cloud mainland-China VPC, with separate control and execution clusters, tenant-scoped storage, and a provider-sharing policy. The pilot's dynamic scope is limited to reviewed managed Flask templates after authorization and release gates. Website capabilities found in the code belong to a separate release-gated path. The December source assessment request supplies no expanded deployment approval.
- The blueprint expects bounded remediation patches for confirmed findings, with isolated verification and explicit review before download. Customer repository writes, merges, and deployments are outside the approved pilot scope.

## Acceptance evidence

- End-to-end tests exercise every supported intake form, model selection, authorization and tenant denial, evidence persistence, downloadable reports, retry, and cleanup.
- A provider-free fixture exercises the assessment lifecycle, including a real source MCP exchange. A later run with the maintainer's selected provider must separately confirm authentication, tool-call compatibility, usage, and error handling.
- Browser tests exercise source input, upload and rejection feedback, progress replay, and report access at desktop and mobile widths.
- Release evidence records actual tool coverage, isolated execution checks, data handling, failure recovery, and remaining gaps.
