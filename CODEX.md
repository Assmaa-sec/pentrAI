# PentrAI — Codex Working Guide

## Product mission

PentrAI provides on-demand application security assessment for small and
medium-sized companies that lack the resources for a dedicated security team.
Authorized staff can submit a source file, folder, archive, or repository
snapshot, a verified website, or both source and website. They describe the
target and select an assessment mode. The first release aims to give them an
evidence-backed assessment report. Vulnerability fixes are a later product phase.

Use [ideal.md](ideal.md) for the maintainer's target and
[architecture.MD](architecture.MD) for current behavior. All assessments require
authorization. The strongest valid conclusion is **no validated findings within
the declared scope, coverage, tools, and budget**.

## Mandatory agent workflow

1. **Planning.** Before a non-trivial feature, clarify the goal, write a small
   approved design, break implementation into verified steps, and prefer tests
   before broad refactors. Do not begin a large feature merely from an
   ambiguous sentence.
2. **Scope confirmation — use Grill Me.** Before changing a security boundary,
   pipeline stage, or customer-facing behavior, use Grill Me to check the
   maintainer's understanding of the relevant existing behavior. Ask one
   evidence-based question at a time. Grill Me checks understanding; it does
   not replace an explicit product/scope decision from the user.
3. **Execution — use Ponytail.** Use Ponytail during implementation to favor the
   smallest correct, tested change: standard-library/platform features first,
   no speculative abstractions, and no dependencies or configuration that the
   product does not need. Security invariants, explicit tests, and clear audit
   behavior always override minimalism.
4. **Completion.** Run the relevant tests and `git diff --check`, report actual
   verification, and distinguish implemented behavior from design intent.

Ponytail is a user-level Codex plugin. Grill Me is installed as a Codex skill.
When Ponytail is present, review and trust its exact hook definitions in
Codex's `/hooks` interface before relying on automatic activation.

## Mandatory tool handling

When the user explicitly asks for a tool, skill, plugin, or connector, do not
silently skip it or substitute another workflow. If the requested capability is
not immediately available: (1) explicitly tell the user it cannot yet be used,
(2) locate its installed path or connection/configuration and make a good-faith
attempt to enable it, then (3) use it or report the concrete remaining blocker.

## Repository map

| Path                                 | Role                                                            | Status                                                              |
| ------------------------------------ | --------------------------------------------------------------- | ------------------------------------------------------------------- |
| `pentrai_server.py`                  | Rebranded HexStrike Flask tool server                           | Private HexStrike engine                                            |
| `pentrai_mcp.py`                     | Rebranded HexStrike FastMCP client                              | Private HexStrike MCP bridge                                        |
| `pentrai-mcp.json`                   | Local MCP configuration template                                | Points an MCP client to the private tool server                     |
| `hooks/llm_proxy.py`                 | OpenAI-compatible LLM proxy and tool-call logging               | Legacy experiment/integration support                               |
| `hooks/tool_logger_hook.py`          | Local tool-call logger                                          | Legacy experiment/integration support                               |
| `prompt_generator.py`                | Standalone CTF prompt GUI/CLI                                   | Legacy research support, not product UI                             |
| `pentrai_pipeline/`                  | Shared source intake, agent components, and standalone pipeline | See the current architecture map for product wiring                 |
| `pentrai_pipeline/contracts.py`      | Typed artifacts between stages                                  | Standalone pipeline contracts                                       |
| `pentrai_pipeline/orchestrator.py`   | Standalone CLI stage sequence, authorization gate, and teardown | Includes unfinished stages                                          |
| `pentrai_pipeline/stages/ingest.py`  | Folder/ZIP/Git materialization and recipe detection             | Implemented; requires additional hardening before production intake |
| `pentrai_pipeline/stages/sandbox.py` | Docker/Compose deployment and teardown                          | Development harness only; build isolation is a production gate      |
| `pentrai_pipeline/harness/`          | Policy-limited tool interface for job agents                    | Implemented initial core; not yet wired into recon/operator stages  |
| `control_plane/issues.py`            | Durable project issues, observations, triage, and comments      | Implemented with migration `m1expansion`                            |
| `control_plane/comparison.py`        | Project baselines and coverage-aware assessment comparison      | Implemented; never mutates triage state                             |
| `control_plane/sarif.py`             | SARIF 2.1.0 export for verified source findings                 | Implemented; omitted findings are reported separately               |
| `scripts/backfill_issues.py`         | Bounded historical finding-to-issue attachment                  | Implemented and idempotent per observation                          |
| `web/src/IssuesWorkspace.tsx`        | Findings inbox, triage detail, baseline comparison, SARIF action | Implemented; production build verified                              |
| `guinea_pig/target/`                 | Deliberately vulnerable Flask target                            | Internal evaluation target only                                     |
| `guinea_pig/SOLUTIONS.md`            | Ground-truth answer key                                         | Never ingest or expose to the analysis agent                        |
| `docs/ARCHITECTURE.md`               | Original pipeline design                                        | Product pipeline design reference                                   |
| `docs/THREAT_MODEL.md`               | Existing containment and prompt-injection model                 | Mandatory reading before sandbox changes                            |
| `docs/PRODUCT_BLUEPRINT.md`          | Current product architecture and release gates                  | Primary product-design reference                                    |
| `docs/RELEASE_ASSURANCE.md`          | Internal test and pilot plan                                    | Required before customer rollout                                    |
| `tests/test_agent_harness.py`        | Harness unit tests                                              | Initial test coverage                                               |

## History and naming

The repository is the rebranded HexStrike codebase. Commit
`eddf893af62f4b08b7c2eb381d4c3abbff218ee9` renamed:

- `hexstrike_server.py` -> `pentrai_server.py` (93% similarity)
- `hexstrike_mcp.py` -> `pentrai_mcp.py` (77% similarity)

The parent commit `90980973ba6a805d91df697176bbcd043ce6e67a` contains the
former HexStrike README and removed research/feature documentation. Inspect it
read-only when historical behavior or capability coverage is unclear; never
restore or check out historical files over current work without explicit user
approval.

## HexStrike engine and PentrAI orchestration

The root engine files are the local copy of the upstream HexStrike server and
MCP bridge. PentrAI adds the workspace, authorization, job lifecycle, provider
access, runner isolation, evidence, and reports around that engine. Use
[the provenance map](architecture.MD#hexstrike-provenance) to locate the
upstream files and their counterparts. Source-only, website-only, and combined
assessments share the local job lifecycle and reporting path. Website intake
requires DNS TXT proof, explicit release enablement, and public IP resolution
at admission. The runner starts when the configured assessment is dispatched.
The model writes the Markdown report and owns any security validation claims.
PentrAI checks the report format and same-run evidence references, then stores
the report and serves Markdown, PDF, and DOCX exports.

## Product architecture and boundaries

```text
Customer browser/API
    -> control plane (identity, authorization, job policy, audit)
    -> per-job runner plane (HexStrike tools + agent report publication)
    -> artifact plane (encrypted source, evidence, reports, approved patches)
```

Rules:

- The control plane never executes customer code or shells out to native tools.
- Each job has an isolated workspace, runner identity, network, resource budget,
  and cleanup lease.
- Local development runners use Docker bridge networking with outbound access.
  A verified website's resolved address is added as a hostname mapping. Scoped
  production networking remains a separate release gate.
- The assessment model receives no raw provider key, raw customer credential,
  or host path. It receives the full HexStrike MCP catalog and the harness-owned
  report tool inside the isolated job sandbox. Treat all tool execution and any
  submitted-code execution as untrusted activity requiring containment.
- Credentials are resolved by a runner-side broker from an opaque profile name,
  mounted only for the approved stage, and never copied into prompts/logs/reports.
- The model records its validation conclusions in the report. PentrAI checks
  evidence references and stores structured findings as detections. Additional
  tool-output hashes do not independently establish reproduction.
- Remediation is deferred. Any future patch application requires explicit
  approval and isolated verification.

## Customer workflow

The requested configuration step collects the submission, a target description,
a backend-configured AI provider, and one assessment mode. DeepSeek API is the
first supported provider. Fast runs for 10 minutes with low reasoning effort,
Medium for 30 minutes with high effort, and Full for 60 minutes with maximum
effort. Each model request includes the total and remaining time. The signed
lease and watchdog enforce the deadline. Queued jobs resolve the current provider
endpoint and model at pickup while preserving selected scope, mode, and reserved
rates. Local provider credentials stay on the host. The report records coverage,
limitations, and cited same-run evidence. A timeout or cancellation preserves a
labelled partial report from recorded progress and releases unused credits.

Customer copy should explain scope, progress, findings, and coverage in plain
language. Keep development mechanics in developer documentation.

## Assessment lifecycle

The first-release goal is authorized intake, configuration, assessment, and an
evidence-backed report. The target product calls for agent-selected assessment
work informed by the submitted material and target description. Fast, Medium,
and Full are effort and duration settings. A fixed product-run checklist is
outside the requested workflow. Repository tests verify PentrAI's own behavior.

See [current pipelines](architecture.MD#product-pipelines) for the actual
application routes and the separate standalone CLI. Do not infer readiness
from the presence of modules or runner images.

## Executor components

The application job agent lives in `execution_manager/job_agent.py`.
The MCP transport is in `pentrai_pipeline/agents/hexstrike_mcp.py`.
The separate scaffold in `pentrai_pipeline/harness/` belongs to the
standalone development path. Local development is the current verification
target. Alibaba Cloud ACK is the first planned deployment, and AWS is deferred.

## Non-negotiable security release gates

Dynamic scans must remain disabled for production until all gates in
`docs/PRODUCT_BLUEPRINT.md` and `docs/RELEASE_ASSURANCE.md` pass. In particular:

- Build untrusted Dockerfiles in a microVM, rootless remote builder, or equivalent
  isolated build service; never through the control-plane host Docker daemon.
- Reject unsafe Docker/Compose features: privileged mode, host network/PID/IPC,
  host or Docker-socket mounts, devices, unsafe security options, host users,
  remote build contexts, and unsupported extensions.
- Pin/verify runner images and scanner databases; do not pull arbitrary images at
  scan time.
- Enforce network policy at DNS and IP layers, not merely by prompt wording or
  URL validation.
- Isolate all source parsing/scanning; “static” input can still exploit a parser.
- Defend archive and Git intake against traversal, symlinks, decompression bombs,
  submodules, hooks, LFS abuse, SSRF, and unexpected egress.
- Encrypt and tenant-scope artifacts; use immutable digests, redacted/sealed
  evidence, retention, secure deletion, and expiring downloads.
- Treat source, tool output, model output, patch output, report renderers, and
  notifications as untrusted input.
- Keep scanner-detected, triaged, validated, refuted, inconclusive, accepted-risk,
  and fixed-verified finding states distinct.

## Release assurance

Before any customer deployment, use only company-owned code and local/internal
fixtures. Required corpus and release checks are in `docs/RELEASE_ASSURANCE.md`.

At minimum prove:

- organization isolation, roles, scan-grant expiry, audit trail, cancellation,
  retry, and reaper behavior;
- archive/Git rejection, source-path containment, source digest consistency, and
  no cross-tenant artifact access;
- no runner egress outside the specifically approved public target and required
  internal services; no control-plane, sibling-job, or host-metadata access;
- no leaked provider keys or customer secrets in the UI, worker, logs, evidence,
  or reports;
- correct positive/true-negative results on the guinea pig and other internal
  fixtures, with no false “safe” verdict;
- remediation stays in its worktree/change budget and requires approval;
- evidence, reports, and cleanup behavior remain correct after timeout, crash,
  cancellation, host restart, and worker loss.

Start customer use with an isolated staging environment and an opt-in pilot,
conservative quotas, static assessment by default, dynamic scans behind the
release gates, monitoring, rollback, incident response, key rotation, and an
independent security review of PentrAI itself.

## Local commands and verification

From the repository root:

```powershell
# Compile pipeline code and tests
python -m compileall -q pentrai_pipeline tests

# Run harness tests
python -m unittest discover -s tests -v

# Check whitespace errors
D:\Apps\Git\cmd\git.exe diff --check

# Inspect the historical HexStrike documentation without modifying the worktree
D:\Apps\Git\cmd\git.exe show 90980973ba6a805d91df697176bbcd043ce6e67a:README.md
```

The HexStrike engine remains a private component. Its server, MCP bridge, and
tool packaging locations are in the [provenance map](architecture.MD#hexstrike-provenance).

## Repository hygiene

- Preserve unrelated user changes. Do not reset, force-checkout, or delete broad
  paths.
- Do not edit `pentrai_server.py` or `pentrai_mcp.py` when building the product
  pipeline unless the user explicitly authorizes an engine change. The product
  boundary belongs in `pentrai_pipeline/`.
- Never ingest `guinea_pig/SOLUTIONS.md`; it is the test answer key.
- Do not add customer source, credentials, runtime logs, generated databases,
  sandbox artifacts, or provider keys to Git.
- Prefer `apply_patch` for file edits and verify every substantive change.
