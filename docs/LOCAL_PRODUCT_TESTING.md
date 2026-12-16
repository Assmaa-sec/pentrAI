# Local product testing

The deployment account, region, object store, and OIDC provider are deliberately
unbound. These steps exercise the current local vertical on Windows without
enabling dynamic validation.

From `main/pentrAI` in PowerShell:

```powershell
py -3.14 -m venv pentrai-env
Remove-Item Env:PIP_NO_INDEX -ErrorAction SilentlyContinue
.\pentrai-env\Scripts\python.exe -m ensurepip --upgrade
.\pentrai-env\Scripts\python.exe -m pip install -e ".[test,runner]"
.\pentrai-env\Scripts\python.exe -m unittest discover -s tests -q
.\pentrai-env\Scripts\python.exe -m compileall -q control_plane execution_manager pentrai_pipeline
```

The repository's `pentrai-env` directory is ignored. The tested environment
uses Python 3.14.3 with FastAPI 0.142.2, Psycopg 3.3.6, Authlib 1.8.0,
and joserfc 1.7.5. These packages are installed in the local virtual
environment and pinned by `pyproject.toml`. To build a standalone local Python
runtime after installing dependencies, run:

```powershell
.\pentrai-env\Scripts\python.exe scripts\build_portable_python.py
.\.tmp\python-runtime\python.exe -m uvicorn --version
```

The builder downloads the official [CPython 3.14.3 Windows embeddable package](https://www.python.org/downloads/release/python-3143/),
checks its published SHA-256, and copies the installed application packages
beside it. The resulting ignored `.tmp/python-runtime` has its own interpreter
and isolated import path, so the API, worker, and bootstrap commands below can
use `.\.tmp\python-runtime\python.exe` instead of the virtual-environment
interpreter. The [Python embedding guide](https://docs.python.org/3/using/windows.html#the-embeddable-package)
recommends installing third-party packages alongside the embedded runtime rather
than using pip inside it. Rebuild the runtime when project dependencies change.
If `py` is unavailable, invoke the installed Python executable directly.
If a managed shell blocks writes to Python's temporary directory, run the
bootstrap in a normal local PowerShell window; the package installation itself
requires access to PyPI or a mirror.

Stop any running instance of the retired static worker before upgrading an old
development database. The upgrade closes unfinished assessments from that
backend when they have no outstanding cleanup lease. Existing reports remain
accessible. To verify the schema on local SQLite:

```powershell
$env:PENTRAI_DATABASE_URL = 'sqlite+pysqlite:///.tmp/control-plane-local.db'
.\pentrai-env\Scripts\alembic.exe upgrade head
.\pentrai-env\Scripts\alembic.exe check
```

To run the control plane's health endpoint locally, keep the database variable
above and start a server bound to loopback:

```powershell
$env:PENTRAI_GRANT_SIGNING_KEY = .\pentrai-env\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:PENTRAI_LOCAL_ARTIFACT_ROOT = '.tmp/local-artifacts'
$env:PENTRAI_LOCAL_DEV_AUTH = 'true'
.\pentrai-env\Scripts\python.exe -m control_plane.local_bootstrap
.\pentrai-env\Scripts\python.exe -m uvicorn control_plane.asgi:app --host 127.0.0.1 --port 8765
```

In another shell, `Invoke-RestMethod http://127.0.0.1:8765/healthz` should
return `status: ok`. Requests without a bearer token return 401. Set
`PENTRAI_LOCAL_DEV_AUTH=true` only for
local loopback testing. The bootstrap command provisions an owner, organization,
and project and prints a 24-hour signed token plus IDs. Keep the same signing
key for bootstrap, API, and worker. With this switch absent, protected routes
require real OIDC configuration and provisioned users.

For the browser workspace, keep the API on port 8765 and run:

```powershell
npm --prefix web ci
npm --prefix web run build
npm --prefix web run dev
```

Open `http://127.0.0.1:5173`. Vite proxies API requests to the local control
plane. Paste the bootstrap organization ID and bearer token, then select the
project in the workspace. Scan submission becomes available when a configured
runner reports readiness and the organization owner authorizes the scope.
The form accepts pasted text, files, a folder, or a ZIP. The browser packages
the first three into a ZIP while preserving the selected relative paths. The
server verifies the artifact digest and enforces archive limits at staging.
The workspace shows status, findings, event feed, report text, read-only scan
questions, and Markdown/PDF/DOCX downloads. The browser client resumes the
event feed using the last persisted event sequence.

For a native HexStrike scan, the organization owner first opens Administration
and records the approved source or website assessment scope and duration. They
must accept the authorization statement. The local bootstrap provisions one
million token credits for the development organization. The default Fast, Medium,
and Full reservations start from 20,000, 80,000, and 200,000 tokens. The reserved
credits equal that base size multiplied by the higher of the selected model’s two rates.
The Credits endpoint and Administration view show available, reserved, and
provider-metered spent credits. Each model option specifies integer credits per
input and output token. Credits are an internal unit, not money. The full
HexStrike catalog costs roughly 30-50k prompt tokens per model turn, so operators
can set `PENTRAI_PROFILE_CREDITS_JSON` to raise the three reservations (for
example `{"quick":2000000,"standard":6000000,"deep":12000000}`) without changing
the customer-selected mode or the rates recorded on the scan.

## Local agentic source assessment

This development mode runs each source assessment inside one Docker container.
The container starts the HexStrike server and exposes its full MCP tool catalog
to the selected agent, plus PentrAI's `publish_report` tool. The agent chooses
its investigation from the submitted snapshot, customer description, and tool
evidence, then writes the Markdown report and structured findings. The harness
requires same-run evidence and separate evidence for independently validated
findings before persisting the agent's report.

The container has outbound networking for HexStrike, a read-only image
filesystem, job-owned executable tmpfs, dropped capabilities, a process limit,
and CPU/memory limits. The ZIP is checked and extracted inside that container.
Tools are unrestricted, so the sandbox must be treated as capable of executing
submitted code. Model calls cross the container's stdio channel and the provider
key stays in the host worker. Website jobs use this same harness and require
`PENTRAI_DYNAMIC_SCANS_ENABLED=true`, active organization authorization, valid
DNS proof, and a public target address pinned at worker admission.

Build the local runner image from the repository root, then set the same database,
signing key, and artifact root in the API and worker shells:

```powershell
docker build -f runner/Dockerfile -t pentrai/hexstrike-runner:local .
$env:PENTRAI_LOCAL_DEV_AUTH = 'true'
$env:PENTRAI_LOCAL_HEXSTRIKE_ENABLED = 'true'
$env:PENTRAI_LLM_BASE_URL = 'https://YOUR-OPENAI-COMPATIBLE-ENDPOINT/v1'
$env:PENTRAI_LLM_MODEL = 'YOUR-MODEL'
$env:PENTRAI_LLM_API_KEY = 'YOUR-LOCAL-SECRET'
.\pentrai-env\Scripts\python.exe -m control_plane.local_hexstrike_worker --serve
```

For multiple model choices, set `PENTRAI_MODEL_OPTIONS_JSON` in both API and
worker shells to a JSON array of operator-owned options. Each option has `id`,
`label`, `provider_model`, HTTPS `base_url` ending in `/v1`, `key_env`, and
integer `prompt_credit_rate` and `completion_credit_rate`. `key_env` names a
separate environment variable holding the provider key in the worker or private
gateway; the JSON catalog contains no key. For example, one option may use
`key_env: PENTRAI_FAST_KEY` and another `PENTRAI_DEEP_KEY`. Without the JSON
catalog, the single `managed` option uses the `PENTRAI_LLM_*` values above and
one credit per token. The UI lists the configured options and their rates.
For the direct DeepSeek endpoint, use `https://api.deepseek.com/v1`. If
`PENTRAI_LLM_MODEL` is omitted, the managed option defaults to
`deepseek-flash`. The direct `deepseek-flash` and `deepseek-v4-pro` options
use the local DeepSeek reasoning adapter. [DeepSeek model catalog](https://api-docs.deepseek.com/api/list-models/)

Local source assessments offer Fast, Medium, and Full with 10-, 30-, and 60-minute
runner deadlines. Existing API values are `quick`, `standard`, and `deep`.
For a DeepSeek model that supports tool calls in thinking mode, add
`"reasoning_adapter": "deepseek"` to that catalog entry. The local worker sends
DeepSeek's low, high, and max effort settings respectively. Other entries use
the provider's default reasoning behavior. Configured provider keys stay in
their named environment variables. [DeepSeek thinking-mode API](https://api-docs.deepseek.com/guides/thinking_mode/)

When the worker picks up a queued assessment, the selected option resolves against
the current worker catalog. The worker rejects a missing option or a change
to its recorded credit rates. The current endpoint, provider model, and adapter
are used for that run. The deadline starts at runner admission, covers staging
and analysis, and is enforced by the signed lease and watchdog. Each model
request receives the selected time limit and current time remaining in its
system prompt. The prompt asks the model to reserve the final 60 seconds to
call `publish_report` with evidence already gathered. Provider effort travels
as an API setting. If the deadline is reached or the customer cancels, the
harness stops the container and persists a clearly labelled partial report from
the recorded progress; the report does not assert unsupported findings.

Run the API in another shell with `PENTRAI_LOCAL_HEXSTRIKE_ENABLED=true`.
Start the worker first: the API requires
its fresh heartbeat before accepting source scans. After the organization owner
records source assessment authority, select an input and a model and start the
assessment. To enable website assessments, also set
`PENTRAI_DYNAMIC_SCANS_ENABLED=true` in the API and worker shells before the
worker publishes readiness. Create the displayed TXT record at
`_pentrai-verification.<hostname>`, verify it, then submit the website-only or
combined source-and-website assessment. The worker rechecks proof and pins a
public target address. The Docker integration suite requires no provider
credentials or external website. It uses owned fixtures and mock DNS to exercise
authenticated upload, website-only execution, real MCP tool sessions, finding
persistence, reporting, and cleanup:

```powershell
$env:PENTRAI_DOCKER_INTEGRATION = 'true'
.\pentrai-env\Scripts\python.exe -m unittest tests.test_local_hexstrike_docker -v
```

The fixture model verifies the workflow on a known file. The local worker uses
a configured OpenAI-compatible model client when `PENTRAI_LOCAL_FIXTURE_MODEL`
is unset. Provider compatibility and analysis quality require separate tests
with the chosen model and evaluation corpus.

For local development after changing runner packages, set
`PENTRAI_LOCAL_CODE_ROOT` to the repository root. The worker mounts
`control_plane`, `execution_manager`, and `pentrai_pipeline` read-only into
`/opt/pentrai` so the container uses the working tree without rebuilding the
full HexStrike image. This is a local-only convenience; production must build
and pin the runner image. The mount excludes `CODEX.md`, credentials, `.tmp`,
and the rest of the repository.

The dashboard now includes a findings inbox, project baseline comparison, and
SARIF download. Issue, baseline, and comparison routes are under
`/v1/organizations/{organization_id}/projects/{project_id}/issues`,
`/baseline`, and `/assessment-comparisons`; SARIF is available at
`/v1/organizations/{organization_id}/scans/{scan_id}/findings.sarif`.
Historical findings can be attached to issues with
`python scripts/backfill_issues.py --organization-id ... --project-id ...`.
Dependency checks are performed by the assessment model; PentrAI does not run
its own dependency scanner over submitted code.

The API integration test `tests/test_control_plane_api.py` covers the local
upload grant, bounded ZIP upload, SHA-256 finalization, authorization-scoped
scan creation, idempotency, tenant denial, finding/report reads, read-only scan
questions, and event replay.
The portable wiring suite uses an owned fixture, a simulated model endpoint,
and mock HexStrike MCP sessions. It checks intake, agent-selected tool calls,
agent-authored report persistence, evidence validation, report retrieval, and
the cleanup contract without Docker.

```powershell
.\pentrai-env\Scripts\python.exe -m unittest tests.test_assessment_wiring -v
```

To verify the agentic HexStrike harness with the complete fixture suite inside
an isolated container, build the full runner image above and run:

```powershell
python scripts/verify_source_review_sandbox.py
```

The command mounts only a temporary copy of Python source and fixtures. Before
running tests, it checks the non-root user, sandbox network interfaces,
read-only mounts, restricted scratch space, and absence of provider keys and
Docker control. Tests use mock DNS/provider responses and do not require an
external website.
The suite covers a mock provider with mock MCP tools and a real HexStrike
server/MCP exchange. It uses synthetic files, starts the actual runner
subprocess inside the sandbox, and verifies agent publication through
`publish_report`. It substitutes only the nested Docker launch and cleanup
calls. Legacy read-only source MCP unit tests also remain in the suite, but
that standalone server is no longer the product assessment path.

To test the application code packaged in a newly built image, pass its tag
with `--image`. That mode mounts the test fixtures only and runs the
entrypoint installed in the image.

```powershell
python scripts/verify_source_review_sandbox.py --image pentrai/hexstrike-runner:local
```

The cluster deployment requires `PENTRAI_NATIVE_RUNNER_READY=true` and a fresh
dispatcher heartbeat after cluster preflight and containment acceptance. Select
one execution mode per deployment. Local object bytes live under the ignored
`.tmp` directory. Production authentication uses OIDC.

For the offline SCA integration test, provision the pinned OSV Scanner binary
and local vulnerability database under `.tmp` as documented in
`tests/test_offline_osv_adapter.py`. The test skips if those assets are absent.
