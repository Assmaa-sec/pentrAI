# PentrAI developer console

Open `/admin` from the same origin as the customer dashboard. The local URL is `http://127.0.0.1:5173/admin`. Developer accounts use separate authentication from customer workspace roles.

## Provision access

From the repository root, point `PENTRAI_DATABASE_URL` at the database used by the API. Run migrations before creating the first developer account.

~~~powershell
$env:PENTRAI_DATABASE_URL = 'sqlite+pysqlite:///.tmp/control-plane-local.db'
.\pentrai-env\Scripts\python.exe -m alembic upgrade head
.\pentrai-env\Scripts\python.exe -m control_plane.platform_auth developer@example.com
~~~

Use the database URL from the running API if it differs from the example. The command prompts for a password of 15–256 characters and confirmation. Running it again for the same email resets the password, unlocks the account, and invalidates its existing developer sessions. Use `--disable` to deactivate an account and revoke its sessions. There is no built-in developer account or public registration page.

The API permits HTTP sign-in only for an explicitly enabled local development app reached on loopback. Serve the production frontend and `/v1/platform/*` on one HTTPS origin. Preserve the public host and HTTPS scheme at the trusted reverse proxy, and apply a login request-rate limit at the proxy. The API also bounds concurrent password checks per process and temporarily locks accounts after repeated failures. Developer sessions use a host-only HTTP-only cookie, expire after eight hours, and are revoked on sign-out. Platform mutations use a platform request header and reject a different browser origin.

## Console views

| View | Operations |
| --- | --- |
| Overview | Workspace and ticket counts, credits used, overdue cleanup, service readiness, and recent assessment states |
| Tickets | View customer support tickets, filter by status, prioritize, resolve, and reply |
| Monitoring | Check recorded worker readiness, overdue leases, and recent assessment states. Refreshes every 30 seconds while visible |
| Billing | View available, reserved, and spent assessment credits by workspace. Grant credits with a reason and an idempotent request |
| Models | View configured provider model IDs and whether credentials are present in the API process. Edit the display label and per-token credit rates |
| Audit | Review attributed ticket, credit, and model changes |

Customers create tickets and read replies from **Support** in the workspace. A ticket is visible to members of its organization and has one editable reply. Billing uses PentrAI’s internal credit ledger. Provider invoices and payment collection are outside this interface.

Model labels and credit rates apply to new reservations through the existing customer catalog. Billing for existing assessments and retries uses their original recorded rates. The assessment creation audit records both rates. If a local assessment’s saved rates differ from the worker’s model pricing, Activity shows a pricing warning and the reservation is released. Configure endpoint URLs, model IDs, provider adapters, and credentials in the deployment environment. The console never returns credential values.

## Checks

~~~powershell
.\pentrai-env\Scripts\python.exe -m unittest tests.test_platform_admin
.\pentrai-env\Scripts\python.exe -m alembic check
npm.cmd --prefix web run build
~~~
