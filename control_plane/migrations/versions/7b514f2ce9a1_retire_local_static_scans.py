"""Close unfinished scans whose local execution backend was removed.

Revision ID: 7b514f2ce9a1
Revises: e1a7c28d95f4
"""

from alembic import op

revision = "7b514f2ce9a1"
down_revision = "e1a7c28d95f4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    unfinished = """
        scans.execution_backend = 'local_static'
          AND scans.state NOT IN ('COMPLETED', 'FAILED', 'CANCELLED')
          AND NOT EXISTS (
              SELECT 1 FROM runner_leases
              WHERE runner_leases.scan_id = scans.id AND runner_leases.cleaned_at IS NULL
          )
    """
    op.execute(f"""
        UPDATE scan_grants
        SET revoked_at = CURRENT_TIMESTAMP
        WHERE revoked_at IS NULL AND EXISTS (
            SELECT 1 FROM scans
            WHERE scans.id = scan_grants.scan_id
              AND scans.organization_id = scan_grants.organization_id
              AND {unfinished}
        )
    """)
    op.execute(f"""
        UPDATE scans
        SET state = 'FAILED', updated_at = CURRENT_TIMESTAMP
        WHERE {unfinished}
    """)


def downgrade() -> None:
    # Reopening scans would restart work whose phase and workspace are unknown.
    pass
