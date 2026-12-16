"""add explicit report kind and partial reason

Revision ID: m0reportkind
Revises: 7b514f2ce9a1
Create Date: 2026-12-10
"""

from alembic import op
import sqlalchemy as sa


revision = "m0reportkind"
down_revision = "7b514f2ce9a1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_reports", sa.Column(
        "kind", sa.String(length=16), nullable=False, server_default="complete"))
    op.add_column("scan_reports", sa.Column(
        "partial_reason", sa.String(length=16), nullable=True))
    op.add_column("scan_reports", sa.Column("coverage", sa.JSON(), nullable=True))
    # Historical partial reports are identified by their heading or by the
    # partial-report audit event. Reason is recoverable from the heading text.
    op.execute(
        "UPDATE scan_reports SET kind='partial' "
        "WHERE markdown LIKE '# PentrAI partial assessment%' "
        "OR scan_id IN (SELECT scan_id FROM audit_events "
        "WHERE action='scan.partial_report')"
    )
    op.execute(
        "UPDATE scan_reports SET partial_reason='cancelled' "
        "WHERE kind='partial' AND markdown LIKE '%customer cancelled%'"
    )
    op.execute(
        "UPDATE scan_reports SET partial_reason='deadline' "
        "WHERE kind='partial' AND partial_reason IS NULL"
    )


def downgrade() -> None:
    op.drop_column("scan_reports", "coverage")
    op.drop_column("scan_reports", "partial_reason")
    op.drop_column("scan_reports", "kind")
