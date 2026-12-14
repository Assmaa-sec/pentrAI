"""Add developer console accounts, tickets, pricing, and audit.

Revision ID: m2platformadmin
Revises: m1expansion
"""

from alembic import op
import sqlalchemy as sa


revision = "m2platformadmin"
down_revision = "m1expansion"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("platform_operators",
                    sa.Column("id", sa.String(36), primary_key=True),
                    sa.Column("email", sa.String(254), nullable=False, unique=True),
                    sa.Column("password_hash", sa.String(160), nullable=False),
                    sa.Column("active", sa.Boolean(), nullable=False),
                    sa.Column("failed_attempts", sa.Integer(), nullable=False),
                    sa.Column("locked_until", sa.DateTime(timezone=True)))
    op.create_table("platform_sessions",
                    sa.Column("token_digest", sa.String(64), primary_key=True),
                    sa.Column("operator_id", sa.String(36), sa.ForeignKey("platform_operators.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_platform_sessions_operator_id", "platform_sessions", ["operator_id"])
    op.create_index("ix_platform_sessions_expires_at", "platform_sessions", ["expires_at"])
    op.create_table("support_tickets",
                    sa.Column("id", sa.String(36), primary_key=True),
                    sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
                    sa.Column("title", sa.String(160), nullable=False),
                    sa.Column("message", sa.Text(), nullable=False),
                    sa.Column("status", sa.String(20), nullable=False),
                    sa.Column("priority", sa.String(12), nullable=False),
                    sa.Column("response", sa.Text(), nullable=False),
                    sa.Column("version", sa.Integer(), nullable=False),
                    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_support_tickets_organization_id", "support_tickets", ["organization_id"])
    op.create_index("ix_support_tickets_updated_at", "support_tickets", ["updated_at"])
    op.create_table("platform_model_pricing",
                    sa.Column("model_id", sa.String(40), primary_key=True),
                    sa.Column("label", sa.String(80), nullable=False),
                    sa.Column("prompt_credit_rate", sa.Integer(), nullable=False),
                    sa.Column("completion_credit_rate", sa.Integer(), nullable=False),
                    sa.Column("version", sa.Integer(), nullable=False))
    op.create_table("platform_audit_events",
                    sa.Column("id", sa.String(36), primary_key=True),
                    sa.Column("operator_id", sa.String(36), sa.ForeignKey("platform_operators.id", ondelete="RESTRICT"), nullable=False),
                    sa.Column("action", sa.String(60), nullable=False),
                    sa.Column("resource_id", sa.String(40), nullable=False),
                    sa.Column("idempotency_key", sa.String(36), unique=True),
                    sa.Column("payload", sa.JSON(), nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_platform_audit_events_created_at", "platform_audit_events", ["created_at"])


def downgrade():
    op.drop_table("platform_audit_events")
    op.drop_table("platform_model_pricing")
    op.drop_table("support_tickets")
    op.drop_table("platform_sessions")
    op.drop_table("platform_operators")
