"""issues, source locations, baselines, and dependency inventories

Revision ID: m1expansion
Revises: m0reportkind
Create Date: 2026-12-10
"""

from alembic import op
import sqlalchemy as sa


revision = "m1expansion"
down_revision = "m0reportkind"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_findings", sa.Column("rule_id", sa.String(length=200), nullable=True))
    op.add_column("scan_findings", sa.Column("path", sa.String(length=2048), nullable=True))
    op.add_column("scan_findings", sa.Column("start_line", sa.Integer(), nullable=True))
    op.add_column("scan_findings", sa.Column("end_line", sa.Integer(), nullable=True))
    op.add_column("scan_findings", sa.Column("symbol", sa.String(length=500), nullable=True))
    op.add_column("scan_findings", sa.Column("package_name", sa.String(length=500), nullable=True))
    op.add_column("scan_findings", sa.Column("package_version", sa.String(length=500), nullable=True))
    op.add_column("scan_findings", sa.Column(
        "location_verified", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("scan_findings", sa.Column("fingerprint", sa.String(length=200), nullable=True))
    op.add_column("scan_findings", sa.Column(
        "fingerprint_version", sa.Integer(), nullable=False, server_default="1"))

    op.create_table(
        "project_issues",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("triage_state", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("assignee_membership_id", sa.String(length=36), sa.ForeignKey("memberships.id", ondelete="SET NULL"), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_project_issues_organization_id", "project_issues", ["organization_id"])
    op.create_index("ix_project_issues_project_id", "project_issues", ["project_id"])
    op.create_index("ix_project_issues_triage_state", "project_issues", ["triage_state"])
    op.create_index("ix_project_issues_assignee_membership_id", "project_issues", ["assignee_membership_id"])
    op.create_index("ix_project_issues_due_at", "project_issues", ["due_at"])
    op.create_index("ix_project_issues_updated_at", "project_issues", ["updated_at"])

    op.create_table(
        "issue_fingerprints",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("fingerprint", sa.String(length=200), nullable=False),
        sa.Column("issue_id", sa.String(length=36), sa.ForeignKey("project_issues.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "project_id", "version", "fingerprint"),
    )
    op.create_index("ix_issue_fingerprints_organization_id", "issue_fingerprints", ["organization_id"])
    op.create_index("ix_issue_fingerprints_project_id", "issue_fingerprints", ["project_id"])
    op.create_index("ix_issue_fingerprints_issue_id", "issue_fingerprints", ["issue_id"])

    op.create_table(
        "issue_observations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("issue_id", sa.String(length=36), sa.ForeignKey("project_issues.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", sa.String(length=36), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_finding_id", sa.String(length=36), sa.ForeignKey("scan_findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("match_method", sa.String(length=32), nullable=False, server_default="legacy"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("scan_finding_id"),
    )
    op.create_index("ix_issue_observations_organization_id", "issue_observations", ["organization_id"])
    op.create_index("ix_issue_observations_project_id", "issue_observations", ["project_id"])
    op.create_index("ix_issue_observations_issue_id", "issue_observations", ["issue_id"])
    op.create_index("ix_issue_observations_scan_id", "issue_observations", ["scan_id"])

    op.create_table(
        "issue_activity",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("issue_id", sa.String(length=36), sa.ForeignKey("project_issues.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_id", sa.String(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("before_json", sa.JSON(), nullable=True),
        sa.Column("after_json", sa.JSON(), nullable=True),
        sa.Column("comment", sa.String(length=2000), nullable=True),
        sa.Column("idempotency_key", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_issue_activity_organization_id", "issue_activity", ["organization_id"])
    op.create_index("ix_issue_activity_project_id", "issue_activity", ["project_id"])
    op.create_index("ix_issue_activity_issue_id", "issue_activity", ["issue_id"])
    op.create_index("ix_issue_activity_created_at", "issue_activity", ["created_at"])
    op.create_index("ix_issue_activity_idempotency", "issue_activity",
                    ["issue_id", "idempotency_key"], unique=True)

    op.create_table(
        "project_settings",
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("baseline_scan_id", sa.String(length=36), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("baseline_actor_id", sa.String(length=36), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_project_settings_organization_id", "project_settings", ["organization_id"])


def downgrade() -> None:
    op.drop_index("ix_project_settings_organization_id", table_name="project_settings")
    op.drop_table("project_settings")
    op.drop_index("ix_issue_activity_idempotency", table_name="issue_activity")
    op.drop_index("ix_issue_activity_created_at", table_name="issue_activity")
    op.drop_index("ix_issue_activity_issue_id", table_name="issue_activity")
    op.drop_index("ix_issue_activity_project_id", table_name="issue_activity")
    op.drop_index("ix_issue_activity_organization_id", table_name="issue_activity")
    op.drop_table("issue_activity")
    op.drop_index("ix_issue_observations_scan_id", table_name="issue_observations")
    op.drop_index("ix_issue_observations_issue_id", table_name="issue_observations")
    op.drop_index("ix_issue_observations_project_id", table_name="issue_observations")
    op.drop_index("ix_issue_observations_organization_id", table_name="issue_observations")
    op.drop_table("issue_observations")
    op.drop_index("ix_issue_fingerprints_issue_id", table_name="issue_fingerprints")
    op.drop_index("ix_issue_fingerprints_project_id", table_name="issue_fingerprints")
    op.drop_index("ix_issue_fingerprints_organization_id", table_name="issue_fingerprints")
    op.drop_table("issue_fingerprints")
    op.drop_index("ix_project_issues_updated_at", table_name="project_issues")
    op.drop_index("ix_project_issues_due_at", table_name="project_issues")
    op.drop_index("ix_project_issues_assignee_membership_id", table_name="project_issues")
    op.drop_index("ix_project_issues_triage_state", table_name="project_issues")
    op.drop_index("ix_project_issues_project_id", table_name="project_issues")
    op.drop_index("ix_project_issues_organization_id", table_name="project_issues")
    op.drop_table("project_issues")
    op.drop_column("scan_findings", "fingerprint_version")
    op.drop_column("scan_findings", "fingerprint")
    op.drop_column("scan_findings", "location_verified")
    op.drop_column("scan_findings", "package_version")
    op.drop_column("scan_findings", "package_name")
    op.drop_column("scan_findings", "symbol")
    op.drop_column("scan_findings", "end_line")
    op.drop_column("scan_findings", "start_line")
    op.drop_column("scan_findings", "path")
    op.drop_column("scan_findings", "rule_id")
