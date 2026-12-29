"""Phase 6 hardening: MFA fields, append-only audit chain, rescue teams & assignments.

Revision ID: 0002_phase6_hardening
Revises: 0001_initial
Create Date: 2026-12-30
"""

import sqlalchemy as sa
from alembic import op

revision = "0002_phase6_hardening"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("staff_users", sa.Column("mfa_secret_b32", sa.String(64), nullable=True))
    op.add_column("staff_users", sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("staff_users", sa.Column("last_totp_step", sa.BigInteger(), nullable=True))
    op.add_column("staff_users", sa.Column("failed_login_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("staff_users", sa.Column("locked_until_sec", sa.BigInteger(), nullable=False, server_default="0"))

    op.create_table(
        "audit_logs",
        sa.Column("seq", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("timestamp_sec", sa.BigInteger(), nullable=False),
        sa.Column("district_id", sa.String(36), nullable=True),
        sa.Column("actor_user_id", sa.String(36), nullable=True),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target_id", sa.String(128), nullable=False, server_default=""),
        sa.Column("detail_json", sa.String(1024), nullable=False, server_default="{}"),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False, unique=True),
    )
    op.create_index("ix_audit_logs_district_id", "audit_logs", ["district_id"])

    op.create_table(
        "rescue_teams",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("district_id", sa.String(36), sa.ForeignKey("districts.id"), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="AVAILABLE"),
        sa.Column("created_at_sec", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("district_id", "name", name="uq_team_district_name"),
    )
    op.create_index("ix_rescue_teams_district_id", "rescue_teams", ["district_id"])

    op.create_table(
        "incident_assignments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("district_id", sa.String(36), sa.ForeignKey("districts.id"), nullable=False),
        sa.Column("sos_id", sa.String(36), sa.ForeignKey("sos_ciphertexts.id"), nullable=False),
        sa.Column("team_id", sa.String(36), sa.ForeignKey("rescue_teams.id"), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="TEAM_ASSIGNED"),
        sa.Column("assigned_by_user_id", sa.String(36), sa.ForeignKey("staff_users.id"), nullable=False),
        sa.Column("note", sa.String(240), nullable=False, server_default=""),
        sa.Column("updated_at_sec", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_incident_assignments_district_id", "incident_assignments", ["district_id"])
    op.create_index("ix_incident_assignments_sos_id", "incident_assignments", ["sos_id"])
    op.create_index("ix_incident_assignments_team_id", "incident_assignments", ["team_id"])


def downgrade() -> None:
    op.drop_table("incident_assignments")
    op.drop_table("rescue_teams")
    op.drop_table("audit_logs")
    op.drop_column("staff_users", "locked_until_sec")
    op.drop_column("staff_users", "failed_login_count")
    op.drop_column("staff_users", "last_totp_step")
    op.drop_column("staff_users", "mfa_enabled")
    op.drop_column("staff_users", "mfa_secret_b32")
