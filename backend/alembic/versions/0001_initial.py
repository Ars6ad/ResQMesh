"""Initial ResQMesh Phase 4 schema (ciphertext-only SOS + control + staff auth).

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "districts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("code", sa.String(32), nullable=False, unique=True),
        sa.Column("enc_key_id_hex", sa.String(16), nullable=False, unique=True),
        sa.Column("sign_key_id_hex", sa.String(16), nullable=False, unique=True),
        sa.Column("sign_ed25519_pub_hex", sa.String(64), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_index("ix_districts_enc_key_id_hex", "districts", ["enc_key_id_hex"])
    op.create_index("ix_districts_sign_key_id_hex", "districts", ["sign_key_id_hex"])

    op.create_table(
        "staff_users",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("email", sa.String(255), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("district_id", sa.String(36), sa.ForeignKey("districts.id"), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_index("ix_staff_users_email", "staff_users", ["email"])
    op.create_index("ix_staff_users_district_id", "staff_users", ["district_id"])

    op.create_table(
        "staff_sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("staff_users.id"), nullable=False),
        sa.Column("csrf_token", sa.String(64), nullable=False),
        sa.Column("created_at_sec", sa.BigInteger(), nullable=False),
        sa.Column("expires_at_sec", sa.BigInteger(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_staff_sessions_user_id", "staff_sessions", ["user_id"])

    op.create_table(
        "sos_ciphertexts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("server_seq", sa.BigInteger(), nullable=False),
        sa.Column("domain_tag", sa.Integer(), nullable=False),
        sa.Column("dedup_hash", sa.String(64), nullable=False),
        sa.Column("key_id_hex", sa.String(16), nullable=False),
        sa.Column("district_id", sa.String(36), sa.ForeignKey("districts.id"), nullable=False),
        sa.Column("msg_id_hex", sa.String(32), nullable=False),
        sa.Column("hop_limit_received", sa.Integer(), nullable=False),
        sa.Column("created_at_sec", sa.BigInteger(), nullable=False),
        sa.Column("expires_at_sec", sa.BigInteger(), nullable=False),
        sa.Column("received_at_sec", sa.BigInteger(), nullable=False),
        sa.Column("clock_suspect", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("raw_frame", sa.LargeBinary(), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), nullable=False, server_default="0"),
        sa.UniqueConstraint("domain_tag", "dedup_hash", name="uq_sos_domain_dedup"),
    )
    op.create_index("ix_sos_ciphertexts_server_seq", "sos_ciphertexts", ["server_seq"])
    op.create_index("ix_sos_district_seq", "sos_ciphertexts", ["district_id", "server_seq"])

    op.create_table(
        "control_messages",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("server_seq", sa.BigInteger(), nullable=False),
        sa.Column("domain_tag", sa.Integer(), nullable=False),
        sa.Column("frame_type", sa.Integer(), nullable=False),
        sa.Column("dedup_hash", sa.String(64), nullable=False),
        sa.Column("key_id_hex", sa.String(16), nullable=False),
        sa.Column("district_id", sa.String(36), sa.ForeignKey("districts.id"), nullable=True),
        sa.Column("raw_frame", sa.LargeBinary(), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("published_at_sec", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("domain_tag", "dedup_hash", name="uq_ctrl_domain_dedup"),
    )
    op.create_index("ix_control_messages_server_seq", "control_messages", ["server_seq"])
    op.create_index("ix_ctrl_domain_seq", "control_messages", ["domain_tag", "server_seq"])

    op.create_table(
        "health_counters",
        sa.Column("event_type", sa.String(48), primary_key=True),
        sa.Column("count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("updated_at_sec", sa.BigInteger(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("health_counters")
    op.drop_table("control_messages")
    op.drop_table("sos_ciphertexts")
    op.drop_table("staff_sessions")
    op.drop_table("staff_users")
    op.drop_table("districts")
