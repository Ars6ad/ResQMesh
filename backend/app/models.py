"""SQLAlchemy 2.0 models (PostgreSQL 16 + SQLite test compatible)."""

from __future__ import annotations

import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class District(Base):
    __tablename__ = "districts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    enc_key_id_hex: Mapped[str] = mapped_column(String(16), unique=True, index=True, nullable=False)
    sign_key_id_hex: Mapped[str] = mapped_column(String(16), unique=True, index=True, nullable=False)
    sign_ed25519_pub_hex: Mapped[str] = mapped_column(String(64), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class StaffUser(Base):
    __tablename__ = "staff_users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)  # Argon2id
    role: Mapped[str] = mapped_column(String(32), nullable=False)  # DISPATCHER | DISTRICT_ADMIN
    district_id: Mapped[str] = mapped_column(ForeignKey("districts.id"), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfa_secret_b32: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_totp_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until_sec: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)


class StaffSession(Base):
    __tablename__ = "staff_sessions"

    # SHA/BLAKE2b hash of the opaque cookie token (never store raw session tokens!).
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("staff_users.id"), nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class SosCiphertext(Base):
    __tablename__ = "sos_ciphertexts"
    __table_args__ = (
        UniqueConstraint("domain_tag", "dedup_hash", name="uq_sos_domain_dedup"),
        Index("ix_sos_district_seq", "district_id", "server_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    server_seq: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    domain_tag: Mapped[int] = mapped_column(Integer, nullable=False)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id_hex: Mapped[str] = mapped_column(String(16), nullable=False)
    district_id: Mapped[str] = mapped_column(ForeignKey("districts.id"), nullable=False)
    msg_id_hex: Mapped[str] = mapped_column(String(32), nullable=False)
    hop_limit_received: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
    received_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
    clock_suspect: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    raw_frame: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # CIPHERTEXT ONLY
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class ControlMessage(Base):
    __tablename__ = "control_messages"
    __table_args__ = (
        UniqueConstraint("domain_tag", "dedup_hash", name="uq_ctrl_domain_dedup"),
        Index("ix_ctrl_domain_seq", "domain_tag", "server_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    server_seq: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    domain_tag: Mapped[int] = mapped_column(Integer, nullable=False)
    frame_type: Mapped[int] = mapped_column(Integer, nullable=False)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id_hex: Mapped[str] = mapped_column(String(16), nullable=False)
    district_id: Mapped[str | None] = mapped_column(ForeignKey("districts.id"), nullable=True)
    raw_frame: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False)
    published_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)


class HealthCounter(Base):
    __tablename__ = "health_counters"

    event_type: Mapped[str] = mapped_column(String(48), primary_key=True)
    count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    updated_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    timestamp_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
    district_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    detail_json: Mapped[str] = mapped_column(String(1024), nullable=False, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class RescueTeam(Base):
    __tablename__ = "rescue_teams"
    __table_args__ = (UniqueConstraint("district_id", "name", name="uq_team_district_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    district_id: Mapped[str] = mapped_column(ForeignKey("districts.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="AVAILABLE", nullable=False)
    created_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)


class IncidentAssignment(Base):
    __tablename__ = "incident_assignments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    district_id: Mapped[str] = mapped_column(ForeignKey("districts.id"), nullable=False, index=True)
    sos_id: Mapped[str] = mapped_column(ForeignKey("sos_ciphertexts.id"), nullable=False, index=True)
    team_id: Mapped[str] = mapped_column(ForeignKey("rescue_teams.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="TEAM_ASSIGNED", nullable=False)
    assigned_by_user_id: Mapped[str] = mapped_column(ForeignKey("staff_users.id"), nullable=False)
    note: Mapped[str] = mapped_column(String(240), default="", nullable=False)
    updated_at_sec: Mapped[int] = mapped_column(BigInteger, nullable=False)
