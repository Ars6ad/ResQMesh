"""Append-only BLAKE2b-256 hash-chained tamper-evident audit log."""

import json
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog
from app.proto import blake2b_256

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    seq: int,
    timestamp_sec: int,
    district_id: str | None,
    actor_user_id: str | None,
    action: str,
    target_id: str,
    detail_json: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq": seq,
            "ts": timestamp_sec,
            "district_id": district_id or "",
            "actor_user_id": actor_user_id or "",
            "action": action,
            "target_id": target_id,
            "detail": detail_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return blake2b_256(b"ResQMesh-Audit-v1" + payload).hex()


def append_audit(
    db: Session,
    action: str,
    district_id: str | None = None,
    actor_user_id: str | None = None,
    target_id: str = "",
    detail: dict[str, Any] | None = None,
    now_sec: int | None = None,
) -> AuditLog:
    ts = int(time.time()) if now_sec is None else now_sec
    last = db.execute(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)).scalar_one_or_none()
    seq = 1 if last is None else last.seq + 1
    prev_hash = GENESIS_HASH if last is None else last.entry_hash
    detail_json = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"))
    entry_hash = compute_entry_hash(seq, ts, district_id, actor_user_id, action, target_id, detail_json, prev_hash)
    row = AuditLog(
        seq=seq,
        timestamp_sec=ts,
        district_id=district_id,
        actor_user_id=actor_user_id,
        action=action,
        target_id=target_id,
        detail_json=detail_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    return row


def verify_audit_chain(db: Session) -> dict[str, Any]:
    rows = db.execute(select(AuditLog).order_by(AuditLog.seq.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    expected_seq = 1
    for r in rows:
        if r.seq != expected_seq:
            return {
                "valid": False,
                "count": len(rows),
                "head_hash": expected_prev,
                "broken_seq": r.seq,
                "reason": "sequence_gap_or_deletion",
            }
        if r.prev_hash != expected_prev:
            return {
                "valid": False,
                "count": len(rows),
                "head_hash": expected_prev,
                "broken_seq": r.seq,
                "reason": "prev_hash_mismatch",
            }
        recomputed = compute_entry_hash(
            r.seq,
            r.timestamp_sec,
            r.district_id,
            r.actor_user_id,
            r.action,
            r.target_id,
            r.detail_json,
            r.prev_hash,
        )
        if recomputed != r.entry_hash:
            return {
                "valid": False,
                "count": len(rows),
                "head_hash": expected_prev,
                "broken_seq": r.seq,
                "reason": "entry_hash_mismatch",
            }
        expected_prev = r.entry_hash
        expected_seq += 1
    return {
        "valid": True,
        "count": len(rows),
        "head_hash": expected_prev,
        "broken_seq": None,
        "reason": None,
    }
