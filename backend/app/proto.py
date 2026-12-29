"""Standalone copy of ResQMesh v1 protocol verification (public-key & PoW only).

The backend NEVER holds district private keys and NEVER decrypts SOS payloads.
Matches protocol/resqmesh_proto.py and docs/PROTOCOL.md byte-for-byte.
"""

from __future__ import annotations

import struct
from typing import Any

from nacl.bindings import crypto_sign_open
from nacl.encoding import RawEncoder
from nacl.exceptions import BadSignatureError
from nacl.hash import blake2b

PROTOCOL_VERSION = 0x01
DOMAIN_LIVE = 0x01
DOMAIN_PRACTICE = 0x02

FRAME_SOS = 0x01
FRAME_ALERT = 0x02
FRAME_ACK = 0x03
FRAME_KEYSET = 0x04

MAX_FRAME_BYTES = 4096
MAX_HOP_LIMIT = 10
SOS_OVERHEAD = 54
CTRL_OVERHEAD = 78
SEALED_BOX_OVERHEAD = 48

PREFIX_KEY_ID = b"ResQMesh-KeyID-v1"
PREFIX_POW = b"ResQMesh-PoW-v1"
PREFIX_SOS_DEDUP = b"ResQMesh-SOS-Dedup-v1"
PREFIX_CTRL_SIG = b"ResQMesh-Ctrl-v1"
PREFIX_CTRL_DEDUP = b"ResQMesh-Ctrl-Dedup-v1"


def blake2b_256(data: bytes) -> bytes:
    return blake2b(data, digest_size=32, encoder=RawEncoder)


def derive_key_id(pubkey_32: bytes) -> bytes:
    if len(pubkey_32) != 32:
        raise ValueError("public key must be 32 bytes")
    return blake2b_256(PREFIX_KEY_ID + pubkey_32)[:8]


def leading_zero_bits(digest: bytes) -> int:
    total = 0
    for byte in digest:
        if byte == 0:
            total += 8
        else:
            total += 8 - byte.bit_length()
            break
    return total


def verify_sos_frame(frame: bytes, expected_domain: int, min_pow_bits: int) -> dict[str, Any]:
    """Validate fixed header, domain, hop_limit, and BLAKE2b PoW over the sealed packet.

    NEVER drops solely because created_at/expires_at disagrees with server clock.
    NEVER parses sealed_payload.
    """
    if len(frame) < SOS_OVERHEAD + SEALED_BOX_OVERHEAD or len(frame) > MAX_FRAME_BYTES:
        raise ValueError("invalid_size")
    version, domain_tag, frame_type, hop_limit = struct.unpack(">BBBB", frame[:4])
    if version != PROTOCOL_VERSION:
        raise ValueError("unknown_version")
    if domain_tag != expected_domain:
        raise ValueError("wrong_domain")
    if frame_type != FRAME_SOS:
        raise ValueError("wrong_frame_type")
    if hop_limit > MAX_HOP_LIMIT:
        hop_limit = MAX_HOP_LIMIT

    key_id = frame[4:12]
    msg_id = frame[12:28]
    created_at, expires_at, sealed_len = struct.unpack(">qqH", frame[28:46])
    if sealed_len < SEALED_BOX_OVERHEAD or SOS_OVERHEAD + sealed_len != len(frame):
        raise ValueError("length_mismatch")
    sealed = frame[46 : 46 + sealed_len]
    pow_nonce = struct.unpack(">Q", frame[46 + sealed_len : 54 + sealed_len])[0]

    common = (
        struct.pack(">BBB", version, domain_tag, frame_type)
        + key_id
        + msg_id
        + struct.pack(">qqH", created_at, expires_at, sealed_len)
        + sealed
    )
    pow_hash = blake2b_256(PREFIX_POW + common + struct.pack(">Q", pow_nonce))
    if leading_zero_bits(pow_hash) < min_pow_bits:
        raise ValueError("invalid_pow")
    dedup_hash = blake2b_256(PREFIX_SOS_DEDUP + common)

    return {
        "domain_tag": domain_tag,
        "frame_type": frame_type,
        "hop_limit": hop_limit,
        "key_id_hex": key_id.hex(),
        "msg_id_hex": msg_id.hex(),
        "created_at_sec": created_at,
        "expires_at_sec": expires_at,
        "dedup_hash": dedup_hash.hex(),
        "byte_size": len(frame),
    }


def verify_control_frame(
    frame: bytes,
    expected_domain: int,
    trusted_keys_by_id_hex: dict[str, bytes],
) -> dict[str, Any]:
    """Verify ControlFrame header, key_id, and Ed25519 signature over verbatim bytes."""
    if len(frame) < CTRL_OVERHEAD + 1 or len(frame) > MAX_FRAME_BYTES:
        raise ValueError("invalid_size")
    version, domain_tag, frame_type, hop_limit = struct.unpack(">BBBB", frame[:4])
    if version != PROTOCOL_VERSION:
        raise ValueError("unknown_version")
    if domain_tag != expected_domain:
        raise ValueError("wrong_domain")
    if frame_type not in (FRAME_ALERT, FRAME_ACK, FRAME_KEYSET):
        raise ValueError("unknown_frame_type")
    if hop_limit > MAX_HOP_LIMIT:
        hop_limit = MAX_HOP_LIMIT

    key_id = frame[4:12]
    body_len = struct.unpack(">H", frame[12:14])[0]
    if body_len < 1 or CTRL_OVERHEAD + body_len != len(frame):
        raise ValueError("length_mismatch")
    signed_body = frame[14 : 14 + body_len]
    sig = frame[14 + body_len : 78 + body_len]

    key_id_hex = key_id.hex()
    pub = trusted_keys_by_id_hex.get(key_id_hex)
    if pub is None:
        raise ValueError("unknown_key_id")

    common = struct.pack(">BBB", version, domain_tag, frame_type) + key_id + struct.pack(">H", body_len) + signed_body
    try:
        crypto_sign_open(sig + PREFIX_CTRL_SIG + common, pub)
    except BadSignatureError as exc:
        raise ValueError("invalid_signature") from exc

    dedup_hash = blake2b_256(PREFIX_CTRL_DEDUP + common)
    return {
        "domain_tag": domain_tag,
        "frame_type": frame_type,
        "hop_limit": hop_limit,
        "key_id_hex": key_id_hex,
        "dedup_hash": dedup_hash.hex(),
        "byte_size": len(frame),
    }
