"""ResQMesh v1 Wire Protocol (Canonical CBOR + libsodium via PyNaCl).

Matches docs/PROTOCOL.md and protocol/schema.cddl byte-for-byte.
"""

from __future__ import annotations

import struct
from typing import Any

from nacl.bindings import (
    crypto_box_seal,
    crypto_box_seal_open,
    crypto_sign,
    crypto_sign_open,
    crypto_sign_seed_keypair,
)
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.hash import blake2b
from nacl.encoding import RawEncoder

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
ROUND_BUCKET_SEC = 300
DEFAULT_TTL_SEC = 72 * 3600
MAX_TTL_SEC = 7 * 24 * 3600
DEFAULT_MIN_POW_BITS = 14

PREFIX_KEY_ID = b"ResQMesh-KeyID-v1"
PREFIX_POW = b"ResQMesh-PoW-v1"
PREFIX_SOS_DEDUP = b"ResQMesh-SOS-Dedup-v1"
PREFIX_SOS_INNER = b"ResQMesh-SOS-Inner-v1"
PREFIX_CTRL_SIG = b"ResQMesh-Ctrl-v1"
PREFIX_CTRL_DEDUP = b"ResQMesh-Ctrl-Dedup-v1"


def crypto_sign_detached(msg: bytes, sk: bytes) -> bytes:
    return crypto_sign(msg, sk)[:64]


def crypto_sign_verify_detached(msg: bytes, sig: bytes, pk: bytes) -> None:
    if len(sig) != 64:
        raise BadSignatureError("Signature must be 64 bytes")
    crypto_sign_open(sig + msg, pk)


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


def round_created_at(now_epoch_sec: int) -> int:
    return (now_epoch_sec // ROUND_BUCKET_SEC) * ROUND_BUCKET_SEC


# ---------------------------------------------------------------------------
# Strict RFC 8949 §4.2.1 Core Deterministic CBOR codec
# Supports: uint, nint, bstr, tstr, array, map (int keys sorted), bool, null.
# Rejects: floats, tags, indefinite lengths, non-shortest ints, dup/unsorted
#          map keys, trailing bytes, invalid UTF-8, excessive nesting.
# ---------------------------------------------------------------------------

def _encode_head(major: int, val: int) -> bytes:
    if val < 0:
        raise ValueError("CBOR head value must be non-negative")
    prefix = major << 5
    if val < 24:
        return struct.pack(">B", prefix | val)
    if val <= 0xFF:
        return struct.pack(">BB", prefix | 24, val)
    if val <= 0xFFFF:
        return struct.pack(">BH", prefix | 25, val)
    if val <= 0xFFFFFFFF:
        return struct.pack(">BI", prefix | 26, val)
    if val <= 0xFFFFFFFFFFFFFFFF:
        return struct.pack(">BQ", prefix | 27, val)
    raise ValueError("CBOR integer exceeds uint64")


def cbor_encode(value: Any) -> bytes:
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _encode_head(0, value)
        return _encode_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _encode_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        out = bytearray(_encode_head(4, len(value)))
        for item in value:
            out.extend(cbor_encode(item))
        return bytes(out)
    if isinstance(value, dict):
        encoded_pairs: list[tuple[bytes, bytes]] = []
        seen_keys: set[bytes] = set()
        for k, v in value.items():
            if not isinstance(k, int) or isinstance(k, bool):
                raise ValueError("ResQMesh Canonical CBOR map keys must be integers")
            kb = cbor_encode(k)
            if kb in seen_keys:
                raise ValueError("Duplicate map key")
            seen_keys.add(kb)
            encoded_pairs.append((kb, cbor_encode(v)))
        encoded_pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        out = bytearray(_encode_head(5, len(encoded_pairs)))
        for kb, vb in encoded_pairs:
            out.extend(kb)
            out.extend(vb)
        return bytes(out)
    raise TypeError(f"Unsupported CBOR type: {type(value).__name__}")


class CborDecodeError(ValueError):
    pass


def cbor_decode_strict(data: bytes, max_depth: int = 4) -> Any:
    pos = 0
    n = len(data)

    def read_bytes(count: int) -> bytes:
        nonlocal pos
        if count < 0 or pos + count > n:
            raise CborDecodeError("Truncated CBOR")
        chunk = data[pos : pos + count]
        pos += count
        return chunk

    def read_arg(additional: int) -> int:
        if additional < 24:
            return additional
        if additional == 24:
            val = struct.unpack(">B", read_bytes(1))[0]
            if val < 24:
                raise CborDecodeError("Non-canonical uint8")
            return val
        if additional == 25:
            val = struct.unpack(">H", read_bytes(2))[0]
            if val <= 0xFF:
                raise CborDecodeError("Non-canonical uint16")
            return val
        if additional == 26:
            val = struct.unpack(">I", read_bytes(4))[0]
            if val <= 0xFFFF:
                raise CborDecodeError("Non-canonical uint32")
            return val
        if additional == 27:
            val = struct.unpack(">Q", read_bytes(8))[0]
            if val <= 0xFFFFFFFF:
                raise CborDecodeError("Non-canonical uint64")
            return val
        raise CborDecodeError("Indefinite or reserved CBOR length rejected")

    def decode_item(depth: int) -> Any:
        if depth > max_depth:
            raise CborDecodeError("CBOR nesting depth exceeded")
        initial = read_bytes(1)[0]
        major = initial >> 5
        additional = initial & 0x1F
        if major == 0:
            return read_arg(additional)
        if major == 1:
            return -1 - read_arg(additional)
        if major == 2:
            length = read_arg(additional)
            return read_bytes(length)
        if major == 3:
            length = read_arg(additional)
            raw = read_bytes(length)
            try:
                return raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise CborDecodeError("Invalid UTF-8") from exc
        if major == 4:
            count = read_arg(additional)
            return [decode_item(depth + 1) for _ in range(count)]
        if major == 5:
            count = read_arg(additional)
            result: dict[int, Any] = {}
            prev_key_bytes: bytes | None = None
            for _ in range(count):
                k_start = pos
                key = decode_item(depth + 1)
                k_bytes = data[k_start:pos]
                if not isinstance(key, int) or isinstance(key, bool):
                    raise CborDecodeError("Map keys must be integers")
                if prev_key_bytes is not None:
                    prev_sort = (len(prev_key_bytes), prev_key_bytes)
                    cur_sort = (len(k_bytes), k_bytes)
                    if cur_sort == prev_sort:
                        raise CborDecodeError("Duplicate CBOR map key")
                    if cur_sort < prev_sort:
                        raise CborDecodeError("Unsorted CBOR map keys")
                prev_key_bytes = k_bytes
                result[key] = decode_item(depth + 1)
            return result
        if major == 7:
            if additional == 20:
                return False
            if additional == 21:
                return True
            if additional == 22:
                return None
            raise CborDecodeError("Floats or reserved simple values rejected")
        raise CborDecodeError("CBOR tags rejected")

    value = decode_item(0)
    if pos != n:
        raise CborDecodeError("Trailing bytes after CBOR item")
    return value


# ---------------------------------------------------------------------------
# Frame helpers matching docs/PROTOCOL.md
# ---------------------------------------------------------------------------

def sos_inner_sig_input(
    version: int,
    domain_tag: int,
    frame_type: int,
    key_id: bytes,
    msg_id: bytes,
    created_at: int,
    expires_at: int,
    inner_fields_no_sig: dict[int, Any],
) -> bytes:
    header = struct.pack(">BBB", version, domain_tag, frame_type)
    header += key_id + msg_id + struct.pack(">qq", created_at, expires_at)
    return PREFIX_SOS_INNER + header + cbor_encode(inner_fields_no_sig)


def sos_pow_input(
    version: int,
    domain_tag: int,
    frame_type: int,
    key_id: bytes,
    msg_id: bytes,
    created_at: int,
    expires_at: int,
    sealed_payload: bytes,
    pow_nonce: int,
) -> bytes:
    return (
        PREFIX_POW
        + struct.pack(">BBB", version, domain_tag, frame_type)
        + key_id
        + msg_id
        + struct.pack(">qqH", created_at, expires_at, len(sealed_payload))
        + sealed_payload
        + struct.pack(">Q", pow_nonce)
    )


def sos_dedup_hash(
    version: int,
    domain_tag: int,
    frame_type: int,
    key_id: bytes,
    msg_id: bytes,
    created_at: int,
    expires_at: int,
    sealed_payload: bytes,
) -> bytes:
    return blake2b_256(
        PREFIX_SOS_DEDUP
        + struct.pack(">BBB", version, domain_tag, frame_type)
        + key_id
        + msg_id
        + struct.pack(">qqH", created_at, expires_at, len(sealed_payload))
        + sealed_payload
    )


def solve_pow(
    version: int,
    domain_tag: int,
    frame_type: int,
    key_id: bytes,
    msg_id: bytes,
    created_at: int,
    expires_at: int,
    sealed_payload: bytes,
    min_bits: int = DEFAULT_MIN_POW_BITS,
    start_nonce: int = 0,
) -> tuple[int, bytes]:
    nonce = start_nonce
    while True:
        digest = blake2b_256(
            sos_pow_input(
                version, domain_tag, frame_type, key_id, msg_id,
                created_at, expires_at, sealed_payload, nonce,
            )
        )
        if leading_zero_bits(digest) >= min_bits:
            return nonce, digest
        nonce += 1


def build_sos_frame(
    domain_tag: int,
    hop_limit: int,
    district_x25519_pub: bytes,
    msg_id: bytes,
    created_at: int,
    expires_at: int,
    inner_fields_no_sig: dict[int, Any],
    device_ed25519_seed: bytes,
    min_pow_bits: int = DEFAULT_MIN_POW_BITS,
) -> tuple[bytes, bytes, int, bytes]:
    key_id = derive_key_id(district_x25519_pub)
    dev_pk, dev_sk = crypto_sign_seed_keypair(device_ed25519_seed)
    fields = dict(inner_fields_no_sig)
    fields[13] = dev_pk
    sig_input = sos_inner_sig_input(
        PROTOCOL_VERSION, domain_tag, FRAME_SOS, key_id, msg_id,
        created_at, expires_at, fields,
    )
    sig = crypto_sign_detached(sig_input, dev_sk)
    fields[15] = sig
    inner_cbor = cbor_encode(fields)
    sealed = crypto_box_seal(inner_cbor, district_x25519_pub)
    nonce, pow_hash = solve_pow(
        PROTOCOL_VERSION, domain_tag, FRAME_SOS, key_id, msg_id,
        created_at, expires_at, sealed, min_bits=min_pow_bits,
    )
    frame = (
        struct.pack(">BBBB", PROTOCOL_VERSION, domain_tag, FRAME_SOS, hop_limit)
        + key_id
        + msg_id
        + struct.pack(">qqH", created_at, expires_at, len(sealed))
        + sealed
        + struct.pack(">Q", nonce)
    )
    if len(frame) > MAX_FRAME_BYTES:
        raise ValueError(f"SOSFrame exceeds {MAX_FRAME_BYTES} B")
    dedup = sos_dedup_hash(
        PROTOCOL_VERSION, domain_tag, FRAME_SOS, key_id, msg_id,
        created_at, expires_at, sealed,
    )
    return frame, dedup, nonce, pow_hash


def parse_and_verify_sos_frame(
    frame: bytes,
    expected_domain: int,
    min_pow_bits: int = DEFAULT_MIN_POW_BITS,
) -> dict[str, Any]:
    if len(frame) < SOS_OVERHEAD + SEALED_BOX_OVERHEAD or len(frame) > MAX_FRAME_BYTES:
        raise ValueError("Invalid SOSFrame size")
    version, domain_tag, frame_type, hop_limit = struct.unpack(">BBBB", frame[:4])
    if version != PROTOCOL_VERSION or domain_tag != expected_domain or frame_type != FRAME_SOS:
        raise ValueError("Header mismatch")
    key_id = frame[4:12]
    msg_id = frame[12:28]
    created_at, expires_at, sealed_len = struct.unpack(">qqH", frame[28:46])
    if sealed_len < SEALED_BOX_OVERHEAD or SOS_OVERHEAD + sealed_len != len(frame):
        raise ValueError("Length mismatch")
    sealed = frame[46 : 46 + sealed_len]
    pow_nonce = struct.unpack(">Q", frame[46 + sealed_len : 54 + sealed_len])[0]
    pow_hash = blake2b_256(
        sos_pow_input(
            version, domain_tag, frame_type, key_id, msg_id,
            created_at, expires_at, sealed, pow_nonce,
        )
    )
    if leading_zero_bits(pow_hash) < min_pow_bits:
        raise ValueError("Insufficient PoW")
    dedup = sos_dedup_hash(
        version, domain_tag, frame_type, key_id, msg_id,
        created_at, expires_at, sealed,
    )
    return {
        "version": version,
        "domain_tag": domain_tag,
        "frame_type": frame_type,
        "hop_limit": hop_limit,
        "key_id": key_id,
        "msg_id": msg_id,
        "created_at": created_at,
        "expires_at": expires_at,
        "sealed_payload": sealed,
        "pow_nonce": pow_nonce,
        "pow_hash": pow_hash,
        "dedup_hash": dedup,
    }


def pad_inner_to_bucket(
    inner_fields_no_sig: dict[int, Any],
    buckets: tuple[int, ...] = (512, 1024, 2048),
) -> dict[int, Any]:
    """Optionally adds zero-byte CBOR field 16 so sealed inner payload aligns to a fixed bucket.

    Leaves buckets unpadded only if the encoded payload already exceeds the largest bucket.
    Caller must run this BEFORE signing inner_fields_no_sig (so padding is authenticated).
    """
    fields = dict(inner_fields_no_sig)
    fields.pop(16, None)
    # Account for device_pubkey (key 13, 34 B if not yet attached) + sig (key 15, ~68 B) + sealed box (48 B)
    preview = dict(fields)
    if 13 not in preview:
        preview[13] = b"\x00" * 32
    base_len = len(cbor_encode(preview)) + 68 + SEALED_BOX_OVERHEAD
    target = next((b for b in buckets if b >= base_len + 4), None)
    if target is None:
        return fields
    pad_len = max(0, target - base_len - 4)
    fields[16] = b"\x00" * pad_len
    return fields


def open_and_verify_sos_inner(
    parsed: dict[str, Any],
    district_x25519_pub: bytes,
    district_x25519_priv: bytes,
) -> dict[int, Any]:
    if parsed["key_id"] != derive_key_id(district_x25519_pub):
        raise ValueError("District key_id mismatch")
    if parsed["expires_at"] <= parsed["created_at"]:
        raise ValueError("expires_at <= created_at")
    if (parsed["expires_at"] - parsed["created_at"]) % ROUND_BUCKET_SEC != 0:
        raise ValueError("TTL not rounded to 300s bucket")
    try:
        plaintext = crypto_box_seal_open(
            parsed["sealed_payload"], district_x25519_pub, district_x25519_priv
        )
    except CryptoError as exc:
        raise ValueError("Sealed box decryption failed") from exc
    decoded = cbor_decode_strict(plaintext)
    if not isinstance(decoded, dict):
        raise ValueError("SOSInnerPayload must be a CBOR map")
    allowed = set(range(1, 17))
    if not set(decoded.keys()).issubset(allowed):
        raise ValueError("Unknown SOSInnerPayload key")
    sig = decoded.get(15)
    dev_pk = decoded.get(13)
    if not isinstance(sig, bytes) or len(sig) != 64:
        raise ValueError("Invalid inner signature field")
    if not isinstance(dev_pk, bytes) or len(dev_pk) != 32:
        raise ValueError("Invalid device_pubkey field")
    no_sig = {k: v for k, v in decoded.items() if k != 15}
    sig_input = sos_inner_sig_input(
        parsed["version"],
        parsed["domain_tag"],
        parsed["frame_type"],
        parsed["key_id"],
        parsed["msg_id"],
        parsed["created_at"],
        parsed["expires_at"],
        no_sig,
    )
    try:
        crypto_sign_verify_detached(sig_input, sig, dev_pk)
    except BadSignatureError as exc:
        raise ValueError("Inner Ed25519 signature invalid") from exc
    return decoded


def ctrl_sig_input(
    version: int,
    domain_tag: int,
    frame_type: int,
    key_id: bytes,
    signed_body: bytes,
) -> bytes:
    return (
        PREFIX_CTRL_SIG
        + struct.pack(">BBB", version, domain_tag, frame_type)
        + key_id
        + struct.pack(">H", len(signed_body))
        + signed_body
    )


def ctrl_dedup_hash(
    version: int,
    domain_tag: int,
    frame_type: int,
    key_id: bytes,
    signed_body: bytes,
) -> bytes:
    return blake2b_256(
        PREFIX_CTRL_DEDUP
        + struct.pack(">BBB", version, domain_tag, frame_type)
        + key_id
        + struct.pack(">H", len(signed_body))
        + signed_body
    )


def build_control_frame(
    domain_tag: int,
    frame_type: int,
    hop_limit: int,
    signer_ed25519_seed: bytes,
    body_map: dict[int, Any],
) -> tuple[bytes, bytes, bytes]:
    if frame_type not in (FRAME_ALERT, FRAME_ACK, FRAME_KEYSET):
        raise ValueError("Invalid ControlFrame type")
    pub, priv = crypto_sign_seed_keypair(signer_ed25519_seed)
    key_id = derive_key_id(pub)
    signed_body = cbor_encode(body_map)
    sig = crypto_sign_detached(
        ctrl_sig_input(PROTOCOL_VERSION, domain_tag, frame_type, key_id, signed_body),
        priv,
    )
    frame = (
        struct.pack(">BBBB", PROTOCOL_VERSION, domain_tag, frame_type, hop_limit)
        + key_id
        + struct.pack(">H", len(signed_body))
        + signed_body
        + sig
    )
    if len(frame) > MAX_FRAME_BYTES:
        raise ValueError(f"ControlFrame exceeds {MAX_FRAME_BYTES} B")
    dedup = ctrl_dedup_hash(PROTOCOL_VERSION, domain_tag, frame_type, key_id, signed_body)
    return frame, dedup, key_id


def parse_and_verify_control_frame(
    frame: bytes,
    expected_domain: int,
    trusted_keys: dict[bytes, bytes],
) -> dict[str, Any]:
    if len(frame) < CTRL_OVERHEAD + 1 or len(frame) > MAX_FRAME_BYTES:
        raise ValueError("Invalid ControlFrame size")
    version, domain_tag, frame_type, hop_limit = struct.unpack(">BBBB", frame[:4])
    if version != PROTOCOL_VERSION or domain_tag != expected_domain:
        raise ValueError("Header mismatch")
    if frame_type not in (FRAME_ALERT, FRAME_ACK, FRAME_KEYSET):
        raise ValueError("Unknown ControlFrame type")
    key_id = frame[4:12]
    body_len = struct.unpack(">H", frame[12:14])[0]
    if body_len < 1 or CTRL_OVERHEAD + body_len != len(frame):
        raise ValueError("ControlFrame length mismatch")
    signed_body = frame[14 : 14 + body_len]
    sig = frame[14 + body_len : 78 + body_len]
    pub = trusted_keys.get(key_id)
    if pub is None:
        raise ValueError("Unknown or revoked key_id")
    try:
        crypto_sign_verify_detached(
            ctrl_sig_input(version, domain_tag, frame_type, key_id, signed_body),
            sig,
            pub,
        )
    except BadSignatureError as exc:
        raise ValueError("ControlFrame signature invalid") from exc
    body = cbor_decode_strict(signed_body)
    dedup = ctrl_dedup_hash(version, domain_tag, frame_type, key_id, signed_body)
    return {
        "version": version,
        "domain_tag": domain_tag,
        "frame_type": frame_type,
        "hop_limit": hop_limit,
        "key_id": key_id,
        "signed_body": signed_body,
        "body": body,
        "sig": sig,
        "dedup_hash": dedup,
    }
