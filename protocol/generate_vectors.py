"""Generate deterministic synthetic cross-language test vectors for Phase 3.

ALL SEEDS AND KEYS HERE ARE PUBLIC SYNTHETIC TEST VECTORS.
NEVER USE ANY KEY FROM THIS FILE IN ANY REAL DEPLOYMENT.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

from nacl.bindings import (
    crypto_scalarmult_base,
    crypto_sign_seed_keypair,
)

from resqmesh_proto import (
    DEFAULT_MIN_POW_BITS,
    DEFAULT_TTL_SEC,
    DOMAIN_LIVE,
    DOMAIN_PRACTICE,
    FRAME_ACK,
    FRAME_ALERT,
    FRAME_KEYSET,
    build_control_frame,
    build_sos_frame,
    derive_key_id,
    round_created_at,
    sos_dedup_hash,
    solve_pow,
    blake2b_256,
)

OUT_DIR = Path(__file__).parent / "vectors"
ANDROID_RES_DIR = Path(__file__).parent.parent / "android" / "app" / "src" / "test" / "resources" / "vectors"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ANDROID_RES_DIR.mkdir(parents=True, exist_ok=True)

    # Public synthetic TEST-ONLY seeds (32 B each)
    root_seed = bytes.fromhex("11" * 32)
    district_sign_seed = bytes.fromhex("22" * 32)
    district_enc_priv = bytes.fromhex("33" * 32)
    district_enc_pub = crypto_scalarmult_base(district_enc_priv)
    device_seed = bytes.fromhex("44" * 32)
    practice_sign_seed = bytes.fromhex("55" * 32)

    root_pk, _ = crypto_sign_seed_keypair(root_seed)
    district_sign_pk, _ = crypto_sign_seed_keypair(district_sign_seed)
    device_pk, _ = crypto_sign_seed_keypair(device_seed)
    practice_sign_pk, _ = crypto_sign_seed_keypair(practice_sign_seed)

    root_key_id = derive_key_id(root_pk)
    district_enc_key_id = derive_key_id(district_enc_pub)
    district_sign_key_id = derive_key_id(district_sign_pk)
    practice_sign_key_id = derive_key_id(practice_sign_pk)

    now_sec = 1_766_970_123
    created_at = round_created_at(now_sec)  # 1766970000
    expires_at = created_at + DEFAULT_TTL_SEC

    msg_id = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    incident_id = bytes.fromhex("00112233445566778899aabbccddeeff")
    ack_token = bytes.fromhex("ffeeddccbbaa99887766554433221100")

    sos_inner_no_sig = {
        1: incident_id,
        2: 1,
        3: 1,  # NEW
        4: ack_token,
        5: 3,  # FLOOD_WATER
        6: 2,  # SEVERE
        7: 4,  # headcount
        8: "Water rising near school — मदद / సహాయం",
        9: {1: 198135000, 2: 858312000, 3: 18, 4: 12},
        10: now_sec,
        11: False,
        12: False,
    }

    sos_frame, sos_dedup, sos_nonce, sos_pow_hash = build_sos_frame(
        domain_tag=DOMAIN_LIVE,
        hop_limit=3,
        district_x25519_pub=district_enc_pub,
        msg_id=msg_id,
        created_at=created_at,
        expires_at=expires_at,
        inner_fields_no_sig=sos_inner_no_sig,
        device_ed25519_seed=device_seed,
        min_pow_bits=DEFAULT_MIN_POW_BITS,
    )

    # Same SOSFrame with mutated hop_limit=1 and a second valid pow_nonce:
    # dedup_hash MUST remain identical!
    sealed_len = struct.unpack(">H", sos_frame[44:46])[0]
    sealed_payload = sos_frame[46 : 46 + sealed_len]
    alt_nonce, _ = solve_pow(
        1, DOMAIN_LIVE, 1, district_enc_key_id, msg_id,
        created_at, expires_at, sealed_payload,
        min_bits=DEFAULT_MIN_POW_BITS,
        start_nonce=sos_nonce + 1,
    )
    sos_frame_mutated_ok = (
        sos_frame[:3] + bytes([1]) + sos_frame[4 : 46 + sealed_len] + struct.pack(">Q", alt_nonce)
    )

    # Wrong-clock SOS (1970-01-02): valid PoW + valid inner sig, MUST NOT be dropped by relays!
    wc_created = 86_400
    wc_expires = wc_created + DEFAULT_TTL_SEC
    wc_msg_id = bytes.fromhex("1234567890abcdef1234567890abcdef")
    wc_inner = dict(sos_inner_no_sig)
    wc_inner[10] = wc_created + 15
    wc_inner[11] = True
    wc_frame, wc_dedup, _, _ = build_sos_frame(
        domain_tag=DOMAIN_LIVE,
        hop_limit=3,
        district_x25519_pub=district_enc_pub,
        msg_id=wc_msg_id,
        created_at=wc_created,
        expires_at=wc_expires,
        inner_fields_no_sig=wc_inner,
        device_ed25519_seed=device_seed,
        min_pow_bits=DEFAULT_MIN_POW_BITS,
    )

    # ControlFrames: KEYSET, ALERT, ACK (+ PRACTICE ALERT that LIVE must reject)
    keyset_body = {
        1: bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
        2: 1,
        3: created_at,
        4: created_at + 90 * 86400,
        5: [
            {
                1: district_enc_key_id,
                2: district_enc_pub,
                3: district_sign_pk,
                4: created_at - 3600,
                5: created_at + 90 * 86400,
                6: "COASTAL-EAST",
            }
        ],
        6: [],
    }
    keyset_frame, keyset_dedup, _ = build_control_frame(
        DOMAIN_LIVE, FRAME_KEYSET, 5, root_seed, keyset_body
    )

    alert_body = {
        1: bytes.fromhex("102030405060708090a0b0c0d0e0f000"),
        2: 1,
        3: 4,  # CRITICAL
        4: created_at,
        5: created_at + 6 * 3600,
        6: "COASTAL-EAST",
        7: "en",
        8: "Cyclone warning (SYNTHETIC TEST)",
        9: "Move away from low-lying areas. Call 112 in emergencies.",
    }
    alert_frame, alert_dedup, _ = build_control_frame(
        DOMAIN_LIVE, FRAME_ALERT, 5, district_sign_seed, alert_body
    )

    ack_body = {
        1: bytes.fromhex("a0b0c0d0e0f001122334455667788990"),
        2: ack_token,
        3: 3,  # RECEIVED
        4: 1,
        5: created_at,
        6: created_at + 72 * 3600,
        7: "Received at synthetic test desk.",
    }
    ack_frame, ack_dedup, _ = build_control_frame(
        DOMAIN_LIVE, FRAME_ACK, 5, district_sign_seed, ack_body
    )

    practice_alert_frame, _, _ = build_control_frame(
        DOMAIN_PRACTICE, FRAME_ALERT, 5, practice_sign_seed, alert_body
    )

    bundle = {
        "warning": "SYNTHETIC PUBLIC TEST VECTORS ONLY — DO NOT USE IN PRODUCTION",
        "min_pow_bits": DEFAULT_MIN_POW_BITS,
        "keys": {
            "root_ed25519_pub": root_pk.hex(),
            "root_key_id": root_key_id.hex(),
            "district_enc_x25519_pub": district_enc_pub.hex(),
            "district_enc_x25519_priv": district_enc_priv.hex(),
            "district_enc_key_id": district_enc_key_id.hex(),
            "district_sign_ed25519_pub": district_sign_pk.hex(),
            "district_sign_key_id": district_sign_key_id.hex(),
            "device_ed25519_pub": device_pk.hex(),
            "practice_sign_ed25519_pub": practice_sign_pk.hex(),
            "practice_sign_key_id": practice_sign_key_id.hex(),
        },
        "sos": {
            "frame_hex": sos_frame.hex(),
            "mutated_hop_pow_frame_hex": sos_frame_mutated_ok.hex(),
            "alt_pow_nonce": alt_nonce,
            "dedup_hash_hex": sos_dedup.hex(),
            "pow_nonce": sos_nonce,
            "pow_hash_hex": sos_pow_hash.hex(),
            "created_at": created_at,
            "expires_at": expires_at,
            "expected_text": sos_inner_no_sig[8],
            "expected_ack_token_hex": ack_token.hex(),
            "expected_headcount": 4,
            "wrong_clock_frame_hex": wc_frame.hex(),
            "wrong_clock_dedup_hash_hex": wc_dedup.hex(),
        },
        "control": {
            "keyset_frame_hex": keyset_frame.hex(),
            "keyset_dedup_hash_hex": keyset_dedup.hex(),
            "alert_frame_hex": alert_frame.hex(),
            "alert_dedup_hash_hex": alert_dedup.hex(),
            "alert_title": alert_body[8],
            "ack_frame_hex": ack_frame.hex(),
            "ack_dedup_hash_hex": ack_dedup.hex(),
            "ack_token_hex": ack_token.hex(),
            "practice_alert_frame_hex": practice_alert_frame.hex(),
        },
    }

    text = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
    (OUT_DIR / "phase3_vectors.json").write_text(text, encoding="utf-8")
    (ANDROID_RES_DIR / "phase3_vectors.json").write_text(text, encoding="utf-8")
    print("Generated phase3_vectors.json successfully.")
    print(f"  sos_frame bytes: {len(sos_frame)}, pow_nonce: {sos_nonce}, alt_nonce: {alt_nonce}")
    print(f"  keyset bytes: {len(keyset_frame)}, alert bytes: {len(alert_frame)}, ack bytes: {len(ack_frame)}")


if __name__ == "__main__":
    main()
