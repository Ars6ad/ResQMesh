"""Verify ResQMesh Phase 3 cross-language vectors in Python (PyNaCl)."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from resqmesh_proto import (
    DOMAIN_LIVE,
    DOMAIN_PRACTICE,
    cbor_decode_strict,
    derive_key_id,
    open_and_verify_sos_inner,
    parse_and_verify_control_frame,
    parse_and_verify_sos_frame,
)


def expect_error(label: str, fn) -> None:
    try:
        fn()
    except Exception:
        return
    raise AssertionError(f"Expected failure for: {label}")


def main() -> None:
    bundle = json.loads((Path(__file__).parent / "vectors" / "phase3_vectors.json").read_text(encoding="utf-8"))
    k = bundle["keys"]
    s = bundle["sos"]
    c = bundle["control"]
    min_pow = bundle["min_pow_bits"]

    # 1. key_id derivation
    assert derive_key_id(bytes.fromhex(k["root_ed25519_pub"])).hex() == k["root_key_id"]
    assert derive_key_id(bytes.fromhex(k["district_enc_x25519_pub"])).hex() == k["district_enc_key_id"]
    assert derive_key_id(bytes.fromhex(k["district_sign_ed25519_pub"])).hex() == k["district_sign_key_id"]

    # 2. Valid SOSFrame parse + PoW + open + inner Ed25519 verify
    sos_frame = bytes.fromhex(s["frame_hex"])
    parsed_sos = parse_and_verify_sos_frame(sos_frame, DOMAIN_LIVE, min_pow)
    assert parsed_sos["dedup_hash"].hex() == s["dedup_hash_hex"]
    assert parsed_sos["pow_hash"].hex() == s["pow_hash_hex"]
    assert parsed_sos["created_at"] % 300 == 0
    assert parsed_sos["expires_at"] - parsed_sos["created_at"] == 72 * 3600

    inner = open_and_verify_sos_inner(
        parsed_sos,
        bytes.fromhex(k["district_enc_x25519_pub"]),
        bytes.fromhex(k["district_enc_x25519_priv"]),
    )
    assert inner[8] == s["expected_text"]
    assert inner[4].hex() == s["expected_ack_token_hex"]
    assert inner[7] == s["expected_headcount"]

    # 3. Mutated hop_limit + swapped valid pow_nonce keeps IDENTICAL dedup_hash
    mutated = bytes.fromhex(s["mutated_hop_pow_frame_hex"])
    parsed_mut = parse_and_verify_sos_frame(mutated, DOMAIN_LIVE, min_pow)
    assert parsed_mut["dedup_hash"].hex() == s["dedup_hash_hex"]
    assert parsed_mut["hop_limit"] == 1

    # 4. Wrong-clock 1970 SOSFrame accepted by relay parser & opens cleanly
    wc = bytes.fromhex(s["wrong_clock_frame_hex"])
    parsed_wc = parse_and_verify_sos_frame(wc, DOMAIN_LIVE, min_pow)
    assert parsed_wc["dedup_hash"].hex() == s["wrong_clock_dedup_hash_hex"]
    open_and_verify_sos_inner(
        parsed_wc,
        bytes.fromhex(k["district_enc_x25519_pub"]),
        bytes.fromhex(k["district_enc_x25519_priv"]),
    )

    # 5. Tampered SOSFrame rejected
    bad_pow = bytearray(sos_frame)
    bad_pow[-1] ^= 0x01
    expect_error("bad pow_nonce", lambda: parse_and_verify_sos_frame(bytes(bad_pow), DOMAIN_LIVE, min_pow))

    bad_domain = bytearray(sos_frame)
    bad_domain[1] = DOMAIN_PRACTICE
    expect_error("wrong domain_tag on SOS", lambda: parse_and_verify_sos_frame(bytes(bad_domain), DOMAIN_LIVE, min_pow))

    bad_ver = bytearray(sos_frame)
    bad_ver[0] = 0x7F
    expect_error("unknown version", lambda: parse_and_verify_sos_frame(bytes(bad_ver), DOMAIN_LIVE, min_pow))

    bad_seal = bytearray(sos_frame)
    bad_seal[50] ^= 0xFF
    expect_error("tampered sealed_payload", lambda: parse_and_verify_sos_frame(bytes(bad_seal), DOMAIN_LIVE, min_pow))

    # 6. ControlFrames: KEYSET, ALERT, ACK
    root_keys = {bytes.fromhex(k["root_key_id"]): bytes.fromhex(k["root_ed25519_pub"])}
    dist_keys = {bytes.fromhex(k["district_sign_key_id"]): bytes.fromhex(k["district_sign_ed25519_pub"])}

    p_ks = parse_and_verify_control_frame(bytes.fromhex(c["keyset_frame_hex"]), DOMAIN_LIVE, root_keys)
    assert p_ks["dedup_hash"].hex() == c["keyset_dedup_hash_hex"]
    assert p_ks["key_id"].hex() == k["root_key_id"]

    p_al = parse_and_verify_control_frame(bytes.fromhex(c["alert_frame_hex"]), DOMAIN_LIVE, dist_keys)
    assert p_al["dedup_hash"].hex() == c["alert_dedup_hash_hex"]
    assert p_al["body"][8] == c["alert_title"]

    p_ak = parse_and_verify_control_frame(bytes.fromhex(c["ack_frame_hex"]), DOMAIN_LIVE, dist_keys)
    assert p_ak["dedup_hash"].hex() == c["ack_dedup_hash_hex"]
    assert p_ak["body"][2].hex() == c["ack_token_hex"]

    # 7. Forged / wrong-key / PRACTICE ControlFrames rejected on LIVE
    bad_alert = bytearray(bytes.fromhex(c["alert_frame_hex"]))
    bad_alert[20] ^= 0x01
    expect_error("tampered ALERT body", lambda: parse_and_verify_control_frame(bytes(bad_alert), DOMAIN_LIVE, dist_keys))

    bad_sig = bytearray(bytes.fromhex(c["alert_frame_hex"]))
    bad_sig[-1] ^= 0x01
    expect_error("tampered ALERT sig", lambda: parse_and_verify_control_frame(bytes(bad_sig), DOMAIN_LIVE, dist_keys))

    expect_error(
        "PRACTICE ALERT rejected on LIVE",
        lambda: parse_and_verify_control_frame(bytes.fromhex(c["practice_alert_frame_hex"]), DOMAIN_LIVE, dist_keys),
    )

    expect_error(
        "ALERT signed by district rejected when root key expected",
        lambda: parse_and_verify_control_frame(bytes.fromhex(c["alert_frame_hex"]), DOMAIN_LIVE, root_keys),
    )

    # 8. Non-canonical CBOR rejected
    expect_error("non-canonical uint8", lambda: cbor_decode_strict(bytes([0x18, 0x01])))
    expect_error("unsorted map keys", lambda: cbor_decode_strict(bytes([0xA2, 0x02, 0x01, 0x01, 0x01])))
    expect_error("duplicate map keys", lambda: cbor_decode_strict(bytes([0xA2, 0x01, 0x01, 0x01, 0x02])))
    expect_error("trailing bytes", lambda: cbor_decode_strict(bytes([0x01, 0x00])))
    expect_error("indefinite array", lambda: cbor_decode_strict(bytes([0x9F, 0x01, 0xFF])))

    print("PASS: all Python (PyNaCl) Phase 3 vector checks succeeded.")


if __name__ == "__main__":
    main()
