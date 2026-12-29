"""Tests for the Phase 6 local Control-Room Python Daemon (keys off browser)."""

import base64
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "protocol"))

from resqmesh_proto import DOMAIN_LIVE, FRAME_ACK, FRAME_ALERT, parse_and_verify_control_frame
from triage.daemon import create_daemon_app

VECTORS = json.loads((ROOT / "protocol" / "vectors" / "phase3_vectors.json").read_text(encoding="utf-8"))


def test_daemon_encrypted_bundle_unlock_decrypt_sign_lock(tmp_path: Path):
    bundle_path = tmp_path / "keybundle.enc.json"
    token = "test-daemon-token-xyz"
    app = create_daemon_app(bundle_path=bundle_path, daemon_token=token)
    client = TestClient(app)
    hdr = {"X-Daemon-Token": token}

    # Missing token rejected; non-loopback Host rejected
    assert client.post("/daemon/v1/keys/lock").status_code == 401
    assert client.get("/daemon/v1/health", headers={"Host": "evil.example.com"}).status_code == 403

    # Save encrypted key bundle using synthetic test vector keys (runtime only)
    enc_priv_hex = VECTORS["keys"]["district_enc_x25519_priv"]
    sign_seed_hex = "22" * 32  # Matches synthetic vector district_sign_ed25519_pub
    r_init = client.post(
        "/daemon/v1/keys/init",
        json={
            "passphrase": "StrongLocalTestPassphrase!",
            "enc_x25519_priv_hex": enc_priv_hex,
            "sign_ed25519_seed_hex": sign_seed_hex,
            "district_code": "COASTAL-EAST",
        },
        headers=hdr,
    )
    assert r_init.status_code == 200
    raw_disk = bundle_path.read_text(encoding="utf-8")
    assert enc_priv_hex not in raw_disk
    assert sign_seed_hex not in raw_disk

    # Wrong passphrase rejected; decrypt while locked -> 409
    assert client.post("/daemon/v1/keys/unlock", json={"passphrase": "wrong"}, headers=hdr).status_code == 401
    sos_b64 = base64.b64encode(bytes.fromhex(VECTORS["sos"]["frame_hex"])).decode()
    assert client.post("/daemon/v1/decrypt", json={"frames_b64": [sos_b64]}, headers=hdr).status_code == 409

    # Correct unlock succeeds
    ok_unlock = client.post(
        "/daemon/v1/keys/unlock",
        json={"passphrase": "StrongLocalTestPassphrase!"},
        headers=hdr,
    )
    assert ok_unlock.status_code == 200
    assert ok_unlock.json()["enc_key_id_hex"] == VECTORS["keys"]["district_enc_key_id"]

    # Decrypt valid vector SOS + reject bad PoW
    bad_pow = bytearray(bytes.fromhex(VECTORS["sos"]["frame_hex"]))
    bad_pow[-1] ^= 0x01
    bad_pow_b64 = base64.b64encode(bytes(bad_pow)).decode()
    dec = client.post(
        "/daemon/v1/decrypt",
        json={"frames_b64": [sos_b64, bad_pow_b64], "min_pow_bits": VECTORS["min_pow_bits"]},
        headers=hdr,
    ).json()["results"]
    assert dec[0]["ok"] is True
    assert dec[0]["text"] == VECTORS["sos"]["expected_text"]
    assert dec[0]["priority"]["tier"] == "CRITICAL"
    assert dec[1]["ok"] is False

    # Sign ALERT & ACK (TEAM_ASSIGNED=4) and verify with protocol parser!
    trusted = {
        bytes.fromhex(VECTORS["keys"]["district_sign_key_id"]): bytes.fromhex(
            VECTORS["keys"]["district_sign_ed25519_pub"]
        )
    }
    r_alert = client.post(
        "/daemon/v1/sign/alert",
        json={"severity": 4, "district_code": "COASTAL-EAST", "title": "Daemon Alert", "body": "Test"},
        headers=hdr,
    )
    assert r_alert.status_code == 200
    p_alert = parse_and_verify_control_frame(base64.b64decode(r_alert.json()["frame_b64"]), DOMAIN_LIVE, trusted)
    assert p_alert["frame_type"] == FRAME_ALERT

    r_ack = client.post(
        "/daemon/v1/sign/ack",
        json={"ack_token_hex": dec[0]["ack_token_hex"], "status": 4, "note": "Team Alpha assigned"},
        headers=hdr,
    )
    assert r_ack.status_code == 200
    p_ack = parse_and_verify_control_frame(base64.b64decode(r_ack.json()["frame_b64"]), DOMAIN_LIVE, trusted)
    assert p_ack["frame_type"] == FRAME_ACK
    assert p_ack["body"][3] == 4

    # Practice-domain frame MUST be rejected by daemon decrypt
    prac_b64 = base64.b64encode(bytes.fromhex(VECTORS["control"]["practice_alert_frame_hex"])).decode()
    prac_res = client.post("/daemon/v1/decrypt", json={"frames_b64": [prac_b64]}, headers=hdr).json()["results"]
    assert prac_res[0]["ok"] is False

    # Lock wipes in-memory keys
    assert client.post("/daemon/v1/keys/lock", headers=hdr).json()["unlocked"] is False
    assert client.post("/daemon/v1/decrypt", json={"frames_b64": [sos_b64]}, headers=hdr).status_code == 409
