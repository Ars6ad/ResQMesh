"""Phase 4 integration, authorization, and attack tests (synthetic test data only).

Runs locally against an in-memory SQLite DB because Docker/PostgreSQL are not installed
on this dev machine (see docs/KNOWN_LIMITATIONS.md). SQLAlchemy models and Alembic
migration 0001_initial target PostgreSQL 16 in infra/docker-compose.yml.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from nacl.bindings import crypto_scalarmult_base, crypto_sign_seed_keypair
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "protocol"))

from app.config import Settings
from app.main import create_app
from app.models import Base, District, SosCiphertext, StaffUser
from app.proto import derive_key_id
from app.security import hash_password
from resqmesh_proto import DOMAIN_LIVE, FRAME_ALERT, build_control_frame, build_sos_frame

VECTORS = json.loads((ROOT / "protocol" / "vectors" / "phase3_vectors.json").read_text(encoding="utf-8"))

# Second synthetic district (COASTAL-WEST) for cross-district isolation tests
WEST_ENC_PRIV = bytes.fromhex("66" * 32)
WEST_ENC_PUB = crypto_scalarmult_base(WEST_ENC_PRIV)
WEST_SIGN_SEED = bytes.fromhex("77" * 32)
WEST_SIGN_PUB, _ = crypto_sign_seed_keypair(WEST_SIGN_SEED)


def b64(hex_str: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_str)).decode("ascii")


@pytest.fixture()
def env():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    k = VECTORS["keys"]
    with SessionLocal() as db:
        east = District(
            code="COASTAL-EAST",
            enc_key_id_hex=k["district_enc_key_id"],
            sign_key_id_hex=k["district_sign_key_id"],
            sign_ed25519_pub_hex=k["district_sign_ed25519_pub"],
            active=True,
        )
        west = District(
            code="COASTAL-WEST",
            enc_key_id_hex=derive_key_id(WEST_ENC_PUB).hex(),
            sign_key_id_hex=derive_key_id(WEST_SIGN_PUB).hex(),
            sign_ed25519_pub_hex=WEST_SIGN_PUB.hex(),
            active=True,
        )
        db.add_all([east, west])
        db.flush()
        db.add_all(
            [
                StaffUser(
                    email="east-admin@test.local",
                    password_hash=hash_password("EastAdmin!Test123"),
                    role="DISTRICT_ADMIN",
                    district_id=east.id,
                ),
                StaffUser(
                    email="east-disp@test.local",
                    password_hash=hash_password("EastDisp!Test123"),
                    role="DISPATCHER",
                    district_id=east.id,
                ),
                StaffUser(
                    email="west-disp@test.local",
                    password_hash=hash_password("WestDisp!Test123"),
                    role="DISPATCHER",
                    district_id=west.id,
                ),
            ]
        )
        db.commit()
        east_id, west_id = east.id, west.id

    settings = Settings(
        database_url="sqlite://",
        domain_tag=1,
        min_pow_bits=VECTORS["min_pow_bits"],
        secure_cookies=False,  # TestClient uses plain http://testserver
        root_ed25519_pub_hex=k["root_ed25519_pub"],
    )
    app = create_app(settings=settings, engine=engine)
    client = TestClient(app)
    return client, SessionLocal, east_id, west_id


def login(client: TestClient, email: str, password: str) -> str:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    assert "httponly" in r.headers.get("set-cookie", "").lower()
    assert "samesite=strict" in r.headers.get("set-cookie", "").lower()
    return r.json()["csrf_token"]


def test_security_headers_and_no_public_sos_endpoints(env):
    client, _, _, _ = env
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.headers["x-content-type-options"] == "nosniff"
    assert h.headers["x-frame-options"] == "DENY"
    assert h.headers["cache-control"] == "no-store"

    assert client.get("/api/v1/sos").status_code == 401
    assert client.get("/api/v1/sos/fake-id").status_code == 401
    assert client.get("/api/v1/events/stream?once=true").status_code == 401
    assert client.get("/api/v1/users").status_code == 401
    assert client.get("/api/v1/health/metrics").status_code == 401
    assert client.post("/api/v1/control", json={"frame_b64": b64(VECTORS["control"]["alert_frame_hex"])}).status_code == 401


def test_idempotent_upload_dedups_mutated_hop_and_pow(env):
    client, SessionLocal, _, _ = env
    s = VECTORS["sos"]

    r1 = client.post("/api/v1/gateway/upload", json={"frames_b64": [b64(s["frame_hex"])]})
    assert r1.status_code == 200
    assert r1.json()["accepted"] == 1

    # Same SOS with mutated hop_limit=1 and swapped valid pow_nonce -> MUST dedup!
    r2 = client.post("/api/v1/gateway/upload", json={"frames_b64": [b64(s["mutated_hop_pow_frame_hex"])]})
    assert r2.status_code == 200
    assert r2.json()["accepted"] == 0
    assert r2.json()["duplicates"] == 1

    with SessionLocal() as db:
        count = db.execute(select(func.count(SosCiphertext.id))).scalar_one()
        row = db.execute(select(SosCiphertext)).scalar_one()
        assert count == 1
        assert row.duplicate_count == 1
        assert row.dedup_hash == s["dedup_hash_hex"]


def test_wrong_clock_sos_accepted_and_flagged(env):
    client, _, _, _ = env
    r = client.post("/api/v1/gateway/upload", json={"frames_b64": [b64(VECTORS["sos"]["wrong_clock_frame_hex"])]})
    assert r.status_code == 200
    assert r.json()["accepted"] == 1

    login(client, "east-disp@test.local", "EastDisp!Test123")
    listed = client.get("/api/v1/sos?clock_suspect=true").json()
    assert len(listed["items"]) == 1
    assert listed["items"][0]["clock_suspect"] is True


def test_bad_pow_practice_unknown_version_and_oversized_rejected(env):
    client, _, _, _ = env
    valid = bytearray(bytes.fromhex(VECTORS["sos"]["frame_hex"]))
    bad_pow = bytes(valid[:-1] + bytes([valid[-1] ^ 0x01]))
    bad_ver = bytes([0x7F]) + bytes(valid[1:])
    practice = bytes([valid[0], 0x02]) + bytes(valid[2:])
    oversized = bytes(4097)

    r = client.post(
        "/api/v1/gateway/upload",
        json={
            "frames_b64": [
                base64.b64encode(bad_pow).decode(),
                base64.b64encode(bad_ver).decode(),
                base64.b64encode(practice).decode(),
                base64.b64encode(oversized).decode(),
            ]
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["accepted"] == 0
    assert body["rejected"] == 4


def test_repeated_identical_rejections_in_one_batch_do_not_500(env):
    """Regression test: repeated same reject reason in one batch with autoflush=False."""
    client, _, _, _ = env
    valid = bytearray(bytes.fromhex(VECTORS["sos"]["frame_hex"]))
    bad_ver_b64 = base64.b64encode(bytes([0x7F]) + bytes(valid[1:])).decode()
    r = client.post("/api/v1/gateway/upload", json={"frames_b64": [bad_ver_b64, bad_ver_b64, bad_ver_b64]})
    assert r.status_code == 200, r.text
    assert r.json()["rejected"] == 3


def test_csrf_cross_district_isolation_and_roles(env):
    client, _, east_id, _ = env
    # Upload one EAST SOS and one WEST SOS
    east_up = client.post("/api/v1/gateway/upload", json={"frames_b64": [b64(VECTORS["sos"]["frame_hex"])]})
    assert east_up.json()["accepted"] == 1

    west_frame, _, _, _ = build_sos_frame(
        domain_tag=DOMAIN_LIVE,
        hop_limit=3,
        district_x25519_pub=WEST_ENC_PUB,
        msg_id=bytes.fromhex("99" * 16),
        created_at=1_766_970_000,
        expires_at=1_766_970_000 + 72 * 3600,
        inner_fields_no_sig={1: bytes.fromhex("88" * 16), 2: 1, 3: 1, 4: bytes.fromhex("77" * 16), 5: 1, 6: 2, 7: 1, 10: 1_766_970_000, 11: False, 12: False},
        device_ed25519_seed=bytes.fromhex("44" * 32),
        min_pow_bits=VECTORS["min_pow_bits"],
    )
    west_up = client.post(
        "/api/v1/gateway/upload",
        json={"frames_b64": [base64.b64encode(west_frame).decode()]},
    )
    assert west_up.json()["accepted"] == 1

    # Grab WEST sos id as WEST dispatcher
    login(client, "west-disp@test.local", "WestDisp!Test123")
    west_items = client.get("/api/v1/sos").json()["items"]
    assert len(west_items) == 1
    west_sos_id = west_items[0]["id"]

    # Login as EAST dispatcher
    east_csrf = login(client, "east-disp@test.local", "EastDisp!Test123")
    east_items = client.get("/api/v1/sos").json()["items"]
    assert len(east_items) == 1
    assert east_items[0]["id"] != west_sos_id
    # Cross-district direct object access -> 404
    assert client.get(f"/api/v1/sos/{west_sos_id}").status_code == 404
    # Dispatcher cannot list users (admin only)
    assert client.get("/api/v1/users").status_code == 403
    # SSE stream replays EAST only (never WEST)
    sse = client.get("/api/v1/events/stream?last_event_id=0&once=true")
    assert sse.status_code == 200
    assert west_sos_id not in sse.text
    assert east_items[0]["id"] in sse.text

    # CSRF enforced on state-changing routes
    alert_b64 = b64(VECTORS["control"]["alert_frame_hex"])
    assert client.post("/api/v1/control", json={"frame_b64": alert_b64}).status_code == 403
    assert client.post("/api/v1/control", json={"frame_b64": alert_b64}, headers={"X-CSRF-Token": "wrong"}).status_code == 403

    # Valid EAST alert accepted & forged / PRACTICE / WEST-signed alerts rejected!
    ok = client.post("/api/v1/control", json={"frame_b64": alert_b64}, headers={"X-CSRF-Token": east_csrf})
    assert ok.status_code == 200
    assert ok.json()["status"] == "accepted"

    forged = bytearray(bytes.fromhex(VECTORS["control"]["alert_frame_hex"]))
    forged[-1] ^= 0x01
    assert client.post("/api/v1/control", json={"frame_b64": base64.b64encode(bytes(forged)).decode()}, headers={"X-CSRF-Token": east_csrf}).status_code == 422

    practice_b64 = b64(VECTORS["control"]["practice_alert_frame_hex"])
    assert client.post("/api/v1/control", json={"frame_b64": practice_b64}, headers={"X-CSRF-Token": east_csrf}).status_code == 422

    west_alert, _, _ = build_control_frame(
        DOMAIN_LIVE, FRAME_ALERT, 5, WEST_SIGN_SEED,
        {1: bytes.fromhex("ab" * 16), 2: 1, 3: 4, 4: 1_766_970_000, 5: 1_766_973_600, 6: "COASTAL-WEST", 7: "en", 8: "West", 9: "Body"},
    )
    assert client.post("/api/v1/control", json={"frame_b64": base64.b64encode(west_alert).decode()}, headers={"X-CSRF-Token": east_csrf}).status_code == 403

    # Downlink cursor sync works (zero SOS leaked, only signed ControlFrame)
    dl = client.get("/api/v1/gateway/downlink?cursor=0&limit=10").json()
    assert len(dl["items"]) == 1
    assert dl["items"][0]["frame_b64"] == alert_b64
    dl_empty = client.get(f"/api/v1/gateway/downlink?cursor={dl['next_cursor']}&limit=10").json()
    assert dl_empty["items"] == []

    # Dispatcher cannot publish root-signed KEYSET (admin only)
    ks_b64 = b64(VECTORS["control"]["keyset_frame_hex"])
    assert client.post("/api/v1/control", json={"frame_b64": ks_b64}, headers={"X-CSRF-Token": east_csrf}).status_code == 403

    # Admin can publish KEYSET and list own district users only
    admin_csrf = login(client, "east-admin@test.local", "EastAdmin!Test123")
    ks_ok = client.post("/api/v1/control", json={"frame_b64": ks_b64}, headers={"X-CSRF-Token": admin_csrf})
    assert ks_ok.status_code == 200
    users = client.get("/api/v1/users").json()["items"]
    assert {u["email"] for u in users} == {"east-admin@test.local", "east-disp@test.local"}

    # Logout revokes session
    lo = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": admin_csrf})
    assert lo.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
