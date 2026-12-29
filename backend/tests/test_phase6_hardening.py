"""Phase 6 hardening & attack tests: TOTP MFA + replay block, re-auth, tamper-evident
audit chain, team assignments (cross-district isolation), progressive delay, CAPTCHA hook,
and burst rate limiting.
"""

import base64
import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from nacl.bindings import crypto_scalarmult_base, crypto_sign_seed_keypair
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "protocol"))

from app.config import Settings
from app.main import create_app
from app.mfa import current_totp_step, totp_code_for_step
from app.models import Base, District, StaffUser
from app.proto import derive_key_id
from app.security import hash_password

VECTORS = json.loads((ROOT / "protocol" / "vectors" / "phase3_vectors.json").read_text(encoding="utf-8"))
WEST_ENC_PUB = crypto_scalarmult_base(bytes.fromhex("66" * 32))
WEST_SIGN_PUB, _ = crypto_sign_seed_keypair(bytes.fromhex("77" * 32))


def b64(hex_str: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_str)).decode("ascii")


class FakeCaptcha:
    def verify(self, token: str | None, remote_ip: str | None) -> bool:
        return token == "valid-test-token"


@pytest.fixture()
def hardened_env():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    SL = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    k = VECTORS["keys"]
    with SL() as db:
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
                    email="admin@east.local",
                    password_hash=hash_password("AdminStrong!123"),
                    role="DISTRICT_ADMIN",
                    district_id=east.id,
                ),
                StaffUser(
                    email="disp@east.local",
                    password_hash=hash_password("DispStrong!123"),
                    role="DISPATCHER",
                    district_id=east.id,
                ),
                StaffUser(
                    email="admin@west.local",
                    password_hash=hash_password("WestStrong!123"),
                    role="DISTRICT_ADMIN",
                    district_id=west.id,
                ),
            ]
        )
        db.commit()
    settings = Settings(
        database_url="sqlite://",
        domain_tag=1,
        min_pow_bits=VECTORS["min_pow_bits"],
        secure_cookies=False,
        root_ed25519_pub_hex=k["root_ed25519_pub"],
        require_mfa=True,
        require_control_reauth=True,
        upload_rate_limit_per_min=3,
        login_rate_limit_per_min=20,
        captcha_required_after_failures=2,
    )
    app = create_app(settings=settings, engine=engine, captcha_verifier=FakeCaptcha())
    return TestClient(app), engine


def test_mfa_enrollment_replay_protection_and_control_reauth(hardened_env):
    client, _ = hardened_env
    # 1. Login before enrolling MFA: allowed ONLY to enroll/confirm MFA; SOS blocked!
    r = client.post("/api/v1/auth/login", json={"email": "admin@east.local", "password": "AdminStrong!123"})
    assert r.status_code == 200
    assert r.json()["user"]["mfa_enrollment_required"] is True
    csrf = r.json()["csrf_token"]
    assert client.get("/api/v1/sos").status_code == 403

    # 2. Enroll and confirm TOTP
    enr = client.post("/api/v1/auth/mfa/enroll", headers={"X-CSRF-Token": csrf})
    assert enr.status_code == 200
    secret = enr.json()["secret_b32"]
    assert enr.json()["otpauth_uri"].startswith("otpauth://totp/")

    now_step = current_totp_step(int(time.time()))
    code_cur = totp_code_for_step(secret, now_step)
    assert client.post("/api/v1/auth/mfa/confirm", json={"totp_code": "000000"}, headers={"X-CSRF-Token": csrf}).status_code == 401
    assert client.post("/api/v1/auth/mfa/confirm", json={"totp_code": code_cur}, headers={"X-CSRF-Token": csrf}).status_code == 200

    # 3. Now SOS access works!
    assert client.get("/api/v1/sos").status_code == 200

    # 4. Publishing a signed control frame requires FRESH TOTP re-auth (replaying code_cur MUST fail!)
    alert_b64 = b64(VECTORS["control"]["alert_frame_hex"])
    assert client.post("/api/v1/control", json={"frame_b64": alert_b64}, headers={"X-CSRF-Token": csrf}).status_code == 403
    assert client.post(
        "/api/v1/control",
        json={"frame_b64": alert_b64},
        headers={"X-CSRF-Token": csrf, "X-Reauth-TOTP": code_cur},
    ).status_code == 403
    code_next = totp_code_for_step(secret, now_step + 1)
    ok = client.post(
        "/api/v1/control",
        json={"frame_b64": alert_b64},
        headers={"X-CSRF-Token": csrf, "X-Reauth-TOTP": code_next},
    )
    assert ok.status_code == 200, ok.text

    # 5. Re-login without TOTP or with replayed TOTP fails
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert client.post("/api/v1/auth/login", json={"email": "admin@east.local", "password": "AdminStrong!123"}).status_code == 401
    assert client.post(
        "/api/v1/auth/login",
        json={"email": "admin@east.local", "password": "AdminStrong!123", "totp_code": code_next},
    ).status_code == 401


def test_audit_chain_detects_tampering_and_team_assignments_isolated(hardened_env):
    client, engine = hardened_env
    # Disable require_mfa inside test via enrolling admin on east & west quickly
    def login_and_enroll(email: str, password: str) -> str:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        csrf = r.json()["csrf_token"]
        secret = client.post("/api/v1/auth/mfa/enroll", headers={"X-CSRF-Token": csrf}).json()["secret_b32"]
        code = totp_code_for_step(secret, current_totp_step(int(time.time())))
        assert client.post("/api/v1/auth/mfa/confirm", json={"totp_code": code}, headers={"X-CSRF-Token": csrf}).status_code == 200
        return csrf

    # Upload an EAST SOS
    assert client.post("/api/v1/gateway/upload", json={"frames_b64": [b64(VECTORS["sos"]["frame_hex"])]}).json()["accepted"] == 1

    # WEST admin creates a WEST team
    west_csrf = login_and_enroll("admin@west.local", "WestStrong!123")
    west_team = client.post("/api/v1/teams", json={"name": "West-Boat-1"}, headers={"X-CSRF-Token": west_csrf})
    assert west_team.status_code == 200
    west_team_id = west_team.json()["id"]

    # EAST dispatcher cannot create a team (403)
    disp_csrf = login_and_enroll("disp@east.local", "DispStrong!123")
    assert client.post("/api/v1/teams", json={"name": "Disp-Team"}, headers={"X-CSRF-Token": disp_csrf}).status_code == 403

    # EAST admin creates EAST team and assigns EAST SOS; cross-district WEST team -> 404
    east_csrf = login_and_enroll("admin@east.local", "AdminStrong!123")
    east_sos_id = client.get("/api/v1/sos").json()["items"][0]["id"]
    east_team = client.post("/api/v1/teams", json={"name": "NDRF-Alpha"}, headers={"X-CSRF-Token": east_csrf})
    assert east_team.status_code == 200
    east_team_id = east_team.json()["id"]

    assert client.post(
        "/api/v1/assignments",
        json={"sos_id": east_sos_id, "team_id": west_team_id},
        headers={"X-CSRF-Token": east_csrf},
    ).status_code == 404

    assigned = client.post(
        "/api/v1/assignments",
        json={"sos_id": east_sos_id, "team_id": east_team_id, "status": "TEAM_ASSIGNED", "note": "Boat dispatched"},
        headers={"X-CSRF-Token": east_csrf},
    )
    assert assigned.status_code == 200
    assert assigned.json()["team_name"] == "NDRF-Alpha"

    # Audit chain verifies cleanly
    v1 = client.get("/api/v1/audit/verify").json()
    assert v1["valid"] is True
    assert v1["count"] >= 5

    # Tamper directly with DB row #1 -> verify MUST catch it!
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET action = 'TAMPERED' WHERE seq = 1"))
    v2 = client.get("/api/v1/audit/verify").json()
    assert v2["valid"] is False
    assert v2["broken_seq"] == 1
    assert v2["reason"] == "entry_hash_mismatch"


def test_upload_burst_rate_limit_and_login_captcha_hook(hardened_env):
    client, _ = hardened_env
    sos_b64 = b64(VECTORS["sos"]["frame_hex"])
    # upload_rate_limit_per_min=3 in fixture -> 4th request returns 429
    for _ in range(3):
        assert client.post("/api/v1/gateway/upload", json={"frames_b64": [sos_b64]}).status_code == 200
    r4 = client.post("/api/v1/gateway/upload", json={"frames_b64": [sos_b64]})
    assert r4.status_code == 429
    assert "retry-after" in {k.lower() for k in r4.headers.keys()}

    # 2 bad logins trigger captcha_required on the 3rd attempt
    assert client.post("/api/v1/auth/login", json={"email": "disp@east.local", "password": "wrong"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "disp@east.local", "password": "wrong"}).status_code == 401
    r_cap = client.post("/api/v1/auth/login", json={"email": "disp@east.local", "password": "DispStrong!123"})
    assert r_cap.status_code == 403
    assert r_cap.json()["detail"] == "captcha_required"
    # Providing valid captcha token passes the captcha check (note: may hit progressive delay 429 or 200)
    r_ok_cap = client.post(
        "/api/v1/auth/login",
        json={"email": "disp@east.local", "password": "DispStrong!123", "captcha_token": "valid-test-token"},
    )
    assert r_ok_cap.status_code in (200, 429)


def test_brute_force_progressive_lockout_and_sqli_non_admin_audit_blocked(hardened_env):
    client, _ = hardened_env
    # 3 failed logins trigger progressive lockout delay (429 Account temporarily delayed)
    assert client.post("/api/v1/auth/login", json={"email": "admin@east.local", "password": "bad1"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "admin@east.local", "password": "bad2"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "admin@east.local", "password": "bad3", "captcha_token": "valid-test-token"}).status_code == 401
    locked = client.post("/api/v1/auth/login", json={"email": "admin@east.local", "password": "AdminStrong!123", "captcha_token": "valid-test-token"})
    assert locked.status_code == 429
    assert "retry-after" in {k.lower() for k in locked.headers.keys()}

    # Non-admin dispatcher enrolled in MFA cannot read or verify audit logs (403)
    r = client.post("/api/v1/auth/login", json={"email": "disp@east.local", "password": "DispStrong!123"})
    csrf = r.json()["csrf_token"]
    secret = client.post("/api/v1/auth/mfa/enroll", headers={"X-CSRF-Token": csrf}).json()["secret_b32"]
    code = totp_code_for_step(secret, current_totp_step(int(time.time())))
    assert client.post("/api/v1/auth/mfa/confirm", json={"totp_code": code}, headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get("/api/v1/audit").status_code == 403
    assert client.get("/api/v1/audit/verify").status_code == 403

    # SQL injection payload in URL/query/body is safely parameterized (returns 404, never 500)
    assert client.get("/api/v1/sos/' OR '1'='1").status_code == 404
