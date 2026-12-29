"""Local Control-Room Python Daemon (Phase 6 / Roadmap R1).

Keeps district X25519 decryption and Ed25519 signing private keys OFF the browser.
- Encrypts key bundle at rest using Argon2id (crypto_pwhash) + XSalsa20-Poly1305 (crypto_secretbox_easy).
- Binds strictly to 127.0.0.1 (loopback only) and checks Host header against DNS rebinding.
- Requires constant-time X-Daemon-Token on all key/decrypt/sign endpoints.
- Zeros in-memory bytearray key buffers on lock.
"""

import base64
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from nacl.bindings import (
    crypto_scalarmult_base,
    crypto_secretbox,
    crypto_secretbox_KEYBYTES,
    crypto_secretbox_NONCEBYTES,
    crypto_secretbox_open,
    crypto_sign_seed_keypair,
)
from nacl.exceptions import CryptoError
from nacl.pwhash import argon2id
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "protocol") not in sys.path:
    sys.path.insert(0, str(ROOT / "protocol"))

from resqmesh_proto import (
    DOMAIN_LIVE,
    FRAME_ACK,
    FRAME_ALERT,
    build_control_frame,
    derive_key_id,
    open_and_verify_sos_inner,
    parse_and_verify_sos_frame,
)

SOS_TYPE_LABELS = {1: "Trapped", 2: "Medical", 3: "Flood", 4: "Fire", 5: "Collapse", 6: "Supplies", 7: "Safe", 99: "Other"}
VULNERABLE_TERMS = ("child", "baby", "pregnant", "elderly", "disabled", "insulin", "oxygen", "बच्च", "పిల్ల", "குழந்த", "ଶିଶୁ")
HAZARD_TERMS = ("rising", "roof", "bleeding", "unconscious", "drowning", "trapped", "collapse", "fire")


def encrypt_key_bundle(
    passphrase: str,
    enc_x25519_priv_hex: str,
    sign_ed25519_seed_hex: str,
    district_code: str,
) -> dict[str, Any]:
    if len(passphrase) < 8:
        raise ValueError("Passphrase must be at least 8 characters")
    enc_priv = bytes.fromhex(enc_x25519_priv_hex)
    sign_seed = bytes.fromhex(sign_ed25519_seed_hex)
    if len(enc_priv) != 32 or len(sign_seed) != 32:
        raise ValueError("Keys must be 32 bytes (64 hex chars)")

    salt = secrets.token_bytes(argon2id.SALTBYTES)
    nonce = secrets.token_bytes(crypto_secretbox_NONCEBYTES)
    kdf_key = argon2id.kdf(
        crypto_secretbox_KEYBYTES,
        passphrase.encode("utf-8"),
        salt,
        opslimit=argon2id.OPSLIMIT_INTERACTIVE,
        memlimit=argon2id.MEMLIMIT_INTERACTIVE,
    )
    plaintext = json.dumps(
        {
            "district_code": district_code,
            "enc_x25519_priv_hex": enc_priv.hex(),
            "sign_ed25519_seed_hex": sign_seed.hex(),
        }
    ).encode("utf-8")
    ct = crypto_secretbox(plaintext, nonce, kdf_key)
    return {
        "format": "resqmesh-keybundle-v1",
        "kdf": "argon2id13-interactive",
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_key_bundle(bundle: dict[str, Any], passphrase: str) -> dict[str, str]:
    if bundle.get("format") != "resqmesh-keybundle-v1":
        raise ValueError("Unsupported key bundle format")
    salt = base64.b64decode(bundle["salt_b64"])
    nonce = base64.b64decode(bundle["nonce_b64"])
    ct = base64.b64decode(bundle["ciphertext_b64"])
    try:
        pt = crypto_secretbox_open(ct, nonce, argon2id.kdf(
            crypto_secretbox_KEYBYTES,
            passphrase.encode("utf-8"),
            salt,
            opslimit=argon2id.OPSLIMIT_INTERACTIVE,
            memlimit=argon2id.MEMLIMIT_INTERACTIVE,
        ))
    except CryptoError as exc:
        raise ValueError("Invalid passphrase or corrupted key bundle") from exc
    return json.loads(pt.decode("utf-8"))


def score_sos_rules(inner: dict[int, Any]) -> dict[str, Any]:
    action = int(inner.get(3, 1))
    sos_type = int(inner.get(5, 99))
    injury = int(inner.get(6, 3))
    headcount = int(inner.get(7, 1))
    text = str(inner.get(8, "") or "")
    reasons: list[str] = []
    score = 0
    if action in (3, 4) or sos_type == 7:
        reasons.append("Cancel/Safe report (never auto-dismissed)")
    else:
        base_map = {1: 40, 5: 40, 4: 38, 2: 35, 3: 30, 6: 15}
        base = base_map.get(sos_type, 10)
        score += base
        reasons.append(f"Type {SOS_TYPE_LABELS.get(sos_type, 'Other')} (+{base})")
        inj_map = {2: (35, "Severe injury"), 3: (10, "Unknown injury"), 1: (5, "Minor injury")}
        if injury in inj_map:
            pts, label = inj_map[injury]
            score += pts
            reasons.append(f"{label} (+{pts})")
        if headcount >= 10:
            score += 20
            reasons.append(f"Large group {headcount} (+20)")
        elif headcount >= 4:
            score += 12
            reasons.append(f"Group {headcount} (+12)")
        elif headcount >= 2:
            score += 5
            reasons.append(f"{headcount} people (+5)")
        low = text.lower()
        for t in VULNERABLE_TERMS:
            if t in low:
                score += 15
                reasons.append(f"Vulnerable cue '{t}' (+15)")
                break
        for t in HAZARD_TERMS:
            if t in low:
                score += 10
                reasons.append(f"Hazard cue '{t}' (+10)")
                break
    tier = "CRITICAL" if score >= 70 else "HIGH" if score >= 45 else "MEDIUM" if score >= 20 else "LOW"
    return {"score": score, "tier": tier, "reasons": reasons}


class InitBundleRequest(BaseModel):
    passphrase: str = Field(..., min_length=8, max_length=256)
    enc_x25519_priv_hex: str = Field(..., min_length=64, max_length=64)
    sign_ed25519_seed_hex: str = Field(..., min_length=64, max_length=64)
    district_code: str = Field(..., min_length=1, max_length=32)


class UnlockRequest(BaseModel):
    passphrase: str = Field(..., min_length=1, max_length=256)


class DecryptRequest(BaseModel):
    frames_b64: list[str] = Field(..., min_length=1, max_length=100)
    min_pow_bits: int = Field(default=14, ge=0, le=28)


class SignAlertRequest(BaseModel):
    severity: int = Field(..., ge=1, le=4)
    district_code: str = Field(..., min_length=1, max_length=32)
    lang: str = Field(default="en", min_length=2, max_length=8)
    title: str = Field(..., min_length=1, max_length=120)
    body: str = Field(..., min_length=1, max_length=1000)
    ttl_hours: int = Field(default=6, ge=1, le=168)
    alert_seq: int = Field(default=1, ge=1)


class SignAckRequest(BaseModel):
    ack_token_hex: str = Field(..., min_length=32, max_length=32)
    status: int = Field(default=3, ge=3, le=6)
    ack_seq: int = Field(default=1, ge=1)
    ttl_hours: int = Field(default=72, ge=1, le=168)
    note: str = Field(default="", max_length=160)


class KeyState:
    def __init__(self, bundle_path: Path) -> None:
        self.bundle_path = bundle_path
        self.district_code: str | None = None
        self.enc_priv: bytearray | None = None
        self.enc_pub: bytes | None = None
        self.enc_key_id_hex: str | None = None
        self.sign_seed: bytearray | None = None
        self.sign_key_id_hex: str | None = None

    def is_unlocked(self) -> bool:
        return self.enc_priv is not None and self.sign_seed is not None

    def lock(self) -> None:
        if self.enc_priv is not None:
            for i in range(len(self.enc_priv)):
                self.enc_priv[i] = 0
        if self.sign_seed is not None:
            for i in range(len(self.sign_seed)):
                self.sign_seed[i] = 0
        self.enc_priv = None
        self.enc_pub = None
        self.enc_key_id_hex = None
        self.sign_seed = None
        self.sign_key_id_hex = None
        self.district_code = None


def create_daemon_app(
    bundle_path: Path | None = None,
    daemon_token: str | None = None,
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "testserver"),
) -> FastAPI:
    path = bundle_path or Path(os.getenv("RESQMESH_KEY_BUNDLE", "./keybundle.enc.json"))
    token = daemon_token or os.getenv("RESQMESH_DAEMON_TOKEN") or secrets.token_urlsafe(24)
    state = KeyState(path)

    app = FastAPI(title="ResQMesh Local Control-Room Daemon", version="0.6.0-phase6", docs_url=None, redoc_url=None)
    app.state.key_state = state
    app.state.daemon_token = token

    @app.middleware("http")
    async def loopback_host_guard(request: Request, call_next):
        host_header = request.headers.get("host", "").split(":")[0].lower()
        if host_header and host_header not in allowed_hosts:
            from fastapi.responses import JSONResponse

            return JSONResponse(status_code=403, content={"detail": "Loopback host only"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def require_token(x_daemon_token: Annotated[str | None, Header()] = None) -> None:
        if not x_daemon_token or not hmac.compare_digest(token, x_daemon_token):
            raise HTTPException(status_code=401, detail="Invalid daemon token")

    @app.get("/daemon/v1/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "unlocked": state.is_unlocked(),
            "district_code": state.district_code,
            "enc_key_id_hex": state.enc_key_id_hex,
            "sign_key_id_hex": state.sign_key_id_hex,
            "bundle_exists": state.bundle_path.exists(),
        }

    @app.post("/daemon/v1/keys/init")
    def keys_init(body: InitBundleRequest, _: Annotated[None, Depends(require_token)]) -> dict[str, Any]:
        encrypted = encrypt_key_bundle(
            body.passphrase, body.enc_x25519_priv_hex, body.sign_ed25519_seed_hex, body.district_code.strip()
        )
        state.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        state.bundle_path.write_text(json.dumps(encrypted, indent=2), encoding="utf-8")
        return {"status": "saved_encrypted", "format": encrypted["format"]}

    @app.post("/daemon/v1/keys/unlock")
    def keys_unlock(body: UnlockRequest, _: Annotated[None, Depends(require_token)]) -> dict[str, Any]:
        if not state.bundle_path.exists():
            raise HTTPException(status_code=404, detail="Encrypted key bundle not found")
        bundle = json.loads(state.bundle_path.read_text(encoding="utf-8"))
        try:
            data = decrypt_key_bundle(bundle, body.passphrase)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        state.lock()
        enc_priv = bytes.fromhex(data["enc_x25519_priv_hex"])
        enc_pub = crypto_scalarmult_base(enc_priv)
        sign_seed = bytes.fromhex(data["sign_ed25519_seed_hex"])
        sign_pub, _ = crypto_sign_seed_keypair(sign_seed)
        state.enc_priv = bytearray(enc_priv)
        state.enc_pub = enc_pub
        state.enc_key_id_hex = derive_key_id(enc_pub).hex()
        state.sign_seed = bytearray(sign_seed)
        state.sign_key_id_hex = derive_key_id(sign_pub).hex()
        state.district_code = data["district_code"]
        return {
            "unlocked": True,
            "district_code": state.district_code,
            "enc_key_id_hex": state.enc_key_id_hex,
            "sign_key_id_hex": state.sign_key_id_hex,
        }

    @app.post("/daemon/v1/keys/lock")
    def keys_lock(_: Annotated[None, Depends(require_token)]) -> dict[str, bool]:
        state.lock()
        return {"unlocked": False}

    @app.post("/daemon/v1/decrypt")
    def decrypt_batch(body: DecryptRequest, _: Annotated[None, Depends(require_token)]) -> dict[str, Any]:
        if not state.is_unlocked() or state.enc_pub is None or state.enc_priv is None:
            raise HTTPException(status_code=409, detail="Daemon keys are locked")
        enc_priv_bytes = bytes(state.enc_priv)
        results: list[dict[str, Any]] = []
        for frame_b64 in body.frames_b64:
            try:
                raw = base64.b64decode(frame_b64, validate=True)
                parsed = parse_and_verify_sos_frame(raw, expected_domain=DOMAIN_LIVE, min_pow_bits=body.min_pow_bits)
                inner = open_and_verify_sos_inner(parsed, state.enc_pub, enc_priv_bytes)
                loc = inner.get(9)
                results.append(
                    {
                        "ok": True,
                        "dedup_hash": parsed["dedup_hash"].hex(),
                        "incident_id_hex": inner[1].hex(),
                        "seq": int(inner[2]),
                        "action": int(inner[3]),
                        "ack_token_hex": inner[4].hex(),
                        "sos_type": int(inner[5]),
                        "injury": int(inner[6]),
                        "headcount": int(inner[7]),
                        "text": str(inner.get(8, "") or ""),
                        "exact_created_at_sec": int(inner[10]),
                        "clock_uncertain": bool(inner[11]),
                        "stale_keyset": bool(inner[12]),
                        "device_pubkey_hex": inner[13].hex(),
                        "location": (
                            {
                                "lat": loc[1] / 1e7,
                                "lon": loc[2] / 1e7,
                                "accuracy_m": int(loc[3]),
                                "age_sec": int(loc[4]),
                            }
                            if isinstance(loc, dict)
                            else None
                        ),
                        "priority": score_sos_rules(inner),
                    }
                )
            except Exception as exc:
                results.append({"ok": False, "error": str(exc)})
        return {"results": results}

    @app.post("/daemon/v1/sign/alert")
    def sign_alert(body: SignAlertRequest, _: Annotated[None, Depends(require_token)]) -> dict[str, Any]:
        if not state.is_unlocked() or state.sign_seed is None:
            raise HTTPException(status_code=409, detail="Daemon keys are locked")
        now_sec = int(time.time())
        alert_body = {
            1: secrets.token_bytes(16),
            2: body.alert_seq,
            3: body.severity,
            4: now_sec,
            5: now_sec + body.ttl_hours * 3600,
            6: body.district_code.strip(),
            7: body.lang.strip(),
            8: body.title.strip(),
            9: body.body.strip(),
        }
        frame, dedup, key_id = build_control_frame(
            DOMAIN_LIVE, FRAME_ALERT, 5, bytes(state.sign_seed), alert_body
        )
        return {
            "frame_b64": base64.b64encode(frame).decode("ascii"),
            "dedup_hash": dedup.hex(),
            "key_id_hex": key_id.hex(),
        }

    @app.post("/daemon/v1/sign/ack")
    def sign_ack(body: SignAckRequest, _: Annotated[None, Depends(require_token)]) -> dict[str, Any]:
        if not state.is_unlocked() or state.sign_seed is None:
            raise HTTPException(status_code=409, detail="Daemon keys are locked")
        now_sec = int(time.time())
        ack_body: dict[int, Any] = {
            1: secrets.token_bytes(16),
            2: bytes.fromhex(body.ack_token_hex),
            3: body.status,
            4: body.ack_seq,
            5: now_sec,
            6: now_sec + body.ttl_hours * 3600,
        }
        if body.note.strip():
            ack_body[7] = body.note.strip()
        frame, dedup, key_id = build_control_frame(
            DOMAIN_LIVE, FRAME_ACK, 5, bytes(state.sign_seed), ack_body
        )
        return {
            "frame_b64": base64.b64encode(frame).decode("ascii"),
            "dedup_hash": dedup.hex(),
            "key_id_hex": key_id.hex(),
        }

    return app


app = create_daemon_app()
