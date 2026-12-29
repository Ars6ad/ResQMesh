"""RFC 6238 TOTP MFA helpers using Python stdlib only (zero extra dependencies)."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_PERIOD_SEC = 30
TOTP_DIGITS = 6
TOTP_DRIFT_STEPS = 1  # Accept +/- 30s clock drift


def generate_totp_secret() -> str:
    """Returns a base32-encoded 160-bit random secret (no padding)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def provisioning_uri(secret_b32: str, email: str, issuer: str = "ResQMesh") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SEC}"


def _decode_b32(secret_b32: str) -> bytes:
    clean = secret_b32.strip().replace(" ", "").upper()
    pad = (-len(clean)) % 8
    return base64.b32decode(clean + ("=" * pad), casefold=True)


def totp_code_for_step(secret_b32: str, step: int) -> str:
    key = _decode_b32(secret_b32)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**TOTP_DIGITS)
    return str(code_int).zfill(TOTP_DIGITS)


def current_totp_step(now_sec: int | None = None) -> int:
    ts = int(time.time()) if now_sec is None else now_sec
    return ts // TOTP_PERIOD_SEC


def verify_totp_code(
    secret_b32: str,
    code: str | None,
    last_used_step: int | None = None,
    now_sec: int | None = None,
) -> int | None:
    """Returns the matched TOTP time step on success (for replay blocking), else None."""
    if not code:
        return None
    clean = code.strip()
    if len(clean) != TOTP_DIGITS or not clean.isdigit():
        return None
    now_step = current_totp_step(now_sec)
    for delta in range(-TOTP_DRIFT_STEPS, TOTP_DRIFT_STEPS + 1):
        step = now_step + delta
        if step < 0:
            continue
        if last_used_step is not None and step <= last_used_step:
            continue  # Replay protection: reject same or older TOTP window
        expected = totp_code_for_step(secret_b32, step)
        if hmac.compare_digest(expected, clean):
            return step
    return None
