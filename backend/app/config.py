"""Environment-driven settings for the ResQMesh backend (zero hardcoded secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./resqmesh_dev.db"))
    domain_tag: int = field(default_factory=lambda: int(os.getenv("DOMAIN_TAG", "1")))
    min_pow_bits: int = field(default_factory=lambda: int(os.getenv("MIN_POW_BITS", "14")))
    clock_suspect_window_sec: int = 86_400
    session_ttl_sec: int = field(default_factory=lambda: int(os.getenv("SESSION_TTL_SEC", "3600")))
    secure_cookies: bool = field(default_factory=lambda: _bool_env("SECURE_COOKIES", True))
    cookie_name: str = "resqmesh_session"
    max_upload_batch: int = 50
    max_page_limit: int = 100
    root_ed25519_pub_hex: str = field(default_factory=lambda: os.getenv("ROOT_ED25519_PUB_HEX", ""))
    allowed_origins: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            o.strip() for o in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173").split(",") if o.strip()
        )
    )
