"""Seed synthetic test district and staff account from environment variables.

NEVER hardcodes real passwords. Requires SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD.
Uses public synthetic test vector keys matching protocol/vectors/phase3_vectors.json.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.models import Base, District, StaffUser
from app.proto import derive_key_id
from app.security import hash_password

# Public synthetic TEST-ONLY public keys matching protocol/vectors/phase3_vectors.json (NOT private keys)
TEST_ENC_PUB_HEX = "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14"
TEST_SIGN_PUB_HEX = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"


def main() -> None:
    db_url = os.getenv("DATABASE_URL", "sqlite:///./resqmesh_dev.db")
    admin_email = os.getenv("SEED_ADMIN_EMAIL", "").strip().lower()
    admin_password = os.getenv("SEED_ADMIN_PASSWORD", "")
    if not admin_email or not admin_password:
        print("Error: set SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD in env.", file=sys.stderr)
        sys.exit(1)

    engine = create_engine(db_url)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        district = db.execute(select(District).where(District.code == "COASTAL-EAST")).scalar_one_or_none()
        if district is None:
            district = District(
                code="COASTAL-EAST",
                enc_key_id_hex=derive_key_id(bytes.fromhex(TEST_ENC_PUB_HEX)).hex(),
                sign_key_id_hex=derive_key_id(bytes.fromhex(TEST_SIGN_PUB_HEX)).hex(),
                sign_ed25519_pub_hex=TEST_SIGN_PUB_HEX,
                active=True,
            )
            db.add(district)
            db.flush()

        user = db.execute(select(StaffUser).where(StaffUser.email == admin_email)).scalar_one_or_none()
        if user is None:
            db.add(
                StaffUser(
                    email=admin_email,
                    password_hash=hash_password(admin_password),
                    role="DISTRICT_ADMIN",
                    district_id=district.id,
                    is_active=True,
                )
            )
        db.commit()
    print(f"Seeded synthetic district COASTAL-EAST and admin {admin_email}.")


if __name__ == "__main__":
    main()
