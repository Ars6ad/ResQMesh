"""Seed synthetic test district and staff account from environment variables.

NEVER hardcodes real passwords. Requires SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD.
Uses public synthetic test vector keys matching protocol/vectors/phase3_vectors.json.
"""

from __future__ import annotations

import os
import sys

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.models import Base, District, StaffUser
from app.proto import derive_key_id
from app.security import hash_password

# Public synthetic TEST-ONLY public keys (NOT private keys)
TEST_ENC_PUB_HEX = "e45e66270e5f233f4d8b35e7f89614a441f964e24457b3b75f9c60072a6cf05d"
TEST_SIGN_PUB_HEX = "08949e46f595460506cf40f8c0848a04d5a53370f6f51b71b1db38422b61b2f3"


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
