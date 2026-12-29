"""ResQMesh Backend API (Phase 4 MVP — ciphertext-only storage).

No public SOS endpoints. All staff endpoints enforce server-side session,
CSRF (on state-changing calls), role, and district isolation.
MFA and hash-chained audit logs are explicitly deferred to Roadmap R1.
"""

import asyncio
import base64
import binascii
import json
import logging
import time
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.events import DistrictEventBus
from app.models import (
    Base,
    ControlMessage,
    District,
    HealthCounter,
    SosCiphertext,
    StaffSession,
    StaffUser,
)
from app.proto import (
    FRAME_KEYSET,
    MAX_FRAME_BYTES,
    derive_key_id,
    verify_control_frame,
    verify_sos_frame,
)
from app.security import (
    csrf_matches,
    hash_session_token,
    new_csrf_token,
    new_session_token,
    verify_password,
)

logger = logging.getLogger("resqmesh.api")

# Pre-computed dummy Argon2id hash to equalize login timing on unknown emails.
_DUMMY_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"


class UploadBatchRequest(BaseModel):
    frames_b64: list[str] = Field(..., min_length=1, max_length=50)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=256)


class PublishControlRequest(BaseModel):
    frame_b64: str = Field(..., min_length=1, max_length=6000)


def _decode_frame_b64(raw_b64: str) -> bytes:
    try:
        data = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid_base64") from exc
    if len(data) > MAX_FRAME_BYTES or len(data) == 0:
        raise ValueError("invalid_size")
    return data


def _inc_counter(db: Session, event_type: str, now_sec: int) -> None:
    # Check db.new as well because SessionLocal runs with autoflush=False:
    # repeated events in one upload batch would otherwise INSERT duplicate PKs.
    row = db.get(HealthCounter, event_type)
    if row is None:
        for obj in db.new:
            if isinstance(obj, HealthCounter) and obj.event_type == event_type:
                row = obj
                break
    if row is None:
        db.add(HealthCounter(event_type=event_type, count=1, updated_at_sec=now_sec))
    else:
        row.count += 1
        row.updated_at_sec = now_sec


def _next_seq(db: Session, model: type[SosCiphertext] | type[ControlMessage]) -> int:
    current = db.execute(select(func.max(model.server_seq))).scalar_one_or_none()
    return 1 if current is None else int(current) + 1


def create_app(settings: Settings | None = None, engine=None) -> FastAPI:
    cfg = settings or Settings()
    if engine is None:
        connect_args = {"check_same_thread": False} if cfg.database_url.startswith("sqlite") else {}
        engine = create_engine(cfg.database_url, pool_pre_ping=True, connect_args=connect_args)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    event_bus = DistrictEventBus()

    app = FastAPI(title="ResQMesh API", version="0.4.0-phase4", docs_url="/api/v1/docs", openapi_url="/api/v1/openapi.json")
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.event_bus = event_bus

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.allowed_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-CSRF-Token", "Last-Event-ID"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if request.url.path != "/api/v1/docs":
            response.headers["Content-Security-Policy"] = "default-src 'none'"
        return response

    @app.exception_handler(Exception)
    async def generic_error_handler(_request: Request, exc: Exception):
        logger.error("Unhandled API error: %s", type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    def get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def get_current_session(request: Request, db: Annotated[Session, Depends(get_db)]) -> tuple[StaffUser, StaffSession]:
        raw_token = request.cookies.get(cfg.cookie_name)
        if not raw_token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        sess = db.get(StaffSession, hash_session_token(raw_token))
        now = int(time.time())
        if sess is None or sess.revoked or sess.expires_at_sec <= now:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or invalid")
        user = db.get(StaffUser, sess.user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        return user, sess

    def require_csrf(
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)],
        x_csrf_token: Annotated[str | None, Header()] = None,
    ) -> tuple[StaffUser, StaffSession]:
        _, sess = auth
        if not csrf_matches(sess.csrf_token, x_csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token invalid")
        return auth

    def root_key_map() -> dict[str, bytes]:
        if not cfg.root_ed25519_pub_hex:
            return {}
        pub = bytes.fromhex(cfg.root_ed25519_pub_hex)
        return {derive_key_id(pub).hex(): pub}

    # --- Health (public liveness only, no SOS data) ---

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "0.4.0-phase4"}

    # --- Gateway endpoints (upload unauthenticated by design — never block SOS!) ---

    @app.post("/api/v1/gateway/upload")
    def gateway_upload(
        payload: UploadBatchRequest,
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, Any]:
        if len(payload.frames_b64) > cfg.max_upload_batch:
            raise HTTPException(status_code=422, detail="Batch exceeds max size")

        now = int(time.time())
        results: list[dict[str, str]] = []
        accepted = 0
        duplicates = 0
        rejected = 0

        for raw_b64 in payload.frames_b64:
            try:
                raw = _decode_frame_b64(raw_b64)
                parsed = verify_sos_frame(raw, expected_domain=cfg.domain_tag, min_pow_bits=cfg.min_pow_bits)
            except ValueError as exc:
                reason = str(exc)
                _inc_counter(db, f"reject_{reason}", now)
                rejected += 1
                results.append({"status": "rejected", "reason": reason})
                continue

            district = db.execute(
                select(District).where(District.enc_key_id_hex == parsed["key_id_hex"], District.active.is_(True))
            ).scalar_one_or_none()
            if district is None:
                _inc_counter(db, "reject_unknown_district", now)
                rejected += 1
                results.append({"status": "rejected", "reason": "unknown_key_id"})
                continue

            # Idempotent check on (domain_tag, sos_dedup_hash) — excludes hop_limit & pow_nonce!
            existing = db.execute(
                select(SosCiphertext).where(
                    SosCiphertext.domain_tag == parsed["domain_tag"],
                    SosCiphertext.dedup_hash == parsed["dedup_hash"],
                )
            ).scalar_one_or_none()
            if existing is not None:
                existing.duplicate_count += 1
                _inc_counter(db, "duplicate_sos", now)
                duplicates += 1
                results.append({"status": "duplicate", "dedup_hash": parsed["dedup_hash"]})
                continue

            # Wrong sender clocks are NEVER dropped — flagged clock_suspect instead!
            clock_suspect = (
                parsed["expires_at_sec"] <= parsed["created_at_sec"]
                or abs(now - parsed["created_at_sec"]) > cfg.clock_suspect_window_sec
            )
            seq = _next_seq(db, SosCiphertext)
            row = SosCiphertext(
                server_seq=seq,
                domain_tag=parsed["domain_tag"],
                dedup_hash=parsed["dedup_hash"],
                key_id_hex=parsed["key_id_hex"],
                district_id=district.id,
                msg_id_hex=parsed["msg_id_hex"],
                hop_limit_received=parsed["hop_limit"],
                created_at_sec=parsed["created_at_sec"],
                expires_at_sec=parsed["expires_at_sec"],
                received_at_sec=now,
                clock_suspect=clock_suspect,
                raw_frame=raw,
                byte_size=parsed["byte_size"],
                duplicate_count=0,
            )
            try:
                with db.begin_nested():
                    db.add(row)
                    db.flush()
            except IntegrityError:
                _inc_counter(db, "duplicate_sos", now)
                duplicates += 1
                results.append({"status": "duplicate", "dedup_hash": parsed["dedup_hash"]})
                continue

            _inc_counter(db, "accepted_sos", now)
            if clock_suspect:
                _inc_counter(db, "clock_suspect_sos", now)
            db.commit()

            accepted += 1
            results.append({"status": "accepted", "dedup_hash": parsed["dedup_hash"]})
            event_bus.publish(
                district.id,
                {
                    "type": "sos_received",
                    "server_seq": row.server_seq,
                    "id": row.id,
                    "dedup_hash": row.dedup_hash,
                    "clock_suspect": row.clock_suspect,
                    "received_at_sec": row.received_at_sec,
                },
            )

        db.commit()
        return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected, "results": results}

    @app.get("/api/v1/gateway/downlink")
    def gateway_downlink(
        db: Annotated[Session, Depends(get_db)],
        cursor: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=100),
    ) -> dict[str, Any]:
        rows = db.execute(
            select(ControlMessage)
            .where(ControlMessage.domain_tag == cfg.domain_tag, ControlMessage.server_seq > cursor)
            .order_by(ControlMessage.server_seq.asc())
            .limit(limit)
        ).scalars().all()
        items = [
            {
                "server_seq": r.server_seq,
                "frame_type": r.frame_type,
                "dedup_hash": r.dedup_hash,
                "frame_b64": base64.b64encode(r.raw_frame).decode("ascii"),
            }
            for r in rows
        ]
        next_cursor = rows[-1].server_seq if rows else cursor
        return {"items": items, "next_cursor": next_cursor}

    # --- Staff authentication (no public sign-up; MFA deferred to Roadmap R1) ---

    @app.post("/api/v1/auth/login")
    def login(
        body: LoginRequest,
        response: Response,
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, Any]:
        email = body.email.strip().lower()
        user = db.execute(select(StaffUser).where(StaffUser.email == email)).scalar_one_or_none()
        pw_hash = user.password_hash if (user and user.is_active) else _DUMMY_HASH
        if not verify_password(body.password, pw_hash) or user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        raw_token = new_session_token()
        csrf = new_csrf_token()
        now = int(time.time())
        db.add(
            StaffSession(
                token_hash=hash_session_token(raw_token),
                user_id=user.id,
                csrf_token=csrf,
                created_at_sec=now,
                expires_at_sec=now + cfg.session_ttl_sec,
                revoked=False,
            )
        )
        db.commit()
        response.set_cookie(
            key=cfg.cookie_name,
            value=raw_token,
            max_age=cfg.session_ttl_sec,
            httponly=True,
            secure=cfg.secure_cookies,
            samesite="strict",
            path="/api/v1",
        )
        return {
            "user": {"id": user.id, "email": user.email, "role": user.role, "district_id": user.district_id},
            "csrf_token": csrf,
        }

    @app.post("/api/v1/auth/logout")
    def logout(
        response: Response,
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(require_csrf)],
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, str]:
        _, sess = auth
        sess.revoked = True
        db.commit()
        response.delete_cookie(cfg.cookie_name, path="/api/v1")
        return {"status": "logged_out"}

    @app.get("/api/v1/auth/me")
    def me(auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)]) -> dict[str, Any]:
        user, sess = auth
        return {
            "user": {"id": user.id, "email": user.email, "role": user.role, "district_id": user.district_id},
            "csrf_token": sess.csrf_token,
        }

    # --- Protected SOS endpoints (ciphertext only, strict district isolation!) ---

    @app.get("/api/v1/sos")
    def list_sos(
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)],
        db: Annotated[Session, Depends(get_db)],
        cursor: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=100),
        clock_suspect: bool | None = None,
    ) -> dict[str, Any]:
        user, _ = auth
        stmt = (
            select(SosCiphertext)
            .where(SosCiphertext.district_id == user.district_id, SosCiphertext.server_seq > cursor)
            .order_by(SosCiphertext.server_seq.asc())
            .limit(min(limit, cfg.max_page_limit))
        )
        if clock_suspect is not None:
            stmt = stmt.where(SosCiphertext.clock_suspect.is_(clock_suspect))
        rows = db.execute(stmt).scalars().all()
        items = [
            {
                "id": r.id,
                "server_seq": r.server_seq,
                "dedup_hash": r.dedup_hash,
                "key_id_hex": r.key_id_hex,
                "created_at_sec": r.created_at_sec,
                "expires_at_sec": r.expires_at_sec,
                "received_at_sec": r.received_at_sec,
                "clock_suspect": r.clock_suspect,
                "duplicate_count": r.duplicate_count,
                "frame_b64": base64.b64encode(r.raw_frame).decode("ascii"),
            }
            for r in rows
        ]
        return {"items": items, "next_cursor": rows[-1].server_seq if rows else cursor}

    @app.get("/api/v1/sos/{sos_id}")
    def get_sos(
        sos_id: str,
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)],
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, Any]:
        user, _ = auth
        row = db.get(SosCiphertext, sos_id)
        if row is None or row.district_id != user.district_id:
            raise HTTPException(status_code=404, detail="Not found")
        return {
            "id": row.id,
            "server_seq": row.server_seq,
            "dedup_hash": row.dedup_hash,
            "key_id_hex": row.key_id_hex,
            "created_at_sec": row.created_at_sec,
            "expires_at_sec": row.expires_at_sec,
            "received_at_sec": row.received_at_sec,
            "clock_suspect": row.clock_suspect,
            "duplicate_count": row.duplicate_count,
            "frame_b64": base64.b64encode(row.raw_frame).decode("ascii"),
        }

    # --- Staff signed ControlFrame publishing (ALERT / ACK / KEYSET) ---

    @app.post("/api/v1/control")
    def publish_control(
        body: PublishControlRequest,
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(require_csrf)],
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, Any]:
        user, _ = auth
        try:
            raw = _decode_frame_b64(body.frame_b64)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        if len(raw) < 4:
            raise HTTPException(status_code=422, detail="invalid_size")
        frame_type = raw[2]
        district = db.get(District, user.district_id)
        if district is None:
            raise HTTPException(status_code=403, detail="Forbidden")

        if frame_type == FRAME_KEYSET:
            if user.role != "DISTRICT_ADMIN":
                raise HTTPException(status_code=403, detail="Admin role required")
            trusted = root_key_map()
            target_district_id = None
        else:
            trusted = {district.sign_key_id_hex: bytes.fromhex(district.sign_ed25519_pub_hex)}
            target_district_id = district.id

        try:
            parsed = verify_control_frame(raw, expected_domain=cfg.domain_tag, trusted_keys_by_id_hex=trusted)
        except ValueError as exc:
            reason = str(exc)
            now = int(time.time())
            _inc_counter(db, f"ctrl_reject_{reason}", now)
            db.commit()
            status_code = 403 if reason == "unknown_key_id" else 422
            raise HTTPException(status_code=status_code, detail=reason) from exc

        existing = db.execute(
            select(ControlMessage).where(
                ControlMessage.domain_tag == parsed["domain_tag"],
                ControlMessage.dedup_hash == parsed["dedup_hash"],
            )
        ).scalar_one_or_none()
        if existing is not None:
            return {"status": "duplicate", "dedup_hash": existing.dedup_hash, "server_seq": existing.server_seq}

        now = int(time.time())
        row = ControlMessage(
            server_seq=_next_seq(db, ControlMessage),
            domain_tag=parsed["domain_tag"],
            frame_type=parsed["frame_type"],
            dedup_hash=parsed["dedup_hash"],
            key_id_hex=parsed["key_id_hex"],
            district_id=target_district_id,
            raw_frame=raw,
            byte_size=parsed["byte_size"],
            published_at_sec=now,
        )
        db.add(row)
        db.commit()
        return {"status": "accepted", "dedup_hash": row.dedup_hash, "server_seq": row.server_seq}

    # --- SSE live stream (district-scoped, replays missed events via Last-Event-ID) ---

    @app.get("/api/v1/events/stream")
    async def events_stream(
        request: Request,
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)],
        db: Annotated[Session, Depends(get_db)],
        last_event_id: int = Query(default=0, ge=0),
        once: bool = Query(default=False),
    ):
        user, _ = auth
        header_id = request.headers.get("Last-Event-ID")
        cursor = int(header_id) if (header_id and header_id.isdigit()) else last_event_id

        missed = db.execute(
            select(SosCiphertext)
            .where(SosCiphertext.district_id == user.district_id, SosCiphertext.server_seq > cursor)
            .order_by(SosCiphertext.server_seq.asc())
            .limit(100)
        ).scalars().all()
        backlog = [
            {
                "type": "sos_received",
                "server_seq": r.server_seq,
                "id": r.id,
                "dedup_hash": r.dedup_hash,
                "clock_suspect": r.clock_suspect,
                "received_at_sec": r.received_at_sec,
            }
            for r in missed
        ]

        async def stream():
            for ev in backlog:
                yield f"id: {ev['server_seq']}\nevent: sos_received\ndata: {json.dumps(ev)}\n\n"
            if once:
                return
            queue = event_bus.subscribe(user.district_id)
            try:
                while not await request.is_disconnected():
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                        yield f"id: {ev['server_seq']}\nevent: {ev['type']}\ndata: {json.dumps(ev)}\n\n"
                    except TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                event_bus.unsubscribe(user.district_id, queue)

        return StreamingResponse(stream(), media_type="text/event-stream")

    # --- Admin users & scoped health metrics ---

    @app.get("/api/v1/users")
    def list_users(
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)],
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, Any]:
        user, _ = auth
        if user.role != "DISTRICT_ADMIN":
            raise HTTPException(status_code=403, detail="Admin role required")
        rows = db.execute(
            select(StaffUser).where(StaffUser.district_id == user.district_id)
        ).scalars().all()
        return {
            "items": [
                {"id": u.id, "email": u.email, "role": u.role, "is_active": u.is_active}
                for u in rows
            ]
        }

    @app.get("/api/v1/health/metrics")
    def health_metrics(
        auth: Annotated[tuple[StaffUser, StaffSession], Depends(get_current_session)],
        db: Annotated[Session, Depends(get_db)],
    ) -> dict[str, Any]:
        user, _ = auth
        sos_total = db.execute(
            select(func.count(SosCiphertext.id)).where(SosCiphertext.district_id == user.district_id)
        ).scalar_one()
        suspect_total = db.execute(
            select(func.count(SosCiphertext.id)).where(
                SosCiphertext.district_id == user.district_id,
                SosCiphertext.clock_suspect.is_(True),
            )
        ).scalar_one()
        counters = {r.event_type: r.count for r in db.execute(select(HealthCounter)).scalars().all()}
        return {
            "district_id": user.district_id,
            "sos_total": sos_total,
            "clock_suspect_total": suspect_total,
            "counters": counters,
        }

    return app


app = create_app()
