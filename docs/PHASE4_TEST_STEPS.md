# Phase 4 Manual Test Steps — Backend & Gateway Sync

> **Synthetic test data only.** Do not enter real personal information, real emergencies, or real secrets.
> Docker and PostgreSQL are **not** installed on this dev machine, so local testing below starts with SQLite (Option A) and provides Docker Compose + PostgreSQL commands (Option B) for a machine with Docker installed.

---

## 1. Run automated backend tests (no Docker needed)

From PowerShell at `c:\PROJECTS\ResQmesh`:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```

What this checks (against in-memory SQLite):
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`, CSP) and zero public SOS endpoints (all staff endpoints return `401` unauthenticated).
- Idempotent `POST /api/v1/gateway/upload` deduplicates on `(domain_tag, sos_dedup_hash)` even when `hop_limit` and `pow_nonce` are mutated.
- Wrong-clock SOS frames are **accepted and flagged** `clock_suspect = true` (never dropped).
- Bad PoW, `PRACTICE` domain tag (`0x02`), unknown protocol version, and oversized (`4097 B`) frames are rejected.
- CSRF enforcement, role enforcement (`DISTRICT_ADMIN` vs `DISPATCHER`), strict cross-district isolation (`404` on other district's SOS ID, SSE replays own district only, `403` on wrong-district signed alert), cursor-based downlink, and session revocation on logout.

---

## 2. Run the backend locally

### Option A — SQLite (works directly on this Windows machine)

```powershell
Set-Location C:\PROJECTS\ResQmesh\backend
$env:DATABASE_URL = "sqlite:///./resqmesh_dev.db"
$env:SECURE_COOKIES = "false"   # plain HTTP localhost dev ONLY
$env:ROOT_ED25519_PUB_HEX = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
$env:SEED_ADMIN_EMAIL = "admin@resqmesh.local"
$env:SEED_ADMIN_PASSWORD = "ReplaceWithLocalSyntheticPassword!123"

.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\python.exe scripts\seed_synthetic.py
.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

> Do **not** commit `backend/resqmesh_dev.db`. Remove it when finished.

### Option B — Docker Compose + PostgreSQL 16 (on a machine with Docker)

```powershell
Copy-Item C:\PROJECTS\ResQmesh\infra\.env.example C:\PROJECTS\ResQmesh\infra\.env
# Edit infra/.env with local-only synthetic POSTGRES_PASSWORD and SEED_ADMIN_PASSWORD.
# Keep SECURE_COOKIES=true behind HTTPS; use false only for localhost plain HTTP.
Set-Location C:\PROJECTS\ResQmesh\infra
docker compose up --build -d
docker compose exec api python scripts/seed_synthetic.py
```

---

## 3. Quick API smoke checks (`curl.exe` / PowerShell)

With the server running on `http://127.0.0.1:8000`:

```powershell
# 1. Health check (public liveness only)
curl.exe http://127.0.0.1:8000/api/v1/health

# 2. Protected SOS list MUST return 401 when logged out
curl.exe -i http://127.0.0.1:8000/api/v1/sos

# 3. Downlink cursor returns only signed public ControlFrames (empty initially)
curl.exe "http://127.0.0.1:8000/api/v1/gateway/downlink?cursor=0&limit=10"
```

Verify OpenAPI docs load at `http://127.0.0.1:8000/api/v1/docs`.

---

## 4. Test Android gateway sync on a real debug phone (USB)

> Release builds enforce **HTTPS only** and omit the Developer switch & gateway debug panel. Use the **debug APK** (`android\app\build\outputs\apk\debug\app-debug.apk`) for local HTTP testing over `adb reverse`.

1. Keep `uvicorn` running on `127.0.0.1:8000`.
2. Connect one Android phone over USB and forward port `8000`:
   ```powershell
   adb reverse tcp:8000 tcp:8000
   ```
3. On the phone, make sure **Practice Mode** is **OFF** (LIVE mode).
4. Create a synthetic SOS (hold 3s, wait out the 5s cancel window). Status should show **1. Saved on this phone**.
5. Open the **Nearby** tab, turn ON the **Developer** switch (off by default).
6. Under **Phase 4 Gateway Sync**, enter `http://127.0.0.1:8000`, tap **Save URL**, then tap **Sync Now**.
   - **Expected:** `Gateway sync done — up acc:1 dup:0 rej:0, down:0`.
   - **Important honesty check:** Your SOS status must **NOT** jump to `3. Received by control room` yet — uploading alone does not prove the control room acknowledged it.
7. Test **duplicate prevention**: clear no data, or call `POST /api/v1/gateway/upload` again with the same frame (or on a second phone that received it over mesh, sync it too) — the backend must count `dup:1`, `acc:0`.
8. Test **Practice isolation**: turn **Practice Mode** ON, create a test SOS, tap **Sync Now** — expected: `Gateway sync skipped: practice_mode_active`. Neither the practice SOS nor any practice packet should appear in the backend database.
9. Test **untrusted downlink verification** (optional): publish a signed `ALERT` or `ACK` via `POST /api/v1/control` (logged in as `admin@resqmesh.local` with `X-CSRF-Token`), then tap **Sync Now** on the phone in **LIVE** mode. The phone verifies the Ed25519 signature identically to mesh packets; only a valid signed `ACK` moves the SOS to `3. Received by control room`.
10. When done, tap **Disable** in the Developer panel so the phone stops polling.

---

## 5. Also still pending from earlier phases (optional while you have phones handy)

- **Phase 3 (2 phones):** Valid Alert / Valid ACK; Forged Alert, Practice→Live, Bad PoW rejections; Practice Mode isolation; Cancel during countdown.
- **Phase 2 (4 phones):** 3-hop relay `A → B → C → D` (T2) and delivery/delay/battery measurements (T6).
