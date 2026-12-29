# Phase 6 Test & Run Notes — Security Hardening

> Synthetic test data only. Real Redis, PostgreSQL/Docker, SQLCipher, Play Integrity, and CDN/WAF are not running on this machine (see `UNDONE.md`).

---

## 1. Automated Verification Commands

```powershell
# Protocol vectors (Python + TypeScript)
protocol\.venv\Scripts\python.exe protocol\verify_vectors.py
Set-Location protocol\ts; node verify_vectors.ts; Set-Location ..\..

# Backend + Local Control-Room Daemon tests (includes MFA, replay block, re-auth, audit tamper, team isolation, rate limits)
backend\.venv\Scripts\python.exe -m pytest backend\tests triage\tests -v

# Dashboard typecheck, unit tests & production build
Set-Location dashboard; npm run typecheck; npm test; npm run build; Set-Location ..

# Android unit tests + debug & release APKs
android\gradlew.bat -p android --offline --no-daemon :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease
```

---

## 2. Running the Local Control-Room Python Daemon (`triage/daemon.py`)

```powershell
Set-Location C:\PROJECTS\ResQmesh
$env:RESQMESH_DAEMON_TOKEN = "change-me-local-daemon-token"
$env:RESQMESH_KEY_BUNDLE = "C:\PROJECTS\ResQmesh\triage\keybundle.enc.json"
backend\.venv\Scripts\uvicorn.exe triage.daemon:app --host 127.0.0.1 --port 8090
```

- Pass `X-Daemon-Token: <token>` on every `POST /daemon/v1/...` request.
- Call `POST /daemon/v1/keys/init` once to store the district private keys **encrypted on disk** (Argon2id + XSalsa20-Poly1305).
- Call `POST /daemon/v1/keys/unlock` before `/decrypt`, `/sign/alert`, or `/sign/ack`; call `POST /daemon/v1/keys/lock` to zero in-memory buffers.

---

## 3. Hardened Backend Env Flags

Set these when running with full Phase 6 enforcement (`infra/docker-compose.yml` enables them by default):

- `REQUIRE_MFA=true` — blocks SOS/control/teams/audit until staff enrolls & confirms RFC 6238 TOTP.
- `REQUIRE_CONTROL_REAUTH=true` — requires fresh `X-Reauth-TOTP` (or `X-Reauth-Password` if MFA is off) on `POST /api/v1/control`.
- `REDIS_URL=redis://...` — switches rate limiter from in-memory sliding window to `RedisRateLimiter`.
