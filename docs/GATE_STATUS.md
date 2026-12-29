# ResQMesh Gate Status Audit (Phases 2–6)

> Audited directly against the codebase and re-executed tests on **2026-12-30** (`main` after Phase 6).
> Allowed labels (strictly honest): **Passed on real phones** | **Passed in automated tests** | **Built but not connected** | **Not built**.

---

## Latest Automated Test Run Summary
- **Protocol vectors:** Python (`PyNaCl 1.6.2`) & TypeScript (`libsodium-wrappers 0.8.4`) — **PASS**.
- **Backend + Local Daemon (`pytest backend/tests triage/tests`):** **11/11 PASS** (`4.97s`). *(1 non-blocking `StarletteDeprecationWarning` for `httpx` vs `httpx2`.)*
- **Dashboard (`npm run typecheck`, `npm test`, `npm run build`):** **0 TS errors**, **10/10 Vitest PASS**, Vite build **PASS** (`324 ms`).
- **Android (`./gradlew :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease`):** **32/32 JVM unit tests PASS**, release DEX & XML clean (last built at Phase 6 commit `bc48784`; no Kotlin files changed since).
- **GitHub Actions CI (`4b139c6`, run `52603336866`):** **7/7 jobs `completed success`** (`Backend & Local Daemon Tests`, `Dashboard Typecheck, Tests & Build`, `Android Unit Tests & Release Build`, `Secret Scan (gitleaks)`, `Protocol Vectors (Python + TS)`, `Security Audits & CycloneDX SBOM`, `Repository Hygiene Check`).
- **Live 3-server HTTP proxy E2E (`Vite 5173` ↔ `FastAPI 8000` ↔ `Local Daemon 8090`):** **PASS** (daemon health, encrypted key bundle init/unlock, login, fetch 5 SOS, daemon decrypt 5/5 with `exact_created_at_sec`/`clock_uncertain`/`stale_keyset`/`device_pubkey_hex`/rule score, lock, logout).
- **Real Chrome browser click-through:** **Blocked / not executed** — Chrome remote debugging (`chrome://inspect/#remote-debugging`, `DevToolsActivePort`) is not enabled on this machine. Manual browser steps are ready against the running servers.

---

## Phase 2 — Multi-Hop Store-and-Forward & Background Service
| Item | Status | Evidence / Notes |
|---|---|---|
| Two-phone relay (no internet) | **Passed on real phones** *(user-observed, not measured)* | Confirmed manually on 2 phones; no exported CSV/JSON metrics. |
| 3-hop relay on 4 phones (`A → B → C → D`, **T2**) | **Built but not connected** | `DebugPeerBlocklist` & `hop_limit` decrement built & unit-tested; **4-phone T2 not run**. |
| Delivery rate / hop delay / battery measurements (**T6**) | **Built but not connected** | CSV/JSON metrics export built; **T6 not measured on real phones**. |
| Room queue, `sos_dedup_hash`, FIFO eviction, rate limiter, battery policy, `relay_id` rotation | **Passed in automated tests** | `Phase2FrameCodecTest` (5), `RelayPolicyTest` (4), `RateLimiterTest` (2), `BatteryAndRotatorTest` (2). |
| Android 15 `BOOT_COMPLETED` `connectedDevice` FGS resume | **Built but not connected** | `BootCompletedReceiver` + defensive `try/catch` built; **not verified after real reboot**. |

---

## Phase 3 — Encryption, Signatures, Keys & Core SOS UI
| Item | Status | Evidence / Notes |
|---|---|---|
| Encrypted SOS relay `A → B` | **Passed on real phones** | Confirmed on 2 phones (`PoW 74–87 ms`, `HW Keystore: true`). |
| Cross-language crypto vectors (Python, Kotlin, TS) + Canonical CBOR | **Passed in automated tests** | `verify_vectors.py`, `verify_vectors.ts`, `CrossLanguageVectorTest` (2), `CanonicalCborTest` (3). |
| Valid Alert / Valid ACK on 2 phones | **Built but not connected** | Debug buttons & pipeline built; **not confirmed on real phones**. |
| Forged Alert, Practice→Live, Bad PoW rejections on 2 phones | **Built but not connected** | Debug attack buttons built & JVM/API-tested; **not confirmed on real phones**. |
| Practice Mode isolation on 2 phones | **Built but not connected** | Separate `domain_tag`, `SERVICE_ID`, key ring & Room filter built; **not confirmed on real phones**. |
| Cancel during 5s countdown on real phones | **Built but not connected** | Countdown timer & cancel UI built; **not confirmed on real phones**. |
| Fixed-size SOS padding buckets (`512/1024/2048 B`, key `16`) | **Passed in automated tests** | Python (`511 B` sealed) & `Phase6HardeningTest` (Kotlin). |
| `"I am safe"` button (`action=4`) | **Built but not connected** | Button & frame builder wired and compiled; **not tested on real phone**. |
| Signed `EDIT` / `CANCEL` incident update UI | **Not built** | Protocol supports `seq`/`action` 2 & 3; Room/UI update workflow not built. |

---

## Phase 4 — Backend, Gateway Sync & Idempotent Dedup
| Item | Status | Evidence / Notes |
|---|---|---|
| FastAPI ciphertext API, idempotent dedup, wrong-clock flag, SSE, cursor downlink, staff auth/CSRF/RBAC | **Passed in automated tests** | `backend/tests/test_api_and_security.py` (6/6 PASS on SQLite). |
| Alembic migrations (`0001_initial`, `0002_phase6_hardening`) | **Passed in automated tests** | `upgrade head` and `downgrade` verified on SQLite (incl. local `resqmesh_dev.db`). |
| `GatewayConfig` HTTPS enforcement & `LIVE`-only upload filter | **Passed in automated tests** | `GatewayConfigTest` (5/5 PASS). |
| Real-phone `WorkManager` gateway upload/downlink sync | **Built but not connected** | `GatewaySyncWorker` compiled & debug UI wired; **not tested on physical phone**. |
| PostgreSQL 16 & Docker Compose / `Dockerfile` runtime | **Built but not connected** | Files exist (`infra/docker-compose.yml`, `backend/Dockerfile`); **Docker/`psql` not installed locally**. |
| Concurrent `server_seq` handling | **Not built** | Uses `MAX(server_seq) + 1` (single-writer only; needs Postgres `SEQUENCE`/`IDENTITY`). |

---

## Phase 5 — Dashboard (Synthetic Test Data Only)
| Item | Status | Evidence / Notes |
|---|---|---|
| Canonical CBOR, Web Worker protocol crypto, priority rules, duplicate hints, static XSS/secret check | **Passed in automated tests** | `dashboard/tests/` (10/10 PASS), `tsc` clean, Vite build clean, Node↔FastAPI E2E check PASS. |
| Vite proxy login, 5 SOS fetch, metrics, teams, audit verify, SSE replay, logout | **Passed in automated tests** | Verified live over HTTP against `http://localhost:5173/api/...`. |
| Manual browser click-through (map tiles, Web Worker WASM in Chrome, alert/ACK forms, lock/wipe) | **Built but not connected** | Chrome remote debugging was disabled; **awaiting manual browser verification**. |
| Persistent `alert_seq` & server-side priority overrides | **Not built** | React state only; resets on reload. |

---

## Phase 6 — Security Hardening (Item-by-Item Check)
| Item | Status | Evidence / Notes |
|---|---|---|
| **Local Control-Room Python Daemon** (`triage/daemon.py`) | **Passed in automated tests** | Encrypted Argon2id+secretbox bundle on disk, loopback host guard, `X-Daemon-Token`, RAM wipe on lock, decrypt/score/sign ALERT & ACK, bad-PoW & Practice rejected (`test_daemon.py` PASS). Live `Vite /daemon` ↔ `FastAPI` ↔ `Daemon` HTTP E2E passed (`5/5` SOS decrypted with `exact_created_at_sec`/`clock_uncertain`/`stale_keyset`/`device_pubkey_hex`). Real Chrome UI click-through blocked by disabled Chrome remote debugging. |
| **MFA (TOTP RFC 6238 + control re-auth)** | **Passed in automated tests** | `mfa.py`, `REQUIRE_MFA=true` gate, replay blocking, `X-Reauth-TOTP` on `POST /api/v1/control`, enroll/confirm UI (`HealthPanel.tsx`), TOTP login & Alert/ACK re-auth inputs wired (`AlertComposer.tsx` bug fixed in this pass). **WebAuthn passkeys: Not built.** |
| **Audit chain** (append-only BLAKE2b hash chain) | **Passed in automated tests** | `audit.py`, `/api/v1/audit`, `/api/v1/audit/verify` detects direct DB tamper (`broken_seq=1`), non-admin blocked (`403`), UI panel wired. **Off-host signed root checkpoint: Not built.** |
| **Team assignment** | **Passed in automated tests** | `rescue_teams` & `incident_assignments`, admin-only team creation (`403` for dispatcher), cross-district assignment blocked (`404`), audited, UI wired + signed `TEAM_ASSIGNED` (`4`) / `RESOLVED` (`5`) ACKs. |
| **Bot protection — in-memory rate limits & progressive login lockout** | **Passed in automated tests** | `InMemoryRateLimiter` (`429` + `Retry-After` on upload burst & login) and progressive account delay (`test_phase6_hardening.py` PASS). SOS send remains unauthenticated with no CAPTCHA. |
| **Bot protection — CAPTCHA hook** | **Passed in automated tests** | `CaptchaVerifier` interface + fail-closed `RejectMissingCaptchaVerifier` tested with test stub (`403 captcha_required`). **Real Turnstile/hCaptcha integration: Not built.** |
| **Bot protection — Redis distributed rate limiter** | **Built but not connected** | `RedisRateLimiter` adapter exists in `backend/app/ratelimit.py`; no live Redis server or `redis` package installed locally. |
| **Bot protection — online device enrolment cert & Play Integrity** | **Not built** | Only optional CBOR slot `14` (`device_cert`) exists in schema. |
| **WAF / CDN / origin lockdown** | **Not built** | Requires external cloud hosting/WAF service (out of local scope). |
| **SQLCipher on Android** | **Not built** | `ResQMeshDatabase` uses standard app-private SQLite (`resqmesh_phase2.db`); Android Keystore wraps the Ed25519 signing seed only. |
| **Attack tests — forged ALERT / ACK** | **Passed in automated tests** | Rejected in Python, TS, Kotlin, and FastAPI. |
| **Attack tests — `PRACTICE → LIVE` domain mixing** | **Passed in automated tests** | Rejected in Python, TS, Kotlin, FastAPI, and Daemon. |
| **Attack tests — bad PoW / unknown version / oversized frame** | **Passed in automated tests** | Rejected in Python, TS, FastAPI, and Daemon. |
| **Attack tests — mutated `hop_limit`/`pow_nonce` replay dedup** | **Passed in automated tests** | Deduplicated cleanly in Python, TS, and FastAPI. |
| **Attack tests — TOTP replay (login & re-auth)** | **Passed in automated tests** | Rejected (`401`/`403`) in `test_phase6_hardening.py`. |
| **Attack tests — wrong-clock SOS retention** | **Passed in automated tests** | Accepted & flagged `clock_suspect=true` (never dropped). |
| **Attack tests — unauth `401`, CSRF `403`, cross-district `404`/`403`, RBAC `403`** | **Passed in automated tests** | Verified in `test_api_and_security.py` & `test_phase6_hardening.py`. |
| **Attack tests — brute-force lockout (`429`), upload burst (`429`), audit tamper, SQLi param, XSS inertness** | **Passed in automated tests** | Verified in `test_phase6_hardening.py` & `dashboard/tests/` (`security.test.ts`, `triage.test.ts`). |
| **Attack tests — on real phones** | **Built but not connected** | Debug self-test buttons exist; not yet confirmed on devices. |
| **Security CI (gitleaks, `pip-audit`, CycloneDX SBOM, `npm audit`)** | **Passed in automated tests** | Passed on GitHub Actions (`bc48784` & `0d1e25c`). **Semgrep, Trivy container scan, manual OWASP ASVS L2/MASVS audit: Not built.** |
