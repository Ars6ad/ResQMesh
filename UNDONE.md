# ResQMesh — Undone & Unverified

Short list of only what is **not done** or **not yet verified**. (Phase 3 is committed at `9066c26`.)

## Phase 4 (built, not yet verified)
- **Real-phone gateway sync test:** `GatewaySyncWorker` upload/downlink over `adb reverse` or HTTPS (duplicate prevention, Practice Mode skip, signed `ACK` moving status to step 3).
- **PostgreSQL 16 & Docker runtime:** `infra/docker-compose.yml` and `backend/Dockerfile` were not executed (Docker and `psql` are not installed on this dev machine; `pytest` and Alembic ran on SQLite only).
- **Concurrent `server_seq` handling:** `_next_seq()` uses `MAX(server_seq) + 1` (single-writer only). Replace with a PostgreSQL `SEQUENCE`/`IDENTITY` column + `UNIQUE` constraint before concurrent multi-worker use.
- **Gateway upload rate limiting:** No Redis/per-IP limits on `POST /api/v1/gateway/upload` yet (only payload size, PoW, and batch cap 50).

## Earlier untested phone checks
- **Phase 2 (4 phones):** 3-hop relay `A → B → C → D` (**T2**), and measured delivery rate, hop delay, and battery use (**T6**). *(Two-phone Phase 2 checks were user-observed, not measured.)*
- **Phase 3 (2 phones):** Valid Alert / Valid ACK; Forged Alert, Practice→Live, and Bad PoW rejections; Practice Mode isolation; Cancel during countdown. *(Only encrypted SOS relay `A → B` passed on 2 phones: PoW `74–87 ms`, HW Keystore `true`.)*

## Phase 5 (built, browser UI not yet manually verified)
- **Manual browser click-through:** Running `npm run dev` against a live `uvicorn` backend in a browser (login cookie, Web Worker key unlock/wipe, Leaflet map tile rendering, live SSE updates, signing `ALERT`/`ACK` through the UI, and `DISTRICT_ADMIN` user list). *(Automated Vitest, TypeScript, Vite build, and Node↔FastAPI crypto interop checks passed.)*
- **Session-only priority overrides:** Staff priority overrides in `IncidentDetail` stay in browser state only (not persisted server-side).
- **Dashboard `alert_seq` persistence:** Resets to `1` on reload or tab change (keep strictly monotonic server/daemon tracking in Roadmap R1).

## Phase 6 — Hardening (core built & tested; remaining items)
- **Live browser verification of Daemon & MFA UI:** `triage/daemon.py`, MFA enroll/confirm (`HealthPanel.tsx`), and `AlertComposer` re-auth are wired and automated-tested; manual browser click-through against live daemon & MFA account is pending.
- **SQLCipher on Android:** Not yet integrated (avoids native/16KB changes until verified on devices).
- **Android signed `EDIT` / `CANCEL` UI:** Protocol & `ResQMeshFrames` support `seq` + `actionCode` and `"I am safe"` button is wired; full edit/cancel incident UI is pending.
- **Live external security infra (not executed locally):** live Redis server (`RedisRateLimiter` adapter written only), real Turnstile/hCaptcha provider (fail-closed hook only), CDN/WAF/origin lockdown, online device enrolment cert + Play Integrity risk signal, HSM/YubiKey signing, off-host audit root checkpoint, WebAuthn passkeys.
- **Audits:** Full manual OWASP ASVS 5.0 L2 / MASVS v2.1.0 checklist sign-off, Semgrep & Trivy container scans. *(GitHub Actions CI `0d1e25c` passed 7/7 jobs.)*

## Phase 7 onwards (`docs/MVP_AND_ROADMAP.md`)
- **Phase 7 — AI Triage (Roadmap R2):** Licensed crisis datasets + labelled synthetic corpus (English, Hindi, Telugu, Tamil, Odia + romanised/code-mixed), holdout set, local quantized multilingual model (async; never lowers rule score), per-language precision/recall & critical recall report, model card.
- **Phase 8 — Scale, Simulator & Observability (Roadmap R3):** Mesh simulator, k6 load tests (500 req/s, p95 < 500 ms, API-kill durability), 100k queued SOS dashboard test, Prometheus/OTel metrics/traces/alerts, backup + tested restore drill, Protomaps `.pmtiles` offline maps, Postgres partitioning if measured.
- **Phase 9 — Field Matrix, Localization & Polish (Roadmap R4):** Multi-OEM Android matrix (screen off, battery saver, reboot/`BOOT_COMPLETED`, airplane mode + BT/Wi-Fi, low-end PoW benchmark), human-reviewed Hindi/Telugu/Tamil/Odia translations, TalkBack/accessibility audit, DPDP Act/Rules 2025 legal counsel review.
- **Phase 10 — Release & Demo:** Signed release APK (keys outside repo; trim unused JNA ABIs), staging deployment (costs stated first), clean-README setup dry run, final demo script & test report.
