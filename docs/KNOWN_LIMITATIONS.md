# Known Limitations & 24-Hour MVP Gaps

> ResQMesh is honest about what it does **not** do and what is deferred. Never present an unverified or deferred control as complete. **For current post-Phase 6 item-by-item status, see [`GATE_STATUS.md`](GATE_STATUS.md).**

---

## 1. Intentional Gaps in the 24-Hour MVP (Moved to Roadmap)

These items are **explicitly out of the 24-hour MVP** and listed here so nobody mistakes the MVP for production-ready software:

| Gap | Status (MVP vs Post-Phase 6) | Risk / Impact | Roadmap Target |
|---|---|---|---|
| **Browser-side decryption** | MVP uses `libsodium-wrappers` Web Worker (**synthetic test data only**). Phase 6 added optional `triage/daemon.py` (keys off browser; live browser click-through pending). | Browser mode exposes keys to XSS/extensions. **Do NOT use real victim data.** | Make Local Daemon mandatory + optional HSM/YubiKey. |
| **No separate daemon cache / AI triage** | `triage/daemon.py` decrypts & scores with rules in RAM only (no encrypted SQLite/SQLCipher cache, no ML model). | Larger attack surface if daemon restarts; rules miss Indic/code-mixed nuance. | Phase 7 (AI triage). |
| **WebAuthn MFA missing** | Phase 6 added **TOTP MFA** (RFC 6238) + control re-auth (`REQUIRE_MFA=true` in Compose; `false` in local dev DB). WebAuthn passkeys are **not built**. | Phished password + OTP still possible without phishing-resistant WebAuthn. | Post-Phase 6 / R1 follow-up. |
| **No off-host audit checkpoint** | Phase 6 added BLAKE2b hash-chained `audit_logs` + `/api/v1/audit/verify`. Off-host signed root checkpoint is **not built**. | Full DB rewrite from seq 1 could recompute a valid local chain. | Post-Phase 6 / R1 follow-up. |
| **Team assignment (backend/UI only)** | Phase 6 added `rescue_teams` + `incident_assignments` + signed ACK `4`/`5` (automated-tested; not yet verified on real phones). | End-to-end phone receipt of status `4`/`5` unconfirmed. | Phone verification. |
| **No SQLCipher on Android** | **Not built.** Room (`resqmesh_phase2.db`) is standard unencrypted app-private SQLite; Keystore wraps only the Ed25519 seed in `SharedPreferences`. | Unlocked/rooted stolen phone exposes own SOS drafts and alert inbox. | R1 follow-up. |
| **No default padding on legacy vectors** | Phase 6 added optional CBOR key `16` (`512/1024/2048 B` buckets), tested in Python & Kotlin; unpadded Phase 3 vectors remain valid. | Legacy unpadded frames leak approximate length. | Keep padding enabled by default. |
| **No live Redis / real CAPTCHA / WAF / Play Integrity** | In-memory rate limits + fail-closed CAPTCHA hook + `RedisRateLimiter` adapter exist. **Live Redis, Turnstile/hCaptcha, WAF/CDN, enrolment cert & Play Integrity are not built / not connected.** | Vulnerable to distributed abuse in public deployment. | R1 follow-up + cloud hosting. |
| **No AI triage model** | Deterministic rule-based scoring only. | Misses nuanced phrasing, code-mixed/romanised Indic text. | Phase 7 (R2). |
| **English-only UI** | String resources structured for i18n, English strings only. | Non-English speakers cannot use app directly. | Phase 9 (R4). |
| **No signed `EDIT` / `CANCEL` UI** | Protocol supports actions `1–4` and `"I am safe"` (`4`) button is wired (untested on phone); full `EDIT`/`CANCEL` UI is **not built**. | Cannot edit/cancel sent SOS from UI yet. | R1 follow-up. |

---

## 2. Architectural & Platform Limitations (Inherent to Design)

- **Best-effort delivery:** ResQMesh **cannot** guarantee delivery. It depends on nearby users running the app and at least one phone eventually reaching internet. Always call **112** when possible.
- **Google Play Services lock-in:** Nearby Connections (`play-services-nearby`) requires GMS. De-Googled / GMS-less phones cannot join the mesh until an alternative `MeshTransport` (raw BLE / Wi-Fi Direct) is built.
- **Bluetooth concurrency & range:** `P2P_CLUSTER` practically handles ~3–4 concurrent BT links at low bandwidth. Range is typically tens of metres outdoors and less through concrete walls/heavy rain.
- **OEM background killing:** Xiaomi (MIUI/HyperOS), Realme (ColorOS), Oppo, Vivo, and Samsung aggressively kill background/foreground services regardless of Android APIs. Real-device matrix testing is mandatory before claiming reliability.
- **Android 15 `BOOT_COMPLETED` nuance:** `connectedDevice` is not blocked from `BOOT_COMPLETED`, but mixing `location` or `dataSync` would fail; OEM autostart restrictions or revoked permissions still require a tap-to-resume notification fallback.
- **No forward secrecy on static `crypto_box_seal`:** Because victims encrypt offline to a district's static X25519 key without an interactive handshake, a stolen district private key decrypts previously captured SOS packets ("harvest now, decrypt later"). Mitigated only by short-lived key rotation.
- **Passive metadata leakage:** Local observers can still see RF transmission timing, target district (`key_id`), approximate packet length (pre-padding), and `SERVICE_ID` presence. Rotating `relay_id` stops app-layer tracking, *not* Classic BT MAC tracking where the OS/chipset does not randomize MAC addresses.
- **Proof-of-Work limits:** ~14–16 bit BLAKE2b PoW raises casual mobile spam cost but **does not** stop a laptop/GPU attacker. Stronger PoW hurts low-end victim phones at low battery.
- **Local RF flooding & surge-safe FIFO eviction:** Because we **deliberately do not evict from the busiest time window** (protecting real disaster surges), oldest-first eviction lets a sustained SOS flood push out earlier real SOS messages from relay storage. An in-range flooder can also saturate the global ingress budget.
- **Unverified clock metadata:** Phones with dead/reset RTCs produce inaccurate timestamps. Relays retain SOS using `local_received_at` rather than dropping, so displayed sender time must be treated as untrusted until compared with gateway `received_at`.
- **Root key compromise:** Because the root public key is pinned inside the APK, compromising the offline root private key requires an app update.
- **Legal review pending:** DPDP Act 2023 / Rules 2025 analysis in `docs/PRIVACY_AND_DPDP.md` is engineering guidance, not legal advice.

---

## 3. Verification Status & Source Caveats

- **Phase 2 field verification incomplete:** Two-phone Phase 2 tests looked OK on real phones (**user-observed, not measured**). **NOT done:** the 3-hop relay test on 4 phones (**T2**) and delivery-rate / delay / battery-use measurements (**T6**). Do not claim 3-hop reliability or battery/delay figures until T2 and T6 are executed and exported.
- **Phase 3 two-phone verification incomplete:**
  - **Passed (user-reported on 2 real phones):** Encrypted SOS relay A → B (`PoW 74–87 ms`, `HW Keystore: true`).
  - **NOT yet confirmed / not tested:** Valid Alert / Valid ACK; Forged Alert, Practice→Live, and Bad PoW rejections; Practice Mode isolation; Cancel during countdown. Do not claim these are verified on real phones until confirmed.
- **Phase 4 backend & gateway verification limits:**
  - **Docker and PostgreSQL are NOT installed on this dev machine.** `infra/docker-compose.yml`, `backend/Dockerfile`, and PostgreSQL 16 runtime behaviour were **not executed here**. Automated `pytest` integration/authz tests and `alembic upgrade head` / `downgrade base` ran against SQLite only.
  - **Concurrent `server_seq` assignment:** `_next_seq()` currently uses `MAX(server_seq) + 1`, which is safe for single-writer SQLite/demo use. Before concurrent multi-worker PostgreSQL production deployment, switch `server_seq` to a PostgreSQL `SEQUENCE` / `IDENTITY` column and add a `UNIQUE` constraint.
  - **Real-phone gateway sync NOT yet tested:** The Android `WorkManager` gateway upload & downlink client (`GatewaySyncWorker`) has unit tests for URL policy and `LIVE`-only filtering, but has not yet been tested end-to-end on physical Android phones against a running backend.
  - **Synthetic keys only:** `backend/scripts/seed_synthetic.py` and `infra/docker-compose.yml` default to the **public** synthetic test vector keys from `protocol/vectors/phase3_vectors.json`. Real deployments must replace them and configure TLS.
  - **Unauthenticated gateway upload has no Redis rate limit yet:** In Phase 4 MVP, `POST /api/v1/gateway/upload` enforces payload size (`MAX_FRAME_BYTES`), PoW, and batch cap (50), without distributed IP/endpoint rate limiting (deferred to Roadmap R1).
- **Phase 5 dashboard verification limits:**
  - **Manual browser UI click-through NOT yet run:** Automated checks verified `tsc --noEmit`, `vitest run` (10/10), `vite build`, `dist/` private-key scan, and Node↔FastAPI crypto interoperability, but live browser interaction (Vite dev proxy + cookies, Web Worker WASM loading, Leaflet tiles, live SSE) has not yet been manually clicked through.
  - **Session-only overrides & `alert_seq`:** Local priority overrides and the `AlertComposer` sequence counter live in React state only (not persisted).
  - **Browser-side key custody (MVP only):** Remember §1 — district private keys live in Web Worker RAM for **synthetic test data only**. Never use real victim data or production keys until Roadmap R1 moves custody to the local Control-Room Python Daemon / HSM.
- **Reference slides not attached:** The developer referenced "the attached slides" (slides 10–11) for the 24-hour MVP scope, but no slide files were present in `c:\PROJECTS\ResQmesh` or attached in chat. Phase 0 aligns the 24-hour MVP to the exact criteria stated in the user's message (phone-to-phone link first, 3 hops on 4 phones, measure delivery rate/delay/battery use, browser decryption with test data only, daemon/MFA/audit chain/team assignment moved to roadmap). Update `docs/MVP_AND_ROADMAP.md` if slides contain additional requirements.
