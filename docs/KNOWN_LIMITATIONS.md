# Known Limitations & 24-Hour MVP Gaps

> ResQMesh is honest about what it does **not** do and what is deferred. Never present an unverified or deferred control as complete.

---

## 1. Intentional Gaps in the 24-Hour MVP (Moved to Roadmap)

These items are **explicitly out of the 24-hour MVP** and listed here so nobody mistakes the MVP for production-ready software:

| Gap | 24-Hour MVP State | Risk / Impact | Roadmap Target |
|---|---|---|---|
| **Browser-side decryption** | District private key is unlocked in the browser (`libsodium-wrappers` Web Worker) using **synthetic test data only**. | XSS, malicious extensions, or compromised server JS exposes the district private key and enables alert forgery. **Do NOT use real victim data.** | Move decryption, caching, triage, and signing to a separate **local Control-Room Python Daemon** (+ optional hardware key/HSM). |
| **No separate control-room daemon** | Triage runs as simple client-side rules in browser or basic backend test fixture only. | No isolated signing process or local encrypted SQLite/SQLCipher cache; larger blast radius. | Stage R1 / R2: dedicated local Python daemon (`triage/`). |
| **No staff MFA** | Password-only login (Argon2id + `Secure`/`HttpOnly`/`SameSite=Strict` cookie + CSRF + RBAC). | A phished or leaked staff password grants full district access until revoked. | Stage R1: mandatory WebAuthn / TOTP MFA + re-auth before signing alerts + progressive delay / CAPTCHA. |
| **No tamper-evident audit chain** | Basic mutable request/action logs (or omitted in MVP core). | A DB admin or attacker with DB write access could modify/delete history undetected. | Stage R1: append-only hash-chained audit log + off-host signed root checkpoint. |
| **No team assignment workflow** | Status updates limited to basic intake/acknowledged view (no responder team roster or dispatch assignment). | Cannot track rescue teams or emit signed `TEAM_ASSIGNED` ACKs. | Stage R1: team assignment CRUD + signed `ACK` status 4/5. |
| **No SQLCipher on Android** | Room stores relayed ciphertext blobs; user's own SOS drafts/alerts/tokens are in standard app-private Room storage. | Physical access to an unlocked/rooted stolen phone exposes the user's own SOS drafts and alert inbox. | Stage R1: SQLCipher encrypted DB with Android Keystore-wrapped passphrase. |
| **No fixed-size SOS padding buckets** | `sealed_payload` length reflects approximate inner message size. | Passive observers can estimate message length or presence of optional fields. | Stage R1: pad inner CBOR to 512 / 1024 / 2048 B buckets before sealing. |
| **No Redis rate limits / WAF / Play Integrity** | Basic in-process/FastAPI limits only; no online device enrolment cert. | Vulnerable to distributed API abuse and un-enrolled fake SOS spam in public deployment. | Stage R1: Redis distributed rate limits, CDN/WAF, origin lockdown, enrolment cert + Play Integrity risk signal. |
| **No AI triage model** | Deterministic rule-based scoring only (or manual review in MVP). | Misses nuanced phrasing, code-mixed/romanised Indic text. | Stage R2: local quantized multilingual model (async; never lowers rule score). |
| **English-only UI in MVP** | String resources structured for i18n, English strings populated first. | Non-English speakers cannot use MVP directly. | Stage R4: Hindi, Telugu, Tamil, Odia translations (human-reviewed). |
| **No edit/cancel / "I am safe" polish** | Core SOS send + alert inbox first; protocol supports actions 1–4. | Cannot edit/cancel live during 24h demo unless added later. | Stage R1: full signed `EDIT` / `CANCEL` / `SAFE` UX. |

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
