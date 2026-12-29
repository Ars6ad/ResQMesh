# 24-Hour MVP & Post-24h Roadmap

> **Note:** Slide files (slides 10–11) were not attached to the workspace/chat, so the 24-hour MVP below reflects the exact requirements specified in chat.

---

## 1. 24-Hour MVP Scope (Demoable Vertical Slice)

**Core goals:**
1. **Phone-to-phone link first** (2 physical Android phones, zero internet, Nearby `P2P_CLUSTER`).
2. **3 hops on four phones** (`A → B → C → D`, using a debug-only peer blocklist excluded from release builds to force 3 hops in one room).
3. **Real measurements logged:** delivery rate (%), hop & end-to-end delay (s), and battery use (%/hour) — measured on actual hardware, never estimated or faked.
4. **End-to-end crypto & browser test-data decryption:** React dashboard decrypts **synthetic test SOS payloads only** via `libsodium-wrappers` Web Worker (clearly labelled!).

| Window | Work | Exit Check |
|---|---|---|
| **H0–2** | Phase 0 docs lock (this phase): repo skeleton, `PROTOCOL.md`, `schema.cddl`, `THREAT_MODEL.md`, ADRs, `KNOWN_LIMITATIONS.md`, wireframes, CI secret-scan skeleton. | Developer approves Phase 0 gate. |
| **H2–6** | **Phone-to-phone link first:** minimal Android Compose app + `MeshTransport` interface + Nearby Connections `P2P_CLUSTER` + rotating `relay_id` + `connectedDevice` FGS (defensive `BOOT_COMPLETED`). | 2 phones exchange a message with airplane mode + BT/Wi-Fi on (confirmed by developer). |
| **H6–11** | **3-hop relay on 4 phones + measurements:** Room queue, `sos_dedup_hash` dedup (excl. `hop_limit`/`pow_nonce`), wrong-clock tolerance, non-busiest-window FIFO eviction, 4-layer rate limiting (control partition reserved), ID-summary sync, debug-only peer blocklist, CSV/JSON metrics export for delivery rate, delay, and battery use. | `A → B → C → D` (3 hops) with screen off; real delivery rate, delay, and battery measurements recorded. |
| **H11–16** | **Protocol crypto + core SOS UI:** `lazysodium-android:5.2.0` + `jna:5.17.0` (`SOSFrame` sealed box + inner Ed25519 + PoW over sealed packet, `ControlFrame` with header `key_id`), rounded `created_at` → derived `expires_at`, `ack_token`, Practice Mode `domain_tag` separation; hold-to-send SOS UI, `112`, best-effort notice, status ladder, verified Alert inbox; cross-language test vectors (Python + Kotlin + TS). | Vectors pass across Python/Kotlin/TS; forgeries & `PRACTICE` packets rejected on `LIVE`. |
| **H16–20** | **Backend & gateway sync:** FastAPI + PostgreSQL (Docker Compose), idempotent batch upload on `(domain_tag, sos_dedup_hash)`, cursor downlink, SSE, basic staff auth (Argon2id + short `Secure`/`HttpOnly`/`SameSite=Strict` cookies + CSRF + RBAC), `WorkManager` gateway upload & downlink poll. | Full phone → gateway → backend round trip, zero duplicates, authz tests pass. |
| **H20–24** | **Browser decryption dashboard (test data only) + demo:** React/TS/Vite/Leaflet (configurable tile URL), `libsodium-wrappers` Web Worker decrypting **synthetic test data only**, ranked queue (simple rule reasons), incident detail, alert compose/sign, core attack tests (forgery, replay, bad PoW, wrong-clock SOS accepted, unauth/cross-district API), README demo script. | Clean local run + recorded 4-phone 3-hop & round-trip demo + honest test report. |

### Explicitly Deferred Out of 24-Hour MVP
- Separate **local Control-Room Python Daemon** (keys off browser).
- Mandatory **staff MFA** (WebAuthn / TOTP) & re-auth before signing.
- **Append-only tamper-evident hash-chained audit log** (+ off-host root checkpoint).
- **Team assignment** workflow (+ `TEAM_ASSIGNED` / `RESOLVED` signed ACKs).

---

## 2. Post-24h Roadmap (Full Master Build Spec)

| Stage | Scope | Gate |
|---|---|---|
| **R1 — Key Custody & Security Hardening** | Local Control-Room Python Daemon (removes private keys from browser; optional HSM/YubiKey signing), mandatory WebAuthn/TOTP MFA + re-auth before signing, hash-chained tamper-evident audit log + off-host checkpoint, team assignment workflow, SQLCipher Room DB + Keystore wrapping audit, inner payload padding buckets, full signed edit/cancel/"I am safe", Redis distributed rate limits, progressive login delay + pluggable CAPTCHA, CDN/WAF/origin lockdown, online device enrolment cert + Play Integrity risk signal, full OWASP ASVS 5.0 L2 / MASVS v2.1.0 audit, Semgrep + Trivy + CycloneDX SBOM + non-root containers. | All attack tests pass; browser holds zero private keys. |
| **R2 — AI Triage** | Licensed public crisis datasets + labelled synthetic corpus (English, Hindi, Telugu, Tamil, Odia + romanised/code-mixed), near-duplicate-free split, hand-written holdout set, quantized local multilingual model running inside local daemon (async; never lowers rule score), per-language precision/recall & critical recall report, model card & failure cases. | Beats rule baseline on critical recall; fallback tested. |
| **R3 — Scale, Simulator & Observability** | Standalone mesh simulator (hundreds of nodes, movement, loss, rotating-ID flooders) sharing test vectors; k6 load tests (target: 500 req/s, p95 < 500 ms, API kill durability); 100k queued SOS dashboard stress test (Canvas/Supercluster + virtualized list); Prometheus/OTel metrics/traces/alerts; backup + tested restore drill; self-hosted **Protomaps `.pmtiles`** offline map bundle; Postgres partitioning only if measured. | Real benchmark & breaking-point numbers published. |
| **R4 — Field Matrix, Localization & Release** | Multi-OEM Android matrix (Xiaomi/Realme/Oppo/Vivo/Samsung, screen off, battery saver, reboot + `FGS_BOOT_COMPLETED_RESTRICTIONS` check, airplane mode + BT/Wi-Fi, low-end phone PoW benchmark, battery/hour & range logs), human-reviewed Hindi/Telugu/Tamil/Odia translations + TalkBack/accessibility audit, DPDP Act/Rules 2025 legal counsel review, signed release APK, staging deployment with stated costs, clean-README dry run. | Findings fixed or logged in `KNOWN_LIMITATIONS.md`. |

---

## 3. Master Spec Phase Mapping (Gates)

Every gate requires: passing tests, updated docs, manual test steps, explicit unverified items, and developer approval.

| Phase | Work | Gate |
|---|---|---|
| **0 (Current)** | Repo, CI skeleton, protocol, threat model, ADRs, wireframes, roadmap | Design approved |
| 1 | Two phones exchange a message (no internet) | Works with no internet |
| 2 | 3-hop store-and-forward on 4 phones, background service, metrics | A → B → C → D, screen off + measurements |
| 3 | Encryption, signatures, PoW over sealed packet, keys, vectors | Vectors pass; forgeries rejected |
| 4 | Backend, gateway, idempotent dedup, ACKs | Full round trip, no duplicates |
| 5 | Dashboard (browser test-data decrypt), basic staff auth, alerts | Authorisation tests pass |
| 6 | Hardening (daemon, MFA, audit chain, team assign, bots, WAF, SQLCipher) | Attack tests pass |
| 7 | AI triage (local daemon, 5 languages) | Beats baseline; report written |
| 8 | Simulator, k6 load tests, 100k dashboard, observability, PMTiles | Real numbers documented |
| 9 | Multi-OEM field test, accessibility, human-reviewed l10n | Findings fixed or listed |
| 10 | Release APK, staging & demo | Clean setup from README works |
