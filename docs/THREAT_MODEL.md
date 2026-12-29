# ResQMesh Threat Model (STRIDE)

> **Status:** Phase 0 Draft. **No system is unbreakable.** This document records concrete controls, verification tests, and residual risks — clearly distinguishing **24-hour MVP** controls from **Post-24h Roadmap** controls.
>
> Checklists align with **OWASP ASVS 5.0 (Level 2)** and **OWASP MASVS v2.1.0** (including `MASVS-PRIVACY`).

---

## 1. System Assets & Trust Boundaries

| Asset | Sensitivity | Where It Lives (24h MVP) | Where It Lives (Roadmap) |
|---|---|---|---|
| Victim SOS plaintext (location, injury, text, `device_pubkey`) | **Critical** | Sender phone + Browser memory (**test data only in MVP**) | Sender phone + Control-room Daemon local encrypted cache |
| District X25519 decryption private key | **Critical** | Encrypted with passphrase, unlocked in Browser (**test data only in MVP**) | Local Control-Room Python Daemon (never in browser/backend) |
| District Ed25519 signing private key | **Critical** | Same as above (**test data only in MVP**) | Local Daemon or HSM / hardware token |
| Offline Root Ed25519 signing private key | **Critical** | Offline machine only (never on server/browser) | Offline air-gapped machine / threshold backup |
| Ciphertext SOS frames | High (metadata sensitive) | Relay Room DBs, Backend Postgres | Same (+ backups encrypted at rest) |
| Operational workflow metadata (status, counts, districts) | Medium | Backend Postgres | Same (+ team assignments) |
| Staff credentials & sessions | High | Backend Postgres (Argon2id + cookie sessions) | + Mandatory MFA (WebAuthn/TOTP) |

Trust boundaries:
1. **Air / RF boundary** (untrusted nearby phones, passive eavesdroppers, active attackers).
2. **Gateway → Backend HTTPS boundary** (untrusted internet clients, bots, replayed packets).
3. **Backend ↔ Dashboard boundary** (staff auth, RBAC, XSS/CSRF, **MVP browser key boundary**).
4. **Control-room local boundary** (triage engine & signing key custody — *Roadmap*).
5. **Supply chain / CI boundary** (dependencies, build artifacts, release signing keys).

---

## 2. STRIDE Threat Matrix

| # | Threat | STRIDE | Scope | Control | Verification / Attack Test | Residual Risk |
|---|---|---|---|---|---|---|
| T1 | **Malicious relay drops, alters, or re-wraps SOS** | T, R, D | MVP | `crypto_box_seal` confidentiality; inner Ed25519 sig binds outer `version`, `domain_tag`, `frame_type`, `key_id`, `msg_id`, rounded `created_at`, `expires_at`; `sos_dedup_hash` excludes only `hop_limit`/`pow_nonce` so modified `msg_id`/ciphertext cannot poison dedup; honest UI wording ("Handed to a nearby phone"). | Tamper test: alter each header byte or payload byte → PoW/sig reject; mutating `hop_limit` or `pow_nonce` keeps identical `sos_dedup_hash`. | A relay can silently drop packets (mitigated only by multi-path redundancy; best-effort delivery). |
| T2 | **Flooding / Sybil rotating-`relay_id` DoS** | D | MVP (core) / Roadmap (sim) | BLAKE2b PoW over sealed packet (zero CBOR parse before PoW); 4-layer rate limiting (per-`relay_id` encounter budget, **global node ingress cap**, reserved `ControlFrame` partition, **FIFO oldest-first eviction — never busiest-window first**); own SOS pinned. | Send 100 invalid-PoW & rotating-`relay_id` packets → rejected/capped without evicting control frames or crashing relay; burst test verifies busiest window not penalized. | Sustained RF flooder in range saturates global ingress budget; sustained multi-hour flood can eventually evict oldest un-uploaded SOS. PoW stops casual spam, not GPUs. |
| T3 | **Fake / spam SOS submissions** | S, D | MVP (label) / Roadmap (cert) | Never block/CAPTCHA SOS sending. PoW raises casual cost; backend idempotency on `sos_dedup_hash`; post-decrypt rule checks + staff review flags. *Roadmap:* online device enrolment cert + Play Integrity risk signal. | Submit un-enrolled / low-confidence / duplicate SOS → accepted, stored, visibly flagged, never silently dropped. | Determined attacker with budget/GPU can inject plausible fake SOS that consumes dispatcher triage time. |
| T4 | **Forged, replayed, or rolled-back `ALERT` / `ACK` / `KEYSET`** | S, T, R | MVP | `key_id` in `ControlFrame` header; Ed25519 verified over verbatim `signed_body` before CBOR parse; monotonic `keyset_seq` / `alert_seq` / `ack_seq` anti-rollback; `domain_tag` rejects `PRACTICE` on `LIVE`. | Forge 1-bit altered alert, replay older `keyset_seq`, send `PRACTICE`-signed frame to `LIVE` node → all rejected. | Compromised active district key can forge valid alerts until a root-signed revocation `KEYSET` reaches offline phones. |
| T5 | **Wrong sender clock causes silent SOS drop** | D | MVP | Relays never drop `SOSFrame` for wrong `created_at`/`expires_at`; expire only by `local_received_at + MAX_LOCAL_RETENTION_SEC`; flag `clock_suspect`. | Inject synthetic SOS dated 1970 and 2099 → accepted, relayed, flagged `clock_suspect`. | Sender timing metadata may look misleading until normalized to gateway `received_at`. |
| T6 | **Stolen citizen phone** | I, S | MVP (partial) / Roadmap (full) | Relayed packets are ciphertext only. *Roadmap:* SQLCipher encrypted Room DB + Android Keystore AES-256-GCM wrapping for device signing key and own SOS/alert history. | Inspect Room DB on debug test device (verify no plaintext relayed SOS; roadmap verifies SQLCipher). | Unlocked stolen phone can view user's own SOS drafts, alert inbox, and send spoofed SOS using that device key until user reports. |
| T7 | **Stolen staff account** | S, E, I | MVP (partial) / Roadmap (MFA) | **MVP:** Argon2id password hashes, no public sign-up, short `Secure`/`HttpOnly`/`SameSite=Strict` cookie sessions, CSRF tokens, server-side role + district checks on every object. *Roadmap:* mandatory WebAuthn/TOTP MFA, re-auth before signing, progressive delay + CAPTCHA, tamper-evident hash-chained audit log. | Authz tests on every API endpoint (unauth, wrong role, cross-district object ID); CSRF check. | **MVP GAP:** Without MFA and hash-chained audit log, a phished staff password grants full access within that district until revoked. |
| T8 | **Browser holds district private key (24h MVP)** | I, T, E | **MVP GAP** → Roadmap | **MVP:** Explicitly restricted to **synthetic test data only**; strict CSP, output encoding, Web Worker isolation. *Roadmap:* move key custody & signing to local Control-Room Python Daemon (or HSM/hardware key) so browsers never touch private keys. | XSS test with hostile SOS text (`<script>`, HTML, markdown links) verifies escaped rendering; test CSP headers. | **MVP GAP:** Any XSS, malicious browser extension, or compromised operator browser exposes the district private key and enables alert forgery. Never use real data in MVP. |
| T9 | **Stolen district or root keys** | I, S | MVP (design) / Roadmap (ops) | Short-lived rotating district keys limit exposure window; offline root key signs `KEYSET` revocations prioritizing mesh propagation. | Revocation vector test: publish `keyset_seq+1` revoking `key_id` → subsequent alerts from revoked key rejected. | **No forward secrecy** on static `crypto_box_seal`: stolen district X25519 key decrypts past captured SOS ("harvest now, decrypt later"). Root key compromise requires app update. |
| T10 | **Compromised backend server / DB** | I, T, D | MVP | Backend stores **ciphertext only** for SOS payloads (never receives district private keys). Parameterised SQLAlchemy queries, no internal errors leaked, strict input validation. | Confirm backend env/DB/logs contain no private keys, no SOS plaintext, no raw secrets; SQLi test payloads rejected. | Compromised backend learns metadata (intake timing, counts, district `key_id`, workflow statuses), can drop/delay uploads, and in MVP can serve malicious JS to browsers (stealing browser-held test key!). |
| T11 | **Scraping bots & API abuse** | D, I | MVP (basic) / Roadmap (full) | No public SOS endpoints; pagination caps; unguessable IDs; strict validation; `MAX_FRAME_BYTES=4096`. *Roadmap:* Redis distributed rate limits (IP/account/device/endpoint), progressive delay + pluggable CAPTCHA, CDN/WAF/DDoS protection, origin not publicly reachable, bulk export role+audit gate. | Unauthenticated scraping & oversized payload tests → 401/413/422; *Roadmap:* rate-limit burst tests. | Public gateway upload endpoint remains unauthenticated by design (never block SOS); relies on PoW + rate limits + WAF in deployment. |
| T12 | **XSS / Injection via hostile SOS text** | T, E | MVP | Treat SOS `text` (and alert fields) as hostile data; React safe text escaping (no `dangerouslySetInnerHTML`), strict CSP, parameterised SQL; AI triage outputs schema-bounded and never passed to shells/SQL/LLM prompts. | Inject HTML/JS/SQL/control chars/bidirectional Unicode overrides in synthetic SOS text → safely rendered & stored verbatim. | UI confusion attacks using misleading text or Unicode bidi (mitigated by bidi stripping/isolation checks in Roadmap). |
| T13 | **Traffic / presence / MAC tracking** | I | MVP (partial) | Outer `SOSFrame` has no sender/device/incident ID; `created_at` rounded to 300 s and `expires_at` derived from rounded `created_at`; random `ack_token` inside sealed box; rotating `relay_id` (15 min ± 3 min jitter). | Packet inspection verifies zero PII in outer frame and `expires_at - created_at` is a multiple of 300 s; log verifies `relay_id` rotates. | Passive observer sees local RF timing, district `key_id`, approximate ciphertext length (no padding buckets in MVP), and Classic BT MAC where OS does not randomize. |
| T14 | **Supply chain & build compromise** | T, E | MVP (basic) / Roadmap (full) | Pinned versions (`docs/DEPENDENCIES.md`), lockfiles, `gitleaks` secret scanning in CI, release keystores excluded from repo. *Roadmap:* Dependabot, Semgrep, Trivy container scan, CycloneDX SBOM, non-root Docker images. | CI secret scan + clean build check; verify debug-only peer blocklist excluded from release variant. | Malicious upstream transitive dependency or compromised maintainer account (e.g., small wrappers like `lazysodium-android`). |

---

## 3. OWASP Checklists (Summary Tracking)

### 3.1 OWASP ASVS 5.0 (Level 2) — Key Chapters
*(Chapter IDs reference ASVS 5.0 structure released May 2025; exact clause-by-clause audit completed in Roadmap Hardening phase.)*

- **Validation & Sanitization / Encoding:** Strict Pydantic + CDDL validation; parameterised SQLAlchemy; React escaping; strict CSP (`default-src 'self'`, configurable tile origin only). *(MVP + Roadmap)*
- **Authentication & Session Management:** Argon2id; no public staff signup; short `Secure`/`HttpOnly`/`SameSite=Strict` cookies; CSRF token; *MFA & progressive delay moved to Roadmap*.
- **Authorization:** Server-side role + district check on every endpoint; automated cross-district/role tests. *(MVP)*
- **Cryptography:** libsodium only; pinned versions; key separation (`LIVE` vs `PRACTICE`); *daemon key custody moved to Roadmap*.
- **Data Protection & Privacy:** Ciphertext-only backend storage; no PII/secrets in logs; retention schedule. *(MVP + Roadmap)*
- **API & Web Service:** Versioned REST (`/api/v1`), OpenAPI, strict size limits (`4096 B` frames), pagination caps, idempotent uploads. *(MVP)*
- **Logging & Error Handling:** Generic client errors; structured server logs without payloads/secrets; *hash-chained tamper-evident audit log moved to Roadmap*.
- **Configuration & Supply Chain:** HSTS/CORS locked down in deployment; non-root containers, SBOM, SAST/SCA *(Roadmap)*.

### 3.2 OWASP MASVS v2.1.0 — Control Groups
- **`MASVS-STORAGE`:** Relayed frames are ciphertext only; no plaintext SOS written to logs/external storage. *SQLCipher encryption for own data moved to Roadmap.*
- **`MASVS-CRYPTO`:** libsodium `1.0.20` (`lazysodium-android:5.2.0` + `jna:5.17.0`); no custom crypto; direct Android Keystore AES-256-GCM wrapping (no deprecated `security-crypto`).
- **`MASVS-AUTH`:** No user login required to send SOS (safety requirement). Staff auth is web-only.
- **`MASVS-NETWORK`:** HTTPS/TLS for gateway upload (no cleartext traffic in release manifest); Nearby Connections payloads are application-layer E2E sealed/signed regardless of link security.
- **`MASVS-PLATFORM`:** Explicit `connectedDevice` FGS; `exported="false"` components; runtime permission rationale + denied flows; debug peer blocklist excluded from release builds.
- **`MASVS-CODE`:** Fixed-offset binary parsing before CBOR; fuzz tests; pinned deps; 16KB page-size check.
- **`MASVS-RESILIENCE`:** Play Integrity is strictly a *non-blocking risk signal* (Roadmap), never a gate on SOS.
- **`MASVS-PRIVACY`:** Minimal fields, no tracking IDs, rotating `relay_id`, rounded `created_at`/`expires_at`, clear multilingual consent notice (`docs/PRIVACY_AND_DPDP.md`), practice mode isolated.
