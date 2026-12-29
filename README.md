# ResQMesh

Offline-tolerant emergency SOS and verified disaster-alert mesh for Android, paired with a FastAPI relay backend and React control-room dashboard.

> **Status: Phases 0–6 core built (synthetic data only; Phases 7–10 not started).** See [`docs/GATE_STATUS.md`](docs/GATE_STATUS.md) and [`UNDONE.md`](UNDONE.md) for the exact item-by-item breakdown of what passed on real phones, passed in automated tests, is built but not connected, or is **not built** (e.g., SQLCipher, WAF/CDN, WebAuthn, Play Integrity, live Redis, Postgres/Docker runtime).
>
> **Safety notice:** ResQMesh is a best-effort research/portfolio project using **synthetic data only**. It is **not** a replacement for official emergency services — in India, always call **112** when reachable. Never imply help is dispatched until a verified signed `ACK` arrives.

---

## Architecture (24-Hour MVP vs Roadmap)

```mermaid
flowchart LR
  subgraph Mesh["Offline Android Mesh (Nearby P2P_CLUSTER)"]
    A["Phone A\n(Victim SOS)"] -->|"SOSFrame\n(sealed + PoW, no sender ID)"| B["Phone B\n(Relay)"]
    B -->|"hop_limit - 1"| C["Phone C\n(Relay)"]
    C -->|"hop_limit - 1"| D["Phone D\n(Gateway when online)"]
  end

  D -->|"HTTPS batch upload\n(dedup_hash)"| API["Backend API\nFastAPI + PostgreSQL\n(ciphertext only)"]
  API -->|"Signed ControlFrames\n(KEYSET / ALERT / ACK)"| D

  subgraph CR["Control Room"]
    UI["Dashboard (React + Leaflet)\nMVP: browser Web Worker decrypt\n(SYNTHETIC TEST DATA ONLY)"]
    DM["Roadmap: Local Python Daemon\n(Key custody + AI triage + Signing)"]
  end

  API <-->|"REST + SSE\n(Auth + RBAC)"| UI
  API -.->|"Roadmap"| DM
  DM -.->|"Roadmap"| UI
```

## Key Design Decisions

- **Two distinct outer frames:** anonymous `SOSFrame` (no sender signature, no stable ID) and signed `ControlFrame` (`key_id` in fixed header, no PoW) — zero CBOR parsing on relays for untrusted packets.
- **Dedup & PoW:** `sos_dedup_hash` hashes unchanging fields (excludes `hop_limit` and `pow_nonce`) on **both relays and backend**; BLAKE2b PoW runs over the complete sealed packet.
- **Rounded timestamps:** `created_at` rounded to 300 s buckets; `expires_at` derived from the rounded `created_at`.
- **Disaster-safe relay rules:** never drop an SOS solely for a wrong sender clock (use `local_received_at` + `clock_suspect`); never evict from the busiest time window first (FIFO oldest-first + reserved control lane + pinned own SOS).
- **Rotating `relay_id` + 4-layer rate limiting:** random Nearby `endpointName` rotated every 15 min ± 3 min, paired with global ingress caps so rotating IDs cannot bypass protection.
- **Hard Practice Mode isolation:** separate `domain_tag`, Nearby `SERVICE_ID`, keypairs, and queues.

## Repository Layout

| Path | Purpose |
|---|---|
| `android/` | Android app (Kotlin, Compose, Nearby Connections, Room, Lazysodium, WorkManager) — Phases 1–4, partial Phase 6 (`I am safe`, padding; **no SQLCipher**) |
| `backend/` | FastAPI + SQLAlchemy/Alembic API (ciphertext-only, TOTP MFA, audit chain, teams, in-memory rate limits + Redis adapter) — Phases 4 & 6 |
| `dashboard/` | React + TypeScript + Vite + Leaflet dashboard (Web Worker or optional Local Daemon mode) — Phases 5 & 6 |
| `triage/` | Local Control-Room Python Daemon (`daemon.py` key custody/decrypt/sign; **AI triage not started**) — Phase 6 |
| `protocol/` | [`schema.cddl`](protocol/schema.cddl) and cross-language [`vectors/`](protocol/vectors/README.md) |
| `infra/` | Docker Compose & Dockerfile (**not executed locally; Docker/Postgres not installed**) |
| `docs/` | Specs, ADRs, threat model, wireframes, roadmap, [`GATE_STATUS.md`](docs/GATE_STATUS.md) |

## Documentation

- [`docs/GATE_STATUS.md`](docs/GATE_STATUS.md) — Current honest status across Phases 2–6
- [`UNDONE.md`](UNDONE.md) — Short list of remaining unverified and unbuilt items

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — Wire format, crypto, dedup, PoW, clocks, eviction, key lifecycle
- [`protocol/schema.cddl`](protocol/schema.cddl) — Formal Canonical CBOR payload schemas
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — STRIDE threats + OWASP ASVS 5.0 L2 & MASVS v2.1.0 checklists
- [`docs/MVP_AND_ROADMAP.md`](docs/MVP_AND_ROADMAP.md) — 24-hour MVP (2-phone link → 4-phone 3-hop + metrics → browser test-data demo) & Post-24h Roadmap
- [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) — Intentional MVP gaps & architectural limits
- [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md) — Verified pinned versions, deprecations, Android permissions & 16KB check plan
- [`docs/PRIVACY_AND_DPDP.md`](docs/PRIVACY_AND_DPDP.md) — Data minimization, consent draft & DPDP Act/Rules 2025 checklist
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (`0001`–`0007`)
- [`docs/wireframes/`](docs/wireframes/) — [Android](docs/wireframes/android.md) and [Dashboard](docs/wireframes/dashboard.md) wireframes
- [`SECURITY.md`](SECURITY.md) & [`CONTRIBUTING.md`](CONTRIBUTING.md)

## License

[MIT](LICENSE)
