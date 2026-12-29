# ADR-0002: Control-Room Key Custody (MVP Browser vs Roadmap Daemon)

- **Status:** Accepted (Phase 0 base; `triage/daemon.py` core added in Phase 6 — see `docs/GATE_STATUS.md`)
- **Date:** 2026-12-29

## Context

The backend must store SOS ciphertext only and never hold district decryption/signing private keys. There are three ways to handle control-room cryptography:
1. **Browser decryption (`libsodium-wrappers` in Web Worker):** Fastest to demo with zero extra local process, *but* every dispatcher tab holds the passphrase-unlocked district private key. JS cannot reliably zero memory; any XSS, extension, or compromised server JS steals the key and breaks all past SOS confidentiality.
2. **Local Control-Room Python Daemon:** Holds decrypted keys off the browser on a locked-down workstation (serving decrypted summaries and performing triage + signing over local IPC / LAN mTLS). Much smaller blast radius and natural host for local AI triage and caching.
3. **Hardware key / HSM / YubiKey:** Strongest signing-key protection (non-exportable keys), higher cost and setup complexity; does not eliminate bulk X25519 decryption latency on its own unless paired with a local daemon.

## Decision

- **24-hour MVP (synthetic test data only):** Use **Option 1** (browser Web Worker via `libsodium-wrappers`) to keep the 24-hour demo simple and focused on the phone mesh + end-to-end round trip. Document prominently in UI banner and `docs/KNOWN_LIMITATIONS.md` that it is **strictly for synthetic test data**.
- **Post-24h Roadmap:** Move decryption, caching (SQLite/SQLCipher), signing, and AI triage into **Option 2** (local Control-Room Python Daemon), with optional **Option 3** (hardware token/HSM) for district signing keys in real deployments.

## Trade-offs & Interview Talking Point

- We deliberately accepted a documented MVP trade-off (clearly scoped to synthetic data) to hit the 24-hour demo goal, while keeping the backend ciphertext-only from day one so upgrading to the local daemon requires no wire-protocol change.
