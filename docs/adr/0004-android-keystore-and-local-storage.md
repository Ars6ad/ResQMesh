# ADR-0004: Android Key Wrapping & Local Storage (Replacing Deprecated `security-crypto`)

- **Status:** Accepted (Updated post-Phase 6 to match actual code — see `docs/GATE_STATUS.md`)
- **Date:** 2026-12-29

## Context

Many older Android tutorials recommend `androidx.security:security-crypto` (`EncryptedSharedPreferences` / `EncryptedFile`). Google has officially **deprecated** `security-crypto` due to unrecoverable keyset corruption on some OEM devices, synchronous main-thread I/O, and the broader shift to Jetpack DataStore.

## Decision

- **Do not use `androidx.security:security-crypto`.**
- Wrap the device's libsodium Ed25519 signing private key using a **direct Android Keystore AES-256-GCM key** (falling back to software-backed Keystore if StrongBox/TEE is unavailable on older hardware, flagged in telemetry/diagnostics). The current implementation (`AndroidKeystoreKeyVault.kt`) stores the wrapped ciphertext + IV in **`SharedPreferences("resqmesh_wrapped_keys", MODE_PRIVATE)`** *(migrating to Jetpack DataStore is not built yet)*.
- Store queued mesh envelopes in **Room** (`resqmesh_phase2.db`, standard unencrypted app-private SQLite; relayed `SOSFrame`s are already ciphertext blobs).
- **Not built (Roadmap):** Encrypting the local Room DB using **SQLCipher** (passphrase wrapped by the Keystore key) to protect user-owned drafts, `ack_token`s, and verified alert inbox at rest on stolen phones is **not built**.

## Trade-offs

- Slightly more setup code (~60 lines) than `EncryptedSharedPreferences`, but avoids a deprecated dependency and gives explicit control over corruption handling and hardware-backing checks.
