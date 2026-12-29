# ADR-0004: Android Key Wrapping & Local Storage (Replacing Deprecated `security-crypto`)

- **Status:** Accepted (Phase 0 Draft)
- **Date:** 2026-12-29

## Context

Many older Android tutorials recommend `androidx.security:security-crypto` (`EncryptedSharedPreferences` / `EncryptedFile`). Google has officially **deprecated** `security-crypto` due to unrecoverable keyset corruption on some OEM devices, synchronous main-thread I/O, and the broader shift to Jetpack DataStore.

## Decision

- **Do not use `androidx.security:security-crypto`.**
- Wrap the device's libsodium Ed25519 signing private key using a **direct Android Keystore AES-256-GCM key** (falling back to software-backed Keystore if StrongBox/TEE is unavailable on older hardware, flagged in telemetry/diagnostics). Store the wrapped ciphertext + IV in Jetpack DataStore (async off main thread).
- Store queued mesh envelopes in **Room** (relayed `SOSFrame`s are already ciphertext blobs).
- **Roadmap:** Encrypt the local Room DB using **SQLCipher** (passphrase wrapped by the Keystore key) to protect user-owned drafts, `ack_token`s, and verified alert inbox at rest on stolen phones.

## Trade-offs

- Slightly more setup code (~60 lines) than `EncryptedSharedPreferences`, but avoids a deprecated dependency and gives explicit control over corruption handling and hardware-backing checks.
