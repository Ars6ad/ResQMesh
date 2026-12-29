# Cross-Language Test Vectors

> **Phase 0 status:** Format defined; **no real vectors generated yet**. Vectors will be generated deterministically in Phase 3 using libsodium (PyNaCl) and verified identically by Kotlin (`lazysodium-android`), TypeScript (`libsodium-wrappers`), and Python (`PyNaCl`). Never commit hand-invented ciphertext or signatures.

## Planned Vector Files

1. `key_id.json` — `BLAKE2b-256("ResQMesh-KeyID-v1" || pubkey)[0..8]`
2. `sos_frame_valid.json` — Synthetic `SOSFrame` hex, deterministic ephemeral/test keys, `created_at` rounded to 300 s, `expires_at` derived from rounded `created_at`, `pow_nonce`, `sos_dedup_hash`, expected decoded `SOSInnerPayload`.
3. `sos_frame_mutations.json` — Same `SOSFrame` with changed `hop_limit` and swapped `pow_nonce` proving `sos_dedup_hash` stays **identical**; tampered `sealed_payload` / `msg_id` / `created_at` / `expires_at` / `key_id` proving PoW and inner Ed25519 signature **reject**.
4. `control_frames_valid.json` — `KEYSET`, `ALERT`, and `ACK` frames with `key_id` in header, `ctrl_dedup_hash`, verified Ed25519 signature.
5. `control_frames_invalid.json` — Wrong `domain_tag` (PRACTICE rejected by LIVE), bad sig, wrong `key_id`, revoked `key_id`, rolled-back `keyset_seq`, non-canonical CBOR, oversized > 4,096 B, unknown version.
6. `wrong_clock_cases.json` — `created_at` in 1970 and 2099 confirming relays do **not** drop solely for clock skew and flag `clock_suspect = true`.
