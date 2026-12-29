# ADR-0001: Separate Binary Outer Headers and Canonical CBOR

- **Status:** Accepted (Phase 0 Draft)
- **Date:** 2026-12-29

## Context

Messages traverse untrusted Android relays across Kotlin (`lazysodium-android`), Python (`PyNaCl`), and TypeScript (`libsodium-wrappers`), with a hard 4 KB limit. We need deterministic cross-language verification, minimal parser attack surface on untrusted relays, and no unnecessary sender identity or signature fields on anonymous SOS uplinks.

## Options Considered

1. **Protocol Buffers (single unified envelope):** Compact and widely supported, *but* Protobuf is explicitly **not canonical** (field order, defaults, unknown fields, and varints can differ across runtimes), risking signature verification breakage or malleability. Also forces optional signature fields on `SOS`.
2. **JSON:** Human-readable, *but* ~33% base64 bloat for binary crypto fields and ambiguous canonicalization (whitespace, key order, Unicode escaping).
3. **Separate fixed-offset binary headers (`SOSFrame`, `ControlFrame`) + RFC 8949 §4.2.1 Core Deterministic CBOR inner payloads:** Compact, canonical, deterministic, and zero CBOR parsing on relays for unauthenticated packets.

## Decision

Choose **Option 3**:
- `SOSFrame` (`0x01`): 54 B fixed header + nonce, **no sender signature, no stable sender/device/incident ID**.
- `ControlFrame` (`0x02`/`0x03`/`0x04`): 78 B fixed overhead with **`key_id` in the header**, no PoW, Ed25519 signature verified over exact transmitted `signed_body` bytes *before* CBOR parsing.
- Inner structured payloads use Core Deterministic CBOR (`protocol/schema.cddl`).

## Trade-offs & Interview Talking Point

- Fixed headers slightly increase boilerplate when adding outer fields (mitigated by `version` byte), but eliminate entire classes of unauthenticated parser bugs and guarantee byte-exact signature verification across three languages.
