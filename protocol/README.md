# ResQMesh Protocol Artifacts

- [`schema.cddl`](schema.cddl) — Formal RFC 8610 CDDL schema for Canonical CBOR payloads inside `SOSFrame.sealed_payload` and `ControlFrame.signed_body`.
- [`vectors/`](vectors/README.md) — Shared cross-language test vectors (Kotlin, Python, TypeScript) generated and verified in Phase 3 (no fabricated bytes in Phase 0).

Full wire framing and validation rules live in [`../docs/PROTOCOL.md`](../docs/PROTOCOL.md).
