# ADR-0007: SOS Deduplication Hash, Sealed-Packet PoW, Wrong-Clock Tolerance & Surge-Safe Eviction

- **Status:** Accepted (Phase 0 Draft)
- **Date:** 2026-12-29

## Context

Five coupled relay/backend edge cases arise in anonymous disaster mesh networks:
1. Deduplicating on `msg_id` alone lets an attacker poison caches with a colliding `msg_id` + bogus ciphertext, blocking a real victim's packet.
2. Computing PoW before sealing or excluding header fields allows nonce reuse across different packets.
3. Strict wall-clock expiry causes healthy relays to silently drop SOS messages from phones whose RTC reset after battery drain.
4. Rounding `created_at` to 5-min buckets is defeated if `expires_at` is computed from the unrounded timestamp.
5. Evicting from the busiest arrival window during a flood destroys genuine disaster surges (hundreds of victims sending SOS simultaneously).

## Decision

1. **Content-bound dedup hash (`sos_dedup_hash`):** `BLAKE2b-256` over all unchanging `SOSFrame` fields (excluding only `hop_limit` and `pow_nonce`), enforced on **both relays and backend** (`UNIQUE (domain_tag, dedup_hash)`).
2. **PoW over the sealed packet:** Search `pow_nonce` over `header (excl. hop_limit) || sealed_payload || pow_nonce`. Relays verify with zero CBOR parsing; swapping `pow_nonce` leaves `sos_dedup_hash` unchanged.
3. **Never drop SOS for wrong sender clock:** Relays expire SOS only via `local_received_at + MAX_LOCAL_RETENTION_SEC`, setting a local `clock_suspect` flag when skewed.
4. **Derived `expires_at`:** `created_at = floor(now / 300) * 300`, and `expires_at = created_at + ttl_sec` (`ttl_sec % 300 == 0`).
5. **Surge-safe FIFO eviction:** Pin own SOS, reserve ~25% pool for `ControlFrame`s, evict past `MAX_LOCAL_RETENTION_SEC` first, then oldest `local_received_at` (tie-break: highest `times_forwarded`, largest size). **Never target the busiest window.**

## Trade-offs

- Storing 32 B `dedup_hash` instead of 16 B `msg_id` uses slightly more RAM/summary bandwidth, which is negligible at 500–2,000 buffered packets.
- FIFO eviction protects real disaster surges, at the residual risk that a sustained multi-hour Sybil flood can eventually push out older un-uploaded packets (mitigated by PoW + global ingress cap + reserved control lane).
