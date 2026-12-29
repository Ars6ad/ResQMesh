# ResQMesh Wire Protocol Specification (v1 Draft)

> **Status:** Phase 0 Draft — awaiting developer approval before Phase 1 implementation.
> **Scope:** Byte layouts, cryptography, relay validation, deduplication, clock-skew tolerance, rotating relay IDs, rate limiting, storage eviction, key lifecycle, and privacy boundaries.

---

## 1. Design Goals & Hard Constraints

- **Maximum frame size:** `4,096` bytes (fits comfortably over Bluetooth Classic/BLE Nearby Connections `P2P_CLUSTER` links).
- **Two distinct outer frames:**
  - `SOSFrame` (`0x01`): anonymous uplink; **no sender signature and no stable sender/device/incident ID** in the outer frame.
  - `ControlFrame` (`0x02` `ALERT`, `0x03` `ACK`, `0x04` `KEYSET`): authenticated downlink; **`key_id` in the fixed header**, Ed25519 signature over verbatim bytes, **no PoW**.
- **Zero untrusted CBOR parsing on relays:** Both outer frames use fixed-offset binary headers. Relays never parse inside `sealed_payload`, and never parse `ControlFrame.signed_body` until after Ed25519 signature verification passes.
- **Canonical inner encoding:** Structured payloads use **RFC 8949 §4.2.1 Core Deterministic CBOR** with integer map keys, definite lengths, shortest integer encodings, sorted keys, no floats, and strict rejection of unknown/duplicate keys. See [`protocol/schema.cddl`](../protocol/schema.cddl) and [ADR-0001](adr/0001-binary-frames-and-canonical-cbor.md).
- **Hard Practice Mode isolation:** `domain_tag` (`0x01` = `LIVE`, `0x02` = `PRACTICE`), separate Nearby `SERVICE_ID`s, separate keypairs, and separate local Room queues guarantee practice traffic can never mix into or verify against the live mesh/queue.
- **Cryptography:** libsodium primitives only (`crypto_box_seal` X25519 + XSalsa20-Poly1305, Ed25519, BLAKE2b-256). No custom algorithms.

All multi-byte integers in fixed headers are **unsigned or signed big-endian** (network byte order).

---

## 2. Constants & Domain Separation Strings

| Constant | Value | Notes |
|---|---|---|
| `PROTOCOL_VERSION` | `0x01` | Unknown versions are dropped without deep parsing (count in metrics). |
| `DOMAIN_LIVE` | `0x01` | Live network & keys. |
| `DOMAIN_PRACTICE` | `0x02` | Practice mode only; rejected by live nodes/backend. |
| `FRAME_SOS` | `0x01` | `SOSFrame` |
| `FRAME_ALERT` | `0x02` | `ControlFrame` (district-signed) |
| `FRAME_ACK` | `0x03` | `ControlFrame` (district-signed) |
| `FRAME_KEYSET` | `0x04` | `ControlFrame` (root-signed) |
| `MAX_FRAME_BYTES` | `4096` | Hard drop above this size. |
| `MAX_HOP_LIMIT` | `10` | Relays clamp higher values down to `10` (MVP tests 3 hops on 4 phones). |
| `ROUND_BUCKET_SEC` | `300` | 5-minute rounding bucket for outer `SOSFrame.created_at`. |
| `DEFAULT_SOS_TTL_SEC` | `259200` | 72 hours (must be a multiple of `300`). |
| `MAX_SOS_TTL_SEC` | `604800` | 7 days (control-room validation ceiling). |
| `MAX_LOCAL_RETENTION_SEC` | `259200` | 72 hours from **relay's `local_received_at`**, independent of sender clock. |
| `CLOCK_SUSPECT_WINDOW_SEC` | `86400` | ±24 hours triggers local `clock_suspect` flag (never drops SOS). |
| `MIN_POW_BITS` | `14` (tunable) | Initial target; benchmark on a low-end Android phone before fixing default. |

Domain-separation prefixes (ASCII, no null terminator):

- `KeyID`: `"ResQMesh-KeyID-v1"`
- `SOS PoW`: `"ResQMesh-PoW-v1"`
- `SOS Dedup`: `"ResQMesh-SOS-Dedup-v1"`
- `SOS Inner Sig`: `"ResQMesh-SOS-Inner-v1"`
- `Control Sig`: `"ResQMesh-Ctrl-v1"`
- `Control Dedup`: `"ResQMesh-Ctrl-Dedup-v1"`

Key ID derivation (8 bytes):

```text
key_id = BLAKE2b-256("ResQMesh-KeyID-v1" || pubkey_32B)[0..8]
```

---

## 3. Outer Frame Formats

### 3.1 Frame A — `SOSFrame` (`frame_type = 0x01`, Anonymous Uplink)

Fixed overhead: **54 bytes** (`max sealed_len = 4042`).

| Offset | Field | Size | Type | Mutable? | Description |
|---:|---|---:|---|---|---|
| `0` | `version` | 1 B | `uint8` | No | `0x01` |
| `1` | `domain_tag` | 1 B | `uint8` | No | `0x01` LIVE or `0x02` PRACTICE |
| `2` | `frame_type` | 1 B | `uint8` | No | `0x01` |
| `3` | `hop_limit` | 1 B | `uint8` | **Yes** | Decremented on forward; clamped to `MAX_HOP_LIMIT`. |
| `4` | `key_id` | 8 B | `bytes[8]` | No | Target district X25519 encryption `key_id` (coarse region metadata — see §11). |
| `12` | `msg_id` | 16 B | `bytes[16]` | No | Fresh CSPRNG per-packet randomness. **Not** a stable device/incident ID; fresh random bytes for every edit/cancel. |
| `28` | `created_at` | 8 B | `int64_be` | No | Epoch seconds **rounded down** to `ROUND_BUCKET_SEC`: `floor(now / 300) * 300`. |
| `36` | `expires_at` | 8 B | `int64_be` | No | **Calculated from the rounded `created_at`**: `created_at + TTL_SEC` (`TTL_SEC % 300 == 0`). Prevents recovering exact creation time by subtracting TTL. |
| `44` | `sealed_len` | 2 B | `uint16_be` | No | Byte length of `sealed_payload` (`48 <= sealed_len <= 4042`). |
| `46` | `sealed_payload` | `N` B | `bytes[N]` | No | `crypto_box_seal(district_x25519_pub, inner_bytes)`. |
| `46+N` | `pow_nonce` | 8 B | `uint64_be` | No* | Proof-of-work nonce computed over the sealed packet (§4). |

**Explicit omissions:** No sender signature, no `device_pubkey`, no `device_id`, no `incident_id`, no `seq`, no name, phone number, or location.

*(Note: `pow_nonce` is not inside the inner Ed25519 signature; swapping it with a different valid nonce still yields the same `sos_dedup_hash` and is deduplicated.)*

### 3.2 Frame B — `ControlFrame` (`0x02` `ALERT`, `0x03` `ACK`, `0x04` `KEYSET`)

Fixed overhead: **78 bytes** (`max body_len = 4018`).

| Offset | Field | Size | Type | Mutable? | Description |
|---:|---|---:|---|---|---|
| `0` | `version` | 1 B | `uint8` | No | `0x01` |
| `1` | `domain_tag` | 1 B | `uint8` | No | `0x01` LIVE or `0x02` PRACTICE |
| `2` | `frame_type` | 1 B | `uint8` | No | `0x02` `ALERT`, `0x03` `ACK`, or `0x04` `KEYSET` |
| `3` | `hop_limit` | 1 B | `uint8` | **Yes** | Decremented on forward; clamped to `MAX_HOP_LIMIT`. |
| `4` | `key_id` | 8 B | `bytes[8]` | No | Signing key ID in the **header**: Root Ed25519 key for `KEYSET`; active non-revoked District Ed25519 key for `ALERT`/`ACK`. |
| `12` | `body_len` | 2 B | `uint16_be` | No | Byte length of `signed_body` (`1 <= body_len <= 4018`). |
| `14` | `signed_body` | `M` B | `bytes[M]` | No | Verbatim Core Deterministic CBOR bytes (see §6). `key_id` is **not** duplicated inside `signed_body`. |
| `14+M` | `sig` | 64 B | `bytes[64]` | No | Ed25519 signature by `key_id`. |

Signature verification covers exact transmitted bytes:

```text
ctrl_sig_input = "ResQMesh-Ctrl-v1"
              || version (1 B)
              || domain_tag (1 B)
              || frame_type (1 B)
              || key_id (8 B)
              || uint16_be(body_len) (2 B)
              || signed_body (M B)
```

`ControlFrame` carries **no `pow_nonce`**: Ed25519 verification gates acceptance before any CBOR parsing or storage.

---

## 4. `SOSFrame` Creation Order, Proof-of-Work & Deduplication

### 4.1 Creation Order (Sender Phone)

1. Compute rounded outer timestamps:
   ```text
   created_at = floor(now_epoch_sec / 300) * 300
   expires_at = created_at + ttl_sec        # ttl_sec % 300 == 0, default 259200
   ```
2. Build `inner_fields` (Canonical CBOR map **without** `sig` field; see §5) containing `exact_created_at`, `incident_id`, `seq`, `action`, `ack_token`, SOS fields, `clock_uncertain`, optional `device_cert`, and `device_pubkey`.
3. Sign with device Ed25519 key (`device_sk`), binding outer header fields so the sealed blob cannot be re-wrapped under another `msg_id`, `created_at`, `expires_at`, or `key_id`:
   ```text
   sos_inner_sig_input = "ResQMesh-SOS-Inner-v1"
                      || version (1 B)
                      || domain_tag (1 B)
                      || frame_type (1 B, 0x01)
                      || key_id (8 B)
                      || msg_id (16 B)
                      || created_at (8 B, int64_be)
                      || expires_at (8 B, int64_be)
                      || canonical_cbor(inner_fields_without_sig)
   inner_sig = Ed25519.sign(device_sk, sos_inner_sig_input)
   ```
4. Construct `SOSInnerPayload` = `inner_fields` with `sig = inner_sig`, encode as Canonical CBOR. *(Optional post-MVP hardening: pad to 512 / 1024 / 2048 B buckets before sealing to conceal payload length.)*
5. Seal to district X25519 public key:
   ```text
   sealed_payload = crypto_box_seal(district_x25519_pub, inner_bytes)
   ```
6. **Compute Proof-of-Work over the complete sealed packet** (excluding only mutable `hop_limit`):
   ```text
   pow_input = "ResQMesh-PoW-v1"
            || version (1 B)
            || domain_tag (1 B)
            || frame_type (1 B, 0x01)
            || key_id (8 B)
            || msg_id (16 B)
            || created_at (8 B, int64_be)
            || expires_at (8 B, int64_be)
            || uint16_be(len(sealed_payload)) (2 B)
            || sealed_payload (N B)
            || uint64_be(pow_nonce) (8 B)

   valid iff leading_zero_bits(BLAKE2b-256(pow_input)) >= MIN_POW_BITS
   ```
7. Assemble `SOSFrame` with `hop_limit = MAX_HOP_LIMIT` and the winning `pow_nonce`.

*(Trade-off: `MIN_POW_BITS` is tunable; at ~14–16 bits it deters casual phone spam without draining an injured victim's battery, but does **not** stop a GPU attacker. Benchmark on a low-end phone before freezing the default.)*

### 4.2 Deduplication Hashes (Relays **and** Backend)

Deduplication is **never** keyed on `msg_id` alone (otherwise an attacker could send a bogus packet with a colliding `msg_id` to poison dedup caches and block the real victim's packet).

- **`SOSFrame` dedup hash** (unchanging fields only; **excludes `hop_limit` and `pow_nonce`**):
  ```text
  sos_dedup_hash = BLAKE2b-256(
      "ResQMesh-SOS-Dedup-v1"
      || version (1 B)
      || domain_tag (1 B)
      || frame_type (1 B, 0x01)
      || key_id (8 B)
      || msg_id (16 B)
      || created_at (8 B, int64_be)
      || expires_at (8 B, int64_be)
      || uint16_be(len(sealed_payload)) (2 B)
      || sealed_payload (N B)
  )
  ```
  - **Relays:** primary key / unique index on `(domain_tag, dedup_hash)` in Room.
  - **Backend:** PostgreSQL `UNIQUE (domain_tag, dedup_hash)` for idempotent batch upload (`INSERT ... ON CONFLICT DO NOTHING`).
  - Mutating `hop_limit` or swapping `pow_nonce` yields the **exact same `sos_dedup_hash`**.

- **`ControlFrame` dedup hash** (excludes mutable `hop_limit` and `sig`):
  ```text
  ctrl_dedup_hash = BLAKE2b-256(
      "ResQMesh-Ctrl-Dedup-v1"
      || version (1 B)
      || domain_tag (1 B)
      || frame_type (1 B)
      || key_id (8 B)
      || uint16_be(body_len) (2 B)
      || signed_body (M B)
  )
  ```

---

## 5. `SOSInnerPayload` (Inside Sealed Box)

Canonical CBOR map with integer keys (full formal schema in [`protocol/schema.cddl`](../protocol/schema.cddl)):

| Key | Name | Type | Required | Purpose |
|---:|---|---|---|---|
| `1` | `incident_id` | `bstr(16)` | Yes | Random 128-bit ID linking `NEW` / `EDIT` / `CANCEL` / `SAFE` updates (hidden from relays). |
| `2` | `seq` | `uint` | Yes | Starts at `1`; strictly increases per update for the same `(device_pubkey, incident_id)`. |
| `3` | `action` | `uint` | Yes | `1=NEW`, `2=EDIT`, `3=CANCEL`, `4=SAFE`. |
| `4` | `ack_token` | `bstr(16)` | Yes | Random 128-bit unlinkable token echoed in signed `ACK` (prevents relays from correlating `ACK` to `SOS`). |
| `5` | `sos_type` | `uint` | Yes | `1=TRAPPED`, `2=MEDICAL`, `3=FLOOD_WATER`, `4=FIRE`, `5=COLLAPSE`, `6=SUPPLIES`, `7=SAFE`, `99=OTHER`. |
| `6` | `injury` | `uint` | Yes | `0=NONE`, `1=MINOR`, `2=SEVERE`, `3=UNKNOWN`. |
| `7` | `headcount` | `uint` | Yes | `1..999` (clamped/validated). |
| `8` | `text` | `tstr` | No | Optional UTF-8 free text, max 500 chars; treated as hostile/untrusted input everywhere. |
| `9` | `location` | `map` | No | `{lat_e7: int, lon_e7: int, accuracy_m: uint, age_sec: uint}`. Absent if no GPS fix. |
| `10` | `exact_created_at` | `int` | Yes | Sender's unrounded epoch seconds (untrusted clock claim). |
| `11` | `clock_uncertain` | `bool` | Yes | True if sender knows clock has not synced recently (e.g., rebooted offline). |
| `12` | `stale_keyset` | `bool` | Yes | True if sender encrypted with a locally expired district key (never blocks sending). |
| `13` | `device_pubkey` | `bstr(32)` | Yes | Device Ed25519 public key (binds edits/cancels to original creator). |
| `14` | `device_cert` | `bstr` | No | Post-MVP online enrolment credential (optional; never required to send). |
| `15` | `sig` | `bstr(64)` | Yes | Inner Ed25519 signature (§4.1). |

**Control-room verification rules on open:**
1. Open `sealed_payload` with district X25519 key matching outer `key_id`.
2. Strictly decode Canonical CBOR (reject non-canonical, duplicate, or unknown keys).
3. Verify `sig` against `device_pubkey` over outer `(version, domain_tag, frame_type, key_id, msg_id, created_at, expires_at)` + inner fields without `sig`.
4. Verify `expires_at > created_at`, `(expires_at - created_at) % 300 == 0`, and `expires_at - created_at <= MAX_SOS_TTL_SEC`.
5. For `EDIT`/`CANCEL`/`SAFE`: verify `device_pubkey` matches the `NEW` record for `incident_id` and `seq` is strictly greater.
6. Set authoritative `received_at` from gateway upload time; flag `clock_suspect` if `|exact_created_at - received_at| > 86400` or `clock_uncertain == true`.

---

## 6. `ControlFrame` `signed_body` Payloads

All three use Canonical CBOR maps:

- **`ALERT` (`0x02`):** `msg_id (16 B)`, `alert_seq (uint, monotonic per district)`, `severity (1=INFO, 2=ADVISORY, 3=WARNING, 4=CRITICAL)`, `created_at (int64)`, `expires_at (int64)`, `district_code (tstr)`, `lang (tstr)`, `title (tstr, max 120 chars)`, `body (tstr, max 1000 chars)`, `supersedes_seq (optional uint)`.
- **`ACK` (`0x03`):** `msg_id (16 B)`, `ack_token (16 B)`, `status (3=RECEIVED, 4=TEAM_ASSIGNED, 5=RESOLVED, 6=CANCEL_CONFIRMED)`, `ack_seq (uint, monotonic per ack_token)`, `issued_at (int64)`, `expires_at (int64)`, `note (optional tstr, max 160 chars)`.
- **`KEYSET` (`0x04`):** `msg_id (16 B)`, `keyset_seq (uint, strictly increasing globally — anti-rollback)`, `issued_at (int64)`, `expires_at (int64)`, `district_keys (array of {key_id, enc_x25519_pub, sign_ed25519_pub, not_before, not_after, district_code})`, `revoked_key_ids (array of bstr(8))`.

*(Key `key_id` of the signer lives in the `ControlFrame` header, not inside `signed_body`.)*

---

## 7. Key Lifecycle & Long-Offline Phones

1. **Root key (offline):** One Ed25519 root public key ships pinned in the APK (plus optionally one cold recovery root public key noted in ADRs). Signs `KEYSET` frames only.
2. **District keys (short-lived):** Each district has an X25519 encryption keypair and an Ed25519 signing keypair, published in `KEYSET` with `not_before`/`not_after` (e.g., 30–90 days overlapping).
3. **Rotation:** Control room publishes `KEYSET` with `keyset_seq = N+1` containing both old (overlapping) and new keys before expiry.
4. **Revocation / compromise:** Offline root signs `KEYSET` with `keyset_seq = N+1` adding compromised `key_id` to `revoked_key_ids`. Relays prioritize `KEYSET` ahead of all other traffic during sync. Phones reject `ALERT`/`ACK` signed by revoked `key_id`s and accept only strictly higher `keyset_seq` (anti-rollback).
5. **Root key compromise:** Requires an app update (or recovery root key rotation if shipped). Documented in `docs/KNOWN_LIMITATIONS.md` and runbook.
6. **Phone offline for months:** Never blocks SOS creation! Uses the newest locally known district encryption key, sets `stale_keyset = true`, and automatically updates when encountering any peer with a higher `keyset_seq`.

---

## 8. Relay Validation, Clock Skew & Storage Eviction

### 8.1 Validation Order (Cheap Before Expensive)

1. Reject if `len(frame) > 4096` or `len(frame) < 14`.
2. Check `version == 0x01` (drop & count unknown versions).
3. Check `domain_tag` matches the relay's active mode (`LIVE` vs `PRACTICE`).
4. **If `SOSFrame` (`0x01`):**
   - Check fixed header bounds (`len == 54 + sealed_len` and `48 <= sealed_len <= 4042`).
   - Check `hop_limit > 0`; clamp `hop_limit = min(hop_limit, MAX_HOP_LIMIT)`.
   - Compute `sos_dedup_hash`; drop immediately if already seen (O(1) lookup, skips PoW hash on duplicates).
   - **Wrong-clock rule:** **Do NOT drop an `SOSFrame` just because `created_at` or `expires_at` is in the past, far in the future, or disagrees with the relay's clock.** Set local `clock_suspect = true` if `|created_at - local_now| > 86400` or `expires_at <= created_at`.
   - Enforce global PoW verification CPU budget; verify `BLAKE2b-256(pow_input)` has `>= MIN_POW_BITS` leading zero bits.
   - Store with local metadata: `local_received_at` (wall + monotonic), `times_forwarded = 0`, `clock_suspect`.
5. **If `ControlFrame` (`0x02`/`0x03`/`0x04`):**
   - Check fixed header bounds (`len == 78 + body_len` and `1 <= body_len <= 4018`).
   - Check `hop_limit > 0`; clamp to `MAX_HOP_LIMIT`.
   - Look up `key_id` in header: must match pinned Root key (for `KEYSET`) or known non-revoked District key (for `ALERT`/`ACK`).
   - Compute `ctrl_dedup_hash`; drop if already seen.
   - **Verify Ed25519 `sig` BEFORE parsing `signed_body` CBOR.**
   - Strictly parse `signed_body` CBOR; for `KEYSET`, enforce `keyset_seq > current_keyset_seq`. For `ALERT`/`ACK`, prefer `seq`-based dedup/superseding over strict wall-clock drop if clock looks skewed.

### 8.2 Bounded Storage & Eviction Policy (Never Busiest-Window First)

A real disaster surge produces many genuine SOS messages in the same few minutes. Relays **MUST NOT** evict from the busiest time window first.

Storage partitions (configurable defaults):
- **Partition 1 — Own SOS (`PINNED`):** User's own created SOS / updates. **Never evicted.**
- **Partition 2 — Control Plane (~25% of pool, e.g. 250–500 KB):** `KEYSET`, `ALERT`, `ACK`. Evict superseded `KEYSET`/`ALERT` seqs first, then oldest expired (by `local_received_at` fallback if clock suspect).
- **Partition 3 — Relayed `SOSFrame` pool (~75% of pool, e.g. 500–2,000 msgs ≈ 2–8 MB):** When full:
  1. Evict frames past `local_received_at + MAX_LOCAL_RETENTION_SEC` (72 h from **local receipt**).
  2. Otherwise evict **oldest `local_received_at` first** (FIFO by local arrival).
  3. Tie-break within the same age band (e.g., same 60 s): highest `times_forwarded` (most already spread to distinct peers) first, then largest byte size.

*(Residual risk: a sustained Sybil flood over hours can still eventually push out older un-uploaded SOS once the bounded pool fills — documented honestly in `docs/THREAT_MODEL.md` and `docs/KNOWN_LIMITATIONS.md`.)*

---

## 9. Rotating Relay IDs, Duty-Cycled Sync & Rate Limiting

### 9.1 Rotating `relay_id` (Nearby `endpointName`)
- Separate Nearby `SERVICE_ID`s for `LIVE` vs `PRACTICE` (e.g., `org.resqmesh.live.v1`, `org.resqmesh.practice.v1`).
- `endpointName` = 8 random bytes encoded as 16 lowercase hex chars (`relay_id`). Never derived from hardware ID, MAC, phone number, `device_pubkey`, or `msg_id`.
- Rotate every **15 minutes ± 3 min random jitter**, and immediately when stopping/restarting Emergency Mode. Apply on the next advertising cycle after any active transfer finishes.

### 9.2 Four-Layer Sybil-Resistant Rate Limiting
Because an attacker can rotate `relay_id` freely, per-`relay_id` limits are **never** the sole defence:

1. **Per-`relay_id` encounter budget:** Max `20` new `SOSFrame`s / `64 KB` per encounter; min `30 s` reconnect cooldown per `relay_id`. Controls noisy honest neighbours.
2. **Global node ingress budget (Sybil-proof, independent of `relay_id`):**
   - Max concurrent active Nearby links: `2–3` (below hardware BT ceiling of ~3–4).
   - Max accepted incoming connections: `12/min`.
   - Max unauthenticated `SOSFrame` ingress bytes: `128 KB/min` (burst `256 KB`).
   - Bounded BLAKE2b PoW verification queue (drop excess before buffering/allocation).
3. **Reserved control-plane lane:** `ControlFrame`s transfer ahead of `SOSFrame`s and stay in Partition 2 so SOS floods cannot starve alerts, ACKs, or key revocations.
4. **Epoch-neutral eviction & gateway/post-decrypt controls:** Bounded storage (§8.2), gateway/IP rate limits on backend upload, and post-decryption `device_pubkey` risk scoring in the control room (never silently discarding).

### 9.3 Duty-Cycled ID-Summary Exchange
1. Short-lived connect (target ≤ 15 s per encounter) → exchange compact summary message listing held `dedup_hash` entries, **prioritized**: `KEYSET` → `ALERT` → `ACK` → `SOSFrame` (newest `local_received_at` first for fast flood spread).
2. Request only missing `dedup_hash` items; transfer individual frames (`<= 4096 B`) with explicit transport receipt (`RECEIVED_OK` after Room commit).
3. On receive, decrement `hop_limit` by `1` after clamping to `MAX_HOP_LIMIT` (so a packet sent with `hop_limit = 3` travels A → B [`2`] → C [`1`] → D [`0`]). Nodes store packets with `hop_limit == 0` (and upload if gateway) but never forward them further.
4. Disconnect cleanly and back off based on battery level (e.g., aggressive duty cycle above 30%, reduced scan duty at 15–30%, user-prompted low-power mode below 15%).

---

## 10. Partial Transfers, Restarts, Reboot & Status Rules

- **Partial transfers:** Every frame transfer is atomic in Room (write temp buffer → validate length/header/hash/PoW-or-sig → `INSERT`). Interrupted Nearby payloads are discarded cleanly without corrupting stored packets.
- **App restarts:** All queued frames, `dedup_hash` table, own pinned SOS, `ack_token`s, and `keyset_seq` persist in Room.
- **Reboot (`connectedDevice` FGS):** On Android 15 (API 35+), `connectedDevice` is **not** blocked from `BOOT_COMPLETED` (unlike `dataSync`, `camera`, `mediaPlayback`, `phoneCall`, `mediaProjection`, `microphone`). Do **not** combine `location` or `dataSync` into the relay FGS. Wrap `startForegroundService()` in `try/catch` (`ForegroundServiceStartNotAllowedException`, `SecurityException`) and post a tap-to-resume notification if denied (e.g., revoked BT permission or OEM autostart block). **Must be verified on physical devices.**
- **Honest status ladder (victim's phone):**
  1. `Saved` — written to local Room DB.
  2. `Handed to a nearby phone` — transport `RECEIVED_OK` received from a peer (does **not** prove delivery or honesty!).
  3. `Received by control room` — valid signed `ACK` (`status=3`) matching `ack_token` verified.
  4. `Team assigned` — valid signed `ACK` (`status=4`) verified *(Roadmap)*.
  5. `Resolved` — valid signed `ACK` (`status=5`) verified *(Roadmap)*.

---

## 11. Privacy & Observable Metadata

What is **not** in the outer `SOSFrame`: name, phone number, device ID, `device_pubkey`, `incident_id`, `seq`, exact coordinates, injury text, exact creation second.

What a passive observer **can still learn**:
- Presence and timing of a transmission (coarsened to 5-min buckets on `created_at`, exact RF send time still observable to local eavesdroppers).
- Target district (`key_id` in outer header).
- Approximate ciphertext length (until fixed-size padding buckets are enabled on the Roadmap).
- Physical-layer Classic BT MAC address on devices/OS configs that do not randomize Classic BT addresses (beyond app-layer `relay_id` rotation).
- That a device is acting as a relay running ResQMesh (observable via `SERVICE_ID` discovery).
