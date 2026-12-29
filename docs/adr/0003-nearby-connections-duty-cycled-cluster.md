# ADR-0003: Duty-Cycled Nearby Connections (`P2P_CLUSTER`) Behind `MeshTransport`

- **Status:** Accepted (Phase 0 Draft)
- **Date:** 2026-12-29

## Context

Phones must discover and exchange ≤ 4 KB packets offline without cell towers or extra hardware. Google Nearby Connections `Strategy.P2P_CLUSTER` supports M-to-N topologies, but Bluetooth hardware practically caps simultaneous active connections around ~3–4 peers and Nearby requires Google Play Services (GMS).

## Options Considered

1. **Persistent connections to all nearby peers:** Exhausts the ~3–4 BT link cap quickly in crowded shelters, starving new passers-by and draining battery.
2. **Custom raw BLE GATT + Wi-Fi Direct:** Works without GMS, *but* vastly more Android fragmentation/debugging work than fits a 24h MVP or solo build.
3. **Duty-cycled short encounters over Nearby `P2P_CLUSTER`, abstracted behind a `MeshTransport` interface:** Connect briefly → exchange `dedup_hash` summaries (control plane first) → transfer missing frames + `RECEIVED_OK` → disconnect with cooldown.

## Decision

Choose **Option 3**, with:
- Rotating `relay_id` (`endpointName`) every 15 min ± 3 min jitter and separate `SERVICE_ID`s for `LIVE` vs `PRACTICE`.
- Foreground service using **`foregroundServiceType="connectedDevice"` only** (never mixed with `location`, never `dataSync`, which is blocked from `BOOT_COMPLETED` and capped at 6 h/24 h on Android 15+).
- Verified Android 15 nuance: `connectedDevice` is **not** on the `FGS_BOOT_COMPLETED_RESTRICTIONS` blocked list (`dataSync`, `camera`, `mediaPlayback`, `phoneCall`, `mediaProjection`, `microphone`). Still wrap `startForegroundService()` in `try/catch` with tap-to-resume notification fallback for revoked permissions or OEM autostart killers.
- Debug-only peer blocklist inside the `MeshTransport` wrapper (excluded from release builds via source sets) to force 3 hops on 4 phones in one room.

## Trade-offs

- Requires Google Play Services (GMS-less phones unsupported until a future raw BLE/Wi-Fi Direct adapter implements `MeshTransport`).
- Short duty-cycled encounters add slight hop delay versus always-connected links, in exchange for battery life and avoiding shelter connection starvation.
