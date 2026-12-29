package org.resqmesh.app.mesh

object MeshConstants {
    const val PROTOCOL_VERSION: Int = 0x01
    const val DOMAIN_LIVE: Int = 0x01
    const val DOMAIN_PRACTICE: Int = 0x02

    const val FRAME_TEST_SOS: Int = 0x01
    const val FRAME_TEST_CTRL: Int = 0x02
    const val FRAME_SYNC_SUMMARY: Int = 0x10
    const val FRAME_SYNC_REQUEST: Int = 0x11
    const val FRAME_RECEIPT: Int = 0x12

    const val MAX_FRAME_BYTES: Int = 4096
    const val MAX_HOP_LIMIT: Int = 10
    const val MVP_DEFAULT_HOP_LIMIT: Int = 3

    // Local retention & clock-skew sanity thresholds (docs/PROTOCOL.md §2, §8).
    const val MAX_LOCAL_RETENTION_MS: Long = 72L * 3600L * 1000L
    const val CLOCK_SUSPECT_WINDOW_MS: Long = 24L * 3600L * 1000L
    const val EVICTION_AGE_BAND_MS: Long = 60_000L

    // Bounded storage partitions (docs/PROTOCOL.md §8.2).
    const val RELAY_POOL_MAX_MESSAGES: Int = 500
    const val RELAY_POOL_MAX_BYTES: Long = 2L * 1024L * 1024L
    const val CONTROL_POOL_MAX_MESSAGES: Int = 128
    const val CONTROL_POOL_MAX_BYTES: Long = 512L * 1024L

    // 4-layer rate limiting defaults (docs/PROTOCOL.md §9.2).
    const val ENCOUNTER_MAX_FRAMES: Int = 20
    const val ENCOUNTER_MAX_BYTES: Int = 64 * 1024
    const val PEER_COOLDOWN_MS: Long = 30_000L
    const val GLOBAL_MAX_CONNECTIONS_PER_MIN: Int = 12
    const val GLOBAL_MAX_INGRESS_BYTES_PER_MIN: Long = 128L * 1024L
    const val GLOBAL_INGRESS_BURST_BYTES: Long = 256L * 1024L

    // Rotating relay_id schedule: 15 min ± 3 min random jitter.
    const val RELAY_ID_ROTATE_BASE_MS: Long = 15L * 60_000L
    const val RELAY_ID_ROTATE_JITTER_MS: Long = 3L * 60_000L

    // Battery sampling interval for real %/hour metrics.
    const val BATTERY_SAMPLE_INTERVAL_MS: Long = 15L * 60_000L

    // Max hashes per summary/request frame (120 * 32 B = 3840 B <= 4096 B).
    const val MAX_HASHES_PER_SYNC_FRAME: Int = 120
}
