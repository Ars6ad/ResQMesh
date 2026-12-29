package org.resqmesh.app.storage

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "relay_frames",
    indices = [
        Index(value = ["partition", "localReceivedAtMs"]),
        Index(value = ["domainTag", "partition"]),
    ],
)
data class RelayFrameEntity(
    @PrimaryKey
    val dedupHash: String,
    val domainTag: Int,
    val frameType: Int,
    val partition: String, // OWN, CONTROL, RELAY
    val hopLimit: Int,
    val initialHopLimit: Int,
    val msgIdHex: String,
    val textPreview: String,
    val createdAtSec: Long,
    val expiresAtSec: Long,
    val localReceivedAtMs: Long,
    val localElapsedMs: Long,
    val rawBytes: ByteArray,
    val byteSize: Int,
    val timesForwarded: Int,
    val clockSuspect: Boolean,
    val handedToPeer: Boolean,
    val originatedHere: Boolean,
    val fromRelayId: String,
)

@Entity(
    tableName = "metric_events",
    indices = [Index(value = ["timestampMs"]), Index(value = ["eventType"])],
)
data class MetricEventEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,
    val timestampMs: Long,
    val elapsedMs: Long,
    val roleLabel: String,
    val eventType: String,
    val dedupHash: String,
    val hopLimitRemaining: Int?,
    val peerRelayId: String,
    val batteryPct: Int,
    val detail: String,
)
