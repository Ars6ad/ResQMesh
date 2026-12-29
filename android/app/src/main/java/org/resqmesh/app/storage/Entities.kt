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
    val textPreview: String, // Encrypted notice for relayed SOS (relays CANNOT read plaintext!)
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

@Entity(
    tableName = "verified_alerts",
    indices = [Index(value = ["domainTag", "createdAtSec"])],
)
data class VerifiedAlertEntity(
    @PrimaryKey
    val dedupHash: String,
    val domainTag: Int,
    val alertSeq: Long,
    val severityCode: Int,
    val title: String,
    val body: String,
    val districtCode: String,
    val lang: String,
    val createdAtSec: Long,
    val expiresAtSec: Long,
    val signerKeyIdHex: String,
    val verifiedAtMs: Long,
)

@Entity(
    tableName = "own_sos_status",
    indices = [Index(value = ["domainTag", "createdAtSec"]), Index(value = ["ackTokenHex"])],
)
data class OwnSosStatusEntity(
    @PrimaryKey
    val dedupHash: String,
    val domainTag: Int,
    val ackTokenHex: String,
    val sosTypeCode: Int,
    val injuryCode: Int,
    val headcount: Int,
    val textNote: String,
    val locationSummary: String,
    val statusStep: Int, // 1=Saved, 2=Handed to nearby phone, 3=Received (signed ACK), 4=Team, 5=Resolved
    val createdAtSec: Long,
    val expiresAtSec: Long,
    val clockSuspect: Boolean,
    val powElapsedMs: Long,
    val ackNote: String,
)
