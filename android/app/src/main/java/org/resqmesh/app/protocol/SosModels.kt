package org.resqmesh.app.protocol

enum class SosType(val code: Int, val label: String) {
    TRAPPED(1, "Trapped"),
    MEDICAL(2, "Medical"),
    FLOOD_WATER(3, "Flood"),
    FIRE(4, "Fire"),
    COLLAPSE(5, "Collapse"),
    SUPPLIES(6, "Supplies"),
    SAFE(7, "Safe"),
    OTHER(99, "Other"),
    ;

    companion object {
        fun fromCode(code: Int): SosType? = entries.firstOrNull { it.code == code }
    }
}

enum class InjuryLevel(val code: Int, val label: String) {
    NONE(0, "None"),
    MINOR(1, "Minor"),
    SEVERE(2, "Severe"),
    UNKNOWN(3, "Unknown"),
    ;

    companion object {
        fun fromCode(code: Int): InjuryLevel? = entries.firstOrNull { it.code == code }
    }
}

enum class AlertSeverity(val code: Int, val label: String) {
    INFO(1, "INFO"),
    ADVISORY(2, "ADVISORY"),
    WARNING(3, "WARNING"),
    CRITICAL(4, "CRITICAL"),
    ;

    companion object {
        fun fromCode(code: Int): AlertSeverity? = entries.firstOrNull { it.code == code }
    }
}

enum class AckStatus(val code: Int, val label: String) {
    RECEIVED(3, "Received by control room"),
    TEAM_ASSIGNED(4, "Team assigned"),
    RESOLVED(5, "Resolved"),
    CANCEL_CONFIRMED(6, "Cancel confirmed"),
    ;

    companion object {
        fun fromCode(code: Int): AckStatus? = entries.firstOrNull { it.code == code }
    }
}

data class SosLocation(
    val latE7: Int,
    val lonE7: Int,
    val accuracyM: Int,
    val ageSec: Int,
) {
    fun summary(): String {
        val lat = latE7 / 1e7
        val lon = lonE7 / 1e7
        return "%.4f, %.4f (±%d m, %ds old)".format(java.util.Locale.US, lat, lon, accuracyM, ageSec)
    }
}

data class DecodedAlert(
    val msgIdHex: String,
    val alertSeq: Long,
    val severity: AlertSeverity,
    val createdAtSec: Long,
    val expiresAtSec: Long,
    val districtCode: String,
    val lang: String,
    val title: String,
    val body: String,
    val signerKeyIdHex: String,
)

data class DecodedAck(
    val msgIdHex: String,
    val ackTokenHex: String,
    val status: AckStatus,
    val ackSeq: Long,
    val issuedAtSec: Long,
    val expiresAtSec: Long,
    val note: String?,
    val signerKeyIdHex: String,
)

data class DistrictKeyRecord(
    val keyIdHex: String,
    val encX25519Pub: ByteArray,
    val signEd25519Pub: ByteArray,
    val notBeforeSec: Long,
    val notAfterSec: Long,
    val districtCode: String,
)

data class DecodedKeyset(
    val msgIdHex: String,
    val keysetSeq: Long,
    val issuedAtSec: Long,
    val expiresAtSec: Long,
    val districtKeys: List<DistrictKeyRecord>,
    val revokedKeyIdsHex: Set<String>,
)
