package org.resqmesh.app.mesh

enum class DutyTier(
    val label: String,
    val scanActiveMs: Long,
    val scanPauseMs: Long,
) {
    NORMAL("Normal", scanActiveMs = 15_000L, scanPauseMs = 4_000L),
    SAVING("Battery saver", scanActiveMs = 10_000L, scanPauseMs = 20_000L),
    LOW_POWER("Low power (<15%)", scanActiveMs = 6_000L, scanPauseMs = 60_000L),
}

object BatteryPolicy {
    fun tierFor(batteryPercent: Int, isCharging: Boolean): DutyTier {
        if (isCharging || batteryPercent > 30) return DutyTier.NORMAL
        if (batteryPercent >= 15) return DutyTier.SAVING
        return DutyTier.LOW_POWER
    }
}
