package org.resqmesh.app.permissions

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import androidx.core.content.ContextCompat
import org.resqmesh.app.protocol.SosLocation
import kotlin.math.roundToInt

/**
 * Optional best-effort last-known GPS fix helper (never blocks SOS if permission denied or no fix).
 */
object SosLocationHelper {

    fun hasLocationPermission(context: Context): Boolean {
        val fine = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION)
        val coarse = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION)
        return fine == PackageManager.PERMISSION_GRANTED || coarse == PackageManager.PERMISSION_GRANTED
    }

    @SuppressLint("MissingPermission")
    fun readLastKnown(context: Context, nowMs: Long = System.currentTimeMillis()): SosLocation? {
        if (!hasLocationPermission(context)) return null
        return try {
            val lm = context.getSystemService(LocationManager::class.java) ?: return null
            val candidates = listOfNotNull(
                runCatching { lm.getLastKnownLocation(LocationManager.GPS_PROVIDER) }.getOrNull(),
                runCatching { lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER) }.getOrNull(),
            )
            val best = candidates.maxByOrNull { it.time } ?: return null
            val ageSec = ((nowMs - best.time) / 1000L).coerceAtLeast(0L).toInt()
            SosLocation(
                latE7 = (best.latitude * 1e7).roundToInt(),
                lonE7 = (best.longitude * 1e7).roundToInt(),
                accuracyM = best.accuracy.roundToInt().coerceAtLeast(0),
                ageSec = ageSec,
            )
        } catch (_: Exception) {
            null
        }
    }
}
