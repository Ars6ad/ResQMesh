package org.resqmesh.app.gateway

import android.content.Context
import org.resqmesh.app.protocol.ResQMeshFrames
import java.net.URI

/**
 * Pure URL and domain policy helpers for the gateway uploader/downlink client.
 * Kept Android-free so JVM unit tests can verify HTTPS enforcement and LIVE-only filtering.
 */
object GatewayUrlPolicy {

    private val DEBUG_LOCAL_HOSTS = setOf("127.0.0.1", "localhost", "10.0.2.2")
    const val MAX_UPLOAD_BATCH = 50
    const val MAX_DOWNLINK_LIMIT = 50
    const val MAX_RESPONSE_BYTES = 1_048_576 // 1 MiB cap

    /**
     * Validates and normalizes a gateway server base URL (no trailing slash).
     * Returns null if empty, malformed, or violating transport security rules.
     * - https:// is always accepted (with a non-empty host and no userinfo/query/fragment).
     * - http:// is accepted ONLY when [allowDebugLocalHttp] is true AND host is loopback/emulator.
     */
    fun normalizeBaseUrl(raw: String, allowDebugLocalHttp: Boolean): String? {
        val trimmed = raw.trim().trimEnd('/')
        if (trimmed.isEmpty()) return null
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null
        }
        val scheme = uri.scheme?.lowercase() ?: return null
        val host = uri.host?.lowercase() ?: return null
        if (host.isEmpty()) return null
        if (uri.userInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null

        return when (scheme) {
            "https" -> trimmed
            "http" -> if (allowDebugLocalHttp && host in DEBUG_LOCAL_HOSTS) trimmed else null
            else -> null
        }
    }

    /** Practice messages can NEVER leave the phone or enter the live backend. */
    fun isDomainAllowedForGateway(domainTag: Int): Boolean =
        domainTag == ResQMeshFrames.DOMAIN_LIVE
}

/**
 * Persists optional gateway server URL, downlink cursor, and a bounded cache of already-uploaded
 * LIVE SOS dedup hashes. Disabled (empty URL) by default so offline phones never hit the network.
 */
class GatewayPrefs(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun getBaseUrl(): String = prefs.getString(KEY_BASE_URL, "") ?: ""

    fun setBaseUrl(normalizedUrl: String) {
        val previous = getBaseUrl()
        val editor = prefs.edit().putString(KEY_BASE_URL, normalizedUrl)
        // Reset cursor & uploaded cache if switching to a different backend server.
        if (previous != normalizedUrl) {
            editor.putLong(KEY_DOWNLINK_CURSOR, 0L)
            editor.remove(KEY_UPLOADED_HASHES)
        }
        editor.apply()
    }

    fun getDownlinkCursor(): Long = prefs.getLong(KEY_DOWNLINK_CURSOR, 0L)

    fun setDownlinkCursor(cursor: Long) {
        prefs.edit().putLong(KEY_DOWNLINK_CURSOR, cursor.coerceAtLeast(0L)).apply()
    }

    fun getUploadedHashes(): Set<String> =
        prefs.getStringSet(KEY_UPLOADED_HASHES, emptySet())?.toSet() ?: emptySet()

    fun markUploadedHashes(hashes: Collection<String>) {
        if (hashes.isEmpty()) return
        val combined = LinkedHashSet<String>()
        combined.addAll(getUploadedHashes())
        combined.addAll(hashes)
        val trimmed = if (combined.size > MAX_CACHED_HASHES) {
            combined.toList().takeLast(MAX_CACHED_HASHES).toSet()
        } else {
            combined
        }
        prefs.edit().putStringSet(KEY_UPLOADED_HASHES, trimmed).apply()
    }

    fun resetSyncState() {
        prefs.edit()
            .putLong(KEY_DOWNLINK_CURSOR, 0L)
            .remove(KEY_UPLOADED_HASHES)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "resqmesh_gateway"
        private const val KEY_BASE_URL = "base_url"
        private const val KEY_DOWNLINK_CURSOR = "downlink_cursor"
        private const val KEY_UPLOADED_HASHES = "uploaded_hashes"
        private const val MAX_CACHED_HASHES = 500
    }
}
