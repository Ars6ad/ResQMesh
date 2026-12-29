package org.resqmesh.app.gateway

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

data class GatewayUploadResult(
    val accepted: Int,
    val duplicates: Int,
    val rejected: Int,
)

data class GatewayDownlinkItem(
    val serverSeq: Long,
    val frameType: Int,
    val dedupHash: String,
    val rawBytes: ByteArray,
)

data class GatewayDownlinkResult(
    val items: List<GatewayDownlinkItem>,
    val nextCursor: Long,
)

/**
 * Minimal HTTP client for the ResQMesh gateway endpoints using built-in HttpURLConnection
 * (zero extra HTTP library dependencies). Treats all server responses as untrusted input.
 */
class GatewayClient(
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000,
) {

    fun uploadBatch(baseUrl: String, frames: List<ByteArray>): GatewayUploadResult {
        require(frames.isNotEmpty() && frames.size <= GatewayUrlPolicy.MAX_UPLOAD_BATCH) {
            "Batch size must be 1..${GatewayUrlPolicy.MAX_UPLOAD_BATCH}"
        }
        val arr = JSONArray()
        for (raw in frames) {
            arr.put(Base64.encodeToString(raw, Base64.NO_WRAP))
        }
        val payload = JSONObject().put("frames_b64", arr).toString().toByteArray(Charsets.UTF_8)

        val conn = openConnection("$baseUrl/api/v1/gateway/upload", "POST")
        try {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("Accept", "application/json")
            conn.setFixedLengthStreamingMode(payload.size)
            conn.outputStream.use { it.write(payload) }

            val code = conn.responseCode
            val body = readCapped(if (code in 200..299) conn.inputStream else conn.errorStream)
            if (code !in 200..299) {
                throw IOException("Gateway upload HTTP $code")
            }
            val json = JSONObject(body)
            return GatewayUploadResult(
                accepted = json.optInt("accepted", 0),
                duplicates = json.optInt("duplicates", 0),
                rejected = json.optInt("rejected", 0),
            )
        } finally {
            conn.disconnect()
        }
    }

    fun fetchDownlink(
        baseUrl: String,
        cursor: Long,
        limit: Int = GatewayUrlPolicy.MAX_DOWNLINK_LIMIT,
    ): GatewayDownlinkResult {
        val safeCursor = cursor.coerceAtLeast(0L)
        val safeLimit = limit.coerceIn(1, GatewayUrlPolicy.MAX_DOWNLINK_LIMIT)
        val conn = openConnection("$baseUrl/api/v1/gateway/downlink?cursor=$safeCursor&limit=$safeLimit", "GET")
        try {
            conn.setRequestProperty("Accept", "application/json")
            val code = conn.responseCode
            val body = readCapped(if (code in 200..299) conn.inputStream else conn.errorStream)
            if (code !in 200..299) {
                throw IOException("Gateway downlink HTTP $code")
            }
            val json = JSONObject(body)
            val nextCursor = json.optLong("next_cursor", safeCursor)
            val itemsJson = json.optJSONArray("items") ?: JSONArray()
            val out = ArrayList<GatewayDownlinkItem>(itemsJson.length())
            for (i in 0 until itemsJson.length()) {
                val obj = itemsJson.optJSONObject(i) ?: continue
                val b64 = obj.optString("frame_b64", "")
                if (b64.isEmpty()) continue
                val raw = try {
                    Base64.decode(b64, Base64.DEFAULT)
                } catch (_: IllegalArgumentException) {
                    continue
                }
                if (raw.isEmpty() || raw.size > 4096) continue
                out.add(
                    GatewayDownlinkItem(
                        serverSeq = obj.optLong("server_seq", safeCursor),
                        frameType = obj.optInt("frame_type", -1),
                        dedupHash = obj.optString("dedup_hash", ""),
                        rawBytes = raw,
                    ),
                )
            }
            return GatewayDownlinkResult(items = out, nextCursor = nextCursor)
        } finally {
            conn.disconnect()
        }
    }

    private fun openConnection(url: String, method: String): HttpURLConnection {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        conn.instanceFollowRedirects = false
        conn.useCaches = false
        return conn
    }

    private fun readCapped(stream: InputStream?): String {
        if (stream == null) return ""
        return stream.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > GatewayUrlPolicy.MAX_RESPONSE_BYTES) {
                    throw IOException("Gateway response exceeded ${GatewayUrlPolicy.MAX_RESPONSE_BYTES} bytes")
                }
                out.write(buf, 0, n)
            }
            out.toString(Charsets.UTF_8.name())
        }
    }
}
