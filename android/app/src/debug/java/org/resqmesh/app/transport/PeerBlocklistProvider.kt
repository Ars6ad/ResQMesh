package org.resqmesh.app.transport

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * DEBUG-ONLY peer blocklist (excluded from release builds).
 * Lets a developer force A -> B -> C -> D (3 hops) on 4 phones in the same room.
 */
object PeerBlocklistProvider {
    fun create(context: Context): PeerBlocklist = DebugPeerBlocklist(context.applicationContext)
}

private class DebugPeerBlocklist(context: Context) : PeerBlocklist {
    private val prefs = context.getSharedPreferences("debug_peer_blocklist", Context.MODE_PRIVATE)

    private val _blockedPrefixes = MutableStateFlow(
        prefs.getStringSet("blocked", emptySet())?.toSet() ?: emptySet(),
    )
    override val blockedPrefixes: StateFlow<Set<String>> = _blockedPrefixes.asStateFlow()

    private val _roleLabel = MutableStateFlow(prefs.getString("role", "A") ?: "A")
    override val roleLabel: StateFlow<String> = _roleLabel.asStateFlow()

    override val isDebugEnabled: Boolean = true

    override fun isBlocked(remoteRelayId: String): Boolean {
        val normalized = remoteRelayId.lowercase()
        return _blockedPrefixes.value.any { prefix ->
            prefix.isNotEmpty() && normalized.startsWith(prefix)
        }
    }

    override fun setBlocked(prefix: String, blocked: Boolean) {
        val clean = prefix.trim().lowercase()
        if (clean.isEmpty()) return
        val next = if (blocked) _blockedPrefixes.value + clean else _blockedPrefixes.value - clean
        _blockedPrefixes.value = next
        prefs.edit().putStringSet("blocked", next).apply()
    }

    override fun setRoleLabel(role: String) {
        val clean = role.trim().take(12).ifEmpty { "A" }
        _roleLabel.value = clean
        prefs.edit().putString("role", clean).apply()
    }

    override fun clear() {
        _blockedPrefixes.value = emptySet()
        prefs.edit().remove("blocked").apply()
    }
}
