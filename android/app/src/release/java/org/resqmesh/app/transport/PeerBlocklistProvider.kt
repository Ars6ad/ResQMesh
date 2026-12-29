package org.resqmesh.app.transport

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * RELEASE no-op peer blocklist — guarantees debug blocklist code is absent from release APKs.
 */
object PeerBlocklistProvider {
    fun create(@Suppress("UNUSED_PARAMETER") context: Context): PeerBlocklist = NoOpPeerBlocklist
}

private object NoOpPeerBlocklist : PeerBlocklist {
    override val isDebugEnabled: Boolean = false
    override val blockedPrefixes: StateFlow<Set<String>> = MutableStateFlow(emptySet<String>()).asStateFlow()
    override val roleLabel: StateFlow<String> = MutableStateFlow("").asStateFlow()

    override fun isBlocked(remoteRelayId: String): Boolean = false
    override fun setBlocked(prefix: String, blocked: Boolean) = Unit
    override fun setRoleLabel(role: String) = Unit
    override fun clear() = Unit
}
