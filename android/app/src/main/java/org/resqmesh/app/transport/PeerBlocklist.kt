package org.resqmesh.app.transport

import kotlinx.coroutines.flow.StateFlow

/**
 * Debug-only peer blocklist to force multi-hop routes (e.g., A -> B -> C -> D) in one room.
 * Debug source set implements real blocking; release source set ships a strict no-op.
 */
interface PeerBlocklist {
    val isDebugEnabled: Boolean
    val blockedPrefixes: StateFlow<Set<String>>
    val roleLabel: StateFlow<String>

    fun isBlocked(remoteRelayId: String): Boolean
    fun setBlocked(prefix: String, blocked: Boolean)
    fun setRoleLabel(role: String)
    fun clear()
}
