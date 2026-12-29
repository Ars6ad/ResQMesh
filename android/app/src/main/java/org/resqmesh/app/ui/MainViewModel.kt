package org.resqmesh.app.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.resqmesh.app.ResQMeshApp
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.service.EngineStats
import org.resqmesh.app.storage.RelayFrameEntity
import org.resqmesh.app.transport.TransportState

data class Phase2UiState(
    val transportState: TransportState = TransportState.Stopped,
    val engineStats: EngineStats = EngineStats(),
    val connectedPeers: Map<String, String> = emptyMap(),
    val discoveredPeers: Map<String, String> = emptyMap(),
    val frames: List<RelayFrameEntity> = emptyList(),
    val draftText: String = "",
    val hopLimit: Int = MeshConstants.MVP_DEFAULT_HOP_LIMIT,
    val missingNearbyPermissions: List<String> = emptyList(),
    val missingNotificationPermission: Boolean = false,
    val permissionDeniedOnce: Boolean = false,
    val gmsAvailable: Boolean = true,
    val bluetoothEnabled: Boolean = true,
    val statusNote: String? = null,
    val debugEnabled: Boolean = false,
    val blockedPrefixes: Set<String> = emptySet(),
    val roleLabel: String = "A",
)

class MainViewModel(
    private val app: ResQMeshApp,
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        Phase2UiState(
            debugEnabled = app.peerBlocklist.isDebugEnabled,
            blockedPrefixes = app.peerBlocklist.blockedPrefixes.value,
            roleLabel = app.peerBlocklist.roleLabel.value,
        ),
    )
    val uiState: StateFlow<Phase2UiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            combine(
                app.transport.state,
                app.transport.connectedPeers,
                app.transport.discoveredPeers,
                app.syncEngine.stats,
            ) { tState, connected, discovered, eStats ->
                listOf(tState, connected, discovered, eStats)
            }.collect { tuple ->
                @Suppress("UNCHECKED_CAST")
                _uiState.update {
                    it.copy(
                        transportState = tuple[0] as TransportState,
                        connectedPeers = tuple[1] as Map<String, String>,
                        discoveredPeers = tuple[2] as Map<String, String>,
                        engineStats = tuple[3] as EngineStats,
                    )
                }
            }
        }
        viewModelScope.launch {
            app.repository.frames.collect { rows ->
                _uiState.update { it.copy(frames = rows) }
            }
        }
        viewModelScope.launch {
            app.peerBlocklist.blockedPrefixes.collect { blocked ->
                _uiState.update { it.copy(blockedPrefixes = blocked) }
            }
        }
        viewModelScope.launch {
            app.peerBlocklist.roleLabel.collect { role ->
                _uiState.update { it.copy(roleLabel = role) }
            }
        }
    }

    fun updateEnvironment(
        missingNearby: List<String>,
        missingNotif: Boolean,
        gmsAvailable: Boolean,
        bluetoothEnabled: Boolean,
    ) {
        _uiState.update {
            it.copy(
                missingNearbyPermissions = missingNearby,
                missingNotificationPermission = missingNotif,
                gmsAvailable = gmsAvailable,
                bluetoothEnabled = bluetoothEnabled,
            )
        }
    }

    fun markPermissionDenied() {
        _uiState.update { it.copy(permissionDeniedOnce = true) }
    }

    fun onDraftChanged(text: String) {
        _uiState.update { it.copy(draftText = text.take(500)) }
    }

    fun onHopLimitChanged(hops: Int) {
        _uiState.update { it.copy(hopLimit = hops.coerceIn(1, MeshConstants.MAX_HOP_LIMIT)) }
    }

    fun queueOwnMessage() {
        val snapshot = _uiState.value
        val text = snapshot.draftText.trim()
        if (text.isEmpty()) return
        _uiState.update { it.copy(draftText = "", statusNote = null) }
        viewModelScope.launch {
            val hash = app.syncEngine.createAndQueueOwnMessage(
                text = text,
                hopLimit = snapshot.hopLimit,
            )
            _uiState.update { it.copy(statusNote = "Saved locally (${hash.take(8)}). Relaying when peer connects.") }
        }
    }

    fun injectWrongClockTest() {
        if (!app.peerBlocklist.isDebugEnabled) return
        viewModelScope.launch {
            val hash = app.syncEngine.createAndQueueOwnMessage(
                text = "[DEBUG 1970 CLOCK] Test SOS",
                hopLimit = _uiState.value.hopLimit,
                customCreatedAtSec = 86_400L, // 1970-01-02
            )
            _uiState.update { it.copy(statusNote = "Queued wrong-clock SOS (${hash.take(8)}).") }
        }
    }

    fun injectControlFrameTest() {
        if (!app.peerBlocklist.isDebugEnabled) return
        viewModelScope.launch {
            val hash = app.syncEngine.createAndQueueOwnMessage(
                text = "[DEBUG CTRL] Priority test packet",
                hopLimit = _uiState.value.hopLimit,
                isControl = true,
            )
            _uiState.update { it.copy(statusNote = "Queued test control frame (${hash.take(8)}).") }
        }
    }

    fun setRoleLabel(role: String) {
        app.peerBlocklist.setRoleLabel(role)
    }

    fun setPeerBlocked(prefix: String, blocked: Boolean) {
        app.peerBlocklist.setBlocked(prefix, blocked)
    }

    fun clearBlocklist() {
        app.peerBlocklist.clear()
    }

    fun setPauseAutoRotateForDebug(paused: Boolean) {
        if (!app.peerBlocklist.isDebugEnabled) return
        app.syncEngine.setDebugPauseAutoRotate(paused)
    }

    fun rotateRelayIdNow() {
        app.syncEngine.rotateRelayIdNow()
    }

    fun clearStorageForTest() {
        if (!app.peerBlocklist.isDebugEnabled) return
        viewModelScope.launch {
            app.repository.clearAllForTest()
            _uiState.update { it.copy(statusNote = "Cleared Room frames and metric events.") }
        }
    }

    suspend fun buildCsvExport(): String = app.repository.exportMetricsCsv()

    suspend fun buildJsonExport(): String = app.repository.exportMetricsJson()

    class Factory(private val app: ResQMeshApp) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return MainViewModel(app) as T
        }
    }
}
