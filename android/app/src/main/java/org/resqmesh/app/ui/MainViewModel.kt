package org.resqmesh.app.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.resqmesh.app.BuildConfig
import org.resqmesh.app.ResQMeshApp
import org.resqmesh.app.gateway.GatewaySyncWorker
import org.resqmesh.app.gateway.GatewayUrlPolicy
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.permissions.SosLocationHelper
import org.resqmesh.app.protocol.InjuryLevel
import org.resqmesh.app.protocol.ResQMeshFrames
import org.resqmesh.app.protocol.SosLocation
import org.resqmesh.app.protocol.SosType
import org.resqmesh.app.service.EngineStats
import org.resqmesh.app.storage.OwnSosStatusEntity
import org.resqmesh.app.storage.RelayFrameEntity
import org.resqmesh.app.storage.VerifiedAlertEntity
import org.resqmesh.app.transport.TransportState

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
data class Phase3UiState(
    val selectedTab: Int = 0, // 0=SOS, 1=Alerts, 2=Relay
    val transportState: TransportState = TransportState.Stopped,
    val engineStats: EngineStats = EngineStats(),
    val connectedPeers: Map<String, String> = emptyMap(),
    val discoveredPeers: Map<String, String> = emptyMap(),
    val frames: List<RelayFrameEntity> = emptyList(),
    val ownSosList: List<OwnSosStatusEntity> = emptyList(),
    val verifiedAlerts: List<VerifiedAlertEntity> = emptyList(),
    val sosType: SosType = SosType.TRAPPED,
    val injuryLevel: InjuryLevel = InjuryLevel.UNKNOWN,
    val headcount: Int = 1,
    val draftText: String = "",
    val hopLimit: Int = MeshConstants.MVP_DEFAULT_HOP_LIMIT,
    val locationPreview: SosLocation? = null,
    val cancelCountdownSec: Int? = null,
    val isSealingSos: Boolean = false,
    val missingNearbyPermissions: List<String> = emptyList(),
    val missingNotificationPermission: Boolean = false,
    val permissionDeniedOnce: Boolean = false,
    val gmsAvailable: Boolean = true,
    val bluetoothEnabled: Boolean = true,
    val statusNote: String? = null,
    val blockedPrefixes: Set<String> = emptySet(),
    val roleLabel: String = "A",
    val developerMode: Boolean = false,
    val gatewayUrl: String = "",
    val gatewayCursor: Long = 0L,
    val gatewayBusy: Boolean = false,
)

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class MainViewModel(
    private val app: ResQMeshApp,
) : ViewModel() {

    private var cancelTimerJob: Job? = null
    private var alertSeqCounter: Long = 1L

    private val _uiState = MutableStateFlow(
        Phase3UiState(
            blockedPrefixes = app.peerBlocklist.blockedPrefixes.value,
            roleLabel = app.peerBlocklist.roleLabel.value,
            gatewayUrl = app.gatewayPrefs.getBaseUrl(),
            gatewayCursor = app.gatewayPrefs.getDownlinkCursor(),
        ),
    )
    val uiState: StateFlow<Phase3UiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            combine(
                app.transport.state,
                app.transport.connectedPeers,
                app.transport.discoveredPeers,
                app.syncEngine.stats,
            ) { tState, connected, discovered, eStats ->
                Tuple4(tState, connected, discovered, eStats)
            }.collect { (tState, connected, discovered, eStats) ->
                _uiState.update {
                    it.copy(
                        transportState = tState,
                        connectedPeers = connected,
                        discoveredPeers = discovered,
                        engineStats = eStats,
                    )
                }
            }
        }

        val domainFlow = app.syncEngine.stats.map { it.activeDomainTag }.distinctUntilChanged()

        viewModelScope.launch {
            domainFlow.flatMapLatest { app.repository.observeFrames(it) }
                .collect { rows -> _uiState.update { it.copy(frames = rows) } }
        }
        viewModelScope.launch {
            domainFlow.flatMapLatest { app.repository.observeOwnSos(it) }
                .collect { rows -> _uiState.update { it.copy(ownSosList = rows) } }
        }
        viewModelScope.launch {
            domainFlow.flatMapLatest { app.repository.observeAlerts(it) }
                .collect { rows -> _uiState.update { it.copy(verifiedAlerts = rows) } }
        }
        viewModelScope.launch {
            app.peerBlocklist.blockedPrefixes.collect { b -> _uiState.update { it.copy(blockedPrefixes = b) } }
        }
        viewModelScope.launch {
            app.peerBlocklist.roleLabel.collect { r -> _uiState.update { it.copy(roleLabel = r) } }
        }
    }

    private data class Tuple4<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)

    fun selectTab(index: Int) = _uiState.update { it.copy(selectedTab = index) }
    fun setDeveloperMode(enabled: Boolean) {
        if (!app.peerBlocklist.isDebugEnabled) return
        _uiState.update { it.copy(developerMode = enabled) }
    }
    fun onSosTypeChanged(t: SosType) = _uiState.update { it.copy(sosType = t) }
    fun onInjuryChanged(i: InjuryLevel) = _uiState.update { it.copy(injuryLevel = i) }
    fun onHeadcountChanged(n: Int) = _uiState.update { it.copy(headcount = n.coerceIn(1, 999)) }
    fun onDraftChanged(text: String) = _uiState.update { it.copy(draftText = text.take(500)) }
    fun onHopLimitChanged(hops: Int) = _uiState.update { it.copy(hopLimit = hops.coerceIn(1, MeshConstants.MAX_HOP_LIMIT)) }
    fun setPracticeMode(enabled: Boolean) {
        cancelPendingSos()
        app.syncEngine.setPracticeMode(enabled)
        _uiState.update {
            it.copy(
                statusNote = if (enabled) "Switched to PRACTICE mode (isolated)." else "Switched to LIVE mode.",
            )
        }
    }

    fun updateEnvironment(
        missingNearby: List<String>,
        missingNotif: Boolean,
        gmsAvailable: Boolean,
        bluetoothEnabled: Boolean,
    ) {
        val loc = SosLocationHelper.readLastKnown(app)
        _uiState.update {
            it.copy(
                missingNearbyPermissions = missingNearby,
                missingNotificationPermission = missingNotif,
                gmsAvailable = gmsAvailable,
                bluetoothEnabled = bluetoothEnabled,
                locationPreview = loc,
            )
        }
    }

    fun markPermissionDenied() = _uiState.update { it.copy(permissionDeniedOnce = true) }

    fun beginCancelWindow() {
        if (cancelTimerJob?.isActive == true || _uiState.value.isSealingSos) return
        cancelTimerJob = viewModelScope.launch {
            for (sec in 5 downTo 1) {
                _uiState.update { it.copy(cancelCountdownSec = sec) }
                delay(1000L)
            }
            _uiState.update { it.copy(cancelCountdownSec = null) }
            commitSosNow()
        }
    }

    fun cancelPendingSos() {
        cancelTimerJob?.cancel()
        cancelTimerJob = null
        _uiState.update { it.copy(cancelCountdownSec = null, statusNote = "SOS cancelled before sending.") }
    }

    fun sendIamSafe() {
        if (_uiState.value.isSealingSos || _uiState.value.cancelCountdownSec != null) return
        val freshLoc = SosLocationHelper.readLastKnown(app)
        _uiState.update { it.copy(isSealingSos = true, statusNote = "Saving your 'I am safe' message…") }
        viewModelScope.launch {
            try {
                app.syncEngine.createAndQueueSos(
                    sosType = SosType.SAFE,
                    injury = InjuryLevel.NONE,
                    headcount = _uiState.value.headcount,
                    text = "I am safe",
                    location = freshLoc,
                    hopLimit = _uiState.value.hopLimit,
                    actionCode = 4L,
                )
                _uiState.update {
                    it.copy(
                        isSealingSos = false,
                        statusNote = "Saved 'I am safe' message. It will pass to nearby phones when connected.",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isSealingSos = false, statusNote = "Could not save message: ${e.message}")
                }
            }
        }
    }

    private fun commitSosNow() {
        val snap = _uiState.value
        val freshLoc = SosLocationHelper.readLastKnown(app)
        _uiState.update { it.copy(isSealingSos = true, statusNote = "Preparing your protected SOS…") }
        viewModelScope.launch {
            try {
                val built = app.syncEngine.createAndQueueSos(
                    sosType = snap.sosType,
                    injury = snap.injuryLevel,
                    headcount = snap.headcount,
                    text = snap.draftText,
                    location = freshLoc,
                    hopLimit = snap.hopLimit,
                )
                val note = if (_uiState.value.developerMode) {
                    "Saved (${built.dedupHashHex.take(8)}, ${built.frameBytes.size} B, PoW ${built.powElapsedMs} ms)."
                } else {
                    "Your SOS is saved on this phone and will pass to nearby phones when connected."
                }
                _uiState.update {
                    it.copy(
                        isSealingSos = false,
                        draftText = "",
                        statusNote = note,
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isSealingSos = false, statusNote = "Could not save SOS: ${e.message}")
                }
            }
        }
    }

    // --- Debug-only verification actions (no-ops in release builds) ---

    fun setRoleLabel(role: String) = app.peerBlocklist.setRoleLabel(role)
    fun setPeerBlocked(prefix: String, blocked: Boolean) = app.peerBlocklist.setBlocked(prefix, blocked)
    fun clearBlocklist() = app.peerBlocklist.clear()
    fun setPauseAutoRotateForDebug(paused: Boolean) {
        if (app.peerBlocklist.isDebugEnabled) app.syncEngine.setDebugPauseAutoRotate(paused)
    }
    fun rotateRelayIdNow() = app.syncEngine.rotateRelayIdNow()

    fun injectWrongClockTest() {
        if (!app.peerBlocklist.isDebugEnabled) return
        viewModelScope.launch {
            val built = app.syncEngine.createAndQueueSos(
                sosType = SosType.OTHER,
                injury = InjuryLevel.UNKNOWN,
                headcount = 1,
                text = "[DEBUG 1970 CLOCK] Encrypted test SOS",
                location = null,
                hopLimit = _uiState.value.hopLimit,
                customCreatedAtSec = 86_400L,
            )
            _uiState.update { it.copy(statusNote = "Queued 1970 clock-skew SOS (${built.dedupHashHex.take(8)}).") }
        }
    }

    fun sendDebugVerifiedAlert() {
        if (!app.debugSigner.isAvailable) return
        viewModelScope.launch {
            val domain = app.syncEngine.stats.value.activeDomainTag
            val bytes = withContext(Dispatchers.Default) {
                app.debugSigner.buildTestAlert(app.crypto, domain, hopLimit = 5, seq = alertSeqCounter++)
            } ?: return@launch
            app.syncEngine.injectRawForVerification(bytes, "debug-alert-gen")
            _uiState.update { it.copy(statusNote = "Injected valid signed ALERT into pipeline.") }
        }
    }

    fun sendDebugSignedAck() {
        if (!app.debugSigner.isAvailable) return
        viewModelScope.launch {
            val domain = app.syncEngine.stats.value.activeDomainTag
            val token = app.repository.latestAckToken(domain)
            if (token == null) {
                _uiState.update { it.copy(statusNote = "Send an SOS first so there is an ack_token.") }
                return@launch
            }
            val bytes = withContext(Dispatchers.Default) {
                app.debugSigner.buildTestAck(app.crypto, domain, hopLimit = 5, ackTokenHex = token)
            } ?: return@launch
            app.syncEngine.injectRawForVerification(bytes, "debug-ack-gen")
            _uiState.update { it.copy(statusNote = "Injected signed ACK for latest SOS.") }
        }
    }

    fun injectDebugForgedAlert() {
        if (!app.debugSigner.isAvailable) return
        viewModelScope.launch {
            val domain = app.syncEngine.stats.value.activeDomainTag
            val bytes = withContext(Dispatchers.Default) {
                app.debugSigner.buildForgedAlert(app.crypto, domain, hopLimit = 5, seq = alertSeqCounter++)
            } ?: return@launch
            app.syncEngine.injectRawForVerification(bytes, "debug-forged-alert")
            _uiState.update { it.copy(statusNote = "Injected forged ALERT — check badSig counter incremented.") }
        }
    }

    fun injectDebugPracticeOnLive() {
        if (!app.debugSigner.isAvailable) return
        viewModelScope.launch {
            val bytes = withContext(Dispatchers.Default) {
                app.debugSigner.buildTestAlert(app.crypto, ResQMeshFrames.DOMAIN_PRACTICE, hopLimit = 5, seq = 999L)
            } ?: return@launch
            app.syncEngine.injectRawForVerification(bytes, "debug-practice-alert")
            _uiState.update { it.copy(statusNote = "Injected PRACTICE alert — check badDom if in LIVE mode.") }
        }
    }

    fun injectDebugBadPowSos() {
        if (!app.debugSigner.isAvailable) return
        viewModelScope.launch {
            val domain = app.syncEngine.stats.value.activeDomainTag
            val isPractice = domain == ResQMeshFrames.DOMAIN_PRACTICE
            val bytes = withContext(Dispatchers.Default) {
                val (encPub, _) = app.syncEngine.keyRingFor(isPractice).activeDistrictEncryptionKey(System.currentTimeMillis() / 1000L)
                val (devPub, devPriv) = app.keyVault.loadOrCreateDeviceKeyPair(isPractice)
                try {
                    app.debugSigner.buildBadPowSos(app.crypto, domain, encPub, devPub, devPriv)
                } finally {
                    devPriv.fill(0)
                }
            } ?: return@launch
            app.syncEngine.injectRawForVerification(bytes, "debug-bad-pow")
            _uiState.update { it.copy(statusNote = "Injected bad-PoW SOS — check badPow counter incremented.") }
        }
    }

    fun clearStorageForTest() {
        if (!app.peerBlocklist.isDebugEnabled) return
        viewModelScope.launch {
            app.repository.clearAllForTest()
            app.gatewayPrefs.resetSyncState()
            _uiState.update { it.copy(gatewayCursor = 0L, statusNote = "Cleared Room tables and metrics.") }
        }
    }

    fun saveGatewayUrl(raw: String) {
        if (!app.peerBlocklist.isDebugEnabled) return
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            app.gatewayPrefs.setBaseUrl("")
            GatewaySyncWorker.cancelAll(app)
            _uiState.update {
                it.copy(gatewayUrl = "", gatewayCursor = 0L, statusNote = "Gateway sync turned off.")
            }
            return
        }
        val normalized = GatewayUrlPolicy.normalizeBaseUrl(trimmed, allowDebugLocalHttp = BuildConfig.DEBUG)
        if (normalized == null) {
            _uiState.update {
                it.copy(
                    statusNote = "Invalid URL. Use https:// (or http://127.0.0.1 / localhost / 10.0.2.2 in debug builds).",
                )
            }
            return
        }
        app.gatewayPrefs.setBaseUrl(normalized)
        GatewaySyncWorker.schedulePeriodic(app)
        _uiState.update {
            it.copy(
                gatewayUrl = normalized,
                gatewayCursor = app.gatewayPrefs.getDownlinkCursor(),
                statusNote = "Saved gateway URL (periodic sync enabled while online).",
            )
        }
    }

    fun syncGatewayNow() {
        if (!app.peerBlocklist.isDebugEnabled || _uiState.value.gatewayBusy) return
        _uiState.update { it.copy(gatewayBusy = true, statusNote = "Syncing with gateway…") }
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) { GatewaySyncWorker.performSync(app) }
                val note = if (res.skippedReason != null) {
                    "Gateway sync skipped: ${res.skippedReason}"
                } else {
                    "Gateway sync done — up acc:${res.uploadedAccepted} dup:${res.uploadedDuplicates} rej:${res.uploadedRejected}, down:${res.downlinkInjected} (cursor ${res.nextCursor})."
                }
                _uiState.update {
                    it.copy(gatewayBusy = false, gatewayCursor = res.nextCursor, statusNote = note)
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(gatewayBusy = false, statusNote = "Gateway sync failed: ${e.message}")
                }
            }
        }
    }

    suspend fun buildCsvExport(): String = app.repository.exportMetricsCsv()
    suspend fun buildJsonExport(): String = app.repository.exportMetricsJson()

    class Factory(private val app: ResQMeshApp) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = MainViewModel(app) as T
    }
}
