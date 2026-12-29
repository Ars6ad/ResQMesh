package org.resqmesh.app.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.resqmesh.app.transport.MeshTransport
import org.resqmesh.app.transport.Phase1MessageCodec
import org.resqmesh.app.transport.RelayIdGenerator
import org.resqmesh.app.transport.TransportState

enum class MessageDirection {
    SENT,
    RECEIVED,
}

data class ChatEntry(
    val idHex: String,
    val direction: MessageDirection,
    val peerRelayId: String,
    val text: String,
    val byteCount: Int,
    val localTimeMs: Long,
    val senderTimeMs: Long,
    val sendNote: String? = null,
)

data class Phase1UiState(
    val transportState: TransportState = TransportState.Stopped,
    val relayId: String = "",
    val connectedPeers: Map<String, String> = emptyMap(),
    val draftText: String = "",
    val messages: List<ChatEntry> = emptyList(),
    val droppedFrames: Int = 0,
    val missingPermissions: List<String> = emptyList(),
    val permissionDeniedOnce: Boolean = false,
    val gmsAvailable: Boolean = true,
    val bluetoothEnabled: Boolean = true,
    val statusNote: String? = null,
)

class MainViewModel(
    private val transport: MeshTransport,
) : ViewModel() {

    private val _uiState = MutableStateFlow(Phase1UiState())
    val uiState: StateFlow<Phase1UiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            transport.state.collect { state ->
                _uiState.update { it.copy(transportState = state) }
            }
        }
        viewModelScope.launch {
            transport.connectedPeers.collect { peers ->
                _uiState.update { it.copy(connectedPeers = peers) }
            }
        }
        viewModelScope.launch {
            transport.incoming.collect { payload ->
                val decoded = Phase1MessageCodec.decode(payload.bytes)
                if (decoded == null) {
                    _uiState.update { it.copy(droppedFrames = it.droppedFrames + 1) }
                    return@collect
                }
                val entry = ChatEntry(
                    idHex = decoded.idHex,
                    direction = MessageDirection.RECEIVED,
                    peerRelayId = payload.fromRelayId,
                    text = decoded.text,
                    byteCount = payload.bytes.size,
                    localTimeMs = payload.receivedAtMs,
                    senderTimeMs = decoded.sentAtMs,
                )
                _uiState.update { it.copy(messages = listOf(entry) + it.messages) }
            }
        }
    }

    fun updateEnvironment(
        missingPermissions: List<String>,
        gmsAvailable: Boolean,
        bluetoothEnabled: Boolean,
    ) {
        _uiState.update {
            it.copy(
                missingPermissions = missingPermissions,
                gmsAvailable = gmsAvailable,
                bluetoothEnabled = bluetoothEnabled,
            )
        }
    }

    fun markPermissionDenied() {
        _uiState.update { it.copy(permissionDeniedOnce = true) }
    }

    fun onDraftChanged(text: String) {
        _uiState.update { it.copy(draftText = text.take(Phase1MessageCodec.MAX_TEXT_CHARS)) }
    }

    fun startLink() {
        val current = _uiState.value
        if (!current.gmsAvailable) {
            _uiState.update { it.copy(statusNote = "Google Play Services unavailable.") }
            return
        }
        if (current.missingPermissions.isNotEmpty()) {
            _uiState.update { it.copy(statusNote = "Grant nearby permissions first.") }
            return
        }
        if (!current.bluetoothEnabled) {
            _uiState.update { it.copy(statusNote = "Turn on Bluetooth first.") }
            return
        }
        val relayId = RelayIdGenerator.nextRelayId()
        _uiState.update { it.copy(relayId = relayId, statusNote = null) }
        transport.start(MeshTransport.SERVICE_ID_LIVE, relayId)
    }

    fun stopLink() {
        transport.stop()
        _uiState.update { it.copy(statusNote = null) }
    }

    fun sendMessage() {
        val snapshot = _uiState.value
        val text = snapshot.draftText.trim()
        if (text.isEmpty() || snapshot.connectedPeers.isEmpty()) return

        val msg = Phase1MessageCodec.newMessage(text)
        val encoded = try {
            Phase1MessageCodec.encode(msg)
        } catch (e: IllegalArgumentException) {
            _uiState.update { it.copy(statusNote = e.message) }
            return
        }

        _uiState.update { it.copy(draftText = "", statusNote = null) }

        viewModelScope.launch {
            var sentCount = 0
            val failures = mutableListOf<String>()
            for ((endpointId, relayId) in snapshot.connectedPeers) {
                val res = transport.send(endpointId, encoded)
                if (res.sent) {
                    sentCount++
                } else {
                    failures.add("$relayId: ${res.reason ?: "failed"}")
                }
            }
            val note = when {
                failures.isEmpty() -> "Sent to $sentCount peer(s)"
                else -> "Sent $sentCount, failed: ${failures.joinToString()}"
            }
            val entry = ChatEntry(
                idHex = msg.idHex,
                direction = MessageDirection.SENT,
                peerRelayId = snapshot.connectedPeers.values.joinToString(", "),
                text = msg.text,
                byteCount = encoded.size,
                localTimeMs = msg.sentAtMs,
                senderTimeMs = msg.sentAtMs,
                sendNote = note,
            )
            _uiState.update { it.copy(messages = listOf(entry) + it.messages) }
        }
    }

    override fun onCleared() {
        transport.stop()
        super.onCleared()
    }

    class Factory(private val transport: MeshTransport) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return MainViewModel(transport) as T
        }
    }
}
