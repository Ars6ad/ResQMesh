package org.resqmesh.app.service

import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.resqmesh.app.crypto.AndroidKeystoreKeyVault
import org.resqmesh.app.crypto.CryptoProvider
import org.resqmesh.app.crypto.CryptoUtil
import org.resqmesh.app.mesh.BatteryPolicy
import org.resqmesh.app.mesh.DutyTier
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.mesh.RateLimiter
import org.resqmesh.app.mesh.RelayIdRotator
import org.resqmesh.app.mesh.RelayPolicy
import org.resqmesh.app.protocol.DomainKeyRing
import org.resqmesh.app.protocol.InjuryLevel
import org.resqmesh.app.protocol.ResQMeshFrames
import org.resqmesh.app.protocol.SosLocation
import org.resqmesh.app.protocol.SosType
import org.resqmesh.app.storage.RelayRepository
import org.resqmesh.app.transport.IncomingPayload
import org.resqmesh.app.transport.MeshTransport
import org.resqmesh.app.transport.RelayIdGenerator

data class EngineStats(
    val activeRelayId: String = "",
    val nextRotateAtMs: Long = 0L,
    val dutyTier: DutyTier = DutyTier.NORMAL,
    val batteryPct: Int = 100,
    val isCharging: Boolean = false,
    val running: Boolean = false,
    val isPracticeMode: Boolean = false,
    val pauseAutoRotateForDebug: Boolean = false,
    val keystoreHardwareBacked: Boolean = false,
    val lastPowMs: Long? = null,
    val droppedMalformed: Int = 0,
    val droppedBadDomain: Int = 0,
    val droppedBadPow: Int = 0,
    val droppedBadSig: Int = 0,
    val droppedHopZero: Int = 0,
    val droppedRateLimited: Int = 0,
    val droppedDuplicates: Int = 0,
) {
    val activeDomainTag: Int
        get() = if (isPracticeMode) ResQMeshFrames.DOMAIN_PRACTICE else ResQMeshFrames.DOMAIN_LIVE
}

/**
 * Phase 3 sync engine:
 * - Hard LIVE vs PRACTICE isolation (separate domain_tag, SERVICE_ID, key ring, device keypair, DB filter).
 * - SOSFrame validation: fixed header -> domain -> hop -> PoW over sealed packet (zero CBOR parse) -> dedup -> store.
 * - ControlFrame validation: fixed header -> domain -> key_id lookup -> Ed25519 verify BEFORE CBOR parse -> seq -> store.
 */
class MeshSyncEngine(
    private val transport: MeshTransport,
    private val repository: RelayRepository,
    private val crypto: CryptoProvider,
    private val keyVault: AndroidKeystoreKeyVault,
    private val liveKeyRing: DomainKeyRing,
    private val practiceKeyRing: DomainKeyRing,
    private val rateLimiter: RateLimiter,
    private val rotator: RelayIdRotator,
    private val scope: CoroutineScope,
    private val readBattery: () -> Pair<Int, Boolean>,
) {
    private val _stats = MutableStateFlow(EngineStats())
    val stats: StateFlow<EngineStats> = _stats.asStateFlow()

    private var collectorsJob: Job? = null
    private var maintenanceJob: Job? = null
    private var knownPeers: Map<String, String> = emptyMap()

    @Volatile
    private var isRunning: Boolean = false

    fun keyRingFor(isPractice: Boolean): DomainKeyRing =
        if (isPractice) practiceKeyRing else liveKeyRing

    fun activeServiceId(isPractice: Boolean = _stats.value.isPracticeMode): String =
        if (isPractice) MeshTransport.SERVICE_ID_PRACTICE else MeshTransport.SERVICE_ID_LIVE

    fun setPracticeMode(enabled: Boolean) {
        if (_stats.value.isPracticeMode == enabled) return
        val wasRunning = isRunning
        if (wasRunning) stop()
        _stats.update { it.copy(isPracticeMode = enabled) }
        if (wasRunning) start()
    }

    fun start() {
        if (isRunning) return
        isRunning = true

        val isPractice = _stats.value.isPracticeMode
        val initialRelayId = RelayIdGenerator.nextRelayId()
        rotator.scheduleNext()
        val (batteryPct, charging) = readBattery()
        val hwBacked = keyVault.isHardwareBacked()
        _stats.update {
            it.copy(
                activeRelayId = initialRelayId,
                nextRotateAtMs = rotator.nextRotateAtMs,
                dutyTier = BatteryPolicy.tierFor(batteryPct, charging),
                batteryPct = batteryPct,
                isCharging = charging,
                running = true,
                keystoreHardwareBacked = hwBacked,
            )
        }
        transport.start(activeServiceId(isPractice), initialRelayId)

        scope.launch {
            repository.recordMetric(
                eventType = "BATTERY_SAMPLE",
                detail = "engine_start;practice=$isPractice;hw_keystore=$hwBacked;charging=$charging",
                elapsedMs = SystemClock.elapsedRealtime(),
            )
        }

        collectorsJob = scope.launch {
            launch {
                transport.connectedPeers.collect { peers ->
                    val newlyConnected = peers.keys - knownPeers.keys
                    knownPeers = peers
                    for (endpointId in newlyConnected) {
                        sendSyncSummary(endpointId)
                    }
                }
            }
            launch {
                transport.incoming.collect { payload ->
                    handleIncoming(payload)
                }
            }
        }

        maintenanceJob = scope.launch {
            var lastBatterySampleMs = System.currentTimeMillis()
            while (isActive && isRunning) {
                delay(15_000L)
                val nowMs = System.currentTimeMillis()
                val (pct, chg) = readBattery()
                val tier = BatteryPolicy.tierFor(pct, chg)
                _stats.update { it.copy(batteryPct = pct, isCharging = chg, dutyTier = tier) }

                if (nowMs - lastBatterySampleMs >= MeshConstants.BATTERY_SAMPLE_INTERVAL_MS) {
                    lastBatterySampleMs = nowMs
                    repository.recordMetric(
                        eventType = "BATTERY_SAMPLE",
                        detail = "periodic;charging=$chg;tier=${tier.name}",
                        elapsedMs = SystemClock.elapsedRealtime(),
                    )
                }

                if (!_stats.value.pauseAutoRotateForDebug &&
                    rotator.shouldRotate(nowMs, transferActive = transport.isTransferActive)
                ) {
                    performRelayIdRotation(nowMs)
                }

                for (endpointId in knownPeers.keys) {
                    sendSyncSummary(endpointId)
                }
            }
        }
    }

    fun stop() {
        if (!isRunning) return
        isRunning = false
        collectorsJob?.cancel()
        maintenanceJob?.cancel()
        collectorsJob = null
        maintenanceJob = null
        transport.stop()
        knownPeers = emptyMap()
        val (pct, chg) = readBattery()
        scope.launch {
            repository.recordMetric(
                eventType = "BATTERY_SAMPLE",
                detail = "engine_stop;charging=$chg",
                elapsedMs = SystemClock.elapsedRealtime(),
            )
        }
        _stats.update { it.copy(running = false, batteryPct = pct, isCharging = chg) }
    }

    fun setDebugPauseAutoRotate(paused: Boolean) {
        _stats.update { it.copy(pauseAutoRotateForDebug = paused) }
    }

    fun rotateRelayIdNow() {
        if (!isRunning) return
        scope.launch { performRelayIdRotation(System.currentTimeMillis()) }
    }

    /**
     * Seals, signs (Android Keystore-wrapped device Ed25519 key), computes PoW off the main thread,
     * saves locally (status 1: Saved), and advertises to connected peers.
     */
    suspend fun createAndQueueSos(
        sosType: SosType,
        injury: InjuryLevel,
        headcount: Int,
        text: String,
        location: SosLocation?,
        hopLimit: Int = MeshConstants.MVP_DEFAULT_HOP_LIMIT,
        customCreatedAtSec: Long? = null,
        actionCode: Long = 1L,
        seq: Long = 1L,
        padToBucket: Boolean = true,
    ): ResQMeshFrames.BuiltSos = withContext(Dispatchers.Default) {
        val isPractice = _stats.value.isPracticeMode
        val domainTag = _stats.value.activeDomainTag
        val ring = keyRingFor(isPractice)
        val nowSec = customCreatedAtSec ?: (System.currentTimeMillis() / 1000L)
        val (encPub, staleKeyset) = ring.activeDistrictEncryptionKey(nowSec)
        val (devPub, devPriv) = keyVault.loadOrCreateDeviceKeyPair(isPractice)

        val built = try {
            ResQMeshFrames.buildSosFrame(
                crypto = crypto,
                domainTag = domainTag,
                hopLimit = hopLimit,
                districtX25519Pub = encPub,
                devicePub32 = devPub,
                devicePriv64 = devPriv,
                sosType = sosType,
                injury = injury,
                headcount = headcount,
                text = text,
                location = location,
                nowEpochSec = nowSec,
                clockUncertain = customCreatedAtSec != null,
                staleKeyset = staleKeyset,
                roundTimestamp = customCreatedAtSec == null,
                seq = seq,
                actionCode = actionCode,
                padToBucket = padToBucket,
            )
        } finally {
            devPriv.fill(0)
        }

        _stats.update { it.copy(lastPowMs = built.powElapsedMs) }
        repository.storeOwnSos(
            domainTag = domainTag,
            built = built,
            hopLimit = hopLimit,
            sosTypeCode = sosType.code,
            injuryCode = injury.code,
            headcount = headcount,
            textNote = text.trim().take(500),
            locationSummary = location?.summary() ?: "No GPS fix",
            nowMs = System.currentTimeMillis(),
            elapsedMs = SystemClock.elapsedRealtime(),
        )
        if (isRunning && knownPeers.isNotEmpty()) {
            for (endpointId in knownPeers.keys) sendSyncSummary(endpointId)
        }
        built
    }

    /**
     * Feeds an encoded raw frame through the EXACT same untrusted ingress validation pipeline
     * used for frames arriving from Nearby Connections (used by debug attack self-tests!).
     */
    suspend fun injectRawForVerification(bytes: ByteArray, fromLabel: String = "debug-inject") {
        handleIncoming(
            IncomingPayload(
                fromEndpointId = "",
                fromRelayId = fromLabel,
                bytes = bytes,
                receivedAtMs = System.currentTimeMillis(),
            ),
        )
    }

    private suspend fun performRelayIdRotation(nowMs: Long) {
        val newId = RelayIdGenerator.nextRelayId()
        rotator.scheduleNext(nowMs)
        transport.start(activeServiceId(), newId)
        _stats.update { it.copy(activeRelayId = newId, nextRotateAtMs = rotator.nextRotateAtMs) }
        repository.recordMetric(
            eventType = "RELAY_ID_ROTATED",
            peerRelayId = newId,
            detail = "next_ms=${rotator.nextRotateAtMs}",
            nowMs = nowMs,
            elapsedMs = SystemClock.elapsedRealtime(),
        )
    }

    private suspend fun sendSyncSummary(endpointId: String) {
        if (endpointId.isEmpty()) return
        val domain = _stats.value.activeDomainTag
        val hashes = repository.getSummaryHashes(domain)
        if (hashes.isEmpty()) return
        transport.send(endpointId, ResQMeshFrames.encodeSyncSummary(hashes, domain))
    }

    private suspend fun handleIncoming(payload: IncomingPayload) {
        val bytes = payload.bytes
        val nowMs = payload.receivedAtMs
        val elapsedMs = SystemClock.elapsedRealtime()
        val expectedDomain = _stats.value.activeDomainTag

        if (bytes.size < 3 || bytes.size > ResQMeshFrames.MAX_FRAME_BYTES) {
            recordDrop("DROPPED_MALFORMED", payload.fromRelayId, "size=${bytes.size}", nowMs, elapsedMs) {
                it.copy(droppedMalformed = it.droppedMalformed + 1)
            }
            return
        }
        val version = bytes[0].toInt() and 0xFF
        val domain = bytes[1].toInt() and 0xFF
        val type = bytes[2].toInt() and 0xFF
        if (version != ResQMeshFrames.PROTOCOL_VERSION) {
            recordDrop("DROPPED_MALFORMED", payload.fromRelayId, "unknown_ver=$version", nowMs, elapsedMs) {
                it.copy(droppedMalformed = it.droppedMalformed + 1)
            }
            return
        }
        if (domain != expectedDomain) {
            recordDrop("DROPPED_BAD_DOMAIN", payload.fromRelayId, "got=$domain;exp=$expectedDomain", nowMs, elapsedMs) {
                it.copy(droppedBadDomain = it.droppedBadDomain + 1)
            }
            return
        }

        when (type) {
            ResQMeshFrames.FRAME_SYNC_SUMMARY -> {
                val hashes = ResQMeshFrames.decodeHashList(bytes) ?: return
                val missing = repository.missingHashes(expectedDomain, hashes)
                    .take(MeshConstants.ENCOUNTER_MAX_FRAMES)
                if (missing.isNotEmpty() && payload.fromEndpointId.isNotEmpty()) {
                    transport.send(payload.fromEndpointId, ResQMeshFrames.encodeSyncRequest(missing, expectedDomain))
                }
            }

            ResQMeshFrames.FRAME_SYNC_REQUEST -> {
                val hashes = ResQMeshFrames.decodeHashList(bytes) ?: return
                val frames = repository.getForwardable(expectedDomain, hashes)
                for (entity in frames) {
                    if (payload.fromEndpointId.isNotEmpty()) {
                        val res = transport.send(payload.fromEndpointId, entity.rawBytes)
                        if (res.sent) {
                            repository.recordMetric(
                                eventType = "SENT_TO_PEER",
                                dedupHash = entity.dedupHash,
                                hopLimitRemaining = entity.hopLimit,
                                peerRelayId = payload.fromRelayId,
                                detail = "bytes=${entity.byteSize}",
                                elapsedMs = SystemClock.elapsedRealtime(),
                            )
                        }
                    }
                }
            }

            ResQMeshFrames.FRAME_RECEIPT -> {
                if (bytes.size != 35) return
                val hashHex = CryptoUtil.toHex(bytes.copyOfRange(3, 35))
                repository.markReceiptReceived(hashHex, payload.fromRelayId, nowMs, elapsedMs)
            }

            ResQMeshFrames.FRAME_SOS -> handleIncomingSos(payload, expectedDomain, nowMs, elapsedMs)

            ResQMeshFrames.FRAME_ALERT, ResQMeshFrames.FRAME_ACK, ResQMeshFrames.FRAME_KEYSET ->
                handleIncomingControl(payload, expectedDomain, type, nowMs, elapsedMs)

            else -> {
                recordDrop("DROPPED_MALFORMED", payload.fromRelayId, "unknown_type=$type", nowMs, elapsedMs) {
                    it.copy(droppedMalformed = it.droppedMalformed + 1)
                }
            }
        }
    }

    private suspend fun handleIncomingSos(
        payload: IncomingPayload,
        expectedDomain: Int,
        nowMs: Long,
        elapsedMs: Long,
    ) {
        val raw = payload.bytes
        if (raw.size < ResQMeshFrames.SOS_OVERHEAD + ResQMeshFrames.SEALED_BOX_OVERHEAD) {
            recordDrop("DROPPED_MALFORMED", payload.fromRelayId, "sos_short", nowMs, elapsedMs) {
                it.copy(droppedMalformed = it.droppedMalformed + 1)
            }
            return
        }
        val incomingHop = raw[3].toInt() and 0xFF
        val nextHop = RelayPolicy.clampAndDecrementHop(incomingHop)
        if (nextHop == null) {
            recordDrop("DROPPED_HOP0", payload.fromRelayId, "hop=$incomingHop", nowMs, elapsedMs) {
                it.copy(droppedHopZero = it.droppedHopZero + 1)
            }
            return
        }

        // Fixed-header + PoW verification over sealed packet (ZERO CBOR parse!)
        val parsed = ResQMeshFrames.parseAndVerifySosHeader(crypto, raw, expectedDomain).getOrElse { err ->
            recordDrop("DROPPED_BAD_POW", payload.fromRelayId, err.message ?: "pow_fail", nowMs, elapsedMs) {
                it.copy(droppedBadPow = it.droppedBadPow + 1)
            }
            return
        }

        // Dedup by unchanging-fields hash (excludes hop_limit & pow_nonce).
        if (repository.exists(parsed.dedupHashHex)) {
            recordDrop("DROPPED_DUP", payload.fromRelayId, "sos_dup", nowMs, elapsedMs) {
                it.copy(droppedDuplicates = it.droppedDuplicates + 1)
            }
            if (payload.fromEndpointId.isNotEmpty()) {
                transport.send(payload.fromEndpointId, ResQMeshFrames.encodeReceipt(parsed.dedupHashHex, expectedDomain))
            }
            return
        }

        // Rate limit AFTER cheap PoW/dedup checks.
        if (!rateLimiter.tryAcceptFrame(payload.fromRelayId, raw.size, isControlFrame = false)) {
            recordDrop("DROPPED_RATE", payload.fromRelayId, "bytes=${raw.size}", nowMs, elapsedMs) {
                it.copy(droppedRateLimited = it.droppedRateLimited + 1)
            }
            return
        }

        val res = repository.storeIncomingRelayFrame(
            domainTag = expectedDomain,
            frameType = ResQMeshFrames.FRAME_SOS,
            dedupHashHex = parsed.dedupHashHex,
            msgIdHex = CryptoUtil.toHex(parsed.msgId),
            incomingHop = incomingHop,
            newHopLimit = nextHop,
            createdAtSec = parsed.createdAtSec,
            expiresAtSec = parsed.expiresAtSec,
            rawBytes = raw,
            textPreview = "Encrypted SOS (unreadable by relays)",
            fromRelayId = payload.fromRelayId,
            nowMs = nowMs,
            elapsedMs = elapsedMs,
        )
        if ((res.inserted || res.duplicate) && payload.fromEndpointId.isNotEmpty()) {
            transport.send(payload.fromEndpointId, ResQMeshFrames.encodeReceipt(res.dedupHash, expectedDomain))
        }
        if (res.inserted && nextHop > 0) {
            knownPeers.keys.filter { it != payload.fromEndpointId }.forEach { sendSyncSummary(it) }
        }
    }

    private suspend fun handleIncomingControl(
        payload: IncomingPayload,
        expectedDomain: Int,
        frameType: Int,
        nowMs: Long,
        elapsedMs: Long,
    ) {
        val raw = payload.bytes
        if (raw.size < ResQMeshFrames.CTRL_OVERHEAD + 1) {
            recordDrop("DROPPED_MALFORMED", payload.fromRelayId, "ctrl_short", nowMs, elapsedMs) {
                it.copy(droppedMalformed = it.droppedMalformed + 1)
            }
            return
        }
        val incomingHop = raw[3].toInt() and 0xFF
        val nextHop = RelayPolicy.clampAndDecrementHop(incomingHop)
        if (nextHop == null) {
            recordDrop("DROPPED_HOP0", payload.fromRelayId, "ctrl_hop=$incomingHop", nowMs, elapsedMs) {
                it.copy(droppedHopZero = it.droppedHopZero + 1)
            }
            return
        }

        val ring = keyRingFor(expectedDomain == ResQMeshFrames.DOMAIN_PRACTICE)
        val trustedKeys = if (frameType == ResQMeshFrames.FRAME_KEYSET) {
            ring.rootKeysMap
        } else {
            ring.trustedDistrictSigningKeys()
        }

        // Verify key_id + Ed25519 signature BEFORE decoding CBOR!
        val parsed = ResQMeshFrames.parseAndVerifyControlFrame(crypto, raw, expectedDomain, trustedKeys)
            .getOrElse { err ->
                recordDrop("DROPPED_BAD_SIG", payload.fromRelayId, err.message ?: "sig_fail", nowMs, elapsedMs) {
                    it.copy(droppedBadSig = it.droppedBadSig + 1)
                }
                return
            }

        var preview = "Verified ControlFrame"
        var msgIdHex = ""
        var createdSec = nowMs / 1000L
        var expiresSec = createdSec + 3600L

        when (frameType) {
            ResQMeshFrames.FRAME_KEYSET -> {
                val ks = ResQMeshFrames.decodeKeyset(parsed) ?: return
                msgIdHex = ks.msgIdHex
                createdSec = ks.issuedAtSec
                expiresSec = ks.expiresAtSec
                val updated = ring.applyKeyset(ks)
                preview = "Verified KEYSET seq=${ks.keysetSeq}" + if (updated) " (applied)" else " (old/dup)"
            }

            ResQMeshFrames.FRAME_ALERT -> {
                val alert = ResQMeshFrames.decodeAlert(parsed) ?: return
                msgIdHex = alert.msgIdHex
                createdSec = alert.createdAtSec
                expiresSec = alert.expiresAtSec
                preview = "Verified ALERT [${alert.severity.label}]: ${alert.title}"
                repository.saveVerifiedAlert(expectedDomain, parsed.dedupHashHex, alert, nowMs)
            }

            ResQMeshFrames.FRAME_ACK -> {
                val ack = ResQMeshFrames.decodeAck(parsed) ?: return
                msgIdHex = ack.msgIdHex
                createdSec = ack.issuedAtSec
                expiresSec = ack.expiresAtSec
                val matched = repository.applySignedAck(expectedDomain, ack)
                preview = "Verified ACK (${ack.status.label})" + if (matched > 0) " — matched my SOS!" else ""
            }
        }

        val res = repository.storeIncomingRelayFrame(
            domainTag = expectedDomain,
            frameType = frameType,
            dedupHashHex = parsed.dedupHashHex,
            msgIdHex = msgIdHex,
            incomingHop = incomingHop,
            newHopLimit = nextHop,
            createdAtSec = createdSec,
            expiresAtSec = expiresSec,
            rawBytes = raw,
            textPreview = preview,
            fromRelayId = payload.fromRelayId,
            nowMs = nowMs,
            elapsedMs = elapsedMs,
        )
        if ((res.inserted || res.duplicate) && payload.fromEndpointId.isNotEmpty()) {
            transport.send(payload.fromEndpointId, ResQMeshFrames.encodeReceipt(res.dedupHash, expectedDomain))
        }
        if (res.inserted && nextHop > 0) {
            knownPeers.keys.filter { it != payload.fromEndpointId }.forEach { sendSyncSummary(it) }
        }
    }

    private suspend fun recordDrop(
        eventType: String,
        peerRelayId: String,
        detail: String,
        nowMs: Long,
        elapsedMs: Long,
        updateStats: (EngineStats) -> EngineStats,
    ) {
        _stats.update(updateStats)
        repository.recordMetric(eventType, peerRelayId = peerRelayId, detail = detail, nowMs = nowMs, elapsedMs = elapsedMs)
    }
}
