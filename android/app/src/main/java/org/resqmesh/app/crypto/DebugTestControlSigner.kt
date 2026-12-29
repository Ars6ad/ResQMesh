package org.resqmesh.app.crypto

import org.resqmesh.app.protocol.AlertSeverity
import org.resqmesh.app.protocol.ResQMeshFrames

/**
 * DEBUG-ONLY synthetic signer for testing signed ALERT/ACK verification and forged/PRACTICE
 * rejection on two phones without needing a backend server yet (Phase 4).
 *
 * The release source set ships a strict no-op stub — NO private keys ever enter release APKs.
 */
interface DebugTestControlSigner {
    val isAvailable: Boolean
    fun buildTestAlert(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, seq: Long): ByteArray?
    fun buildForgedAlert(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, seq: Long): ByteArray?
    fun buildTestAck(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, ackTokenHex: String): ByteArray?
    fun buildBadPowSos(
        crypto: CryptoProvider,
        domainTag: Int,
        districtEncPub: ByteArray,
        devicePub32: ByteArray,
        devicePriv64: ByteArray,
    ): ByteArray?
}
