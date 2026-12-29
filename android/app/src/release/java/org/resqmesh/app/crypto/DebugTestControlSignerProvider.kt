package org.resqmesh.app.crypto

/**
 * RELEASE no-op: guarantees NO test signing seeds ever exist in release APKs.
 */
object DebugTestControlSignerProvider {
    fun get(): DebugTestControlSigner = NoOpDebugTestControlSigner
}

private object NoOpDebugTestControlSigner : DebugTestControlSigner {
    override val isAvailable: Boolean = false
    override fun buildTestAlert(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, seq: Long): ByteArray? = null
    override fun buildForgedAlert(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, seq: Long): ByteArray? = null
    override fun buildTestAck(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, ackTokenHex: String): ByteArray? = null
    override fun buildBadPowSos(
        crypto: CryptoProvider,
        domainTag: Int,
        districtEncPub: ByteArray,
        devicePub32: ByteArray,
        devicePriv64: ByteArray,
    ): ByteArray? = null
}
