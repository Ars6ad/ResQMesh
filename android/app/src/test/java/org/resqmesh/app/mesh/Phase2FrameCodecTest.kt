package org.resqmesh.app.mesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Phase2FrameCodecTest {

    @Test
    fun roundTripRelayFrameAndControlFrame() {
        val sos = Phase2FrameCodec.newTestFrame("Help — मदद / సహాయం", hopLimit = 3, isControl = false, nowSec = 1_766_970_123L)
        // created_at rounded down to 300s bucket; expires_at calculated from rounded created_at.
        assertEquals(0L, sos.createdAtSec % 300L)
        assertEquals(Phase2FrameCodec.DEFAULT_TTL_SEC, sos.expiresAtSec - sos.createdAtSec)

        val raw = Phase2FrameCodec.encode(sos)
        val decoded = Phase2FrameCodec.decode(raw) as? DecodedMeshPacket.RelayFrame
        assertNotNull(decoded)
        assertEquals(sos.text, decoded!!.frame.text)
        assertEquals(3, decoded.frame.hopLimit)
        assertEquals(false, decoded.frame.isControlFrame)

        val ctrl = Phase2FrameCodec.newTestFrame("Alert test", hopLimit = 4, isControl = true, nowSec = 1_766_970_123L)
        val decodedCtrl = Phase2FrameCodec.decode(Phase2FrameCodec.encode(ctrl)) as? DecodedMeshPacket.RelayFrame
        assertNotNull(decodedCtrl)
        assertTrue(decodedCtrl!!.frame.isControlFrame)
    }

    @Test
    fun dedupHashIgnoresHopLimitAndPowNonce() {
        val base = Phase2FrameCodec.newTestFrame("same content", hopLimit = 3, nowSec = 1_766_970_000L)
        val modifiedHopAndPow = base.copy(hopLimit = 1, powNonce = 999_999L)
        assertEquals(
            Phase2FrameCodec.dedupHashHex(base),
            Phase2FrameCodec.dedupHashHex(modifiedHopAndPow),
        )
    }

    @Test
    fun dedupHashChangesWhenPayloadOrHeaderChanges() {
        val base = Phase2FrameCodec.newTestFrame("msg A", hopLimit = 3, nowSec = 1_766_970_000L)
        val diffText = base.copy(payload = "msg B".toByteArray(Charsets.UTF_8))
        val diffCreated = base.copy(createdAtSec = base.createdAtSec + 300L)
        val diffMsgId = base.copy(msgId = base.msgId.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() })

        val h0 = Phase2FrameCodec.dedupHashHex(base)
        assertNotEquals(h0, Phase2FrameCodec.dedupHashHex(diffText))
        assertNotEquals(h0, Phase2FrameCodec.dedupHashHex(diffCreated))
        assertNotEquals(h0, Phase2FrameCodec.dedupHashHex(diffMsgId))
    }

    @Test
    fun syncSummaryRequestAndReceiptRoundTrip() {
        val h1 = Phase2TempSha256Hasher.hashHex("a".toByteArray())
        val h2 = Phase2TempSha256Hasher.hashHex("b".toByteArray())

        val summary = Phase2FrameCodec.decode(Phase2FrameCodec.encodeSyncSummary(listOf(h1, h2)))
        assertEquals(listOf(h1, h2), (summary as DecodedMeshPacket.SyncSummary).hashes)

        val request = Phase2FrameCodec.decode(Phase2FrameCodec.encodeSyncRequest(listOf(h2)))
        assertEquals(listOf(h2), (request as DecodedMeshPacket.SyncRequest).hashes)

        val receipt = Phase2FrameCodec.decode(Phase2FrameCodec.encodeReceipt(h1))
        assertEquals(h1, (receipt as DecodedMeshPacket.Receipt).dedupHashHex)
    }

    @Test
    fun rejectsWrongDomainVersionAndOversized() {
        val raw = Phase2FrameCodec.encode(Phase2FrameCodec.newTestFrame("x"))
        assertNull(Phase2FrameCodec.decode(raw, expectedDomainTag = MeshConstants.DOMAIN_PRACTICE))

        val badVer = raw.copyOf().also { it[0] = 0x7F }
        assertNull(Phase2FrameCodec.decode(badVer))

        val oversized = ByteArray(MeshConstants.MAX_FRAME_BYTES + 1)
        assertNull(Phase2FrameCodec.decode(oversized))
    }
}
