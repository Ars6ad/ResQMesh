package org.resqmesh.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.resqmesh.app.gateway.GatewaySyncPlanner
import org.resqmesh.app.gateway.GatewayUrlPolicy
import org.resqmesh.app.protocol.ResQMeshFrames

class GatewayConfigTest {

    @Test
    fun httpsAcceptedAndTrailingSlashTrimmed() {
        assertEquals(
            "https://api.resqmesh.example",
            GatewayUrlPolicy.normalizeBaseUrl("  https://api.resqmesh.example/  ", allowDebugLocalHttp = false),
        )
        assertEquals(
            "https://api.resqmesh.example/v1",
            GatewayUrlPolicy.normalizeBaseUrl("https://api.resqmesh.example/v1/", allowDebugLocalHttp = true),
        )
    }

    @Test
    fun httpStrictlyBlockedInReleaseAndNonLoopbackHosts() {
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("http://api.resqmesh.example", allowDebugLocalHttp = true))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("http://192.168.1.10:8000", allowDebugLocalHttp = true))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("http://127.0.0.1:8000", allowDebugLocalHttp = false))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("http://localhost:8000", allowDebugLocalHttp = false))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("http://10.0.2.2:8000", allowDebugLocalHttp = false))
    }

    @Test
    fun debugAllowsLocalLoopbackAndEmulatorOnly() {
        assertEquals(
            "http://127.0.0.1:8000",
            GatewayUrlPolicy.normalizeBaseUrl("http://127.0.0.1:8000/", allowDebugLocalHttp = true),
        )
        assertEquals(
            "http://10.0.2.2:8000",
            GatewayUrlPolicy.normalizeBaseUrl("http://10.0.2.2:8000", allowDebugLocalHttp = true),
        )
        assertEquals(
            "http://localhost:8000",
            GatewayUrlPolicy.normalizeBaseUrl("http://localhost:8000", allowDebugLocalHttp = true),
        )
    }

    @Test
    fun malformedUrlsAndCredentialsRejected() {
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("", allowDebugLocalHttp = true))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("ftp://api.example.com", allowDebugLocalHttp = true))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("https://user:pass@api.example.com", allowDebugLocalHttp = true))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("https://api.example.com?foo=bar", allowDebugLocalHttp = true))
        assertNull(GatewayUrlPolicy.normalizeBaseUrl("https://api.example.com#frag", allowDebugLocalHttp = true))
    }

    @Test
    fun practiceFramesNeverSelectedForGatewayUpload() {
        assertTrue(GatewayUrlPolicy.isDomainAllowedForGateway(ResQMeshFrames.DOMAIN_LIVE))
        assertFalse(GatewayUrlPolicy.isDomainAllowedForGateway(ResQMeshFrames.DOMAIN_PRACTICE))
        assertFalse(GatewayUrlPolicy.isDomainAllowedForGateway(0x99))

        val candidates = listOf(
            ResQMeshFrames.DOMAIN_PRACTICE to "practice_hash_1",
            ResQMeshFrames.DOMAIN_LIVE to "live_already_up",
            ResQMeshFrames.DOMAIN_LIVE to "live_new_1",
            0x09 to "unknown_domain",
            ResQMeshFrames.DOMAIN_LIVE to "live_new_2",
        )
        val selected = GatewaySyncPlanner.selectUploadCandidates(
            frames = candidates,
            alreadyUploaded = setOf("live_already_up"),
            maxBatch = 50,
        )
        assertEquals(listOf("live_new_1", "live_new_2"), selected)
    }
}
