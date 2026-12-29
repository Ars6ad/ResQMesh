package org.resqmesh.app.gateway

import android.content.Context
import android.os.SystemClock
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.resqmesh.app.BuildConfig
import org.resqmesh.app.ResQMeshApp
import org.resqmesh.app.protocol.ResQMeshFrames
import java.util.concurrent.TimeUnit

data class GatewaySyncSummary(
    val uploadedAccepted: Int,
    val uploadedDuplicates: Int,
    val uploadedRejected: Int,
    val downlinkInjected: Int,
    val nextCursor: Long,
    val skippedReason: String? = null,
)

/**
 * Pure filter helper so unit tests can confirm PRACTICE frames are NEVER uploaded
 * and already-uploaded frames are skipped cleanly.
 */
object GatewaySyncPlanner {
    fun selectUploadCandidates(
        frames: List<Pair<Int, String>>, // (domainTag, dedupHash)
        alreadyUploaded: Set<String>,
        maxBatch: Int = GatewayUrlPolicy.MAX_UPLOAD_BATCH,
    ): List<String> {
        return frames
            .asSequence()
            .filter { (domainTag, _) -> GatewayUrlPolicy.isDomainAllowedForGateway(domainTag) }
            .map { (_, dedupHash) -> dedupHash }
            .filter { it !in alreadyUploaded }
            .take(maxBatch)
            .toList()
    }
}

/**
 * WorkManager worker that syncs queued LIVE SOSFrames up to the backend and pulls signed
 * ControlFrames (ALERT / ACK / KEYSET) down.
 *
 * Security & honesty invariants:
 * - Backend is treated as UNTRUSTED: every downloaded ControlFrame passes through
 *   MeshSyncEngine.injectRawForVerification() (Ed25519 signature + domain_tag + key_id check).
 * - Uploading an SOS NEVER advances OwnSosStatus to "Received by control room";
 *   only a verified signed ACK returned via downlink (or mesh) does that.
 * - PRACTICE frames are never uploaded, and downlink is skipped while Practice Mode is active.
 */
class GatewaySyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as ResQMeshApp
        return try {
            performSync(app)
            Result.success()
        } catch (_: Exception) {
            if (runAttemptCount < 3) Result.retry() else Result.failure()
        }
    }

    companion object {
        private const val PERIODIC_WORK_NAME = "resqmesh_gateway_periodic_sync"
        private const val IMMEDIATE_WORK_NAME = "resqmesh_gateway_immediate_sync"

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = PeriodicWorkRequestBuilder<GatewaySyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request,
            )
        }

        fun enqueueNow(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = OneTimeWorkRequestBuilder<GatewaySyncWorker>()
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                IMMEDIATE_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request,
            )
        }

        fun cancelAll(context: Context) {
            val wm = WorkManager.getInstance(context)
            wm.cancelUniqueWork(PERIODIC_WORK_NAME)
            wm.cancelUniqueWork(IMMEDIATE_WORK_NAME)
        }

        suspend fun performSync(app: ResQMeshApp): GatewaySyncSummary {
            val baseUrl = GatewayUrlPolicy.normalizeBaseUrl(
                app.gatewayPrefs.getBaseUrl(),
                allowDebugLocalHttp = BuildConfig.DEBUG,
            ) ?: return GatewaySyncSummary(0, 0, 0, 0, app.gatewayPrefs.getDownlinkCursor(), "no_valid_url")

            // Never mix LIVE downlink into an active PRACTICE view (would drop as badDom).
            if (app.syncEngine.stats.value.isPracticeMode) {
                return GatewaySyncSummary(0, 0, 0, 0, app.gatewayPrefs.getDownlinkCursor(), "practice_mode_active")
            }

            val client = GatewayClient()
            val liveCandidates = app.repository.getLiveSosForGateway(limit = 200)
            val alreadyUploaded = app.gatewayPrefs.getUploadedHashes()
            val uploadIds = GatewaySyncPlanner.selectUploadCandidates(
                frames = liveCandidates.map { it.domainTag to it.dedupHash },
                alreadyUploaded = alreadyUploaded,
                maxBatch = GatewayUrlPolicy.MAX_UPLOAD_BATCH,
            ).toSet()
            val toUpload = liveCandidates.filter {
                it.domainTag == ResQMeshFrames.DOMAIN_LIVE && it.dedupHash in uploadIds
            }

            var accepted = 0
            var duplicates = 0
            var rejected = 0
            if (toUpload.isNotEmpty()) {
                val res = client.uploadBatch(baseUrl, toUpload.map { it.rawBytes })
                accepted = res.accepted
                duplicates = res.duplicates
                rejected = res.rejected
                if (res.rejected == 0) {
                    app.gatewayPrefs.markUploadedHashes(toUpload.map { it.dedupHash })
                }
                app.repository.recordMetric(
                    eventType = "GATEWAY_UPLOAD",
                    detail = "acc=$accepted;dup=$duplicates;rej=$rejected",
                    elapsedMs = SystemClock.elapsedRealtime(),
                )
            }

            // Re-check Practice Mode right before injecting downlink frames.
            if (app.syncEngine.stats.value.isPracticeMode) {
                return GatewaySyncSummary(
                    accepted, duplicates, rejected, 0,
                    app.gatewayPrefs.getDownlinkCursor(), "practice_mode_active",
                )
            }

            val startCursor = app.gatewayPrefs.getDownlinkCursor()
            val dl = client.fetchDownlink(baseUrl, startCursor, GatewayUrlPolicy.MAX_DOWNLINK_LIMIT)
            var injected = 0
            for (item in dl.items) {
                app.syncEngine.injectRawForVerification(item.rawBytes, "gateway-downlink")
                injected += 1
            }
            if (dl.nextCursor > startCursor) {
                app.gatewayPrefs.setDownlinkCursor(dl.nextCursor)
            }
            if (injected > 0) {
                app.repository.recordMetric(
                    eventType = "GATEWAY_DOWNLINK",
                    detail = "items=$injected;cursor=${dl.nextCursor}",
                    elapsedMs = SystemClock.elapsedRealtime(),
                )
            }
            return GatewaySyncSummary(accepted, duplicates, rejected, injected, dl.nextCursor)
        }
    }
}
