package org.resqmesh.app

import android.app.Application
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.resqmesh.app.mesh.RateLimiter
import org.resqmesh.app.mesh.RelayIdRotator
import org.resqmesh.app.service.EmergencyModePrefs
import org.resqmesh.app.service.MeshSyncEngine
import org.resqmesh.app.storage.RelayRepository
import org.resqmesh.app.storage.ResQMeshDatabase
import org.resqmesh.app.transport.NearbyClusterTransport
import org.resqmesh.app.transport.PeerBlocklist
import org.resqmesh.app.transport.PeerBlocklistProvider

/**
 * Shared application-level container so MainActivity, MainViewModel, and MeshForegroundService
 * operate on the exact same database, transport, rate limiter, and sync engine.
 */
class ResQMeshApp : Application() {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    lateinit var emergencyPrefs: EmergencyModePrefs
        private set
    lateinit var peerBlocklist: PeerBlocklist
        private set
    lateinit var database: ResQMeshDatabase
        private set
    lateinit var repository: RelayRepository
        private set
    lateinit var rateLimiter: RateLimiter
        private set
    lateinit var rotator: RelayIdRotator
        private set
    lateinit var transport: NearbyClusterTransport
        private set
    lateinit var syncEngine: MeshSyncEngine
        private set

    override fun onCreate() {
        super.onCreate()
        emergencyPrefs = EmergencyModePrefs(this)
        peerBlocklist = PeerBlocklistProvider.create(this)
        database = ResQMeshDatabase.build(this)
        rateLimiter = RateLimiter()
        rotator = RelayIdRotator()
        repository = RelayRepository(
            frameDao = database.relayFrameDao(),
            metricDao = database.metricEventDao(),
            roleProvider = { peerBlocklist.roleLabel.value },
            batteryProvider = { readBatteryStatus().first },
        )
        transport = NearbyClusterTransport(
            context = this,
            peerBlocklist = peerBlocklist,
            rateLimiter = rateLimiter,
        )
        syncEngine = MeshSyncEngine(
            transport = transport,
            repository = repository,
            rateLimiter = rateLimiter,
            rotator = rotator,
            scope = appScope,
            readBattery = ::readBatteryStatus,
        )
    }

    fun readBatteryStatus(): Pair<Int, Boolean> {
        val intent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            ?: return 100 to false
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val pct = if (level >= 0 && scale > 0) (level * 100) / scale else 100
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        return pct to charging
    }
}
