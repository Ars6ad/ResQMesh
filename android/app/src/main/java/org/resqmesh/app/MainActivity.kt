package org.resqmesh.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.getValue
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.resqmesh.app.permissions.MeshPermissions
import org.resqmesh.app.service.MeshForegroundService
import org.resqmesh.app.ui.MainScreen
import org.resqmesh.app.ui.MainViewModel
import java.io.File

class MainActivity : ComponentActivity() {

    private val app: ResQMeshApp
        get() = application as ResQMeshApp

    private val viewModel: MainViewModel by viewModels {
        MainViewModel.Factory(app)
    }

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        if (MeshPermissions.missingNearbyPermissions(this).isNotEmpty()) {
            viewModel.markPermissionDenied()
        }
        refreshEnvironment()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshEnvironment()

        setContent {
            MaterialTheme {
                val state by viewModel.uiState.collectAsStateWithLifecycle()
                MainScreen(
                    state = state,
                    onSelectTab = viewModel::selectTab,
                    onToggleDeveloperMode = viewModel::setDeveloperMode,
                    onCall112 = ::openEmergencyDialer,
                    onRequestPermissions = ::requestPermissionsFlow,
                    onOpenSettings = ::openAppSettings,
                    onStartEmergencyMode = {
                        refreshEnvironment()
                        MeshForegroundService.start(this)
                    },
                    onPauseRelay = { MeshForegroundService.stop(this) },
                    onTogglePracticeMode = viewModel::setPracticeMode,
                    onSosTypeChanged = viewModel::onSosTypeChanged,
                    onInjuryChanged = viewModel::onInjuryChanged,
                    onHeadcountChanged = viewModel::onHeadcountChanged,
                    onDraftChanged = viewModel::onDraftChanged,
                    onHoldComplete = viewModel::beginCancelWindow,
                    onCancelPendingSos = viewModel::cancelPendingSos,
                    onSendIamSafe = viewModel::sendIamSafe,
                    onSetRole = viewModel::setRoleLabel,
                    onSetBlocked = viewModel::setPeerBlocked,
                    onClearBlocklist = viewModel::clearBlocklist,
                    onTogglePauseAutoRotate = viewModel::setPauseAutoRotateForDebug,
                    onRotateNow = viewModel::rotateRelayIdNow,
                    onInjectWrongClock = viewModel::injectWrongClockTest,
                    onSendDebugAlert = viewModel::sendDebugVerifiedAlert,
                    onSendDebugAck = viewModel::sendDebugSignedAck,
                    onInjectForgedAlert = viewModel::injectDebugForgedAlert,
                    onInjectPracticeOnLive = viewModel::injectDebugPracticeOnLive,
                    onInjectBadPow = viewModel::injectDebugBadPowSos,
                    onExportCsv = { shareMetrics("csv", "text/csv") },
                    onExportJson = { shareMetrics("json", "application/json") },
                    onClearStorage = viewModel::clearStorageForTest,
                    onSaveGatewayUrl = viewModel::saveGatewayUrl,
                    onSyncGatewayNow = viewModel::syncGatewayNow,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshEnvironment()
    }

    private fun refreshEnvironment() {
        viewModel.updateEnvironment(
            missingNearby = MeshPermissions.missingNearbyPermissions(this),
            missingNotif = MeshPermissions.missingNotificationPermission(this),
            gmsAvailable = MeshPermissions.isPlayServicesAvailable(this),
            bluetoothEnabled = MeshPermissions.isBluetoothEnabled(this),
        )
    }

    private fun requestPermissionsFlow() {
        val toRequest = MeshPermissions.allRequestedPermissions().filter { perm ->
            checkSelfPermission(perm) != android.content.pm.PackageManager.PERMISSION_GRANTED
        }
        if (toRequest.isNotEmpty()) {
            permissionLauncher.launch(toRequest.toTypedArray())
        } else {
            refreshEnvironment()
        }
    }

    private fun shareMetrics(ext: String, mime: String) {
        lifecycleScope.launch {
            val content = withContext(Dispatchers.IO) {
                if (ext == "csv") viewModel.buildCsvExport() else viewModel.buildJsonExport()
            }
            val role = app.peerBlocklist.roleLabel.value.ifEmpty { "node" }
            val dir = File(cacheDir, "metrics").apply { mkdirs() }
            val file = File(dir, "resqmesh_${role}_${System.currentTimeMillis()}.$ext")
            withContext(Dispatchers.IO) { file.writeText(content) }

            val uri = FileProvider.getUriForFile(this@MainActivity, "$packageName.fileprovider", file)
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = mime
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(sendIntent, "Export ResQMesh Metrics ($ext)"))
        }
    }

    private fun openAppSettings() {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)))
    }

    private fun openEmergencyDialer() {
        startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:112")))
    }
}
