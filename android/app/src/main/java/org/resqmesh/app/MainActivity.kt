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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.resqmesh.app.permissions.MeshPermissions
import org.resqmesh.app.transport.NearbyClusterTransport
import org.resqmesh.app.ui.MainScreen
import org.resqmesh.app.ui.MainViewModel

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels {
        MainViewModel.Factory(NearbyClusterTransport(applicationContext))
    }

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { results ->
        val deniedAny = results.values.any { granted -> !granted }
        if (deniedAny) {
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
                    onCall112 = ::openEmergencyDialer,
                    onRequestPermissions = ::requestNearbyPermissions,
                    onOpenSettings = ::openAppSettings,
                    onStartLink = {
                        refreshEnvironment()
                        viewModel.startLink()
                    },
                    onStopLink = viewModel::stopLink,
                    onDraftChanged = viewModel::onDraftChanged,
                    onSendMessage = viewModel::sendMessage,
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
            missingPermissions = MeshPermissions.missingPermissions(this),
            gmsAvailable = MeshPermissions.isPlayServicesAvailable(this),
            bluetoothEnabled = MeshPermissions.isBluetoothEnabled(this),
        )
    }

    private fun requestNearbyPermissions() {
        val missing = MeshPermissions.missingPermissions(this)
        if (missing.isNotEmpty()) {
            permissionLauncher.launch(missing.toTypedArray())
        } else {
            refreshEnvironment()
        }
    }

    private fun openAppSettings() {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        startActivity(intent)
    }

    private fun openEmergencyDialer() {
        val intent = Intent(Intent.ACTION_DIAL).apply {
            data = Uri.parse("tel:112")
        }
        startActivity(intent)
    }
}
