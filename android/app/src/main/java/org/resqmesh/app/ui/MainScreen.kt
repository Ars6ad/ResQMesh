package org.resqmesh.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.resqmesh.app.R
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.storage.RelayFrameEntity
import org.resqmesh.app.transport.TransportState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun MainScreen(
    state: Phase2UiState,
    onCall112: () -> Unit,
    onRequestPermissions: () -> Unit,
    onOpenSettings: () -> Unit,
    onStartEmergencyMode: () -> Unit,
    onPauseRelay: () -> Unit,
    onDraftChanged: (String) -> Unit,
    onHopLimitChanged: (Int) -> Unit,
    onQueueMessage: () -> Unit,
    onSetRole: (String) -> Unit,
    onSetBlocked: (String, Boolean) -> Unit,
    onClearBlocklist: () -> Unit,
    onTogglePauseAutoRotate: (Boolean) -> Unit,
    onRotateNow: () -> Unit,
    onInjectWrongClock: () -> Unit,
    onInjectControlFrame: () -> Unit,
    onExportCsv: () -> Unit,
    onExportJson: () -> Unit,
    onClearStorage: () -> Unit,
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    val isRunning = state.engineStats.running
    val ownCount = state.frames.count { it.partition == "OWN" }
    val ctrlCount = state.frames.count { it.partition == "CONTROL" }
    val relayCount = state.frames.count { it.partition == "RELAY" }
    val suspectCount = state.frames.count { it.clockSuspect }

    Scaffold { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.app_name),
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Button(
                        onClick = onCall112,
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFB71C1C)),
                        modifier = Modifier.semantics {
                            contentDescription = "Open phone dialer with emergency number 112"
                        },
                    ) {
                        Text(text = stringResource(R.string.call_112), color = Color.White)
                    }
                }
            }

            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFFFFF3CD)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = stringResource(R.string.phase2_banner),
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFF5C4300),
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }

            if (!state.gmsAvailable) {
                item { WarningCard(stringResource(R.string.gms_unavailable)) }
            } else if (state.missingNearbyPermissions.isNotEmpty()) {
                item {
                    PermissionCard(
                        text = if (state.permissionDeniedOnce) {
                            stringResource(R.string.permission_denied_note)
                        } else {
                            stringResource(R.string.permission_rationale)
                        },
                        showSettings = state.permissionDeniedOnce,
                        onRequestPermissions = onRequestPermissions,
                        onOpenSettings = onOpenSettings,
                    )
                }
            } else if (!state.bluetoothEnabled) {
                item { WarningCard(stringResource(R.string.bluetooth_off)) }
            }

            if (state.missingNotificationPermission && state.missingNearbyPermissions.isEmpty()) {
                item {
                    WarningCard(stringResource(R.string.notif_denied_note))
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        val statusText = when (val s = state.transportState) {
                            TransportState.Stopped -> "Emergency Mode: Off"
                            is TransportState.Running -> "Emergency Mode: ACTIVE (screen-off FGS)"
                            is TransportState.Error -> "Error: ${s.message}"
                        }
                        Text(statusText, fontWeight = FontWeight.SemiBold)

                        if (state.engineStats.activeRelayId.isNotEmpty()) {
                            Text(
                                text = "relay_id: ${state.engineStats.activeRelayId} • Peers: ${state.connectedPeers.size}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Text(
                            text = "Battery: ${state.engineStats.batteryPct}% (${state.engineStats.dutyTier.label}) • Queue Own:$ownCount Ctrl:$ctrlCount Relay:$relayCount",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            text = "Drops — dup:${state.engineStats.droppedDuplicates} hop0:${state.engineStats.droppedHopZero} rate:${state.engineStats.droppedRateLimited} bad:${state.engineStats.droppedMalformed} • clock_suspect:$suspectCount",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (state.connectedPeers.isNotEmpty()) {
                            Text(
                                text = "Connected: ${state.connectedPeers.values.joinToString(", ")}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                            )
                        }
                        state.statusNote?.let { note ->
                            Text(
                                text = note,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Button(
                            onClick = if (isRunning) onPauseRelay else onStartEmergencyMode,
                            enabled = isRunning || (state.gmsAvailable && state.missingNearbyPermissions.isEmpty() && state.bluetoothEnabled),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                if (isRunning) stringResource(R.string.pause_relay)
                                else stringResource(R.string.start_emergency_mode),
                            )
                        }
                    }
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        OutlinedTextField(
                            value = state.draftText,
                            onValueChange = onDraftChanged,
                            placeholder = { Text(stringResource(R.string.message_placeholder)) },
                            singleLine = true,
                            supportingText = { Text("${state.draftText.length}/500") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("Hop limit:", style = MaterialTheme.typography.bodySmall)
                                OutlinedButton(
                                    onClick = { onHopLimitChanged(state.hopLimit - 1) },
                                    enabled = state.hopLimit > 1,
                                ) { Text("-") }
                                Text(
                                    text = "${state.hopLimit}",
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 4.dp),
                                )
                                OutlinedButton(
                                    onClick = { onHopLimitChanged(state.hopLimit + 1) },
                                    enabled = state.hopLimit < MeshConstants.MAX_HOP_LIMIT,
                                ) { Text("+") }
                            }
                            Button(
                                onClick = onQueueMessage,
                                enabled = state.draftText.isNotBlank(),
                            ) {
                                Text(stringResource(R.string.send_message))
                            }
                        }
                    }
                }
            }

            item {
                DebugPanelSection(
                    state = state,
                    onSetRole = onSetRole,
                    onSetBlocked = onSetBlocked,
                    onClearBlocklist = onClearBlocklist,
                    onTogglePauseAutoRotate = onTogglePauseAutoRotate,
                    onRotateNow = onRotateNow,
                    onInjectWrongClock = onInjectWrongClock,
                    onInjectControlFrame = onInjectControlFrame,
                    onExportCsv = onExportCsv,
                    onExportJson = onExportJson,
                    onClearStorage = onClearStorage,
                )
            }

            item {
                HorizontalDivider()
                Text(
                    text = stringResource(R.string.messages_heading, state.frames.size),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            if (state.frames.isEmpty()) {
                item {
                    Text(
                        text = stringResource(R.string.messages_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                items(state.frames, key = { it.dedupHash }) { frame ->
                    FrameRow(frame = frame, formatter = timeFormatter)
                }
            }
        }
    }
}

@Composable
private fun PermissionCard(
    text: String,
    showSettings: Boolean,
    onRequestPermissions: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFFE3F2FD)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(text = text, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onRequestPermissions) {
                    Text(stringResource(R.string.grant_permissions))
                }
                if (showSettings) {
                    OutlinedButton(onClick = onOpenSettings) {
                        Text(stringResource(R.string.open_settings))
                    }
                }
            }
        }
    }
}

@Composable
private fun WarningCard(text: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFFFFEBEE)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = text,
            color = Color(0xFFB71C1C),
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(10.dp),
        )
    }
}

@Composable
private fun FrameRow(frame: RelayFrameEntity, formatter: SimpleDateFormat) {
    val bg = when (frame.partition) {
        "OWN" -> Color(0xFFE8F5E9)
        "CONTROL" -> Color(0xFFE3F2FD)
        else -> Color(0xFFF3E5F5)
    }
    val statusLine = when {
        frame.originatedHere && frame.handedToPeer -> "Handed to a nearby phone (not proof of delivery)"
        frame.originatedHere -> "Saved on this phone"
        frame.hopLimit == 0 -> "Terminal hop (stored, will NOT forward)"
        else -> "Relayed • hop_limit=${frame.hopLimit}"
    }
    val hopsUsed = (frame.initialHopLimit - frame.hopLimit).coerceAtLeast(0)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(bg, shape = MaterialTheme.shapes.small)
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "${frame.partition} • h:${frame.dedupHash.take(8)} • ${frame.byteSize} B",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = formatter.format(Date(frame.localReceivedAtMs)),
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
            )
        }
        Text(text = frame.textPreview, style = MaterialTheme.typography.bodyMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = "$statusLine • fwd:${frame.timesForwarded} • hopStep:$hopsUsed",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (frame.clockSuspect) {
            Text(
                text = "[CLOCK SKEW] Sender clock suspect (kept using local receipt time)",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFE65100),
            )
        }
    }
}
