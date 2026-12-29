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
import androidx.compose.foundation.layout.width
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
import org.resqmesh.app.transport.Phase1MessageCodec
import org.resqmesh.app.transport.TransportState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun MainScreen(
    state: Phase1UiState,
    onCall112: () -> Unit,
    onRequestPermissions: () -> Unit,
    onOpenSettings: () -> Unit,
    onStartLink: () -> Unit,
    onStopLink: () -> Unit,
    onDraftChanged: (String) -> Unit,
    onSendMessage: () -> Unit,
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss.SSS", Locale.US) }
    val isRunning = state.transportState is TransportState.Running

    Scaffold { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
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

            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFFFFF3CD)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(R.string.phase1_banner),
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFF5C4300),
                    modifier = Modifier.padding(10.dp),
                )
            }

            if (!state.gmsAvailable) {
                WarningCard(text = stringResource(R.string.gms_unavailable))
            } else if (state.missingPermissions.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFFE3F2FD)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = if (state.permissionDeniedOnce) {
                                stringResource(R.string.permission_denied_note)
                            } else {
                                stringResource(R.string.permission_rationale)
                            },
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = onRequestPermissions) {
                                Text(stringResource(R.string.grant_permissions))
                            }
                            if (state.permissionDeniedOnce) {
                                OutlinedButton(onClick = onOpenSettings) {
                                    Text(stringResource(R.string.open_settings))
                                }
                            }
                        }
                    }
                }
            } else if (!state.bluetoothEnabled) {
                WarningCard(text = stringResource(R.string.bluetooth_off))
            }

            // Link control card
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    val statusText = when (val s = state.transportState) {
                        TransportState.Stopped -> "Status: Stopped"
                        is TransportState.Running -> "Status: Advertising & discovering"
                        is TransportState.Error -> "Error: ${s.message}"
                    }
                    Text(text = statusText, fontWeight = FontWeight.SemiBold)

                    if (state.relayId.isNotEmpty()) {
                        Text(
                            text = stringResource(R.string.relay_id_label, state.relayId),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Text(
                        text = stringResource(R.string.peers_connected, state.connectedPeers.size),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (state.connectedPeers.isNotEmpty()) {
                        Text(
                            text = "Peers: ${state.connectedPeers.values.joinToString(", ")}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (state.droppedFrames > 0) {
                        Text(
                            text = "Malformed frames dropped: ${state.droppedFrames}",
                            color = Color(0xFFB71C1C),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    state.statusNote?.let { note ->
                        Text(
                            text = note,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }

                    Spacer(modifier = Modifier.height(4.dp))
                    Button(
                        onClick = if (isRunning) onStopLink else onStartLink,
                        enabled = isRunning || (state.gmsAvailable && state.missingPermissions.isEmpty() && state.bluetoothEnabled),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = if (isRunning) {
                                stringResource(R.string.stop_link)
                            } else {
                                stringResource(R.string.start_link)
                            },
                        )
                    }
                }
            }

            // Composer
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = state.draftText,
                    onValueChange = onDraftChanged,
                    placeholder = { Text(stringResource(R.string.message_placeholder)) },
                    singleLine = true,
                    supportingText = {
                        Text("${state.draftText.length}/${Phase1MessageCodec.MAX_TEXT_CHARS}")
                    },
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = onSendMessage,
                    enabled = state.connectedPeers.isNotEmpty() && state.draftText.isNotBlank(),
                ) {
                    Text(stringResource(R.string.send_message))
                }
            }

            if (state.connectedPeers.isEmpty()) {
                Text(
                    text = stringResource(R.string.no_peers_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            HorizontalDivider()

            Text(
                text = stringResource(R.string.messages_heading, state.messages.size),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            if (state.messages.isEmpty()) {
                Text(
                    text = stringResource(R.string.messages_empty),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(state.messages, key = { "${it.direction}-${it.idHex}-${it.localTimeMs}" }) { entry ->
                        MessageRow(entry = entry, formatter = timeFormatter)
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
private fun MessageRow(entry: ChatEntry, formatter: SimpleDateFormat) {
    val isSent = entry.direction == MessageDirection.SENT
    val bg = if (isSent) Color(0xFFE8F5E9) else Color(0xFFF3E5F5)
    val label = if (isSent) "SENT" else "RECEIVED"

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
                text = "$label • id:${entry.idHex.take(8)} • ${entry.byteCount} B",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = formatter.format(Date(entry.localTimeMs)),
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
            )
        }
        Text(text = entry.text, style = MaterialTheme.typography.bodyMedium)
        Text(
            text = if (isSent) {
                "To: ${entry.peerRelayId} • ${entry.sendNote.orEmpty()}"
            } else {
                "From: ${entry.peerRelayId} • sender clock: ${formatter.format(Date(entry.senderTimeMs))}"
            },
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
