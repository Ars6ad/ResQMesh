package org.resqmesh.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.resqmesh.app.R
import org.resqmesh.app.protocol.AlertSeverity
import org.resqmesh.app.protocol.InjuryLevel
import org.resqmesh.app.protocol.ResQMeshFrames
import org.resqmesh.app.protocol.SosType
import org.resqmesh.app.storage.OwnSosStatusEntity
import org.resqmesh.app.storage.RelayFrameEntity
import org.resqmesh.app.storage.VerifiedAlertEntity
import org.resqmesh.app.transport.TransportState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MainScreen(
    state: Phase3UiState,
    onSelectTab: (Int) -> Unit,
    onToggleDeveloperMode: (Boolean) -> Unit,
    onCall112: () -> Unit,
    onRequestPermissions: () -> Unit,
    onOpenSettings: () -> Unit,
    onStartEmergencyMode: () -> Unit,
    onPauseRelay: () -> Unit,
    onTogglePracticeMode: (Boolean) -> Unit,
    onSosTypeChanged: (SosType) -> Unit,
    onInjuryChanged: (InjuryLevel) -> Unit,
    onHeadcountChanged: (Int) -> Unit,
    onDraftChanged: (String) -> Unit,
    onHoldComplete: () -> Unit,
    onCancelPendingSos: () -> Unit,
    onSendIamSafe: () -> Unit,
    onSetRole: (String) -> Unit,
    onSetBlocked: (String, Boolean) -> Unit,
    onClearBlocklist: () -> Unit,
    onTogglePauseAutoRotate: (Boolean) -> Unit,
    onRotateNow: () -> Unit,
    onInjectWrongClock: () -> Unit,
    onSendDebugAlert: () -> Unit,
    onSendDebugAck: () -> Unit,
    onInjectForgedAlert: () -> Unit,
    onInjectPracticeOnLive: () -> Unit,
    onInjectBadPow: () -> Unit,
    onExportCsv: () -> Unit,
    onExportJson: () -> Unit,
    onClearStorage: () -> Unit,
    onSaveGatewayUrl: (String) -> Unit,
    onSyncGatewayNow: () -> Unit,
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    val isRunning = state.engineStats.running
    val dev = state.developerMode

    Scaffold { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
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
                    Text(stringResource(R.string.call_112), color = Color.White)
                }
            }

            if (state.engineStats.isPracticeMode) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0xFF6A1B9A))
                        .padding(horizontal = 14.dp, vertical = 6.dp),
                ) {
                    Text(
                        text = stringResource(R.string.practice_banner),
                        color = Color.White,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }

            PrimaryTabRow(selectedTabIndex = state.selectedTab) {
                Tab(
                    selected = state.selectedTab == 0,
                    onClick = { onSelectTab(0) },
                    text = { Text("SOS") },
                )
                Tab(
                    selected = state.selectedTab == 1,
                    onClick = { onSelectTab(1) },
                    text = { Text("Alerts (${state.verifiedAlerts.size})") },
                )
                Tab(
                    selected = state.selectedTab == 2,
                    onClick = { onSelectTab(2) },
                    text = { Text("Nearby (${state.frames.size})") },
                )
            }

            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Color(0xFFFFF3CD)),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = stringResource(R.string.best_effort_banner),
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
                                    Button(onClick = onRequestPermissions) { Text(stringResource(R.string.grant_permissions)) }
                                    if (state.permissionDeniedOnce) {
                                        OutlinedButton(onClick = onOpenSettings) { Text(stringResource(R.string.open_settings)) }
                                    }
                                }
                            }
                        }
                    }
                } else if (!state.bluetoothEnabled) {
                    item { WarningCard(stringResource(R.string.bluetooth_off)) }
                }

                state.statusNote?.let { note ->
                    item {
                        Text(
                            text = note,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }

                when (state.selectedTab) {
                    0 -> {
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text("Emergency Mode", fontWeight = FontWeight.SemiBold)
                                        Text(
                                            text = if (isRunning) {
                                                "On • ${state.connectedPeers.size} nearby"
                                            } else {
                                                "Off"
                                            },
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = if (isRunning) Color(0xFF2E7D32) else Color.Gray,
                                        )
                                    }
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
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text("Practice Mode (test only)", style = MaterialTheme.typography.bodySmall)
                                        Switch(
                                            checked = state.engineStats.isPracticeMode,
                                            onCheckedChange = onTogglePracticeMode,
                                        )
                                    }
                                }
                            }
                        }

                        state.cancelCountdownSec?.let { secs ->
                            item {
                                Card(
                                    colors = CardDefaults.cardColors(containerColor = Color(0xFFFFEBEE)),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(14.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Text(
                                            text = "Sending SOS in ${secs}s…",
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = Color(0xFFB71C1C),
                                        )
                                        Button(
                                            onClick = onCancelPendingSos,
                                            colors = ButtonDefaults.buttonColors(containerColor = Color.DarkGray),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.cancel), color = Color.White)
                                        }
                                    }
                                }
                            }
                        }

                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text("What happened?", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(
                                            SosType.TRAPPED, SosType.MEDICAL, SosType.FLOOD_WATER,
                                            SosType.FIRE, SosType.COLLAPSE, SosType.SUPPLIES, SosType.OTHER,
                                        ).forEach { type ->
                                            FilterChip(
                                                selected = state.sosType == type,
                                                onClick = { onSosTypeChanged(type) },
                                                label = { Text(type.label) },
                                            )
                                        }
                                    }

                                    Text("Any injuries?", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        InjuryLevel.entries.forEach { lvl ->
                                            FilterChip(
                                                selected = state.injuryLevel == lvl,
                                                onClick = { onInjuryChanged(lvl) },
                                                label = { Text(lvl.label) },
                                            )
                                        }
                                    }

                                    Row(
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text("How many people?", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                        OutlinedButton(onClick = { onHeadcountChanged(state.headcount - 1) }) { Text("-") }
                                        Text("${state.headcount}", fontWeight = FontWeight.Bold)
                                        OutlinedButton(onClick = { onHeadcountChanged(state.headcount + 1) }) { Text("+") }
                                    }

                                    Text(
                                        text = "Location: " + (state.locationPreview?.summary() ?: "Not available — SOS still works"),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )

                                    OutlinedTextField(
                                        value = state.draftText,
                                        onValueChange = onDraftChanged,
                                        placeholder = { Text(stringResource(R.string.message_placeholder)) },
                                        supportingText = { Text("${state.draftText.length}/500") },
                                        modifier = Modifier.fillMaxWidth(),
                                    )

                                    HoldToSendSosButton(
                                        enabled = !state.isSealingSos && state.cancelCountdownSec == null,
                                        isPractice = state.engineStats.isPracticeMode,
                                        onHoldComplete = onHoldComplete,
                                    )
                                    OutlinedButton(
                                        onClick = onSendIamSafe,
                                        enabled = !state.isSealingSos && state.cancelCountdownSec == null,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text("I am safe")
                                    }
                                }
                            }
                        }

                        if (state.ownSosList.isNotEmpty()) {
                            item {
                                Text(
                                    text = "My SOS Messages",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                            items(state.ownSosList, key = { it.dedupHash }) { sos ->
                                OwnSosCard(sos = sos, showTechnical = dev)
                            }
                        }
                    }

                    1 -> {
                        item {
                            Text(
                                text = "Only verified official alerts appear here.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (state.verifiedAlerts.isEmpty()) {
                            item { Text("No alerts yet.", style = MaterialTheme.typography.bodyMedium) }
                        } else {
                            items(state.verifiedAlerts, key = { it.dedupHash }) { alert ->
                                AlertCard(alert = alert, formatter = timeFormatter, showTechnical = dev)
                            }
                        }
                    }

                    2 -> {
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        text = when (val s = state.transportState) {
                                            TransportState.Stopped -> "Nearby sharing: Off"
                                            is TransportState.Running -> if (dev) {
                                                "Transport: Active (${s.relayId})"
                                            } else {
                                                "Nearby sharing: On"
                                            }
                                            is TransportState.Error -> "Could not connect: ${s.message}"
                                        },
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = "Battery: ${state.engineStats.batteryPct}% (${state.engineStats.dutyTier.label}) • Nearby phones: ${state.connectedPeers.size}",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    if (dev) {
                                        Text(
                                            text = "HW Keystore: ${state.engineStats.keystoreHardwareBacked} • Last PoW: ${state.engineStats.lastPowMs?.let { "${it} ms" } ?: "—"}",
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                        Text(
                                            text = "Drops — badSig:${state.engineStats.droppedBadSig} badPow:${state.engineStats.droppedBadPow} badDom:${state.engineStats.droppedBadDomain} dup:${state.engineStats.droppedDuplicates} hop0:${state.engineStats.droppedHopZero} rate:${state.engineStats.droppedRateLimited} bad:${state.engineStats.droppedMalformed}",
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    DeveloperToggleRow(
                                        enabled = dev,
                                        onToggle = onToggleDeveloperMode,
                                    )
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
                                onSendDebugAlert = onSendDebugAlert,
                                onSendDebugAck = onSendDebugAck,
                                onInjectForgedAlert = onInjectForgedAlert,
                                onInjectPracticeOnLive = onInjectPracticeOnLive,
                                onInjectBadPow = onInjectBadPow,
                                onExportCsv = onExportCsv,
                                onExportJson = onExportJson,
                                onClearStorage = onClearStorage,
                                onSaveGatewayUrl = onSaveGatewayUrl,
                                onSyncGatewayNow = onSyncGatewayNow,
                            )
                        }

                        item {
                            HorizontalDivider()
                            Text(
                                text = if (dev) "Relay Queue (${state.frames.size})" else "Messages Carried (${state.frames.size})",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        if (state.frames.isEmpty()) {
                            item {
                                Text(
                                    text = "No messages stored yet.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        } else {
                            items(state.frames, key = { it.dedupHash }) { frame ->
                                FrameRow(frame = frame, formatter = timeFormatter, showTechnical = dev)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HoldToSendSosButton(
    enabled: Boolean,
    isPractice: Boolean,
    onHoldComplete: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var progress by remember { mutableFloatStateOf(0f) }

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(136.dp)
                .clip(CircleShape)
                .background(
                    when {
                        !enabled -> Color.Gray
                        isPractice -> Color(0xFF6A1B9A)
                        else -> Color(0xFFB71C1C)
                    },
                )
                .semantics {
                    contentDescription = if (isPractice) {
                        "Hold 3 seconds to send practice SOS"
                    } else {
                        "Hold 3 seconds to send SOS"
                    }
                }
                .pointerInput(enabled) {
                    if (!enabled) return@pointerInput
                    detectTapGestures(
                        onPress = {
                            val job = scope.launch {
                                val steps = 30
                                for (i in 1..steps) {
                                    delay(100L)
                                    progress = i.toFloat() / steps
                                }
                                progress = 0f
                                onHoldComplete()
                            }
                            tryAwaitRelease()
                            if (job.isActive) {
                                job.cancel()
                                progress = 0f
                            }
                        },
                    )
                },
        ) {
            Text(
                text = if (isPractice) "HOLD 3s\nTEST SOS" else stringResource(R.string.hold_to_send),
                color = Color.White,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center,
                style = MaterialTheme.typography.titleSmall,
            )
        }
        if (progress > 0f) {
            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier
                    .fillMaxWidth(0.7f)
                    .height(6.dp),
            )
        }
    }
}

@Composable
private fun OwnSosCard(sos: OwnSosStatusEntity, showTechnical: Boolean) {
    val steps = listOf(
        1 to "Saved on this phone",
        2 to "Passed to a nearby phone (not yet confirmed)",
        3 to "Received by control room",
        4 to "Team assigned (coming later)",
        5 to "Resolved (coming later)",
    )
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFFE8F5E9)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                text = if (showTechnical) {
                    "h:${sos.dedupHash.take(8)} • ${sos.headcount} ppl • PoW ${sos.powElapsedMs} ms"
                } else {
                    "${sos.headcount} ${if (sos.headcount == 1) "person" else "people"}"
                },
                fontFamily = if (showTechnical) FontFamily.Monospace else FontFamily.Default,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
            )
            if (sos.textNote.isNotEmpty()) Text(sos.textNote, style = MaterialTheme.typography.bodyMedium)
            Text("Location: ${sos.locationSummary}", style = MaterialTheme.typography.labelSmall)
            if (sos.clockSuspect) {
                Text(
                    text = if (showTechnical) "[CLOCK SKEW] Sender clock suspect" else "Phone date may be wrong — message was still saved.",
                    color = Color(0xFFE65100),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            for ((num, label) in steps) {
                val mark = if (sos.statusStep >= num) "✓" else "○"
                Text(
                    text = "$mark $num. $label",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = if (sos.statusStep >= num) FontWeight.SemiBold else FontWeight.Normal,
                    color = if (sos.statusStep >= num) Color(0xFF1B5E20) else Color.Gray,
                )
            }
            if (sos.ackNote.isNotEmpty()) {
                Text("Reply: ${sos.ackNote}", style = MaterialTheme.typography.labelSmall, color = Color(0xFF1B5E20))
            }
        }
    }
}

@Composable
private fun AlertCard(alert: VerifiedAlertEntity, formatter: SimpleDateFormat, showTechnical: Boolean) {
    val sev = AlertSeverity.fromCode(alert.severityCode) ?: AlertSeverity.INFO
    val bg = when (sev) {
        AlertSeverity.CRITICAL -> Color(0xFFFFEBEE)
        AlertSeverity.WARNING -> Color(0xFFFFF8E1)
        else -> Color(0xFFE3F2FD)
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = bg),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                text = "[${sev.label}] ${alert.title}",
                fontWeight = FontWeight.Bold,
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = if (showTechnical) {
                    "${alert.districtCode} • key:${alert.signerKeyIdHex.take(8)} • Verified ✓ • ${formatter.format(Date(alert.verifiedAtMs))}"
                } else {
                    "${alert.districtCode} • Verified official alert • ${formatter.format(Date(alert.verifiedAtMs))}"
                },
                fontFamily = if (showTechnical) FontFamily.Monospace else FontFamily.Default,
                style = MaterialTheme.typography.labelSmall,
                color = Color(0xFF1B5E20),
            )
            Text(alert.body, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun WarningCard(text: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFFFFEBEE)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(text, color = Color(0xFFB71C1C), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(10.dp))
    }
}

@Composable
private fun FrameRow(frame: RelayFrameEntity, formatter: SimpleDateFormat, showTechnical: Boolean) {
    val bg = when (frame.partition) {
        "OWN" -> Color(0xFFE8F5E9)
        "CONTROL" -> Color(0xFFE3F2FD)
        else -> Color(0xFFF3E5F5)
    }
    val hopsUsed = (frame.initialHopLimit - frame.hopLimit).coerceAtLeast(0)
    val plainTitle = when {
        frame.originatedHere -> "Your SOS"
        frame.frameType == ResQMeshFrames.FRAME_ALERT -> "Verified alert"
        frame.frameType == ResQMeshFrames.FRAME_ACK -> "Verified reply"
        frame.frameType == ResQMeshFrames.FRAME_KEYSET -> "Security update"
        else -> "Protected message from someone nearby"
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(bg, shape = MaterialTheme.shapes.small)
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(
                text = if (showTechnical) {
                    "${frame.partition} • t:${frame.frameType} • h:${frame.dedupHash.take(8)} • ${frame.byteSize} B"
                } else {
                    plainTitle
                },
                fontFamily = if (showTechnical) FontFamily.Monospace else FontFamily.Default,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(formatter.format(Date(frame.localReceivedAtMs)), style = MaterialTheme.typography.labelSmall)
        }
        Text(
            text = if (showTechnical) {
                frame.textPreview
            } else if (frame.frameType == ResQMeshFrames.FRAME_SOS) {
                "Locked so only the control room can read it."
            } else {
                frame.textPreview
            },
            style = MaterialTheme.typography.bodySmall,
        )
        if (showTechnical) {
            Text(
                text = "hop_limit:${frame.hopLimit} • hopStep:$hopsUsed • fwd:${frame.timesForwarded}",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (frame.clockSuspect) {
            Text(
                text = if (showTechnical) "[CLOCK SKEW] Sender clock suspect" else "Sender date may be wrong — message was still kept.",
                color = Color(0xFFE65100),
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
            )
        }
    }
}
