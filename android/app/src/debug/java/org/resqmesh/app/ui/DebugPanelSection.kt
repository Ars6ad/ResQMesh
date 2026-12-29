package org.resqmesh.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * DEBUG-ONLY Developer switch + verification panel (completely excluded from release builds).
 * Off by default so main screens show plain words and hide technical numbers.
 */
@Composable
fun DeveloperToggleRow(
    enabled: Boolean,
    onToggle: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = "Developer",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Switch(checked = enabled, onCheckedChange = onToggle)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DebugPanelSection(
    state: Phase3UiState,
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
    if (!state.developerMode) return

    var manualPrefix by remember { mutableStateOf("") }
    var gatewayInput by remember(state.gatewayUrl) { mutableStateOf(state.gatewayUrl) }

    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFFECEFF1)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = "DEBUG ONLY (excluded from release builds)",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = Color(0xFF37474F),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Role:", style = MaterialTheme.typography.bodySmall)
                listOf("A", "B", "C", "D").forEach { role ->
                    FilterChip(selected = state.roleLabel == role, onClick = { onSetRole(role) }, label = { Text(role) })
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("Pause relay_id auto-rotation", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                Switch(checked = state.engineStats.pauseAutoRotateForDebug, onCheckedChange = onTogglePauseAutoRotate)
            }
            Text("Peer Blocklist:", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
            if (state.discoveredPeers.isNotEmpty()) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.discoveredPeers.keys.sorted().forEach { relayId ->
                        val blocked = state.blockedPrefixes.any { relayId.startsWith(it) }
                        FilterChip(
                            selected = blocked,
                            onClick = { onSetBlocked(relayId, !blocked) },
                            label = { Text((if (blocked) "BLK " else "") + relayId.take(8), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall) },
                        )
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = manualPrefix,
                    onValueChange = { manualPrefix = it.take(16) },
                    placeholder = { Text("relay_id prefix") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(6.dp))
                OutlinedButton(onClick = { onSetBlocked(manualPrefix, true); manualPrefix = "" }, enabled = manualPrefix.isNotBlank()) { Text("Block") }
                Spacer(modifier = Modifier.width(4.dp))
                OutlinedButton(onClick = onClearBlocklist) { Text("Clear") }
            }
            Text("Phase 3 Crypto & Attack Self-Tests:", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = onSendDebugAlert) { Text("Valid Alert") }
                OutlinedButton(onClick = onSendDebugAck) { Text("Valid ACK") }
                OutlinedButton(onClick = onInjectForgedAlert) { Text("Forged Alert") }
                OutlinedButton(onClick = onInjectPracticeOnLive) { Text("Practice->Live") }
                OutlinedButton(onClick = onInjectBadPow) { Text("Bad PoW SOS") }
                OutlinedButton(onClick = onInjectWrongClock) { Text("1970 Clock SOS") }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = onRotateNow) { Text("Rotate ID") }
                OutlinedButton(onClick = onExportCsv) { Text("Export CSV") }
                OutlinedButton(onClick = onExportJson) { Text("Export JSON") }
                OutlinedButton(onClick = onClearStorage) { Text("Clear DB") }
            }
            Text("Phase 4 Gateway Sync (LIVE SOS only; off by default):", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
            OutlinedTextField(
                value = gatewayInput,
                onValueChange = { gatewayInput = it.take(200) },
                placeholder = { Text("http://127.0.0.1:8000 (adb reverse) or https://...") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                text = "Cursor: ${state.gatewayCursor} • Status advances only after verified signed ACK",
                style = MaterialTheme.typography.labelSmall,
                color = Color(0xFF37474F),
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = { onSaveGatewayUrl(gatewayInput) }) { Text("Save URL") }
                OutlinedButton(onClick = { gatewayInput = ""; onSaveGatewayUrl("") }) { Text("Disable") }
                OutlinedButton(onClick = onSyncGatewayNow, enabled = !state.gatewayBusy && state.gatewayUrl.isNotEmpty()) {
                    Text(if (state.gatewayBusy) "Syncing..." else "Sync Now")
                }
            }
        }
    }
}
