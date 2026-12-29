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
 * DEBUG-ONLY control panel (peer blocklist, wrong-clock injection, metrics export).
 * Excluded from release builds by src/release/java/org/resqmesh/app/ui/DebugPanelSection.kt.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DebugPanelSection(
    state: Phase2UiState,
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
    var manualPrefix by remember { mutableStateOf("") }

    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFFECEFF1)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "DEBUG ONLY (excluded from release builds)",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = Color(0xFF37474F),
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Role:", style = MaterialTheme.typography.bodySmall)
                listOf("A", "B", "C", "D").forEach { role ->
                    FilterChip(
                        selected = state.roleLabel == role,
                        onClick = { onSetRole(role) },
                        label = { Text(role) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Pause relay_id auto-rotation (for blocklist test)",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f),
                )
                Switch(
                    checked = state.engineStats.pauseAutoRotateForDebug,
                    onCheckedChange = onTogglePauseAutoRotate,
                )
            }

            Text(
                text = "Peer Blocklist (recently seen relay_ids — tap to block/unblock):",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
            )
            if (state.discoveredPeers.isEmpty()) {
                Text("No peers seen yet.", style = MaterialTheme.typography.labelSmall)
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.discoveredPeers.keys.sorted().forEach { relayId ->
                        val blocked = state.blockedPrefixes.any { relayId.startsWith(it) }
                        FilterChip(
                            selected = blocked,
                            onClick = { onSetBlocked(relayId, !blocked) },
                            label = {
                                Text(
                                    text = (if (blocked) "BLOCKED " else "") + relayId.take(8),
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            },
                        )
                    }
                }
            }
            if (state.blockedPrefixes.isNotEmpty()) {
                Text(
                    text = "Blocked: ${state.blockedPrefixes.joinToString(", ") { it.take(8) }}",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                )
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
                OutlinedButton(
                    onClick = {
                        onSetBlocked(manualPrefix, true)
                        manualPrefix = ""
                    },
                    enabled = manualPrefix.isNotBlank(),
                ) { Text("Block") }
                Spacer(modifier = Modifier.width(4.dp))
                OutlinedButton(onClick = onClearBlocklist) { Text("Clear") }
            }

            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = onRotateNow) { Text("Rotate ID") }
                OutlinedButton(onClick = onInjectWrongClock) { Text("Test 1970 Clock") }
                OutlinedButton(onClick = onInjectControlFrame) { Text("Test Ctrl Frame") }
                OutlinedButton(onClick = onExportCsv) { Text("Export CSV") }
                OutlinedButton(onClick = onExportJson) { Text("Export JSON") }
                OutlinedButton(onClick = onClearStorage) { Text("Clear DB") }
            }
        }
    }
}
