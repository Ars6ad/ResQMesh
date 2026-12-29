package org.resqmesh.app.ui

import androidx.compose.runtime.Composable

/**
 * RELEASE no-op: guarantees NO Developer switch, debug UI, blocklist, or test crypto actions
 * enter release APKs.
 */
@Composable
fun DeveloperToggleRow(
    enabled: Boolean,
    onToggle: (Boolean) -> Unit,
) = Unit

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
) = Unit
