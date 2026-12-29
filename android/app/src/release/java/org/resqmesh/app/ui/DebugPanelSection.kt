package org.resqmesh.app.ui

import androidx.compose.runtime.Composable

/**
 * RELEASE no-op: guarantees debug blocklist UI and test injection buttons are completely
 * absent from release APKs.
 */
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
) = Unit
