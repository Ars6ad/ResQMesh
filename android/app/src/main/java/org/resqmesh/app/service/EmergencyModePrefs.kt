package org.resqmesh.app.service

import android.content.Context

/**
 * Stores non-sensitive Emergency Mode toggle flag so BootCompletedReceiver knows
 * whether to resume the connectedDevice foreground service after reboot.
 * Never store keys, tokens, or personal data here.
 */
class EmergencyModePrefs(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("resqmesh_mode", Context.MODE_PRIVATE)

    fun isEnabled(): Boolean = prefs.getBoolean(KEY_ENABLED, false)

    fun setEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    companion object {
        private const val KEY_ENABLED = "emergency_mode_enabled"
    }
}
