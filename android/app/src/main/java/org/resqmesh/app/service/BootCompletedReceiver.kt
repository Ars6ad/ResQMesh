package org.resqmesh.app.service

import android.app.ForegroundServiceStartNotAllowedException
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import org.resqmesh.app.MainActivity
import org.resqmesh.app.R
import org.resqmesh.app.permissions.MeshPermissions

/**
 * Resumes Emergency Mode after reboot or app update when previously enabled.
 *
 * On Android 15 (API 35+), connectedDevice is NOT on the FGS_BOOT_COMPLETED_RESTRICTIONS
 * blocked list, provided required runtime permissions are still granted. We still catch
 * SecurityException / ForegroundServiceStartNotAllowedException defensively (e.g., revoked
 * permissions or aggressive OEM autostart blocks) and post a tap-to-resume notification.
 */
class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = EmergencyModePrefs(context)
        if (!prefs.isEnabled()) return

        if (MeshPermissions.missingNearbyPermissions(context).isNotEmpty()) {
            showResumeNotification(context)
            return
        }

        try {
            MeshForegroundService.start(context)
        } catch (_: SecurityException) {
            showResumeNotification(context)
        } catch (_: IllegalStateException) {
            showResumeNotification(context)
        } catch (e: RuntimeException) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                e is ForegroundServiceStartNotAllowedException
            ) {
                showResumeNotification(context)
            } else {
                throw e
            }
        }
    }

    private fun showResumeNotification(context: Context) {
        MeshForegroundService.ensureNotificationChannel(context)
        val openIntent = PendingIntent.getActivity(
            context,
            2,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = NotificationCompat.Builder(context, MeshForegroundService.CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(context.getString(R.string.notif_resume_title))
            .setContentText(context.getString(R.string.notif_resume_body))
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()

        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        try {
            manager.notify(MeshForegroundService.RESUME_NOTIFICATION_ID, notification)
        } catch (_: SecurityException) {
            // POST_NOTIFICATIONS not granted; user will see status on next app open.
        }
    }
}
