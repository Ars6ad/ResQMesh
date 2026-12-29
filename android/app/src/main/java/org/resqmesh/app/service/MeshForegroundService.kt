package org.resqmesh.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.resqmesh.app.MainActivity
import org.resqmesh.app.R
import org.resqmesh.app.ResQMeshApp
import org.resqmesh.app.permissions.MeshPermissions

/**
 * Foreground service keeping the Nearby P2P_CLUSTER relay alive with screen off.
 *
 * Uses foregroundServiceType="connectedDevice" ONLY (never location, never dataSync).
 * On Android 15+, connectedDevice is NOT blocked from BOOT_COMPLETED; see BootCompletedReceiver
 * for the defensive try/catch fallback when permissions or OEM autostart rules block restart.
 */
class MeshForegroundService : Service() {

    private val app: ResQMeshApp
        get() = application as ResQMeshApp

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                app.emergencyPrefs.setEnabled(false)
                app.syncEngine.stop()
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }

            else -> {
                val missing = MeshPermissions.missingNearbyPermissions(this)
                if (missing.isNotEmpty() || !MeshPermissions.isBluetoothEnabled(this)) {
                    // Fail cleanly without crashing if permissions were revoked or BT is off.
                    app.emergencyPrefs.setEnabled(false)
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForegroundCompat(buildActiveNotification())
                app.emergencyPrefs.setEnabled(true)
                app.syncEngine.start()
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        app.syncEngine.stop()
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildActiveNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val pauseIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, MeshForegroundService::class.java).apply {
                action = ACTION_STOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(getString(R.string.notif_active_title))
            .setContentText(getString(R.string.notif_active_body))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.notif_pause_action), pauseIntent)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "resqmesh_emergency_mode"
        const val NOTIFICATION_ID = 1001
        const val RESUME_NOTIFICATION_ID = 1002
        const val ACTION_START = "org.resqmesh.app.action.START_RELAY"
        const val ACTION_STOP = "org.resqmesh.app.action.STOP_RELAY"

        fun start(context: Context) {
            val intent = Intent(context, MeshForegroundService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, MeshForegroundService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        fun ensureNotificationChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val manager = context.getSystemService(NotificationManager::class.java) ?: return
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.notif_channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = context.getString(R.string.notif_channel_desc)
                }
                manager.createNotificationChannel(channel)
            }
        }
    }
}
