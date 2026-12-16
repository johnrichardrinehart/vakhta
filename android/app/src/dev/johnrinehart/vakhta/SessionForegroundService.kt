package dev.johnrinehart.vakhta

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

/**
 * Keeps an active vakhta sandbox shell or pending approval SSE stream alive while the user switches
 * to another app (for example, to approve the request).
 */
class SessionForegroundService : Service() {
    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                (application as? VakhtaApp)
                    ?.controller
                    ?.disconnectSession("Disconnected from notification.")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_STOP -> {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val title = intent?.getStringExtra(EXTRA_TITLE) ?: "vakhta session active"
                val text = intent?.getStringExtra(EXTRA_TEXT) ?: "Tap to return to terminal"
                val notification = buildNotification(title, text)
                try {
                    if (Build.VERSION.SDK_INT >= 34) {
                        startForeground(
                            NOTIFICATION_ID,
                            notification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                        )
                    } else {
                        startForeground(NOTIFICATION_ID, notification)
                    }
                } catch (_: Throwable) {
                    // Fallback gracefully if OS blocks FGS start; in-process socket still runs.
                    stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val existing = nm.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return
        val ch =
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            )
        ch.description = getString(R.string.notif_channel_desc)
        ch.setShowBadge(false)
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent =
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
        val openPending =
            PendingIntent.getActivity(
                this,
                0,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

        val disconnectIntent =
            Intent(this, SessionForegroundService::class.java).apply { action = ACTION_DISCONNECT }
        val disconnectPending =
            PendingIntent.getService(
                this,
                1,
                disconnectIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vakhta)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(
                Notification.Action.Builder(
                        null,
                        getString(R.string.disconnect_btn),
                        disconnectPending,
                    )
                    .build()
            )
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "vakhta_active_session"
        private const val NOTIFICATION_ID = 4201
        private const val ACTION_UPDATE = "dev.johnrinehart.vakhta.ACTION_UPDATE"
        private const val ACTION_STOP = "dev.johnrinehart.vakhta.ACTION_STOP"
        private const val ACTION_DISCONNECT = "dev.johnrinehart.vakhta.ACTION_DISCONNECT"
        private const val EXTRA_TITLE = "title"
        private const val EXTRA_TEXT = "text"

        fun startOrUpdate(context: Context, title: String, text: String) {
            val intent =
                Intent(context, SessionForegroundService::class.java).apply {
                    action = ACTION_UPDATE
                    putExtra(EXTRA_TITLE, title)
                    putExtra(EXTRA_TEXT, text)
                }
            try {
                context.startForegroundService(intent)
            } catch (_: Throwable) {
                // Ignore if background FGS launch is disallowed.
            }
        }

        fun stop(context: Context) {
            try {
                context.stopService(Intent(context, SessionForegroundService::class.java))
            } catch (_: Throwable) {}
        }
    }
}
