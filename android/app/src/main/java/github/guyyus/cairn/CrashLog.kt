// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.content.Context
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Keeps the last uncaught Java exception in files/crash.txt so the next launch can show it. Native crashes are not caught. */
object CrashLog {
    private const val NAME = "crash.txt"

    fun install(ctx: Context) {
        val app = ctx.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
                val sw = StringWriter()
                e.printStackTrace(PrintWriter(sw))
                File(app.filesDir, NAME).writeText("$stamp\nthread: ${t.name}\n$sw")
                notify(app, "Cairn: сбой приложения", (e.toString()))
            } catch (ignored: Exception) {
            }
            previous?.uncaughtException(t, e)
        }
    }

    private const val CHANNEL = "crash"
    private const val NOTE_ID = 77

    /** Posts a notification with crash details. Safe to call from any thread and on any API level. */
    fun notify(ctx: Context, title: String, text: String) {
        try {
            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
            val b: android.app.Notification.Builder
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                if (nm.getNotificationChannel(CHANNEL) == null) {
                    nm.createNotificationChannel(
                        android.app.NotificationChannel(CHANNEL, "Сбои", android.app.NotificationManager.IMPORTANCE_HIGH)
                    )
                }
                b = android.app.Notification.Builder(ctx, CHANNEL)
            } else {
                b = android.app.Notification.Builder(ctx)
            }
            val n = b.setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle(title)
                .setContentText(text.lineSequence().firstOrNull() ?: "")
                .setStyle(android.app.Notification.BigTextStyle().bigText(text.take(1500)))
                .setAutoCancel(true)
                .build()
            nm.notify(NOTE_ID, n)
        } catch (ignored: Throwable) {
        }
    }

    fun pending(ctx: Context): String? {
        val f = File(ctx.filesDir, NAME)
        return if (f.exists()) try { f.readText() } catch (e: Exception) { null } else null
    }

    fun clear(ctx: Context) {
        File(ctx.filesDir, NAME).delete()
    }
}
