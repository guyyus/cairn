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
            } catch (ignored: Exception) {
            }
            previous?.uncaughtException(t, e)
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
