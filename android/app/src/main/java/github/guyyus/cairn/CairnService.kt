package github.guyyus.cairn

import android.annotation.TargetApi
import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import org.json.JSONObject

class CairnService : VpnService() {
    companion object {
        const val ACTION_START = "github.guyyus.cairn.START"
        const val ACTION_STOP = "github.guyyus.cairn.STOP"
        const val EXTRA_TARGET = "target"
        const val EXTRA_LISTEN = "listen"
        /** WDTT's user port. Soar uses the same port, and only one of them runs at a time. */
        const val CORE_LISTEN = "127.0.0.1:9334"
        const val EXTRA_LINKS = "links"
        const val EXTRA_LOGIN = "login"
        const val EXTRA_PASSWORD = "password"
        const val EXTRA_MODE = "mode"
        const val EXTRA_TUN = "tun"
        const val DEVICE_ID = "pwdtt-cli"

        private const val NOTE_ID = 7
        private const val CHANNEL_ID = "cairn-run"
        private const val FIRST_CONNECT_LIMIT_MS = 45_000L
        private const val RETRY_DELAY_MS = 10_000L

        @Volatile var running = false
        @Volatile var lastError = ""
        /** elapsedRealtime when the current connection came up; 0 when not connected. */
        @Volatile var connectedAt = 0L
        @Volatile var activeMode = "auto"
        @Volatile private var watchdogGen = 0
        @Volatile private var currentInstance: CairnService? = null

        /** Status from the core as JSON, or null if the core is unavailable. */
        fun status(): org.json.JSONObject? = try {
            if (CairnLib.error != null) null else org.json.JSONObject(Cairn.statusJson() ?: "")
        } catch (t: Throwable) {
            null
        }

        fun fmtBytes(n: Long): String = when {
            n >= 1L shl 30 -> String.format(java.util.Locale.US, "%.1f GB", n / (1L shl 30).toDouble())
            n >= 1L shl 20 -> String.format(java.util.Locale.US, "%.1f MB", n / (1L shl 20).toDouble())
            n >= 1L shl 10 -> String.format(java.util.Locale.US, "%.1f KB", n / (1L shl 10).toDouble())
            else -> "$n B"
        }

        fun fmtElapsed(ms: Long): String {
            val sec = (ms / 1000).coerceAtLeast(0L)
            return String.format(java.util.Locale.US, "%02d:%02d:%02d", sec / 3600, sec / 60 % 60, sec % 60)
        }

        @JvmStatic
        fun protectSocketFd(fd: Int): Boolean {
            val svc = currentInstance ?: return true
            if (fd < 0) return false
            return try {
                svc.protect(fd)
            } catch (ignored: Throwable) {
                false
            }
        }
    }

    private var tunPfd: ParcelFileDescriptor? = null
    private var wake: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        CrashLog.install(this)
        currentInstance = this
    }

    override fun onDestroy() {
        if (currentInstance === this) {
            currentInstance = null
        }
        closeTun()
        releaseWake()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        currentInstance = this
        when {
            intent?.action == ACTION_START -> {
                rememberStart(intent)
                startCore(intent)
            }
            intent?.action == ACTION_STOP -> stopCore()
            intent == null && wasRunning() -> startCore(rebuildStart())
            else -> stopSelf()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopCore()
        super.onRevoke()
    }

    private fun runPrefs() = getSharedPreferences("cairn-run", MODE_PRIVATE)

    private fun rememberStart(i: Intent) {
        runPrefs().edit()
            .putBoolean("on", true)
            .putString(EXTRA_TARGET, i.getStringExtra(EXTRA_TARGET) ?: "")
            .putString(EXTRA_LISTEN, i.getStringExtra(EXTRA_LISTEN) ?: "127.0.0.1:9334")
            .putInt(EXTRA_LINKS, i.getIntExtra(EXTRA_LINKS, 8))
            .putString(EXTRA_LOGIN, i.getStringExtra(EXTRA_LOGIN) ?: "")
            .putString(EXTRA_PASSWORD, i.getStringExtra(EXTRA_PASSWORD) ?: "")
            .putString(EXTRA_MODE, i.getStringExtra(EXTRA_MODE) ?: "auto")
            .putBoolean(EXTRA_TUN, i.getBooleanExtra(EXTRA_TUN, false))
            .apply()
    }

    private fun forgetStart() {
        runPrefs().edit().clear().apply()
    }

    private fun wasRunning() = runPrefs().getBoolean("on", false)

    /** Setting "Переподключаться при ошибке", stored by Store. */
    private fun autoReconnectOn() = getSharedPreferences("cairn", MODE_PRIVATE).getBoolean("auto_reconnect", true)

    private fun rebuildStart(): Intent {
        val p = runPrefs()
        return Intent(ACTION_START)
            .putExtra(EXTRA_TARGET, p.getString(EXTRA_TARGET, "") ?: "")
            .putExtra(EXTRA_LISTEN, p.getString(EXTRA_LISTEN, "127.0.0.1:9334") ?: "127.0.0.1:9334")
            .putExtra(EXTRA_LINKS, p.getInt(EXTRA_LINKS, 8))
            .putExtra(EXTRA_LOGIN, p.getString(EXTRA_LOGIN, "") ?: "")
            .putExtra(EXTRA_PASSWORD, p.getString(EXTRA_PASSWORD, "") ?: "")
            .putExtra(EXTRA_MODE, p.getString(EXTRA_MODE, "auto") ?: "auto")
            .putExtra(EXTRA_TUN, p.getBoolean(EXTRA_TUN, false))
    }

    private fun establishTun(address: String = "10.66.0.2", prefix: Int = 32, mtu: Int = 1280): Int {
        if (tunPfd != null) return tunPfd?.fd ?: -1
        if (VpnService.prepare(this) != null) {
            return -1
        }
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .addAddress(address, prefix)
            .addRoute("0.0.0.0", 0)
            .setMtu(mtu)
        if (Build.VERSION.SDK_INT >= 21) {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (ignored: Throwable) {
            }
        }
        val pfd = builder.establish() ?: return -1
        tunPfd = pfd
        return pfd.fd
    }

    private fun closeTun() {
        if (CairnLib.error == null) {
            try {
                Cairn.setTunFd(-1)
                Cairn.setTunMode(0)
            } catch (ignored: Throwable) {
            }
        }
        try {
            tunPfd?.close()
        } catch (ignored: Throwable) {
        }
        tunPfd = null
    }

    private fun acquireWake() {
        try {
            val pm = getSystemService(POWER_SERVICE) as PowerManager
            if (wake == null) {
                wake = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "cairn:core").apply {
                    setReferenceCounted(false)
                }
            }
            if (wake?.isHeld != true) wake?.acquire()
        } catch (ignored: Throwable) {
        }
    }

    private fun releaseWake() {
        try {
            if (wake?.isHeld == true) wake?.release()
        } catch (ignored: Throwable) {
        }
    }

    private fun startCore(intent: Intent) {
        if (running) return
        CairnLib.error?.let {
            lastError = it
            stopSelf()
            return
        }
        lastError = ""
        startForeground(NOTE_ID, notification())
        ticker.removeCallbacks(tick)
        ticker.post(tick)
        acquireWake()
        launch(intent)
    }

    private fun supportsWg(): Boolean = try {
        Cairn.setWg(0)
        true
    } catch (ignored: UnsatisfiedLinkError) {
        false
    }

    private fun supportsTun(): Boolean = try {
        Cairn.setTunMode(0)
        true
    } catch (ignored: UnsatisfiedLinkError) {
        false
    }

    private fun runOnce(
        target: String,
        listen: String,
        links: Int,
        login: String,
        password: String,
        useWg: Boolean,
        tunActive: Boolean
    ): Int {
        if (CairnLib.error != null) {
            lastError = "Ядро не загрузилось: " + CairnLib.error
            return -1
        }
        Cairn.setServiceClass(CairnService::class.java)
        Cairn.setDebug(1)
        if (supportsTun()) {
            Cairn.setTunMode(if (tunActive) 1 else 0)
            if (tunActive) {
                val fd = establishTun()
                if (fd < 0) {
                    lastError = "Не удалось создать TUN-интерфейс"
                    return -1
                }
                Cairn.setTunFd(fd)
            } else {
                Cairn.setTunFd(-1)
            }
        }
        if (supportsWg()) {
            Cairn.setWg(if (useWg) 1 else 0)
        }
        Cairn.setLinks(links)
        Cairn.setAuth(login, password)
        return Cairn.start(target, CORE_LISTEN, DEVICE_ID)
    }

    private fun launch(intent: Intent) {
        val target = intent.getStringExtra(EXTRA_TARGET) ?: ""
        val listen = intent.getStringExtra(EXTRA_LISTEN) ?: "127.0.0.1:9334"
        val links = intent.getIntExtra(EXTRA_LINKS, 8)
        val login = intent.getStringExtra(EXTRA_LOGIN) ?: ""
        val password = intent.getStringExtra(EXTRA_PASSWORD) ?: ""
        val prefMode = intent.getStringExtra(EXTRA_MODE) ?: "auto"
        val tunRequested = intent.getBooleanExtra(EXTRA_TUN, false)

        running = true
        val gen = ++watchdogGen

        Thread {
            val wgAvailable = supportsWg()
            val tunAvailable = supportsTun()
            val useTun = tunRequested && tunAvailable
            val firstWg = false // Raw first; WireGuard is the fallback
            activeMode = if (useTun) "tun" else if (firstWg) "wireguard" else "raw"

            var thrown: String? = null
            var rc = try {
                runOnce(target, listen, links, login, password, firstWg, useTun)
            } catch (t: Throwable) {
                thrown = t.toString()
                -1
            }

            if (rc < 0 && !firstWg && wgAvailable && running) {
                val errNow = thrown ?: (try { Cairn.lastError() } catch (ignored: Throwable) { null }).orEmpty()
                if (!errNow.contains("Пароль отклонён")) {
                    activeMode = if (useTun) "tun" else "wireguard"
                    thrown = null
                    Thread.sleep(600)
                    if (running) {
                        rc = try {
                            runOnce(target, listen, links, login, password, true, useTun)
                        } catch (t: Throwable) {
                            thrown = t.toString()
                            -1
                        }
                    }
                }
            }

            if (rc < 0) {
                val detail = thrown
                    ?: (try { Cairn.lastError() } catch (ignored: Throwable) { null })
                    ?: ""
                lastError = if (detail.contains("Пароль отклонён")) detail else "Ошибка подключения, проверьте логи"
                if (lastError.contains("Пароль отклонён") || !running) {
                    running = false
                    closeTun()
                    forgetStart()
                    releaseWake()
                    stopForeground(true)
                    stopSelf()
                } else {
                    if (!autoReconnectOn()) {
                        running = false
                        closeTun()
                        forgetStart()
                        releaseWake()
                        stopForeground(true)
                        stopSelf()
                    } else {
                        Thread.sleep(RETRY_DELAY_MS)
                        if (running) launch(intent)
                    }
                }
            } else {
                watchdog(gen, intent)
            }
        }.start()
    }

    private fun watchdog(gen: Int, intent: Intent) {
        Thread {
            var hadGood = false
            val startedAt = SystemClock.elapsedRealtime()
            while (running && gen == watchdogGen) {
                Thread.sleep(3000)
                if (!running || gen != watchdogGen) break
                val now = SystemClock.elapsedRealtime()
                if (currentState() == "connected") {
                    hadGood = true
                } else if (!hadGood && now - startedAt > FIRST_CONNECT_LIMIT_MS) {
                    restart(intent)
                    break
                }
            }
        }.start()
    }

    private fun restart(intent: Intent) {
        try {
            Cairn.stop(); Cairn.frontStop()
        } catch (ignored: Throwable) {
        }
        Thread.sleep(1500)
        if (running) launch(intent)
    }

    private fun currentState(): String {
        if (CairnLib.error != null) return ""
        return try {
            JSONObject(Cairn.statusJson() ?: "").optString("state", "")
        } catch (ignored: Throwable) {
            ""
        }
    }

    private fun stopCore() {
        if (CairnLib.error == null) {
            Thread {
                try { Cairn.stop(); Cairn.frontStop() } catch (ignored: Throwable) { }
            }.start()
        }
        running = false
        watchdogGen++
        closeTun()
        forgetStart()
        releaseWake()
        stopForeground(true)
        stopSelf()
    }

    private val ticker = android.os.Handler(android.os.Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() {
            if (!running) {
                connectedAt = 0L
                return
            }
            val connected = status()?.optString("state", "") == "connected"
            if (connected && connectedAt == 0L) connectedAt = SystemClock.elapsedRealtime()
            if (!connected) connectedAt = 0L
            (getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager).notify(NOTE_ID, notification())
            ticker.postDelayed(this, 2000)
        }
    }

    private fun notification(): Notification {
        val immutable = if (Build.VERSION.SDK_INT >= 23) 0x04000000 else 0
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), immutable)
        val stop = PendingIntent.getService(
            this, 1, Intent(this, CairnService::class.java).setAction(ACTION_STOP), immutable
        )
        val st = status()
        val connected = st?.optString("state", "") == "connected"
        val title = when {
            connected -> "Cairn · подключено"
            running -> "Cairn · подключение…"
            else -> getString(R.string.app_name)
        }
        val body = if (connected) {
            fmtElapsed(SystemClock.elapsedRealtime() - connectedAt) + " · ↑ " +
                fmtBytes(st?.optLong("bytes_up", 0L) ?: 0L) + " ↓ " + fmtBytes(st?.optLong("bytes_down", 0L) ?: 0L)
        } else {
            getString(R.string.notify_running)
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            ensureChannel()
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, getString(R.string.notify_stop), stop)
            .build()
    }

    @TargetApi(26)
    private fun ensureChannel() {
        val nm = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                android.app.NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.app_name),
                    android.app.NotificationManager.IMPORTANCE_LOW
                )
            )
        }
    }
}
