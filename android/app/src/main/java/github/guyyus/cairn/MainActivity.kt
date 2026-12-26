// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/** Main screen: Settings, mode, Profiles and Start, then address, masking, and the log buttons. */
class MainActivity : Activity() {
    companion object {
        private const val REQ_VPN = 1001
        const val APP_VERSION = "0.1.0"
        const val CORE_VERSION = "0.3.0"

        fun modeName(mode: String): String = when (mode) {
            "raw" -> "Raw TUN"
            "proxy" -> "Proxy"
            "soar" -> "Soar"
            else -> "WG TUN"
        }
    }

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var store: Store
    private lateinit var startBtn: TextView
    private lateinit var statusText: TextView
    private lateinit var modeSeg: Ui.Segment
    private lateinit var lastLog: TextView

    private var mode = "wg"
    private var pendingProfile: Profile? = null
    private var lastCrash = ""

    private val poll = object : Runnable {
        override fun run() {
            refreshStatus()
            ui.postDelayed(this, 800)
        }
    }

    /** Android 6.0+ is not supported by this core. Show one dialog that closes the app; nothing else runs. */
    private fun showUnsupported() {
        val more = getString(R.string.unsupported_more)
        val text = getString(R.string.unsupported_text, Build.VERSION.RELEASE) + " " + more
        val sb = android.text.SpannableStringBuilder(text)
        val start = text.length - more.length
        sb.setSpan(object : android.text.style.ClickableSpan() {
            override fun onClick(w: View) {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://t.me/CairnOfficial/86")))
            }
        }, start, text.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        val tv = TextView(this).apply {
            setText(sb)
            textSize = 15f
            movementMethod = android.text.method.LinkMovementMethod.getInstance()
            setPadding(48, 24, 48, 8)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.unsupported_title)
            .setView(tv)
            .setCancelable(false)
            .setPositiveButton("OK") { _, _ -> finish() }
            .show()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 23) {
            showUnsupported()
            return
        }
        CrashLog.install(this)
        store = Store(this)
        mode = store.mode
        setContentView(buildRoot())
        refreshStatus()
        CrashLog.pending(this)?.let { text ->
            CrashLog.clear(this)
            AlertDialog.Builder(this)
                .setTitle("Прошлый сбой")
                .setMessage(text)
                .setPositiveButton("OK", null)
                .show()
        }
    }

    override fun onResume() {
        super.onResume()
        ui.post(poll)
    }

    override fun onPause() {
        ui.removeCallbacks(poll)
        saveTarget()
        super.onPause()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_VPN) return
        val p = pendingProfile
        pendingProfile = null
        if (resultCode == RESULT_OK && p != null) {
            launch(p)
        } else {
            CairnService.lastError = "Нет разрешения на VPN"
        }
    }

    private fun buildRoot(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(20))
        }

        // Card 1: Settings, mode, Profiles and Start.
        val c1 = Ui.card(this)
        c1.addView(Ui.button(this, "Настройки", 0, 0) { openSettings() }, Ui.lp(this, 0, 14))
        modeSeg = Ui.segment(this, listOf("wg" to "WG", "raw" to "Raw"), mode) { key ->
            mode = key
            store.mode = key
        }
        c1.addView(modeSeg.view, Ui.lp(this, 0, 14))

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Ui.button(this, "Профили", 0, 0) { openProfiles() }, Ui.weight(this, 1f, 10))
        startBtn = Ui.button(this, "Старт", 0, 0) { onStartStop() }
        row.addView(startBtn, Ui.weight(this, 1.3f))
        c1.addView(row, Ui.lp(this))

        statusText = Ui.text(this, "Отключено", 14f, Ui.MUTED)
        c1.addView(statusText, Ui.lp(this, 10, 0))
        root.addView(c1, Ui.lp(this, 0, 0))



        // Logs: separate screens, like the old version.
        val logRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        logRow.addView(Ui.button(this, "Логи", 0, 0) { openLogs(false) }, Ui.weight(this, 1f, 10))
        logRow.addView(Ui.button(this, "Debug логи", 0, 0) { openLogs(true) }, Ui.weight(this, 1f))
        root.addView(logRow, Ui.lp(this, 14, 0))

        lastLog = Ui.text(this, "Логов пока нет", 12f, Ui.MUTED)
        root.addView(lastLog, Ui.lp(this, 14, 0))

        // TURN provider at the bottom of the main screen.
        val c2 = Ui.card(this)
        c2.addView(Ui.text(this, "TURN-провайдер", 14f, Ui.MUTED), Ui.lp(this, 0, 0))
        val provSeg = Ui.segment(this, listOf("vk" to "VK", "wrtc" to "wRTC"), store.turnProvider) { key ->
            store.turnProvider = key
        }
        c2.addView(provSeg.view, Ui.lp(this, 10, 0))
        root.addView(c2, Ui.lp(this, 14, 0))

        return ScrollView(this).apply { addView(root) }
    }

    private fun openProfiles() {
        saveTarget()
        startActivity(Intent(this, ProfilesActivity::class.java))
    }

    private fun openLogs(debug: Boolean) {
        val i = Intent(this, LogsActivity::class.java)
        i.putExtra(LogsActivity.EXTRA_DEBUG, debug)
        startActivity(i)
    }

    // ---------------- start / stop ----------------

    private fun onStartStop() {
        if (SoarRunner.isRunning()) {
            SoarRunner.stop()
            return
        }
        if (CairnService.running) {
            startService(Intent(this, CairnService::class.java).setAction(CairnService.ACTION_STOP))
            return
        }
        if (CairnLib.error != null) {
            toast("Ядро не загрузилось: " + CairnLib.error)
            return
        }
        if (store.turnProvider == "wrtc") {
            val link = store.wrtcLink.trim()
            if (link.isBlank()) {
                toast("Добавьте ссылку wRTC в Настройках")
                return
            }
            startWith(Profile("wRTC", link, mode), true)
            return
        }
        val list = store.profiles()
        if (list.isEmpty()) {
            toast("Добавьте сервер в Профилях")
            return
        }
        val names = list.map { it.name + "  ·  " + modeName(it.mode) }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val tun = android.widget.Switch(this).apply {
            text = "TUN (VPN)"
            isChecked = true
        }
        col.addView(tun, Ui.lp(this, 0, 8))
        val lv = android.widget.ListView(this)
        lv.adapter = android.widget.ArrayAdapter(this, android.R.layout.simple_list_item_1, names)
        col.addView(lv, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(260)))
        val dialog = AlertDialog.Builder(this)
            .setTitle("Выберите профиль")
            .setView(col)
            .setNegativeButton("Отмена", null)
            .create()
        lv.setOnItemClickListener { _, _, pos, _ ->
            dialog.dismiss()
            startWith(list[pos], tun.isChecked)
        }
        dialog.show()
    }

    /** Loads the chosen server into the screen, then starts it. TUN off runs the profile as a plain SOCKS5 proxy. */
    private fun startWith(p: Profile, tunOn: Boolean) {
        if (p.target.isBlank()) {
            toast("У профиля не указан адрес")
            return
        }
        if (p.mode == "soar") {
            launchSoar(p)
            return
        }
        if (tunOn) {
            store.mode = mode
        }
        val run = Profile(p.name, p.target.trim(), if (tunOn) mode else "proxy")
        if (tunOn) {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                pendingProfile = run
                startActivityForResult(prep, REQ_VPN)
                return
            }
        }
        launch(run)
    }

    /** Soar runs inside libcairn.so with SOCKS on the listen address; no VPN permission needed. */
    private fun launchSoar(p: Profile) {
        val err = SoarRunner.start(this, p.target, store.listenAddr)
        if (err != null) toast(err)
    }

    private fun launch(p: Profile) {
        CairnService.lastError = ""
        if (p.mode == "soar") {
            launchSoar(p)
            return
        }
        store.logMark = if (store.clearLogsOnStart) newestLogLine() else ""
        startService(Launch.startIntent(this, store, p))
    }

    private fun saveTarget() {
    }

    private fun openSettings() {
        saveTarget()
        startActivity(Intent(this, SettingsActivity::class.java))
    }

    // ---------------- status ----------------

    private fun refreshStatus() {
        if (!::startBtn.isInitialized) return
        // A core panic is reported as "core crashed: ..."; show it once, and keep the app open.
        val crash = listOf(SoarRunner.state(), CairnService.lastError).firstOrNull { it.startsWith("core crashed") } ?: ""
        if (crash.isNotEmpty() && crash != lastCrash) {
            lastCrash = crash
            CrashLog.notify(this, "Cairn: ядро упало", crash)
        }
        val running = CairnService.running || SoarRunner.isRunning()
        val st = CairnService.status()
        val connected = running && st?.optString("state", "") == "connected"
        startBtn.text = if (running) "Остановить" else "Старт"
        lastLog.text = lastLogLine()

        val err = CairnService.lastError
        statusText.text = when {
            CairnLib.error != null -> "Ядро не загрузилось"
            SoarRunner.isRunning() -> "Soar запущен · 127.0.0.1:9334"
            connected -> {
                val since = if (CairnService.connectedAt == 0L) 0L
                    else android.os.SystemClock.elapsedRealtime() - CairnService.connectedAt
                "Подключено · " + modeName(mode) + " · " + CairnService.fmtElapsed(since) +
                    "\n↑ " + CairnService.fmtBytes(st?.optLong("bytes_up", 0L) ?: 0L) +
                    "   ↓ " + CairnService.fmtBytes(st?.optLong("bytes_down", 0L) ?: 0L)
            }
            running -> "Подключение… · " + modeName(mode)
            err.isNotEmpty() -> err
            else -> "Отключено"
        }
    }

    private fun newestLogLine(): String {
        if (CairnLib.error != null) return ""
        return try {
            val arr = org.json.JSONArray(Cairn.logsJson() ?: "[]")
            if (arr.length() == 0) "" else arr.optJSONObject(arr.length() - 1)?.optString("line", "") ?: ""
        } catch (t: Throwable) {
            ""
        }
    }

    /** Newest log line, shown under the log buttons so the screen is not empty. */
    private fun lastLogLine(): String {
        if (CairnLib.error != null) return "Ядро не загрузилось"
        return try {
            val arr = org.json.JSONArray(Cairn.logsJson() ?: "[]")
            if (arr.length() == 0) "Логов пока нет" else arr.optJSONObject(arr.length() - 1)?.optString("line", "") ?: ""
        } catch (t: Throwable) {
            ""
        }
    }

    private fun coreState(): String {
        if (CairnLib.error != null) return ""
        return try {
            org.json.JSONObject(Cairn.statusJson() ?: "").optString("state", "")
        } catch (t: Throwable) {
            ""
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
