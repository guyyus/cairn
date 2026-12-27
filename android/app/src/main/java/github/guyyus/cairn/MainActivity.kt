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
    override fun attachBaseContext(base: android.content.Context) {
        super.attachBaseContext(Locales.wrap(base))
    }

    companion object {
        private const val REQ_VPN = 1001
        const val APP_VERSION = "0.2.0"
        const val CORE_VERSION = "0.4.0"

        fun modeName(mode: String): String = when (mode) {
            "raw" -> "Raw TUN"
            "proxy" -> "Proxy"
            "soar" -> "Soar"
            "wrtc" -> "wRTC"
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
                .setTitle(getString(R.string.last_crash))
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
            CairnService.lastError = getString(R.string.no_vpn_permission)
        }
    }

    private fun buildRoot(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(20))
        }

        // Card 1: Settings, mode, Profiles and Start.
        val c1 = Ui.card(this)
        c1.addView(Ui.button(this, getString(R.string.btn_settings), 0, 0) { openSettings() }, Ui.lp(this, 0, 14))
        modeSeg = Ui.segment(this, listOf("wg" to "WG", "raw" to "Raw"), mode) { key ->
            mode = key
            store.mode = key
        }
        c1.addView(modeSeg.view, Ui.lp(this, 0, 14))

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Ui.button(this, getString(R.string.btn_profiles), 0, 0) { openProfiles() }, Ui.weight(this, 1f, 10))
        startBtn = Ui.button(this, getString(R.string.btn_start), 0, 0) { onStartStop() }
        row.addView(startBtn, Ui.weight(this, 1.3f))
        c1.addView(row, Ui.lp(this))

        statusText = Ui.text(this, getString(R.string.state_off), 14f, Ui.MUTED)
        c1.addView(statusText, Ui.lp(this, 10, 0))
        root.addView(c1, Ui.lp(this, 0, 0))



        // Logs: separate screens, like the old version.
        val logRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        logRow.addView(Ui.button(this, getString(R.string.btn_logs), 0, 0) { openLogs(false) }, Ui.weight(this, 1f, 10))
        logRow.addView(Ui.button(this, getString(R.string.btn_debug_logs), 0, 0) { openLogs(true) }, Ui.weight(this, 1f))
        root.addView(logRow, Ui.lp(this, 14, 0))

        lastLog = Ui.text(this, getString(R.string.no_logs), 12f, Ui.MUTED)
        root.addView(lastLog, Ui.lp(this, 14, 0))

        val tp = Ui.card(this)
        tp.addView(Ui.text(this, "TURN Provider", 14f, Ui.MUTED), Ui.lp(this, 0, 0))
        tp.addView(Ui.segment(this, listOf("vk" to "VK", "wrtc" to "wRTC"), store.turnProvider) { key ->
            store.turnProvider = key
        }.view, Ui.lp(this, 10, 0))
        root.addView(tp, Ui.lp(this, 14, 0))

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
            toast(getString(R.string.core_not_loaded_prefix) + CairnLib.error)
            return
        }
        val list = store.profiles().filter { providerOf(it) == store.turnProvider }
        if (list.isEmpty()) {
            toast(if (store.turnProvider == "wrtc") getString(R.string.need_wrtc_profile) else getString(R.string.need_profile))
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
            .setTitle(getString(R.string.pick_profile))
            .setView(col)
            .setNegativeButton(getString(R.string.btn_cancel), null)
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
            toast(getString(R.string.profile_no_address))
            return
        }
        if (p.mode == "soar") {
            launchSoar(p)
            return
        }
        if (tunOn) {
            store.mode = mode
        }
        val run = Profile(p.name, p.target.trim(), if (p.mode == "wrtc") "wrtc" else if (tunOn) mode else "proxy")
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
            CrashLog.notify(this, getString(R.string.crash_title), crash)
        }
        val running = CairnService.running || SoarRunner.isRunning()
        val st = CairnService.status()
        val connected = running && st?.optString("state", "") == "connected"
        startBtn.text = if (running) getString(R.string.btn_stop) else getString(R.string.btn_start)
        lastLog.text = lastLogLine()

        val err = CairnService.lastError
        statusText.text = when {
            CairnLib.error != null -> getString(R.string.core_not_loaded)
            SoarRunner.isRunning() -> getString(R.string.soar_running)
            connected -> {
                val since = if (CairnService.connectedAt == 0L) 0L
                    else android.os.SystemClock.elapsedRealtime() - CairnService.connectedAt
                getString(R.string.connected_prefix) + CairnService.fmtElapsed(since) +
                    " • ↑ " + CairnService.fmtBytes(st?.optLong("bytes_up", 0L) ?: 0L) +
                    " ↓ " + CairnService.fmtBytes(st?.optLong("bytes_down", 0L) ?: 0L)
            }
            running -> getString(R.string.connecting_prefix) + modeName(mode)
            err.isNotEmpty() -> err
            else -> getString(R.string.state_off)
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
        if (CairnLib.error != null) return getString(R.string.core_not_loaded)
        return try {
            val arr = org.json.JSONArray(Cairn.logsJson() ?: "[]")
            if (arr.length() == 0) getString(R.string.no_logs) else arr.optJSONObject(arr.length() - 1)?.optString("line", "") ?: ""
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
