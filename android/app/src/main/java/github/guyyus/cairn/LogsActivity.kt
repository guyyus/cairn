// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray

/** Full-screen log view. "Logs" hides debug lines; "Debug logs" shows everything. The only coloured text in the app. */
class LogsActivity : Activity() {
    override fun attachBaseContext(base: android.content.Context) {
        super.attachBaseContext(Locales.wrap(base))
    }

    companion object {
        const val EXTRA_DEBUG = "debug"
        private const val MENU_COPY = 1
        private const val MENU_SAVE = 2
        private val C_ERROR = Color.parseColor("#FF8A8A")
        private val C_WARN = Color.parseColor("#F5D08A")
        private val C_DEBUG = Color.parseColor("#8A8A96")
        private val C_INFO = Color.parseColor("#ECEAF5")
    }

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var store: Store
    private lateinit var text: TextView
    private lateinit var scroll: ScrollView
    private var showDebug = false
    private var lastOut = ""

    private val poll = object : Runnable {
        override fun run() {
            refresh()
            ui.postDelayed(this, 800)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = Store(this)
        showDebug = intent.getBooleanExtra(EXTRA_DEBUG, false)
        title = if (showDebug) "Debug logs" else "Logs"
        actionBar?.setDisplayHomeAsUpEnabled(true)
        text = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setPadding(dp(8), dp(8), dp(8), dp(8))
        }
        scroll = ScrollView(this).apply { addView(text) }
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(Ui.button(this, getString(R.string.btn_clear), 0, 0) { clearView() }, Ui.lp(this, 8, 8))
        col.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(col)
    }

    override fun onResume() {
        super.onResume()
        ui.post(poll)
    }

    override fun onPause() {
        ui.removeCallbacks(poll)
        super.onPause()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menu.add(0, MENU_COPY, 0, getString(R.string.menu_copy))
        menu.add(0, MENU_SAVE, 1, getString(R.string.menu_save))
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            android.R.id.home -> {
                finish()
                true
            }
            MENU_COPY -> {
                val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("cairn-logs", text.text))
                Toast.makeText(this, getString(R.string.logs_copied), Toast.LENGTH_SHORT).show()
                true
            }
            MENU_SAVE -> {
                try {
                    val where = saveLogFile(this, text.text.toString())
                    Toast.makeText(this, getString(R.string.logs_saved, where), Toast.LENGTH_LONG).show()
                } catch (e: Exception) {
                    Toast.makeText(this, getString(R.string.logs_save_failed), Toast.LENGTH_SHORT).show()
                }
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    /** Hides everything logged so far. The core's buffer is kept; the view starts after the newest line. */
    private fun clearView() {
        var mark = ""
        try {
            val arr = org.json.JSONArray(Cairn.logsJson() ?: "[]")
            if (arr.length() > 0) mark = arr.optJSONObject(arr.length() - 1)?.optString("line", "") ?: ""
        } catch (t: Throwable) {
        }
        store.logMark = mark
        lastOut = ""
        refresh()
    }

    private fun colorFor(level: String): Int = when (level) {
        "error" -> C_ERROR
        "warn" -> C_WARN
        "debug" -> C_DEBUG
        else -> C_INFO
    }

    private fun refresh() {
        CairnLib.error?.let {
            text.text = getString(R.string.core_not_loaded_fmt, it)
            return
        }
        val raw = try { Cairn.logsJson() } catch (t: Throwable) { null } ?: "[]"
        val arr = try { JSONArray(raw) } catch (e: Exception) { JSONArray() }
        val sb = SpannableStringBuilder()
        var from = 0
        val mark = store.logMark
        if (mark.isNotEmpty()) {
            for (i in arr.length() - 1 downTo 0) {
                if (arr.optJSONObject(i)?.optString("line", "") == mark) {
                    from = i + 1
                    break
                }
            }
        }
        for (i in from until arr.length()) {
            val e = arr.optJSONObject(i) ?: continue
            val level = e.optString("level", "info")
            if (!showDebug && level == "debug") continue
            val start = sb.length
            sb.append(e.optString("line", "")).append('\n')
            sb.setSpan(ForegroundColorSpan(colorFor(level)), start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        if (sb.isEmpty()) {
            sb.append(getString(R.string.no_logs))
            sb.setSpan(ForegroundColorSpan(C_DEBUG), 0, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        val out = sb.toString()
        if (out != lastOut) {
            lastOut = out
            text.text = sb
            if (store.autoScroll) scroll.post { scroll.fullScroll(View.FOCUS_DOWN) }
        }
    }
}
