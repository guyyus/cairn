// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.content.Intent
import android.app.AlertDialog
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/** Import on top, saved servers below. Each server is named by its domain or IP. */
class ProfilesActivity : Activity() {
    override fun attachBaseContext(base: android.content.Context) {
        super.attachBaseContext(Locales.wrap(base))
    }

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var store: Store
    private lateinit var listBox: LinearLayout
    private lateinit var importInput: EditText
    private lateinit var importMsg: TextView
    private lateinit var testBtn: android.widget.Button
    private lateinit var resultView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = Store(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(20))
        }

        val top = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        top.addView(Ui.text(this, "Профили", 24f, Ui.TEXT, true), Ui.weight(this, 1f))
        top.addView(Ui.button(this, "Назад", 0, 0) { finish() }, Ui.wrap(this, 0))
        root.addView(top, Ui.lp(this, 0, 14))

        val imp = Ui.card(this)
        imp.addView(Ui.text(this, "Импорт", 17f, Ui.TEXT, true), Ui.lp(this, 0, 6))
        imp.addView(
            Ui.text(this, "Ссылки qwdtt://, wdtt://, cairn:// или пароль@ip. Можно несколько, через пробел или с новой строки.", 13f, Ui.MUTED),
            Ui.lp(this)
        )
        importInput = EditText(this).apply {
            minLines = 3
            gravity = Gravity.TOP
            textSize = 14f
        }
        imp.addView(importInput, Ui.lp(this, 8, 0))
        imp.addView(Ui.button(this, "Импортировать", 0, 0) { doImport() }, Ui.lp(this, 8, 0))
        importMsg = Ui.text(this, "", 13f, Ui.MUTED)
        imp.addView(importMsg, Ui.lp(this, 6, 0))
        root.addView(imp, Ui.lp(this, 0, 0))

        testBtn = Ui.button(this, "Проверить все через туннель", 0, 0) { testAll() }
        root.addView(testBtn, Ui.lp(this, 14, 0))
        resultView = Ui.text(this, "", 13f, Ui.MUTED)
        root.addView(resultView, Ui.lp(this, 6, 0))

        val list = Ui.card(this)
        list.addView(Ui.text(this, "Серверы", 17f, Ui.TEXT, true), Ui.lp(this, 0, 6))
        listBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        list.addView(listBox, Ui.lp(this))
        root.addView(list, Ui.lp(this, 14, 0))

        setContentView(ScrollView(this).apply { addView(root) })
        renderProfiles()
    }

    private fun renderProfiles() {
        listBox.removeAllViews()
        val all = store.profiles()
        if (all.isEmpty()) {
            listBox.addView(Ui.text(this, "Серверов пока нет. Вставьте ссылку выше и нажмите «Импортировать».", 13f, Ui.MUTED))
            return
        }
        for ((i, p) in all.withIndex()) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            row.addView(Ui.text(this, p.name, 16f, Ui.TEXT), Ui.weight(this, 1f, 8))
            row.addView(Ui.button(this, "Удалить", 0, 0) { confirmDelete(i) }, Ui.wrap(this, 0))
            listBox.addView(row, Ui.lp(this, 0, 8))
        }
    }

    private fun confirmDelete(index: Int) {
        val name = store.profiles().getOrNull(index)?.name ?: return
        AlertDialog.Builder(this)
            .setTitle("Удалить сервер «$name»?")
            .setPositiveButton("Удалить") { _, _ ->
                store.removeProfile(index)
                renderProfiles()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun doImport() {
        val text = importInput.text.toString()
        if (text.isBlank()) {
            importMsg.text = "Вставьте хотя бы одну ссылку"
            return
        }
        importMsg.text = "Определяем адреса…"
        Thread {
            val msg = try {
                val res = ProfileParser.parse(text)
                for (p in res.profiles) store.addProfile(p)
                "Добавлено: " + res.profiles.size + ", пропущено: " + res.skipped +
                    res.reasons.joinToString("") { "\n" + it }
            } catch (t: Throwable) {
                "Ошибка: " + t.javaClass.simpleName
            }
            val done = msg.startsWith("Добавлено")
            ui.post {
                importMsg.text = msg
                if (done) importInput.setText("")
                renderProfiles()
            }
        }.start()
    }

    /** Tests every profile one at a time: start it through the tunnel (SOCKS mode), send an HTTP request, stop. */
    private fun testAll() {
        if (CairnService.running) {
            toast("Сначала остановите туннель")
            return
        }
        val list = store.profiles()
        if (list.isEmpty()) {
            toast("Серверов нет")
            return
        }
        testBtn.isEnabled = false
        resultView.text = ""
        Thread {
            val lines = ArrayList<String>()
            for (p in list) {
                if (p.mode == "soar") {
                    lines.add(p.name + " — Soar: проверка пока не поддерживается")
                    continue
                }
                ui.post { resultView.text = "Проверяем: " + p.name }
                lines.add(p.name + " — " + testOne(p))
                val snapshot = lines.joinToString("\n")
                ui.post { resultView.text = snapshot }
            }
            ui.post { testBtn.isEnabled = true }
        }.start()
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private fun testOne(p: Profile): String {
        val intent = Launch.startIntent(this, store, Profile(p.name, p.target, "proxy"))
        startService(intent)
        val deadline = System.currentTimeMillis() + 25_000L
        var connected = false
        while (System.currentTimeMillis() < deadline) {
            Thread.sleep(500)
            if (CairnService.status()?.optString("state", "") == "connected") {
                connected = true
                break
            }
            if (!CairnService.running) break
        }
        if (!connected) {
            val why = CairnService.lastError
            stopTunnel()
            return "не подключился" + (if (why.isNotEmpty()) " (" + why + ")" else "")
        }
        val t0 = System.currentTimeMillis()
        val code = try {
            probeVia("http://connectivitycheck.gstatic.com/generate_204")
        } catch (t: Throwable) {
            -1
        }
        val ms = System.currentTimeMillis() - t0
        stopTunnel()
        return if (code == 204 || code == 200) "HTTP " + code + ", " + ms + " мс" else "нет ответа (HTTP " + code + ")"
    }

    private fun stopTunnel() {
        startService(Intent(this, CairnService::class.java).setAction(CairnService.ACTION_STOP))
        val deadline = System.currentTimeMillis() + 10_000L
        while (CairnService.running && System.currentTimeMillis() < deadline) Thread.sleep(300)
    }

    /** HTTP request through the tunnel's local SOCKS proxy. Returns the status code, or -1. */
    private fun probeVia(url: String): Int {
        val parts = store.listenAddr.split(":")
        val proxy = java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress(parts[0], parts[1].toInt()))
        val conn = java.net.URL(url).openConnection(proxy) as java.net.HttpURLConnection
        conn.connectTimeout = 8000
        conn.readTimeout = 8000
        conn.instanceFollowRedirects = false
        return try {
            conn.responseCode
        } catch (e: java.io.IOException) {
            -1
        } finally {
            conn.disconnect()
        }
    }
}
