// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast

/** Settings in the qWDTT layout (Android 4.4 switches), plus the server list. */
class SettingsActivity : Activity() {
    companion object {
        private const val TELEGRAM_CAIRN = "https://t.me/CairnOfficial"
        private const val TELEGRAM_DARKBIT = "https://t.me/darkbit_chat"
        private const val GITHUB = "https://github.com/guyyus/cairn"
        private val PINK = Color.parseColor("#F5A3A3")
    }

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var store: Store
    private lateinit var rawBox: LinearLayout
    private lateinit var socksBox: LinearLayout
    private lateinit var updStatus: TextView
    private lateinit var updDetails: TextView
    private var checking = false
    private var releaseUrl = GITHUB + "/releases"
    private val dnsNotes = ArrayList<TextView>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = Store(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(20))
        }

        // Header: title and close.
        val top = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        top.addView(Ui.text(this, "Настройки", 24f, Ui.TEXT, true), Ui.weight(this, 1f))
        top.addView(TextView(this).apply {
            text = "✕"
            textSize = 24f
            setTextColor(Ui.MUTED)
            setPadding(dp(12), dp(4), dp(12), dp(4))
            setOnClickListener { finish() }
        })
        root.addView(top, Ui.lp(this, 0, 14))


        // Connection.
        val cc = Ui.card(this)
        cc.addView(Ui.button(this, "Проверить DNS", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { checkDns() }, Ui.lp(this))
        cc.addView(dnsNote(), Ui.lp(this, 8, 0))

        cc.addView(heading("Режим подключения"), Ui.lp(this, 16, 6))
        cc.addView(muted("Оба варианта — полноценный VPN (весь трафик через туннель), отличается только транспортный протокол. WireGuard — основной, проверенный. Raw — без WireGuard вообще, эксперимент. SOCKS5 — без VPN-разрешения, прокси вручную."))
        cc.addView(Ui.segment(this, listOf("wg" to "WG", "raw" to "Raw", "proxy" to "SOCKS5"), store.mode) { key ->
            store.mode = key
            rawBox.visibility = if (key == "raw") View.VISIBLE else View.GONE
            socksBox.visibility = if (key == "proxy") View.VISIBLE else View.GONE
        }.view, Ui.lp(this, 10, 0))

        rawBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        rawBox.addView(pink("Требует сервер, собранный с -listen-raw. Несовместим со старыми серверами — если Raw не подключается, используйте режим WG."), Ui.lp(this, 10, 6))
        rawBox.addView(EditText(this).apply {
            hint = "Порт сервера (-listen-raw), например 56003"
            inputType = InputType.TYPE_CLASS_NUMBER
            setTextColor(Ui.TEXT)
            setHintTextColor(Ui.MUTED)
            textSize = 16f
            setSingleLine(true)
            if (store.rawPort > 0) setText(store.rawPort.toString())
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setOnFocusChangeListener { _, hasFocus ->
                if (!hasFocus) store.rawPort = text.toString().toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
            }
        }, Ui.lp(this))
        rawBox.visibility = if (store.mode == "raw") View.VISIBLE else View.GONE
        cc.addView(rawBox)

        socksBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        socksBox.addView(muted("Локальный адрес прокси"), Ui.lp(this, 10, 4))
        socksBox.addView(EditText(this).apply {
            setText(store.listenAddr)
            setTextColor(Ui.TEXT)
            textSize = 16f
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setOnFocusChangeListener { _, hasFocus -> if (!hasFocus) saveListen(text.toString()) }
        }, Ui.lp(this))
        socksBox.visibility = if (store.mode == "proxy") View.VISIBLE else View.GONE
        cc.addView(socksBox)

        cc.addView(muted("Смена режима — после отключения туннеля"), Ui.lp(this, 12, 0))

        cc.addView(heading("TURN-транспорт"), Ui.lp(this, 14, 6))
        cc.addView(Ui.segment(this, listOf("udp" to "UDP", "tcp" to "TCP"), store.turnTransport) { key ->
            store.turnTransport = key
        }.view, Ui.lp(this))
        cc.addView(muted("Помогает, если провайдер душит UDP (например, Ростелеком)."), Ui.lp(this, 6, 0))
        cc.addView(EditText(this).apply {
            hint = "Свои TURN-IP (необязательно)"
            minLines = 2
            gravity = Gravity.TOP
            setTextColor(Ui.TEXT)
            setHintTextColor(Ui.MUTED)
            textSize = 15f
            setText(store.turnIps)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setOnFocusChangeListener { _, hasFocus -> if (!hasFocus) store.turnIps = text.toString().trim() }
        }, Ui.lp(this, 10, 0))
        cc.addView(muted("Вместо адресов, которые выдаёт VK. Через запятую, порт можно не указывать."), Ui.lp(this, 6, 0))
        root.addView(cc, Ui.lp(this, 14, 0))

        // Network.
        val cn = Ui.card(this)
        cn.addView(heading("Сеть"), Ui.lp(this, 0, 8))
        cn.addView(heading("DNS для VK"), Ui.lp(this, 0, 4))
        cn.addView(muted("Резолв login.vk.ru и api.vk.me при подключении. Если выбранный DNS не отвечает, используется DNS вашей сети (оператора или Wi-Fi)."))
        cn.addView(muted("Провайдер DNS"), Ui.lp(this, 10, 4))
        val dnsKeys = listOf("yandex", "system")
        cn.addView(spinner(listOf("Яндекс DNS", "DNS сети (оператора)"), dnsKeys.indexOf(store.dnsProvider).coerceAtLeast(0)) { i ->
            store.dnsProvider = dnsKeys[i]
        }, Ui.lp(this))
        cn.addView(muted(if (store.dnsProvider == "yandex") "77.88.8.8 · 77.88.8.1 · UDP :53" else "DNS из настроек сети"), Ui.lp(this, 4, 0))
        cn.addView(Ui.button(this, "Проверить DNS", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { checkDns() }, Ui.lp(this, 10, 0))
        cn.addView(dnsNote(), Ui.lp(this, 8, 0))

        cn.addView(switchRow(
            "Автообновление обхода",
            "Каждые 20 мин перерезолвить домены. Если IP сменились — кратко пересоберёт VPN (может рвать игру/звонки).",
            store.autoBypass
        ) { store.autoBypass = it }, Ui.lp(this, 16, 0))

        cn.addView(heading("Автообновление подписок"), Ui.lp(this, 16, 4))
        cn.addView(muted("Подтягивать профили с сервера подписки при открытии приложения (когда туннель выключен)."))
        val intervals = listOf(6, 12, 24, 0)
        val labels = listOf("Каждые 6 ч", "Каждые 12 ч", "Каждые 24 ч", "Выключено")
        cn.addView(spinner(labels, intervals.indexOf(store.subInterval).coerceAtLeast(0)) { i ->
            store.subInterval = intervals[i]
        }, Ui.lp(this, 8, 0))
        root.addView(cn, Ui.lp(this, 14, 0))

        // Updates and about.
        val ca = Ui.card(this)
        ca.addView(switchRow(
            "Проверять обновления",
            "Автоматически проверять наличие обновлений при открытии приложения",
            store.checkUpdates
        ) { store.checkUpdates = it }, Ui.lp(this, 0, 0))

        ca.addView(heading("О приложении"), Ui.lp(this, 18, 8))
        val aboutRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val names = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        names.addView(Ui.text(this, "Cairn", 20f, Ui.TEXT, true))
        names.addView(muted("Версия v" + MainActivity.APP_VERSION + " · ядро " + MainActivity.CORE_VERSION))
        aboutRow.addView(names, Ui.weight(this, 1f))
        aboutRow.addView(Ui.button(this, "GitHub", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { openUrl(GITHUB) }, Ui.wrap(this, 0))
        ca.addView(aboutRow, Ui.lp(this, 6, 0))
        val linkRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        linkRow.addView(Ui.button(this, "Telegram Cairn", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { openUrl(TELEGRAM_CAIRN) }, Ui.weight(this, 1f, 8))
        linkRow.addView(Ui.button(this, "Telegram DarkBit", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { openUrl(TELEGRAM_DARKBIT) }, Ui.weight(this, 1f, 0))
        ca.addView(linkRow, Ui.lp(this, 8, 0))
        ca.addView(muted("Форк оригинального проекта amurcanov/proxy-turn-vk-android от разработчика SpaceNeuroX."), Ui.lp(this, 10, 0))
        ca.addView(Ui.text(this, "Портирован на Android 4+5: GuYyus", 13f, Ui.ACCENT), Ui.lp(this, 6, 0))

        updStatus = Ui.text(this, "Не проверяли", 14f, Ui.TEXT, true)
        ca.addView(updStatus, Ui.lp(this, 12, 0))
        updDetails = muted("")
        ca.addView(updDetails, Ui.lp(this, 4, 0))
        ca.addView(Ui.button(this, "Проверить обновления", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { checkUpdates() }, Ui.lp(this, 10, 0))
        root.addView(ca, Ui.lp(this, 14, 0))

        val page = ScrollView(this).apply {
            setFillViewport(true)
            addView(root)
        }
        setContentView(page)
    }

    override fun onResume() {
        super.onResume()
        for (t in dnsNotes) t.visibility = if (CairnService.running) View.VISIBLE else View.GONE
    }

    // ---------------- small view helpers ----------------

    /** DNS note, shown only while the tunnel is running. */
    private fun dnsNote(): TextView = pink("Перезапустите туннель, чтобы применить DNS.").also { dnsNotes.add(it) }

    private fun heading(s: String): TextView = Ui.text(this, s, 17f, Ui.TEXT, true)

    private fun muted(s: String): TextView = Ui.text(this, s, 13f, Ui.MUTED)

    private fun pink(s: String): TextView = Ui.text(this, s, 14f, PINK)

    /** Title and description on the left, a Holo switch on the right (Android 4.4 look). */
    private fun switchRow(title: String, desc: String, checked: Boolean, onChange: (Boolean) -> Unit): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(Ui.text(this, title, 17f, Ui.TEXT))
        col.addView(muted(desc))
        row.addView(col, Ui.weight(this, 1f, 12))
        row.addView(Switch(this).apply {
            isChecked = checked
            setOnCheckedChangeListener { _, c -> onChange(c) }
        })
        return row
    }

    private fun spinner(items: List<String>, selected: Int, onPick: (Int) -> Unit): Spinner {
        val sp = Spinner(this)
        sp.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, items)
        sp.setSelection(selected)
        sp.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                onPick(position)
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
        return sp
    }

    // ---------------- network ----------------

    private fun saveListen(raw: String) {
        val addr = raw.trim()
        val port = addr.substringAfterLast(':', "").toIntOrNull()
        if (addr.contains(':') && port != null && port in 1..65535) {
            store.listenAddr = addr
        } else {
            toast("Формат: адрес:порт, например 127.0.0.1:9334")
        }
    }

    /** Resolves login.vk.ru through the chosen DNS. */
    private fun checkDns() {
        toast("Проверяем DNS…")
        Thread {
            val ip = try { ProfileParser.resolve("login.vk.ru") } catch (t: Throwable) { null }
            ui.post {
                toast(if (ip != null) "DNS отвечает: login.vk.ru → $ip" else "DNS не отвечает")
            }
        }.start()
    }

    // ---------------- updates ----------------

    /** Checks GitHub through the tunnel when it is up, otherwise directly. */
    private fun checkUpdates() {
        if (checking) return
        checking = true
        updStatus.text = "Проверяем…"
        updDetails.text = ""
        Thread {
            var via = "напрямую"
            var out: UpdateChecker.Outcome? = null
            var err: String? = null
            val port = if (CairnService.running) store.listenPort else 0
            if (port > 0) {
                try {
                    out = UpdateChecker.fetch(MainActivity.APP_VERSION, MainActivity.CORE_VERSION, port)
                    via = "через туннель"
                } catch (t: Throwable) {
                    via = "напрямую (туннель не ответил)"
                }
            }
            if (out == null) {
                try {
                    out = UpdateChecker.fetch(MainActivity.APP_VERSION, MainActivity.CORE_VERSION, 0)
                } catch (t: Throwable) {
                    err = t.toString()
                }
            }
            val res = out
            val e = err
            val how = via
            ui.post {
                checking = false
                if (res != null) {
                    releaseUrl = res.url
                    updStatus.text = if (res.available) "Доступно обновление: " + res.tag else "Установлена последняя версия"
                    updDetails.text = "Последний тег: " + res.tag + "\nПроверка: " + how
                } else {
                    updStatus.text = "Не удалось проверить"
                    updDetails.text = e ?: ""
                }
            }
        }.start()
    }

    private fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: Exception) {
            toast("Нет приложения для этой ссылки")
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
