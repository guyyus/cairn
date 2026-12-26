// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Build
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

        // TURN provider: VK (profiles) or wRTC (share link).
        val cw = Ui.card(this)
        cw.addView(heading("TURN-провайдер"), Ui.lp(this, 0, 6))
        cw.addView(Ui.segment(this, listOf("vk" to "VK", "wrtc" to "wRTC"), store.turnProvider) { key ->
            store.turnProvider = key
        }.view, Ui.lp(this))
        cw.addView(muted("VK — профили, как раньше. wRTC — комната ktalk.ru и ссылка wrtctun://."), Ui.lp(this, 6, 0))
        cw.addView(muted("Ссылка wRTC"), Ui.lp(this, 10, 4))
        cw.addView(EditText(this).apply {
            hint = "wrtctun://…"
            minLines = 2
            gravity = Gravity.TOP
            setTextColor(Ui.TEXT)
            setHintTextColor(Ui.MUTED)
            textSize = 15f
            setText(store.wrtcLink)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setOnFocusChangeListener { _, hasFocus -> if (!hasFocus) store.wrtcLink = text.toString().trim() }
        }, Ui.lp(this, 4, 0))
        cw.addView(muted("Ссылка хранится только на этом устройстве."), Ui.lp(this, 6, 0))
        root.addView(cw, Ui.lp(this, 14, 0))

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

        root.addView(cn, Ui.lp(this, 14, 0))

        // Reliability: reconnect, threads, log clearing, connection test.
        val cr = Ui.card(this)
        cr.addView(heading("Надёжность"), Ui.lp(this, 0, 6))
        cr.addView(switchRow(
            "Переподключаться при ошибке",
            "Если подключение оборвалось, Cairn пробует снова через несколько секунд",
            store.autoReconnect
        ) { store.autoReconnect = it }, Ui.lp(this, 6, 0))
        cr.addView(switchRow(
            "Очищать логи при запуске",
            "Экран логов показывает только строки с текущего подключения",
            store.clearLogsOnStart
        ) { store.clearLogsOnStart = it }, Ui.lp(this, 12, 0))

        val threadsLabel = Ui.text(this, "Потоков: " + store.threads, 15f, Ui.TEXT)
        cr.addView(threadsLabel, Ui.lp(this, 14, 0))
        cr.addView(android.widget.SeekBar(this).apply {
            max = 39
            progress = store.threads - 1
            setOnSeekBarChangeListener(object : android.widget.SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(sb: android.widget.SeekBar, p: Int, fromUser: Boolean) {
                    threadsLabel.text = "Потоков: " + (p + 1)
                    if (fromUser) store.threads = p + 1
                }

                override fun onStartTrackingTouch(sb: android.widget.SeekBar) {}
                override fun onStopTrackingTouch(sb: android.widget.SeekBar) {}
            })
        }, Ui.lp(this, 4, 0))
        cr.addView(muted("Рекомендуем 18–36. Применяется при следующем подключении."), Ui.lp(this, 4, 0))

        val testOut = muted("")
        cr.addView(Ui.button(this, "Проверить соединение", 0, 0) { runConnectionTest(testOut) }, Ui.lp(this, 14, 0))
        cr.addView(testOut, Ui.lp(this, 8, 0))
        root.addView(cr, Ui.lp(this, 14, 0))

        // About.
        val ca = Ui.card(this)
        ca.addView(heading("О приложении"), Ui.lp(this, 0, 6))
        ca.addView(Ui.button(this, getString(R.string.profile_sources_btn), 0, 0) { showProfileSources() }, Ui.lp(this, 0, 6))
        ca.addView(Ui.text(this, "Cairn " + MainActivity.APP_VERSION + " · ядро " + MainActivity.CORE_VERSION, 16f, Ui.TEXT, true), Ui.lp(this, 0, 4))
        ca.addView(muted("Основан на qWDTT (SpaceNeuroX/proxy-turn-vk-android), форк amurcanov. Порт на Android 4 и 5: GuYyus."), Ui.lp(this, 0, 10))
        ca.addView(Ui.button(this, "GitHub", 0, 0) { openUrl(GITHUB) }, Ui.lp(this, 0, 6))
        ca.addView(Ui.button(this, "Telegram Cairn", 0, 0) { openUrl(TELEGRAM_CAIRN) }, Ui.lp(this, 0, 6))
        ca.addView(Ui.button(this, "Telegram DarkBit", 0, 0) { openUrl(TELEGRAM_DARKBIT) }, Ui.lp(this, 0, 6))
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

    /** Sends two plain HTTP requests through the running tunnel's local SOCKS proxy and reports what answered. */
    private fun runConnectionTest(out: TextView) {
        if (!CairnService.running) {
            out.text = "Сначала запустите туннель: проверка идёт через него"
            return
        }
        out.text = "Проверяем через туннель…"
        Thread {
            val msg = try {
                val parts = store.listenAddr.split(":")
                val proxy = java.net.Proxy(
                    java.net.Proxy.Type.SOCKS,
                    java.net.InetSocketAddress(parts[0], parts[1].toInt())
                )
                val internet = probe(proxy, "http://connectivitycheck.gstatic.com/generate_204")
                val vk = probe(proxy, "http://login.vk.ru/")
                val internetOk = internet == 204 || internet == 200
                when {
                    internetOk && vk > 0 -> "Туннель работает: интернет HTTP " + internet + ", login.vk.ru HTTP " + vk
                    internetOk -> "Интернет через туннель есть, login.vk.ru не отвечает"
                    else -> "Через туннель нет интернета (HTTP " + internet + ")"
                }
            } catch (t: Throwable) {
                "Через туннель не открывается: " + t.javaClass.simpleName
            }
            ui.post { out.text = msg }
        }.start()
    }

    /** Returns the HTTP status code, or -1 if the request fails. */
    private fun probe(proxy: java.net.Proxy, url: String): Int {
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

    /** Bots that sell or share configs. Tapping a name opens it in Telegram, or in the browser if Telegram is missing. */
    private fun showProfileSources() {
        // handle, then the protocols it provides
        val bots = listOf(
            Pair("rostunnelbot", "(WDTT + Soar)"),
            Pair("sidylinkbot", "(WDTT)"),
            Pair("lalune_freedombot", "(WDTT + Soar)"),
        )
        val sb = android.text.SpannableStringBuilder(getString(R.string.profile_sources_intro) + "\n\n")
        for ((user, protos) in bots) {
            val start = sb.length
            sb.append("@" + user)
            sb.setSpan(object : android.text.style.ClickableSpan() {
                override fun onClick(w: View) {
                    openTelegram(user)
                }
            }, start, sb.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.append(" " + protos + "\n")
        }
        val pad = (20 * resources.displayMetrics.density).toInt()
        val tv = TextView(this).apply {
            text = sb
            textSize = 15f
            setTextColor(Ui.TEXT)
            movementMethod = android.text.method.LinkMovementMethod.getInstance()
            setPadding(pad, pad / 2, pad, pad / 2)
        }
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.profile_sources_title)
            .setView(tv)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun openTelegram(user: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("tg://resolve?domain=" + user)))
        } catch (e: Exception) {
            openUrl("https://t.me/" + user)
        }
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
