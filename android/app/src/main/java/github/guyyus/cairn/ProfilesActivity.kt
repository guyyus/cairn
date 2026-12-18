// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/** Server profiles: list, add, edit, delete (the fixed profile cannot be deleted), import. */
class ProfilesActivity : Activity() {
    private val ui = Handler(Looper.getMainLooper())
    private lateinit var store: Store
    private lateinit var listBox: LinearLayout
    private lateinit var importInput: EditText
    private lateinit var importMsg: TextView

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
        top.addView(TextView(this).apply {
            text = "✕"
            textSize = 24f
            setTextColor(Ui.MUTED)
            setPadding(dp(12), dp(4), dp(12), dp(4))
            setOnClickListener { finish() }
        })
        root.addView(top, Ui.lp(this, 0, 14))

        val list = Ui.card(this)
        list.addView(Ui.button(this, "Добавить сервер", Ui.START, Ui.START_TEXT) { editProfile(-1) }, Ui.lp(this))
        listBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        list.addView(listBox, Ui.lp(this, 10, 0))
        root.addView(list, Ui.lp(this, 0, 0))

        val imp = Ui.card(this)
        imp.addView(Ui.text(this, "Импорт", 17f, Ui.TEXT, true), Ui.lp(this, 0, 6))
        imp.addView(
            Ui.text(this, "Вставьте ссылки (qwdtt://, wdtt://, cairn://, пароль@ip). Можно несколько, через пробел или с новой строки.", 13f, Ui.MUTED),
            Ui.lp(this)
        )
        importInput = EditText(this).apply {
            minLines = 3
            gravity = Gravity.TOP
            setTextColor(Ui.TEXT)
            setHintTextColor(Ui.MUTED)
            textSize = 14f
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        imp.addView(importInput, Ui.lp(this, 8, 0))
        imp.addView(Ui.button(this, "Импортировать", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { doImport() }, Ui.lp(this, 8, 0))
        importMsg = Ui.text(this, "", 13f, Ui.MUTED)
        imp.addView(importMsg, Ui.lp(this, 6, 0))
        root.addView(imp, Ui.lp(this, 14, 0))

        val page = ScrollView(this).apply {
            setFillViewport(true)
            addView(root)
        }
        setContentView(page)
        renderProfiles()
    }

    private fun renderProfiles() {
        listBox.removeAllViews()
        for ((i, p) in store.profiles().withIndex()) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(10), dp(12), dp(10))
            }
            row.addView(Ui.text(this, p.name, 16f, Ui.TEXT, true))
            val addr = if (p.target.isEmpty()) "адрес не указан" else p.target
            row.addView(Ui.text(this, MainActivity.modeName(p.mode) + " · " + addr, 13f, Ui.MUTED))
            val btns = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            btns.addView(Ui.button(this, "Изменить", Ui.BTN, Ui.TEXT, Ui.BTN_LINE) { editProfile(i) }, Ui.wrap(this, if (i > 0) 8 else 0))
            if (i > 0) {
                btns.addView(Ui.button(this, "Удалить", Ui.BTN, Ui.BAD, Ui.BTN_LINE) { confirmDelete(i) }, Ui.wrap(this, 0))
            }
            row.addView(btns, Ui.lp(this, 8, 0))
            listBox.addView(row, Ui.lp(this, 0, 8))
        }
    }

    /** Add (index -1) or edit a server. */
    private fun editProfile(index: Int) {
        val cur = store.profiles().getOrNull(index)
        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
        }
        val name = EditText(this).apply {
            hint = "Название, например Швеция"
            setText(cur?.name ?: "")
        }
        val target = EditText(this).apply {
            hint = "пароль@172.234.117.28:56003"
            inputType = InputType.TYPE_CLASS_TEXT
            setText(cur?.target ?: "")
        }
        val modes = listOf("wg", "raw", "proxy")
        var picked = cur?.mode ?: "wg"
        val modeBtn = Ui.button(this, MainActivity.modeName(picked), Ui.BTN, Ui.TEXT, Ui.BTN_LINE) {}
        modeBtn.setOnClickListener {
            picked = modes[(modes.indexOf(picked) + 1) % modes.size]
            modeBtn.text = MainActivity.modeName(picked)
        }
        form.addView(name)
        form.addView(target)
        form.addView(modeBtn, Ui.lp(this, 8, 0))

        AlertDialog.Builder(this)
            .setTitle(if (cur == null) "Новый сервер" else "Изменить сервер")
            .setView(form)
            .setPositiveButton("Сохранить") { _, _ ->
                val n = name.text.toString().trim()
                val t = target.text.toString().trim()
                if (t.isEmpty()) {
                    toast("Укажите адрес сервера")
                } else if (index < 0) {
                    store.addProfile(Profile(if (n.isEmpty()) "Сервер" else n, t, picked))
                    renderProfiles()
                } else {
                    val old = store.profiles()[index]
                    store.setProfile(index, Profile(if (n.isEmpty()) old.name else n, t, picked))
                    renderProfiles()
                }
            }
            .setNegativeButton("Отмена", null)
            .show()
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
                "Добавлено: " + res.profiles.size + ", пропущено: " + res.skipped
            } catch (t: Throwable) {
                "Ошибка: $t"
            }
            val done = msg.startsWith("Добавлено")
            ui.post {
                importMsg.text = msg
                if (done) importInput.setText("")
                renderProfiles()
            }
        }.start()
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
