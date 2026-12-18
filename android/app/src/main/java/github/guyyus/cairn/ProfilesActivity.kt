// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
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
                "Добавлено: " + res.profiles.size + ", пропущено: " + res.skipped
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
}
