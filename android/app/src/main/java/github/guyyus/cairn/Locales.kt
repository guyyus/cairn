// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.content.Context
import android.content.res.Configuration
import java.util.Locale

/** Applies the language chosen in Settings. Works on Android 4 (no createConfigurationContext there). */
object Locales {
    fun wrap(base: Context): Context {
        val lang = base.getSharedPreferences("cairn", Context.MODE_PRIVATE).getString("lang", "auto") ?: "auto"
        if (lang == "auto") return base
        val locale = Locale(lang)
        Locale.setDefault(locale)
        val cfg = Configuration(base.resources.configuration)
        cfg.locale = locale
        return if (android.os.Build.VERSION.SDK_INT >= 17) {
            base.createConfigurationContext(cfg)
        } else {
            @Suppress("DEPRECATION")
            base.resources.updateConfiguration(cfg, base.resources.displayMetrics)
            base
        }
    }
}
