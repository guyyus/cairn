// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/** Desktop shortcut: toggles the tunnel with the last address and mode used on the main screen. */
class ConnectActivity : Activity() {
    override fun attachBaseContext(base: android.content.Context) {
        super.attachBaseContext(Locales.wrap(base))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (CairnService.running) {
            startService(Intent(this, CairnService::class.java).setAction(CairnService.ACTION_STOP))
        } else if (CairnLib.error == null) {
            val store = Store(this)
            if (store.target.isNotBlank()) {
                CairnService.lastError = ""
                startService(Launch.startIntent(this, store, Profile(getString(R.string.shortcut_name), store.target.trim(), store.mode)))
            }
        }
        finish()
    }
}
