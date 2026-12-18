// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.content.Context
import android.content.Intent
import org.json.JSONArray
import org.json.JSONObject

/** One server. mode: "wg" (WireGuard over TUN), "raw" (raw over TUN), "proxy" (SOCKS5, no TUN). */
data class Profile(val name: String, val target: String, val mode: String = "wg")

fun validMode(m: String): String = if (m == "raw" || m == "proxy") m else "wg"

/** Saved servers and settings, in SharedPreferences "cairn". */
class Store(context: Context) {
    companion object {
        const val FIXED_NAME = "Швейцария :)"
        const val FIXED_TARGET = "AWGNewssuper@wdtt.webhop.me"
    }

    private val prefs = context.getSharedPreferences("cairn", Context.MODE_PRIVATE)
    
    fun profiles(): MutableList<Profile> {
        val out = mutableListOf(Profile(fixedName, fixedTarget, fixedMode))
        out.addAll(userProfiles())
        return out
    }

    private fun userProfiles(): MutableList<Profile> {
        val out = mutableListOf<Profile>()
        try {
            val arr = JSONArray(prefs.getString("profiles", "[]") ?: "[]")
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                out.add(Profile(o.optString("name", "Сервер"), o.optString("target", ""), validMode(o.optString("mode", "wg"))))
            }
        } catch (e: Exception) {
        }
        return out
    }

    private fun saveUserProfiles(list: List<Profile>) {
        val arr = JSONArray()
        for (p in list) {
            arr.put(JSONObject().put("name", p.name).put("target", p.target).put("mode", p.mode))
        }
        prefs.edit().putString("profiles", arr.toString()).apply()
    }

    /** Replaces the server at index. Index 0 is the fixed server. */
    fun setProfile(index: Int, p: Profile) {
        if (index == 0) {
            prefs.edit()
                .putString("fixed_name", p.name)
                .putString("fixed_target", p.target)
                .putString("fixed_mode", validMode(p.mode))
                .apply()
            return
        }
        val list = userProfiles()
        if (index - 1 in list.indices) {
            list[index - 1] = p
            saveUserProfiles(list)
        }
    }

    fun addProfile(p: Profile) {
        val list = userProfiles()
        list.add(p)
        saveUserProfiles(list)
    }

    /** Deletes the server at index. The fixed server (index 0) is never deleted. */
    fun removeProfile(index: Int) {
        if (index <= 0) return
        val list = userProfiles()
        if (index - 1 in list.indices) {
            list.removeAt(index - 1)
            saveUserProfiles(list)
        }
    }

    var fixedName: String
        get() = prefs.getString("fixed_name", FIXED_NAME) ?: FIXED_NAME
        set(v) { prefs.edit().putString("fixed_name", v).apply() }

    var fixedTarget: String
        get() = prefs.getString("fixed_target", FIXED_TARGET) ?: FIXED_TARGET
        set(v) { prefs.edit().putString("fixed_target", v).apply() }

    var fixedMode: String
        get() = validMode(prefs.getString("fixed_mode", "wg") ?: "wg")
        set(v) { prefs.edit().putString("fixed_mode", validMode(v)).apply() }

    /** Address typed on the main screen. */
    var target: String
        get() = prefs.getString("target", "") ?: ""
        set(v) { prefs.edit().putString("target", v).apply() }

    /** Mode picked on the main screen or in settings: "wg", "raw" or "proxy" (SOCKS5). */
    var mode: String
        get() = validMode(prefs.getString("mode", "wg") ?: "wg")
        set(v) { prefs.edit().putString("mode", validMode(v)).apply() }

    /** Port for Raw mode (-listen-raw). 0 = not set. Saved only; not sent to the core yet. */
    var rawPort: Int
        get() = prefs.getInt("raw_port", 0)
        set(v) { prefs.edit().putInt("raw_port", v).apply() }

    /** Masking choice on the main screen: "audio", "video" or "mix". Saved only. */
    var mask: String
        get() = prefs.getString("mask", "mix") ?: "mix"
        set(v) { prefs.edit().putString("mask", v).apply() }

    /** TURN transport: "udp" or "tcp". Saved only. */
    var turnTransport: String
        get() = prefs.getString("turn_transport", "udp") ?: "udp"
        set(v) { prefs.edit().putString("turn_transport", v).apply() }

    /** Own TURN addresses, comma separated. Saved only. */
    var turnIps: String
        get() = prefs.getString("turn_ips", "") ?: ""
        set(v) { prefs.edit().putString("turn_ips", v).apply() }

    /** DNS provider for VK names: "yandex" or "system". */
    var dnsProvider: String
        get() = prefs.getString("dns_provider", "yandex") ?: "yandex"
        set(v) { prefs.edit().putString("dns_provider", v).apply() }

    /** Re-resolve bypass domains every 20 minutes. Saved only. */
    var autoBypass: Boolean
        get() = prefs.getBoolean("auto_bypass", true)
        set(v) { prefs.edit().putBoolean("auto_bypass", v).apply() }

    /** Subscription refresh interval in hours; 0 = off. Saved only. */
    var subInterval: Int
        get() = prefs.getInt("sub_interval", 12)
        set(v) { prefs.edit().putInt("sub_interval", v).apply() }

    /** Check GitHub for updates when the app opens. */
    var checkUpdates: Boolean
        get() = prefs.getBoolean("check_updates", true)
        set(v) { prefs.edit().putBoolean("check_updates", v).apply() }

    /** Power slider, 1..100. */
    var power: Int
        get() = prefs.getInt("power", 54).coerceIn(1, 100)
        set(v) { prefs.edit().putInt("power", v.coerceIn(1, 100)).apply() }

    /** Number of calls the core opens, from power. */
    val calls: Int
        get() = maxOf(1, power / 9)

    var listenAddr: String
        get() = prefs.getString("listen", "127.0.0.1:9334") ?: "127.0.0.1:9334"
        set(v) { prefs.edit().putString("listen", v).apply() }

    val listenPort: Int
        get() = listenAddr.substringAfterLast(':', "").toIntOrNull() ?: 9334

    var autoScroll: Boolean
        get() = prefs.getBoolean("autoscroll", true)
        set(v) { prefs.edit().putBoolean("autoscroll", v).apply() }
}

/** Builds the start intent for a profile. Used by the main screen and the shortcut. */
object Launch {
    fun startIntent(ctx: Context, store: Store, p: Profile): Intent {
        val core = when (p.mode) {
            "proxy" -> "socks5"
            "raw" -> "raw"
            else -> "wireguard"
        }
        return Intent(ctx, CairnService::class.java)
            .setAction(CairnService.ACTION_START)
            .putExtra(CairnService.EXTRA_TARGET, p.target)
            .putExtra(CairnService.EXTRA_LISTEN, store.listenAddr)
            .putExtra(CairnService.EXTRA_LINKS, store.calls)
            .putExtra(CairnService.EXTRA_MODE, core)
            .putExtra(CairnService.EXTRA_TUN, p.mode != "proxy")
    }
}
