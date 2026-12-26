// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.content.Context
import android.content.Intent
import org.json.JSONArray
import org.json.JSONObject

/** One server. mode: "wg" (WireGuard over TUN), "raw" (raw over TUN), "proxy" (SOCKS5, no TUN). */
data class Profile(val name: String, val target: String, val mode: String = "wg")

/** TURN provider of a profile: wRTC profiles are "wrtc", everything else is "vk". */
fun providerOf(p: Profile): String = if (p.mode == "wrtc") "wrtc" else "vk"

fun validMode(m: String): String = if (m == "raw" || m == "proxy" || m == "soar" || m == "wrtc") m else "wg"

/** Saved servers and settings, in SharedPreferences "cairn". */
class Store(context: Context) {
    private val prefs = context.getSharedPreferences("cairn", Context.MODE_PRIVATE)

    /** Fixed server first, then the user's servers. Indexes match what the UI shows. */
    fun profiles(): MutableList<Profile> = userProfiles()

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

    /** Replaces the server at index. */
    fun setProfile(index: Int, p: Profile) {
        val list = userProfiles()
        if (index in list.indices) {
            list[index] = p
            saveUserProfiles(list)
        }
    }

    fun addProfile(p: Profile) {
        val list = userProfiles()
        list.add(p)
        saveUserProfiles(list)
    }

    /** Deletes the server at index. Every server can be deleted. */
    fun removeProfile(index: Int) {
        val list = userProfiles()
        if (index in list.indices) {
            list.removeAt(index)
            saveUserProfiles(list)
        }
    }

    /** Address typed on the main screen. */
    var target: String
        get() = prefs.getString("target", "") ?: ""
        set(v) { prefs.edit().putString("target", v).apply() }

    /** Mode picked on the main screen or in settings: "wg", "raw" or "proxy" (SOCKS5). */
    var mode: String
        get() = validMode(prefs.getString("mode", "wg") ?: "wg")
        set(v) { prefs.edit().putString("mode", validMode(v)).apply() }

    /** Port for Raw mode (-listen-raw). 0 = not set. Saved only; not sent to the core yet. */
    var autoReconnect: Boolean
        get() = prefs.getBoolean("auto_reconnect", true)
        set(v) { prefs.edit().putBoolean("auto_reconnect", v).apply() }

    var clearLogsOnStart: Boolean
        get() = prefs.getBoolean("clear_logs", true)
        set(v) { prefs.edit().putBoolean("clear_logs", v).apply() }

    /** Newest log line when the last connection started; the logs screen shows only lines after it. */
    var logMark: String
        get() = prefs.getString("log_mark", "") ?: ""
        set(v) { prefs.edit().putString("log_mark", v).apply() }

    /** Number of call threads, 1..40. */
    var threads: Int
        get() = prefs.getInt("threads", 6).coerceIn(1, 40)
        set(v) { prefs.edit().putInt("threads", v.coerceIn(1, 40)).apply() }

    var rawPort: Int
        get() = prefs.getInt("raw_port", 0)
        set(v) { prefs.edit().putInt("raw_port", v).apply() }

    /** Masking choice on the main screen: "audio", "video" or "mix". Saved only. */
    /** Masking is fixed to Mixed; the core does not use it yet. */
    val mask: String get() = "Mixed"

    /** TURN transport: "udp" or "tcp". Saved only. */
    var turnTransport: String
        get() = prefs.getString("turn_transport", "udp") ?: "udp"
        set(v) { prefs.edit().putString("turn_transport", v).apply() }

    /** TURN provider Start uses: "vk" or "wrtc". Filters the profile list. */
    var turnProvider: String
        get() = if ((prefs.getString("turn_provider", "vk") ?: "vk") == "wrtc") "wrtc" else "vk"
        set(v) { prefs.edit().putString("turn_provider", if (v == "wrtc") "wrtc" else "vk").apply() }

    /** Interface language: "auto", "ru" or "en". */
    var lang: String
        get() = prefs.getString("lang", "auto") ?: "auto"
        set(v) { prefs.edit().putString("lang", v).apply() }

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
    val calls: Int get() = threads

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
