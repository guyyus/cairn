package github.guyyus.cairn

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/** Fields of a soar:// profile that the Soar core needs. */
class SoarConfig(
    val zone: String,
    val pubkey: String,
    val resolvers: List<String>,
    val discover: Boolean,
    val country: String,
    val tcp: String,
)

/**
 * Runs Soar inside libcairn.so. The core owns the SOCKS5 listener and the Soar client on its own
 * thread, and writes its logs to the core log buffer, so no child process or separate log file.
 */
object SoarRunner {
    /** Reason the last parseLink call rejected a link. Empty when it succeeded. */
    @Volatile
    var lastReason: String = ""
        private set

    /** True while the front runs with the Soar backend. */
    fun isRunning(): Boolean {
        if (CairnLib.error != null) return false
        return try {
            Cairn.frontRunning() == 1
        } catch (t: Throwable) {
            false
        }
    }

    /** Returns null when started, or an error message for the user. */
    fun start(ctx: Context, link: String, listen: String): String? {
        if (CairnLib.error != null) return "Ядро не загрузилось: " + CairnLib.error
        if (isRunning()) return "Soar уже запущен"
        val cfg = parseLink(link) ?: return "Не удалось разобрать soar-ссылку: " + lastReason
        return try {
            val rc = Cairn.frontStartSoar(
                cfg.zone,
                cfg.pubkey,
                cfg.resolvers.joinToString(","),
                cfg.tcp,
                if (cfg.discover) 1 else 0,
                cfg.country,
            )
            if (rc == 0) null else "Soar не запустился: " + state()
        } catch (t: Throwable) {
            "Soar не запустился: " + t
        }
    }

    fun stop() {
        if (CairnLib.error != null) return
        try {
            Cairn.frontStop()
        } catch (t: Throwable) {
        }
    }

    /** Core state for the front; empty if unavailable. */
    fun state(): String = try {
        Cairn.frontState() ?: ""
    } catch (t: Throwable) {
        ""
    }

    /** Parses a soar:// link (base64url JSON, profile schema). Null and [lastReason] set when invalid. */
    fun parseLink(raw: String): SoarConfig? {
        lastReason = ""
        return try {
            parseInner(raw)
        } catch (t: Throwable) {
            lastReason = "ошибка разбора: " + t.javaClass.simpleName + (t.message?.let { " — $it" } ?: "")
            null
        }
    }

    private fun parseInner(raw: String): SoarConfig? {
        val trimmed = raw.trim()
        if (!trimmed.lowercase().startsWith("soar://")) {
            lastReason = "не soar-ссылка"
            return null
        }
        val payload = trimmed.substring("soar://".length).filterNot(Char::isWhitespace)
        val std = payload.replace('-', '+').replace('_', '/')
        val padded = std + "=".repeat((4 - std.length % 4) % 4)
        val bytes = Base64.decode(padded, Base64.DEFAULT)
        val root = JSONObject(String(bytes, Charsets.UTF_8))
        if (root.optString("schema") != "whitedns.profile") {
            lastReason = "неизвестная схема: " + root.optString("schema")
            return null
        }
        val profile = root.getJSONObject("profile")
        val server = profile.getJSONObject("server")
        val settings = profile.optJSONObject("soarSettings") ?: JSONObject()
        val zone = server.getString("domain")
        val pubkey = server.getString("public_key")
        val resolvers = profile.getJSONArray("resolvers").let { arr: JSONArray ->
            (0 until arr.length()).map { arr.getString(it) }
        }
        if (zone.isEmpty() || pubkey.isEmpty()) {
            lastReason = "нет domain или public_key"
            return null
        }
        if (resolvers.isEmpty()) {
            lastReason = "нет resolvers"
            return null
        }
        val transport = settings.optString("transport", "auto")
        val tcp = if (transport == "auto" || transport == "on" || transport == "only" || transport == "off") transport else "auto"
        return SoarConfig(
            zone = zone,
            pubkey = pubkey,
            resolvers = resolvers,
            discover = settings.optBoolean("discovery", false),
            country = settings.optString("country", ""),
            tcp = tcp,
        )
    }
}
