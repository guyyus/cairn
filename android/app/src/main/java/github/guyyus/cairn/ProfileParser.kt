package github.guyyus.cairn

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.URLDecoder

/**
 * Reads profiles from pasted or opened text. Each profile keeps only the peer IP and the password,
 * stored as "password@ip" (the core's target format).
 *
 *   qwdtt://config?name=N&peer=ip%3Aport&hashes=...&workers=..&port=..&pass=PASSWORD
 *   wdtt://ip:56000:56001:9000:PASSWORD:vkhash
 *   cairn://ip/PASSWORD
 *   password@ip[:port]
 *
 * Domains are resolved through Yandex DNS. Call parse() off the main thread: it does network I/O.
 */
object ProfileParser {
    class Result(val profiles: List<Profile>, val skipped: Int, val reasons: List<String> = emptyList())

    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val TOKEN_SPLIT = Regex("\\s+")
    private val YANDEX_DNS = listOf("77.88.8.8", "77.88.8.1")

    fun parse(text: String): Result {
        val out = mutableListOf<Profile>()
        var skipped = 0
        val reasons = mutableListOf<String>()
        val cache = HashMap<String, String?>()
        for (raw in text.split(TOKEN_SPLIT)) {
            val token = raw.trim()
            if (token.isEmpty()) continue
            if (token.lowercase().startsWith("soar://")) {
                val cfg = SoarRunner.parseLink(token)
                if (cfg == null) {
                    skipped++
                    reasons.add(SoarRunner.lastReason)
                } else {
                    out.add(Profile(cfg.zone, token, "soar"))
                }
                continue
            }
            if (token.lowercase().startsWith("wrtctun://")) {
                out.add(Profile("wRTC", token, "wrtc"))
                continue
            }
            val item = try {
                parseOne(token)
            } catch (e: Exception) {
                null
            }
            if (item == null) {
                skipped++
                continue
            }
            val ip = cache.getOrPut(item.host) { if (IPV4.matches(item.host)) item.host else resolve(item.host) }
            if (ip == null || item.password.isEmpty()) {
                skipped++
                continue
            }
            out.add(Profile(item.host, "${item.password}@$ip"))
        }
        return Result(out, skipped, reasons)
    }

    private class Item(val name: String, val host: String, val password: String)

    private fun parseOne(token: String): Item? {
        val lower = token.lowercase()
        return when {
            lower.startsWith("qwdtt://") -> parseQwdtt(token.substring(8))
            lower.startsWith("wdtt://") -> {
                val rest = token.substring(7)
                if (rest.contains('@')) parseLegacy(rest) else parseWdtt(rest)
            }
            lower.startsWith("cairn://") -> parseCairn(token.substring(8))
            else -> parseLegacy(token)
        }
    }

    /** qwdtt://config?name=N&peer=ip%3Aport&...&pass=PASSWORD */
    private fun parseQwdtt(rest: String): Item? {
        val query = rest.substringAfter('?', "")
        if (query.isEmpty()) return null
        val params = HashMap<String, String>()
        for (pair in query.split('&')) {
            val key = pair.substringBefore('=')
            val value = pair.substringAfter('=', "")
            params[key] = URLDecoder.decode(value, "UTF-8")
        }
        val peer = params["peer"]?.trim().orEmpty()
        val host = peer.substringBeforeLast(':', peer).trim('[', ']')
        val password = params["pass"].orEmpty()
        if (host.isEmpty()) return null
        return Item(params["name"]?.takeIf { it.isNotBlank() } ?: host, host, password)
    }

    /** wdtt://ip:56000:56001:9000:PASSWORD:vkhash — password may itself contain ':' */
    private fun parseWdtt(rest: String): Item? {
        val parts = rest.trimEnd('/').split(':')
        if (parts.size < 6) return null
        val host = parts[0]
        val password = parts.subList(4, parts.size - 1).joinToString(":")
        return Item(host, host, password)
    }

    /** cairn://ip/PASSWORD */
    private fun parseCairn(rest: String): Item? {
        val clean = rest.trimEnd('/')
        val host = clean.substringBefore('/')
        val password = clean.substringAfter('/', "")
        if (host.isEmpty()) return null
        return Item(host, host, URLDecoder.decode(password, "UTF-8"))
    }

    /** password@ip[:port] */
    private fun parseLegacy(token: String): Item? {
        val at = token.lastIndexOf('@')
        if (at <= 0 || at == token.length - 1) return null
        val password = token.substring(0, at)
        val host = token.substring(at + 1).substringBefore(':')
        return Item(host, host, password)
    }

    /** Resolves a domain with Yandex DNS over UDP. Returns null if neither server answers. */
    fun resolve(host: String): String? {
        for (server in YANDEX_DNS) {
            val ip = try {
                queryA(host, server)
            } catch (e: Exception) {
                null
            }
            if (ip != null) return ip
        }
        return null
    }

    private fun queryA(host: String, server: String): String? {
        val id = (System.nanoTime() and 0xFFFF).toInt()
        val q = java.io.ByteArrayOutputStream()
        q.write(id ushr 8); q.write(id and 0xFF)
        q.write(0x01); q.write(0x00)        // recursion desired
        q.write(0x00); q.write(0x01)        // one question
        q.write(0); q.write(0); q.write(0); q.write(0); q.write(0); q.write(0)
        for (label in host.trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            q.write(bytes.size)
            q.write(bytes)
        }
        q.write(0)
        q.write(0x00); q.write(0x01)        // type A
        q.write(0x00); q.write(0x01)        // class IN
        val query = q.toByteArray()

        DatagramSocket().use { sock ->
            sock.soTimeout = 3000
            sock.send(DatagramPacket(query, query.size, InetAddress.getByName(server), 53))
            val buf = ByteArray(1500)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            return readA(buf, resp.length, id)
        }
    }

    private fun readA(buf: ByteArray, len: Int, id: Int): String? {
        if (len < 12) return null
        val gotId = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
        if (gotId != id) return null
        val rcode = buf[3].toInt() and 0x0F
        if (rcode != 0) return null
        val qd = u16(buf, 4)
        val an = u16(buf, 6)
        var pos = 12
        repeat(qd) {
            pos = skipName(buf, pos)
            pos += 4
        }
        repeat(an) {
            pos = skipName(buf, pos)
            if (pos + 10 > len) return null
            val type = u16(buf, pos)
            val rdlen = u16(buf, pos + 8)
            pos += 10
            if (type == 1 && rdlen == 4 && pos + 4 <= len) {
                return "${buf[pos].toInt() and 0xFF}.${buf[pos + 1].toInt() and 0xFF}." +
                    "${buf[pos + 2].toInt() and 0xFF}.${buf[pos + 3].toInt() and 0xFF}"
            }
            pos += rdlen
        }
        return null
    }

    private fun skipName(buf: ByteArray, start: Int): Int {
        var pos = start
        while (pos < buf.size) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if (len and 0xC0 == 0xC0) return pos + 2
            pos += 1 + len
        }
        return pos
    }

    private fun u16(buf: ByteArray, at: Int): Int =
        ((buf[at].toInt() and 0xFF) shl 8) or (buf[at + 1].toInt() and 0xFF)
}
