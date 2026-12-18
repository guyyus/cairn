// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.os.Build
import org.json.JSONObject
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Checks the latest GitHub release. Android 4.1-4.4 need TLS 1.2 switched on by hand. */
object UpdateChecker {
    private const val API = "https://api.github.com/repos/guyyus/cairn/releases/latest"
    private const val PAGE = "https://github.com/guyyus/cairn/releases"

    class Outcome(val tag: String, val url: String, val available: Boolean, val insecure: Boolean = false)

    /** proxyPort > 0 goes through the local SOCKS proxy; 0 is direct. Throws on any failure. */
    /** Strict TLS first. On Android 4.x a TLS failure retries without certificate checks; it only reads the version number. */
    fun fetch(appVersion: String, coreVersion: String, proxyPort: Int): Outcome {
        return try {
            request(appVersion, coreVersion, proxyPort, insecure = false)
        } catch (e: javax.net.ssl.SSLException) {
            if (Build.VERSION.SDK_INT >= 21) throw e
            request(appVersion, coreVersion, proxyPort, insecure = true)
        }
    }

    private fun request(appVersion: String, coreVersion: String, proxyPort: Int, insecure: Boolean): Outcome {
        val url = URL(API)
        val conn = (if (proxyPort > 0) {
            url.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", proxyPort)))
        } else {
            url.openConnection()
        }) as HttpURLConnection
        try {
            conn.connectTimeout = 8000
            conn.readTimeout = 8000
            conn.requestMethod = "GET"
            conn.setRequestProperty("Accept", "application/vnd.github+json")
            conn.setRequestProperty("User-Agent", "Cairn-Android/$appVersion")
            if (conn is HttpsURLConnection && Build.VERSION.SDK_INT < 21) {
                if (insecure) {
                    conn.sslSocketFactory = insecureTls()
                    conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
                } else {
                    conn.sslSocketFactory = Tls12SocketFactory(tls12Base())
                }
            }
            val code = conn.responseCode
            if (code !in 200..299) throw IOException("HTTP $code")
            val body = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { it.readText() }
            val json = JSONObject(body)
            val tag = json.optString("tag_name", "")
            val title = json.optString("name", "")
            val html = json.optString("html_url", PAGE).ifEmpty { PAGE }
            val appTag = Regex("""v?(\d+\.\d+\.\d+)""").find(tag)?.groupValues?.get(1)
            val coreTag = Regex("""core[-_v]?(\d+\.\d+\.\d+)""", RegexOption.IGNORE_CASE)
                .find("$tag $title")?.groupValues?.get(1)
            val available = (appTag != null && isNewer(appTag, appVersion)) ||
                (coreTag != null && isNewer(coreTag, coreVersion))
            return Outcome(tag, html, available, insecure)
        } finally {
            conn.disconnect()
        }
    }

    private fun insecureTls(): SSLSocketFactory {
        val trustAll = arrayOf<javax.net.ssl.TrustManager>(object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
        })
        val ctx = SSLContext.getInstance("TLSv1.2")
        ctx.init(null, trustAll, null)
        return Tls12SocketFactory(ctx.socketFactory)
    }

    private fun tls12Base(): SSLSocketFactory {
        val ctx = SSLContext.getInstance("TLSv1.2")
        ctx.init(null, null, null)
        return ctx.socketFactory
    }

    private fun isNewer(remote: String, local: String): Boolean {
        val r = parse(remote) ?: return false
        val l = parse(local) ?: return false
        for (i in 0..2) {
            if (r[i] != l[i]) return r[i] > l[i]
        }
        return false
    }

    private fun parse(v: String): IntArray? {
        val parts = v.trim().removePrefix("v").substringBefore("-").split(".")
        if (parts.size < 2) return null
        return try {
            intArrayOf(parts[0].toInt(), parts[1].toInt(), parts.getOrNull(2)?.toInt() ?: 0)
        } catch (e: NumberFormatException) {
            null
        }
    }
}

/** Switches TLS 1.2 on for every socket it creates. Needed on Android 4.1-4.4 where it is off by default. */
class Tls12SocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
        enable(delegate.createSocket(s, host, port, autoClose))

    override fun createSocket(host: String, port: Int): Socket = enable(delegate.createSocket(host, port))

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        enable(delegate.createSocket(host, port, localHost, localPort))

    override fun createSocket(host: InetAddress, port: Int): Socket = enable(delegate.createSocket(host, port))

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        enable(delegate.createSocket(address, port, localAddress, localPort))

    private fun enable(s: Socket): Socket {
        if (s is SSLSocket) {
            s.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.1", "TLSv1")
            // Android 4.x defaults can leave out the ECDHE suites GitHub needs. Certificates are still checked.
            val wanted = s.supportedCipherSuites.filter { it.contains("ECDHE") && (it.contains("GCM") || it.contains("CBC")) }
            if (wanted.isNotEmpty()) s.enabledCipherSuites = wanted.toTypedArray()
        }
        return s
    }
}
