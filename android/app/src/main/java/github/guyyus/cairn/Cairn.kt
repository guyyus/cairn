package github.guyyus.cairn

/** Loads libcairn.so once. If it fails, the reason is kept for the UI instead of crashing the app. */
object CairnLib {
    val error: String? = try {
        System.loadLibrary("cairn")
        null
    } catch (t: Throwable) {
        t.toString()
    }
}

/** Calls into libcairn.so. Only call these when CairnLib.error is null. Names match the JNI functions in cairn.rs. */
object Cairn {
    external fun start(target: String, listen: String, deviceId: String): Int
    external fun stop()
    external fun setDebug(on: Int)
    external fun setLinks(n: Int)
    external fun setAuth(user: String, pass: String)
    external fun statusJson(): String?
    external fun logsJson(): String?
    external fun lastError(): String?
    /** 1 = WireGuard mode (TUN on), 0 = SOCKS only. Call before start. */
    external fun setWg(on: Int)
    /** WireGuard config from the core, empty until the tunnel is up. */
    external fun wgConfig(): String?
    /** Passes an open Android TUN file descriptor (-1 to clear) to native core. */
    external fun setTunFd(fd: Int)
    /** 1 = TUN mode enabled in core, 0 = disabled. */
    external fun setTunMode(on: Int)
    /** Gives the core a global reference to CairnService, so it can call protectSocketFd from its own threads. */
    external fun setServiceClass(cls: Class<*>)
    /** Starts Soar on 127.0.0.1:9334 (a new session per connection). 0 = started, -1 = failed. */
    external fun frontStartSoar(zone: String, pubkey: String, resolvers: String, tcp: String, discover: Int, country: String): Int
    external fun frontStop()
    /** 1 while the front runs, 0 otherwise. */
    external fun frontRunning(): Int
    /** Current state: starting, listening, stopping, stopped, "error: ...", or "core crashed: ...". */
    external fun frontState(): String?
}

