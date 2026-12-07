package com.shoesproxy

/**
 * The shoes engine. One session runs at a time.
 *
 * Call [init] first. Any function may be called from any thread, but [start] and [stop] block, so
 * keep them off the main thread.
 *
 * The native half is upstream's `src/ffi/android.rs` and the fork's `src/kvn/android.rs`.
 * Upstream's own `start` and `stop` take other arguments, so there must be no `external fun` of
 * those names here.
 */
object ShoesNative {

    init {
        System.loadLibrary("shoes")
    }

    /** Keeps a socket out of the VPN: [android.net.VpnService.protect]. */
    fun interface SocketProtector {
        /** Returns whether the socket is protected. shoes does not use it otherwise. */
        fun protect(fd: Int): Boolean
    }

    fun interface TrafficListener {
        /**
         * Receives the session's bytes so far, about once a second while they change, on a thread
         * of shoes's own.
         */
        fun onTrafficUpdate(uploadBytes: Long, downloadBytes: Long)
    }

    fun interface StoppedListener {
        /**
         * A session ended without [stop]. Called once, on a thread of shoes's own, where [start]
         * and [stop] may be called. Not called for a [start] that failed.
         *
         * @param sessionId what [start] returned
         * @param reason also available from [getLastError]
         */
        fun onStopped(sessionId: Long, reason: String)
    }

    /**
     * Initializes the library. Only the first call has an effect.
     *
     * @param logLevel "error", "warn", "info", "debug" or "trace"; also the limit of [setLogLevel]
     * @return 0 on success, -1 on error
     */
    external fun init(logLevel: String): Int

    /** The version of upstream shoes. */
    external fun getVersion(): String

    /**
     * Also writes the log to a file. It is appended to; at 4 MiB it becomes
     * `<path>.1` and a new one is started.
     *
     * @return 0 on success, -1 on error
     */
    external fun setLogFile(logPath: String): Int

    /**
     * Sets how much is logged, up to the level given to [init]. Release builds log no more than
     * [maxLogLevel] in any case.
     *
     * @return 0 on success, -1 if there is no such level
     */
    external fun setLogLevel(logLevel: String): Int

    /** The most that this build can log. */
    external fun maxLogLevel(): String

    /**
     * Starts a session and waits until it is up, for up to about 12 seconds.
     *
     * @param configYaml the configuration, with the TUN descriptor in `device_fd`. shoes duplicates
     *   the descriptor, so close your own after [stop].
     * @return the session's ID, greater than 0, or -1 on error; see [getLastError]
     */
    fun start(
        configYaml: String,
        protectCallback: SocketProtector,
        trafficCallback: TrafficListener,
        stoppedListener: StoppedListener? = null,
    ): Long = startSession(configYaml, protectCallback, trafficCallback, stoppedListener)

    /**
     * Stops a session and waits until it is down, for up to 10 seconds.
     *
     * @param handle the session's ID. No other session is stopped.
     * @return true if the TUN descriptor is free, which it also is if there is no such session;
     *   false if shoes may still be using it
     */
    fun stop(handle: Long): Boolean = stopSession(handle)

    /**
     * Tells the session that the device's network changed, so that it need not wait for a timeout
     * to find out. Call it from [android.net.ConnectivityManager.NetworkCallback].
     *
     * @return the number of tunnels that will recover by themselves. Other protocols need a new
     *   session.
     */
    external fun networkChanged(): Int

    external fun isRunning(): Boolean

    /** Why the last [start] failed or the last session ended by itself. */
    external fun getLastError(): String?

    /** The session's traffic: `{"upload_bytes":0,"download_bytes":0}`. More may be added. */
    external fun getStats(): String?

    private external fun startSession(
        configYaml: String,
        protectCallback: SocketProtector,
        trafficCallback: TrafficListener,
        stoppedListener: StoppedListener?,
    ): Long

    private external fun stopSession(session: Long): Boolean
}
