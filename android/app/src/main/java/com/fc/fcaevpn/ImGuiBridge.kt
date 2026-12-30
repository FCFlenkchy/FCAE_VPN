package com.fc.fcaevpn

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import org.json.JSONObject
import java.io.IOException
import java.lang.ref.WeakReference
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

object ImGuiBridge {
    private val main = Handler(Looper.getMainLooper())
    internal val worker = Executors.newSingleThreadExecutor { task ->
        Thread(task, "FCAE-UI-storage").apply { isDaemon = true }
    }
    @Volatile private var activity = WeakReference<MainActivity>(null)
    @Volatile private var application: Context? = null
    @Volatile internal var viewGeneration = 0L
        private set
    internal fun invalidateView() { ++viewGeneration }
    private var lastSession = ""
    private val framePosted = AtomicBoolean(false)
    // Single-threaded so two fetches never race; a channel change that starts
    // a new check while one is in flight queues behind it, and the generation
    // makes the native side ignore the older answer.
    private val updateWorker = Executors.newSingleThreadExecutor { task ->
        Thread(task, "FCAE-update").apply { isDaemon = true }
    }
    private const val UPDATE_MANIFEST_URL =
        "https://raw.githubusercontent.com/FCFlenkchy/FCAE_VPN/main/version.json"

    // Android fetches the update manifest on the JVM stack (native-thread DNS
    // is unreliable) and hands the body to fcae_check_update_from_json().
    // `payload` is "<includePrereleases>:<generation>" from ui_update_check_async.
    fun requestUpdate(payload: String) {
        val parts = payload.split(':', limit = 2)
        val includePrereleases = parts.getOrNull(0) == "1"
        val generation = parts.getOrNull(1)?.toLongOrNull() ?: 0L
        updateWorker.execute {
            var json: String? = null
            var httpError = false
            var failure = "Update check failed: network unreachable"
            try {
                val connection = (URL(UPDATE_MANIFEST_URL).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 8_000
                    readTimeout = 15_000
                    requestMethod = "GET"
                    setRequestProperty("User-Agent", "FCAE-VPN/1.0")
                    setRequestProperty("Accept", "application/json")
                }
                try {
                    val code = connection.responseCode
                    if (code in 200..299) {
                        val text = StringBuilder()
                        var total = 0
                        connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                            val buffer = CharArray(8192)
                            while (true) {
                                val count = reader.read(buffer)
                                if (count < 0) break
                                total += count
                                if (total > 256 * 1024) throw IOException("version.json exceeds 256 KiB")
                                text.append(buffer, 0, count)
                            }
                        }
                        json = text.toString()
                    } else {
                        httpError = true
                        failure = "Update check failed: HTTP $code"
                    }
                } finally {
                    connection.disconnect()
                }
            } catch (error: Exception) {
                failure = "Update check failed: ${error.message ?: "network unreachable"}"
            } finally {
                try {
                    val body = json
                    if (body != null) ImGuiBridge.nativeUpdateManifest(body, includePrereleases, generation)
                    else ImGuiBridge.nativeUpdateFailed(failure, httpError, generation)
                } catch (_: Throwable) {
                    // The library may be unloading with the process.
                }
            }
        }
    }

    @JvmStatic fun requestFrame() {
        if (framePosted.compareAndSet(false, true)) main.post {
            framePosted.set(false)
            activity.get()?.requestUiFrame()
        }
    }

    fun attach(owner: MainActivity) {
        application = owner.applicationContext
        activity = WeakReference(owner)
    }

    fun detach(owner: MainActivity) {
        if (activity.get() === owner) activity.clear()
    }

    fun postNative(generation: Long = viewGeneration, action: () -> Unit) {
        main.post {
            if (generation == viewGeneration) activity.get()?.enqueueUiAction {
                if (generation == viewGeneration) action()
            }
        }
    }

    @JvmStatic fun foldAppQuery(value: String): String = appSearchKey(value)

    @JvmStatic fun dispatch(action: String, payload: String) {
        val app = application ?: return
        if (action in setOf("androidLoad", "androidSave", "appsLoad", "appIcon")) {
            AndroidPlatformSettings.dispatch(app, action, payload)
            return
        }
        if (action == "save" || action == "connect") {
            val generation = activity.get()?.commandGeneration ?: return
            worker.execute {
                try {
                    val value = JSONObject(payload)
                    val session = Intent(app, FCAEVpnService::class.java).setAction(FCAEVpnService.ACTION_START)
                    for (key in value.keys()) {
                        when (val item = value.get(key)) {
                            is Boolean -> session.putExtra(key, item)
                            is Number -> {
                                val number = item.toLong()
                                require(number in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) { "Invalid $key" }
                                session.putExtra(key, number.toInt())
                            }
                            is String -> session.putExtra(key, item)
                        }
                    }
                    val chain = value.getJSONArray("chainTransports")
                    session.putExtra("chainTransports", IntArray(chain.length()) { chain.getInt(it) })
                    val configPath = session.getStringExtra("configPath").orEmpty()
                    if (configPath.isNotEmpty() && !java.io.File(configPath).isAbsolute)
                        session.putExtra("configPath", java.io.File(app.filesDir, configPath).absolutePath)
                    val validation = validate(session)
                    if (validation.isNotEmpty()) {
                        FCAEVpnService.invalidateRecalledSession(app)
                        if (action == "connect") reportError(validation)
                        return@execute
                    }
                    if (payload != lastSession) {
                        app.getSharedPreferences("fcae_vpn", Context.MODE_PRIVATE).edit()
                            .putString("tunDnsV4", value.getString("tunDnsV4"))
                            .putString("tunDnsV6", value.getString("tunDnsV6"))
                            .putBoolean("tunExcludePrivate", value.getBoolean("tunExcludePrivate"))
                            .apply()
                        FCAEVpnService.rememberSession(app, session)
                        lastSession = payload
                    }
                    if (action == "connect") main.post {
                        activity.get()?.takeIf { it.commandGeneration == generation }?.connect(session)
                    }
                } catch (error: Exception) {
                    reportError("Cannot ${if (action == "connect") "connect" else "save session"}: ${error.message}")
                }
            }
        } else if (action == "updateCheck") {
            // Owned by the bridge, not the activity: an update check is a host
            // fact and must run even while no view is attached.
            requestUpdate(payload)
        } else main.post { activity.get()?.platformCommand(action, payload) }
    }

    private fun validate(session: Intent): String {
        if (session.getIntExtra("mode", 1) == 1) {
            if (session.getIntExtra("tunMtu", 1500) !in 1280..9000) return "TUN MTU must be 1280..9000."
            for (key in arrayOf("tunTcpSndbuf", "tunTcpRcvbuf"))
                if (session.getIntExtra(key, 256000) !in 4096..4194304) return "Invalid TCP buffer size."
        }
        return NativeEngine.nativeCheckUpstreamProxy(session.getStringExtra("upstreamProxy").orEmpty())
    }

    fun reportError(message: String) { main.post { activity.get()?.showError(message) } }

    @JvmStatic fun snapshot(): LongArray {
        val app = application ?: return longArrayOf(-1, 1, 0, 0, 0, 0, 0, 0)
        val state = SessionState.snapshot(app)
        val phase = when (state.phase) {
            SessionState.Phase.DISCONNECTED -> if (SessionState.isLive()) -1 else 0
            SessionState.Phase.CONNECTING -> 3
            SessionState.Phase.RECONNECTING -> 6
            SessionState.Phase.CONNECTED, SessionState.Phase.PAUSED -> 4
        }
        return longArrayOf(phase.toLong(), state.mode.toLong(), state.rx, state.tx,
            state.totalRx, state.totalTx, state.rtt.toLong(), if (state.paused) 1 else 0)
    }

    @JvmStatic external fun nativePlatformState(revision: Long, mode: Int, selected: Array<String>, tile: Boolean, widgets: Boolean)
    @JvmStatic external fun nativeApps(packages: Array<String>, labels: Array<String>, search: Array<String>)
    @JvmStatic external fun nativeAppIcon(name: String, pixels: IntArray?)
    @JvmStatic external fun nativeSurface(directory: String, density: Float, touchSlop: Float)
    @JvmStatic external fun nativeSuspend()
    @JvmStatic external fun nativeRelease()
    @JvmStatic external fun nativeResize(width: Int, height: Int)
    @JvmStatic external fun nativeFrame(): Int
    @JvmStatic external fun nativePointer(x: Float, y: Float, action: Int, timeMillis: Long, touch: Boolean)
    @JvmStatic external fun nativeWheel(x: Float, y: Float)
    @JvmStatic external fun nativeKey(code: Int, down: Boolean, modifiers: Int)
    @JvmStatic external fun nativeText(value: String)
    @JvmStatic external fun nativeClipboard(value: String)
    @JvmStatic external fun nativeVisibility(visible: Boolean)
    @JvmStatic external fun nativeBack()
    @JvmStatic external fun nativeError(message: String)
    @JvmStatic external fun nativeBackgroundImage(path: String)
    @JvmStatic external fun nativeUpdateManifest(json: String, includePrereleases: Boolean, generation: Long)
    @JvmStatic external fun nativeUpdateFailed(message: String, httpError: Boolean, generation: Long)
}
