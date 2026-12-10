package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * VPN Gate public server-list client.
 *
 * Fetches https://www.vpngate.net/api/iphone/ (falling back to the
 * HTTP endpoint only when HTTPS fails — the list is public data; the
 * fallback is surfaced in state so the UI can disclose it). The last
 * good list is cached on disk for offline display and for the
 * failover engine's refresh path. Fetches are throttled: a soft
 * interval for UI refreshes and a hard floor during failover refresh
 * storms.
 */
class VpnGateClient(context: Context) {

    private val appContext: Context = context.applicationContext
    private val cacheDir: File = File(appContext.filesDir, "vpnmode").apply { mkdirs() }
    private val cacheFile: File = File(cacheDir, "vpngate.csv")
    private val metaFile: File = File(cacheDir, "vpngate.meta")

    data class ServerListResult(
        val servers: List<VpnServer>,
        val fetchedAtMs: Long?,
        val fromCache: Boolean,
        val httpFallback: Boolean,
        val error: String?,
    )

    @Volatile
    private var lastFetchAttemptMs: Long = 0L

    @Volatile
    private var memoryCache: ServerListResult? = null

    /** Cached list without any network access (offline display). */
    fun loadCached(): ServerListResult {
        memoryCache?.let { return it }
        val result = runCatching {
            if (!cacheFile.exists()) return@runCatching null
            val text = cacheFile.readText()
            val servers = VpnGateParser.parseVpnGateCsv(text)
            if (servers.isEmpty()) return@runCatching null
            val meta = readMeta()
            ServerListResult(
                servers = servers,
                fetchedAtMs = meta?.first,
                fromCache = true,
                httpFallback = meta?.second ?: false,
                error = null,
            )
        }.getOrNull() ?: ServerListResult(emptyList(), null, fromCache = true, httpFallback = false, error = null)
        memoryCache = result
        return result
    }

    /**
     * Fetch the list. [minIntervalMs] throttles network fetches: when
     * the last successful fetch is younger, the cached result returns.
     */
    suspend fun fetch(minIntervalMs: Long = SOFT_INTERVAL_MS): ServerListResult {
        val now = System.currentTimeMillis()
        val cached = loadCached()
        val fetchedAt = cached.fetchedAtMs
        if (fetchedAt != null && cached.servers.isNotEmpty() && now - fetchedAt < minIntervalMs) {
            return cached
        }
        if (now - lastFetchAttemptMs < HARD_FLOOR_MS && cached.servers.isNotEmpty()) {
            return cached
        }
        lastFetchAttemptMs = now

        // HTTPS primary (one retry), then the project's mirror list,
        // then plain HTTP as the last resort (disclosed in state).
        var https = fetchText(HTTPS_URL)
        if (https == null) https = fetchText(HTTPS_URL)
        val (text, httpFallback) = when {
            https != null -> https to false
            else -> {
                val mirror = fetchViaMirror()
                if (mirror != null) mirror to true else fetchText(HTTP_URL) to true
            }
        }
        if (text == null) {
            return cached.copy(
                error = if (cached.servers.isEmpty()) {
                    "Could not download the server list. Check your internet connection."
                } else {
                    "Refresh failed — showing the last downloaded list."
                },
            )
        }
        val servers = VpnGateParser.parseVpnGateCsv(text)
        if (servers.isEmpty()) {
            return cached.copy(error = "The downloaded server list could not be read.")
        }
        val fetchedNow = System.currentTimeMillis()
        runCatching {
            cacheFile.writeText(text)
            metaFile.writeText("$fetchedNow\n${if (httpFallback) 1 else 0}")
        }
        val result = ServerListResult(
            servers = servers,
            fetchedAtMs = fetchedNow,
            fromCache = false,
            httpFallback = httpFallback,
            error = null,
        )
        memoryCache = result
        return result
    }

    /**
     * Mirror fallback: the project publishes rotating mirror sites at
     * /en/sites.aspx (they rotate daily). Parse the first mirror base
     * URL and fetch {mirror}/api/iphone/. Mirrors are plain HTTP, so
     * the result is always flagged as an HTTP fallback and configs are
     * strictly validated by the parser before use.
     */
    private suspend fun fetchViaMirror(): String? {
        val sites = fetchText(SITES_URL) ?: fetchText(SITES_URL_HTTP) ?: return null
        val mirror = MIRROR_REGEX.find(sites)?.groupValues?.getOrNull(1) ?: return null
        val base = mirror.trimEnd('/')
        return fetchText("$base/api/iphone/")
    }

    private fun readMeta(): Pair<Long, Boolean>? = runCatching {
        val lines = metaFile.readLines()
        val at = lines.getOrNull(0)?.toLongOrNull() ?: return null
        at to (lines.getOrNull(1)?.trim() == "1")
    }.getOrNull()

    private suspend fun fetchText(url: String): String? = withContext(Dispatchers.IO) {
        runCatching {
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "AmarSecurity/2.1 (Android)")
            conn.useCaches = false
            try {
                if (conn.responseCode != HttpURLConnection.HTTP_OK) return@runCatching null
                conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    companion object {
        const val HTTPS_URL: String = "https://www.vpngate.net/api/iphone/"
        const val HTTP_URL: String = "http://www.vpngate.net/api/iphone/"
        const val SITES_URL: String = "https://www.vpngate.net/en/sites.aspx"
        const val SITES_URL_HTTP: String = "http://www.vpngate.net/en/sites.aspx"
        const val SOFT_INTERVAL_MS: Long = 30 * 60_000L
        const val HARD_FLOOR_MS: Long = 60_000L

        /** Mirror base URLs listed on sites.aspx (http://host[:port]). */
        val MIRROR_REGEX: Regex = Regex("""(https?://[A-Za-z0-9.\-]+(?::\d+)?)(?:/|\s|"|')""")
    }
}
