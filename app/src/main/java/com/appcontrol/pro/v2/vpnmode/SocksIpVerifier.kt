package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Exit-IP observation THROUGH the tunnel: IP-echo HTTPS requests go
 * via the tunnel's local SOCKS5 proxy (netstack → encrypted tunnel →
 * server), so a response proves tunnel traffic and the bundled
 * offline GeoIP table then confirms the exit country. Amar's own
 * package bypasses the inspection TUN, which is exactly why
 * verification must use the SOCKS path instead of a plain request.
 *
 * [observeDirect] (no proxy) provides the pre-connect baseline IP.
 */
class SocksIpVerifier(
    private val geoCountryOf: (String) -> String?,
    private val socksPortOf: () -> Int = { TunnelNative.nativeSocksPort() },
    private val endpoints: List<String> = HttpIpVerifier.DEFAULT_ENDPOINTS,
    private val rounds: Int = 3,
    private val perRequestTimeoutMs: Int = 6_000,
) : IpVerifierPort {

    override suspend fun observe(): IpObservation {
        val port = socksPortOf()
        if (port <= 0) return IpObservation(null, null)
        val ip = fetchPublicIp(proxyPort = port)
        return IpObservation(ip = ip, geoCountry = ip?.let { geoCountryOf(it) })
    }

    /** Public IP on the direct connection (pre-connect baseline). */
    suspend fun observeDirect(): String? = fetchPublicIp(proxyPort = null)

    private suspend fun fetchPublicIp(proxyPort: Int?): String? {
        repeat(rounds) { round ->
            for (endpoint in endpoints) {
                val ip = fetchOnce(endpoint, proxyPort)
                if (ip != null) return ip
            }
            if (round < rounds - 1) delay(1_500L)
        }
        return null
    }

    private suspend fun fetchOnce(endpoint: String, proxyPort: Int?): String? =
        withContext(Dispatchers.IO) {
            runCatching {
                val url = URL(endpoint)
                val conn = if (proxyPort != null) {
                    val proxy = Proxy(
                        Proxy.Type.SOCKS,
                        InetSocketAddress("127.0.0.1", proxyPort),
                    )
                    url.openConnection(proxy) as HttpURLConnection
                } else {
                    url.openConnection() as HttpURLConnection
                }
                conn.connectTimeout = perRequestTimeoutMs
                conn.readTimeout = perRequestTimeoutMs
                conn.requestMethod = "GET"
                conn.setRequestProperty("User-Agent", "AmarSecurity/2.1")
                conn.useCaches = false
                try {
                    if (conn.responseCode != HttpURLConnection.HTTP_OK) return@runCatching null
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    IpVerification.parseEchoResponse(body)
                } finally {
                    conn.disconnect()
                }
            }.getOrNull()
        }
}
