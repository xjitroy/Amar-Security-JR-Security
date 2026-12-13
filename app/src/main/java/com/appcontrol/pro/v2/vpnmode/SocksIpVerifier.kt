package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.withTimeoutOrNull
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import javax.net.ssl.HttpsURLConnection

/**
 * Fresh HTTPS echo THROUGH the active encrypted tunnel's SOCKS5 listener.
 * Amar's package bypasses its own Android inspection TUN: a direct echo is
 * only an optional pre-connect comparison, never evidence of tunnel traffic.
 */
class SocksIpVerifier(
    private val geoCountryOf: (String) -> String?,
    private val socksPortOf: () -> Int = { TunnelNative.nativeSocksPort() },
    private val endpoints: List<String> = HttpIpVerifier.DEFAULT_ENDPOINTS,
    private val perRequestTimeoutMs: Int = 2_000,
) : IpVerifierPort {

    override suspend fun observe(): IpObservation {
        val port = socksPortOf().takeIf { it in 1..65535 } ?: return IpObservation(null, null)
        val ip = fetchPublicIp(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
        if (socksPortOf() != port) return IpObservation(null, null)
        return IpObservation(ip = ip, geoCountry = ip?.let { geoCountryOf(it) })
    }

    /** Best-effort comparison; a slow echo must not block starting a tunnel. */
    suspend fun observeDirect(): String? =
        endpoints.firstOrNull()?.let { fetchWithBudget(it, Proxy.NO_PROXY, 1_000L) }

    private suspend fun fetchPublicIp(proxy: Proxy): String? {
        for (endpoint in endpoints) {
            val ip = fetchWithBudget(endpoint, proxy, perRequestTimeoutMs.toLong())
            if (ip != null) return ip
        }
        return null
    }

    private suspend fun fetchWithBudget(endpoint: String, proxy: Proxy, budgetMs: Long): String? =
        withTimeoutOrNull(budgetMs) {
            cancellableNetworkIo { cleanup ->
                // Explicit proxy (no direct fallback), platform trust and
                // hostname validation, no URL redirects or connection reuse.
                val conn = URI.create(endpoint).toURL().openConnection(proxy) as? HttpsURLConnection
                    ?: return@cancellableNetworkIo null
                if (!cleanup { conn.disconnect() }) return@cancellableNetworkIo null
                conn.connectTimeout = budgetMs.toInt()
                conn.readTimeout = budgetMs.toInt()
                conn.instanceFollowRedirects = false
                conn.requestMethod = "GET"
                conn.setRequestProperty("User-Agent", "AmarSecurity/2.1")
                conn.setRequestProperty("Connection", "close")
                conn.useCaches = false
                if (conn.responseCode != HttpURLConnection.HTTP_OK) return@cancellableNetworkIo null
                conn.inputStream.bufferedReader().use { reader ->
                    val buffer = CharArray(MAX_ECHO_CHARS + 1)
                    var length = 0
                    while (length < buffer.size) {
                        val count = reader.read(buffer, length, buffer.size - length)
                        if (count < 0) break
                        length += count
                    }
                    if (length > MAX_ECHO_CHARS) null
                    else IpVerification.parseEchoResponse(String(buffer, 0, length))
                        ?.takeIf(IpVerification::isPublicExitLiteral)
                }
            }
        }

    private companion object {
        const val MAX_ECHO_CHARS = 512
    }
}
