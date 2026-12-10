package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/**
 * Public-IP observation via lightweight IP-echo HTTPS endpoints.
 * While the VPN tunnel is up (and Amar's own package is NOT disallowed
 * from it), these requests necessarily travel through the tunnel, so a
 * successful response proves tunnel traffic; the bundled GeoIP table
 * then confirms the exit country. No payload beyond the IP is read.
 */
class HttpIpVerifier(
    private val geoCountryOf: (String) -> String?,
    private val endpoints: List<String> = DEFAULT_ENDPOINTS,
    private val rounds: Int = 3,
    private val perRequestTimeoutMs: Int = 6_000,
) : IpVerifierPort {

    override suspend fun observe(): IpObservation {
        val ip = fetchPublicIp()
        return IpObservation(ip = ip, geoCountry = ip?.let { geoCountryOf(it) })
    }

    suspend fun fetchPublicIp(): String? {
        repeat(rounds) { round ->
            for (endpoint in endpoints) {
                val ip = fetchOnce(endpoint)
                if (ip != null) return ip
            }
            if (round < rounds - 1) delay(1_500L)
        }
        return null
    }

    private suspend fun fetchOnce(endpoint: String): String? = withContext(Dispatchers.IO) {
        runCatching {
            val conn = URL(endpoint).openConnection() as HttpURLConnection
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

    companion object {
        val DEFAULT_ENDPOINTS: List<String> = listOf(
            "https://api.ipify.org",
            "https://checkip.amazonaws.com",
            "https://api64.ipify.org?format=json",
        )
    }
}
