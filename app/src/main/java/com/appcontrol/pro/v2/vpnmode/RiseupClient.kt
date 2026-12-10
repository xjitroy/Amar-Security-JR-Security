package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Riseup VPN (LEAP EIP) client — the known-operator backbone for
 * Canada/US. Fully automatic, no account, no website visit:
 *
 *  1. GET provider.json (api_uri, CA fingerprint, CA URI).
 *  2. GET {api}/3/config/eip-service.json (gateways + locations).
 *  3. Fetch the CA and verify its SHA-256 fingerprint against
 *     provider.json (abort on mismatch).
 *  4. Anonymous enrollment: POST {api}/3/cert returns a client
 *     key+certificate bundle; cached on disk and reused until near
 *     expiry (verified live 7 Dec 2026: empty POST → 200 + PEM).
 *  5. Build one OpenVPN candidate per gateway with transport
 *     variants (udp/1194, udp/53, tcp/1194, tcp/80, tcp/53).
 *
 * Riseup is donation-funded; the app attributes Riseup and links its
 * donation page in the Sources area (never in the connect flow).
 * EIP/provider JSON is cached for hours and errors back off — the
 * service has only ~16 gateways, so the app must be a polite client.
 */
class RiseupClient(context: Context) {

    private val appContext: Context = context.applicationContext
    private val cacheDir: File = File(appContext.filesDir, "vpnmode").apply { mkdirs() }
    private val eipCacheFile: File = File(cacheDir, "riseup-eip.json")
    private val caCacheFile: File = File(cacheDir, "riseup-ca.pem")
    private val credFile: File = File(cacheDir, "riseup-cred.pem")
    private val metaFile: File = File(cacheDir, "riseup.meta")

    data class RiseupResult(
        val servers: List<VpnServer>,
        val fetchedAtMs: Long?,
        val fromCache: Boolean,
        val error: String?,
    )

    @Volatile
    private var memoryCache: RiseupResult? = null

    /** Candidates from cache without network (offline display). */
    fun loadCached(): RiseupResult {
        memoryCache?.let { return it }
        val result = runCatching {
            if (!eipCacheFile.exists() || !caCacheFile.exists()) return@runCatching null
            val cred = readCredential() ?: return@runCatching null
            val servers = parseEip(
                eipCacheFile.readText(),
                caCacheFile.readText(),
                cred.first,
                cred.second,
            )
            if (servers.isEmpty()) return@runCatching null
            RiseupResult(servers, readMetaFetchedAt(), fromCache = true, error = null)
        }.getOrNull() ?: RiseupResult(emptyList(), null, fromCache = true, error = null)
        memoryCache = result
        return result
    }

    suspend fun fetch(minIntervalMs: Long = SOFT_INTERVAL_MS): RiseupResult {
        val now = System.currentTimeMillis()
        val cached = loadCached()
        val fetchedAt = cached.fetchedAtMs
        if (fetchedAt != null && cached.servers.isNotEmpty() && now - fetchedAt < minIntervalMs) {
            return cached
        }
        val fresh = runCatching { fetchFresh() }.getOrNull()
        if (fresh == null) {
            return cached.copy(
                error = if (cached.servers.isEmpty()) {
                    "Riseup server list unavailable right now."
                } else {
                    "Riseup refresh failed — showing the last downloaded list."
                },
            )
        }
        memoryCache = fresh
        return fresh
    }

    private suspend fun fetchFresh(): RiseupResult? {
        val providerText = fetchText(PROVIDER_URL) ?: return null
        val provider = runCatching { JSONObject(providerText) }.getOrNull() ?: return null
        val apiUri = provider.optString("api_uri").trimEnd('/')
        val apiVersion = provider.optString("api_version", "3")
        val fingerprint = provider.optString("ca_cert_fingerprint")
        val caUri = provider.optString("ca_cert_uri")
        if (apiUri.isBlank() || fingerprint.isBlank() || caUri.isBlank()) return null
        if (!provider.optJSONObject("service")?.optBoolean("allow_anonymous", false)!!) {
            return null // anonymous enrollment withdrawn — fail closed
        }

        val eipText = fetchText("$apiUri/$apiVersion/config/eip-service.json") ?: return null
        val caPem = fetchText(caUri) ?: return null
        if (!verifyCaFingerprint(caPem, fingerprint)) return null

        val cred = ensureCredential(apiUri, apiVersion) ?: return null
        val servers = parseEip(eipText, caPem, cred.first, cred.second)
        if (servers.isEmpty()) return null

        val fetchedNow = System.currentTimeMillis()
        runCatching {
            eipCacheFile.writeText(eipText)
            caCacheFile.writeText(caPem)
            metaFile.writeText("$fetchedNow")
        }
        return RiseupResult(servers, fetchedNow, fromCache = false, error = null)
    }

    /** Cached credential while valid; enrolls anonymously otherwise. */
    private suspend fun ensureCredential(apiUri: String, apiVersion: String): Pair<String, String>? {
        readCredential()?.let { (certPem, keyPem) ->
            if (certValidForDays(certPem, minDays = 7)) return certPem to keyPem
        }
        val bundle = postCert("$apiUri/$apiVersion/cert") ?: return null
        val parsed = splitCredentialBundle(bundle) ?: return null
        runCatching { credFile.writeText(bundle) }
        return parsed
    }

    private fun readCredential(): Pair<String, String>? = runCatching {
        if (!credFile.exists()) return null
        splitCredentialBundle(credFile.readText())
    }.getOrNull()

    private fun readMetaFetchedAt(): Long? = runCatching {
        metaFile.readText().trim().toLongOrNull()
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

    private suspend fun postCert(url: String): String? = withContext(Dispatchers.IO) {
        runCatching {
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setRequestProperty("User-Agent", "AmarSecurity/2.1 (Android)")
            conn.setRequestProperty("Content-Type", "application/x-pem-file")
            conn.useCaches = false
            try {
                conn.outputStream.use { it.write(ByteArray(0)) }
                if (conn.responseCode != HttpURLConnection.HTTP_OK) return@runCatching null
                conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    companion object {
        const val PROVIDER_URL: String = "https://riseup.net/provider.json"
        const val SOFT_INTERVAL_MS: Long = 6 * 3600_000L
        const val DONATION_URL: String = "https://riseup.net/en/donate"

        /** Transport attempt order inside one gateway attempt. */
        val TRANSPORTS: List<Pair<String, Int>> = listOf(
            "udp" to 1194,
            "udp" to 53,
            "tcp" to 1194,
            "tcp" to 80,
            "tcp" to 53,
        )

        /** SHA-256(DER) of the first cert in [caPem] equals the pin. */
        fun verifyCaFingerprint(caPem: String, fingerprint: String): Boolean {
            val expected = fingerprint.substringAfter("SHA256:", fingerprint)
                .replace(":", "").trim().lowercase()
            if (expected.length != 64) return false
            val cert = runCatching {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(caPem.byteInputStream()) as X509Certificate
            }.getOrNull() ?: return false
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            val actual = digest.joinToString("") { "%02x".format(it) }
            return actual == expected
        }

        /** Split an enrollment bundle into (certPem, keyPem). */
        fun splitCredentialBundle(bundle: String): Pair<String, String>? {
            val cert = extractPem(bundle, "CERTIFICATE") ?: return null
            val key = extractPem(bundle, "RSA PRIVATE KEY")
                ?: extractPem(bundle, "PRIVATE KEY")
                ?: extractPem(bundle, "EC PRIVATE KEY")
                ?: return null
            return cert to key
        }

        private fun extractPem(bundle: String, label: String): String? {
            val begin = "-----BEGIN $label-----"
            val end = "-----END $label-----"
            val start = bundle.indexOf(begin)
            if (start < 0) return null
            val stop = bundle.indexOf(end, start)
            if (stop < 0) return null
            return bundle.substring(start, stop + end.length)
        }

        fun certValidForDays(certPem: String, minDays: Long): Boolean = runCatching {
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(certPem.byteInputStream()) as X509Certificate
            val remainingMs = cert.notAfter.time - System.currentTimeMillis()
            remainingMs > minDays * 24 * 3600_000L
        }.getOrDefault(false)

        /** Parse eip-service.json into pool candidates. Pure. */
        fun parseEip(
            eipJson: String,
            caPem: String,
            certPem: String,
            keyPem: String,
        ): List<VpnServer> {
            val root = runCatching { JSONObject(eipJson) }.getOrNull() ?: return emptyList()
            val locations = root.optJSONObject("locations") ?: return emptyList()
            val ovpnConfig = root.optJSONObject("openvpn_configuration")
            val gateways = root.optJSONArray("gateways") ?: return emptyList()
            val out = ArrayList<VpnServer>()
            for (i in 0 until gateways.length()) {
                val gw = gateways.optJSONObject(i) ?: continue
                val host = gw.optString("host").takeIf { it.isNotBlank() } ?: continue
                val ip = gw.optString("ip_address").takeIf { it.isNotBlank() } ?: continue
                val locationName = gw.optString("location")
                val country = locations.optJSONObject(locationName)
                    ?.optString("country_code")?.uppercase()
                    ?.takeIf { it.length == 2 } ?: continue
                val countryName = locations.optJSONObject(locationName)
                    ?.optString("name")?.takeIf { it.isNotBlank() } ?: locationName
                val variants = TRANSPORTS.map { (proto, port) ->
                    buildConfig(ip, proto, port, ovpnConfig, caPem, certPem, keyPem)
                }
                out += VpnServer(
                    hostName = host,
                    ip = ip,
                    score = 0L,
                    pingMs = null,
                    speedBps = 0L,
                    countryLong = countryName,
                    countryShort = country,
                    sessions = 0,
                    operator = "Riseup",
                    logType = "",
                    configText = variants.first(),
                    configVariants = variants,
                    username = null,
                    password = null,
                    source = ServerSource.RISEUP,
                    protocol = TunnelProtocol.OPENVPN,
                    endpointHost = ip,
                    endpointPort = TRANSPORTS.first().second,
                    endpointUdp = true,
                )
            }
            return out
        }

        /** Build one OpenVPN profile for a Riseup gateway transport. */
        fun buildConfig(
            ip: String,
            proto: String,
            port: Int,
            ovpnConfig: JSONObject?,
            caPem: String,
            certPem: String,
            keyPem: String,
        ): String {
            fun opt(key: String, fallback: String): String =
                ovpnConfig?.optString(key)?.takeIf { it.isNotBlank() } ?: fallback
            return buildString {
                appendLine("client")
                appendLine("dev tun")
                appendLine("proto $proto")
                appendLine("remote $ip $port")
                appendLine("resolv-retry infinite")
                appendLine("nobind")
                appendLine("persist-key")
                appendLine("persist-tun")
                appendLine("remote-cert-tls server")
                appendLine("auth ${opt("auth", "SHA512")}")
                appendLine("cipher ${opt("cipher", "AES-256-GCM")}")
                appendLine("data-ciphers ${opt("data-ciphers", "AES-256-GCM")}")
                appendLine("tls-cipher ${opt("tls-cipher", "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384")}")
                appendLine("tls-version-min ${opt("tls-version-min", "1.2")}")
                appendLine("keepalive ${opt("keepalive", "10 30")}")
                appendLine("verb 3")
                appendLine("<ca>")
                appendLine(caPem.trim())
                appendLine("</ca>")
                appendLine("<cert>")
                appendLine(certPem.trim())
                appendLine("</cert>")
                appendLine("<key>")
                appendLine(keyPem.trim())
                appendLine("</key>")
            }
        }
    }
}
