package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

/**
 * Merged free-server pool: VPN Gate (volunteer OpenVPN relays) +
 * Riseup (known-operator gateways) + optional user-imported configs,
 * merged into ONE pool per country. Quality ranking runs across
 * sources (known-operator preferred at equal quality — see
 * [QualityRanking]). All sources are free and signup-free; discovery
 * and connection are 100% in-app automatic.
 */
class PoolRepository(context: Context) {

    private val appContext: Context = context.applicationContext
    private val vpnGate = VpnGateClient(appContext)
    private val riseup = RiseupClient(appContext)
    private val imports = ImportStore(appContext)

    data class PoolResult(
        val servers: List<VpnServer>,
        val fetchedAtMs: Long?,
        val fromCache: Boolean,
        val httpFallback: Boolean,
        val error: String?,
        val vpnGateCount: Int,
        val riseupCount: Int,
        val importedCount: Int,
    )

    @Volatile
    private var lastResult: PoolResult? = null

    /** Merged pool from caches only (offline display). */
    fun loadCached(): PoolResult = lastResult ?: readSourceCaches().also { result ->
        if (lastResult == null) lastResult = result
    }

    /** Read each source's latest completed result even if the other source is still refreshing. */
    fun loadCachedForEngine(): List<VpnServer> = readSourceCaches().servers

    private fun readSourceCaches(): PoolResult {
        val gate = vpnGate.loadCached()
        val rise = riseup.loadCached()
        val imported = imports.loadAll()
        val result = merge(
            gateServers = gate.servers,
            riseupServers = rise.servers,
            importedServers = imported,
            fetchedAtMs = listOfNotNull(gate.fetchedAtMs, rise.fetchedAtMs).maxOrNull(),
            fromCache = true,
            httpFallback = gate.httpFallback,
            error = null,
        )
        return result
    }

    /** Refresh both sources independently so an unavailable provider cannot block the other. */
    suspend fun refresh(force: Boolean): PoolResult = withContext(Dispatchers.IO) {
        val gateTask = async { vpnGate.fetch(
            minIntervalMs = if (force) 0 else VpnGateClient.SOFT_INTERVAL_MS,
        ) }
        val riseTask = async { riseup.fetch(
            minIntervalMs = if (force) 0 else RiseupClient.SOFT_INTERVAL_MS,
        ) }
        val gate = gateTask.await()
        val rise = riseTask.await()
        val imported = imports.loadAll()
        val errors = listOfNotNull(gate.error, rise.error)
        val result = merge(
            gateServers = gate.servers,
            riseupServers = rise.servers,
            importedServers = imported,
            fetchedAtMs = listOfNotNull(gate.fetchedAtMs, rise.fetchedAtMs).maxOrNull(),
            fromCache = gate.fromCache && rise.fromCache,
            httpFallback = gate.httpFallback,
            error = errors.firstOrNull(),
        )
        lastResult = result
        result
    }

    /** Freshest pool for the failover engine (refreshes sources). */
    suspend fun refreshForEngine(force: Boolean = false): List<VpnServer> =
        refresh(force = force).servers

    fun importConfig(name: String, text: String): String? {
        val error = imports.save(name, text)
        if (error == null) lastResult = null
        return error
    }

    fun removeImport(id: String) {
        imports.remove(id)
        lastResult = null
    }

    fun importedNames(): List<Pair<String, String>> = imports.listNames()

    private fun merge(
        gateServers: List<VpnServer>,
        riseupServers: List<VpnServer>,
        importedServers: List<VpnServer>,
        fetchedAtMs: Long?,
        fromCache: Boolean,
        httpFallback: Boolean,
        error: String?,
    ): PoolResult {
        val all = (riseupServers + gateServers + importedServers)
            .distinctBy { it.id }
        return PoolResult(
            servers = all,
            fetchedAtMs = fetchedAtMs,
            fromCache = fromCache,
            httpFallback = httpFallback,
            error = error,
            vpnGateCount = gateServers.size,
            riseupCount = riseupServers.size,
            importedCount = importedServers.size,
        )
    }

    companion object {
        /** Country display name via Locale (EN), e.g. "Canada". */
        fun countryNameEn(code: String): String =
            Locale("", code.uppercase()).getDisplayCountry(Locale.ENGLISH)
                .ifBlank { code.uppercase() }

        /** Country display name via Locale (BN), e.g. "কানাডা". */
        fun countryNameBn(code: String): String =
            Locale("", code.uppercase()).getDisplayCountry(Locale("bn"))
                .ifBlank { countryNameEn(code) }

        /** Group pool servers into UI countries (pinned first). */
        fun countriesOf(servers: List<VpnServer>): List<CountryServers> {
            val byCountry = servers
                .filter { it.countryShort.isNotBlank() }
                .groupBy { it.countryShort.uppercase() }
                .mapValues { (_, list) -> list.map { it.toUi() } }
            return CountryList.derive(byCountry) { code -> countryNameEn(code) }
        }
    }
}

/** Map a pool server to its UI row (speed formatted, no config). */
fun VpnServer.toUi(): VpnServerUi = VpnServerUi(
    id = id,
    hostName = hostName,
    ip = ip,
    pingMs = pingMs,
    speedLabel = formatSpeed(speedBps),
    score = score,
    sessions = sessions,
    operator = operator,
    logType = logType,
    source = source,
    trust = trust,
    protocol = protocol,
)

fun formatSpeed(bps: Long): String = when {
    bps <= 0 -> "—"
    bps >= 1_000_000_000 -> "%.1f Gbps".format(bps / 1e9)
    bps >= 1_000_000 -> "%.0f Mbps".format(bps / 1e6)
    bps >= 1_000 -> "%.0f Kbps".format(bps / 1e3)
    else -> "$bps bps"
}

/**
 * Optional user-imported configs (silent extra — never required to
 * connect, never presented as the way to connect). Stored in
 * app-private files; each import joins the pool under its country
 * (user-confirmed at import, GeoIP-verified after connect as always).
 */
class ImportStore(context: Context) {

    private val dir: File = File(context.applicationContext.filesDir, "vpnmode/imports")
        .apply { mkdirs() }

    /** Save an import; returns an error message or null on success. */
    fun save(name: String, text: String): String? {
        val candidate = buildCandidate(name, text)
            ?: return "This file is not a valid WireGuard or OpenVPN config."
        val file = File(dir, "${candidate.id.hashCode()}.conf")
        val meta = File(dir, "${candidate.id.hashCode()}.meta")
        return runCatching {
            file.writeText(text)
            meta.writeText("${candidate.hostName}\n${candidate.countryShort}\n${candidate.protocol}")
            null
        }.getOrElse { "Could not save the config." }
    }

    fun remove(id: String) {
        val key = id.hashCode()
        runCatching { File(dir, "$key.conf").delete() }
        runCatching { File(dir, "$key.meta").delete() }
    }

    fun listNames(): List<Pair<String, String>> = loadAll().map { it.id to it.hostName }

    fun loadAll(): List<VpnServer> {
        val files = runCatching { dir.listFiles() }.getOrNull() ?: return emptyList()
        return files.filter { it.name.endsWith(".conf") }.mapNotNull { file ->
            val text = runCatching { file.readText() }.getOrNull() ?: return@mapNotNull null
            val meta = runCatching {
                File(dir, file.name.removeSuffix(".conf") + ".meta").readLines()
            }.getOrNull()
            val name = meta?.getOrNull(0) ?: file.name
            val country = meta?.getOrNull(1) ?: ""
            buildCandidate(name, text, countryOverride = country)
        }
    }

    companion object {
        /**
         * Build a pool candidate from imported text. Country comes
         * from [countryOverride] (stored at import) or is inferred
         * from the file name (e.g. "ca-toronto", "us-east"); unknown
         * countries stay blank and GeoIP verification decides the
         * exit country after connect (discover mode — the verified
         * country then becomes the candidate's country for the
         * session; reconnects use the same config, so the lock holds).
         */
        fun buildCandidate(
            name: String,
            text: String,
            countryOverride: String = "",
        ): VpnServer? {
            val country = countryOverride.uppercase()
                .takeIf { it.length == 2 }
                ?: inferCountryFromName(name)
                ?: ""
            val wg = WireGuardConfigParser.parse(text)
            if (wg is WgParseResult.Ok) {
                val peer = wg.config.peer
                val endpoint = WireGuardConfigParser.parseEndpoint(peer.endpoint)
                return VpnServer(
                    hostName = name,
                    ip = endpoint?.first ?: "",
                    score = 0L,
                    pingMs = null,
                    speedBps = 0L,
                    countryLong = country,
                    countryShort = country,
                    sessions = 0,
                    operator = "Imported",
                    configText = text,
                    username = null,
                    password = null,
                    source = ServerSource.IMPORTED,
                    protocol = TunnelProtocol.WIREGUARD,
                    endpointHost = endpoint?.first ?: "",
                    endpointPort = endpoint?.second ?: 51820,
                    endpointUdp = true,
                )
            }
            val remote = VpnGateParser.parseRemote(text) ?: return null
            if (!text.contains("<ca>") && !text.contains("ca ")) return null
            return VpnServer(
                hostName = name,
                ip = remote.host,
                score = 0L,
                pingMs = null,
                speedBps = 0L,
                countryLong = country,
                countryShort = country,
                sessions = 0,
                operator = "Imported",
                configText = text,
                username = null,
                password = null,
                source = ServerSource.IMPORTED,
                protocol = TunnelProtocol.OPENVPN,
                endpointHost = remote.host,
                endpointPort = remote.port,
                endpointUdp = !remote.proto.startsWith("tcp"),
            )
        }

        private val COUNTRY_HINTS: Map<String, String> = mapOf(
            "canada" to "CA", "toronto" to "CA", "montreal" to "CA", "vancouver" to "CA",
            "usa" to "US", "united-states" to "US", "new-york" to "US", "miami" to "US",
            "seattle" to "US", "chicago" to "US", "dallas" to "US", "los-angeles" to "US",
            "india" to "IN", "mumbai" to "IN", "delhi" to "IN", "bangalore" to "IN",
            "japan" to "JP", "tokyo" to "JP", "korea" to "KR", "seoul" to "KR",
            "france" to "FR", "paris" to "FR", "netherlands" to "NL", "amsterdam" to "NL",
            "germany" to "DE", "frankfurt" to "DE", "uk" to "GB", "london" to "GB",
            "singapore" to "SG", "australia" to "AU", "sydney" to "AU",
            "thailand" to "TH", "bangkok" to "TH", "vietnam" to "VN",
            "romania" to "RO", "bucharest" to "RO", "russia" to "RU", "moscow" to "RU",
        )

        fun inferCountryFromName(name: String): String? {
            val lower = name.lowercase()
            // Leading two-letter code: "ca-...", "us_...", "in1..."
            val prefix = lower.take(2).uppercase()
            if (lower.length > 2 && (lower[2] == '-' || lower[2] == '_' || lower[2] == ' ') &&
                prefix.all { it in 'A'..'Z' }
            ) {
                return prefix
            }
            return COUNTRY_HINTS.entries.firstOrNull { (hint, _) -> lower.contains(hint) }?.value
        }
    }
}
