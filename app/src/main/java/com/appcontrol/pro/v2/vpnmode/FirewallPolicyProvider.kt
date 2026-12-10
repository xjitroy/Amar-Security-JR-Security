package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import com.appcontrol.pro.jni.NativeBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/** The user's explicit decision for one destination. */
enum class DestinationDecision { NONE, ALLOW, BLOCK }

/** One blocked-destination event surfaced to the dashboard. */
data class BlockedEvent(
    val host: String?,
    val ip: String,
    val packageName: String?,
    val atMs: Long,
    /** True when Amar's threat policy blocked it; false = user's own block. */
    val threatBlocked: Boolean,
)

/**
 * Destination firewall policy (G3 plumbing): builds the policy from
 * threat-feed/offline-DB indicators + the user's allow/block choices
 * and pushes it into the Rust engine via nativeSetDestinationPolicy.
 *
 * Default: ENFORCE for threat-list matches (offline DB indicators +
 * keyless feed matches — Phishing.Database domains/IPs and Spamhaus
 * DROP ranges, the browser-protection lists in both VPN modes).
 * Rationale: the indicators are curated known-bad
 * destinations (spyware/stalkerware C2, malware IOCs), blocking is
 * never silent (every block surfaces as a dashboard "Blocked" row +
 * a blocked-aware danger with an Allow action), and the user's allow
 * always wins. Monitor-only remains one setting away ([enforce]).
 *
 * User API (the ALLOW_DESTINATION danger action and the dashboard
 * detail actions call these):
 *  - [allowDestination] / [blockDestination] / [clearDecision]
 *  - [decisionFor] for UI state
 * Each mutation persists and re-pushes the policy; the Boolean
 * result reports verified engine acceptance.
 */
class FirewallPolicyProvider(context: Context) {

    private val appContext: Context = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _blockedEvents = MutableStateFlow<List<BlockedEvent>>(emptyList())
    /** Recent blocked destinations (newest first, capped). */
    val blockedEvents: StateFlow<List<BlockedEvent>> = _blockedEvents.asStateFlow()

    var enforce: Boolean
        get() = prefs.getBoolean(KEY_ENFORCE, true)
        set(value) {
            prefs.edit().putBoolean(KEY_ENFORCE, value).apply()
        }

    /**
     * Allow-once session exceptions (v2.1.4 Live Island): runtime
     * only, never persisted. Merged into every policy push;
     * cleared when monitoring stops, so an allow-once never
     * outlives the monitoring session (spec §6).
     */
    private val runtimeAllowLock = Any()
    private val runtimeAllowDomains = mutableSetOf<String>()
    private val runtimeAllowIps = mutableSetOf<String>()

    /**
     * Allow [host]/[ip] for this monitoring session only (the
     * island/panel "Allow once"). Not persisted: after monitoring
     * stops or the process restarts the destination returns to
     * policy. Returns verified engine acceptance like
     * [allowDestination].
     */
    suspend fun allowOnce(host: String?, ip: String): Boolean {
        synchronized(runtimeAllowLock) {
            host?.lowercase()?.trim()?.removeSuffix(".")?.takeIf { it.isNotBlank() }
                ?.let { runtimeAllowDomains += it }
            runtimeAllowIps += ip
        }
        return pushPolicyOrDeferred()
    }

    /** True when [host]/[ip] is covered by an allow-once exception. */
    fun isAllowOnce(host: String?, ip: String): Boolean = synchronized(runtimeAllowLock) {
        val normalizedHost = host?.lowercase()?.trim()?.removeSuffix(".")
        (normalizedHost != null && runtimeAllowDomains.contains(normalizedHost)) ||
            runtimeAllowIps.contains(ip)
    }

    /**
     * Drops every allow-once exception (monitoring stop). The next
     * policy push (engine start) no longer carries them.
     */
    fun clearAllowOnce() {
        synchronized(runtimeAllowLock) {
            runtimeAllowDomains.clear()
            runtimeAllowIps.clear()
        }
    }

    private fun runtimeAllows(): Pair<Set<String>, Set<String>> =
        synchronized(runtimeAllowLock) {
            runtimeAllowDomains.toSet() to runtimeAllowIps.toSet()
        }

    // -- Per-app country exceptions (Jit, 9 Dec 2026) ----------------------

    /**
     * Allows [packageName] to reach [countryCode] despite the
     * country block ("Always Allow" on a flagged block). The
     * country stays blocked for every other app. Persisted;
     * revocable in Network Monitoring.
     */
    suspend fun allowAppCountry(packageName: String, countryCode: String): Boolean {
        val key = appCountryKey(packageName, countryCode)
        prefs.edit()
            .putStringSet(KEY_APP_COUNTRY_ALLOWS, stringSet(KEY_APP_COUNTRY_ALLOWS) + key)
            .apply()
        return pushPolicyOrDeferred()
    }

    /** Removes a per-app country exception. */
    suspend fun clearAppCountryAllow(packageName: String, countryCode: String): Boolean {
        val key = appCountryKey(packageName, countryCode)
        prefs.edit()
            .putStringSet(KEY_APP_COUNTRY_ALLOWS, stringSet(KEY_APP_COUNTRY_ALLOWS) - key)
            .apply()
        return pushPolicyOrDeferred()
    }

    /** True when [packageName] holds an exception for [countryCode]. */
    fun isAppCountryAllowed(packageName: String?, countryCode: String?): Boolean {
        if (packageName == null || countryCode == null) return false
        return stringSet(KEY_APP_COUNTRY_ALLOWS).contains(
            appCountryKey(packageName, countryCode),
        )
    }

    /** All per-app country exceptions as (package, country) pairs. */
    fun appCountryAllows(): Set<Pair<String, String>> =
        stringSet(KEY_APP_COUNTRY_ALLOWS).mapNotNull { key ->
            val parts = key.split("|")
            if (parts.size == 2) parts[0] to parts[1] else null
        }.toSet()

    private fun appCountryKey(packageName: String, countryCode: String): String =
        "$packageName|${countryCode.uppercase()}"

    /** Package → uid for the Rust policy (uninstalled apps skipped). */
    private fun appCountryAllowsByUid(): List<Pair<Int, String>> =
        appCountryAllows().mapNotNull { (pkg, country) ->
            val uid = runCatching {
                appContext.packageManager.getApplicationInfo(pkg, 0).uid
            }.getOrNull() ?: return@mapNotNull null
            uid to country
        }

    /** Push the current policy into the running engine. */
    suspend fun pushPolicy(): Boolean = withContext(Dispatchers.IO) {
        val indicators = offlineIndicators()
        val feeds = feedIndicators()
        val runtime = runtimeAllows()
        // Blocked countries block at packet time until the user
        // decides (Jit, 9 Dec 2026) — the same store the scan and
        // tracking read.
        val flaggedCountries = runCatching {
            com.appcontrol.pro.v2.engine.SmartRunSettingsStore(appContext).blockedCountries()
        }.getOrDefault(emptySet())
        val policy = buildPolicyJson(
            enforce = enforce,
            blockDomains = indicators.first + feeds.first,
            blockIps = indicators.second + feeds.second,
            allowDomains = stringSet(KEY_ALLOW_DOMAINS) + runtime.first,
            allowIps = stringSet(KEY_ALLOW_IPS) + runtime.second,
            userBlockDomains = stringSet(KEY_BLOCK_DOMAINS),
            userBlockIps = stringSet(KEY_BLOCK_IPS),
            flaggedCountries = flaggedCountries,
            appCountryAllows = appCountryAllowsByUid(),
        )
        runCatching {
            JSONObject(NativeBridge.nativeSetDestinationPolicy(policy)).optBoolean("ok", false)
        }.getOrDefault(false)
    }

    /**
     * Allow [host]/[ip] permanently (user override). Removes any user
     * block for the same destination. Returns true when the engine
     * accepted the updated policy (or when the engine is not running
     * yet — the policy applies at next engine start).
     */
    suspend fun allowDestination(host: String?, ip: String): Boolean {
        mutate(host, ip, DestinationDecision.ALLOW)
        return pushPolicyOrDeferred()
    }

    /** Block [host]/[ip] permanently (user's own decision). */
    suspend fun blockDestination(host: String?, ip: String): Boolean {
        mutate(host, ip, DestinationDecision.BLOCK)
        return pushPolicyOrDeferred()
    }

    /** Remove the user's decision for [host]/[ip] (back to policy). */
    suspend fun clearDecision(host: String?, ip: String): Boolean {
        mutate(host, ip, DestinationDecision.NONE)
        return pushPolicyOrDeferred()
    }

    fun decisionFor(host: String?, ip: String): DestinationDecision {
        // Allow-once session exceptions count as ALLOW for verdicts.
        if (isAllowOnce(host, ip)) return DestinationDecision.ALLOW
        val normalizedHost = host?.lowercase()?.trim()?.removeSuffix(".")
        if (normalizedHost != null && stringSet(KEY_ALLOW_DOMAINS).contains(normalizedHost)) {
            return DestinationDecision.ALLOW
        }
        if (stringSet(KEY_ALLOW_IPS).contains(ip)) return DestinationDecision.ALLOW
        if (normalizedHost != null && stringSet(KEY_BLOCK_DOMAINS).contains(normalizedHost)) {
            return DestinationDecision.BLOCK
        }
        if (stringSet(KEY_BLOCK_IPS).contains(ip)) return DestinationDecision.BLOCK
        return DestinationDecision.NONE
    }

    /** Record a blocked flow (from the drain) for dashboard surfacing. */
    fun recordBlocked(event: BlockedEvent) {
        _blockedEvents.update { current ->
            (listOf(event) + current.filterNot {
                it.ip == event.ip && it.host == event.host
            }).take(MAX_BLOCKED_EVENTS)
        }
    }

    fun isBlockedDestination(host: String?, ip: String): Boolean =
        _blockedEvents.value.any { it.ip == ip && (host == null || it.host == host) }

    private fun mutate(host: String?, ip: String, decision: DestinationDecision) {
        val normalizedHost = host?.lowercase()?.trim()?.removeSuffix(".")?.takeIf { it.isNotBlank() }
        if (decision != DestinationDecision.ALLOW) {
            // A block or clear supersedes any allow-once exception.
            synchronized(runtimeAllowLock) {
                normalizedHost?.let { runtimeAllowDomains -= it }
                runtimeAllowIps -= ip
            }
        }
        val allowDomains = stringSet(KEY_ALLOW_DOMAINS).toMutableSet()
        val allowIps = stringSet(KEY_ALLOW_IPS).toMutableSet()
        val blockDomains = stringSet(KEY_BLOCK_DOMAINS).toMutableSet()
        val blockIps = stringSet(KEY_BLOCK_IPS).toMutableSet()
        when (decision) {
            DestinationDecision.ALLOW -> {
                normalizedHost?.let { allowDomains += it; blockDomains -= it }
                allowIps += ip; blockIps -= ip
            }
            DestinationDecision.BLOCK -> {
                normalizedHost?.let { blockDomains += it; allowDomains -= it }
                blockIps += ip; allowIps -= ip
            }
            DestinationDecision.NONE -> {
                normalizedHost?.let { allowDomains -= it; blockDomains -= it }
                allowIps -= ip; blockIps -= ip
            }
        }
        prefs.edit()
            .putStringSet(KEY_ALLOW_DOMAINS, allowDomains)
            .putStringSet(KEY_ALLOW_IPS, allowIps)
            .putStringSet(KEY_BLOCK_DOMAINS, blockDomains)
            .putStringSet(KEY_BLOCK_IPS, blockIps)
            .apply()
    }

    private suspend fun pushPolicyOrDeferred(): Boolean {
        val pushed = pushPolicy()
        // Engine not running: the persisted decision applies at the
        // next engine start (TrackingController pushes on start), so
        // the user action still succeeds honestly.
        return pushed || !engineRunning()
    }

    private fun engineRunning(): Boolean = runCatching {
        val status = JSONObject(NativeBridge.nativeVpnStatus())
        status.optJSONObject("data")?.optJSONObject("stats")?.optBoolean("running", false) == true
    }.getOrDefault(false)

    /**
     * Keyless threat-feed indicators (v2.1.1 browser protection in both
     * modes): Phishing.Database domains/IPs + Spamhaus DROP CIDRs from
     * the feed database. The Rust policy accepts CIDR strings, so
     * Spamhaus ranges pass through as "network/prefix".
     */
    private suspend fun feedIndicators(): Pair<List<String>, List<String>> = runCatching {
        val db = com.appcontrol.pro.v2.feeds.FeedDb.get(appContext)
        val domains = mutableListOf<String>()
        val ips = mutableListOf<String>()
        for (definition in com.appcontrol.pro.v2.feeds.FeedCatalog.ALL) {
            domains += db.loadHosts(definition.id).keys
            ips += db.loadIps(definition.id).keys
            for (ranged in db.loadRanges(definition.id)) {
                // Only clean CIDRs enter the Rust policy; non-CIDR ranges
                // still match for dangers via FeedMatcher.
                val prefix = com.appcontrol.pro.v2.feeds.FeedIndex.prefixLength(ranged.range)
                if (prefix.all { it.isDigit() }) {
                    ips += "${com.appcontrol.pro.v2.feeds.IpMath.formatIpv4(ranged.range.start)}/$prefix"
                }
            }
            for (ranged in db.loadRanges6(definition.id)) {
                val prefix = com.appcontrol.pro.v2.feeds.FeedIndex.prefixLength6(ranged.range)
                if (prefix.all { it.isDigit() }) {
                    ips += "${com.appcontrol.pro.v2.feeds.IpMath.formatIpv6(ranged.range.startHi, ranged.range.startLo)}/$prefix"
                }
            }
        }
        domains.distinct() to ips.distinct()
    }.getOrDefault(emptyList<String>() to emptyList<String>())

    private fun offlineIndicators(): Pair<List<String>, List<String>> = runCatching {
        val reply = JSONObject(NativeBridge.nativeOfflineDestinationIndicators())
        if (!reply.optBoolean("ok", false)) return@runCatching emptyList<String>() to emptyList<String>()
        val domains = reply.optJSONArray("domains").toStringList()
        val ips = reply.optJSONArray("ips").toStringList()
        domains to ips
    }.getOrDefault(emptyList<String>() to emptyList<String>())

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return (0 until length()).mapNotNull { optString(it).takeIf { s -> s.isNotBlank() } }
    }

    private fun stringSet(key: String): Set<String> =
        prefs.getStringSet(key, emptySet())?.toSet() ?: emptySet()

    companion object {
        const val PREFS_NAME: String = "vpnmode_firewall"
        const val KEY_ENFORCE: String = "enforce"
        const val KEY_ALLOW_DOMAINS: String = "allow_domains"
        const val KEY_ALLOW_IPS: String = "allow_ips"
        const val KEY_BLOCK_DOMAINS: String = "block_domains"
        const val KEY_BLOCK_IPS: String = "block_ips"
        const val KEY_APP_COUNTRY_ALLOWS: String = "app_country_allows"
        const val MAX_BLOCKED_EVENTS: Int = 100

        /** Policy JSON for nativeSetDestinationPolicy. Pure. */
        fun buildPolicyJson(
            enforce: Boolean,
            blockDomains: Collection<String>,
            blockIps: Collection<String>,
            allowDomains: Collection<String>,
            allowIps: Collection<String>,
            userBlockDomains: Collection<String>,
            userBlockIps: Collection<String>,
            flaggedCountries: Collection<String> = emptyList(),
            appCountryAllows: Collection<Pair<Int, String>> = emptyList(),
        ): String {
            fun arr(values: Collection<String>): JSONArray {
                val a = JSONArray()
                values.distinct().forEach { a.put(it) }
                return a
            }
            val allows = JSONArray()
            appCountryAllows.map { (uid, country) -> uid to country.uppercase() }
                .distinct().forEach { (uid, country) ->
                allows.put(
                    JSONObject()
                        .put("uid", uid)
                        .put("country", country.uppercase()),
                )
            }
            return JSONObject()
                .put("enforce", enforce)
                .put("blockDomains", arr(blockDomains))
                .put("blockIps", arr(blockIps))
                .put("allowDomains", arr(allowDomains))
                .put("allowIps", arr(allowIps))
                .put("userBlockDomains", arr(userBlockDomains))
                .put("userBlockIps", arr(userBlockIps))
                .put("flaggedCountries", arr(flaggedCountries.map { it.uppercase() }))
                .put("appCountryAllows", allows)
                .toString()
        }
    }
}
