package com.appcontrol.pro.v2.behavior

import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.engine.ScanThresholds
import com.appcontrol.pro.v2.feeds.DohEndpoints
import com.appcontrol.pro.v2.feeds.FeedHit
import com.appcontrol.pro.v2.feeds.FeedLookup
import java.time.Instant
import java.time.ZoneId

/**
 * Network-suspicion rules over Network Tracking flows (pure core +
 * FlowStore glue).
 *
 * Rules:
 * a. FEED_MATCH — destination in a bundled threat feed (Spamhaus DROP /
 *    DROPv6 ranges, Phishing.Database hosts/IPs) →
 *    NETWORK_THREAT_FEED, HIGH; CRITICAL when the matched traffic also
 *    looks like background uploading (≥1 MB uploaded to matched
 *    destinations while the app was not opened that day, or matched
 *    upload > 3× matched download). Weak-only matches (low-confidence
 *    indicators) stay MEDIUM. FlowRecord has
 *    no fg/bg split, so "background" is approximated from last-opened
 *    time — documented in the evidence string.
 * b. RARE_DESTINATION_BG_UPLOAD — destination first seen <48 h ago for
 *    this app, ≥1 MB uploaded to it, app not opened ≥1 day → MEDIUM.
 * c. DOH_BYPASS — destination is a public DoH endpoint and the app is not
 *    a browser/VPN/DNS app → LOW (MEDIUM at ≥5 MB to DoH endpoints).
 * d. ODD_HOUR_BG — last seen 00:00–05:59 local, ≥500 KB uploaded, app not
 *    opened that day → LOW; MEDIUM when the firstSeen..lastSeen span
 *    covers ≥3 nights (approximation: span ≥2 days ending at night —
 *    merged flow rows cannot prove per-night activity).
 *
 * The flagged-country rule already lives in Smart Scan and is NOT
 * duplicated here; FEED_MATCH complements it.
 */
object NetworkSuspicion {

    // -- Thresholds -----------------------------------------------------------
    const val FEED_CRITICAL_TX_BYTES: Long = 1L * 1024 * 1024
    const val RARE_DEST_WINDOW_MS: Long = 48L * 60 * 60 * 1000
    const val RARE_DEST_TX_BYTES: Long = 1L * 1024 * 1024
    const val NOT_OPENED_DAYS_MS: Long = 24L * 60 * 60 * 1000
    const val DOH_MEDIUM_BYTES: Long = 5L * 1024 * 1024
    const val ODD_HOUR_TX_BYTES: Long = 500L * 1024
    const val ODD_HOUR_REPEAT_SPAN_MS: Long = 2L * 24 * 60 * 60 * 1000

    /** Default flow look-back for network analysis (matches FlowStore retention). */
    const val DEFAULT_WINDOW_MS: Long = 30L * 24 * 60 * 60 * 1000

    /** Inputs for the pure analysis. */
    data class Input(
        val flowsByApp: Map<String, List<FlowRecord>>,
        val appsByPkg: Map<String, AppRef>,
        /** Package → last-opened epoch ms (0/absent = never or unknown). */
        val lastUsedByPkg: Map<String, Long>,
        val nowMs: Long,
        val zone: ZoneId = ZoneId.systemDefault(),
        /** Device default-browser package (DoH exemption), when known. */
        val defaultBrowserPackage: String? = null,
        /** Sensitivity scales absolute byte thresholds like the behavior rules. */
        val sensitivity: Sensitivity = Sensitivity.NORMAL,
        /**
         * v2.1 firewall (audit G3): the user's per-destination decision.
         * ALLOW/BLOCK destinations never raise feed-match dangers; the
         * default keeps the pure analysis unchanged for tests.
         */
        val destinationDecision: (host: String?, ip: String) ->
        com.appcontrol.pro.v2.vpnmode.DestinationDecision =
            { _, _ -> com.appcontrol.pro.v2.vpnmode.DestinationDecision.NONE },
        /** Countries treated as flagged for the banking-app rule (v2.1.1). */
        val flaggedCountries: Set<String> = ScanThresholds.DEFAULT_FLAGGED_COUNTRIES,
        /** Banking-app detector (v2.1.1); defaults to the known-package list. */
        val isBankingPackage: (String) -> Boolean =
            { pkg -> com.appcontrol.pro.v2.vpnmode.BankingApps.isKnownBankingPackage(pkg) },
    )

    /**
     * FlowStore glue: loads destinations since [windowMs] ago and runs the
     * pure analysis. [feedLookup] must be loaded before matching
     * ([com.appcontrol.pro.v2.feeds.FeedMatcher.ensureLoaded]).
     */
    suspend fun analyzeNetwork(
        flowStore: FlowStore,
        feedLookup: FeedLookup,
        appsByPkg: Map<String, AppRef>,
        lastUsedByPkg: Map<String, Long>,
        nowMs: Long,
        windowMs: Long = DEFAULT_WINDOW_MS,
        zone: ZoneId = ZoneId.systemDefault(),
        defaultBrowserPackage: String? = null,
        sensitivity: Sensitivity = Sensitivity.NORMAL,
        destinationDecision: (host: String?, ip: String) ->
        com.appcontrol.pro.v2.vpnmode.DestinationDecision =
            { _, _ -> com.appcontrol.pro.v2.vpnmode.DestinationDecision.NONE },
    ): List<Danger> {
        val flowsByApp = runCatching {
            flowStore.destinationsByApp(nowMs - windowMs)
        }.getOrDefault(emptyMap())
        if (flowsByApp.isEmpty()) return emptyList()
        return analyzeNetworkPure(
            Input(
                flowsByApp = flowsByApp,
                appsByPkg = appsByPkg,
                lastUsedByPkg = lastUsedByPkg,
                nowMs = nowMs,
                zone = zone,
                defaultBrowserPackage = defaultBrowserPackage,
                sensitivity = sensitivity,
                destinationDecision = destinationDecision,
            ),
            feedLookup,
        )
    }

    /** Pure analysis (unit-tested). Returns dangers sorted by severity. */
    fun analyzeNetworkPure(input: Input, feedLookup: FeedLookup): List<Danger> {
        val dangers = mutableListOf<Danger>()
        for ((pkg, flows) in input.flowsByApp) {
            val app = input.appsByPkg[pkg] ?: continue
            if (pkg == "com.appcontrol.pro" || pkg == "moe.shizuku.privileged.api") continue
            if (flows.isEmpty()) continue
            feedMatchDanger(input, app, flows, feedLookup)?.let(dangers::add)
            bankingDanger(input, app, flows, feedLookup)?.let(dangers::add)
            rareDestinationDanger(input, app, flows)?.let(dangers::add)
            dohBypassDanger(input, app, flows)?.let(dangers::add)
            oddHourDanger(input, app, flows)?.let(dangers::add)
        }
        return dangers.sortedWith(
            compareBy<Danger>({ it.severity.ordinal }, { it.app?.label ?: "" }, { it.id }),
        )
    }

    // -----------------------------------------------------------------------
    // a. FEED_MATCH
    // -----------------------------------------------------------------------

    private data class MatchedFlow(val flow: FlowRecord, val hits: List<FeedHit>)

    fun feedMatchDanger(
        input: Input,
        app: AppRef,
        flows: List<FlowRecord>,
        feedLookup: FeedLookup,
    ): Danger? {
        // Firewall partition (audit G3): destinations the user already
        // decided on (allow or block) never raise a feed-match danger.
        val undecided = flows.filter { flow ->
            input.destinationDecision(flow.host, flow.ip) ==
                com.appcontrol.pro.v2.vpnmode.DestinationDecision.NONE
        }
        val allMatched = undecided.mapNotNull { flow ->
            val hits = feedLookup.match(flow.ip, flow.host)
            if (hits.isEmpty()) null else MatchedFlow(flow, hits)
        }
        if (allMatched.isEmpty()) return null
        // Amar-blocked matches (firewall enforce) are reported as the
        // blocked variant only when no unblocked match remains.
        val unblocked = allMatched.filterNot { it.flow.blocked && it.flow.threatMatch }
        val blockedOnly = unblocked.isEmpty()
        val matched = if (blockedOnly) allMatched else unblocked

        val matchedTx = matched.sumOf { it.flow.txBytes }
        val matchedRx = matched.sumOf { it.flow.rxBytes }
        val allHits = matched.flatMap { it.hits }
        // Strong hits (confidence ≥50 / no confidence concept, not offline)
        // drive HIGH/CRITICAL; weak-only matches (low-confidence
        // indicators) stay MEDIUM — feed-research guidance.
        val strongHits = allHits.filter { it.isStrong }
        val criticalFloor = BehaviorThresholds.scaledBytes(FEED_CRITICAL_TX_BYTES, input.sensitivity)
        val notOpenedRecently = !openedWithin(input, app.packageName, NOT_OPENED_DAYS_MS)
        val uploadDominated = matchedRx == 0L || matchedTx > 3 * matchedRx
        val critical = strongHits.isNotEmpty() && matchedTx >= criticalFloor &&
            (notOpenedRecently || uploadDominated)
        val severity = when {
            critical -> DangerSeverity.CRITICAL
            strongHits.isNotEmpty() -> DangerSeverity.HIGH
            else -> DangerSeverity.MEDIUM
        }

        val feedNames = allHits.map { it.feedName }.distinct()
        val destinations = matched.map { it.flow.host ?: it.flow.ip }.distinct()
        val matchedValues = allHits.map { it.matchedValue }.distinct()
        val compromisedNote = if (allHits.any { it.isCompromised }) {
            " At least one matched site is listed as a compromised legitimate " +
                "site (hacked), not necessarily attacker-owned."
        } else {
            ""
        }
        val weakNote = if (strongHits.isEmpty()) {
            " The matching indicators are low-confidence or currently offline, " +
                "so this is a weaker signal — still worth reviewing."
        } else {
            ""
        }
        val detailText = allHits.mapNotNull { it.detail }.distinct().take(3).joinToString("; ")
        // Amnesty/Échap offline C2 indicators (spyware/stalkerware
        // infrastructure) get the safety-first guidance variant: removal
        // can be noticed by the person tracking the owner (audit G6).
        val spywareC2 = allHits.any {
            it.feedId.startsWith("offline-amnesty") || it.feedId.startsWith("offline-echap")
        }
        return Danger(
            id = when {
                blockedOnly -> "feedmatch-blocked-${app.packageName}"
                spywareC2 -> "feedmatch-spy-${app.packageName}"
                else -> "feedmatch-${app.packageName}"
            },
            app = app,
            kind = DangerKind.NETWORK_THREAT_FEED,
            severity = severity,
            title = if (blockedOnly) {
                "Blocked connection to known-bad servers"
            } else {
                "Connects to known-bad servers"
            },
            reason = if (blockedOnly) {
                "${app.label} tried to connect to " +
                    "${destinations.take(3).joinToString(", ")}" +
                    (if (destinations.size > 3) " and ${destinations.size - 3} more" else "") +
                    ", listed by ${feedNames.joinToString(", ")} as malicious " +
                    "infrastructure. Amar's firewall already blocked these " +
                    "connections, so no traffic went through. Allow the " +
                    "destination only if you are sure it is safe." +
                    compromisedNote + weakNote
            } else {
                "${app.label} connected to ${destinations.take(3).joinToString(", ")}" +
                (if (destinations.size > 3) " and ${destinations.size - 3} more" else "") +
                ", listed by ${feedNames.joinToString(", ")} as malicious infrastructure. " +
                (if (critical) {
                    "It also uploaded ${ScanThresholds.formatBytes(matchedTx)} to those servers " +
                        "in the background pattern described below — treat this app as unsafe."
                } else {
                    "Threat feeds occasionally list shared hosting, but a match is a strong " +
                        "warning sign. Review or remove this app."
                }) + compromisedNote + weakNote
            },
            evidence = "Listed by threat lists: ${feedNames.joinToString(", ")}. " +
                "Matched entries: ${matchedValues.take(4).joinToString(", ")}. " +
                "Connected to: ${destinations.take(4).joinToString(", ")}. " +
                "Data to those servers: sent ${ScanThresholds.formatBytes(matchedTx)}, " +
                "received ${ScanThresholds.formatBytes(matchedRx)}." +
                (if (detailText.isNotEmpty()) " $detailText" else "") +
                (if (critical) {
                    " Treated as critical because it sent at least " +
                        "${ScanThresholds.formatBytes(criticalFloor)} " +
                        "and ${if (notOpenedRecently) "the app was not opened in the last day" else "most traffic was sent, not received"}."
                } else {
                    ""
                }),
            action = if (critical) DangerAction.DISABLE_APP else DangerAction.RESTRICT_BG_DATA,
            destinationHost = matched.firstOrNull()?.flow?.host,
            destinationIp = matched.firstOrNull()?.flow?.ip,
            // Checker D-7: structured facts for localized details.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                destinations = destinations.take(4),
                feedNames = feedNames,
                feedMatchedValues = matchedValues.take(4),
                feedTxBytes = matchedTx,
                feedRxBytes = matchedRx,
                feedBlocked = blockedOnly,
                feedCompromised = allHits.any { it.isCompromised },
                feedWeakOnly = strongHits.isEmpty(),
                feedCritical = critical,
                feedCriticalFloorBytes = if (critical) criticalFloor else null,
                feedNotOpenedRecently = notOpenedRecently,
                feedDetail = detailText,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // a2. BANKING_APP_SUSPICIOUS_DESTINATION (v2.1.1 extra scrutiny)
    // -----------------------------------------------------------------------

    /**
     * A banking/finance app contacting a threat-listed or flagged-country
     * destination is a Security Alert on its own: legitimate banking
     * traffic goes to the bank's own servers, so a known-bad or
     * flagged-country destination from a banking app means possible
     * compromise, a fake banking app, or traffic interception.
     */
    fun bankingDanger(
        input: Input,
        app: AppRef,
        flows: List<FlowRecord>,
        feedLookup: FeedLookup,
    ): Danger? {
        if (!input.isBankingPackage(app.packageName)) return null
        val undecided = flows.filter { flow ->
            input.destinationDecision(flow.host, flow.ip) ==
                com.appcontrol.pro.v2.vpnmode.DestinationDecision.NONE
        }
        val feedMatched = undecided.filter { feedLookup.match(it.ip, it.host).isNotEmpty() }
        val flagged = undecided.filter {
            it.country?.uppercase() in input.flaggedCountries
        }
        if (feedMatched.isEmpty() && flagged.isEmpty()) return null
        val destinations = (feedMatched + flagged)
            .map { it.host ?: it.ip }.distinct()
        val countries = flagged.mapNotNull { it.country?.uppercase() }.toSet()
        val feedNames = feedMatched
            .flatMap { feedLookup.match(it.ip, it.host) }
            .map { it.feedName }.distinct()
        val blockedOnly = (feedMatched + flagged).all { it.blocked }
        return Danger(
            id = "banking-${app.packageName}",
            app = app,
            kind = DangerKind.NETWORK_THREAT_FEED,
            severity = if (feedMatched.isNotEmpty()) DangerSeverity.HIGH else DangerSeverity.MEDIUM,
            title = "Banking app contacted a suspicious server",
            reason = "${app.label} is a banking/finance app, but it " +
                (if (blockedOnly) "tried to contact " else "contacted ") +
                destinations.take(3).joinToString(", ") +
                (if (destinations.size > 3) " and ${destinations.size - 3} more" else "") +
                (if (feedNames.isNotEmpty()) {
                    ", listed by ${feedNames.joinToString(", ")} as malicious infrastructure"
                } else {
                    ""
                }) +
                (if (countries.isNotEmpty()) {
                    " in flagged ${if (countries.size == 1) "country" else "countries"} " +
                        countries.sorted().joinToString(", ")
                } else {
                    ""
                }) +
                ". A real banking app should only talk to its bank's own " +
                "servers. Do not enter banking credentials until you check " +
                "this app is the genuine one from your bank, and review " +
                "recent transactions." +
                (if (blockedOnly) {
                    " Amar's firewall blocked these connections, so no traffic went through."
                } else {
                    ""
                }),
            evidence = "Connected to: ${destinations.take(4).joinToString(", ")}." +
                (if (feedNames.isNotEmpty()) {
                    " Listed by threat lists: ${feedNames.joinToString(", ")}."
                } else {
                    ""
                }) +
                (if (countries.isNotEmpty()) {
                    " Countries: ${countries.sorted().joinToString(", ")}."
                } else {
                    ""
                }),
            action = DangerAction.OPEN_SETTINGS,
            destinationHost = (feedMatched + flagged).firstOrNull()?.host,
            destinationIp = (feedMatched + flagged).firstOrNull()?.ip,
            // Checker D-7: structured facts for localized details.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                destinations = destinations.take(4),
                countries = countries.sorted(),
                feedNames = feedNames,
                feedBlocked = blockedOnly,
                feedBanking = true,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // b. RARE_DESTINATION_BG_UPLOAD
    // -----------------------------------------------------------------------

    fun rareDestinationDanger(input: Input, app: AppRef, flows: List<FlowRecord>): Danger? {
        val txFloor = BehaviorThresholds.scaledBytes(RARE_DEST_TX_BYTES, input.sensitivity)
        val rare = flows.filter { flow ->
            input.nowMs - flow.firstSeenMs in 0..RARE_DEST_WINDOW_MS &&
                flow.txBytes >= txFloor
        }
        if (rare.isEmpty()) return null
        if (openedWithin(input, app.packageName, NOT_OPENED_DAYS_MS)) return null
        val totalTx = rare.sumOf { it.txBytes }
        val destinations = rare.map { it.host ?: it.ip }.distinct()
        return Danger(
            id = "raredest-${app.packageName}",
            app = app,
            kind = DangerKind.BEHAVIOR_ANOMALY,
            severity = DangerSeverity.MEDIUM,
            title = "Uploads to a brand-new server",
            reason = "${app.label} started uploading to ${destinations.take(3).joinToString(", ")}" +
                " within the last 48 hours (${ScanThresholds.formatBytes(totalTx)} uploaded) " +
                "although the app was not opened in the last day. New upload destinations " +
                "from an unused app are worth checking.",
            evidence = "New servers (first seen in the last 48 hours): " +
                "${destinations.take(4).joinToString(", ")}. " +
                "Sent to them: ${ScanThresholds.formatBytes(totalTx)}. " +
                "Last opened: ${lastOpenedText(input, app.packageName)}. " +
                "Amar flags new-server uploads above ${ScanThresholds.formatBytes(txFloor)}.",
            action = DangerAction.RESTRICT_BG_DATA,
            // Checker D-7 residual: structured facts for localized details.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                behaviorRule = "rare-destination",
                behaviorMetrics = mapOf(
                    "txBytes" to totalTx.toDouble(),
                    "txFloorBytes" to txFloor.toDouble(),
                ),
                destinations = destinations.take(4),
                lastOpenedDaysAgo = lastOpenedDaysAgo(input, app.packageName),
            ),
        )
    }

    // -----------------------------------------------------------------------
    // c. DOH_BYPASS
    // -----------------------------------------------------------------------

    fun dohBypassDanger(input: Input, app: AppRef, flows: List<FlowRecord>): Danger? {
        if (DohEndpoints.isExemptPackage(app.packageName, input.defaultBrowserPackage)) return null
        val dohFlows = flows.mapNotNull { flow ->
            DohEndpoints.match(flow.ip, flow.host)?.let { provider -> flow to provider }
        }
        if (dohFlows.isEmpty()) return null
        val totalBytes = dohFlows.sumOf { it.first.txBytes + it.first.rxBytes }
        val mediumFloor = BehaviorThresholds.scaledBytes(DOH_MEDIUM_BYTES, input.sensitivity)
        val providers = dohFlows.map { it.second.name }.distinct()
        val retiredNote = if (dohFlows.any { it.second.retired }) {
            " One matched resolver (Mullvad) shut down its public DNS in November 2026, " +
                "so this app likely carries a stale hardcoded resolver."
        } else {
            ""
        }
        val destinations = dohFlows.map { it.first.host ?: it.first.ip }.distinct()
        return Danger(
            id = "doh-${app.packageName}",
            app = app,
            kind = DangerKind.BEHAVIOR_ANOMALY,
            severity = if (totalBytes >= mediumFloor) DangerSeverity.MEDIUM else DangerSeverity.LOW,
            title = "Uses encrypted DNS directly",
            reason = "${app.label} appears to use encrypted DNS directly " +
                "(${providers.joinToString(", ")}), bypassing network tracking and " +
                "Private DNS filtering. Browsers and VPN apps do this legitimately; " +
                "for other apps it hides where they connect." + retiredNote,
            evidence = "Encrypted-DNS servers: ${destinations.take(4).joinToString(", ")} " +
                "(${providers.joinToString(", ")}). " +
                "Data exchanged: ${ScanThresholds.formatBytes(totalBytes)}.",
            action = DangerAction.OPEN_SETTINGS,
            // Checker D-7 residual: structured facts for localized details.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                behaviorRule = "doh-bypass",
                behaviorMetrics = mapOf("totalBytes" to totalBytes.toDouble()),
                destinations = destinations.take(4),
                dohProviders = providers,
                dohRetired = dohFlows.any { it.second.retired },
            ),
        )
    }

    // -----------------------------------------------------------------------
    // d. ODD_HOUR_BG
    // -----------------------------------------------------------------------

    fun oddHourDanger(input: Input, app: AppRef, flows: List<FlowRecord>): Danger? {
        val txFloor = BehaviorThresholds.scaledBytes(ODD_HOUR_TX_BYTES, input.sensitivity)
        val lastUsed = input.lastUsedByPkg[app.packageName] ?: 0L
        val odd = flows.filter { flow ->
            if (flow.txBytes < txFloor) return@filter false
            val lastSeen = Instant.ofEpochMilli(flow.lastSeenMs).atZone(input.zone)
            if (lastSeen.hour !in 0..5) return@filter false
            // App must not have been opened on the day of that night activity.
            if (lastUsed <= 0L) return@filter true
            val lastUsedDate = Instant.ofEpochMilli(lastUsed).atZone(input.zone).toLocalDate()
            lastUsedDate.isBefore(lastSeen.toLocalDate())
        }
        if (odd.isEmpty()) return null
        val repeated = odd.any { it.lastSeenMs - it.firstSeenMs >= ODD_HOUR_REPEAT_SPAN_MS }
        val totalTx = odd.sumOf { it.txBytes }
        val destinations = odd.map { it.host ?: it.ip }.distinct()
        val latest = odd.maxOf { it.lastSeenMs }
        val latestText = Instant.ofEpochMilli(latest).atZone(input.zone)
            .toLocalTime().toString().take(5)
        return Danger(
            id = "oddhour-${app.packageName}",
            app = app,
            kind = DangerKind.BEHAVIOR_ANOMALY,
            severity = if (repeated) DangerSeverity.MEDIUM else DangerSeverity.LOW,
            title = "Uploads in the middle of the night",
            reason = "${app.label} uploaded ${ScanThresholds.formatBytes(totalTx)} at night " +
                "(last seen $latestText) on a day it was not opened" +
                (if (repeated) ", repeating across several nights" else "") +
                ". Night uploads can be scheduled syncs — or activity timed to avoid notice.",
            evidence = "Servers contacted at night: ${destinations.take(4).joinToString(", ")}. " +
                "Sent: ${ScanThresholds.formatBytes(totalTx)}. Last night activity: $latestText. " +
                "Last opened: ${lastOpenedText(input, app.packageName)}." +
                (if (repeated) " This repeated across several nights." else ""),
            action = DangerAction.RESTRICT_BG_DATA,
            // Checker D-7 residual: structured facts for localized details.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                behaviorRule = "odd-hour",
                behaviorMetrics = mapOf("txBytes" to totalTx.toDouble()),
                destinations = destinations.take(4),
                lastOpenedDaysAgo = lastOpenedDaysAgo(input, app.packageName),
                nightLatestTime = latestText,
                nightRepeated = repeated,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /** True when the app was opened within [windowMs] before now. Unknown (0) = not opened. */
    fun openedWithin(input: Input, packageName: String, windowMs: Long): Boolean {
        val lastUsed = input.lastUsedByPkg[packageName] ?: 0L
        return lastUsed > 0L && input.nowMs - lastUsed <= windowMs
    }

    /** Whole days since last opened for [EvidenceFacts]; null = never / unknown. */
    fun lastOpenedDaysAgo(input: Input, packageName: String): Int? {
        val lastUsed = input.lastUsedByPkg[packageName] ?: 0L
        return if (lastUsed <= 0L) {
            null
        } else {
            ((input.nowMs - lastUsed) / NOT_OPENED_DAYS_MS).toInt().coerceAtLeast(0)
        }
    }

    fun lastOpenedText(input: Input, packageName: String): String {
        val lastUsed = input.lastUsedByPkg[packageName] ?: 0L
        return if (lastUsed <= 0L) {
            "never / unknown"
        } else {
            ScanThresholds.daysAgoText(input.nowMs - lastUsed)
        }
    }
}
