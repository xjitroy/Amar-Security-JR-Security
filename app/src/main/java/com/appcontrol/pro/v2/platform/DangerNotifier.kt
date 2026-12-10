package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.DangerNotifierCore
import com.appcontrol.pro.v2.engine.DangerReportMerger
import com.appcontrol.pro.v2.engine.DangerSource
import com.appcontrol.pro.v2.engine.NotifiedRecord
import com.appcontrol.pro.v2.engine.NotifiedStore
import com.appcontrol.pro.v2.engine.ResolveScope
import com.appcontrol.pro.v2.engine.ScanGate
import com.appcontrol.pro.v2.engine.ScanThresholds
import com.appcontrol.pro.v2.engine.SmartRunSettingsStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

/**
 * Android facade for immediate danger notifications (Jit 7 Dec 2026
 * 22:13–22:14): every danger-producing path calls [onDangers] at detection
 * time; [DangerNotifierCore] dedupes against persisted notified-state,
 * composes bursts into one summary, and posts via [SmartRunNotifications].
 *
 * Notified-state persists in SharedPreferences ("danger_notified_state",
 * JSON) so it survives process death; the master switch is
 * SmartRunSettings.notifyOnDanger (default ON), re-read on every event.
 * Notification failures never fail a scan — everything here is runCatching.
 */
object DangerNotifier {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var core: DangerNotifierCore? = null

    @Volatile
    private var masterSwitchCached: Boolean = true

    /**
     * Install-scan sessions (Worker M/K): danger ids notified
     * during one package check, so the completion decision
     * knows whether the danger alert already posted (streaming)
     * or dedupe suppressed everything (still-needs-attention).
     */
    private val installSessions = mutableMapOf<String, MutableSet<String>>()

    private fun core(context: Context): DangerNotifierCore {
        core?.let { return it }
        return synchronized(this) {
            core ?: DangerNotifierCore(
                store = SharedPrefsNotifiedStore(context.applicationContext),
                poster = SmartRunNotifications.poster(context),
                clock = { System.currentTimeMillis() },
                masterSwitchOn = { masterSwitchCached },
                history = DangerHistoryStore(context.applicationContext),
                // Live island (v2.1.4): pipeline resolutions clear
                // island danger entries at once.
                onResolved = { ids ->
                    runCatching {
                        LiveIsland.onDangersResolved(context.applicationContext, ids)
                    }
                },
            ).also { core = it }
        }
    }

    /** Marks the start of one install check (session counting). */
    fun beginInstallScan(packageName: String) {
        synchronized(installSessions) {
            installSessions[packageName] = mutableSetOf()
        }
    }

    /**
     * Handles one danger event (streaming batch, verdict, report…).
     * Returns the dangers actually notified. Safe to call from any
     * detection path; dedupe makes repeat calls harmless.
     */
    suspend fun onDangers(
        context: Context,
        dangers: List<Danger>,
        source: DangerSource,
        resolveScope: ResolveScope = ResolveScope.None,
        /**
         * v2.1.8 Problem 4: suppress the per-app Safe
         * notification + Safe island result (mass-diff batch
         * or a full scan in progress). Danger alerts are
         * never suppressed by this flag.
         */
        suppressSafeReport: Boolean = false,
    ): List<Danger> {
        val appContext = context.applicationContext
        runCatching {
            masterSwitchCached = SmartRunSettingsStore(appContext).settings().notifyOnDanger
        }
        // v2.1.1 threat policies at the alerting boundary: system-app
        // rule + non-threat suppression. Suppressed dangers are
        // recorded in history as NON_THREAT and never alert; the
        // resolve scope still applies to the dangers that remain.
        val visible = filterByThreatPolicies(appContext, dangers)
        val notified = runCatching { core(appContext).onDangers(visible, source, resolveScope) }
            .getOrDefault(emptyList())
        // Dynamic Island (v2.1.1): the most important detections also
        // surface on the phone's island/live-activity area for 10 s;
        // the tiered notification above remains the durable alert.
        // Malware alarm (v2.1.3): for MALWARE-category dangers the
        // notification above posts on the malware channel (~10 s
        // vibration + alarm tone, DND-respecting — see
        // SmartRunNotifications / MalwareAlarmPolicy) and the
        // island shows alongside it, foreground or background.
        // Every detection path (manual scan stream, install /
        // scheduled / download workers, behavior + live traffic)
        // reaches this method, so the alarm decision is
        // source-independent; the master switch above suppresses
        // alerts only when the user turned danger notifications
        // off (history still records).
        notified.forEach { danger ->
            runCatching { IslandAlerts.maybeShow(appContext, danger) }
            // Live Monitoring Island (v2.1.4): live-traffic dangers
            // drive its Risky/Danger states; other kinds are
            // filtered inside LiveIsland (network-only surface).
            runCatching { LiveIsland.onDanger(appContext, danger) }
        }
        if (source == DangerSource.INSTALL_SCAN) {
            synchronized(installSessions) {
                for (danger in notified) {
                    val pkg = danger.app?.packageName ?: continue
                    installSessions[pkg]?.add(danger.id)
                }
            }
            // Completion (final package-scoped pass): the result
            // is always surfaced — Safe/still-attention
            // notification per InstallNotifyPolicy plus the
            // island result event for Worker K.
            if (resolveScope is ResolveScope.Package) {
                runCatching {
                    completeInstallScan(
                        appContext, resolveScope.packageName, visible, notified,
                        suppressSafeReport,
                    )
                }
            }
        }
        // #12: shield count = stored report's scan threats.
        runCatching { LiveIsland.syncScanThreatsFromReport(appContext) }
        return notified
    }

    /**
     * Install-check completion: posts the Safe /
     * still-needs-attention notification when the danger
     * alerts did not already cover the result, and emits the
     * island result event. Failures never fail the scan.
     */
    private suspend fun completeInstallScan(
        appContext: Context,
        packageName: String,
        visible: List<Danger>,
        notifiedNow: List<Danger>,
        suppressSafeReport: Boolean = false,
    ) {
        val visibleForPackage = visible.filter {
            it.app?.packageName == packageName
        }.ifEmpty { visible }
        val appLabel = visibleForPackage.firstOrNull()?.app?.label
            ?: runCatching {
                AppGraph.inventory.listApps()
                    .firstOrNull { it.packageName == packageName }?.label
            }.getOrNull()
            ?: packageName
        val kind = deriveInstallKind(appContext, packageName)
        val event = com.appcontrol.pro.v2.engine.InstallScanLogic.islandEvent(
            packageName = packageName,
            appLabel = appLabel,
            kind = kind,
            visibleDangers = visibleForPackage,
            checkedAtMs = System.currentTimeMillis(),
        )
        val sessionNotified = synchronized(installSessions) {
            installSessions.remove(packageName)?.toSet() ?: emptySet()
        }
        val notifiedIds = sessionNotified +
            notifiedNow.map { it.id }.toSet()
        val notifiedCount = event.dangerIds.count { it in notifiedIds }
        val decision = com.appcontrol.pro.v2.engine.InstallNotifyPolicy.decide(
            outcome = event.outcome,
            notifiedCount = notifiedCount,
            notificationsActive = masterSwitchCached,
        )
        when (decision) {
            com.appcontrol.pro.v2.engine.InstallNotifyDecision.POST_SAFE -> {
                // v2.1.8 Problem 4: during a full scan (or a
                // mass-diff batch) the Safe card is suppressed
                // — the scan's progress + completion summary
                // cover it. History still records the check.
                if (!suppressSafeReport) {
                    SmartRunNotifications.notifyInstallSafe(
                        appContext, packageName, appLabel, kind,
                    )
                }
            }
            com.appcontrol.pro.v2.engine.InstallNotifyDecision
                .POST_STILL_NEEDS_ATTENTION -> {
                val primary = com.appcontrol.pro.v2.engine.InstallScanLogic
                    .primaryDanger(visibleForPackage)
                if (primary != null) {
                    SmartRunNotifications.notifyInstallStillNeedsAttention(
                        appContext, primary, event.threatsFound,
                    )
                }
            }
            com.appcontrol.pro.v2.engine.InstallNotifyDecision
                .DANGER_ALREADY_POSTED,
            com.appcontrol.pro.v2.engine.InstallNotifyDecision
                .SUPPRESSED_BY_USER_SETTING,
            -> Unit
        }
        // A deduped primary never reached the threat island in
        // the notified loop above; the install completion is a
        // fresh danger event for it.
        val primary = com.appcontrol.pro.v2.engine.InstallScanLogic
            .primaryDanger(visibleForPackage)
        if (primary != null && primary.id !in notifiedIds) {
            runCatching { IslandAlerts.maybeShow(appContext, primary) }
        }
        // v2.1.8 Problem 4: a suppressed Safe result also
        // stays off the island (danger results still show).
        if (!(suppressSafeReport &&
                event.outcome ==
                com.appcontrol.pro.v2.engine.InstallOutcome.SAFE)
        ) {
            InstallIslandEvents.emit(
                appContext, event, primary, visibleForPackage,
            )
        }
    }

    /** Install kind from the pre-check snapshot vs the installed app. */
    private suspend fun deriveInstallKind(
        appContext: Context,
        packageName: String,
    ): com.appcontrol.pro.v2.engine.InstallKind {
        val installed = runCatching {
            AppGraph.inventory.listApps().firstOrNull { it.packageName == packageName }
        }.getOrNull() ?: return com.appcontrol.pro.v2.engine.InstallKind.UNKNOWN
        val previous = runCatching {
            AppGraph.db.snapshotStore.loadAll()[packageName]
        }.getOrNull()
        return com.appcontrol.pro.v2.engine.InstallScanLogic.deriveKind(
            hadPreviousSnapshot = previous != null,
            versionChanged = previous != null &&
                previous.versionCode != installed.versionCode,
            permissionOnly = previous != null &&
                previous.versionCode == installed.versionCode,
        )
    }

    /**
     * The dangers the user may actually see/score: system-app rule,
     * trusted-apps rule + non-threat suppression applied. Background
     * paths that merge dangers into the persisted report must merge
     * THIS list, so a non-threat-marked detection never re-enters
     * the report, the threats list or the score (Jit, 8 Dec 2026
     * 01:31), and a verified trusted app never re-enters as a
     * permission threat through a background path.
     */
    suspend fun visibleDangers(context: Context, dangers: List<Danger>): List<Danger> =
        filterByThreatPolicies(context.applicationContext, dangers)

    /**
     * Info notes for trusted-app behavior findings in [dangers]
     * (v2.1.2 trusted-apps rule): background paths merge these
     * into the report's info section instead of the threats list.
     */
    suspend fun trustedInfoNotes(
        context: Context,
        dangers: List<Danger>,
    ): List<com.appcontrol.pro.v2.domain.InfoNote> {
        if (dangers.isEmpty()) return emptyList()
        val appContext = context.applicationContext
        return trustedOutcome(appContext, dangers).infoNotes
    }

    /** Trusted-apps pass with PackageManager verdicts (alert boundary). */
    private fun trustedOutcome(
        appContext: Context,
        dangers: List<Danger>,
    ): com.appcontrol.pro.v2.engine.TrustedPolicy.Outcome {
        val candidates = dangers.mapNotNull { it.app }.distinctBy { it.packageName }
        return com.appcontrol.pro.v2.engine.TrustedPolicy.apply(
            dangers = dangers,
            spoofCandidates = candidates,
            verdictOf = { app ->
                runCatching {
                    TrustedAppsStore.verdictFromPackageManager(appContext, app.packageName)
                }.getOrDefault(com.appcontrol.pro.v2.engine.TrustedVerdict.UNTRUSTED)
            },
            trustedNameOf = { pkg ->
                runCatching { TrustedAppsStore.trustedName(appContext, pkg) }.getOrNull()
            },
        )
    }

    /**
     * Applies the system-app rule, the trusted-apps rule and
     * non-threat suppression. Suppressed-by-mark dangers get a
     * NON_THREAT history outcome.
     */
    private suspend fun filterByThreatPolicies(
        appContext: Context,
        dangers: List<Danger>,
    ): List<Danger> {
        if (dangers.isEmpty()) return dangers
        val changeable = runCatching {
            com.appcontrol.pro.v2.AppGraph.shizukuManager.status.value is
                com.appcontrol.pro.privileged.ShizukuStatus.Connected
        }.getOrDefault(false)
        // Trusted-apps rule at the alerting boundary: verified
        // trusted apps never alert for permissions, their behavior
        // findings become info notes (merged by background paths
        // via [trustedInfoNotes]), impostors gain a spoof danger,
        // and malware matches always pass. Runs before the
        // system-app filter so generated spoof dangers get their
        // system disposition too.
        val afterTrusted = trustedOutcome(appContext, dangers).dangers
        // Safe List (v2.1.4, Worker J): permission findings on
        // safe-listed apps never alert — they are info records.
        // Malware passes untouched (SafeListPolicy contract).
        val safeListed = runCatching { SafeListStore(appContext).packages() }
            .getOrDefault(emptySet())
        val afterSafeList = if (safeListed.isEmpty()) {
            afterTrusted
        } else {
            com.appcontrol.pro.v2.engine.SafeListPolicy
                .apply(afterTrusted) { it in safeListed }.dangers
        }
        // #16: single-signal findings never alert.
        val afterSystem = com.appcontrol.pro.v2.engine.TwoSignalGate.apply(
            com.appcontrol.pro.v2.engine.ThreatPolicy
                .filter(afterSafeList, changeable),
        ).dangers
        val marks = runCatching { NonThreatStore(appContext).load() }
            .getOrDefault(emptyList())
        if (marks.isEmpty()) return afterSystem
        val suppressedIds = mutableListOf<String>()
        val kept = mutableListOf<Danger>()
        val hashCache = mutableMapOf<String, String?>()
        for (danger in afterSystem) {
            if (!com.appcontrol.pro.v2.engine.NonThreatLogic.hasMarkFor(danger, marks)) {
                kept += danger
                continue
            }
            val pkg = danger.app?.packageName
            val hash = if (pkg == null) {
                null
            } else {
                hashCache.getOrPut(pkg) {
                    runCatching {
                        val sourceDir = appContext.packageManager
                            .getApplicationInfo(pkg, 0).sourceDir
                        com.appcontrol.pro.v2.data.ApkHashing
                            .sha256Hex(java.io.File(sourceDir))
                    }.getOrNull()
                }
            }
            if (com.appcontrol.pro.v2.engine.NonThreatLogic
                    .isSuppressed(danger, marks, hash)
            ) {
                suppressedIds += danger.id
            } else {
                kept += danger
            }
        }
        if (suppressedIds.isNotEmpty()) {
            runCatching {
                DangerHistoryStore(appContext)
                    .markNonThreat(suppressedIds, System.currentTimeMillis())
            }
        }
        return kept
    }

    /** Cancels one danger's live alert (non-threat marking). */
    fun cancelDanger(context: Context, dangerId: String) {
        runCatching { core(context.applicationContext).cancelByDangerId(dangerId) }
        // Live island (v2.1.4): a cancelled danger is resolved there too.
        runCatching { LiveIsland.onDangersResolved(context.applicationContext, listOf(dangerId)) }
        // #12: the shield count follows the stored report.
        runCatching { LiveIsland.syncScanThreatsFromReport(context.applicationContext) }
    }

    /** Fire-and-forget variant for streaming callbacks (still immediate: IO scope). */
    fun onDangersAsync(
        context: Context,
        dangers: List<Danger>,
        source: DangerSource,
        resolveScope: ResolveScope = ResolveScope.None,
    ) {
        if (dangers.isEmpty() && resolveScope == ResolveScope.None) return
        val appContext = context.applicationContext
        scope.launch { onDangers(appContext, dangers, source, resolveScope) }
    }

    /** Full-scan completion: notify new/changed, resolve absent dangers. */
    suspend fun onScanCompleted(
        context: Context,
        report: ScanReport,
        source: DangerSource = DangerSource.SCAN_COMPLETE,
    ): List<Danger> = onDangers(context, report.dangers, source, ResolveScope.FullReport)

    /** Uninstalled packages: clear their dedupe entries + cancel their notifications. */
    suspend fun onPackagesRemoved(context: Context, packageNames: Set<String>) {
        if (packageNames.isEmpty()) return
        onDangers(
            context, emptyList(), DangerSource.DIFF_CATCH_UP,
            ResolveScope.PackagesRemoved(packageNames),
        )
    }

    /**
     * Live-traffic hook (TrackingController flagged destination / threat
     * feed match): builds the FLAGGED_COUNTRY / NETWORK_THREAT_FEED danger
     * for this flow, merges it into the latest report (so the detail sheet
     * resolves), and notifies immediately. Coordinator wiring: call
     * [onFlaggedDestinationAsync] from TrackingController's flagged-flow
     * path alongside the existing package-scan enqueue.
     *
     * Live severity is capped at HIGH: CRITICAL for feed matches needs the
     * aggregate upload context only the full network analysis has.
     */
    suspend fun onFlaggedDestination(context: Context, flow: FlowRecord) {
        val appContext = context.applicationContext
        runCatching {
            AppGraph.init(appContext)
            val apps = AppGraph.inventory.listApps()
            val app = apps.firstOrNull { it.packageName == flow.packageName }
                ?: apps.firstOrNull { it.uid == flow.uid }
                ?: return
            if (app.packageName == appContext.packageName) return

            val dangers = mutableListOf<Danger>()

            val flaggedCountries = runCatching {
                SmartRunSettingsStore(appContext).flaggedCountries()
            }.getOrDefault(ScanThresholds.DEFAULT_FLAGGED_COUNTRIES)
            val country = flow.country?.uppercase()
            // Per-app country exception (Always Allow): this app
            // may use this country — no flagged danger (threat
            // feed matches below still apply).
            val countryExcepted = country != null && runCatching {
                AppGraph.egress.firewallPolicy
                    .isAppCountryAllowed(app.packageName, country)
            }.getOrDefault(false)
            if (country != null && country in flaggedCountries && !countryExcepted) {
                dangers += ScanThresholds.flaggedDanger(
                    app = app,
                    countries = setOf(country),
                    destinations = listOf(flow.host ?: flow.ip),
                    totalBytes = flow.txBytes + flow.rxBytes,
                    lastSeenAgeDays = 0,
                ).copy(
                    // Record the exact destination (v2.1.4): Threat
                    // Details destination actions + the live island
                    // match on it.
                    destinationHost = flow.host,
                    destinationIp = flow.ip,
                )
            }

            val feedLookup = com.appcontrol.pro.v2.feeds.FeedLookup { ip, host ->
                runCatching { com.appcontrol.pro.v2.feeds.FeedMatcher.get(appContext).match(ip, host) }
                    .getOrDefault(emptyList()) +
                    runCatching { com.appcontrol.pro.v2.offline.OfflineFeedLookup().match(ip, host) }
                        .getOrDefault(emptyList())
            }
            val hits = feedLookup.match(flow.ip, flow.host)
            if (hits.isNotEmpty()) {
                val strong = hits.any { it.isStrong }
                val feedNames = hits.map { it.feedName }.distinct()
                val matchedValues = hits.map { it.matchedValue }.distinct()
                val spywareC2 = hits.any {
                    it.feedId.startsWith("offline-amnesty") || it.feedId.startsWith("offline-echap")
                }
                dangers += Danger(
                    id = if (spywareC2) {
                        "feedmatch-spy-${app.packageName}"
                    } else {
                        "feedmatch-${app.packageName}"
                    },
                    app = app,
                    kind = DangerKind.NETWORK_THREAT_FEED,
                    severity = if (strong) DangerSeverity.HIGH else DangerSeverity.MEDIUM,
                    title = "Connects to known-bad servers",
                    reason = "${app.label} just connected to ${flow.host ?: flow.ip}, listed by " +
                        "${feedNames.joinToString(", ")} as malicious infrastructure. " +
                        "Review or remove this app.",
                    evidence = "Feeds: ${feedNames.joinToString(", ")}; matched: " +
                        "${matchedValues.take(4).joinToString(", ")}; destination: " +
                        "${flow.host ?: flow.ip}; traffic: upload " +
                        "${ScanThresholds.formatBytes(flow.txBytes)}, download " +
                        ScanThresholds.formatBytes(flow.rxBytes),
                    action = DangerAction.RESTRICT_BG_DATA,
                    // Record the exact destination (v2.1.4): Threat
                    // Details destination actions (Allow/Block) +
                    // the live island match on it.
                    destinationHost = flow.host,
                    destinationIp = flow.ip,
                    // Checker D-7: structured facts for localized details.
                    evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                        destinations = listOf(flow.host ?: flow.ip),
                        feedNames = feedNames,
                        feedMatchedValues = matchedValues.take(4),
                        feedTxBytes = flow.txBytes,
                        feedRxBytes = flow.rxBytes,
                        feedWeakOnly = !strong,
                    ),
                )
            }

            // Banking-app extra scrutiny (v2.1.1): a banking app hitting
            // a flagged or threat-listed destination is its own
            // Security Alert, live.
            if (dangers.isNotEmpty() &&
                com.appcontrol.pro.v2.vpnmode.BankingApps.isBankingApp(appContext, app.packageName)
            ) {
                dangers += Danger(
                    id = "banking-${app.packageName}",
                    app = app,
                    kind = DangerKind.NETWORK_THREAT_FEED,
                    severity = DangerSeverity.HIGH,
                    title = "Banking app contacted a suspicious server",
                    reason = "${app.label} is a banking/finance app, but it just " +
                        "contacted ${flow.host ?: flow.ip}" +
                        (if (country != null) " in $country" else "") +
                        ". A real banking app should only talk to its bank's " +
                        "own servers. Do not enter banking credentials until " +
                        "you check this app is the genuine one from your bank, " +
                        "and review recent transactions.",
                    evidence = "Live banking-app destination check: " +
                        "${flow.host ?: flow.ip}" +
                        (if (country != null) " ($country)" else "") +
                        "; traffic: upload ${ScanThresholds.formatBytes(flow.txBytes)}, " +
                        "download ${ScanThresholds.formatBytes(flow.rxBytes)}",
                    action = DangerAction.OPEN_SETTINGS,
                    destinationHost = flow.host,
                    destinationIp = flow.ip,
                    // Checker D-7: structured facts for localized details.
                    evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                        destinations = listOf(flow.host ?: flow.ip),
                        countries = listOfNotNull(country),
                        feedTxBytes = flow.txBytes,
                        feedRxBytes = flow.rxBytes,
                        feedBanking = true,
                    ),
                )
            }

            if (dangers.isEmpty()) return
            // Merge only policy-visible dangers: a non-threat-marked
            // detection must not re-enter the report/score through
            // the live-traffic path (the merge also clears any
            // previously stored copy of the suppressed danger).
            val visible = filterByThreatPolicies(appContext, dangers)
            ScanGate.withLock {
                DangerReportMerger.mergeKindsForPackage(
                    AppGraph.db, app.packageName,
                    setOf(DangerKind.FLAGGED_COUNTRY, DangerKind.NETWORK_THREAT_FEED),
                    visible,
                    safeListed = runCatching {
                        SafeListStore(appContext).packages()
                    }.getOrDefault(emptySet()),
                )
            }
            onDangers(appContext, visible, DangerSource.LIVE_TRAFFIC)
        }
    }

    fun onFlaggedDestinationAsync(context: Context, flow: FlowRecord) {
        val appContext = context.applicationContext
        scope.launch { onFlaggedDestination(appContext, flow) }
    }

    /**
     * VPN wrong-country hook (taxonomy SECURITY ALERT; VPN agent emits):
     * call when post-connect GeoIP verification finds the exit IP in a
     * country other than the locked one. The VPN engine auto-switches
     * to the next server in the locked country; this posts the Security
     * Alert and records the danger so its Threat Details resolves.
     * Call [onVpnCountryCorrected] once a verified in-country server is
     * connected, so the alert resolves and a recurrence notifies again.
     */
    suspend fun onVpnCountryMismatch(
        context: Context,
        expectedCountry: String,
        actualCountry: String,
        serverLabel: String?,
    ) {
        val appContext = context.applicationContext
        runCatching {
            AppGraph.init(appContext)
            val danger = Danger(
                id = com.appcontrol.pro.v2.engine.DangerTierMapping.VPN_WRONG_COUNTRY_ID,
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                severity = DangerSeverity.HIGH,
                title = "VPN connected to the wrong country",
                reason = "Websites currently see your location as $actualCountry, " +
                    "but you locked the VPN to $expectedCountry" +
                    (serverLabel?.let { " (server: $it)" } ?: "") +
                    ". Amar Security is switching to another $expectedCountry server. " +
                    "Until it reconnects, websites see the $actualCountry location.",
                evidence = "Location check: expected $expectedCountry, " +
                    "found $actualCountry" +
                    (serverLabel?.let { "; server $it" } ?: ""),
                action = DangerAction.OPEN_SETTINGS,
            )
            ScanGate.withLock { DangerReportMerger.upsert(AppGraph.db, listOf(danger)) }
            onDangers(appContext, listOf(danger), DangerSource.LIVE_TRAFFIC)
        }
    }

    fun onVpnCountryMismatchAsync(
        context: Context,
        expectedCountry: String,
        actualCountry: String,
        serverLabel: String?,
    ) {
        val appContext = context.applicationContext
        scope.launch { onVpnCountryMismatch(appContext, expectedCountry, actualCountry, serverLabel) }
    }

    /** VPN verified back in the locked country: resolve the Security Alert. */
    suspend fun onVpnCountryCorrected(context: Context) {
        val appContext = context.applicationContext
        runCatching {
            AppGraph.init(appContext)
            val id = com.appcontrol.pro.v2.engine.DangerTierMapping.VPN_WRONG_COUNTRY_ID
            ScanGate.withLock { DangerReportMerger.removeIds(AppGraph.db, setOf(id)) }
            onDangers(
                appContext, emptyList(), DangerSource.LIVE_TRAFFIC,
                ResolveScope.DangerIds(setOf(id)),
            )
        }
    }

    fun onVpnCountryCorrectedAsync(context: Context) {
        val appContext = context.applicationContext
        scope.launch { onVpnCountryCorrected(appContext) }
    }
}

/**
 * SharedPreferences-backed [NotifiedStore]: one JSON array under
 * "records_json" in the "danger_notified_state" preferences file.
 * Survives process death; corrupt state degrades to "nothing notified"
 * (worst case: one repeat alert, never a missed one).
 */
class SharedPrefsNotifiedStore(context: Context) : NotifiedStore {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun load(): MutableMap<String, NotifiedRecord> {
        val json = prefs.getString(KEY_RECORDS, null) ?: return mutableMapOf()
        return runCatching {
            val out = mutableMapOf<String, NotifiedRecord>()
            val arr = JSONArray(json)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val record = NotifiedRecord(
                    key = obj.optString("key"),
                    dangerId = obj.optString("dangerId"),
                    packageName = obj.optString("pkg").ifBlank { null },
                    kind = runCatching { DangerKind.valueOf(obj.optString("kind")) }
                        .getOrDefault(DangerKind.DEVICE_POSTURE),
                    severity = runCatching { DangerSeverity.valueOf(obj.optString("severity")) }
                        .getOrDefault(DangerSeverity.MEDIUM),
                    evidenceFingerprint = obj.optString("fingerprint"),
                    lastNotifiedMs = obj.optLong("lastMs"),
                    notificationId = obj.optInt("notifId"),
                )
                if (record.key.isNotBlank()) out[record.key] = record
            }
            out
        }.getOrDefault(mutableMapOf())
    }

    override fun save(records: Map<String, NotifiedRecord>) {
        runCatching {
            val arr = JSONArray()
            for (record in records.values) {
                arr.put(
                    JSONObject().apply {
                        put("key", record.key)
                        put("dangerId", record.dangerId)
                        put("pkg", record.packageName ?: "")
                        put("kind", record.kind.name)
                        put("severity", record.severity.name)
                        put("fingerprint", record.evidenceFingerprint)
                        put("lastMs", record.lastNotifiedMs)
                        put("notifId", record.notificationId)
                    },
                )
            }
            prefs.edit().putString(KEY_RECORDS, arr.toString()).apply()
        }
    }

    companion object {
        const val PREFS_NAME = "danger_notified_state"
        const val KEY_RECORDS = "records_json"
    }
}
