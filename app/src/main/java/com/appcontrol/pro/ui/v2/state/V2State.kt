package com.appcontrol.pro.ui.v2.state

import androidx.compose.runtime.Immutable

import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.platform.NotificationPermissionLogic

/**
 * Amar Security v2 — UI state contracts.
 *
 * Every v2 screen is a stateless composable that renders one of these state
 * objects and reports user intent through lambdas. ViewModels (owned by the
 * data-layer agent) produce these states; the UI never talks to Shizuku,
 * Room or the network directly.
 *
 * NOTE (contract resolution): `hidden_files/v2/contracts.md` did not exist
 * when this UI layer was written (2026-12-07). These types were designed
 * directly from `v2-spec.md` + the feasibility reports. If contracts.md
 * lands with different names, only this file and the screen signatures need
 * mechanical renaming — the composables read fields, not repository types.
 */

// ---------------------------------------------------------------------------
// Shared primitives
// ---------------------------------------------------------------------------

/** Danger severity bands used by Smart Scan (spec weights: −25/−12/−6/−2). */
enum class Severity { CRITICAL, HIGH, MEDIUM, LOW }

/** One-tap remediation offered on a danger row. */
enum class DangerAction {
    RESTRICT_BACKGROUND,   // battery Disable mode
    DISABLE_NOTIFICATIONS, // notification OFF
    RESTRICT_DATA,         // background-data restrict
    DISABLE_APP,           // pm disable-user (reversible)
    UNINSTALL,
    OPEN_SETTINGS,         // open the relevant system settings page
    // v2.1.2 OEM warnings: revoke the finding's target permissions
    // (Shizuku one-tap with readback; otherwise the exact
    // Permissions settings page).
    REMOVE_PERMISSION,
    // Allow a firewall-blocked threat destination again (user allow
    // list). Registry references it for the feedmatch-blocked variant;
    // execution is wired by the coordinator (audit G3).
    ALLOW_DESTINATION,
    // Block a threat destination in the firewall (v2.1.3 malware
    // containment): the recorded destination is added to the user
    // block list and enforced by the VPN protections.
    BLOCK_DESTINATION,
    // Session-only allow for a flagged-country review (Jit,
    // 9 Dec 2026): traffic passes this session; the next
    // flagged connection blocks again for a fresh decision.
    ALLOW_ONCE_DESTINATION,
    // Retry the protection-database update now (v2.1.2): the plain
    // database warning's fix — re-downloads and verifies the pack.
    RETRY_DB_UPDATE,
    // v2.1.4 network containment (guided: per-app Network
    // management page; offered only where the device exposes
    // per-app network toggles).
    TURN_OFF_DATA_NETWORK,
    TURN_OFF_WIFI,
    NONE,
}

/**
 * Which system settings screen an OPEN_SETTINGS danger action opens
 * (v2.1 danger-guidance contract: the action must land on the exact
 * screen where the risky setting lives, not a generic page).
 */
enum class DangerSettingsTarget {
    APP_DETAILS,          // per-app info page
    APP_PERMISSIONS,      // per-app permissions page
    NOTIFICATION_SETTINGS, // per-app notification settings
    ACCESSIBILITY,        // Accessibility settings (installed services)
    DEVICE_ADMIN,         // Security settings (device admin apps)
    SECURITY,             // Security settings (screen lock lives here)
    DEVELOPER_OPTIONS,    // Developer options (ADB toggles)
    SYSTEM_UPDATE,        // System update screen
    WIFI,                 // Wi-Fi settings (per-network proxy lives here)
    VPN,                  // VPN settings
    NETWORK,              // Network & internet (Private DNS lives here)
    ABOUT_PHONE,          // About phone (build info)
    // v2.1.4 exact special-access / network / battery pages.
    OVERLAY_ACCESS,       // display-over-other-apps (per-app)
    INSTALL_PACKAGES_ACCESS, // install unknown apps (per-app)
    NOTIFICATION_LISTENER_ACCESS, // notification access list
    APP_NETWORK_MANAGEMENT, // per-app Mobile data & Wi-Fi / Network management
    APP_BATTERY,          // per-app battery page
}

/**
 * One Smart Scan finding. Only dangers are ever shown (spec: dangers only).
 * [reason] is plain-language, already localized by the producer when it
 * embeds dynamic values; static reason templates live in strings.xml.
 *
 * v2.1 danger-guidance contract (Jit, 7 Dec 2026): every finding carries
 * [guidance] — plain-language safety guidance shown in the detail sheet's
 * "How to stay safe" section — plus a primary [action] and an optional
 * [secondaryAction]. Guidance text and actions are resolved by
 * `DangerGuidance` in the ViewModel mapping, so producers stay unchanged.
 * [settingsTarget] picks the exact settings screen for OPEN_SETTINGS.
 */
// v2.1.2: @Immutable marks these UI models stable for Compose
// skipping. The promise holds: producers always replace instances
// and lists via copy()/filter — nothing mutates a list in place.
/** Per-item bulk outcome (v2.1.4, Jit 10:50): honest per app. */
enum class FixAllItemOutcome { FIXED, MITIGATED, SKIPPED, FAILED }

/** One bulk "Fix all" per-item result line. */
@Immutable
data class FixAllItemResult(
    val appName: String,
    val outcome: FixAllItemOutcome,
    /** Plain reason for SKIPPED / FAILED ("" when fixed). */
    val reason: String = "",
)

/**
 * Bulk "Fix all" progress (v2.1.4): per-item, UI-visible.
 * [results] grows as items land (fixed / mitigated / failed
 * with reason); pre-skipped items (malware, Settings-guided,
 * needs-confirmation, no action) are recorded up front so the
 * summary accounts for every listed threat. [finished] keeps
 * the summary visible until dismissed.
 */
@Immutable
data class FixAllProgress(
    val total: Int,
    val done: Int,
    val currentAppName: String,
    val failed: Int,
    val results: List<FixAllItemResult> = emptyList(),
    val finished: Boolean = false,
)

/**
 * Actions bulk "Fix all" may run unattended (v2.1.4): direct,
 * reversible fixes only. Destructive containment (uninstall /
 * disable app), user decisions (allow destination) and guided
 * settings trips stay per-card, where their own confirmations
 * live.
 */
val FIX_ALL_ACTIONS: Set<DangerAction> = setOf(
    DangerAction.REMOVE_PERMISSION,
    DangerAction.DISABLE_NOTIFICATIONS,
    DangerAction.RESTRICT_DATA,
    DangerAction.RESTRICT_BACKGROUND,
    DangerAction.BLOCK_DESTINATION,
)

/**
 * The bulk fix plan (v2.1.4, Jit 10:50): every listed threat
 * is accounted for exactly once.
 *
 *  - [executable]: suggested action is a direct bulk-safe fix
 *    ([FIX_ALL_ACTIONS]); runs unattended after confirmation.
 *  - [malwareExcluded]: malware never bulk-fixes (containment
 *    and deletion keep their per-card confirmations); the
 *    confirmation says so.
 *  - [needsSettings]: suggested action is a guided Settings
 *    trip; bulk cannot tap through Settings for the user.
 *  - [needsConfirmation]: destructive or decision actions
 *    (uninstall, disable, allow destination, open settings…)
 *    stay per-card where their confirmations live.
 *  - [noAction]: no verified action exists for the finding.
 *
 * Safe-listed apps never appear here: their permission
 * findings are info notes, not dangers. Bulk never invents
 * an action the card wouldn't offer.
 */
@Immutable
data class BulkFixPlan(
    val executable: List<Pair<DangerFinding, DangerAction>>,
    val malwareExcluded: List<DangerFinding>,
    val needsSettings: List<DangerFinding>,
    val needsConfirmation: List<DangerFinding>,
    val noAction: List<DangerFinding>,
) {
    /** Executable counts per action type (confirmation copy). */
    val executableCounts: Map<DangerAction, Int>
        get() = executable.groupingBy { it.second }.eachCount()

    val totalListed: Int
        get() = executable.size + malwareExcluded.size +
            needsSettings.size + needsConfirmation.size + noAction.size
}

fun bulkFixPlan(findings: List<DangerFinding>): BulkFixPlan {
    val executable = mutableListOf<Pair<DangerFinding, DangerAction>>()
    val malwareExcluded = mutableListOf<DangerFinding>()
    val needsSettings = mutableListOf<DangerFinding>()
    val needsConfirmation = mutableListOf<DangerFinding>()
    val noAction = mutableListOf<DangerFinding>()
    for (finding in findings) {
        if (finding.category ==
            com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE
        ) {
            malwareExcluded += finding
            continue
        }
        val suggested = finding.actionOptions.firstOrNull { it.suggested }
        // D-8: actionOptions is the verified availability set.
        // Empty options = nothing verified can be taken for
        // this finding — count it as no-action, never fall
        // back to the raw engine action (overcount).
        val action = suggested?.action
        when {
            action == null || action == DangerAction.NONE -> noAction += finding
            suggested != null &&
                suggested.path ==
                com.appcontrol.pro.ui.v2.ActionPath.GUIDED_SETTINGS ->
                needsSettings += finding
            action in FIX_ALL_ACTIONS -> executable += finding to action
            else -> needsConfirmation += finding
        }
    }
    return BulkFixPlan(
        executable = executable,
        malwareExcluded = malwareExcluded,
        needsSettings = needsSettings,
        needsConfirmation = needsConfirmation,
        noAction = noAction,
    )
}

/** Executable bulk fixes only (legacy helper for row gating). */
fun fixAllPlan(
    findings: List<DangerFinding>,
    shizukuConnected: Boolean,
): List<Pair<DangerFinding, DangerAction>> =
    bulkFixPlan(findings).executable

@Immutable
data class DangerFinding(
    val id: String,
    /** Domain danger kind (v2.1.1: non-threat marks + system notices). */
    val kind: com.appcontrol.pro.v2.domain.DangerKind =
        com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY,
    /**
     * Threat category (v2.1.2): MALWARE gets the extreme top group
     * + red styling, WARNING the calm group below. Resolved by
     * ThreatCategoryClassifier in the ViewModel mapping.
     */
    val category: com.appcontrol.pro.v2.engine.ThreatCategory =
        com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
    /**
     * Score points this danger currently costs (leave-one-out
     * marginal deduction, v2.1.2): fixing it now restores this
     * many points. 0 when caps absorb it or before scoring.
     */
    val scorePoints: Int = 0,
    /** False when the user cannot fix this danger alone (see [unfixableReason]). */
    val fixable: Boolean = true,
    /** Why the deduction is unfixable by the user, when [fixable] is false. */
    val unfixableReason: com.appcontrol.pro.v2.engine.UnfixableReason? = null,
    val packageName: String,
    val appName: String,
    val title: String,
    val reason: String,
    val severity: Severity,
    val action: DangerAction = DangerAction.NONE,
    val isSystemApp: Boolean = false,
    /** v2.1.2: phone-maker preinstalled app (OEM warning card). */
    val isOemApp: Boolean = false,
    /** v2.1.2 OEM card: one-line "why it matters" under the reason. */
    val whyItMatters: String = "",
    /** v2.1.2: permissions REMOVE_PERMISSION revokes. */
    val targetPermissions: List<String> = emptyList(),
    /** e.g. "Known malware fingerprint" / "Destination: CN" — optional detail line. */
    val evidence: String? = null,
    /** Localized "How to stay safe" guidance for the detail sheet (v2.1). */
    val guidance: String = "",
    /** Optional second action button in the detail sheet (v2.1). */
    val secondaryAction: DangerAction? = null,
    /** Settings screen for OPEN_SETTINGS actions (v2.1). */
    val settingsTarget: DangerSettingsTarget = DangerSettingsTarget.APP_DETAILS,
    /** v2.1 firewall: matched destination for ALLOW_DESTINATION. */
    val destinationHost: String? = null,
    val destinationIp: String? = null,
    /**
     * v2.1.3 containment/alternative actions for the detail sheet
     * (beyond primary/secondary): malware containment (block
     * destination, background data off, disable, uninstall) and
     * the permission-warning ladder. Resolved by
     * DangerGuidance.additionalActionsFor in the mapping; only
     * actions that can actually work for this app are listed.
     */
    val additionalActions: List<DangerAction> = emptyList(),
    /**
     * v2.1.4 mitigation honesty (Worker E, audit C): containment
     * is verified active (background data off / network off /
     * firewall block) but the underlying access remains. The
     * card must present this as mitigated, never resolved; the
     * score deduction is already halved by ScoreEngine.
     */
    val mitigated: Boolean = false,
    /**
     * v2.1.4 (Worker D): short plain label for the card face
     * ("Risky permissions", "Malware found"), localized by
     * PlainThreatLanguage at mapping time. Blank only for
     * hand-built findings (previews/tests), which fall back to
     * [title].
     */
    val plainLabel: String = "",
    /**
     * v2.1.4: one-sentence plain WHY for the compact card face
     * ("Can draw over other apps and install other apps —
     * unusual for a photo app."). Never contains raw permission
     * names, scores or confidence jargon.
     */
    val cardWhy: String = "",
    /**
     * #16: corroborating signal names (TwoSignalGate.Signal)
     * for this app — the card's "Also:" line renders the
     * non-permission ones so Jit sees the matching signals.
     */
    val corroborationSignals: List<String> = emptyList(),
    /**
     * v2.1.4: fuller plain-language explanation shown first in
     * Threat Details (the technical [evidence] sits below it in
     * the collapsed "Technical details" section).
     */
    val detailExplanation: String = "",
    /**
     * v2.1.4: plain capability phrases for the details list
     * ("draw over other apps"), worst first.
     */
    val capabilityPhrases: List<String> = emptyList(),
    /** v2.1.4: plain combo sentence for details, "" when none. */
    val comboSentence: String = "",
    /**
     * v2.1.6 Threat/Review separation (Jit, 9 Dec 2026): for
     * network dangers, whether the destination is actually
     * blocked (Threat) or only flagged pending a decision
     * (Review). Null for scan dangers (unchanged policy).
     */
    val networkBlocked: Boolean? = null,
    /**
     * v2.1.4: truly-available actions with execution path and
     * path-honest labels (ThreatActionOptions). The suggested
     * option is first; the card face renders it plus
     * mark-as-non-threat, Threat Details lists them all.
     * Empty only for hand-built findings (previews/tests),
     * which fall back to [action]/[secondaryAction]/
     * [additionalActions].
     */
    val actionOptions: List<com.appcontrol.pro.ui.v2.ThreatActionOption> = emptyList(),
    /**
     * v2.1.4 (audit B3): plain "granted but currently off"
     * lines for Threat Details (never on the card face).
     */
    val inactivePhrases: List<String> = emptyList(),
    /**
     * v2.1.4 (audit C): the suggested action is containment
     * (background data / network off) because the flagged
     * permissions cannot be changed — wording must say
     * mitigation ("reduces exposure"), never "threat removed".
     */
    val mitigationOnly: Boolean = false,
    /**
     * v2.1.4 card states: true while the finding streams in
     * during a running scan (LIVE_FOUND); the completed report
     * re-maps it as ACTIVE. See ThreatCardState.
     */
    val liveFound: Boolean = false,
)

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

enum class DnsPurpose { AD_BLOCKER, FAMILY, PRIVACY, SECURE, AUTOMATIC }

/**
 * A Private DNS choice. [hostname] is the bare DoT hostname for
 * `private_dns_specifier`; null means Automatic (`private_dns_mode opportunistic`).
 * Hostnames verified against provider docs 2026-12-07 (feasibility-external §3).
 */
@Immutable
data class DnsOption(
    val id: String,
    val providerName: String,
    val purpose: DnsPurpose,
    val hostname: String?,
)

object V2DnsOptions {
    val AD_BLOCKER = DnsOption("adguard_adblock", "AdGuard", DnsPurpose.AD_BLOCKER, "dns.adguard-dns.com")
    val SECURE = DnsOption("quad9_secure", "Quad9", DnsPurpose.SECURE, "dns.quad9.net")
    val PRIVACY = DnsOption("cloudflare_privacy", "Cloudflare", DnsPurpose.PRIVACY, "one.one.one.one")
    // Family slot aligned with domain DnsProviders (authoritative list):
    // AdGuard Family = ad/tracker blocking + adult-content blocking.
    val FAMILY = DnsOption("adguard_family", "AdGuard", DnsPurpose.FAMILY, "family.adguard-dns.com")
    val AUTOMATIC = DnsOption("automatic", "Automatic", DnsPurpose.AUTOMATIC, null)

    /** Radial picker order: 4 providers + Automatic. */
    val ALL: List<DnsOption> = listOf(AD_BLOCKER, SECURE, PRIVACY, FAMILY, AUTOMATIC)
}

@Immutable
data class DnsUiState(
    val active: DnsOption = V2DnsOptions.AUTOMATIC,
    /** Raw `private_dns_specifier` readback when it matches no known option. */
    val customHostname: String? = null,
    val applyingId: String? = null,
    val lastError: String? = null,
    val options: List<DnsOption> = V2DnsOptions.ALL,
) {
    val isApplying: Boolean get() = applyingId != null
    val displayHostname: String? get() = customHostname ?: active.hostname
}

// ---------------------------------------------------------------------------
// Dual-path tiers (Shizuku-free first; Shizuku is an enhancement)
// ---------------------------------------------------------------------------

/**
 * Which access paths are currently available. Tier-0 (no Shizuku) uses
 * Usage Access, Notification Listener access and VPN consent; Shizuku adds
 * direct one-tap control on top. Shizuku connection itself is derived from
 * [DashboardUiState.shizukuStatus] — not duplicated here.
 */
@Immutable
data class TierUiState(
    /** GET_USAGE_STATS granted (background battery/data measurement). */
    val usageAccess: Boolean = false,
    /** Notification Listener access granted (notification counting). */
    val notificationAccess: Boolean = false,
    /** VPN consent already granted once (tracking starts without a prompt). */
    val vpnConsented: Boolean = false,
)

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

enum class ScanPhase {
    NEVER_SCANNED, SCANNING, DONE, FAILED,

    /**
     * v2.1.3: the scan stopped (cancelled or failed mid-run) and the
     * threats section shows the partial findings honestly as
     * "results so far" instead of the last completed report.
     */
    PARTIAL,
}

@Immutable
/** Where a trusted app's trust comes from (v2.1.7 unified list). */
enum class TrustedSource { USER, SAFE_LIST, VERIFIED }

/**
 * One row of the unified Trusted apps list (v2.1.7, Jit):
 * verified (signer DB / Google), Safe List, and user-trusted
 * apps in ONE list. [notes] are the app's behavior info notes
 * (information only — never threats, never scored).
 */
data class TrustedAppEntry(
    val packageName: String,
    val appLabel: String,
    val source: TrustedSource,
    val notes: List<com.appcontrol.pro.v2.domain.InfoNote> = emptyList(),
    /** System apps cannot be uninstalled (Disable may still apply). */
    val isSystemApp: Boolean = false,
)

data class DashboardUiState(
    val shizukuStatus: ShizukuStatus = ShizukuStatus.NotRunning,
    /**
     * Settled Shizuku capability (Worker L): true while the
     * connection is Connected OR reconnecting after a loss.
     * Capability UI (badges, tags, action options, Danger Mode
     * entry) reads this so a reconnect never flips the
     * dashboard between direct and guided modes; the status
     * dot/sheet read the raw [shizukuStatus].
     */
    val shizukuSettledConnected: Boolean = false,
    /** 1–100; null until the first scan completes. */
    val score: Int? = null,
    /** Category-weighted score breakdown (v2.1.2); null before the first report. */
    val scoreBreakdown: com.appcontrol.pro.v2.engine.ScoreBreakdown? = null,
    /** Honest path to the maximum reachable score (v2.1.2); null before the first report. */
    val scorePath: com.appcontrol.pro.v2.engine.ScorePath? = null,
    val scanPhase: ScanPhase = ScanPhase.NEVER_SCANNED,
    val scanProgressLabel: String? = null,
    /** Live per-app progress while scanning (v2.1.2): checked / total. */
    val scanCheckedCount: Int = 0,
    val scanTotalCount: Int = 0,
    /** App being checked right now (null between stages / not scanning). */
    val scanCurrentApp: String? = null,
    /** Distinct dangers detected so far in the running scan. */
    val scanThreatsFound: Int = 0,
    /**
     * Targeted single-app check running now (v2.1.7): the app
     * label being checked, or "" for a background install check
     * whose app is not named. Null = no targeted check running.
     * The dashboard shows it with a Stop control.
     */
    val targetedCheckLabel: String? = null,
    /** Last auto-scan found no package changes (findings refreshed only). */
    val scanUpToDate: Boolean = false,
    /**
     * v2.1.8: the running scan resumed an interrupted full
     * scan from its checkpoint — the pill says so honestly
     * instead of pretending a fresh start.
     */
    val scanResumed: Boolean = false,
    val lastScanTimeLabel: String? = null,
    /** Last completed scan time (freshness line). */
    val lastScanMs: Long = 0L,
    /** Last scan older than 14 days (calm "Scan due" hint). */
    val scanDue: Boolean = false,
    /** Weekly summary (7-day real counts). */
    val weeklyBlocked: Int = 0,
    val weeklyReviews: Int = 0,
    val weeklyMalware: Int = 0,
    /** v2.1.1 scan schedule: last full scan + next automatic (0 = none). */
    val lastFullScanMs: Long = 0L,
    val nextAutoScanMs: Long = 0L,
    val scanIntervalDays: Int = 14,
    val lastScanAppsChecked: Int = 0,
    val dangers: List<DangerFinding> = emptyList(),
    /**
     * v2.1.2 trusted-apps rule: info-level notes for verified
     * trusted apps (behavior findings only — never threats,
     * never score deductions). Rendered in a quiet Info section
     * under Threats.
     */
    val infoNotes: List<com.appcontrol.pro.v2.domain.InfoNote> = emptyList(),
    /**
     * v2.1.7 (Jit): the ONE trusted-apps list — verified apps,
     * Safe List apps and apps the user trusted, unified with a
     * source tag per row. Dashboard card count == this size.
     */
    val trustedApps: List<TrustedAppEntry> = emptyList(),
    val dns: DnsUiState = DnsUiState(),
    val notificationsOffCount: Int = 0,
    val batteryDisabledCount: Int = 0,
    val dataRestrictedCount: Int = 0,
    /** Monitoring really tracking now (derived from actual service state). */
    val trackingEnabled: Boolean = false,
    /** User monitoring intent (default ON); display truth is [monitoringStatus]. */
    val monitoringUserEnabled: Boolean = true,
    /** v2.1.2 single-source monitoring status (actual service state). */
    val monitoringStatus: com.appcontrol.pro.v2.platform.MonitoringStatus =
        com.appcontrol.pro.v2.platform.MonitoringStatus.OFF,
    /** Unified VPN service actually running (protections enforcing). */
    val monitoringServiceRunning: Boolean = false,
    /** Global VPN session active while tracking may be paused. */
    val monitoringEgressActive: Boolean = false,
    val trackingFlaggedCount: Int = 0,
    /** v2.1.1 Global VPN dashboard entry: live egress summary. */
    val vpnConnected: Boolean = false,
    val vpnBusy: Boolean = false,
    val vpnCountryLabel: String? = null,
    /** v2.1 offline DB status line (Smart Scan area). */
    val offlineDbReady: Boolean = false,
    val offlineSignatureCount: Int = 0,
    val offlineDbUpdatedMs: Long = 0L,
    val offlineDbUpdating: Boolean = false,
    val offlineDbError: String? = null,
    /** v2.1.2: protection database unrecoverable — plain warning shown. */
    val offlineDbUnrecoverable: Boolean = false,
    /** Danger tapped for the detail sheet (null = sheet closed). */
    val selectedDanger: DangerFinding? = null,
    /**
     * v2.1.1: danger the user arrived at via notification/island tap —
     * the threats section highlights this row (Jit, 23:52).
     */
    val highlightedDangerId: String? = null,
    /** v2.1.1: persisted detection history, newest first. */
    val threatHistory: List<com.appcontrol.pro.v2.engine.DangerHistoryEntry> = emptyList(),
    /** v2.1.1: apps the user declared non-threat. */
    val nonThreats: List<com.appcontrol.pro.v2.engine.NonThreatMark> = emptyList(),
    /**
     * v2.1.4 (checker D-2): non-threat packages whose Disable
     * action is verified available on this phone. The Disable
     * button is offered only for these; others show why not.
     */
    val nonThreatDisableable: Set<String> = emptySet(),
    /** Visible failure feedback for Non-threats screen actions (v2.1.3). */
    val nonThreatActionError: String? = null,
    /**
     * v2.1.4: package whose Non-threats disable/uninstall is in
     * flight (set synchronously on tap so the row shows progress
     * at once; null = idle).
     */
    val nonThreatActingPackage: String? = null,
    /**
     * v2.1.4: honest failure line for an optimistic dashboard
     * action whose background save failed (non-threat mark, fix
     * persistence). The card was reconciled to persisted truth;
     * this line explains why. Shown under the threats header
     * while no detail sheet is open; dismissible.
     */
    val dashboardActionError: String? = null,
    /**
     * v2.1.4 bulk "Fix all" progress (Worker F smoothness
     * contract): non-null while the bulk run executes; each
     * item's card resolves the moment its fix lands and this
     * progress advances per item — never one batch update at
     * the end.
     */
    val fixAllProgress: FixAllProgress? = null,
    /**
     * v2.1.4 (Jit 10:50): non-null while the bulk confirmation
     * is showing — exactly what will happen, with counts per
     * action type and the malware exclusion stated.
     */
    val fixAllConfirmPlan: BulkFixPlan? = null,
    val smartRunSummary: String? = null,
    /** Danger row currently executing its action (shows inline progress). */
    val actingDangerId: String? = null,
    /**
     * Honest outcome of the last danger action when it did not verify as
     * successful (failure reason or "applied but unverified"); shown in
     * the detail sheet. Null = no error to show (v2.1).
     */
    val actionError: String? = null,
    /**
     * #14: raw technical failure text (e.g. the app-op write
     * readback). Shown ONLY inside Technical details; the main
     * error line stays plain language.
     */
    val actionErrorDetail: String? = null,
    /**
     * #14: finding whose permission removal failed because the
     * phone maker protects the access — its card offers the
     * working escalation (Disable app / background data off).
     */
    val actionEscalationFindingId: String? = null,
    /**
     * v2.1.2 POST_NOTIFICATIONS state (Finding 1): NOT_ASKED shows the
     * first-launch rationale, DENIED shows the guidance card, GRANTED
     * shows neither. Re-resolved on every resume.
     */
    val notificationPermissionState: NotificationPermissionLogic.State =
        NotificationPermissionLogic.State.GRANTED,
    /** POST_NOTIFICATIONS held (always true pre-Android 13). */
    val notificationPermissionGranted: Boolean = true,
    /** The permission was already requested (or the rationale declined). */
    val notificationPermissionAsked: Boolean = false,
    /** Dual-path grant state; drives the grant-guidance cards. */
    val tier: TierUiState = TierUiState(),
    /**
     * v2.1.3 live findings: dangers detected by the current scan so
     * far (mapped from the coordinator's live list as detections
     * land), or the partial findings left by a stopped scan. While
     * [scanPhase] is SCANNING or PARTIAL these are what the threats
     * section shows — never the previous report's [dangers], so the
     * section can never claim "you are protected" mid-scan while
     * the ring reports threats found. Cleared when a scan completes
     * (the final report's [dangers] take over).
     */
    val liveDangers: List<DangerFinding> = emptyList(),
    /** Coordinator run id [liveDangers] belongs to (0 = none). */
    val scanRunId: Long = 0L,
    /** v2.1.4 Danger Mode emergency lockdown (dashboard bottom section). */
    val dangerMode: DangerModeUiState = DangerModeUiState(),
) {
    val shizukuConnected: Boolean get() = shizukuStatus is ShizukuStatus.Connected
    val dangersBySeverity: Map<Severity, List<DangerFinding>>
        get() = dangers.groupBy { it.severity }

    /**
     * Threats-section grouping (v2.1.2): findings by category,
     * most severe first inside each group. Display order is
     * MALWARE then WARNING (malware sits in its own top group).
     */
    val dangersByCategory: Map<com.appcontrol.pro.v2.engine.ThreatCategory, List<DangerFinding>>
        get() = groupFindingsByCategory(dangers)

    /**
     * The one threats list the dashboard displays (v2.1.3): live
     * findings while a scan runs or after it stopped with partial
     * results, the completed report's findings otherwise. The
     * threats section, its header count and the ring's
     * threats-found count all derive from this list, so they can
     * never disagree.
     */
    val displayedDangers: List<DangerFinding>
        get() = if (
            // #15: while a bulk-fix run is active the list (and
            // its header count) stays on the report findings —
            // a scan starting mid-run must not flip the source
            // to the streaming live list and grow the total.
            fixAllProgress != null && !fixAllProgress.finished
        ) {
            dangers
        } else if (scanPhase == ScanPhase.SCANNING || scanPhase == ScanPhase.PARTIAL) {
            liveDangers
        } else {
            dangers
        }

    /** [displayedDangers] grouped for the threats section (v2.1.3). */
    val displayedDangersByCategory: Map<com.appcontrol.pro.v2.engine.ThreatCategory, List<DangerFinding>>
        get() = groupFindingsByCategory(displayedDangers)

    /**
     * v2.1.6 Threat/Review separation (Jit, 9 Dec 2026):
     * Threat = scan dangers + network dangers actually
     * blocked; Review = network dangers flagged but not
     * blocked, awaiting a decision. Dashboard threats
     * section and counts use [displayedThreats].
     */
    val displayedThreats: List<DangerFinding>
        get() = displayedDangers.filter { it.networkBlocked != false }

    val displayedReviews: List<DangerFinding>
        get() = displayedDangers.filter { it.networkBlocked == false }

    val displayedThreatsByCategory: Map<com.appcontrol.pro.v2.engine.ThreatCategory, List<DangerFinding>>
        get() = groupFindingsByCategory(displayedThreats)

    /** Per-category score deductions for the explainable breakdown line. */
    val scoreMalwareDeduction: Int get() = scoreBreakdown?.malwareDeduction ?: 0
    val scoreWarningDeduction: Int get() = scoreBreakdown?.warningDeduction ?: 0

    /** Path-to-100 primitives for the score area (v2.1.2). */
    val pathFixableCount: Int get() = scorePath?.fixableCount ?: 0
    val pathReachableScore: Int get() = scorePath?.reachableScore ?: 100
    val pathUnfixableReason: com.appcontrol.pro.v2.engine.UnfixableReason?
        get() = scorePath?.unfixableReasons?.singleOrNull()
    val pathUnfixableMixed: Boolean
        get() = (scorePath?.unfixableReasons?.size ?: 0) > 1
    val pathHasUnfixable: Boolean get() = (scorePath?.unfixableCount ?: 0) > 0
}

/** Category grouping shared by the report and live threats lists. */
internal fun groupFindingsByCategory(
    findings: List<DangerFinding>,
): Map<com.appcontrol.pro.v2.engine.ThreatCategory, List<DangerFinding>> =
    findings.groupBy { it.category }.mapValues { (_, group) ->
        group.sortedWith(
            compareBy<DangerFinding>({ it.severity.ordinal }, { it.appName }, { it.id }),
        )
    }

// ---------------------------------------------------------------------------
// Bulk select (Notification Control + Background Data share this shape)
// ---------------------------------------------------------------------------

enum class BulkAppState { ENABLED, DISABLED, RESTRICTED, ALLOWED, UNKNOWN }

@Immutable
data class BulkAppItem(
    val packageName: String,
    val appName: String,
    val state: BulkAppState = BulkAppState.UNKNOWN,
    /**
     * Tier-0 detail line, e.g. "12 notifications today" (notifications) or
     * "Background data: 34 MB today" (data). Null → row shows the package.
     */
    val detailLabel: String? = null,
    val selected: Boolean = false,
    /** False → row disabled (protected/non-changeable) with [ineligibleReason]. */
    val eligible: Boolean = true,
    val ineligibleReason: String? = null,
    /**
     * True → the app is already in the applied state (notifications OFF /
     * background data restricted), so apply would be a no-op (v2.1.4
     * action-availability rule). The row offers Restore instead of
     * selection when [canRestore] is also true.
     */
    val alreadyApplied: Boolean = false,
    /** True → Restore (turn back on / unrestrict) can take effect. */
    val canRestore: Boolean = false,
    /**
     * True → obscure system component (system app with no launcher
     * entry): hidden unless [BulkUiState.showSystemApps] is on.
     */
    val isSystemApp: Boolean = false,
    /**
     * v2.1.4: precomputed lowercase search text
     * ("name\npackage"), filled once at load so filtering never
     * lowercases per item per keystroke. Empty = not precomputed
     * (filter falls back to computing it). Last parameter so
     * positional constructions stay valid.
     */
    val searchKey: String = "",
    /**
     * v2.1.4 reversible selection: per-direction availability.
     * [eligible]/[ineligibleReason] mirror the current
     * [BulkUiState.direction]; these fields keep both
     * directions' verdicts so a mode switch recomputes rows
     * without a reload.
     */
    val canApply: Boolean = true,
    val applyReason: String? = null,
    val restoreReason: String? = null,
    /**
     * v2.1.4 usage ranking: most-used-first scores (see
     * BulkRanking.kt), computed at load. Zero = no usage signal.
     */
    val rankPrimary: Double = 0.0,
    val rankSecondary: Double = 0.0,
    /**
     * v2.1.4 daily-metric badge (Jit 10:56 IST): compact per-day
     * figure shown as a tiny chip on the row, e.g. "42/day"
     * (notifications) or "18.0 MB/day" (background data),
     * prefixed "≈" when estimated from partial observation.
     * Null = unmeasured; no badge is shown rather than a
     * fabricated figure. The averaging window is stated in
     * [detailLabel] (e.g. "7-day avg").
     */
    val metricBadgeLabel: String? = null,
    /** Spoken form of the badge (figure + averaging window). */
    val metricBadgeDesc: String? = null,
)

@Immutable
data class BulkOpResult(
    val packageName: String,
    val appName: String,
    val success: Boolean,
    /** Verified outcome or failure reason (honest, per-app). */
    val message: String,
    /** True after the user restored this app from the results screen. */
    val restored: Boolean = false,
)

enum class BulkPhase { SELECTING, APPLYING, RESULTS, WALKTHROUGH }

@Immutable
data class BulkUiState(
    val shizukuStatus: ShizukuStatus = ShizukuStatus.NotRunning,
    /**
     * True = Shizuku direct-control path (select → Confirm → applied).
     * False = Tier-0 guided path (select → Open settings walkthrough).
     */
    val directControl: Boolean = false,
    /**
     * v2.1.4 reversible selection: APPLY restricts / turns off;
     * RESTORE allows back / turns on. Row eligibility and the
     * confirm action follow this direction.
     */
    val direction: com.appcontrol.pro.ui.v2.BulkDirection =
        com.appcontrol.pro.ui.v2.BulkDirection.APPLY,
    val loading: Boolean = false,
    val query: String = "",
    /**
     * False → obscure system components hidden (default, v2.1.3).
     * [BulkAppItem.isSystemApp] marks "hidden by default" (system app
     * without a launcher entry); user apps and launcher system apps
     * (e.g. Chrome) always show.
     */
    val showSystemApps: Boolean = false,
    val apps: List<BulkAppItem> = emptyList(),
    val phase: BulkPhase = BulkPhase.SELECTING,
    /** APPLYING: how many of [applyTotal] finished, and which app is in flight. */
    val applyDone: Int = 0,
    val applyTotal: Int = 0,
    val applyingPackage: String? = null,
    val results: List<BulkOpResult> = emptyList(),
    /** Top offenders for this control (notifications or background data). */
    val offenders: List<OffenderUi> = emptyList(),
    /** WALKTHROUGH (Tier-0): packages the user ticked as done in settings. */
    val walkthroughDone: Set<String> = emptySet(),
    val loadError: String? = null,
    /** SELECTING: package whose one-tap Restore is in flight (spinner row). */
    val restoringPackage: String? = null,
    /** Transient action failure (restore / deep link) shown as a banner. */
    val actionError: String? = null,
) {
    val shizukuConnected: Boolean get() = shizukuStatus is ShizukuStatus.Connected

    /**
     * v2.1.4: derived list/counts are lazy-cached per state
     * instance. The previous computed getters re-filtered (with
     * per-item lowercase allocations) on every read — several
     * times per recomposition and per keystroke. Each state
     * instance now filters once, over precomputed search keys;
     * direct constructions (tests/previews) keep working
     * unchanged because the derivation lives in the state.
     */
    val visibleApps: List<BulkAppItem> by lazy {
        filterBulkApps(apps, query, showSystemApps)
    }
    val selectedCount: Int by lazy { apps.count { it.selected } }

    /** System components currently hidden by the default filter. */
    val hiddenSystemCount: Int by lazy {
        if (showSystemApps) 0 else apps.count { it.isSystemApp }
    }
    val allVisibleSelected: Boolean by lazy {
        var eligible = 0
        var selected = 0
        for (item in visibleApps) {
            if (item.eligible) {
                eligible++
                if (item.selected) selected++
            }
        }
        eligible > 0 && selected == eligible
    }
}

/** Precomputed lowercase search text for one list row (v2.1.4). */
fun bulkSearchKey(appName: String, packageName: String): String =
    appName.lowercase() + "\n" + packageName.lowercase()

/**
 * Bulk list filter (v2.1.4): single pass over precomputed
 * [BulkAppItem.searchKey]s — no per-item lowercase allocations.
 * Items without a precomputed key (tests) fall back to computing
 * one, so results are identical either way.
 */
fun filterBulkApps(
    apps: List<BulkAppItem>,
    query: String,
    showSystemApps: Boolean,
): List<BulkAppItem> {
    val q = query.trim().lowercase()
    if (q.isEmpty() && showSystemApps) return apps
    return apps.filter { item ->
        if (!showSystemApps && item.isSystemApp) return@filter false
        if (q.isEmpty()) return@filter true
        val key = item.searchKey.ifEmpty {
            bulkSearchKey(item.appName, item.packageName)
        }
        key.contains(q)
    }
}

// ---------------------------------------------------------------------------
// Background Battery (3-mode per app)
// ---------------------------------------------------------------------------

enum class BatteryMode { DISABLE, SMART, ALWAYS_ALLOW }

/** Filter taxonomy matches the columns exactly (v2.1.4 A4): All / Disable / Smart / Allow. */
enum class BatteryFilter { ALL, DISABLED, SMART, ALWAYS_ALLOW }

@Immutable
data class BatteryAppItem(
    val packageName: String,
    val appName: String,
    val mode: BatteryMode = BatteryMode.SMART,
    /**
     * False → the real mode could not be read; [mode] is only a
     * neutral placeholder and no radio may render as selected.
     */
    val modeKnown: Boolean = true,
    /**
     * True → obscure system component (system app with no launcher
     * entry): hidden unless [BatteryUiState.showSystemApps] is on.
     * Launcher system apps (e.g. Chrome) stay visible by default.
     */
    val isSystemApp: Boolean = false,
    /** Human bucket summary, e.g. "Standby: Rare · Background run: Ignored". */
    val bucketInfo: String = "",
    val applying: Boolean = false,
    /** Target mode while [applying] so the spinner sits on the tapped cell, not the old one. */
    val applyingMode: BatteryMode? = null,
    val lastResultSuccess: Boolean? = null,
    val lastResultMessage: String? = null,
    /**
     * False → this app's battery mode cannot be changed at all:
     * the row shows [unchangeableReason] and offers no selectors
     * (v2.1.4 action-availability rule).
     */
    val changeable: Boolean = true,
    /** Why the mode cannot be changed; set only when [changeable] is false. */
    val unchangeableReason: com.appcontrol.pro.v2.domain.BatteryUnchangeableReason? = null,
    /** v2.1.4: precomputed lowercase search text (see [BulkAppItem.searchKey]). */
    val searchKey: String = "",
    /**
     * v2.1.4: "State could not be read" when [modeKnown] is
     * false — its own field so the row renders it as a separate
     * line instead of ellipsizing it inside [bucketInfo].
     */
    val stateReasonLabel: String? = null,
    /** v2.1.4: measured usage inputs driving the most-used-first order. */
    val usageRank: BatteryUsageRank = BatteryUsageRank(),
)

/**
 * Measured usage inputs for the Background Apps ranking
 * (v2.1.4, Jit 10:53 IST): the list is most-used first, system
 * and user apps in one unified order. Null means "not measured"
 * (never guessed): foreground minutes come from UsageStats
 * event pairs, [estimateScore] from the background-activity
 * estimate's rank score, [standbyBucket] from Android's standby
 * bucket (Shizuku path).
 */
data class BatteryUsageRank(
    /** Foreground (on-screen) minutes today; null = no usage access. */
    val foregroundMinutes: Double? = null,
    /** Background-estimate rank score; null = no usable estimate. */
    val estimateScore: Double? = null,
    /** Android standby bucket (10 ACTIVE … 45 RESTRICTED); null = unread. */
    val standbyBucket: Int? = null,
    /** Last foreground use (epoch ms); 0 = never / unknown. */
    val lastUsedMs: Long = 0L,
    /** Battery % of a full charge, background share; null = unavailable. */
    val batteryBgPercent: Double? = null,
    /** Battery % of a full charge, foreground share; null = unavailable. */
    val batteryFgPercent: Double? = null,
    /** True when the percents are estimates (badge shows "≈"). */
    val batteryEstimated: Boolean = false,
    /** Days averaged into the percents (stated on the badge). */
    val batteryWindowDays: Int = 0,
)

/**
 * Battery badge visibility (checker A-4): totals below 0.05
 * would render "0.0%" at one decimal — suppress the badge.
 */
fun batteryBadgeVisible(rank: BatteryUsageRank): Boolean {
    val bg = rank.batteryBgPercent ?: return false
    val fg = rank.batteryFgPercent ?: return false
    return bg + fg >= 0.05
}

/**
 * Ranking tier: battery % decides where it is available
 * (background-weighted score); then foreground usage; then
 * the background estimate; then the standby bucket; no
 * signal ranks last.
 */
fun batteryRankTier(rank: BatteryUsageRank): Int = when {
    rank.batteryBgPercent != null && rank.batteryFgPercent != null -> 4
    rank.foregroundMinutes != null -> 3
    rank.estimateScore != null -> 2
    rank.standbyBucket != null -> 1
    else -> 0
}

/**
 * Within-tier score (higher = more used). Battery tier is
 * background-weighted (BG × 1.5 + FG × 1.0): this screen is
 * about background consumption. Bucket: lower = more used.
 */
fun batteryRankScore(rank: BatteryUsageRank): Double = when (batteryRankTier(rank)) {
    4 -> (rank.batteryBgPercent ?: 0.0) * 1.5 + (rank.batteryFgPercent ?: 0.0)
    3 -> rank.foregroundMinutes ?: 0.0
    2 -> rank.estimateScore ?: 0.0
    1 -> -(rank.standbyBucket ?: Int.MAX_VALUE).toDouble()
    else -> 0.0
}

/**
 * Most-used-first ordering (v2.1.4): one unified order for
 * system and user apps — the Show-system-apps toggle governs
 * visibility only, never position. Deterministic and stable:
 * tier, then score, then most recent use, then name, then
 * package. Search/filter preserve this order.
 */
fun rankBatteryApps(items: List<BatteryAppItem>): List<BatteryAppItem> =
    items.sortedWith(
        compareByDescending<BatteryAppItem> { batteryRankTier(it.usageRank) }
            .thenByDescending { batteryRankScore(it.usageRank) }
            .thenByDescending { it.usageRank.lastUsedMs }
            .thenBy { it.appName.lowercase() }
            .thenBy { it.packageName },
    )

/**
 * Instant-render order from the last computed ranking: apps in
 * [cachedOrder] keep their cached positions; apps not in the
 * cache (new installs) follow in name order until the fresh
 * ranking lands.
 */
fun orderByCachedRank(
    items: List<BatteryAppItem>,
    cachedOrder: List<String>,
): List<BatteryAppItem> {
    if (cachedOrder.isEmpty()) return items
    val position = cachedOrder.withIndex().associate { it.value to it.index }
    return items.sortedWith(
        compareBy<BatteryAppItem> { position[it.packageName] ?: Int.MAX_VALUE }
            .thenBy { it.appName.lowercase() }
            .thenBy { it.packageName },
    )
}

@Immutable
data class BatteryUiState(
    val shizukuStatus: ShizukuStatus = ShizukuStatus.NotRunning,
    /**
     * True = Shizuku direct 3-mode control (radios apply immediately
     * with readback verify). False = Tier-0: radios reflect the real
     * system state and tapping one shows that mode's settings
     * guidance, then deep-links to the app's battery page (v2.1.4).
     */
    val directControl: Boolean = false,
    val loading: Boolean = false,
    val query: String = "",
    val filter: BatteryFilter = BatteryFilter.ALL,
    /** False → system apps hidden (default; user apps only). */
    val showSystemApps: Boolean = false,
    val apps: List<BatteryAppItem> = emptyList(),
    val loadError: String? = null,
    /** Top background-battery consumers (estimated drain, labeled). */
    val offenders: List<OffenderUi> = emptyList(),
) {
    val shizukuConnected: Boolean get() = shizukuStatus is ShizukuStatus.Connected

    /** v2.1.4: lazy-cached filtered list — see [BulkUiState.visibleApps]. */
    val visibleApps: List<BatteryAppItem> by lazy {
        filterBatteryApps(apps, query, filter, showSystemApps)
    }
}

/** Battery list filter (v2.1.4): single pass over precomputed search keys. */
fun filterBatteryApps(
    apps: List<BatteryAppItem>,
    query: String,
    filter: BatteryFilter,
    showSystemApps: Boolean,
): List<BatteryAppItem> {
    val q = query.trim().lowercase()
    return apps.filter { item ->
        if (!showSystemApps && item.isSystemApp) return@filter false
        val matchesFilter = when (filter) {
            BatteryFilter.ALL -> true
            BatteryFilter.DISABLED -> item.modeKnown && item.mode == BatteryMode.DISABLE
            BatteryFilter.SMART -> item.modeKnown && item.mode == BatteryMode.SMART
            BatteryFilter.ALWAYS_ALLOW -> item.modeKnown && item.mode == BatteryMode.ALWAYS_ALLOW
        }
        if (!matchesFilter) return@filter false
        if (q.isEmpty()) return@filter true
        val key = item.searchKey.ifEmpty {
            bulkSearchKey(item.appName, item.packageName)
        }
        key.contains(q)
    }
}

// ---------------------------------------------------------------------------
// Network Security Tracking
// ---------------------------------------------------------------------------

@Immutable
data class DestinationItem(
    val host: String?,
    val ip: String,
    /** ISO country code from offline GeoIP; null = unknown/private. */
    val countryCode: String?,
    val flagged: Boolean = false,
    val bytesLabel: String = "",
    val lastSeenLabel: String = "",
)

@Immutable
data class AppFlowGroup(
    val packageName: String,
    val appName: String,
    val destinations: List<DestinationItem> = emptyList(),
) {
    val flaggedCount: Int get() = destinations.count { it.flagged }
}

/** One banking/finance app row in the Global VPN bypass section. */
@Immutable
data class BypassCandidateUi(
    val packageName: String,
    val appName: String,
    val bypassed: Boolean,
)

/** One per-app country exception row (Blocked countries section). */
@Immutable
data class AppCountryAllowUi(
    val packageName: String,
    val appName: String,
    val countryCode: String,
)

@Immutable
data class NetworkTrackingUiState(
    /** Monitoring really tracking now (derived from actual service state). */
    val trackingEnabled: Boolean = false,
    /** User monitoring intent (default ON); display truth is [monitoringStatus]. */
    val monitoringUserEnabled: Boolean = true,
    /** v2.1.2 single-source monitoring status (actual service state). */
    val monitoringStatus: com.appcontrol.pro.v2.platform.MonitoringStatus =
        com.appcontrol.pro.v2.platform.MonitoringStatus.OFF,
    /** Unified VPN service actually running (protections enforcing). */
    val serviceRunning: Boolean = false,
    /** Inbuilt threat/browser protections enforcing right now. */
    val protectionsActive: Boolean = false,
    /** Global VPN session active while tracking may be paused. */
    val egressActive: Boolean = false,
    val starting: Boolean = false,
    /** VPN consent granted before → no consent prompt on next start. */
    val vpnConsented: Boolean = false,
    val sinceLabel: String? = null,
    val groups: List<AppFlowGroup> = emptyList(),
    /** Country codes the user treats as flagged (default CN/RU/KP/IR). */
    val flaggedCountries: Set<String> = setOf("CN", "RU", "KP", "IR"),
    /** Block-list model: defaults + user-added + unblocked defaults. */
    /** Blocked destinations today (tile subtitle, real data). */
    val blockedTodayCount: Int = 0,
    /** Island display off from notification/settings (Jit, 9 Dec 2026). */
    val islandTemporarilyOff: Boolean = false,
    val countryBlockState: com.appcontrol.pro.v2.engine.CountryBlockState =
        com.appcontrol.pro.v2.engine.CountryBlockState(),
    /** Blocked destinations per country, last 7 days (real data). */
    val countryBlockedCounts: Map<String, Int> = emptyMap(),
    /** Per-app country exceptions ("Always Allow" on flagged blocks). */
    val appCountryAllows: List<AppCountryAllowUi> = emptyList(),
    val toggleError: String? = null,
    /** Banking/finance apps with their bypass state (v2.1.1). */
    val bypassCandidates: List<BypassCandidateUi> = emptyList(),
    /** Threats blocked this session (protections status line). */
    val threatsBlockedCount: Int = 0,
    /** Threat island alerts toggle (independent system #1). */
    val threatIslandEnabled: Boolean = true,
    /** Live island presentation mode (independent system #2; Automatic default). */
    val islandMode: com.appcontrol.pro.v2.platform.IslandPresentationMode =
        com.appcontrol.pro.v2.platform.IslandPresentationMode.AUTOMATIC,
    /** Surface the arbiter currently presents. */
    val islandPresentation: com.appcontrol.pro.v2.platform.IslandPresentation =
        com.appcontrol.pro.v2.platform.IslandPresentation.NOTIFICATION,
    /** This phone supports native Live Updates right now. */
    val islandNativeSupported: Boolean = false,
    /** "Display over other apps" granted for the custom island. */
    val islandOverlayPermitted: Boolean = false,
    /** Custom path wanted but overlay permission missing (show explanation). */
    val islandNeedsOverlayPermission: Boolean = false,
    /** Custom picked on a native phone: native preferred (explain). */
    val islandNativePreferred: Boolean = false,
    /** Android 16+ phone with Live Updates off for Amar Security in system settings. */
    val islandSystemOff: Boolean = false,
    /** Island content customization (flags/address/status/...). */
    val islandDisplayOptions: com.appcontrol.pro.v2.platform.LiveDisplayOptions =
        com.appcontrol.pro.v2.platform.LiveDisplayOptions(),
    val islandUpdateSpeed: com.appcontrol.pro.v2.platform.LiveUpdateSpeed =
        com.appcontrol.pro.v2.platform.LiveUpdateSpeed.NORMAL,
    val islandHideOnLockScreen: Boolean = true,
) {
    val appsSeen: Int get() = groups.size
    val destinationsSeen: Int get() = groups.sumOf { it.destinations.size }
    val flaggedSeen: Int get() = groups.sumOf { it.flaggedCount }
}

// ---------------------------------------------------------------------------
// Smart Run
// ---------------------------------------------------------------------------

enum class SmartRunInterval { AUTOMATIC, DAILY, WEEKLY, MONTHLY, CUSTOM, DISABLED }

/** A disabled app whose removal can still be undone (v2.1.4:
 * carries the display label — never show the raw package name). */
@Immutable
data class RestorableAppUi(
    val packageName: String,
    val label: String,
)

@Immutable
data class SmartRunHistoryItem(
    val id: String,
    val timeLabel: String,
    val score: Int?,
    val dangerCount: Int,
    val summary: String,
    /** Removal records that can still be undone (disable-first → re-enable). */
    val restorableApps: List<RestorableAppUi> = emptyList(),
)

@Immutable
data class SmartRunUiState(
    /** False = the "Disabled" radio in the mockup design. */
    val enabled: Boolean = false,
    val interval: SmartRunInterval = SmartRunInterval.AUTOMATIC,
    /** 0–23, used when interval == CUSTOM (and as the run time otherwise). */
    val customHour: Int = 9,
    val customMinute: Int = 0,
    val notifyOnDanger: Boolean = true,
    val autoRemoval: Boolean = false,
    val scanOnNewApp: Boolean = true,
    val nextRunLabel: String? = null,
    /** True while a scan is running (v2.1.4: Run-now button shows
     * a live loading state instead of looking tappable/dead). */
    val scanning: Boolean = false,
    val history: List<SmartRunHistoryItem> = emptyList(),
    val restoringPackage: String? = null,
)

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

enum class V2Language { SYSTEM, ENGLISH, BENGALI }
enum class V2ThemeMode { SYSTEM, LIGHT, DARK, AMOLED }

@Immutable
data class SettingsUiState(
    val language: V2Language = V2Language.SYSTEM,
    val themeMode: V2ThemeMode = V2ThemeMode.SYSTEM,
    /** v2.1.1 automatic full-scan interval in days (7/14/30). */
    val scanIntervalDays: Int = 14,
    val versionName: String = "2.0.0",
    val versionCode: Int = 2,
    /** Behavior-detection sensitivity (Low / Normal / High). */
    val sensitivity: com.appcontrol.pro.v2.behavior.Sensitivity =
        com.appcontrol.pro.v2.behavior.Sensitivity.NORMAL,
    /** Threat-intelligence sources with last-update status. */
    val feedSources: List<FeedSourceUi> = emptyList(),
    val feedsRefreshing: Boolean = false,
    /** v2.1 offline DB status for the Sources card. */
    val offlineDbReady: Boolean = false,
    val offlineSignatureCount: Int = 0,
    val offlineDbUpdatedMs: Long = 0L,
    val offlineDbUpdating: Boolean = false,
    /** v2.1.3: last completed automatic check (0 = never checked). */
    val offlineDbCheckedMs: Long = 0L,
    /** v2.1.3: next automatic update due time (0/past = due now). */
    val offlineDbNextDueMs: Long = 0L,
    /** v2.1.3: displayable pack version ("" hides the pack line). */
    val offlinePackVersion: String = "",
    /** v2.1.3: trusted-apps entries in the live pack (0 hides the line). */
    val offlineTrustedCount: Int = 0,
    /** v2.1.3: trusted-apps list version (e.g. "2026.12.08-1"). */
    val offlineTrustedListVersion: String = "",
    /** v2.1.3: last update failure detail, shown honestly when set. */
    val offlineDbError: String? = null,
    /** Apps the user chose to ignore in behavior findings. */
    val ignoredApps: List<IgnoredAppUi> = emptyList(),
    /** Dynamic Island alerts for top-tier threats (default ON). */
    val islandAlertsEnabled: Boolean = true,
    /** Malware alert warning sound (v2.1.2; default ON). */
    val malwareSoundEnabled: Boolean = true,
    /** Malware alert vibration (v2.1.2; default ON). */
    val malwareVibrationEnabled: Boolean = true,
)

@Immutable
data class FeedSourceUi(
    val name: String,
    val license: String,
    val attribution: String,
    /** "Updated 3 h ago · 1,688 entries" or "Not downloaded yet". */
    val statusLabel: String,
    /** Catalog feed id (v2.1.3; stable row identity). */
    val feedId: String = "",
    /** True when the last attempt failed/interrupted (v2.1.3: show Retry). */
    val failed: Boolean = false,
    /** Secondary line, e.g. next automatic check due time (v2.1.3). */
    val detailLabel: String = "",
)

@Immutable
data class IgnoredAppUi(
    val packageName: String,
    val label: String,
)

// ---------------------------------------------------------------------------
// Permanent Delete (v2.1 free-space sanitization)
// ---------------------------------------------------------------------------

/**
 * Permanent Delete screen state. Storage figures come from StatFs (live
 * refresh); [progress] / [report] mirror the wipe engine through
 * PermanentDeleteController. Only Deep (2 passes, default) and Advanced
 * (3 passes) exist — there is no 1-pass mode (Jit, 7 Dec 2026).
 */
data class PermanentDeleteUiState(
    /** Total internal storage bytes (0 until first measurement). */
    val totalBytes: Long = 0L,
    /** Free bytes usable by apps (excludes Android's reserved space). */
    val freeBytes: Long = 0L,
    val selectedMode: com.appcontrol.pro.v2.permanentdelete.WipeMode =
        com.appcontrol.pro.v2.permanentdelete.WipeMode.DEEP,
    val running: Boolean = false,
    val progress: com.appcontrol.pro.v2.permanentdelete.WipeProgress? = null,
    val report: com.appcontrol.pro.v2.permanentdelete.SanitizationReport? = null,
    /** Confirmation popup visibility (checkbox gates Accept & Start). */
    val showConfirm: Boolean = false,
    /** Battery < 20% and not charging → extra warning in the popup. */
    val batteryLowWarning: Boolean = false,
    val error: String? = null,
) {
    val usedBytes: Long get() = (totalBytes - freeBytes).coerceAtLeast(0L)

    /** Used fraction 0..1 for the storage bar. */
    val usedFraction: Float
        get() = if (totalBytes > 0L) {
            (usedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
        } else {
            0f
        }
}

/** One top-offender row (background battery / notifications / data). */
@Immutable
data class OffenderUi(
    val packageName: String,
    val label: String,
    val primaryMetricLabel: String,
    val secondaryLabel: String,
    val trendLabel: String,
    val isEstimate: Boolean = false,
)
