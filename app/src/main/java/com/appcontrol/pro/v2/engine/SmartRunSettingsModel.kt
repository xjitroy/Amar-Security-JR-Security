package com.appcontrol.pro.v2.engine

/**
 * Automatic-protection settings model (pure; persistence lives in
 * [SmartRunSettingsStore]). Split into its own file so the
 * background-security gating rules and their unit tests compile without
 * Android/DataStore dependencies.
 *
 * v2.1.3 unification (Jit, 8 Dec 2026): there is ONE scan schedule.
 * Automatic FULL scans run every 7/14/30 days (default 14) via
 * [ScanSchedule] + FullScanScheduleWorker, controlled in
 * Settings → Automatic full scan. Targeted scans cover installs,
 * updates, downloads and permission changes. Manual Smart Scan runs
 * any time. The old Smart Run interval radios (Automatic / Every
 * day / week / month / Disabled) and their duplicate periodic
 * scheduling are gone; [UnifiedScanMigration] maps the legacy
 * preference onto the unified interval exactly once.
 */
data class SmartRunSettings(
    /**
     * Automatic protection master state. In the unified system
     * protection is always on (full scans run every 7/14/30 days;
     * there is no "off" interval), so this is always true after
     * migration. The field is retained because background gating
     * (flagged-destination scans, diff planning) reads it; the
     * user-facing controls are the toggles below plus the Settings
     * full-scan interval.
     */
    val enabled: Boolean = true,
    /** Notify me about dangers (master alert switch; never gates scanning). */
    val notifyOnDanger: Boolean = true,
    /** Automatic malware removal (critical-only, disable-first). */
    val autoRemoval: Boolean = false,
    /** Scan newly installed/updated apps + permission-change re-checks. */
    val scanOnNewApp: Boolean = true,
) {
    companion object {
        /**
         * Defaults: automatic protection on — full scans every
         * 14 days (ScanSchedule default), install checks and danger
         * notifications on, auto-removal off until the user opts in.
         */
        val DEFAULT = SmartRunSettings()
    }
}

/**
 * One-time migration from the legacy Smart Run interval preference
 * to the unified full-scan interval (v2.1.3). Pure and unit-tested;
 * [SmartRunSettingsStore] applies it on first read after upgrade.
 *
 * Mapping (Jit's standing rule: full scan every 14 days by default,
 * 7/14/30 setting):
 *  - "Every week" (WEEKLY) → 7 days
 *  - "Every day" (DAILY) / CUSTOM (daily at a chosen time) → 7 days
 *    (the most frequent unified option; the user asked for frequent
 *    scanning, and daily full scans were already gated to the
 *    14-day due-check in practice)
 *  - "Every month" (MONTHLY) → 30 days
 *  - AUTOMATIC / Disabled / absent / unknown → no mapping; the
 *    unified interval stays at the Settings value (default 14)
 *    and targeted scans keep following the toggles. No user
 *    silently loses protection: a legacy "Disabled" schedule still
 *    gets automatic full scans under the unified rule.
 *
 * The mapping is applied only when the user never explicitly chose
 * a Settings interval; an explicit Settings choice always wins.
 */
object UnifiedScanMigration {

    /** Unified interval days for a legacy interval name, or null = keep Settings value. */
    fun mappedIntervalDays(legacyIntervalName: String?): Int? =
        when (legacyIntervalName?.trim()?.uppercase()) {
            "WEEKLY", "DAILY", "CUSTOM" -> 7
            "MONTHLY" -> 30
            else -> null // AUTOMATIC, absent, unknown
        }
}

/** How a country stands in the block list (Jit, 9 Dec 2026). */
enum class CountryBlockStatus { BLOCKED_BY_DEFAULT, BLOCKED_BY_YOU, ALLOWED }

/**
 * Country block-list model (pure). Four countries are blocked
 * by default — the most common sources of state-sponsored
 * malware and espionage traffic (China, North Korea, Russia,
 * Iran). The user can unblock any default and add any other
 * country. Effective blocked set = (defaults − unblocked
 * defaults) ∪ user-added. Blocking applies while Network
 * Monitoring is on (packet-time, VPN-based).
 */
data class CountryBlockState(
    val userBlocked: Set<String> = emptySet(),
    val defaultUnblocked: Set<String> = emptySet(),
) {
    /** Countries blocked right now (the set pushed to Rust). */
    val effective: Set<String>
        get() = (DEFAULT_BLOCKED_COUNTRIES - defaultUnblocked) + userBlocked

    fun statusOf(code: String): CountryBlockStatus {
        val normalized = code.uppercase()
        return when {
            normalized in userBlocked -> CountryBlockStatus.BLOCKED_BY_YOU
            normalized in DEFAULT_BLOCKED_COUNTRIES &&
                normalized !in defaultUnblocked -> CountryBlockStatus.BLOCKED_BY_DEFAULT
            else -> CountryBlockStatus.ALLOWED
        }
    }

    fun isBlocked(code: String): Boolean = code.uppercase() in effective

    /** Returns the state with [code] blocked or allowed. */
    fun withBlocked(code: String, blocked: Boolean): CountryBlockState {
        val normalized = code.uppercase()
        return if (normalized in DEFAULT_BLOCKED_COUNTRIES) {
            copy(
                userBlocked = userBlocked - normalized,
                defaultUnblocked = if (blocked) {
                    defaultUnblocked - normalized
                } else {
                    defaultUnblocked + normalized
                },
            )
        } else {
            copy(
                userBlocked = if (blocked) {
                    userBlocked + normalized
                } else {
                    userBlocked - normalized
                },
            )
        }
    }

    companion object {
        /** Blocked out of the box; the user can unblock any. */
        val DEFAULT_BLOCKED_COUNTRIES: Set<String> = setOf("CN", "KP", "RU", "IR")

        /**
         * Legacy migration: the old single flagged set becomes
         * user-added (beyond defaults) + unblocked defaults,
         * preserving the exact effective set.
         */
        fun fromLegacyFlagged(legacy: Set<String>): CountryBlockState {
            val normalized = legacy.map { it.uppercase() }.toSet()
            return CountryBlockState(
                userBlocked = normalized - DEFAULT_BLOCKED_COUNTRIES,
                defaultUnblocked = DEFAULT_BLOCKED_COUNTRIES - normalized,
            )
        }
    }
}
