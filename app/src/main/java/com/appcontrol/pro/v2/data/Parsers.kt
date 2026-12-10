package com.appcontrol.pro.v2.data

import com.appcontrol.pro.v2.domain.AppOpMode
import com.appcontrol.pro.v2.domain.BatteryMode

/**
 * Pure parsers/classifiers for Shizuku shell output (v2 controls layer).
 *
 * Every function here is deterministic string logic with no Android
 * dependencies so it can be unit-tested against captured device output.
 * The formats handled are the ones verified in feasibility-android.md and
 * the v1 audit (notably B3: `Uid mode:` lines in `cmd appops get` output).
 */
object Parsers {

    // -----------------------------------------------------------------------
    // AppOps
    // -----------------------------------------------------------------------

    private val MODE_TOKEN = "(allow|ignore|deny|default|foreground)"

    /**
     * Parses the effective mode of [opName] from `cmd appops get` output.
     *
     * Real output shapes (all must parse — audit B3):
     * ```
     * POST_NOTIFICATION: ignore
     * RUN_ANY_IN_BACKGROUND: allow; time=+2d3h4m5s678ms ago; rejectTime=+1d ago
     * Uid mode: RUN_ANY_IN_BACKGROUND: ignore; time=+1d2h3m4s567ms ago
     * POST_NOTIFICATION (com.example.app): allow
     * No operations.
     * ```
     * When both a package-mode line and a `Uid mode:` line are present, the
     * uid mode wins: uid mode takes precedence in AppOps enforcement and is
     * the level the runtime-permission system drives. An absent op or
     * "No operations." means the op was never set → [AppOpMode.DEFAULT].
     */
    fun parseAppOpMode(stdout: String?, opName: String): AppOpMode {
        if (stdout.isNullOrBlank()) return AppOpMode.DEFAULT
        val text = stdout.trim()
        if (text.equals("No operations.", ignoreCase = true)) return AppOpMode.DEFAULT

        val regex = Regex(
            "(?i)(Uid mode:\\s*)?${Regex.escape(opName)}\\s*(?:\\([^)]*\\))?\\s*:\\s*$MODE_TOKEN\\b",
        )
        val matches = regex.findAll(text).toList()
        if (matches.isEmpty()) return AppOpMode.DEFAULT

        val uidMatch = matches.firstOrNull { it.groupValues[1].isNotBlank() }
        val chosen = uidMatch ?: matches.first()
        return AppOpMode.fromToken(chosen.groupValues[2])
    }

    /**
     * Classifies the 3-mode battery state from raw levers
     * (feasibility-android.md §3, order matters):
     * 1. RUN_ANY_IN_BACKGROUND ignore/deny → DISABLE
     *    (pre-O-target apps: RUN_IN_BACKGROUND ignore while RUN_ANY is still
     *    default → DISABLE as well).
     * 2. Deviceidle-whitelisted → ALWAYS_ALLOW.
     * 3. Otherwise → SMART.
     * The standby bucket never decides the mode; it decays by design.
     */
    fun classifyBatteryMode(
        runAnyInBackground: AppOpMode,
        runInBackground: AppOpMode,
        whitelisted: Boolean,
    ): BatteryMode {
        val restricted = runAnyInBackground == AppOpMode.IGNORE ||
            runAnyInBackground == AppOpMode.DENY ||
            (runAnyInBackground == AppOpMode.DEFAULT &&
                (runInBackground == AppOpMode.IGNORE || runInBackground == AppOpMode.DENY))
        return when {
            restricted -> BatteryMode.DISABLE
            whitelisted -> BatteryMode.ALWAYS_ALLOW
            else -> BatteryMode.SMART
        }
    }

    // -----------------------------------------------------------------------
    // Network policy (background data)
    // -----------------------------------------------------------------------

    /**
     * Parses `cmd netpolicy list restrict-background-blacklist` output:
     * `Restrict background blacklisted UIDs: 10446 10512` or `...: none`.
     * Returns every integer after the first colon; "none" → empty set.
     */
    fun parseNetPolicyUidList(stdout: String?): Set<Int> {
        if (stdout.isNullOrBlank()) return emptySet()
        val afterColon = stdout.substringAfter(':', missingDelimiterValue = "")
        if (afterColon.isBlank()) return emptySet()
        if (afterColon.trim().equals("none", ignoreCase = true)) return emptySet()
        return Regex("\\d+").findAll(afterColon).mapNotNull { it.value.toIntOrNull() }.toSet()
    }

    /**
     * Parses `cmd netpolicy get restrict-background` output.
     * AOSP prints e.g. `Restrict background: true`. Returns null when the
     * output carries no recognizable boolean (caller treats as unknown,
     * never as "off").
     */
    fun parseDataSaverEnabled(stdout: String?): Boolean? {
        if (stdout.isNullOrBlank()) return null
        val lower = stdout.lowercase()
        return when {
            Regex("\\btrue\\b").containsMatchIn(lower) -> true
            Regex("\\bfalse\\b").containsMatchIn(lower) -> false
            else -> null
        }
    }

    // -----------------------------------------------------------------------
    // Deviceidle whitelist
    // -----------------------------------------------------------------------

    data class WhitelistParse(
        val userEntries: Set<String>,
        val systemEntries: Set<String>,
    ) {
        fun contains(pkg: String): Boolean = pkg in userEntries || pkg in systemEntries
        fun isSystemEntry(pkg: String): Boolean = pkg in systemEntries
    }

    /**
     * Parses `cmd deviceidle whitelist` output. Lines look like
     * `user,com.example.app` / `system,com.android.systemui`. Only `user,`
     * entries are removable; `system,` entries are ROM-fixed. Bare package
     * lines (older builds) are treated as user entries.
     */
    fun parseWhitelist(stdout: String?): WhitelistParse {
        if (stdout.isNullOrBlank()) return WhitelistParse(emptySet(), emptySet())
        val user = mutableSetOf<String>()
        val system = mutableSetOf<String>()
        for (rawLine in stdout.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            when {
                line.startsWith("user,", ignoreCase = true) ->
                    line.substringAfter(',').trim().takeIf { it.isNotEmpty() }?.let(user::add)
                line.startsWith("system,", ignoreCase = true) ->
                    line.substringAfter(',').trim().takeIf { it.isNotEmpty() }?.let(system::add)
                PACKAGE_NAME_REGEX.matches(line) -> user.add(line)
                // Anything else (headers, blanks) is ignored deliberately.
            }
        }
        return WhitelistParse(user, system)
    }

    // -----------------------------------------------------------------------
    // Standby bucket
    // -----------------------------------------------------------------------

    /**
     * Parses `am get-standby-bucket <pkg>` output (a bare integer such as
     * `45`). Prefers a line that is exactly an integer so digits inside a
     * package name can never be mistaken for the bucket. Returns null when
     * no integer is present.
     */
    fun parseStandbyBucket(stdout: String?): Int? {
        if (stdout.isNullOrBlank()) return null
        for (line in stdout.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isNotEmpty() && trimmed.all { it.isDigit() }) {
                return trimmed.toIntOrNull()
            }
        }
        return Regex("\\d+").find(stdout)?.value?.toIntOrNull()
    }

    // -----------------------------------------------------------------------
    // Package list / permission readback
    // -----------------------------------------------------------------------

    /** Parses `pm list packages [-d]` output (`package:com.example` lines). */
    fun parsePackageList(stdout: String?): Set<String> {
        if (stdout.isNullOrBlank()) return emptySet()
        return stdout.lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("package:") }
            .map { it.removePrefix("package:").trim() }
            .filter { it.isNotEmpty() }
            .toSet()
    }

    /**
     * Extracts `android.permission.POST_NOTIFICATIONS: granted=true|false`
     * from `dumpsys package <pkg>` output. Null when the permission line is
     * absent (pre-33-target apps before the system prompt flow).
     */
    fun parsePostNotificationsGranted(dumpsysPackageStdout: String?): Boolean? {
        if (dumpsysPackageStdout.isNullOrBlank()) return null
        val match = Regex(
            "android\\.permission\\.POST_NOTIFICATIONS:\\s*granted=(true|false)",
        ).find(dumpsysPackageStdout) ?: return null
        return match.groupValues[1] == "true"
    }

    /**
     * Parses `cmd role get-role-holders <role>` output: one package name per
     * line on AOSP builds. Non-package lines are ignored.
     */
    fun parseRoleHolders(stdout: String?): List<String> {
        if (stdout.isNullOrBlank()) return emptyList()
        return stdout.lineSequence()
            .map { it.trim() }
            .filter { PACKAGE_NAME_REGEX.matches(it) }
            .distinct()
            .toList()
    }

    // -----------------------------------------------------------------------
    // Shell failure markers (audit B8)
    // -----------------------------------------------------------------------

    private val FAILURE_MARKERS = listOf(
        "Failure [",
        "Failure:",
        "Error:",
        "error:",
        "Exception",
        "SecurityException",
        "IllegalArgumentException",
        "Unknown command",
        "Unknown permission",
        "not a changeable permission",
    )

    /**
     * Returns a failure reason when a *write* command's output proves failure
     * even though the process exited 0 (audit B8: many `pm`/`cmd`
     * subcommands print `Failure […]`/`Error:` yet exit 0). Returns null
     * when the output carries no failure marker. Apply to write ops only —
     * read/dumpsys output may legitimately contain these words.
     */
    fun writeFailureReason(stdout: String, stderr: String, exitCode: Int, timedOut: Boolean): String? {
        if (timedOut) return "The change timed out and was stopped."
        val combined = "$stdout\n$stderr"
        for (marker in FAILURE_MARKERS) {
            if (combined.contains(marker, ignoreCase = true)) {
                // Plain classification (v2.1.4): raw shell excerpts
                // ("SecurityException: …", "Failure [DELETE_…]")
                // must never reach the user.
                return when {
                    combined.contains("DELETE_FAILED", ignoreCase = true) ->
                        "Android could not delete the app."
                    combined.contains("SecurityException", ignoreCase = true) ||
                        combined.contains("not a changeable permission", ignoreCase = true) ->
                        "Android does not allow this change for this app."
                    combined.contains("Unknown permission", ignoreCase = true) ||
                        combined.contains("Unknown command", ignoreCase = true) ->
                        "Android does not recognize that setting."
                    else -> "Android reported a problem with the change."
                }
            }
        }
        if (exitCode != 0) return "Android reported a problem with the change."
        return null
    }

    // -----------------------------------------------------------------------
    // Private DNS hostname validation
    // -----------------------------------------------------------------------

    private val LABEL_REGEX = Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$")
    private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

    /**
     * Validates a DNS-over-TLS hostname before it is written to
     * `private_dns_specifier` (feasibility-android.md §5: strict mode has
     * no plaintext fallback, so a bad hostname takes DNS down device-wide).
     *
     * Rules: LDH labels only (letters/digits/hyphen, no leading/trailing
     * hyphen), each label 1–63 chars, total ≤253 chars, at least two
     * labels, and never an IP literal (dotted-quad, all-numeric labels, or
     * anything containing ':' for IPv6).
     */
    fun isValidDnsHostname(hostname: String?): Boolean {
        if (hostname.isNullOrBlank()) return false
        val host = hostname.trim()
        if (host.length > 253) return false
        if (host.contains(':')) return false // IPv6 literal
        if (host.startsWith('.') || host.endsWith('.')) return false
        val labels = host.split('.')
        if (labels.size < 2) return false
        // IP literal: every label numeric (covers 1.1.1.1 and friends).
        if (labels.all { label -> label.isNotEmpty() && label.all { it.isDigit() } }) return false
        // All-numeric TLD is never a valid DoT hostname either.
        if (labels.last().all { it.isDigit() }) return false
        return labels.all { label ->
            label.length in 1..63 && LABEL_REGEX.matches(label)
        }
    }
}
