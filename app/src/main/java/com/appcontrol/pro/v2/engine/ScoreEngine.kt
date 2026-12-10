package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerSeverity

/**
 * Smart Scan scoring — category-weighted (Jit, 8 Dec 2026 01:24).
 *
 * The score reflects the threat categories honestly:
 *  - MALWARE (database/rule match) deducts heavily: the first
 *    confirmed malware −60 (score 40 on its own), each additional
 *    malware −15 more. One confirmed malware must pull the score
 *    down hard — a phone with malware is not "mostly safe".
 *  - WARNING (risky permissions/behavior) deducts moderately by
 *    severity — CRITICAL −12, HIGH −8, MEDIUM −4, LOW −2 — with
 *    the warning subtotal capped at 40, so permission/behavior
 *    risks alone can never push the score below 60. Only malware
 *    takes the score into the extreme range. A protection-
 *    database failure warning deducts here too (moderate,
 *    fixable by retrying the update).
 *
 * Start at 100; total deduction capped at 99 (score floor 1).
 * [breakdown] exposes the per-category deductions so the UI can
 * explain the score ("−60 malware · −8 risky permissions").
 * Pure function: no Android, no I/O, fully unit-tested.
 */
object ScoreEngine {

    const val MAX_SCORE = 100
    const val MIN_SCORE = 1
    const val MAX_DEDUCTION = 99

    /** First confirmed malware: score 100 → 40 on its own. */
    const val MALWARE_FIRST_DEDUCTION = 60

    /** Each additional malware beyond the first. */
    const val MALWARE_ADDITIONAL_DEDUCTION = 15

    /** Warning-category severity weights (moderate). */
    const val WEIGHT_WARNING_CRITICAL = 12
    const val WEIGHT_WARNING_HIGH = 8
    const val WEIGHT_WARNING_MEDIUM = 4
    const val WEIGHT_WARNING_LOW = 2

    /** Warnings alone can never deduct more than this (score ≥ 60). */
    const val WARNING_MAX_DEDUCTION = 40

    /** Warning-category weight for [severity]. */
    fun weightOf(severity: DangerSeverity): Int = when (severity) {
        DangerSeverity.CRITICAL -> WEIGHT_WARNING_CRITICAL
        DangerSeverity.HIGH -> WEIGHT_WARNING_HIGH
        DangerSeverity.MEDIUM -> WEIGHT_WARNING_MEDIUM
        DangerSeverity.LOW -> WEIGHT_WARNING_LOW
    }

    /**
     * Effective warning weight of one danger (v2.1.4 mitigation
     * rule, audit C): a mitigated warning — containment verified
     * active (background data off, network off, firewall block)
     * while the access itself remains — deducts half its weight
     * (rounded up: 12→6, 8→4, 4→2, 2→1). The exposure path is
     * cut, the access is not removed, so the score reflects
     * exactly that: better, not clean. Malware never halves:
     * containment does not make malware half-safe; only removal
     * (or a verified disable that takes it out of the danger
     * list) restores those points.
     */
    fun effectiveWeightOf(danger: Danger): Int {
        val base = weightOf(danger.severity)
        return if (danger.mitigated) (base + 1) / 2 else base
    }

    /** Total deduction for [malwareCount] malwares + raw warning weight. */
    internal fun totalDeduction(malwareCount: Int, warningRaw: Int): Int {
        val malwareDeduction = if (malwareCount == 0) {
            0
        } else {
            MALWARE_FIRST_DEDUCTION +
                MALWARE_ADDITIONAL_DEDUCTION * (malwareCount - 1)
        }
        val warningDeduction = warningRaw.coerceAtMost(WARNING_MAX_DEDUCTION)
        return (malwareDeduction + warningDeduction).coerceAtMost(MAX_DEDUCTION)
    }

    /** Score for a (malwareCount, warningRaw) aggregate. */
    internal fun scoreOf(malwareCount: Int, warningRaw: Int): Int =
        (MAX_SCORE - totalDeduction(malwareCount, warningRaw)).coerceAtLeast(MIN_SCORE)

    /** Per-category deduction breakdown (explainable score). */
    fun breakdown(dangers: List<Danger>): ScoreBreakdown {
        var malwareCount = 0
        var warningCount = 0
        var warningRaw = 0
        for (danger in dangers) {
            when (ThreatCategoryClassifier.categoryFor(danger)) {
                ThreatCategory.MALWARE -> malwareCount++
                ThreatCategory.WARNING -> {
                    warningCount++
                    warningRaw += effectiveWeightOf(danger)
                }
            }
        }
        val malwareDeduction = if (malwareCount == 0) {
            0
        } else {
            MALWARE_FIRST_DEDUCTION +
                MALWARE_ADDITIONAL_DEDUCTION * (malwareCount - 1)
        }
        val warningDeduction = warningRaw.coerceAtMost(WARNING_MAX_DEDUCTION)
        val total = (malwareDeduction + warningDeduction)
            .coerceAtMost(MAX_DEDUCTION)
        return ScoreBreakdown(
            malwareCount = malwareCount,
            warningCount = warningCount,
            malwareDeduction = malwareDeduction,
            warningDeduction = warningDeduction,
            totalDeduction = total,
            score = (MAX_SCORE - total).coerceAtLeast(MIN_SCORE),
        )
    }

    /** Total deduction for [dangers], capped at [MAX_DEDUCTION]. */
    fun deduction(dangers: List<Danger>): Int = breakdown(dangers).totalDeduction

    /** Security score 1–100 for [dangers]. No dangers → 100. */
    fun score(dangers: List<Danger>): Int = breakdown(dangers).score

    /**
     * Points each danger currently costs, by danger id: the
     * leave-one-out marginal deduction (total with the danger
     * minus total without it). This is the honest per-danger
     * "−N points — fix to restore" label: fixing that one danger
     * right now restores exactly N points, caps included.
     *
     * v2.1.4: computed in O(n) from per-id aggregates instead of
     * re-scoring the whole set per danger (O(n²) with a filtered
     * list allocation per danger). The deduction depends only on
     * (malwareCount, warningRaw), so removing every danger with
     * one id — exactly what the previous filterNot form did —
     * is an aggregate subtraction. Results are identical,
     * including duplicate ids and both caps.
     */
    fun marginalDeductions(dangers: List<Danger>): Map<String, Int> {
        if (dangers.isEmpty()) return emptyMap()
        var malwareCount = 0
        var warningRaw = 0
        val perIdMalware = HashMap<String, Int>()
        val perIdWarningRaw = HashMap<String, Int>()
        for (danger in dangers) {
            when (ThreatCategoryClassifier.categoryFor(danger)) {
                ThreatCategory.MALWARE -> {
                    malwareCount++
                    perIdMalware[danger.id] = (perIdMalware[danger.id] ?: 0) + 1
                }
                ThreatCategory.WARNING -> {
                    val weight = effectiveWeightOf(danger)
                    warningRaw += weight
                    perIdWarningRaw[danger.id] =
                        (perIdWarningRaw[danger.id] ?: 0) + weight
                }
            }
        }
        val total = totalDeduction(malwareCount, warningRaw)
        val result = HashMap<String, Int>(dangers.size)
        for (danger in dangers) {
            if (danger.id !in result) {
                result[danger.id] = total - totalDeduction(
                    malwareCount - (perIdMalware[danger.id] ?: 0),
                    warningRaw - (perIdWarningRaw[danger.id] ?: 0),
                )
            }
        }
        return result
    }

    /**
     * Path to the honest maximum: fixing every fixable danger
     * leaves only the unfixable deductions, so the reachable
     * score is the breakdown of the unfixable subset alone.
     */
    fun pathToFull(dangers: List<Danger>, shizukuChangeable: Boolean): ScorePath {
        val fixabilities = dangers.map { it to ScoreFixability.fixabilityOf(it, shizukuChangeable) }
        val unfixable = fixabilities.filterNot { it.second.fixable }
        return ScorePath(
            currentScore = score(dangers),
            reachableScore = score(unfixable.map { it.first }),
            fixableCount = fixabilities.count { it.second.fixable },
            unfixableCount = unfixable.size,
            unfixableReasons = unfixable.mapNotNull { it.second.reason }.toSet(),
        )
    }

    /**
     * Breakdown + marginals + path in one pass (v2.1.4): the
     * dashboard previously recomputed the breakdown three times
     * per state update (score, breakdown, path each re-walked
     * the danger set). Values are identical to calling
     * [breakdown], [marginalDeductions] and [pathToFull].
     */
    fun snapshot(dangers: List<Danger>, shizukuChangeable: Boolean): ScoreSnapshot {
        var malwareCount = 0
        var warningCount = 0
        var warningRaw = 0
        var unfixableMalware = 0
        var unfixableWarningRaw = 0
        var fixableCount = 0
        var unfixableCount = 0
        val unfixableReasons = mutableSetOf<UnfixableReason>()
        val perIdMalware = HashMap<String, Int>()
        val perIdWarningRaw = HashMap<String, Int>()
        for (danger in dangers) {
            val fixability = ScoreFixability.fixabilityOf(danger, shizukuChangeable)
            if (fixability.fixable) {
                fixableCount++
            } else {
                unfixableCount++
                fixability.reason?.let { unfixableReasons += it }
            }
            when (ThreatCategoryClassifier.categoryFor(danger)) {
                ThreatCategory.MALWARE -> {
                    malwareCount++
                    perIdMalware[danger.id] = (perIdMalware[danger.id] ?: 0) + 1
                    if (!fixability.fixable) unfixableMalware++
                }
                ThreatCategory.WARNING -> {
                    val weight = effectiveWeightOf(danger)
                    warningCount++
                    warningRaw += weight
                    perIdWarningRaw[danger.id] =
                        (perIdWarningRaw[danger.id] ?: 0) + weight
                    if (!fixability.fixable) unfixableWarningRaw += weight
                }
            }
        }
        val malwareDeduction = if (malwareCount == 0) {
            0
        } else {
            MALWARE_FIRST_DEDUCTION +
                MALWARE_ADDITIONAL_DEDUCTION * (malwareCount - 1)
        }
        val warningDeduction = warningRaw.coerceAtMost(WARNING_MAX_DEDUCTION)
        val total = (malwareDeduction + warningDeduction).coerceAtMost(MAX_DEDUCTION)
        val breakdown = ScoreBreakdown(
            malwareCount = malwareCount,
            warningCount = warningCount,
            malwareDeduction = malwareDeduction,
            warningDeduction = warningDeduction,
            totalDeduction = total,
            score = (MAX_SCORE - total).coerceAtLeast(MIN_SCORE),
        )
        val marginals = if (dangers.isEmpty()) {
            emptyMap()
        } else {
            val result = HashMap<String, Int>(dangers.size)
            for (danger in dangers) {
                if (danger.id !in result) {
                    result[danger.id] = total - totalDeduction(
                        malwareCount - (perIdMalware[danger.id] ?: 0),
                        warningRaw - (perIdWarningRaw[danger.id] ?: 0),
                    )
                }
            }
            result
        }
        val path = ScorePath(
            currentScore = breakdown.score,
            reachableScore = scoreOf(unfixableMalware, unfixableWarningRaw),
            fixableCount = fixableCount,
            unfixableCount = unfixableCount,
            unfixableReasons = unfixableReasons,
        )
        return ScoreSnapshot(breakdown = breakdown, marginals = marginals, path = path)
    }
}

/** One-pass score computation (v2.1.4): breakdown, marginals, path. */
data class ScoreSnapshot(
    val breakdown: ScoreBreakdown,
    val marginals: Map<String, Int>,
    val path: ScorePath,
)

/** Explainable per-category score breakdown (UI copy source). */
data class ScoreBreakdown(
    val malwareCount: Int,
    val warningCount: Int,
    val malwareDeduction: Int,
    val warningDeduction: Int,
    val totalDeduction: Int,
    val score: Int,
)

/**
 * Why a deduction cannot be fixed by the user alone (path-to-100
 * honesty, Jit 8 Dec 2026 01:31): the score area must state the
 * honest maximum instead of promising 100 when part of the
 * deduction needs the phone maker.
 */
enum class UnfixableReason {
    /** Old Android security patch — needs a system update. */
    SYSTEM_UPDATE,

    /** Preinstalled system app that cannot be removed (no Shizuku). */
    SYSTEM_APP_CANNOT_REMOVE,

    /** Test-keys build — needs a different system build. */
    DIFFERENT_BUILD,
}

/** Whether the user can fix one danger (and if not, why not). */
data class Fixability(
    val fixable: Boolean,
    val reason: UnfixableReason? = null,
) {
    companion object {
        val FIXABLE = Fixability(fixable = true)
    }
}

/**
 * Per-danger fixability for the guided fix path. Everything the
 * user can act on (uninstall, disable, restrict, change a setting,
 * retry a failed protection-database update) is fixable. Genuinely unfixable by
 * the user: an old security patch (system update), a test-keys
 * build (different build), and malware notices on core system
 * apps while Shizuku is not connected (cannot be removed/changed;
 * with Shizuku they become fixable via disable).
 *
 * v2.1.4: OEM warnings are fixable without Shizuku — they list
 * only when a real action exists, and the guided deep-link path
 * is that action (dual path). A mitigated finding stays fixable:
 * mitigation halves the deduction, full resolution restores it.
 */
object ScoreFixability {

    fun fixabilityOf(danger: Danger, shizukuChangeable: Boolean): Fixability {
        when (danger.id) {
            "posture-patch" -> return Fixability(false, UnfixableReason.SYSTEM_UPDATE)
            "posture-testkeys" -> return Fixability(false, UnfixableReason.DIFFERENT_BUILD)
        }
        val app = danger.app
        if (app != null && app.isSystem && !shizukuChangeable) {
            // Core system findings cannot be removed by the
            // user. System-app malware stays unfixable without
            // Shizuku except on OEM apps, whose App info page
            // carries a working Disable (guided path).
            val malware = ThreatCategoryClassifier.categoryFor(danger) ==
                ThreatCategory.MALWARE
            if (danger.systemClass.isCoreSilent ||
                (malware && !danger.systemClass.isOem)
            ) {
                return Fixability(false, UnfixableReason.SYSTEM_APP_CANNOT_REMOVE)
            }
        }
        return Fixability.FIXABLE
    }
}

/**
 * The honest path from the current score upward: fix every
 * fixable danger and the score reaches [reachableScore] (100 when
 * nothing unfixable remains).
 */
data class ScorePath(
    val currentScore: Int,
    val reachableScore: Int,
    val fixableCount: Int,
    val unfixableCount: Int,
    val unfixableReasons: Set<UnfixableReason>,
) {
    /** Points restored by fixing every fixable danger. */
    val fixablePoints: Int get() = reachableScore - currentScore

    /** True when fixing everything fixable reaches 100. */
    val reachesFull: Boolean get() = reachableScore >= ScoreEngine.MAX_SCORE
}
