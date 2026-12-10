package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.ui.v2.ActionPath
import com.appcontrol.pro.ui.v2.ThreatActionOption
import com.appcontrol.pro.v2.engine.ThreatCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Bulk "Fix all" plan + per-item resolution (v2.1.4): every
 * listed threat is accounted for exactly once — executable
 * (suggested direct bulk-safe fix), malware excluded,
 * Settings-guided, confirmation-bound, or no action. Cards
 * resolve one by one as fixes land; progress and per-item
 * results update per item, never as a batch at the end.
 */
class FixAllPlanTest {

    private fun finding(
        id: String,
        action: DangerAction,
        options: List<ThreatActionOption> = emptyList(),
        category: ThreatCategory = ThreatCategory.WARNING,
    ): DangerFinding = DangerFinding(
        id = id,
        packageName = "com.example.$id",
        appName = "App $id",
        title = "t",
        reason = "r",
        severity = Severity.HIGH,
        action = action,
        actionOptions = options,
        category = category,
    )

    private fun option(
        action: DangerAction,
        path: ActionPath,
        suggested: Boolean = true,
    ) = ThreatActionOption(
        action = action,
        path = path,
        suggested = suggested,
        labelKey = "k",
    )

    @Test
    fun executableHoldsOnlySuggestedBulkSafeFixes() {
        val findings = listOf(
            finding(
                "a", DangerAction.REMOVE_PERMISSION,
                listOf(option(DangerAction.REMOVE_PERMISSION, ActionPath.DIRECT)),
            ),
            finding(
                "b", DangerAction.DISABLE_NOTIFICATIONS,
                listOf(option(DangerAction.DISABLE_NOTIFICATIONS, ActionPath.DIRECT)),
            ),
            finding(
                "c", DangerAction.RESTRICT_DATA,
                listOf(option(DangerAction.RESTRICT_DATA, ActionPath.DIRECT)),
            ),
        )
        val plan = bulkFixPlan(findings)
        assertEquals(listOf("a", "b", "c"), plan.executable.map { it.first.id })
        assertEquals(
            listOf(
                DangerAction.REMOVE_PERMISSION,
                DangerAction.DISABLE_NOTIFICATIONS,
                DangerAction.RESTRICT_DATA,
            ),
            plan.executable.map { it.second },
        )
        assertEquals(3, plan.totalListed)
    }

    @Test
    fun everyThreatAccountedForExactlyOnce() {
        val findings = listOf(
            // Malware never bulk-fixes, even with a direct fix.
            finding(
                "m", DangerAction.REMOVE_PERMISSION,
                listOf(option(DangerAction.REMOVE_PERMISSION, ActionPath.DIRECT)),
                category = ThreatCategory.MALWARE,
            ),
            // Guided Settings trip.
            finding(
                "g", DangerAction.REMOVE_PERMISSION,
                listOf(option(DangerAction.REMOVE_PERMISSION, ActionPath.GUIDED_SETTINGS)),
            ),
            // A non-suggested direct option must not substitute
            // for the card's guided suggestion.
            finding(
                "s", DangerAction.REMOVE_PERMISSION,
                listOf(
                    option(DangerAction.REMOVE_PERMISSION, ActionPath.GUIDED_SETTINGS),
                    option(DangerAction.RESTRICT_DATA, ActionPath.DIRECT, suggested = false),
                ),
            ),
            // Destructive / decision actions stay per-card.
            finding(
                "u", DangerAction.UNINSTALL,
                listOf(option(DangerAction.UNINSTALL, ActionPath.DIRECT)),
            ),
            finding(
                "al", DangerAction.ALLOW_DESTINATION,
                listOf(option(DangerAction.ALLOW_DESTINATION, ActionPath.DIRECT)),
            ),
            // No action at all.
            finding("n", DangerAction.NONE),
            // Options exist but none suggested and primary is
            // not usable as fallback (options non-empty).
            finding(
                "x", DangerAction.REMOVE_PERMISSION,
                listOf(option(DangerAction.RESTRICT_DATA, ActionPath.DIRECT, suggested = false)),
            ),
        )
        val plan = bulkFixPlan(findings)
        assertEquals(listOf("m"), plan.malwareExcluded.map { it.id })
        assertEquals(listOf("g", "s"), plan.needsSettings.map { it.id })
        assertEquals(listOf("u", "al"), plan.needsConfirmation.map { it.id })
        assertEquals(listOf("n", "x"), plan.noAction.map { it.id })
        assertTrue(plan.executable.isEmpty())
        assertEquals(findings.size, plan.totalListed)
    }

    @Test
    fun emptyOptionsNeverFallBackToRawEngineAction() {
        // D-8: actionOptions is the verified availability set.
        // A finding with no stamped options has no verified
        // action, so Fix-all must count it as no-action — never
        // fall back to the raw engine action, which would
        // overstate the fixable count.
        val findings = listOf(
            finding("a", DangerAction.REMOVE_PERMISSION),
            finding("b", DangerAction.UNINSTALL),
            finding("c", DangerAction.RESTRICT_DATA),
        )
        val plan = bulkFixPlan(findings)
        assertTrue(plan.executable.isEmpty())
        assertTrue(plan.needsConfirmation.isEmpty())
        assertTrue(plan.needsSettings.isEmpty())
        assertEquals(listOf("a", "b", "c"), plan.noAction.map { it.id })
        assertEquals(findings.size, plan.totalListed)
    }

    @Test
    fun cardsResolveOneByOneAsFixesLand() {
        // Simulate the runner's per-item state application: each
        // landed fix removes exactly its card, advances
        // progress, and appends its result line — the list the
        // user watches shrinks item by item, and a failure
        // leaves its card in place with its reason recorded.
        val findings = listOf(
            finding("a", DangerAction.REMOVE_PERMISSION),
            finding("b", DangerAction.DISABLE_NOTIFICATIONS),
            finding("c", DangerAction.RESTRICT_DATA),
        )
        var state = DashboardUiState(
            scanPhase = ScanPhase.DONE,
            dangers = findings,
            fixAllProgress = FixAllProgress(
                total = 3, done = 0, currentAppName = "App a", failed = 0,
            ),
        )
        // Item a lands.
        state = state
            .withThreatsResolved(setOf("a"), emptyList(), emptyList(), true)
            .copy(
                fixAllProgress = state.fixAllProgress!!.copy(
                    done = 1,
                    results = listOf(
                        FixAllItemResult("App a", FixAllItemOutcome.FIXED),
                    ),
                ),
            )
        assertEquals(listOf("b", "c"), state.dangers.map { it.id })
        assertEquals(1, state.fixAllProgress!!.done)
        assertEquals(1, state.fixAllProgress!!.results.size)

        // Item b fails: card stays, failure + reason recorded.
        state = state.copy(
            fixAllProgress = state.fixAllProgress!!.copy(
                done = 2,
                failed = 1,
                results = state.fixAllProgress!!.results +
                    FixAllItemResult(
                        "App b", FixAllItemOutcome.FAILED, "not allowed",
                    ),
            ),
        )
        assertEquals(listOf("b", "c"), state.dangers.map { it.id })
        assertEquals(1, state.fixAllProgress!!.failed)
        assertEquals("not allowed", state.fixAllProgress!!.results.last().reason)

        // Item c lands; run finishes and the summary persists.
        state = state
            .withThreatsResolved(setOf("c"), emptyList(), emptyList(), true)
            .copy(
                fixAllProgress = state.fixAllProgress!!.copy(
                    done = 3, finished = true,
                ),
            )
        assertEquals(listOf("b"), state.dangers.map { it.id })
        assertTrue(state.fixAllProgress!!.finished)
    }

    /**
     * #15: an OEM finding whose working action is Disable
     * (protected special access) never enters the executable
     * bulk list as a doomed permission removal — it waits for
     * its per-card confirmation.
     */
    @Test
    fun oemDisableFirstNeverBulkRemoves() {
        val libra = finding(
            "libra", DangerAction.DISABLE_APP,
            listOf(
                option(DangerAction.DISABLE_APP, ActionPath.DIRECT),
                option(
                    DangerAction.REMOVE_PERMISSION, ActionPath.DIRECT,
                    suggested = false,
                ),
            ),
        )
        val plan = bulkFixPlan(listOf(libra))
        assertTrue(plan.executable.isEmpty())
        assertEquals(listOf("libra"), plan.needsConfirmation.map { it.id })
    }

    /**
     * #15: while a bulk run is active, displayedDangers (and
     * its header count) stays on the report findings even if
     * a scan starts streaming live findings — the total can
     * never grow mid-run.
     */
    @Test
    fun displayedCountFrozenDuringBulkRun() {
        val report = listOf(
            finding("a", DangerAction.NONE),
            finding("b", DangerAction.NONE),
        )
        val live = report + finding("c", DangerAction.NONE)
        val running = DashboardUiState(
            scanPhase = ScanPhase.SCANNING,
            dangers = report,
            liveDangers = live,
            fixAllProgress = FixAllProgress(
                total = 2, done = 0, currentAppName = "App a",
                failed = 0, results = emptyList(),
            ),
        )
        assertEquals(
            listOf("a", "b"), running.displayedDangers.map { it.id },
        )
        val finished = running.copy(
            fixAllProgress = running.fixAllProgress!!.copy(finished = true),
        )
        assertEquals(
            listOf("a", "b", "c"), finished.displayedDangers.map { it.id },
        )
    }
}
