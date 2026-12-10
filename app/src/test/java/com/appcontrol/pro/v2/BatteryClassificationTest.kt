package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.Parsers
import com.appcontrol.pro.v2.domain.AppOpMode
import com.appcontrol.pro.v2.domain.BatteryMode
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Classification order (feasibility §3): RUN_ANY ignore → DISABLE;
 * whitelisted → ALWAYS_ALLOW; otherwise SMART. Bucket never decides.
 */
class BatteryClassificationTest {

    @Test
    fun runAnyIgnoreIsDisable() {
        assertEquals(
            BatteryMode.DISABLE,
            Parsers.classifyBatteryMode(AppOpMode.IGNORE, AppOpMode.IGNORE, whitelisted = false),
        )
    }

    @Test
    fun runAnyIgnoreBeatsWhitelist() {
        // Restriction wins even if a stale whitelist entry remains.
        assertEquals(
            BatteryMode.DISABLE,
            Parsers.classifyBatteryMode(AppOpMode.IGNORE, AppOpMode.DEFAULT, whitelisted = true),
        )
    }

    @Test
    fun runAnyDenyIsDisable() {
        assertEquals(
            BatteryMode.DISABLE,
            Parsers.classifyBatteryMode(AppOpMode.DENY, AppOpMode.DEFAULT, whitelisted = false),
        )
    }

    @Test
    fun whitelistedIsAlwaysAllow() {
        assertEquals(
            BatteryMode.ALWAYS_ALLOW,
            Parsers.classifyBatteryMode(AppOpMode.ALLOW, AppOpMode.ALLOW, whitelisted = true),
        )
        assertEquals(
            BatteryMode.ALWAYS_ALLOW,
            Parsers.classifyBatteryMode(AppOpMode.DEFAULT, AppOpMode.DEFAULT, whitelisted = true),
        )
    }

    @Test
    fun defaultNotWhitelistedIsSmart() {
        assertEquals(
            BatteryMode.SMART,
            Parsers.classifyBatteryMode(AppOpMode.DEFAULT, AppOpMode.DEFAULT, whitelisted = false),
        )
    }

    @Test
    fun allowNotWhitelistedIsSmart() {
        // Explicit allow without the Doze exemption is still system-managed.
        assertEquals(
            BatteryMode.SMART,
            Parsers.classifyBatteryMode(AppOpMode.ALLOW, AppOpMode.ALLOW, whitelisted = false),
        )
    }

    @Test
    fun preOStyleRunInIgnoreIsDisable() {
        // Pre-O-target apps: RUN_IN_BACKGROUND ignore with RUN_ANY still default.
        assertEquals(
            BatteryMode.DISABLE,
            Parsers.classifyBatteryMode(AppOpMode.DEFAULT, AppOpMode.IGNORE, whitelisted = false),
        )
    }

    @Test
    fun runInIgnoreDoesNotOverrideRunAnyAllow() {
        assertEquals(
            BatteryMode.SMART,
            Parsers.classifyBatteryMode(AppOpMode.ALLOW, AppOpMode.IGNORE, whitelisted = false),
        )
    }

    @Test
    fun foregroundModeIsSmart() {
        assertEquals(
            BatteryMode.SMART,
            Parsers.classifyBatteryMode(AppOpMode.FOREGROUND, AppOpMode.DEFAULT, whitelisted = false),
        )
    }
}
