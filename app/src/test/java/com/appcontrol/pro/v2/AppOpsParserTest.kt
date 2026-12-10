package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.Parsers
import com.appcontrol.pro.v2.domain.AppOpMode
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Fixtures mirror real `cmd appops get` output shapes, including the
 * `Uid mode:` lines that broke v1 readback (audit B3).
 */
class AppOpsParserTest {

    @Test
    fun plainPackageModeIgnore() {
        val out = "POST_NOTIFICATION: ignore"
        assertEquals(AppOpMode.IGNORE, Parsers.parseAppOpMode(out, "POST_NOTIFICATION"))
    }

    @Test
    fun plainPackageModeAllowWithTimingSuffix() {
        val out = "RUN_ANY_IN_BACKGROUND: allow; time=+2d3h4m5s678ms ago; rejectTime=+1d2h ago"
        assertEquals(AppOpMode.ALLOW, Parsers.parseAppOpMode(out, "RUN_ANY_IN_BACKGROUND"))
    }

    @Test
    fun uidModeLineOnly() {
        // The exact B3 shape: mode lives only on the Uid mode line.
        val out = "Uid mode: RUN_ANY_IN_BACKGROUND: ignore; time=+1d2h3m4s567ms ago"
        assertEquals(AppOpMode.IGNORE, Parsers.parseAppOpMode(out, "RUN_ANY_IN_BACKGROUND"))
    }

    @Test
    fun uidModeWinsOverPackageMode() {
        val out = """
            RUN_ANY_IN_BACKGROUND: allow; time=+3d ago
            Uid mode: RUN_ANY_IN_BACKGROUND: ignore; time=+1d ago
        """.trimIndent()
        assertEquals(AppOpMode.IGNORE, Parsers.parseAppOpMode(out, "RUN_ANY_IN_BACKGROUND"))
    }

    @Test
    fun uidModeAllowWinsOverPackageIgnore() {
        val out = """
            Uid mode: POST_NOTIFICATION: allow; time=+5h ago
            POST_NOTIFICATION: ignore
        """.trimIndent()
        assertEquals(AppOpMode.ALLOW, Parsers.parseAppOpMode(out, "POST_NOTIFICATION"))
    }

    @Test
    fun attributionParenthesisForm() {
        val out = "POST_NOTIFICATION (com.example.app): ignore; time=+2h ago"
        assertEquals(AppOpMode.IGNORE, Parsers.parseAppOpMode(out, "POST_NOTIFICATION"))
    }

    @Test
    fun noOperationsMeansDefault() {
        assertEquals(
            AppOpMode.DEFAULT,
            Parsers.parseAppOpMode("No operations.", "POST_NOTIFICATION"),
        )
    }

    @Test
    fun absentOpMeansDefault() {
        val out = "VIBRATE: allow; time=+1h ago"
        assertEquals(AppOpMode.DEFAULT, Parsers.parseAppOpMode(out, "POST_NOTIFICATION"))
    }

    @Test
    fun blankOutputMeansDefault() {
        assertEquals(AppOpMode.DEFAULT, Parsers.parseAppOpMode("", "RUN_ANY_IN_BACKGROUND"))
        assertEquals(AppOpMode.DEFAULT, Parsers.parseAppOpMode(null, "RUN_ANY_IN_BACKGROUND"))
    }

    @Test
    fun denyAndForegroundAndDefaultTokens() {
        assertEquals(
            AppOpMode.DENY,
            Parsers.parseAppOpMode("RUN_IN_BACKGROUND: deny", "RUN_IN_BACKGROUND"),
        )
        assertEquals(
            AppOpMode.FOREGROUND,
            Parsers.parseAppOpMode("POST_NOTIFICATION: foreground", "POST_NOTIFICATION"),
        )
        assertEquals(
            AppOpMode.DEFAULT,
            Parsers.parseAppOpMode("RUN_ANY_IN_BACKGROUND: default", "RUN_ANY_IN_BACKGROUND"),
        )
    }

    @Test
    fun doesNotMatchLongerOpName() {
        // RUN_IN_BACKGROUND must not match inside RUN_ANY_IN_BACKGROUND output.
        val out = "RUN_ANY_IN_BACKGROUND: ignore"
        assertEquals(AppOpMode.DEFAULT, Parsers.parseAppOpMode(out, "RUN_IN_BACKGROUND"))
    }

    @Test
    fun multiOpOutputPicksRequestedOp() {
        val out = """
            Uid mode: RUN_ANY_IN_BACKGROUND: ignore; time=+1d ago
            RUN_IN_BACKGROUND: allow; time=+2d ago
            POST_NOTIFICATION: allow
        """.trimIndent()
        assertEquals(AppOpMode.IGNORE, Parsers.parseAppOpMode(out, "RUN_ANY_IN_BACKGROUND"))
        assertEquals(AppOpMode.ALLOW, Parsers.parseAppOpMode(out, "RUN_IN_BACKGROUND"))
        assertEquals(AppOpMode.ALLOW, Parsers.parseAppOpMode(out, "POST_NOTIFICATION"))
    }
}
