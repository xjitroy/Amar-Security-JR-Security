package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.Parsers
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Audit B8: many pm/cmd subcommands print Failure/Error yet exit 0.
 * Write paths must treat those markers as failure.
 */
class ShellFailureMarkerTest {

    @Test
    fun failureBracketWithExitZeroIsFailure() {
        val reason = Parsers.writeFailureReason(
            stdout = "Failure [DELETE_FAILED_INTERNAL_ERROR]",
            stderr = "",
            exitCode = 0,
            timedOut = false,
        )
        assertNotNull(reason)
        // v2.1.4: plain wording, never the raw shell excerpt.
        assertTrue(reason!!.contains("could not delete", ignoreCase = true))
    }

    @Test
    fun errorPrefixWithExitZeroIsFailure() {
        val reason = Parsers.writeFailureReason(
            stdout = "",
            stderr = "Error: Unknown permission: android.permission.POST_NOTIFICATIONS",
            exitCode = 0,
            timedOut = false,
        )
        assertNotNull(reason)
    }

    @Test
    fun exceptionTraceIsFailure() {
        val reason = Parsers.writeFailureReason(
            stdout = "Exception occurred while executing 'revoke':\njava.lang.SecurityException: ...",
            stderr = "",
            exitCode = 0,
            timedOut = false,
        )
        assertNotNull(reason)
    }

    @Test
    fun successOutputIsNotFailure() {
        assertNull(
            Parsers.writeFailureReason("Success", "", exitCode = 0, timedOut = false),
        )
        assertNull(
            Parsers.writeFailureReason(
                "Package com.example new state: disabled-user",
                "",
                exitCode = 0,
                timedOut = false,
            ),
        )
        assertNull(
            Parsers.writeFailureReason("", "", exitCode = 0, timedOut = false),
        )
    }

    @Test
    fun nonzeroExitIsFailureWithExcerpt() {
        val reason = Parsers.writeFailureReason(
            stdout = "",
            stderr = "cmd: Failure calling service appops",
            exitCode = 1,
            timedOut = false,
        )
        assertNotNull(reason)
    }

    @Test
    fun timeoutIsFailure() {
        val reason = Parsers.writeFailureReason("", "", exitCode = -1, timedOut = true)
        assertNotNull(reason)
        assertTrue(reason!!.contains("timed out", ignoreCase = true))
    }

    @Test
    fun nonzeroExitWithoutOutputStillFails() {
        val reason = Parsers.writeFailureReason("", "", exitCode = 255, timedOut = false)
        assertNotNull(reason)
        // v2.1.4: plain wording, no raw exit codes for the user.
        assertTrue(reason!!.contains("problem", ignoreCase = true))
    }
}
