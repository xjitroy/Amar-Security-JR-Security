package com.appcontrol.pro.ui.v2

import android.content.Context
import android.content.res.Configuration
import com.appcontrol.pro.R
import java.util.Locale
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Danger Mode / Safe List copy honesty (v2.1.4 polish,
 * Role 5 items H-2/H-17/H-18): the user-facing strings must
 * not overclaim Restore, must name the system-malware
 * exception in the confirmation warning, and must stay free
 * of jargon — in English and Bengali alike.
 */
@RunWith(RobolectricTestRunner::class)
class DangerModeCopyTest {

    private fun en(): Context = RuntimeEnvironment.getApplication()

    private fun bn(): Context {
        val config = Configuration(en().resources.configuration)
        config.setLocale(Locale("bn"))
        return en().createConfigurationContext(config)
    }

    @Test
    fun restoreWordingNeverOverclaims() {
        val body = en().getString(R.string.v214h_body)
        assertFalse(body.contains("restore everything", ignoreCase = true))
        assertTrue(body.contains("cannot be restored"))

        val note = en().getString(R.string.v214h_confirm_snapshot_note)
        assertTrue(note.contains("cannot be restored"))

        val bnBody = bn().getString(R.string.v214h_body)
        assertTrue(bnBody.contains("ফেরত আনা যাবে না"))
        val bnNote = bn().getString(R.string.v214h_confirm_snapshot_note)
        assertTrue(bnNote.contains("ফেরত আনা যাবে না"))
    }

    @Test
    fun confirmWarningNamesSystemMalwareException() {
        val warning = en().getString(R.string.v214h_confirm_warning)
        assertTrue(warning.contains("system malware"))
        assertTrue(warning.contains("disabled and blocked from the network"))

        val bnWarning = bn().getString(R.string.v214h_confirm_warning)
        assertTrue(bnWarning.contains("সিস্টেম ম্যালওয়্যার"))
        assertTrue(bnWarning.contains("সরানো যায় না"))
    }

    @Test
    fun guidanceAndCountsStayPlainLanguage() {
        val guidance = en().getString(R.string.v214h_guidance_body)
        assertFalse(guidance.contains("shell", ignoreCase = true))

        val bnGuidance = bn().getString(R.string.v214h_guidance_body)
        assertFalse(bnGuidance.contains("শেল"))

        val appOps = en().getString(R.string.v214h_count_appops)
        assertFalse(appOps.contains("app-op", ignoreCase = true))
    }

    @Test
    fun polishStringsExistInBothLanguages() {
        assertTrue(en().getString(R.string.v214h_cancel_lockdown).isNotBlank())
        assertTrue(bn().getString(R.string.v214h_cancel_lockdown).isNotBlank())
        assertTrue(en().getString(R.string.v214h_cancel_restore).isNotBlank())
        assertTrue(bn().getString(R.string.v214h_cancel_restore).isNotBlank())
        assertTrue(en().getString(R.string.v214j_cannot_keep_safe).isNotBlank())
        assertTrue(bn().getString(R.string.v214j_cannot_keep_safe).isNotBlank())
        assertTrue(en().getString(R.string.v214j_retry).isNotBlank())
        assertTrue(bn().getString(R.string.v214j_retry).isNotBlank())
    }

    /** H-12 residual: generic failure lines are localized, not English literals. */
    @Test
    fun genericFailureLinesAreLocalized() {
        val enFailed = en().getString(R.string.v214h_change_failed)
        val bnFailed = bn().getString(R.string.v214h_change_failed)
        assertTrue(enFailed.contains("could not be completed"))
        assertFalse(bnFailed.contains("could not be completed"))
        assertTrue(bnFailed.contains("যায়নি"))

        val bnUnconfirmed = bn().getString(R.string.v214h_change_unconfirmed)
        assertFalse(bnUnconfirmed.contains("could not be confirmed"))
        val bnDelete = bn().getString(R.string.v214h_delete_unconfirmed)
        assertFalse(bnDelete.contains("could not be confirmed"))
    }
}
