package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class BulkStopOutcomeTest {
    @Test fun onlyVerifiedAndAlreadyAllowNext(){
        assertTrue(StopOutcome.fromService("STOPPED_FLAG_VERIFIED").canContinue)
        assertTrue(StopOutcome.fromService("ALREADY_STOPPED").canContinue)
        assertFalse(StopOutcome.fromService("REJECTED").canContinue)
        assertFalse(StopOutcome.fromService(null).canContinue)
        assertFalse(StopOutcome.fromService("unexpected").canContinue)
        assertFalse(StopOutcome.RECOVERY.canContinue)
    }
}
