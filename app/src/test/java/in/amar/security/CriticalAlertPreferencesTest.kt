package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class CriticalAlertPreferencesTest{
    @Test fun onlyImportantEvidence(){
        assertTrue(CriticalAlertPreferences.eligible("app:offline-ioc"))
        assertTrue(CriticalAlertPreferences.eligible("app:yara-ioc"))
        assertTrue(CriticalAlertPreferences.eligible("network:indicator:domain:example.test"))
        assertFalse(CriticalAlertPreferences.eligible("network:country:CN:123:CN"))
        assertFalse(CriticalAlertPreferences.eligible("lock"))
        assertFalse(CriticalAlertPreferences.eligible("app:battery"))
    }
}
