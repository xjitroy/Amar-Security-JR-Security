package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class FreezeBatchTest {
    @Test fun freezeNeedsEnabledStateAndNoRecovery(){
        for(a in listOf(FreezeAction.FREEZE,FreezeAction.TEMPORARY)){
            assertTrue(canPreviewFreeze(a,0,false,false))
            assertTrue(canPreviewFreeze(a,1,false,false))
            assertFalse(canPreviewFreeze(a,3,false,false))
            assertFalse(canPreviewFreeze(a,0,true,true))
            assertFalse(canPreviewFreeze(a,null,false,false))
        }
    }
    @Test fun restoreNeedsMatchingSavedRecord(){
        assertTrue(canPreviewFreeze(FreezeAction.RESTORE,3,true,true))
        assertFalse(canPreviewFreeze(FreezeAction.RESTORE,3,false,false))
        assertFalse(canPreviewFreeze(FreezeAction.RESTORE,3,true,false))
        assertFalse(canPreviewFreeze(FreezeAction.RESTORE,null,true,true))
    }
    @Test fun batchStopsOnNonVerifiedOutcome(){
        assertEquals(setOf(FreezeStatus.VERIFIED,FreezeStatus.ALREADY),FreezeStatus.values().filter{it.canContinue}.toSet())
    }
}
