package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class VirusTotalReportsTest{
    @Test fun unknownIsNotClean(){assertEquals(VtState.UNKNOWN,vtState(0,0,0));assertEquals(VtState.UNKNOWN,vtState(-1,0,0))}
    @Test fun engineEvidence(){assertEquals(VtState.DETECTED,vtState(1,0,30));assertEquals(VtState.DETECTED,vtState(0,1,30));assertEquals(VtState.NO_DETECTIONS,vtState(0,0,30))}
    @Test fun hashesStrict(){assertTrue(validVtHash("a".repeat(64)));assertFalse(validVtHash("a".repeat(63)));assertFalse(validVtHash("../"+"a".repeat(61)))}
}
