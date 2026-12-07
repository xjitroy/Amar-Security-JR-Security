package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class ScanCoverageTest{
    @Test fun incompleteEvidenceCannotBeCalledFullCoverage(){
        assertFalse(SimpleScanResult(100,500,emptyList(),emptyList(),499,500,500).fullyCovered)
        assertFalse(SimpleScanResult(100,500,emptyList(),emptyList(),500,499,500).fullyCovered)
        assertFalse(SimpleScanResult(100,499,emptyList(),emptyList(),500,500,500).fullyCovered)
        assertFalse(SimpleScanResult(100,500,emptyList(),emptyList()).fullyCovered)
        assertTrue(SimpleScanResult(100,500,emptyList(),emptyList(),500,500,500).fullyCovered)
    }
}
