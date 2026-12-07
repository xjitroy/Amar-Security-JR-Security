package `in`.amar.security
import org.junit.Test
import org.junit.Assert.*
class OfflineIocTest{
    @Test fun normalizedAndDeduplicated(){
        val h="a".repeat(64)
        assertEquals(setOf(h),parseIocHashes(h+"\n"+h.uppercase()+"\n"))
        assertEquals(setOf(h),parseIocHashes("SHA256,Package Name,Certificate,Version,App\r\n"+h+",example,cert,1,Example\r\n",true))
    }
    @Test fun positiveEvidenceFromReadableSubset(){
        val a="a".repeat(64);val b="b".repeat(64);val other="c".repeat(64)
        val db=mapOf(a to 1,b to 6)
        assertEquals(1,offlineMatchBits(listOf(a),db))
        assertEquals(7,offlineMatchBits(listOf(a,b,other),db))
        assertEquals(0,offlineMatchBits(listOf(other),db))
    }
    @Test fun rejectsMalformed(){
        for(v in listOf("","not-a-hash","a".repeat(63),"a".repeat(65))){
            assertTrue(runCatching{parseIocHashes(v)}.isFailure)
        }
        assertTrue(runCatching{parseIocHashes("wrong\n"+"a".repeat(64),true)}.isFailure)
    }
}
