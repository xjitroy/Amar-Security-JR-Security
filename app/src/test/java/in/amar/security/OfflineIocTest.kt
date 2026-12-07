package `in`.amar.security
import org.junit.Test
import org.junit.Assert.*
class OfflineIocTest{
    @Test fun normalizedAndDeduplicated(){
        val h="a".repeat(64)
        assertEquals(setOf(h),parseIocHashes(h+"\n"+h.uppercase()+"\n"))
        assertEquals(setOf(h),parseIocHashes("SHA256,Package Name,Certificate,Version,App\r\n"+h+",example,cert,1,Example\r\n",true))
    }
    @Test fun rejectsMalformed(){
        for(v in listOf("","not-a-hash","a".repeat(63),"a".repeat(65))){
            assertTrue(runCatching{parseIocHashes(v)}.isFailure)
        }
        assertTrue(runCatching{parseIocHashes("wrong\n"+"a".repeat(64),true)}.isFailure)
    }
}
