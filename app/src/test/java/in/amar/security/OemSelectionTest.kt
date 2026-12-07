package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test
class OemSelectionTest {
    private fun app(name:String,updated:Long=1,signature:String?="sig",uid:Int=10001)=
        AppEntry(name,name,uid,false,true,35,"1",emptyList(),emptySet(),null,null,signature,true,null,0,updated)
    @Test fun selectAcrossFiltersAndClearOnlyVisible(){
        val a=app("a");val b=app("b")
        val both=OemSelection().set(listOf(a),true).set(listOf(b),true)
        assertTrue(both.contains(a));assertTrue(both.contains(b))
        val remaining=both.set(listOf(a),false)
        assertFalse(remaining.contains(a));assertTrue(remaining.contains(b))
    }
    @Test fun unknownAndChangedIdentityAreNotSelected(){
        val a=app("a");val unknown=app("b",signature=null)
        val selection=OemSelection().set(listOf(a,unknown),true)
        assertFalse(selection.contains(unknown))
        assertFalse(selection.contains(app("a",updated=2)))
        assertFalse(selection.contains(app("a",signature="other")))
        assertFalse(selection.contains(app("a",uid=10002)))
        val refreshed=selection.retainMatching(listOf(app("a",updated=2)))
        assertFalse(refreshed.contains(a))
    }
}
