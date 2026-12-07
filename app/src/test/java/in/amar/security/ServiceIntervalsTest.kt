package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class ServiceIntervalsTest{
    @Test fun overlapsNotDoubleCounted(){
        val l=ServiceIntervals(0,100)
        l.event("a","one",10,true);l.event("a","two",20,true)
        l.event("a","one",30,false);l.event("a","two",40,false)
        assertEquals(30L,l.totals()["a"])
    }
    @Test fun missingEndsAndStartsAreNotGuessed(){
        val l=ServiceIntervals(10,100)
        l.event("a","one",20,false);l.event("a","two",30,true)
        l.event("b","one",0,true);l.event("b","one",50,false)
        assertTrue(l.totals().isEmpty())
    }
}
