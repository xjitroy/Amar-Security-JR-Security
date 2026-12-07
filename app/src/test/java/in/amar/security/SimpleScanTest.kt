package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class SimpleScanTest{
    @Test fun unknownNotACleanScan(){assertNull(localReviewScore(listOf(null,null),0))}
    @Test fun partialDeviceEvidenceIsNotFullScore(){assertNull(localReviewScore(listOf(true,null),0))}
    @Test fun reviewScoreBounded(){assertEquals(100,localReviewScore(listOf(true,true),0));assertEquals(81,localReviewScore(listOf(true,false),1))}
    @Test fun notificationRateNeedsObservation(){assertFalse(excessiveNotifications(100,60000));assertTrue(excessiveNotifications(20,3600000));assertFalse(excessiveNotifications(20,7200000))}
}
