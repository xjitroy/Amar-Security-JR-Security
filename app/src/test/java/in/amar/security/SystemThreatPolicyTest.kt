package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class SystemThreatPolicyTest{
    @Test fun nativeCoreRequiresSystemEvidence(){
        assertTrue(SystemThreatPolicy.nativeCore(true,false,true,false))
        assertTrue(SystemThreatPolicy.nativeCore(true,false,false,true))
        assertFalse(SystemThreatPolicy.nativeCore(false,false,true,true))
        assertFalse(SystemThreatPolicy.nativeCore(true,true,true,true))
        assertFalse(SystemThreatPolicy.nativeCore(true,false,false,false))
    }
    @Test fun googleRoleRequiresAnchorAndExactReceiver(){
        val pkg="com.google.android.gms"
        val role=setOf("com.google.android.gms.mdm.receivers.MdmDeviceAdminReceiver")
        assertTrue(SystemThreatPolicy.knownGoogleRole(pkg,true,role))
        assertFalse(SystemThreatPolicy.knownGoogleRole(pkg,false,role))
        assertFalse(SystemThreatPolicy.knownGoogleRole(pkg,true,role+"unknown.Admin"))
        assertFalse(SystemThreatPolicy.knownGoogleRole("example.user",true,role))
    }
    @Test fun expectedLocationDoesNotHideOtherSensitiveGrants(){
        val grants=listOf("android.permission.ACCESS_BACKGROUND_LOCATION","android.permission.ACCESS_FINE_LOCATION","android.permission.CAMERA")
        assertEquals(grants,SystemThreatPolicy.reviewGrants(grants,false))
        assertEquals(grants.drop(1),SystemThreatPolicy.reviewGrants(grants,true))
    }
    @Test fun evidenceIsSeparate(){
        assertTrue(SystemThreatPolicy.malwareKey("example:offline-ioc"))
        assertTrue(SystemThreatPolicy.malwareKey("example:yara-ioc"))
        assertFalse(SystemThreatPolicy.malwareKey("example:device-admin"))
    }
}
