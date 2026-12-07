package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test
class OemAutostartRoutesTest {
    @Test fun vivoAndIqooUseOnlyStartupCandidates(){
        val routes=autostartRoutes("VIVO","iQOO")
        assertEquals(2,routes.size)
        assertEquals("com.vivo.permissionmanager",routes.first().pkg)
        assertTrue(routes.none{it.activity.contains("WhiteList")})
    }
    @Test fun unknownAndSimilarBrandNamesHaveNoCandidates(){
        assertTrue(autostartRoutes("Google","Pixel").isEmpty())
        assertTrue(autostartRoutes("notvivo","other").isEmpty())
    }
    @Test fun knownBrandVariants(){
        assertEquals("com.miui.securitycenter",autostartRoutes(" Xiaomi ","POCO").single().pkg)
        assertEquals(3,autostartRoutes("OPPO","realme").size)
    }

    @Test fun importantAppsAreFlagged(){
        assertTrue(autostartWarning("com.whatsapp",null,false))
        assertTrue(autostartWarning("org.telegram.messenger",null,false))
        assertTrue(autostartWarning("custom.sms",null,false,setOf("custom.sms")))
        assertTrue(autostartWarning("system.app",null,true))
        assertTrue(autostartWarning("other","Protected role",false))
        assertFalse(autostartWarning("ordinary.game",null,false))
    }
}
