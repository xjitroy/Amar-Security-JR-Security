package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test

class FreeWireProviderTest {
    @Test fun officialHttpsOnly(){
        assertTrue(FreeWireProvider.providerUrl("https://www.vpnbook.com/freevpn/wireguard-vpn"))
        assertFalse(FreeWireProvider.providerUrl("http://www.vpnbook.com/freevpn/wireguard-vpn"))
        assertFalse(FreeWireProvider.providerUrl("https://www.vpnbook.com.evil.example/config"))
        assertFalse(FreeWireProvider.providerUrl("https://www.vpnbook.com@evil.example/config"))
        assertFalse(FreeWireProvider.providerUrl("https://www.vpnbook.com:8443/config"))
        assertFalse(FreeWireProvider.providerUrl("blob:https://www.vpnbook.com/key"))
    }
    @Test fun countryNeverFallsBack(){
        assertTrue(FreeWireProvider.listed(VpnCountry.CANADA))
        assertTrue(FreeWireProvider.endpointAllowed(VpnCountry.CANADA,"ca149.vpnbook.com"))
        assertFalse(FreeWireProvider.endpointAllowed(VpnCountry.CANADA,"us16.vpnbook.com"))
        assertFalse(FreeWireProvider.listed(VpnCountry.INDIA))
        assertFalse(FreeWireProvider.endpointAllowed(VpnCountry.CANADA,"ca149.vpnbook.com.evil.example"))
    }
}
