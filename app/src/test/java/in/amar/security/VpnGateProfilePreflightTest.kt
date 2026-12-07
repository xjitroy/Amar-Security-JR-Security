package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class VpnGateProfilePreflightTest{
    private val base="client\ndev tun\nproto udp\nremote 192.0.2.1 1194\nremote-cert-tls server\n<ca>\nTEST FIXTURE ONLY\n</ca>\n"
    @Test fun structuralOnly(){
        assertEquals(GateProfileMetadata("UDP",1194),VpnGateProfilePreflight.inspectText(base,"192.0.2.1","vpn1.opengw.net"))
        assertNull(VpnGateProfilePreflight.inspectText(base,"192.0.2.2","vpn1.opengw.net"))
        assertNull(VpnGateProfilePreflight.inspectText(base+"up /tmp/hook\n","192.0.2.1","vpn1.opengw.net"))
        assertNull(VpnGateProfilePreflight.inspectText(base+"compress lzo\n","192.0.2.1","vpn1.opengw.net"))
        assertNull(VpnGateProfilePreflight.inspectText(base+"remote evil.example 443\n","192.0.2.1","vpn1.opengw.net"))
        assertNull(VpnGateProfilePreflight.inspectText(base.replace("</ca>",""),"192.0.2.1","vpn1.opengw.net"))
        assertNull(VpnGateProfilePreflight.inspectText(base+"auth-user-pass secret.txt\n","192.0.2.1","vpn1.opengw.net"))
    }
}
