package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class TrustedFindingsTest{
    private val identity=TrustIdentity("example.app",10001,"a".repeat(64),123L)
    @Test fun versionAndIdentityAndDetectionBound(){
        val k="example.app:privacy"
        val token=TrustedFindings.id(identity,k,"permission A")
        assertNotEquals(token,TrustedFindings.id(identity.copy(updated=124),k,"permission A"))
        assertNotEquals(token,TrustedFindings.id(identity.copy(signer="b".repeat(64)),k,"permission A"))
        assertNotEquals(token,TrustedFindings.id(identity.copy(uid=10002),k,"permission A"))
        assertNotEquals(token,TrustedFindings.id(identity,k,"permission B"))
        assertNotEquals(token,TrustedFindings.id(identity,"example.app:yara-ioc","permission A"))
    }
    @Test fun earlyAndFinalHashEvidenceMatch(){
        val k="example.app:offline-ioc"
        val a="Exact APK SHA-256 research indicator: ESET Research. Review the evidence; not proof of abuse."
        val b="Exact APK SHA-256 research indicator: ESET Research. All admitted APK files hashed. Review source evidence; not proof of abuse."
        assertEquals(TrustedFindings.id(identity,k,a),TrustedFindings.id(identity,k,b))
        assertNotEquals(TrustedFindings.id(identity,k,b),TrustedFindings.id(identity,k,b.replace("ESET Research","ESET Research, Echap")))
    }
    @Test fun repeatedActivityAcknowledgement(){
        val k="example.app:data"
        assertEquals(TrustedFindings.id(identity,k,"200 MB"),TrustedFindings.id(identity,k,"300 MB"))
    }
}
