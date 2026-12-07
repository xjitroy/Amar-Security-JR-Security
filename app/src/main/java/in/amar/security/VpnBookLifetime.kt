package `in`.amar.security

/** A local conservative age limit for newly obtained profiles, not a server
 * attestation of issuance. Paste/import age cannot be proven. */
internal object VpnBookLifetime{
    const val DAY=86400000L
    const val VALID=7*DAY
    const val WARNING=DAY
    internal fun remaining(received:Long,now:Long):Long =
        if(received<=0||now<received||now-received>=VALID)0 else VALID-(now-received)
    internal fun renewalDue(received:Long,now:Long)=remaining(received,now)<=WARNING
}
