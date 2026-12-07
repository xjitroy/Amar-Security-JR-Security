package `in`.amar.security

/** Optional, session-local socket observations. No source port, packet body or disk persistence. */
internal data class UdpEndpointObservation(
    val address:String,val port:Int,val firstSeen:Long,val lastSeen:Long,
    val sent:Long,val replies:Long
)
internal class UdpEndpointLedger(private val capacity:Int=64) {
    init { require(capacity in 1..64) }
    private data class Key(val address:String,val port:Int)
    private val entries=linkedMapOf<Key,UdpEndpointObservation>()
    var overflow=false
        private set
    fun record(address:String,port:Int,now:Long,reply:Boolean) {
        require(port in 1..65535 && now>=0)
        val key=Key(address,port)
        val old=entries[key]
        if(old==null && entries.size>=capacity){overflow=true;return}
        val previous=old ?: UdpEndpointObservation(address,port,now,now,0,0)
        fun increment(n:Long)=if(n==Long.MAX_VALUE)n else n+1
        entries[key]=previous.copy(lastSeen=maxOf(now,previous.lastSeen),
            sent=if(reply)previous.sent else increment(previous.sent),
            replies=if(reply)increment(previous.replies) else previous.replies)
    }
    fun snapshot():List<UdpEndpointObservation> = entries.values.sortedByDescending{it.lastSeen}
    fun clear(){entries.clear();overflow=false}
}
