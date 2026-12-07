package `in`.amar.security

internal enum class VpnCountry(val label:String,val code:String) {
    CANADA("Canada","CA"), INDIA("India","IN"), USA("United States","US"),
    UK("United Kingdom","GB"), JAPAN("Japan","JP"), SINGAPORE("Singapore","SG"),
    GERMANY("Germany","DE"), FRANCE("France","FR"), NETHERLANDS("Netherlands","NL"),
    SWITZERLAND("Switzerland","CH"), NORWAY("Norway","NO"), POLAND("Poland","PL"),
    ROMANIA("Romania","RO"), MEXICO("Mexico","MX"), AUSTRALIA("Australia","AU"),
    SOUTH_KOREA("South Korea","KR"), BRAZIL("Brazil","BR"), UAE("United Arab Emirates","AE"),
    ITALY("Italy","IT"), SPAIN("Spain","ES"), SWEDEN("Sweden","SE"), FINLAND("Finland","FI"),
    THAILAND("Thailand","TH"), INDONESIA("Indonesia","ID"), MALAYSIA("Malaysia","MY"),
    BANGLADESH("Bangladesh","BD"), SOUTH_AFRICA("South Africa","ZA");
    val flag:String get()=code.map{String(Character.toChars(0x1F1E6+it.code-'A'.code))}.joinToString("")
    val protonFreeListed:Boolean get()=code in setOf("CA","US","JP","SG","NL","CH","NO","PL","RO","MX")
}

/** Session-local quality evidence; all candidates receive a turn, with random tie-breaking. */
internal class CountryVpnRetry<T>(candidates:List<T>, private val shuffle:(List<T>)->List<T> = {it.shuffled()}) {
    private val candidates=candidates.distinct().toList()
    private data class Quality(val successes:Int=0,val failures:Int=0,val handshakeMs:Long=0)
    private val quality=mutableMapOf<T,Quality>()
    private var round=emptyList<T>()
    private var position=0
    private var last:T?=null
    private var failures=0
    private fun score(candidate:T):Long {
        val q=quality[candidate]?:return 0L
        return q.successes*5000L-q.failures*5000L-(if(q.successes>0)q.handshakeMs/10 else 0L)
    }
    fun prioritize(measured:Map<T,Long>){
        round=WireLatencyQualification.rank(shuffle(candidates),measured)
        position=0
    }
    fun next():T? {
        if(candidates.isEmpty())return null
        if(position>=round.size){
            val next=shuffle(candidates).sortedByDescending{score(it)}
            round=if(next.size>1&&next.first()==last)next.drop(1)+next.first() else next
            position=0
        }
        return round[position++].also{last=it}
    }
    fun recordSuccess(candidate:T,handshakeMs:Long){
        if(candidate !in candidates)return
        val q=quality[candidate]?:Quality()
        val measured=handshakeMs.coerceIn(1L,60_000L)
        val avg=if(q.successes==0)measured else (q.handshakeMs*3+measured)/4
        quality[candidate]=Quality((q.successes+1).coerceAtMost(20),(q.failures-1).coerceAtLeast(0),avg)
        connected()
    }
    fun recordFailure(candidate:T){
        if(candidate !in candidates)return
        val q=quality[candidate]?:Quality()
        quality[candidate]=q.copy(successes=(q.successes-1).coerceAtLeast(0),failures=(q.failures+1).coerceAtMost(20))
    }
    fun failureDelayMs():Long {
        failures=(failures+1).coerceAtMost(6)
        return (1000L shl failures).coerceAtMost(30_000L)
    }
    fun connected(){failures=0}
}
