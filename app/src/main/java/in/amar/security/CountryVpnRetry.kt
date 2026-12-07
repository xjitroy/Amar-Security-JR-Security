package `in`.amar.security

internal enum class VpnCountry(val label:String) { CANADA("Canada"), INDIA("India"), USA("United States") }

/** One shuffled round, no repeats until every candidate in the selected country is tried. */
internal class CountryVpnRetry<T>(private val candidates:List<T>, private val shuffle:(List<T>)->List<T> = {it.shuffled()}) {
    private var round = emptyList<T>()
    private var position = 0
    private var last:T? = null
    private var failures = 0
    fun next():T? {
        if(candidates.isEmpty()) return null
        if(position >= round.size) {
            val next=shuffle(candidates.distinct())
            round=if(next.size>1 && next.first()==last) next.drop(1)+next.first() else next
            position=0
        }
        return round[position++].also{last=it}
    }
    fun failureDelayMs():Long {
        failures=(failures+1).coerceAtMost(6)
        return (1000L shl failures).coerceAtMost(30_000L)
    }
    fun connected(){failures=0}
}
