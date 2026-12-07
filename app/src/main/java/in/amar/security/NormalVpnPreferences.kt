package `in`.amar.security
import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Monitoring is independent from authenticated encryption and firewall policy. */
internal object NormalVpnPreferences{
    private val mutable=MutableStateFlow(true)
    val monitoring=mutable.asStateFlow()
    private fun prefs(c:Context)=c.getSharedPreferences("normal-vpn-preferences",Context.MODE_PRIVATE)
    @Synchronized fun load(c:Context){mutable.value=prefs(c).getBoolean("monitoring",true)}
    @Synchronized fun setMonitoring(c:Context,value:Boolean){
        prefs(c).edit().putBoolean("monitoring",value).apply()
        mutable.value=value
    }
}
