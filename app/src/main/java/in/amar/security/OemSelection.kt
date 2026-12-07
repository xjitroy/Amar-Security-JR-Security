package `in`.amar.security

/** Selection survives filtering, not package replacement. No state is persisted. */
internal data class OemIdentity(val packageName:String,val uid:Int,val signature:String,val updated:Long)
internal fun oemIdentity(app:AppEntry):OemIdentity? =
    app.signatureSha256?.let{OemIdentity(app.packageName,app.uid,it,app.lastUpdated)}
internal class OemSelection(private val identities:Set<OemIdentity> = emptySet()){
    fun contains(app:AppEntry):Boolean=oemIdentity(app)?.let{it in identities}==true
    fun set(apps:List<AppEntry>,selected:Boolean):OemSelection{
        val packages=apps.map{it.packageName}.toSet()
        val remaining=identities.filterNot{it.packageName in packages}.toSet()
        return OemSelection(if(selected)remaining+apps.mapNotNull(::oemIdentity) else remaining)
    }
    fun retainMatching(inventory:List<AppEntry>):OemSelection =
        OemSelection(identities.intersect(inventory.mapNotNull(::oemIdentity).toSet()))
}
