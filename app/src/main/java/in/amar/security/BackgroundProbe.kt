package `in`.amar.security

import org.amar.security.ipc.IBackgroundProbe
import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Process
import java.io.ByteArrayOutputStream
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku

/** Explicitly authorized, local, read-only Shizuku user service. No arbitrary shell command. */
class BackgroundProbeService(context: Context) : IBackgroundProbe.Stub() {
    private val appUid = context.applicationInfo.uid
    override fun readBackground(packageName: String): String? {
        if (Binder.getCallingUid() != appUid || Process.myUid() != 2000 || appUid / 100000 != 0) return null
        if (packageName.length !in 1..255 || !packageName.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*"))) return null
        return runCatching {
            val proc = ProcessBuilder("/system/bin/cmd", "appops", "get", "--user", "0",
                packageName, "RUN_ANY_IN_BACKGROUND").redirectErrorStream(true).start()
            try {
                val task = FutureTask<String?> {
                    proc.inputStream.use { input ->
                        val out = ByteArrayOutputStream()
                        val buffer = ByteArray(1024)
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            if (out.size() + n > 8192) return@FutureTask null
                            out.write(buffer, 0, n)
                        }
                        out.toString(Charsets.UTF_8.name())
                    }
                }
                Thread(task, "appops-read").apply { isDaemon = true }.start()
                if (!proc.waitFor(4, TimeUnit.SECONDS) || proc.exitValue() != 0) null
                else task.get(1, TimeUnit.SECONDS)
            } finally {
                proc.destroyForcibly()
            }
        }.getOrNull()
    }
    override fun destroy() {
        if (Binder.getCallingUid() == appUid || Binder.getCallingUid() == 2000 || Binder.getCallingUid() == 0) {
            kotlin.system.exitProcess(0)
        }
    }
}

internal suspend fun probeBackground(context: Context, app: AppEntry): String {
    if (Process.myUid() / 100000 != 0 || !currentUser(app.uid)) return "Other user/profile not supported"
    if (ShizukuSetup.state(context) != ShizukuState.READY) return "Start and authorize Shizuku first"
    val ready = runCatching { Shizuku.getUid() == 2000 && Shizuku.getVersion() >= 13 }.getOrDefault(false)
    if (!ready) return "ADB Shizuku v13+ required"
    val result = CompletableDeferred<IBackgroundProbe?>()
    val args = Shizuku.UserServiceArgs(ComponentName(context, BackgroundProbeService::class.java))
        .daemon(false).processNameSuffix("background_probe").tag("background_probe").version(1)
    val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            result.complete(IBackgroundProbe.Stub.asInterface(binder))
        }
        override fun onServiceDisconnected(name: ComponentName) { result.complete(null) }
    }
    return try {
        Shizuku.bindUserService(args, connection)
        val service = withTimeoutOrNull(8000) { result.await() } ?: return "Shizuku read service unavailable"
        val raw = withContext(Dispatchers.IO) { service.readBackground(app.packageName) }
        raw?.let(NativeCore::backgroundEvidence) ?: "Background AppOps unavailable or unrecognized"
    } catch (cancelled: kotlinx.coroutines.CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        "Background AppOps read failed"
    } finally {
        runCatching { Shizuku.unbindUserService(args, connection, true) }
    }
}
