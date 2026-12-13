package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.resume

/**
 * java.net operations do not reliably honor thread interruption. Detach the
 * caller at cancellation, and close the live resource on IO, never on Main.
 * Every operation must also set native socket timeouts for eventual cleanup.
 */
internal suspend fun <T> cancellableNetworkIo(
    operation: (registerCleanup: (() -> Unit) -> Boolean) -> T?,
): T? = suspendCancellableCoroutine { continuation ->
    val cleanup = AtomicReference<(() -> Unit)?>(null)
    continuation.invokeOnCancellation {
        cleanup.getAndSet(null)?.let { close ->
            Dispatchers.IO.dispatch(EmptyCoroutineContext) { runCatching { close() } }
        }
    }
    Dispatchers.IO.dispatch(EmptyCoroutineContext) {
        if (!continuation.isActive) return@dispatch
        try {
            val result = operation { close ->
                cleanup.set(close)
                continuation.isActive.also { active ->
                    if (!active) cleanup.getAndSet(null)?.invoke()
                }
            }
            continuation.resume(result)
        } catch (_: Exception) {
            continuation.resume(null)
        } finally {
            cleanup.getAndSet(null)?.let { runCatching { it() } }
        }
    }
}

/** Catalog reads can outlive a UI attempt, but never keep a cancelled owner waiting. */
internal suspend fun fetchCatalogText(url: String, enrollCredential: Boolean = false): String? =
    withTimeoutOrNull(35_000L) {
        cancellableNetworkIo { cleanup ->
            val conn = URI.create(url).toURL().openConnection() as HttpURLConnection
            if (!cleanup { conn.disconnect() }) return@cancellableNetworkIo null
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.requestMethod = if (enrollCredential) "POST" else "GET"
            conn.setRequestProperty("User-Agent", "AmarSecurity/2.1 (Android)")
            conn.useCaches = false
            if (enrollCredential) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/x-pem-file")
                conn.outputStream.use { it.write(ByteArray(0)) }
            }
            if (conn.responseCode != HttpURLConnection.HTTP_OK) return@cancellableNetworkIo null
            conn.inputStream.bufferedReader().use { it.readText() }
        }
    }
