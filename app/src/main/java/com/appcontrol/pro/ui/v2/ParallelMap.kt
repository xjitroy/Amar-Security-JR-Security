package com.appcontrol.pro.ui.v2

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/**
 * Bounded-parallel map for per-app privileged reads (v2.1.4).
 *
 * The control-list loads previously read each app's state with
 * sequential Shizuku round trips (hundreds of apps × several
 * calls), which made Notification/Background/Data/Battery lists
 * take seconds to appear. Reads are independent, so they run
 * [concurrency]-wide; result order matches input order.
 */
internal suspend fun <T, R> List<T>.mapParallel(
    concurrency: Int,
    transform: suspend (T) -> R,
): List<R> {
    if (isEmpty()) return emptyList()
    if (size == 1 || concurrency <= 1) return map { transform(it) }
    val semaphore = Semaphore(concurrency)
    return coroutineScope {
        map { item ->
            async { semaphore.withPermit { transform(item) } }
        }.awaitAll()
    }
}
