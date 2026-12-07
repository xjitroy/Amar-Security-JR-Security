package `in`.amar.security

internal object FreeSpaceWipePolicy {
    const val MIB = 1024L * 1024L
    const val GIB = 1024L * MIB
    const val CHUNK = 1024 * 1024
    fun reserve(total: Long): Long = maxOf(2 * GIB, total.coerceAtLeast(0) / 20)
    fun budget(total: Long, available: Long): Long =
        (available.coerceIn(0, total.coerceAtLeast(0)) - reserve(total) - 64 * MIB).coerceAtLeast(0)
    fun nextWrite(total: Long, available: Long, remaining: Long): Int =
        minOf(CHUNK.toLong(), budget(total, available), remaining.coerceAtLeast(0)).toInt()
    fun progress(written: Long, target: Long): Int =
        if (target <= 0) 0 else ((written.coerceIn(0, target).toDouble() / target) * 100).toInt()
}
