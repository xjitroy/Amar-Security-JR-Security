package com.appcontrol.pro.v2.data

import android.content.Context

/**
 * Persistence for battery-percent averaging (v2.1.4):
 * daily batterystats snapshots (last [KEEP_DAYS] days) and
 * battery-level samples for the no-batterystats drain
 * estimate. Encoding is pure and unit-tested; storage is
 * SharedPreferences, same pattern as the list-filter prefs.
 */
object BatterySnapshotStore {
    private const val PREFS_NAME = "amar_battery_snapshots"
    private const val KEY_DAYS = "days"
    private const val KEY_LEVELS = "levels"
    const val KEEP_DAYS: Int = 20
    private const val MAX_LEVEL_SAMPLES: Int = 200

    // -- Pure encoding -------------------------------------------------------
    // Day line: epochDay|totalMah|drainPercent|pkg:mah:fgMin:bgMin;...
    // Empty numeric fields decode as null (not measured).

    fun encodeSnapshot(snapshot: BatteryDaySnapshot): String {
        val header = listOf(
            snapshot.epochDay.toString(),
            snapshot.totalPowerMah?.toString() ?: "",
            snapshot.drainPercent?.toString() ?: "",
        ).joinToString("|")
        val entries = snapshot.perPackage.entries.joinToString(";") { (pkg, use) ->
            listOf(
                pkg,
                use.powerMah?.toString() ?: "",
                use.fgMinutes.toString(),
                use.bgMinutes.toString(),
            ).joinToString(":")
        }
        return "$header|$entries"
    }

    fun decodeSnapshot(line: String): BatteryDaySnapshot? {
        val parts = line.split("|")
        if (parts.size < 4) return null
        val epochDay = parts[0].toLongOrNull() ?: return null
        val perPackage = parts[3].split(";")
            .filter { it.isNotBlank() }
            .mapNotNull { entry ->
                val f = entry.split(":")
                if (f.size < 4) return@mapNotNull null
                val pkg = f[0].takeIf { it.isNotBlank() } ?: return@mapNotNull null
                pkg to BatteryDayUse(
                    fgMinutes = f[2].toDoubleOrNull() ?: 0.0,
                    bgMinutes = f[3].toDoubleOrNull() ?: 0.0,
                    powerMah = f[1].toDoubleOrNull(),
                )
            }.toMap()
        return BatteryDaySnapshot(
            epochDay = epochDay,
            perPackage = perPackage,
            totalPowerMah = parts[1].toDoubleOrNull(),
            drainPercent = parts[2].toDoubleOrNull(),
        )
    }

    /** Upserts [snapshot] by day, keeps the newest [KEEP_DAYS]. */
    fun upsert(
        existing: List<BatteryDaySnapshot>,
        snapshot: BatteryDaySnapshot,
    ): List<BatteryDaySnapshot> =
        (existing.filter { it.epochDay != snapshot.epochDay } + snapshot)
            .sortedBy { it.epochDay }
            .takeLast(KEEP_DAYS)

    fun encodeLevels(samples: List<BatteryLevelSample>): String =
        samples.joinToString(";") { "${it.epochMs}:${it.levelPercent}" }

    fun decodeLevels(text: String?): List<BatteryLevelSample> =
        text?.split(";")?.mapNotNull { entry ->
            val f = entry.split(":")
            if (f.size < 2) return@mapNotNull null
            val ms = f[0].toLongOrNull() ?: return@mapNotNull null
            val level = f[1].toIntOrNull() ?: return@mapNotNull null
            BatteryLevelSample(ms, level)
        } ?: emptyList()

    // -- SharedPreferences wrapper -------------------------------------------

    fun loadSnapshots(context: Context): List<BatteryDaySnapshot> = runCatching {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.getString(KEY_DAYS, null)
            ?.lineSequence()
            ?.mapNotNull { decodeSnapshot(it) }
            ?.toList()
            ?: emptyList()
    }.getOrDefault(emptyList())

    fun saveSnapshots(context: Context, snapshots: List<BatteryDaySnapshot>) {
        runCatching {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(
                    KEY_DAYS,
                    snapshots.joinToString("\n") { encodeSnapshot(it) },
                )
                .apply()
        }
    }

    fun loadLevels(context: Context): List<BatteryLevelSample> = runCatching {
        decodeLevels(
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_LEVELS, null),
        )
    }.getOrDefault(emptyList())

    /** Records a level sample (throttled by the caller), capped. */
    fun recordLevel(context: Context, sample: BatteryLevelSample) {
        runCatching {
            val updated = (loadLevels(context) + sample)
                .sortedBy { it.epochMs }
                .takeLast(MAX_LEVEL_SAMPLES)
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_LEVELS, encodeLevels(updated))
                .apply()
        }
    }
}
