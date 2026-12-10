package com.appcontrol.pro.v2.vpnmode

import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Nearest-country suggestions for zero-server selections (Jit
 * 7 Dec 2026 22:24 IST). When the selected country has no servers,
 * the UI offers nearest countries that DO have servers; tapping one
 * is Jit's permission to switch the lock. Nothing ever auto-connects
 * to a suggested country without that tap, and background search for
 * the originally selected country continues meanwhile.
 *
 * Ordering: blended score = centroid distance (km) + bestPing × 10,
 * deterministic tie-breaks (more servers first, then country code).
 * Only countries with servers are suggested. Pure — unit-tested.
 */
object NearestCountries {

    data class Suggestion(
        val country: CountryServers,
        val distanceKm: Int,
    )

    /** Country centroids (lat, lon) for pool + pinned countries. */
    private val CENTROIDS: Map<String, Pair<Double, Double>> = mapOf(
        "CA" to (56.13 to -106.35),
        "US" to (37.09 to -95.71),
        "IN" to (20.59 to 78.96),
        "JP" to (36.20 to 138.25),
        "KR" to (36.50 to 127.87),
        "RU" to (61.52 to 105.32),
        "TH" to (15.87 to 100.99),
        "MM" to (21.92 to 95.96),
        "RO" to (45.94 to 24.97),
        "NL" to (52.13 to 5.29),
        "AU" to (-25.27 to 133.78),
        "VN" to (14.06 to 108.28),
        "FR" to (46.23 to 2.21),
        "DE" to (51.17 to 10.45),
        "GB" to (55.38 to -3.44),
        "SG" to (1.35 to 103.82),
        "HK" to (22.32 to 114.17),
        "TW" to (23.70 to 120.96),
        "ID" to (-0.79 to 113.92),
        "PH" to (12.88 to 121.77),
        "MY" to (4.21 to 101.98),
        "CN" to (35.86 to 104.20),
        "BD" to (23.68 to 90.36),
        "PK" to (30.38 to 69.35),
        "LK" to (7.87 to 80.77),
        "NP" to (28.39 to 84.09),
        "KH" to (12.57 to 104.99),
        "LA" to (19.86 to 102.50),
        "MN" to (46.86 to 103.85),
        "KZ" to (48.02 to 66.92),
        "UZ" to (41.38 to 64.59),
        "IR" to (32.43 to 53.69),
        "TR" to (38.96 to 35.24),
        "AE" to (24.23 to 53.85),
        "SA" to (23.89 to 45.08),
        "IL" to (31.05 to 34.85),
        "EG" to (26.82 to 30.80),
        "ZA" to (-30.56 to 22.94),
        "NG" to (9.08 to 8.68),
        "KE" to (-0.02 to 37.91),
        "BR" to (-14.24 to -51.93),
        "MX" to (23.63 to -102.55),
        "AR" to (-38.42 to -63.62),
        "CL" to (-35.68 to -71.54),
        "CO" to (4.57 to -74.30),
        "PE" to (-9.19 to -75.02),
        "ES" to (40.46 to -3.75),
        "IT" to (41.87 to 12.57),
        "SE" to (60.13 to 18.64),
        "NO" to (60.47 to 8.47),
        "CH" to (46.82 to 8.23),
        "AT" to (47.52 to 14.55),
        "PL" to (51.92 to 19.15),
        "CZ" to (49.82 to 15.47),
        "UA" to (48.38 to 31.17),
        "GR" to (39.07 to 21.82),
        "PT" to (39.40 to -8.22),
        "BE" to (50.50 to 4.47),
        "DK" to (56.26 to 9.50),
        "FI" to (61.92 to 25.75),
        "IE" to (53.41 to -8.24),
        "HU" to (47.16 to 19.50),
        "BG" to (42.73 to 25.49),
        "HR" to (45.10 to 15.20),
        "LT" to (55.17 to 23.88),
        "LV" to (56.88 to 24.60),
        "EE" to (58.60 to 25.01),
        "NZ" to (-40.90 to 174.89),
    )

    /** Great-circle distance in km; null when either centroid is unknown. */
    fun distanceKm(fromCode: String, toCode: String): Int? {
        val from = CENTROIDS[fromCode.uppercase()] ?: return null
        val to = CENTROIDS[toCode.uppercase()] ?: return null
        return haversineKm(from, to)
    }

    private fun haversineKm(a: Pair<Double, Double>, b: Pair<Double, Double>): Int {
        val earthKm = 6371.0
        val dLat = Math.toRadians(b.first - a.first)
        val dLon = Math.toRadians(b.second - a.second)
        val lat1 = Math.toRadians(a.first)
        val lat2 = Math.toRadians(b.first)
        val h = sin(dLat / 2) * sin(dLat / 2) +
            cos(lat1) * cos(lat2) * sin(dLon / 2) * sin(dLon / 2)
        return (2 * earthKm * atan2(sqrt(h), sqrt(1 - h))).toInt()
    }

    /**
     * Up to [limit] nearest countries with servers, nearest first.
     * The selected country itself is never suggested (it has zero
     * servers by definition of this state).
     */
    fun suggest(
        selectedCode: String,
        countries: List<CountryServers>,
        limit: Int = 3,
    ): List<Suggestion> {
        val selected = selectedCode.uppercase()
        return countries
            .filter { it.code != selected && it.available }
            .map { country ->
                val distance = distanceKm(selected, country.code) ?: UNKNOWN_DISTANCE_KM
                Suggestion(country, distance)
            }
            .sortedWith(
                compareBy<Suggestion> { blendedScore(it) }
                    .thenByDescending { it.country.count }
                    .thenBy { it.country.code },
            )
            .take(limit)
    }

    /** Distance dominates; measured best ping refines (10 km per ms). */
    fun blendedScore(suggestion: Suggestion): Int =
        suggestion.distanceKm + (suggestion.country.bestPingMs ?: DEFAULT_PING_MS) * 10

    const val UNKNOWN_DISTANCE_KM: Int = 20_000
    const val DEFAULT_PING_MS: Int = 300
}
