package id.appauditor.util

import kotlin.math.ln
import kotlin.random.Random
import kotlinx.datetime.Clock
import kotlinx.datetime.Instant
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.datetime.toLocalDateTime

fun nowMs(): Long = Clock.System.now().toEpochMilliseconds()

fun newId(): String = nowMs().toString(36) + "-" + Random.nextLong(0, Long.MAX_VALUE).toString(36)

/** FNV-1a 64-bit, dipakai untuk fingerprint temuan dan signature error. */
fun fnv64(s: String): String {
    var h = -3750763034362895579L
    for (c in s) {
        h = h xor c.code.toLong()
        h *= 1099511628211L
    }
    return h.toULong().toString(16)
}

private fun p2(n: Int) = n.toString().padStart(2, '0')

fun formatTime(ms: Long): String {
    val dt = Instant.fromEpochMilliseconds(ms).toLocalDateTime(TimeZone.currentSystemDefault())
    return "${dt.year}-${p2(dt.monthNumber)}-${p2(dt.dayOfMonth)} ${p2(dt.hour)}:${p2(dt.minute)}"
}

fun formatBytes(b: Long): String = when {
    b >= 1_048_576L -> "${(b * 10 / 1_048_576L) / 10.0} MB"
    b >= 1024L -> "${(b * 10 / 1024L) / 10.0} KB"
    else -> "$b B"
}

fun shannonEntropy(s: String): Double {
    if (s.isEmpty()) return 0.0
    val freq = HashMap<Char, Int>()
    for (c in s) freq[c] = (freq[c] ?: 0) + 1
    var e = 0.0
    for (v in freq.values) {
        val p = v.toDouble() / s.length
        e -= p * (ln(p) / ln(2.0))
    }
    return e
}

/** Parse "2024-01-31 12:00:00" / "2024-01-31T12:00:00" sebagai UTC. Null jika gagal. */
fun parseLogTimestamp(date: String, time: String): Long? = try {
    LocalDateTime.parse("${date}T$time").toInstant(TimeZone.UTC).toEpochMilliseconds()
} catch (e: Exception) {
    null
}

/** Bandingkan versi numerik "1.2.3" vs "1.10". Negatif jika a < b. */
fun compareVersions(a: String, b: String): Int {
    val pa = a.split(Regex("[^0-9]+")).filter { it.isNotEmpty() }.map { it.toLongOrNull() ?: 0L }
    val pb = b.split(Regex("[^0-9]+")).filter { it.isNotEmpty() }.map { it.toLongOrNull() ?: 0L }
    for (i in 0 until maxOf(pa.size, pb.size)) {
        val x = pa.getOrElse(i) { 0L }
        val y = pb.getOrElse(i) { 0L }
        if (x != y) return x.compareTo(y)
    }
    return 0
}
