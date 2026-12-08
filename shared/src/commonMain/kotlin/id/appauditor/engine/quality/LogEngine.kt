package id.appauditor.engine.quality

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.util.fnv64
import id.appauditor.util.newId
import id.appauditor.util.parseLogTimestamp
import id.appauditor.vfs.FileTypes
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/** Parser log (Java/Kotlin/Android logcat/Python) → kelompok error + akar masalah + rekomendasi. */
class LogEngine : AuditEngine {
    override val id = "LOG"
    override val displayName = "Analisis Log Runtime"

    private class Acc(val type: String, val message: String, val stack: String, val source: String) {
        var count = 0
        var first: Long? = null
        var last: Long? = null
    }

    private val exceptionRe = Regex("""(?:^|[\s:(\[])((?:[a-z_][\w]*\.)+[A-Z][\w$]*(?:Exception|Error|Throwable))\b:?\s?(.*)$""")
    private val frameRe = Regex("""^\s+at\s+(.+)$""")
    private val causedRe = Regex("""^Caused by:\s*(.+)$""")
    private val pyStart = Regex("""^Traceback \(most recent call last\):""")
    private val pyEnd = Regex("""^([A-Za-z_.]*(?:Error|Exception|Interrupt|Exit))(?::\s*(.*))?$""")
    private val anrRe = Regex("""ANR in (\S+)""")
    private val genericRe = Regex("""\b(ERROR|FATAL|SEVERE|CRITICAL)\b[:\]\s-]+(.{5,})$""")
    private val tsRe = Regex("""^\[?(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})""")

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val provider = ctx.logSource ?: ctx.source
        val pool = if (ctx.logSource != null) ctx.logEntries else ctx.entries
        val files = pool.filter { it.extension in FileTypes.logs && it.size <= ctx.config.maxLogBytes }
        if (files.isEmpty()) {
            emit(EngineEvent.Note("Tidak ada file log (.log/.trace/.crash) yang ditemukan."))
            emit(EngineEvent.Progress(100))
            return@flow
        }
        val groups = LinkedHashMap<String, Acc>()

        files.forEachIndexed { fi, entry ->
            currentCoroutineContext().ensureActive()
            var ts: Long? = null
            var pType: String? = null
            var pMsg = ""
            var pTs: Long? = null
            val frames = ArrayList<String>()
            var inPy = false

            fun finalize() {
                val t = pType ?: return
                val top = frames.firstOrNull { !it.startsWith("Caused by") }?.replace(Regex("""\(.*\)"""), "")?.replace(Regex(""",? line \d+"""), "") ?: ""
                val key = fnv64("$t|$top")
                val acc = groups.getOrPut(key) {
                    if (groups.size >= MAX_GROUPS) return@getOrPut Acc(t, pMsg, "", entry.path)
                    Acc(t, pMsg.take(300), frames.take(8).joinToString("\n"), entry.path)
                }
                acc.count++
                if (pTs != null) {
                    acc.first = minOf(acc.first ?: pTs!!, pTs!!)
                    acc.last = maxOf(acc.last ?: pTs!!, pTs!!)
                }
                pType = null; frames.clear(); inPy = false
            }

            val src = provider.open(entry)
            try {
                var guard = 0
                while (true) {
                    val raw = src.readUtf8Line() ?: break
                    if (++guard % 5000 == 0) currentCoroutineContext().ensureActive()
                    val line = if (raw.length > 2000) raw.substring(0, 2000) else raw
                    tsRe.find(line)?.let { ts = parseLogTimestamp(it.groupValues[1], it.groupValues[2]) }

                    if (pType != null) {
                        if (frameRe.containsMatchIn(line)) { if (frames.size < 12) frames.add(frameRe.find(line)!!.groupValues[1]); continue }
                        val cm = causedRe.find(line)
                        if (cm != null) { if (frames.size < 12) frames.add("Caused by: ${cm.groupValues[1]}"); continue }
                        if (inPy && line.startsWith("  ")) { if (frames.size < 12) frames.add(line.trim()); continue }
                        if (inPy) {
                            val m = pyEnd.find(line.trim())
                            if (m != null) { pType = m.groupValues[1]; pMsg = m.groupValues[2] }
                            finalize()
                            continue
                        }
                        if (line.trimStart().startsWith("...")) continue
                        finalize()
                    }

                    if (pyStart.containsMatchIn(line.trim())) { pType = "PythonTraceback"; pMsg = ""; pTs = ts; inPy = true; continue }
                    anrRe.find(line)?.let { pType = "ANR"; pMsg = "Application Not Responding in ${it.groupValues[1]}"; pTs = ts; return@let }
                    if (pType != null) continue
                    val ex = exceptionRe.find(line)
                    if (ex != null) { pType = ex.groupValues[1]; pMsg = ex.groupValues[2]; pTs = ts; continue }
                    val g = genericRe.find(line)
                    if (g != null) {
                        pType = "LogError:${g.groupValues[1]}"
                        pMsg = g.groupValues[2].replace(Regex("""\d+"""), "#").take(200)
                        pTs = ts
                        finalize()
                    }
                }
                finalize()
            } finally {
                src.close()
            }
            emit(EngineEvent.Progress(((fi + 1) * 100) / files.size, entry.path))
        }

        for ((key, acc) in groups.entries.sortedByDescending { it.value.count }.take(300)) {
            val (cause, rec) = hint(acc.type)
            emit(EngineEvent.ErrorGroupFound(ErrorGroup(
                id = newId(), scanJobId = ctx.scanJobId, signatureHash = key, exceptionType = acc.type,
                messageSample = acc.message.ifBlank { "(tanpa pesan)" }, stackSample = acc.stack.ifBlank { null },
                sourceLog = acc.source, occurrenceCount = acc.count, firstSeen = acc.first, lastSeen = acc.last,
                severity = severityFor(acc.type, acc.count), rootCause = cause, recommendation = rec
            )))
        }
        emit(EngineEvent.Progress(100))
    }

    private fun severityFor(type: String, count: Int): Severity {
        val simple = type.substringAfterLast('.')
        val base = when {
            simple in setOf("OutOfMemoryError", "StackOverflowError", "ANR") || type.contains("FATAL") -> Severity.CRITICAL
            simple.contains("NullPointer") || simple.contains("IllegalState") || simple.contains("ClassCast") ||
                simple.contains("IndexOutOfBounds") || simple.contains("ConcurrentModification") || simple.contains("SQLite") -> Severity.HIGH
            simple.contains("Timeout") || simple.contains("IOException") || simple.contains("Connect") || simple.contains("UnknownHost") -> Severity.MEDIUM
            else -> Severity.LOW
        }
        return when {
            count >= 100 -> bump(base, 2)
            count >= 20 -> bump(base, 1)
            else -> base
        }
    }

    private fun bump(s: Severity, steps: Int): Severity =
        Severity.entries[maxOf(0, s.ordinal - steps)]

    private fun hint(type: String): Pair<String, String> {
        val t = type.substringAfterLast('.')
        return when {
            t.contains("NullPointer") -> "Objek null diakses tanpa pemeriksaan, biasanya data belum siap atau lifecycle tidak sinkron." to "Tambahkan null-safety (?., requireNotNull), validasi data dari API/DB, dan cek lifecycle sebelum mengakses view."
            t == "OutOfMemoryError" -> "Heap habis: bitmap besar, cache tanpa batas, atau referensi yang bocor." to "Perkecil/sampling bitmap, gunakan library gambar ber-cache, perbaiki leak (LeakCanary), batasi ukuran cache."
            t == "StackOverflowError" -> "Rekursi tanpa kondisi berhenti atau siklus pemanggilan." to "Periksa basis rekursi, ubah menjadi iteratif, atau putus siklus pemanggilan."
            t.contains("ConcurrentModification") -> "Koleksi dimodifikasi saat diiterasi atau diakses lintas thread." to "Iterasi pada salinan, gunakan iterator.remove / koleksi thread-safe, atau serialisasikan akses."
            t.contains("IndexOutOfBounds") || t == "ArrayIndexOutOfBoundsException" -> "Indeks melebihi ukuran koleksi." to "Validasi ukuran sebelum akses; gunakan getOrNull/firstOrNull."
            t.contains("ClassCast") -> "Cast ke tipe yang salah." to "Gunakan is/as? dan periksa tipe sebelum cast."
            t.contains("NumberFormat") -> "String tidak valid dikonversi ke angka." to "Gunakan toIntOrNull/toDoubleOrNull dan validasi input."
            t.contains("SQLite") -> "Query/skema SQLite bermasalah (migrasi, constraint, atau DB terkunci)." to "Periksa migrasi skema, constraint, dan akses DB dari beberapa thread."
            t.contains("Timeout") -> "Server/jaringan lambat atau tidak merespons." to "Tambahkan retry dengan backoff, atur timeout wajar, dan tampilkan state error ke pengguna."
            t.contains("UnknownHost") || t.contains("ConnectException") -> "DNS/koneksi gagal (offline, host salah)." to "Tangani kondisi offline, cek konektivitas, verifikasi URL."
            t.contains("FileNotFound") -> "Path file salah atau izin akses tidak ada." to "Verifikasi path/URI dan izin; di Android gunakan SAF/MediaStore."
            t.contains("Security") -> "Operasi ditolak karena permission/hak akses kurang." to "Minta permission runtime atau gunakan API yang tidak memerlukannya."
            t.contains("IllegalState") || t.contains("IllegalArgument") -> "Argumen atau state objek tidak valid saat dipanggil." to "Validasi argumen dan urutan pemanggilan; cek lifecycle komponen."
            t == "ANR" -> "Main thread terblokir (I/O, lock, atau komputasi berat)." to "Pindahkan kerja berat ke background (coroutines/WorkManager) dan hindari lock di main thread."
            t.contains("NetworkOnMainThread") -> "Panggilan jaringan di main thread." to "Jalankan di Dispatchers.IO."
            t.contains("BadToken") -> "Dialog/window ditampilkan saat Activity sudah selesai." to "Cek isFinishing/lifecycle sebelum menampilkan dialog."
            t == "PythonTraceback" || t.endsWith("Error") && !t.contains("java") -> "Exception Python/JS tidak tertangani." to "Baca baris terakhir traceback, tambahkan validasi input atau try/except pada titik yang tepat."
            type.startsWith("LogError:") -> "Pesan error umum pada log (tanpa stack trace)." to "Telusuri komponen pencatat log dan tambahkan konteks (stack trace, id request) agar mudah dilacak."
            else -> "Exception tidak tertangani pada runtime." to "Telusuri frame teratas pada stack trace dan tambahkan penanganan/validasi pada titik tersebut."
        }
    }

    companion object { private const val MAX_GROUPS = 2000 }
}
