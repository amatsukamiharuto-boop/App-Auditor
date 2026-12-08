package id.appauditor.engine.quality

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.vfs.FileTypes
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/**
 * Deteksi duplikasi berbasis jendela N baris ternormalisasi (hash).
 * Memori dibatasi: peta hash → posisi (file, baris) dikemas dalam satu Long.
 */
class DuplicateEngine(private val window: Int = 8, private val maxReports: Int = 150) : AuditEngine {
    override val id = "DUP"
    override val displayName = "Deteksi Kode Duplikat"

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val seen = HashMap<Int, Long>()
        val paths = ArrayList<String>()
        var reported = 0
        val trivial = Regex("""^(import |package |using |#include|\}|\{|\)|\]|else|end|@\w+)""")

        scanTextFiles(ctx, { FileTypes.isCode(it) && it.extension != "sql" }) { entry, text ->
            val path = normalizePath(entry.path)
            val fileIdx = paths.size
            paths.add(path)
            val norm = ArrayList<String>()
            val orig = ArrayList<Int>()
            var ln = 0
            for (raw in text.lineSequence()) {
                ln++
                val t = raw.trim()
                if (t.length < 6 || t.startsWith("//") || t.startsWith("*") || t.startsWith("/*") || t.startsWith("#") || trivial.containsMatchIn(t)) continue
                norm.add(t.replace(Regex("\\s+"), " "))
                orig.add(ln)
            }
            var lastReportedEnd = -1
            for (i in 0..norm.size - window) {
                val h = norm.subList(i, i + window).joinToString("\n").hashCode()
                val here = (fileIdx.toLong() shl 24) or orig[i].toLong()
                val prev = seen[h]
                if (prev == null) {
                    seen[h] = here
                } else if (reported < maxReports && orig[i] > lastReportedEnd) {
                    val pf = (prev shr 24).toInt()
                    val pl = (prev and 0xFFFFFF).toInt()
                    if (!(pf == fileIdx && pl == orig[i])) {
                        val end = orig[i + window - 1]
                        lastReportedEnd = end
                        reported++
                        emit(EngineEvent.FindingFound(ctx.newFinding(
                            FindingCategory.DUPLICATION, "DUP-001", "Blok kode duplikat ($window+ baris)",
                            "Blok ini identik dengan ${paths[pf]}:$pl.", Severity.LOW,
                            "Ekstrak ke fungsi/kelas bersama untuk mengurangi biaya perawatan dan risiko bug yang tidak konsisten.",
                            Confidence.MEDIUM, path, orig[i], end, norm.subList(i, minOf(i + 3, norm.size)).joinToString("\n"), null, null, null
                        )))
                    }
                }
            }
        }
    }
}
