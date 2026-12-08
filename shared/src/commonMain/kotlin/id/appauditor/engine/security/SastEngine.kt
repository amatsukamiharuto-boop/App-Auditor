package id.appauditor.engine.security

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.util.shannonEntropy
import id.appauditor.vfs.FileTypes
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

class SastEngine(private val rules: List<Rule> = SastRules.all) : AuditEngine {
    override val id = "SAST"
    override val displayName = "Static Security (SAST)"

    private val candidate = Regex("""["']([A-Za-z0-9+/=_\-]{24,})["']""")
    private val keyHint = Regex("""key|secret|token|pass|credential|auth""", RegexOption.IGNORE_CASE)

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        scanTextFiles(ctx, { FileTypes.isScannable(it) }) { entry, text ->
            val path = normalizePath(entry.path)
            val applicable = rules.filter { it.extensions == null || entry.extension in it.extensions }
            var emitted = 0
            var lineNo = 0
            for (line in text.lineSequence()) {
                lineNo++
                if (emitted >= MAX_PER_FILE) break
                if (line.isBlank()) continue
                val l = if (line.length > 2000) line.substring(0, 2000) else line
                var matchedSecret = false
                for (r in applicable) {
                    if (!r.regex.containsMatchIn(l)) continue
                    if (r.exclude != null && r.exclude.containsMatchIn(l)) continue
                    if (r.id.startsWith("SEC-SECRET")) matchedSecret = true
                    emit(EngineEvent.FindingFound(
                        ctx.newFinding(
                            r.category, r.id, r.title, r.description, r.severity, r.remediation, r.confidence,
                            path, lineNo, lineNo, redact(l, r), null, r.cwe, r.owasp
                        )
                    ))
                    emitted++
                }
                if (!matchedSecret && keyHint.containsMatchIn(l) && entry.extension in FileTypes.code + FileTypes.config) {
                    val m = candidate.find(l)
                    if (m != null) {
                        val v = m.groupValues[1]
                        if (shannonEntropy(v) >= 4.3 && !v.all { it.isLetter() } && !v.contains("/")) {
                            emit(EngineEvent.FindingFound(
                                ctx.newFinding(
                                    FindingCategory.SECURITY_SAST, "SEC-ENTROPY-001", "String entropi tinggi (kemungkinan secret)",
                                    "Literal acak panjang berdekatan dengan kata kunci key/secret/token.", Severity.MEDIUM,
                                    "Verifikasi; jika benar secret, pindahkan ke secret manager dan rotasi.",
                                    Confidence.LOW, path, lineNo, lineNo, redact(l, null), null, "CWE-798", "A07:2021"
                                )
                            ))
                            emitted++
                        }
                    }
                }
            }
        }
    }

    /** Samarkan nilai secret pada snippet agar laporan/DB tidak ikut membocorkan kredensial. */
    private fun redact(line: String, rule: Rule?): String {
        val t = line.trim()
        if (rule != null && !rule.id.startsWith("SEC-SECRET")) return t
        return t.replace(Regex("""(["'])([A-Za-z0-9+/=_\-.]{6})[^"']{4,}([A-Za-z0-9]{2})\1"""), "$1$2…$3$1")
    }

    companion object { private const val MAX_PER_FILE = 25 }
}
