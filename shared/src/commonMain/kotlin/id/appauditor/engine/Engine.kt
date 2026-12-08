package id.appauditor.engine

import id.appauditor.model.*
import id.appauditor.util.fnv64
import id.appauditor.util.newId
import id.appauditor.util.nowMs
import id.appauditor.vfs.SourceEntry
import id.appauditor.vfs.SourceProvider
import id.appauditor.vfs.readTextOrNull
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.FlowCollector
import kotlin.coroutines.cancellation.CancellationException

const val ENGINE_VERSION = "1.0.0"

sealed interface EngineEvent {
    data class Progress(val percent: Int, val message: String? = null) : EngineEvent
    data class FindingFound(val finding: Finding) : EngineEvent
    data class ErrorGroupFound(val group: ErrorGroup) : EngineEvent
    data class MetricRecorded(val metric: PerformanceMetric) : EngineEvent
    data class A11yFound(val issue: AccessibilityIssue) : EngineEvent
    data class Note(val message: String) : EngineEvent
}

class AuditContext(
    val scanJobId: String,
    val project: Project,
    val config: ScanConfig,
    val source: SourceProvider,
    val entries: List<SourceEntry>,
    val logSource: SourceProvider?,
    val logEntries: List<SourceEntry>
)

interface AuditEngine {
    val id: String
    val displayName: String
    fun run(ctx: AuditContext): Flow<EngineEvent>
}

fun AuditContext.newFinding(
    category: FindingCategory, ruleId: String, title: String, description: String,
    severity: Severity, remediation: String,
    confidence: Confidence = Confidence.MEDIUM,
    filePath: String? = null, lineStart: Int? = null, lineEnd: Int? = null,
    snippet: String? = null, endpoint: String? = null, cwe: String? = null, owasp: String? = null
): Finding {
    val sn = snippet?.trim()?.take(500)
    return Finding(
        id = newId(), scanJobId = scanJobId, category = category, ruleId = ruleId, title = title,
        description = description, severity = severity, confidence = confidence, filePath = filePath,
        lineStart = lineStart, lineEnd = lineEnd, snippet = sn, endpoint = endpoint, cweId = cwe,
        owaspRef = owasp, remediation = remediation,
        fingerprint = fnv64("$ruleId|$filePath|$sn|$endpoint"), status = FindingStatus.OPEN, createdAt = nowMs()
    )
}

/**
 * Iterasi file teks satu per satu (hemat memori), cek pembatalan di tiap file,
 * dan kirim Progress berkala. File yang gagal dibaca dilewati.
 */
suspend fun FlowCollector<EngineEvent>.scanTextFiles(
    ctx: AuditContext,
    accept: (SourceEntry) -> Boolean,
    block: suspend FlowCollector<EngineEvent>.(SourceEntry, String) -> Unit
) {
    val files = ctx.entries.filter { it.size <= ctx.config.maxFileBytes && accept(it) }
    if (files.isEmpty()) {
        emit(EngineEvent.Progress(100))
        return
    }
    files.forEachIndexed { i, entry ->
        currentCoroutineContext().ensureActive()
        val text = try {
            ctx.source.readTextOrNull(entry, ctx.config.maxFileBytes)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
        if (text != null) block(entry, text)
        if (i % 20 == 0) emit(EngineEvent.Progress(((i + 1) * 100) / files.size, entry.path))
    }
    emit(EngineEvent.Progress(100))
}

fun lineOfOffset(text: String, offset: Int): Int {
    var n = 1
    val end = minOf(offset, text.length)
    for (i in 0 until end) if (text[i] == '\n') n++
    return n
}

fun normalizePath(p: String) = p.replace('\\', '/')
