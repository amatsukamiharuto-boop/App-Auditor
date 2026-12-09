package id.appauditor.domain

import id.appauditor.data.AuditRepository
import id.appauditor.engine.*
import id.appauditor.engine.perfa11y.A11yEngine
import id.appauditor.engine.perfa11y.PerformanceEngine
import id.appauditor.engine.quality.DuplicateEngine
import id.appauditor.engine.quality.LintEngine
import id.appauditor.engine.quality.LogEngine
import id.appauditor.engine.security.ApkLibraryEngine
import id.appauditor.engine.security.ApkStringsEngine
import id.appauditor.engine.security.DastEngine
import id.appauditor.engine.security.DependencyEngine
import id.appauditor.engine.security.ManifestEngine
import id.appauditor.engine.security.SastEngine
import id.appauditor.model.*
import id.appauditor.platform.PlatformServices
import id.appauditor.util.nowMs
import id.appauditor.vfs.FileFilter
import id.appauditor.vfs.ioDispatcher
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.coroutines.cancellation.CancellationException
import kotlin.math.exp
import kotlin.math.roundToInt

/** Health Score 0–100. Rumus deterministik; lihat README bagian "Health Score". */
object HealthScoreCalculator {
    private val cap = mapOf(Severity.CRITICAL to 40.0, Severity.HIGH to 30.0, Severity.MEDIUM to 20.0, Severity.LOW to 10.0)
    private val k = mapOf(Severity.CRITICAL to 2.0, Severity.HIGH to 6.0, Severity.MEDIUM to 15.0, Severity.LOW to 40.0)

    fun calculate(counts: Map<Severity, Int>): Int {
        var penalty = 0.0
        for (s in Severity.entries) {
            val n = (counts[s] ?: 0).coerceAtLeast(0)
            penalty += cap.getValue(s) * (1.0 - exp(-n / k.getValue(s)))
        }
        return (100.0 - penalty).roundToInt().coerceIn(0, 100)
    }
}

object ScanPlan {
    const val INSTALLED = "INSTALLED_APP"

    /** Tipe scan yang bermakna untuk jenis sumber tertentu. */
    fun supportedTypes(sourceType: String): List<ScanType> =
        if (sourceType == INSTALLED) listOf(ScanType.FULL, ScanType.SECURITY_ONLY, ScanType.PERF_A11Y) else ScanType.entries.toList()

    fun engineIds(type: ScanType, sourceType: String = "LOCAL_DIRECTORY"): List<String> =
        if (sourceType == INSTALLED) when (type) {
            ScanType.FULL -> listOf("APP_MANIFEST", "APK_STR", "APK_LIB", "DAST", "PERF")
            ScanType.SECURITY_ONLY -> listOf("APP_MANIFEST", "APK_STR", "APK_LIB", "DAST")
            ScanType.PERF_A11Y -> listOf("PERF")
            ScanType.ERROR_QUALITY -> emptyList()
        } else sourceEngineIds(type)

    private fun sourceEngineIds(type: ScanType): List<String> = when (type) {
        ScanType.FULL -> listOf("SAST", "DEP", "MANIFEST", "DAST", "LINT", "DUP", "LOG", "PERF", "A11Y")
        ScanType.SECURITY_ONLY -> listOf("SAST", "DEP", "MANIFEST", "DAST")
        ScanType.ERROR_QUALITY -> listOf("LINT", "DUP", "LOG")
        ScanType.PERF_A11Y -> listOf("PERF", "A11Y")
    }

    fun defaultEngines(): List<AuditEngine> = listOf(
        SastEngine(), DependencyEngine(), ManifestEngine(), DastEngine(), LintEngine(), DuplicateEngine(), LogEngine(), PerformanceEngine(), A11yEngine(),
        ApkStringsEngine(), ApkLibraryEngine()
    )
}

/** Menulis temuan ke SQLite per batch agar RAM stabil pada scan besar. */
class BatchedWriter(private val repo: AuditRepository, private val batchSize: Int = 100) {
    private val findings = ArrayList<Finding>()
    private val errors = ArrayList<ErrorGroup>()
    private val metrics = ArrayList<PerformanceMetric>()
    private val a11y = ArrayList<AccessibilityIssue>()

    suspend fun add(f: Finding) { findings += f; if (findings.size >= batchSize) flushFindings() }
    fun add(e: ErrorGroup) { errors += e }
    fun add(m: PerformanceMetric) { metrics += m }
    suspend fun add(a: AccessibilityIssue) { a11y += a; if (a11y.size >= batchSize) flushA11y() }

    private suspend fun flushFindings() { if (findings.isNotEmpty()) { repo.insertFindings(findings.toList()); findings.clear() } }
    private suspend fun flushA11y() { if (a11y.isNotEmpty()) { repo.insertA11y(a11y.toList()); a11y.clear() } }

    suspend fun flush() {
        flushFindings(); flushA11y()
        if (errors.isNotEmpty()) { repo.insertErrorGroups(errors.toList()); errors.clear() }
        if (metrics.isNotEmpty()) { repo.insertMetrics(metrics.toList()); metrics.clear() }
    }
}

class ScanOrchestrator(
    private val repo: AuditRepository,
    private val services: PlatformServices,
    private val engines: List<AuditEngine> = ScanPlan.defaultEngines()
) {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    fun defaultConfigJson(): String = json.encodeToString(ScanConfig())

    suspend fun run(scanId: String, onProgress: (ScanProgress) -> Unit) {
        val scan = repo.getScan(scanId) ?: return
        val counts = HashMap<Severity, Int>()
        var files = 0
        val failures = ArrayList<String>()
        val writer = BatchedWriter(repo)
        var lastUi = 0L
        var lastDb = 0L
        var currentPercent = 0

        suspend fun report(percent: Int, stage: String, msg: String?, force: Boolean = false) {
            currentPercent = percent
            val t = nowMs()
            if (force || t - lastUi >= 200) { lastUi = t; onProgress(ScanProgress(scanId, percent, stage, msg)) }
            if (force || t - lastDb >= 1000) { lastDb = t; repo.updateProgress(scanId, percent, stage) }
        }
        suspend fun finish(status: ScanStatus, error: String?) {
            val score = if (status == ScanStatus.COMPLETED) HealthScoreCalculator.calculate(counts) else null
            repo.finishScan(scanId, status, if (status == ScanStatus.COMPLETED) 100 else currentPercent, score,
                counts[Severity.CRITICAL] ?: 0, counts[Severity.HIGH] ?: 0, counts[Severity.MEDIUM] ?: 0, counts[Severity.LOW] ?: 0, files, error)
        }

        try {
            val project = repo.getProject(scan.projectId) ?: run { finish(ScanStatus.FAILED, "Proyek tidak ditemukan"); return }
            val config = try { json.decodeFromString<ScanConfig>(scan.configJson) } catch (e: Exception) { ScanConfig() }
            repo.markRunning(scanId)
            report(0, "Membaca daftar file", null, true)

            val provider = services.createProvider(project.sourceUri)
            val entries = provider.walk(FileFilter())
            files = entries.size
            val logProvider = project.logSourceUri?.takeIf { it.isNotBlank() }?.let { services.createProvider(it) }
            val logEntries = logProvider?.walk(FileFilter()) ?: emptyList()

            val ctx = AuditContext(scanId, project, config, provider, entries, logProvider, logEntries)
            val order = ScanPlan.engineIds(scan.scanType, project.sourceType)
            val selected = order.mapNotNull { id -> engines.firstOrNull { it.id == id } }
            if (selected.isEmpty()) { finish(ScanStatus.FAILED, "Tidak ada engine untuk tipe scan ini"); return }

            selected.forEachIndexed { i, engine ->
                val base = i * 100.0 / selected.size
                val span = 100.0 / selected.size
                report(base.roundToInt(), engine.displayName, null, true)
                try {
                    engine.run(ctx).flowOn(ioDispatcher).collect { ev ->
                        when (ev) {
                            is EngineEvent.Progress -> report((base + span * ev.percent / 100.0).roundToInt().coerceAtMost(99), engine.displayName, ev.message)
                            is EngineEvent.FindingFound -> { counts.inc(ev.finding.severity); writer.add(ev.finding) }
                            is EngineEvent.ErrorGroupFound -> { counts.inc(ev.group.severity); writer.add(ev.group) }
                            is EngineEvent.MetricRecorded -> writer.add(ev.metric)
                            is EngineEvent.A11yFound -> { counts.inc(ev.issue.severity); writer.add(ev.issue) }
                            is EngineEvent.Note -> report(currentPercent, engine.displayName, ev.message, true)
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failures += "${engine.id}: ${e.message ?: e::class.simpleName}"
                }
            }
            writer.flush()
            val allFailed = failures.size == selected.size
            finish(if (allFailed) ScanStatus.FAILED else ScanStatus.COMPLETED, failures.takeIf { it.isNotEmpty() }?.joinToString("; "))
            report(100, "Selesai", null, true)
        } catch (e: CancellationException) {
            withContext(NonCancellable) { writer.flush(); finish(ScanStatus.CANCELLED, "Dibatalkan pengguna") }
            throw e
        } catch (e: Exception) {
            withContext(NonCancellable) { writer.flush(); finish(ScanStatus.FAILED, e.message ?: e::class.simpleName) }
        }
    }

    private fun HashMap<Severity, Int>.inc(s: Severity) { this[s] = (this[s] ?: 0) + 1 }
}
