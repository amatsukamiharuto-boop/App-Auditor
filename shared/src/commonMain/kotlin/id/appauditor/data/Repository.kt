package id.appauditor.data

import app.cash.sqldelight.coroutines.asFlow
import app.cash.sqldelight.coroutines.mapToList
import app.cash.sqldelight.coroutines.mapToOneOrNull
import id.appauditor.db.AppAuditorDb
import id.appauditor.model.*
import id.appauditor.util.newId
import id.appauditor.util.nowMs
import id.appauditor.vfs.ioDispatcher
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import id.appauditor.db.AccessibilityIssue as A11yRow
import id.appauditor.db.ErrorGroup as ErrorRow
import id.appauditor.db.Finding as FindingRow
import id.appauditor.db.PerformanceMetric as MetricRow
import id.appauditor.db.Project as ProjectRow
import id.appauditor.db.Report as ReportRow
import id.appauditor.db.ScanJob as ScanRow

class AuditRepository(private val db: AppAuditorDb) {
    private val q = db.appAuditorQueries

    // ---------- mapper ----------
    private fun ProjectRow.toModel() = Project(id, name, description, sourceType, sourceUri, platformHint, targetBaseUrl,
        dastAuthorized != 0L, logSourceUri, archived != 0L, createdAt, updatedAt)

    private fun ScanRow.toModel() = ScanJob(id, projectId, enumOr(scanType, ScanType.FULL), enumOr(status, ScanStatus.FAILED),
        progressPercent.toInt(), currentStage, configJson, engineVersion, healthScore?.toInt(), criticalCount.toInt(),
        highCount.toInt(), mediumCount.toInt(), lowCount.toInt(), filesScanned.toInt(), errorMessage, queuedAt, startedAt, finishedAt)

    private fun FindingRow.toModel() = Finding(id, scanJobId, enumOr(category, FindingCategory.SECURITY_SAST), ruleId, title, description,
        enumOr(severity, Severity.LOW), enumOr(confidence, Confidence.MEDIUM), filePath, lineStart?.toInt(), lineEnd?.toInt(), snippet,
        endpoint, cweId, owaspRef, remediation, fingerprint, enumOr(status, FindingStatus.OPEN), createdAt)

    private fun ErrorRow.toModel() = ErrorGroup(id, scanJobId, signatureHash, exceptionType, messageSample, stackSample, sourceLog,
        occurrenceCount.toInt(), firstSeen, lastSeen, enumOr(severity, Severity.LOW), rootCause, recommendation)

    private fun MetricRow.toModel() = PerformanceMetric(id, scanJobId, metricKey, metricValue, unit, thresholdWarn, thresholdCritical,
        enumOr(rating, Rating.GOOD), detailsJson, measuredAt)

    private fun A11yRow.toModel() = AccessibilityIssue(id, scanJobId, checkId, wcagRef, enumOr(severity, Severity.LOW), description,
        filePath, lineStart?.toInt(), elementRef, measuredValue, expectedValue, remediation, createdAt)

    private fun ReportRow.toModel() = ReportRecord(id, scanJobId, format, fileUri, fileSize, createdAt)

    // ---------- project ----------
    fun observeProjects(): Flow<List<Project>> =
        q.selectProjects().asFlow().mapToList(ioDispatcher).map { l -> l.map { it.toModel() } }

    suspend fun getProject(id: String): Project? = withContext(ioDispatcher) { q.selectProjectById(id).executeAsOneOrNull()?.toModel() }

    suspend fun saveProject(p: Project, isNew: Boolean) = withContext(ioDispatcher) {
        if (isNew) q.insertProject(p.id, p.name, p.description, p.sourceType, p.sourceUri, p.platformHint, p.targetBaseUrl,
            if (p.dastAuthorized) 1L else 0L, p.logSourceUri, p.createdAt)
        else q.updateProject(p.name, p.description, p.sourceType, p.sourceUri, p.platformHint, p.targetBaseUrl,
            if (p.dastAuthorized) 1L else 0L, p.logSourceUri, nowMs(), p.id)
    }

    suspend fun deleteProject(id: String) = withContext(ioDispatcher) { q.deleteProject(id) }

    // ---------- scan ----------
    suspend fun createScan(projectId: String, type: ScanType, configJson: String): ScanJob = withContext(ioDispatcher) {
        val id = newId()
        q.insertScan(id, projectId, type.name, configJson, "1.0.0", nowMs())
        q.selectScanById(id).executeAsOne().toModel()
    }

    fun observeScans(projectId: String): Flow<List<ScanJob>> =
        q.selectScansByProject(projectId).asFlow().mapToList(ioDispatcher).map { l -> l.map { it.toModel() } }

    fun observeScan(id: String): Flow<ScanJob?> =
        q.selectScanById(id).asFlow().mapToOneOrNull(ioDispatcher).map { it?.toModel() }

    suspend fun getScan(id: String): ScanJob? = withContext(ioDispatcher) { q.selectScanById(id).executeAsOneOrNull()?.toModel() }

    suspend fun previousScan(scan: ScanJob): ScanJob? = withContext(ioDispatcher) {
        q.selectPreviousCompletedScan(scan.projectId, scan.queuedAt).executeAsOneOrNull()?.toModel()
    }

    suspend fun markRunning(id: String) = withContext(ioDispatcher) { q.markScanRunning(nowMs(), id) }
    suspend fun updateProgress(id: String, percent: Int, stage: String?) = withContext(ioDispatcher) {
        q.updateScanProgress(percent.toLong(), stage, id)
    }

    suspend fun finishScan(
        id: String, status: ScanStatus, percent: Int, score: Int?, c: Int, h: Int, m: Int, l: Int, files: Int, error: String?
    ) = withContext(ioDispatcher) {
        q.finishScan(status.name, percent.toLong(), score?.toLong(), c.toLong(), h.toLong(), m.toLong(), l.toLong(), files.toLong(), error, nowMs(), id)
    }

    suspend fun markInterrupted() = withContext(ioDispatcher) { q.markInterruptedScans(nowMs()) }
    suspend fun deleteScan(id: String) = withContext(ioDispatcher) { q.deleteScan(id) }

    // ---------- finding ----------
    suspend fun insertFindings(list: List<Finding>) = withContext(ioDispatcher) {
        db.transaction {
            list.forEach { f ->
                q.insertFinding(f.id, f.scanJobId, f.category.name, f.ruleId, f.title, f.description, f.severity.name, f.confidence.name,
                    f.filePath, f.lineStart?.toLong(), f.lineEnd?.toLong(), f.snippet, f.endpoint, f.cweId, f.owaspRef, f.remediation,
                    f.fingerprint, f.status.name, f.createdAt)
            }
        }
    }

    suspend fun findings(scanId: String, severity: Severity?, category: FindingCategory?, limit: Int, offset: Int): List<Finding> =
        withContext(ioDispatcher) {
            q.selectFindings(scanId, severity?.name, category?.name, limit.toLong(), offset.toLong()).executeAsList().map { it.toModel() }
        }

    suspend fun countFindings(scanId: String, severity: Severity?, category: FindingCategory?): Int = withContext(ioDispatcher) {
        q.countFindings(scanId, severity?.name, category?.name).executeAsOne().toInt()
    }

    suspend fun allFindings(scanId: String): List<Finding> = withContext(ioDispatcher) {
        q.selectAllFindings(scanId).executeAsList().map { it.toModel() }
    }

    suspend fun fingerprints(scanId: String): Set<String> = withContext(ioDispatcher) {
        q.selectFingerprints(scanId).executeAsList().toSet()
    }

    suspend fun updateFindingStatus(id: String, status: FindingStatus) = withContext(ioDispatcher) { q.updateFindingStatus(status.name, id) }

    // ---------- error / metric / a11y ----------
    suspend fun insertErrorGroups(list: List<ErrorGroup>) = withContext(ioDispatcher) {
        db.transaction {
            list.forEach { g ->
                q.insertErrorGroup(g.id, g.scanJobId, g.signatureHash, g.exceptionType, g.messageSample, g.stackSample, g.sourceLog,
                    g.occurrenceCount.toLong(), g.firstSeen, g.lastSeen, g.severity.name, g.rootCause, g.recommendation)
            }
        }
    }

    suspend fun errorGroups(scanId: String): List<ErrorGroup> = withContext(ioDispatcher) { q.selectErrorGroups(scanId).executeAsList().map { it.toModel() } }

    suspend fun insertMetrics(list: List<PerformanceMetric>) = withContext(ioDispatcher) {
        db.transaction {
            list.forEach { m ->
                q.insertMetric(m.id, m.scanJobId, m.key, m.value, m.unit, m.thresholdWarn, m.thresholdCritical, m.rating.name, m.detailsJson, m.measuredAt)
            }
        }
    }

    suspend fun metrics(scanId: String): List<PerformanceMetric> = withContext(ioDispatcher) { q.selectMetrics(scanId).executeAsList().map { it.toModel() } }

    suspend fun insertA11y(list: List<AccessibilityIssue>) = withContext(ioDispatcher) {
        db.transaction {
            list.forEach { a ->
                q.insertA11y(a.id, a.scanJobId, a.checkId, a.wcagRef, a.severity.name, a.description, a.filePath, a.lineStart?.toLong(),
                    a.elementRef, a.measuredValue, a.expectedValue, a.remediation, a.createdAt)
            }
        }
    }

    suspend fun a11y(scanId: String): List<AccessibilityIssue> = withContext(ioDispatcher) { q.selectA11y(scanId).executeAsList().map { it.toModel() } }

    // ---------- report ----------
    suspend fun addReport(scanId: String, format: String, uri: String, size: Long) = withContext(ioDispatcher) {
        q.insertReport(newId(), scanId, format, uri, size, nowMs())
    }

    suspend fun reports(scanId: String): List<ReportRecord> = withContext(ioDispatcher) { q.selectReports(scanId).executeAsList().map { it.toModel() } }
}
