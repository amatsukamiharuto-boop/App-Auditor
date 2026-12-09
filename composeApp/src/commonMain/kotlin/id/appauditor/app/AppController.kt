package id.appauditor.app

import id.appauditor.data.AuditRepository
import id.appauditor.db.AppAuditorDb
import id.appauditor.domain.ScanOrchestrator
import id.appauditor.domain.ScanPlan
import id.appauditor.model.*
import id.appauditor.platform.PlatformServices
import id.appauditor.reporting.*
import id.appauditor.util.newId
import id.appauditor.util.nowMs
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

sealed interface Screen {
    data object Projects : Screen
    data class ProjectForm(val projectId: String?) : Screen
    data class ProjectDetail(val projectId: String) : Screen
    data class Progress(val scanId: String) : Screen
    data class Dashboard(val scanId: String) : Screen
    data object FindingDetail : Screen
}

data class DashboardState(
    val scan: ScanJob,
    val project: Project?,
    val findings: List<Finding> = emptyList(),
    val totalFindings: Int = 0,
    val severity: Severity? = null,
    val category: FindingCategory? = null,
    val errors: List<ErrorGroup> = emptyList(),
    val metrics: List<PerformanceMetric> = emptyList(),
    val a11y: List<AccessibilityIssue> = emptyList(),
    val newSincePrevious: Int? = null,
    val fixedSincePrevious: Int? = null,
    val loading: Boolean = true
)

/** Orchestration/state UI. Tidak mengandung logika audit (itu ada di modul shared/engine). */
class AppController(val services: PlatformServices) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val repo = AuditRepository(AppAuditorDb(services.createDriver()))
    private val orchestrator = ScanOrchestrator(repo, services, ScanPlan.defaultEngines() + services.extraEngines())
    private val pageSize = 50

    val stack = MutableStateFlow<List<Screen>>(listOf(Screen.Projects))
    val projects: StateFlow<List<Project>> = repo.observeProjects().stateIn(scope, SharingStarted.Eagerly, emptyList())
    val message = MutableStateFlow<String?>(null)
    val progress = MutableStateFlow<ScanProgress?>(null)
    val dashboard = MutableStateFlow<DashboardState?>(null)
    val selectedFinding = MutableStateFlow<Finding?>(null)
    val exporting = MutableStateFlow(false)
    private var scanJob: Job? = null

    init { scope.launch { repo.markInterrupted() } }

    // ---------- navigasi ----------
    fun push(s: Screen) { stack.value = stack.value + s }
    fun replaceTop(s: Screen) { stack.value = stack.value.dropLast(1) + s }
    fun back(): Boolean {
        if (stack.value.size <= 1) return false
        stack.value = stack.value.dropLast(1)
        return true
    }
    fun toast(m: String?) { message.value = m }

    // ---------- proyek ----------
    fun scansOf(projectId: String): Flow<List<ScanJob>> = repo.observeScans(projectId)

    suspend fun loadProject(id: String): Project? = repo.getProject(id)

    fun saveProject(existing: Project?, name: String, description: String, sourceUri: String, platform: String?,
                    targetUrl: String, dast: Boolean, logUri: String): Boolean {
        if (name.isBlank()) { toast("Nama proyek wajib diisi"); return false }
        if (sourceUri.isBlank()) { toast("Pilih folder proyek atau aplikasi terinstal"); return false }
        val url = targetUrl.trim()
        if (url.isNotEmpty() && !(url.startsWith("http://") || url.startsWith("https://"))) { toast("URL target harus diawali http:// atau https://"); return false }
        if (dast && url.isEmpty()) { toast("Isi URL target untuk DAST"); return false }
        val now = nowMs()
        val installed = sourceUri.startsWith("app://")
        val p = Project(existing?.id ?: newId(), name.trim(), description.ifBlank { null },
            if (installed) ScanPlan.INSTALLED else "LOCAL_DIRECTORY", sourceUri, if (installed) "ANDROID" else platform,
            url.ifEmpty { null }, dast && url.isNotEmpty(), if (installed) null else logUri.ifBlank { null }, false, existing?.createdAt ?: now, now)
        scope.launch { repo.saveProject(p, existing == null); withContext(Dispatchers.Default) { back() } }
        return true
    }

    fun deleteProject(id: String) { scope.launch { repo.deleteProject(id) } }

    // ---------- scan ----------
    fun startScan(projectId: String, type: ScanType) {
        if (scanJob?.isActive == true) { toast("Masih ada scan yang berjalan"); return }
        scope.launch {
            val scan = repo.createScan(projectId, type, orchestrator.defaultConfigJson())
            progress.value = ScanProgress(scan.id, 0, "Menyiapkan…")
            push(Screen.Progress(scan.id))
            scanJob = launch {
                try {
                    orchestrator.run(scan.id) { p ->
                        progress.value = p
                        services.onScanActivity(true, p.percent, p.stage)
                    }
                } finally {
                    withContext(NonCancellable) {
                        services.onScanActivity(false, 0, "")
                        progress.value = null
                    }
                }
                val done = repo.getScan(scan.id)
                if (done?.status == ScanStatus.COMPLETED) {
                    loadDashboard(scan.id)
                    replaceTop(Screen.Dashboard(scan.id))
                    if (!done.errorMessage.isNullOrBlank()) toast("Selesai dengan peringatan: ${done.errorMessage}")
                } else {
                    toast("Scan ${done?.status?.name ?: "gagal"}: ${done?.errorMessage ?: ""}")
                    back()
                }
            }
        }
    }

    fun cancelScan() {
        scanJob?.cancel()
        toast("Scan dibatalkan")
        back()
    }

    fun deleteScan(id: String) { scope.launch { repo.deleteScan(id) } }

    // ---------- dashboard ----------
    fun openScan(scanId: String) {
        scope.launch { loadDashboard(scanId); push(Screen.Dashboard(scanId)) }
    }

    private suspend fun loadDashboard(scanId: String) {
        val scan = repo.getScan(scanId) ?: return
        dashboard.value = DashboardState(scan, repo.getProject(scan.projectId), loading = true)
        val total = repo.countFindings(scanId, null, null)
        val first = repo.findings(scanId, null, null, pageSize, 0)
        val prev = repo.previousScan(scan)
        var newCount: Int? = null
        var fixedCount: Int? = null
        if (prev != null) {
            val cur = repo.fingerprints(scanId)
            val old = repo.fingerprints(prev.id)
            newCount = (cur - old).size
            fixedCount = (old - cur).size
        }
        dashboard.value = DashboardState(scan, repo.getProject(scan.projectId), first, total, null, null,
            repo.errorGroups(scanId), repo.metrics(scanId), repo.a11y(scanId), newCount, fixedCount, false)
    }

    fun setFilters(severity: Severity?, category: FindingCategory?) {
        val d = dashboard.value ?: return
        scope.launch {
            val total = repo.countFindings(d.scan.id, severity, category)
            val list = repo.findings(d.scan.id, severity, category, pageSize, 0)
            dashboard.value = d.copy(findings = list, totalFindings = total, severity = severity, category = category)
        }
    }

    fun loadMore() {
        val d = dashboard.value ?: return
        if (d.findings.size >= d.totalFindings) return
        scope.launch {
            val more = repo.findings(d.scan.id, d.severity, d.category, pageSize, d.findings.size)
            dashboard.value = dashboard.value?.copy(findings = d.findings + more)
        }
    }

    fun openFinding(f: Finding) { selectedFinding.value = f; push(Screen.FindingDetail) }

    fun setFindingStatus(f: Finding, status: FindingStatus) {
        scope.launch {
            repo.updateFindingStatus(f.id, status)
            selectedFinding.value = f.copy(status = status)
            dashboard.value = dashboard.value?.let { d -> d.copy(findings = d.findings.map { if (it.id == f.id) it.copy(status = status) else it }) }
        }
    }

    // ---------- ekspor ----------
    fun export(format: String) {
        val d = dashboard.value ?: return
        val project = d.project ?: return
        if (exporting.value) return
        exporting.value = true
        scope.launch {
            try {
                val findings = repo.allFindings(d.scan.id)
                val data = ReportData(project, d.scan, findings, d.errors, d.metrics, d.a11y)
                val (name, bytes) = if (format == "CSV")
                    ReportTemplate.csvName(project, d.scan) to CsvExporter.export(findings)
                else
                    ReportTemplate.pdfName(project, d.scan) to services.renderPdf(ReportTemplate.lines(data))
                val location = services.saveReport(name, bytes)
                repo.addReport(d.scan.id, format, location, bytes.size.toLong())
                toast("Laporan $format tersimpan: $location")
                services.shareReport(location)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                toast("Gagal mengekspor: ${e.message}")
            } finally {
                exporting.value = false
            }
        }
    }
}
