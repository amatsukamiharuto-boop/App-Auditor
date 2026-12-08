package id.appauditor.reporting

import id.appauditor.model.*
import id.appauditor.util.formatBytes
import id.appauditor.util.formatTime

data class ReportData(
    val project: Project, val scan: ScanJob, val findings: List<Finding>,
    val errors: List<ErrorGroup>, val metrics: List<PerformanceMetric>, val a11y: List<AccessibilityIssue>
)

enum class LineStyle { TITLE, HEADING, BODY, MONO }
data class ReportLine(val text: String, val style: LineStyle = LineStyle.BODY)

object CsvExporter {
    private val formulaStart = setOf('=', '+', '-', '@', '\t', '\r')

    /** Escape CSV + cegah CSV/formula injection saat dibuka di Excel/Sheets. */
    fun cell(v: String?): String {
        var s = v ?: ""
        if (s.isNotEmpty() && s[0] in formulaStart) s = "'$s"
        return "\"" + s.replace("\"", "\"\"") + "\""
    }

    fun export(findings: List<Finding>): ByteArray {
        val sb = StringBuilder("\uFEFF")
        sb.append("severity,category,rule_id,title,file,line,endpoint,cwe,owasp,status,confidence,description,remediation,snippet\r\n")
        for (f in findings) {
            sb.append(listOf(f.severity.name, f.category.name, f.ruleId, f.title, f.filePath, f.lineStart?.toString(), f.endpoint,
                f.cweId, f.owaspRef, f.status.name, f.confidence.name, f.description, f.remediation, f.snippet?.replace("\n", " "))
                .joinToString(",") { cell(it) }).append("\r\n")
        }
        return sb.toString().encodeToByteArray()
    }
}

object ReportTemplate {
    private const val MAX_FINDINGS_IN_PDF = 300

    fun lines(d: ReportData): List<ReportLine> = buildList {
        add(ReportLine("Laporan App Auditor", LineStyle.TITLE))
        add(ReportLine("Proyek: ${d.project.name}"))
        add(ReportLine("Tipe scan: ${d.scan.scanType.label}   |   Selesai: ${d.scan.finishedAt?.let { formatTime(it) } ?: "-"}"))
        add(ReportLine("Health Score: ${d.scan.healthScore ?: "-"} / 100   |   File dipindai: ${d.scan.filesScanned}"))
        add(ReportLine("Critical ${d.scan.criticalCount}  High ${d.scan.highCount}  Medium ${d.scan.mediumCount}  Low ${d.scan.lowCount}"))
        add(ReportLine(""))

        add(ReportLine("Temuan (${d.findings.size})", LineStyle.HEADING))
        d.findings.take(MAX_FINDINGS_IN_PDF).forEachIndexed { i, f ->
            add(ReportLine("${i + 1}. [${f.severity.label.uppercase()}] ${f.title}", LineStyle.BODY))
            add(ReportLine("   ${f.ruleId}  ${f.filePath ?: f.endpoint ?: ""}${f.lineStart?.let { ":$it" } ?: ""}", LineStyle.MONO))
            add(ReportLine("   Perbaikan: ${f.remediation}"))
        }
        if (d.findings.size > MAX_FINDINGS_IN_PDF) add(ReportLine("… ${d.findings.size - MAX_FINDINGS_IN_PDF} temuan lain ada di ekspor CSV."))
        add(ReportLine(""))

        if (d.errors.isNotEmpty()) {
            add(ReportLine("Error Runtime Teratas", LineStyle.HEADING))
            d.errors.take(20).forEach { e ->
                add(ReportLine("${e.occurrenceCount}x  ${e.exceptionType}  [${e.severity.label}]"))
                add(ReportLine("   ${e.messageSample.take(160)}", LineStyle.MONO))
                e.rootCause?.let { add(ReportLine("   Akar masalah: $it")) }
                e.recommendation?.let { add(ReportLine("   Rekomendasi: $it")) }
            }
            add(ReportLine(""))
        }
        if (d.metrics.isNotEmpty()) {
            add(ReportLine("Metrik Performa", LineStyle.HEADING))
            d.metrics.forEach { m ->
                val v = if (m.unit == "bytes") formatBytes(m.value.toLong()) else "${m.value} ${m.unit}"
                add(ReportLine("${m.key}: $v  (${m.rating.name})"))
            }
            add(ReportLine(""))
        }
        if (d.a11y.isNotEmpty()) {
            add(ReportLine("Aksesibilitas (${d.a11y.size})", LineStyle.HEADING))
            d.a11y.take(100).forEach { a ->
                add(ReportLine("[${a.severity.label.uppercase()}] ${a.checkId}${a.wcagRef?.let { " (WCAG $it)" } ?: ""}: ${a.description}"))
                add(ReportLine("   ${a.filePath ?: ""}${a.lineStart?.let { ":$it" } ?: ""}", LineStyle.MONO))
            }
        }
    }

    fun csvName(p: Project, s: ScanJob) = "${safe(p.name)}-${s.id.take(6)}-findings.csv"
    fun pdfName(p: Project, s: ScanJob) = "${safe(p.name)}-${s.id.take(6)}-report.pdf"
    private fun safe(n: String) = n.map { if (it.isLetterOrDigit()) it else '_' }.joinToString("").take(40).ifEmpty { "report" }
}
