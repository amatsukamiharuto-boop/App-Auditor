package id.appauditor.model

import kotlinx.serialization.Serializable

enum class Severity(val weight: Int, val label: String) {
    CRITICAL(15, "Critical"), HIGH(7, "High"), MEDIUM(3, "Medium"), LOW(1, "Low")
}

enum class ScanType(val label: String, val description: String) {
    FULL("Full Audit", "Keamanan, kualitas kode, log error, performa, dan aksesibilitas"),
    SECURITY_ONLY("Security Only", "SAST, dependensi, manifest/permission, dan DAST (jika diotorisasi)"),
    ERROR_QUALITY("Error & Code Quality", "Lint, duplikasi kode, dan analisis log runtime"),
    PERF_A11Y("Performance & Accessibility", "Ukuran aset/payload, respons, dan isu aksesibilitas")
}

enum class ScanStatus { QUEUED, RUNNING, COMPLETED, FAILED, CANCELLED }
enum class FindingCategory(val label: String) {
    SECURITY_SAST("SAST"), SECURITY_DAST("DAST"), DEPENDENCY("Dependensi"),
    CODE_QUALITY("Kualitas Kode"), DUPLICATION("Duplikasi"), PERMISSION("Permission/Manifest")
}
enum class FindingStatus { OPEN, ACKNOWLEDGED, FALSE_POSITIVE, FIXED }
enum class Confidence { HIGH, MEDIUM, LOW }
enum class Rating { GOOD, NEEDS_IMPROVEMENT, POOR }

inline fun <reified T : Enum<T>> enumOr(name: String?, default: T): T =
    enumValues<T>().firstOrNull { it.name == name } ?: default

data class Project(
    val id: String,
    val name: String,
    val description: String?,
    val sourceType: String,
    val sourceUri: String,
    val platformHint: String?,
    val targetBaseUrl: String?,
    val dastAuthorized: Boolean,
    val logSourceUri: String?,
    val archived: Boolean,
    val createdAt: Long,
    val updatedAt: Long
)

data class ScanJob(
    val id: String,
    val projectId: String,
    val scanType: ScanType,
    val status: ScanStatus,
    val progressPercent: Int,
    val currentStage: String?,
    val configJson: String,
    val engineVersion: String,
    val healthScore: Int?,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int,
    val filesScanned: Int,
    val errorMessage: String?,
    val queuedAt: Long,
    val startedAt: Long?,
    val finishedAt: Long?
) {
    val totalIssues get() = criticalCount + highCount + mediumCount + lowCount
}

data class Finding(
    val id: String,
    val scanJobId: String,
    val category: FindingCategory,
    val ruleId: String,
    val title: String,
    val description: String,
    val severity: Severity,
    val confidence: Confidence,
    val filePath: String?,
    val lineStart: Int?,
    val lineEnd: Int?,
    val snippet: String?,
    val endpoint: String?,
    val cweId: String?,
    val owaspRef: String?,
    val remediation: String,
    val fingerprint: String,
    val status: FindingStatus,
    val createdAt: Long
)

data class ErrorGroup(
    val id: String,
    val scanJobId: String,
    val signatureHash: String,
    val exceptionType: String,
    val messageSample: String,
    val stackSample: String?,
    val sourceLog: String?,
    val occurrenceCount: Int,
    val firstSeen: Long?,
    val lastSeen: Long?,
    val severity: Severity,
    val rootCause: String?,
    val recommendation: String?
)

data class PerformanceMetric(
    val id: String,
    val scanJobId: String,
    val key: String,
    val value: Double,
    val unit: String,
    val thresholdWarn: Double?,
    val thresholdCritical: Double?,
    val rating: Rating,
    val detailsJson: String?,
    val measuredAt: Long
)

data class AccessibilityIssue(
    val id: String,
    val scanJobId: String,
    val checkId: String,
    val wcagRef: String?,
    val severity: Severity,
    val description: String,
    val filePath: String?,
    val lineStart: Int?,
    val elementRef: String?,
    val measuredValue: Double?,
    val expectedValue: Double?,
    val remediation: String,
    val createdAt: Long
)

data class ReportRecord(
    val id: String, val scanJobId: String, val format: String,
    val fileUri: String, val fileSize: Long, val createdAt: Long
)

data class ScanProgress(val scanId: String, val percent: Int, val stage: String, val message: String? = null)

@Serializable
data class Thresholds(
    val totalAssetWarn: Double = 10_000_000.0, val totalAssetCritical: Double = 30_000_000.0,
    val largestAssetWarn: Double = 1_000_000.0, val largestAssetCritical: Double = 3_000_000.0,
    val largeImageCountWarn: Double = 5.0, val largeImageCountCritical: Double = 20.0,
    val bundleWarn: Double = 1_000_000.0, val bundleCritical: Double = 3_000_000.0,
    val responseWarnMs: Double = 800.0, val responseCriticalMs: Double = 2_000.0,
    val payloadWarn: Double = 1_000_000.0, val payloadCritical: Double = 3_000_000.0,
    val apkWarn: Double = 50_000_000.0, val apkCritical: Double = 150_000_000.0
)

@Serializable
data class ScanConfig(
    val maxFileBytes: Long = 2L * 1024 * 1024,
    val maxLogBytes: Long = 50L * 1024 * 1024,
    val thresholds: Thresholds = Thresholds()
)

/** Aplikasi terinstal di perangkat (Android). */
data class InstalledAppInfo(
    val packageName: String, val label: String, val versionName: String?,
    val isSystem: Boolean, val apkBytes: Long
)
