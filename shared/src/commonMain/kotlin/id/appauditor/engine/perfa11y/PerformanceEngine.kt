package id.appauditor.engine.perfa11y

import id.appauditor.engine.*
import id.appauditor.engine.security.AuthorizationGuard
import id.appauditor.engine.security.Http
import id.appauditor.model.*
import id.appauditor.util.newId
import id.appauditor.util.nowMs
import id.appauditor.vfs.ApkSized
import id.appauditor.vfs.FileTypes
import io.ktor.client.request.*
import io.ktor.client.statement.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.TimeSource

class PerformanceEngine : AuditEngine {
    override val id = "PERF"
    override val displayName = "Performa (aset, payload, respons)"

    private fun rate(v: Double, warn: Double, crit: Double) = when {
        v >= crit -> Rating.POOR
        v >= warn -> Rating.NEEDS_IMPROVEMENT
        else -> Rating.GOOD
    }

    private fun metric(ctx: AuditContext, key: String, v: Double, unit: String, warn: Double, crit: Double, details: String? = null) =
        EngineEvent.MetricRecorded(PerformanceMetric(newId(), ctx.scanJobId, key, v, unit, warn, crit, rate(v, warn, crit), details, nowMs()))

    private fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"")

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val th = ctx.config.thresholds
        emit(EngineEvent.Progress(10, "Menghitung ukuran aset"))

        val assetExt = FileTypes.images + FileTypes.media + FileTypes.fonts + setOf("so", "pdf", "apk", "aab", "zip")
        val assets = ctx.entries.filter { it.extension in assetExt }
        val totalAssets = assets.sumOf { it.size }
        val top = assets.sortedByDescending { it.size }.take(10)
        val details = top.joinToString(prefix = "[", postfix = "]") { "{\"path\":\"${esc(it.path)}\",\"bytes\":${it.size}}" }
        emit(metric(ctx, "TOTAL_ASSET_BYTES", totalAssets.toDouble(), "bytes", th.totalAssetWarn, th.totalAssetCritical, details))
        emit(metric(ctx, "LARGEST_ASSET_BYTES", (top.firstOrNull()?.size ?: 0L).toDouble(), "bytes", th.largestAssetWarn, th.largestAssetCritical, details))
        (ctx.source as? ApkSized)?.let { emit(metric(ctx, "APK_SIZE_BYTES", it.apkBytes.toDouble(), "bytes", th.apkWarn, th.apkCritical)) }
        val bigImages = assets.count { it.extension in FileTypes.images && it.size > 500_000 }
        emit(metric(ctx, "LARGE_IMAGE_COUNT", bigImages.toDouble(), "count", th.largeImageCountWarn, th.largeImageCountCritical))

        emit(EngineEvent.Progress(45, "Menghitung bundle web"))
        val web = ctx.entries.filter { it.extension in FileTypes.web && !it.name.endsWith(".map") }
        val bundles = web.filter { it.extension == "js" || it.extension == "css" || it.extension == "wasm" }
        if (bundles.isNotEmpty()) {
            val bd = bundles.sortedByDescending { it.size }.take(10)
                .joinToString(prefix = "[", postfix = "]") { "{\"path\":\"${esc(it.path)}\",\"bytes\":${it.size}}" }
            emit(metric(ctx, "WEB_BUNDLE_BYTES", bundles.sumOf { it.size }.toDouble(), "bytes", th.bundleWarn, th.bundleCritical, bd))
        }

        // Respons & payload endpoint (hanya jika diotorisasi)
        if (AuthorizationGuard.check(ctx.project) == null) {
            emit(EngineEvent.Progress(65, "Mengukur respons endpoint"))
            val url = ctx.project.targetBaseUrl!!.trim()
            val client = Http.client()
            try {
                val times = ArrayList<Double>()
                var payload = 0L
                repeat(3) {
                    try {
                        val mark = TimeSource.Monotonic.markNow()
                        val r = client.get(url)
                        val body = r.readRawBytes()
                        times += mark.elapsedNow().inWholeMilliseconds.toDouble()
                        payload = body.size.toLong()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        emit(EngineEvent.Note("Pengukuran respons gagal: ${e.message?.take(120)}"))
                        return@repeat
                    }
                    delay(400)
                }
                if (times.isNotEmpty()) {
                    val median = times.sorted()[times.size / 2]
                    emit(metric(ctx, "RESPONSE_MS", median, "ms", th.responseWarnMs, th.responseCriticalMs))
                    emit(metric(ctx, "PAYLOAD_BYTES", payload.toDouble(), "bytes", th.payloadWarn, th.payloadCritical))
                }
            } finally {
                client.close()
            }
        } else {
            emit(EngineEvent.Note("Pengukuran respons dilewati (URL target/otorisasi tidak tersedia)."))
        }
        emit(EngineEvent.Progress(100))
    }
}
