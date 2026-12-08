package id.appauditor.engine.security

import id.appauditor.engine.*
import id.appauditor.model.*
import io.ktor.client.*
import io.ktor.client.plugins.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlin.coroutines.cancellation.CancellationException

object Http {
    /** Klien non-destruktif: tidak mengikuti redirect, timeout ketat. */
    fun client(): HttpClient = HttpClient {
        followRedirects = false
        expectSuccess = false
        install(HttpTimeout) {
            requestTimeoutMillis = 15_000
            connectTimeoutMillis = 8_000
            socketTimeoutMillis = 15_000
        }
        install(UserAgent) { agent = "AppAuditor/1.0 (authorized-security-check)" }
    }
}

/** Guard otorisasi: DAST hanya berjalan untuk target yang dikonfirmasi milik/izin pengguna. */
object AuthorizationGuard {
    fun check(project: Project): String? = when {
        !project.dastAuthorized -> "DAST dilewati: konfirmasi otorisasi pengujian belum dicentang."
        project.targetBaseUrl.isNullOrBlank() -> "DAST dilewati: URL target belum diisi."
        !(project.targetBaseUrl.startsWith("http://") || project.targetBaseUrl.startsWith("https://")) ->
            "DAST dilewati: URL target harus diawali http:// atau https://."
        else -> null
    }
}

class DastEngine(private val requestDelayMs: Long = 500) : AuditEngine {
    override val id = "DAST"
    override val displayName = "Dynamic Security (DAST)"

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        AuthorizationGuard.check(ctx.project)?.let {
            emit(EngineEvent.Note(it))
            emit(EngineEvent.Progress(100))
            return@flow
        }
        val url = ctx.project.targetBaseUrl!!.trim()
        val client = Http.client()
        try {
            emit(EngineEvent.Progress(10, "Memeriksa $url"))
            val isHttps = url.startsWith("https://")
            fun f(rule: String, title: String, desc: String, sev: Severity, fix: String, cwe: String?, conf: Confidence = Confidence.HIGH) =
                EngineEvent.FindingFound(ctx.newFinding(FindingCategory.SECURITY_DAST, rule, title, desc, sev, fix, conf, endpoint = url, cwe = cwe, owasp = "A05:2021"))

            if (!isHttps) emit(f("DAST-TLS-001", "Endpoint tidak memakai HTTPS", "Seluruh lalu lintas dikirim tanpa enkripsi.", Severity.HIGH,
                "Aktifkan TLS, redirect HTTP→HTTPS, dan HSTS.", "CWE-319"))

            val resp = try {
                client.get(url)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val msg = e.message ?: e::class.simpleName.orEmpty()
                if (isHttps && Regex("ssl|certificate|pkix|handshake|trust", RegexOption.IGNORE_CASE).containsMatchIn(msg))
                    emit(f("DAST-TLS-002", "Sertifikat TLS tidak valid", "Koneksi TLS gagal: ${msg.take(160)}", Severity.CRITICAL,
                        "Pasang sertifikat valid dari CA tepercaya (rantai lengkap, belum kedaluwarsa, hostname cocok).", "CWE-295"))
                else emit(EngineEvent.Note("Target tidak dapat dijangkau: ${msg.take(160)}"))
                emit(EngineEvent.Progress(100))
                return@flow
            }

            val h = resp.headers
            emit(EngineEvent.Progress(40, "Memeriksa header keamanan"))
            if (isHttps && h["Strict-Transport-Security"] == null)
                emit(f("DAST-HDR-001", "Header HSTS tidak ada", "Strict-Transport-Security tidak dikirim.", Severity.MEDIUM,
                    "Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains", "CWE-319"))
            val csp = h["Content-Security-Policy"]
            if (csp == null) emit(f("DAST-HDR-002", "Content-Security-Policy tidak ada", "Tanpa CSP, dampak XSS lebih besar.", Severity.MEDIUM,
                "Definisikan CSP ketat (default-src 'self') dan perlonggar bertahap.", "CWE-693"))
            if (h["X-Content-Type-Options"]?.contains("nosniff", true) != true)
                emit(f("DAST-HDR-003", "X-Content-Type-Options tidak ada", "Browser dapat melakukan MIME sniffing.", Severity.LOW,
                    "Tambahkan X-Content-Type-Options: nosniff", "CWE-693"))
            if (h["X-Frame-Options"] == null && csp?.contains("frame-ancestors", true) != true)
                emit(f("DAST-HDR-004", "Perlindungan clickjacking tidak ada", "Tidak ada X-Frame-Options / frame-ancestors.", Severity.MEDIUM,
                    "Tambahkan X-Frame-Options: DENY atau CSP frame-ancestors 'none'.", "CWE-1021"))
            if (h["Referrer-Policy"] == null)
                emit(f("DAST-HDR-005", "Referrer-Policy tidak ada", "URL dapat bocor lewat header Referer.", Severity.LOW,
                    "Tambahkan Referrer-Policy: strict-origin-when-cross-origin", "CWE-200"))
            val disclose = listOfNotNull(h["X-Powered-By"]?.let { "X-Powered-By: $it" }, h["Server"]?.takeIf { s -> s.any { c -> c.isDigit() } }?.let { "Server: $it" })
            if (disclose.isNotEmpty())
                emit(f("DAST-HDR-006", "Pengungkapan versi server", disclose.joinToString("; "), Severity.LOW,
                    "Sembunyikan banner versi pada web server / framework.", "CWE-200", Confidence.MEDIUM))

            emit(EngineEvent.Progress(60, "Memeriksa cookie"))
            for (c in h.getAll("Set-Cookie").orEmpty()) {
                val name = c.substringBefore('=').trim()
                val lower = c.lowercase()
                val missing = buildList {
                    if (isHttps && !lower.contains("secure")) add("Secure")
                    if (!lower.contains("httponly")) add("HttpOnly")
                    if (!lower.contains("samesite")) add("SameSite")
                }
                if (missing.isNotEmpty())
                    emit(f("DAST-COOKIE-001", "Cookie '$name' tanpa flag ${missing.joinToString("/")}", "Atribut keamanan cookie tidak lengkap.",
                        if ("Secure" in missing || "HttpOnly" in missing) Severity.MEDIUM else Severity.LOW,
                        "Set atribut ${missing.joinToString(", ")} pada cookie sesi.", "CWE-614"))
            }

            delay(requestDelayMs)
            emit(EngineEvent.Progress(80, "Memeriksa CORS"))
            try {
                val cors = client.get(url) { header("Origin", "https://evil.example") }
                val acao = cors.headers["Access-Control-Allow-Origin"]
                val creds = cors.headers["Access-Control-Allow-Credentials"]?.equals("true", true) == true
                if (acao == "https://evil.example" && creds)
                    emit(f("DAST-CORS-001", "CORS merefleksikan Origin + credentials", "Origin sembarang diizinkan beserta kredensial.", Severity.HIGH,
                        "Gunakan allowlist origin eksplisit; jangan refleksikan Origin saat credentials=true.", "CWE-942"))
                else if (acao == "*")
                    emit(f("DAST-CORS-002", "CORS mengizinkan semua origin", "Access-Control-Allow-Origin: *", Severity.LOW,
                        "Batasi ke origin yang dibutuhkan bila API berisi data non-publik.", "CWE-942", Confidence.MEDIUM))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) { /* pemeriksaan CORS opsional */ }
        } finally {
            client.close()
        }
        emit(EngineEvent.Progress(100))
    }
}
