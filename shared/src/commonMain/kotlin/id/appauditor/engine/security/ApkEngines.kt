package id.appauditor.engine.security

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.util.compareVersions
import id.appauditor.vfs.readTextOrNull
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/** Ekstraksi string dari file biner (dex, resources.arsc, .so) — ASCII/UTF-8 dan UTF-16LE, streaming. */
class StringScanner(
    private val minLen: Int = 8,
    private val maxLen: Int = 400,
    private val sink: (String) -> Unit
) {
    private val a = StringBuilder()
    private val u = StringBuilder()
    private var expectZero = false
    private var pending = 0
    private var zeroRun = 0

    fun feed(buf: ByteArray, n: Int) {
        for (i in 0 until n) {
            val b = buf[i].toInt() and 0xFF
            val printable = b in 0x20..0x7E
            if (printable) { a.append(b.toChar()); if (a.length >= maxLen) flushA() } else flushA()

            if (b == 0) { zeroRun++; if (zeroRun >= 2) { flushU(); expectZero = false } } else zeroRun = 0
            if (expectZero) {
                if (b == 0) {
                    u.append(pending.toChar()); expectZero = false
                    if (u.length >= maxLen) flushU()
                } else {
                    flushU(); expectZero = false
                    if (printable) { pending = b; expectZero = true }
                }
            } else if (printable) {
                pending = b; expectZero = true
            } else if (b != 0) flushU()
        }
    }

    fun finish() { flushA(); flushU() }

    private fun flushA() { if (a.length >= minLen) sink(a.toString()); a.clear() }
    private fun flushU() { if (u.length >= minLen) sink(u.toString()); u.clear() }
}

object AdvisoryMatcher {
    fun find(eco: String, name: String, version: String, advisories: List<Advisory> = AdvisoryDb.all): Advisory? {
        val adv = advisories.firstOrNull { it.ecosystem == eco && it.name == name } ?: return null
        if (version.firstOrNull()?.isDigit() != true || compareVersions(version, adv.fixedIn) >= 0) return null
        return adv
    }
}

/**
 * Audit isi APK (terinstal atau bukan): secret, URL, dan indikator API berisiko di dalam
 * classes*.dex, resources.arsc, assets, res/raw, dan library native. Tanpa dekompilasi.
 */
class ApkStringsEngine : AuditEngine {
    override val id = "APK_STR"
    override val displayName = "String & Secret di dalam APK"

    private class Indicator(val needle: String, val rule: String, val title: String, val desc: String, val sev: Severity, val fix: String, val cwe: String?)

    private val secretRuleIds = setOf("SEC-SECRET-002", "SEC-SECRET-003", "SEC-SECRET-005", "SEC-SECRET-006", "SEC-SECRET-007")
    private val googleKey = Regex("""AIza[0-9A-Za-z_\-]{35}""")
    private val urlRe = Regex("""https?://[A-Za-z0-9._~:/?#\[\]@!&'()*+,;=%\-]{4,200}""")
    private val ignoredHosts = Regex("""^(localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|schemas\.android\.com|www\.w3\.org|schemas\.microsoft\.com|xmlns|.*\.example(\.com)?)$""", RegexOption.IGNORE_CASE)

    private val indicators = listOf(
        Indicator("AES/ECB", "APK-CRYPTO-001", "Mode AES/ECB dipakai", "String konfigurasi cipher AES/ECB ditemukan di kode.", Severity.HIGH,
            "Gunakan AES/GCM/NoPadding dengan IV acak unik.", "CWE-327"),
        Indicator("DESede/", "APK-CRYPTO-002", "Cipher 3DES dipakai", "Konfigurasi cipher DESede ditemukan.", Severity.MEDIUM,
            "Ganti dengan AES-GCM.", "CWE-327"),
        Indicator("ALLOW_ALL_HOSTNAME_VERIFIER", "APK-TLS-001", "Hostname verifier longgar", "Referensi ALLOW_ALL_HOSTNAME_VERIFIER di kode.", Severity.HIGH,
            "Gunakan verifikasi hostname bawaan.", "CWE-295"),
        Indicator("addJavascriptInterface", "APK-WEBVIEW-001", "WebView mengekspos objek native ke JavaScript", "Pemanggilan addJavascriptInterface ditemukan.", Severity.MEDIUM,
            "Pastikan hanya konten tepercaya yang dimuat dan batasi method dengan @JavascriptInterface.", "CWE-749"),
        Indicator("setAllowUniversalAccessFromFileURLs", "APK-WEBVIEW-002", "WebView akses universal dari file://", "API berisiko dipanggil (nilai tidak dapat dipastikan tanpa dekompilasi).", Severity.MEDIUM,
            "Pastikan diset false.", "CWE-200")
    )

    private fun scannable(e: id.appauditor.vfs.SourceEntry): Boolean {
        val n = e.path.substringAfterLast("!/")
        return n.endsWith(".dex") || n == "resources.arsc" || n.startsWith("assets/") || n.startsWith("res/raw/") ||
            (n.endsWith(".so") && e.size < 20L * 1024 * 1024)
    }

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val targets = ctx.entries.filter { scannable(it) }
        val rules = SastRules.all.filter { it.id in secretRuleIds }
        val seen = HashSet<String>()
        val cleartext = LinkedHashSet<String>()
        val hosts = LinkedHashSet<String>()
        var budget = 250L * 1024 * 1024
        var emitted = 0

        for ((i, e) in targets.withIndex()) {
            currentCoroutineContext().ensureActive()
            if (budget <= 0) { emit(EngineEvent.Note("Batas pemindaian string (250 MB) tercapai.")); break }
            val pending = ArrayList<Finding>()

            fun add(rule: String, title: String, desc: String, sev: Severity, fix: String, conf: Confidence, snippet: String, cwe: String?, key: String) {
                if (emitted + pending.size >= MAX_FINDINGS || !seen.add(key)) return
                pending += ctx.newFinding(FindingCategory.SECURITY_SAST, rule, title, desc, sev, fix, conf,
                    filePath = e.path, snippet = snippet, cwe = cwe, owasp = "M9")
            }
            fun mask(s: String) = if (s.length <= 12) s.take(4) + "…" else s.take(6) + "…" + s.takeLast(2)

            val scanner = StringScanner { s ->
                for (r in rules) if (r.regex.containsMatchIn(s))
                    add(r.id, r.title, r.description, r.severity, r.remediation, Confidence.HIGH, mask(s), r.cwe, "${r.id}|${mask(s)}")
                googleKey.find(s)?.let { m ->
                    add("APK-KEY-001", "Google API key tertanam di APK", "Key Google ditemukan di dalam paket (umum untuk Firebase/Maps).", Severity.MEDIUM,
                        "Pastikan key dibatasi (package name + SHA-1, daftar API) dan tidak punya akses ke layanan sensitif.", Confidence.MEDIUM, mask(m.value), "CWE-798", "APK-KEY-001|${m.value}")
                }
                for (ind in indicators) if (s.contains(ind.needle))
                    add(ind.rule, ind.title, ind.desc, ind.sev, ind.fix, Confidence.LOW, ind.needle, ind.cwe, ind.rule)
                if (s.contains("://")) for (m in urlRe.findAll(s)) {
                    val host = m.value.substringAfter("://").substringBefore('/').substringBefore(':').substringBefore('?')
                    if (host.isEmpty() || ignoredHosts.matches(host) || hosts.size > 500) continue
                    hosts.add(host)
                    if (m.value.startsWith("http://") && cleartext.size < 200) cleartext.add(m.value.take(120))
                }
            }

            val src = ctx.source.open(e)
            try {
                val buf = ByteArray(65536)
                var chunks = 0
                while (true) {
                    val n = src.read(buf)
                    if (n < 0) break
                    scanner.feed(buf, n)
                    budget -= n
                    if (++chunks % 256 == 0) currentCoroutineContext().ensureActive()
                    if (budget <= 0) break
                }
                scanner.finish()
            } finally {
                src.close()
            }
            for (f in pending) { emit(EngineEvent.FindingFound(f)); emitted++ }
            emit(EngineEvent.Progress(((i + 1) * 100) / maxOf(1, targets.size), e.path))
        }

        if (cleartext.isNotEmpty())
            emit(EngineEvent.FindingFound(ctx.newFinding(
                FindingCategory.SECURITY_SAST, "APK-NET-001", "APK memuat ${cleartext.size} URL HTTP tanpa enkripsi",
                "URL http:// di dalam paket dapat dipakai untuk lalu lintas tanpa TLS (sebagian mungkin hanya referensi/dokumentasi).",
                Severity.LOW, "Gunakan HTTPS untuk semua endpoint dan blokir cleartext lewat network_security_config.",
                Confidence.LOW, snippet = cleartext.take(5).joinToString("\n"), cwe = "CWE-319", owasp = "M5")))
        if (hosts.isNotEmpty()) emit(EngineEvent.Note("Host ditemukan di APK (${hosts.size}): ${hosts.take(10).joinToString(", ")}"))
        emit(EngineEvent.Progress(100))
    }

    companion object { private const val MAX_FINDINGS = 200 }
}

/** Inventaris library (META-INF/maven/**/pom.properties) vs advisori, plus cek ABI native 64-bit. */
class ApkLibraryEngine : AuditEngine {
    override val id = "APK_LIB"
    override val displayName = "Library & ABI di dalam APK"

    private val abiRe = Regex("""^(?:[^/]+!/)?lib/([^/]+)/""")

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val poms = ctx.entries.filter { it.path.contains("META-INF/maven/") && it.name == "pom.properties" && it.size in 1..4096 }
        var libs = 0
        for (e in poms) {
            currentCoroutineContext().ensureActive()
            val text = try { ctx.source.readTextOrNull(e, 4096) } catch (ex: Exception) { null } ?: continue
            val props = text.lineSequence().mapNotNull { l ->
                l.split('=', limit = 2).takeIf { it.size == 2 }?.let { it[0].trim() to it[1].trim() }
            }.toMap()
            val g = props["groupId"] ?: continue
            val a = props["artifactId"] ?: continue
            val v = props["version"] ?: continue
            libs++
            val adv = AdvisoryMatcher.find("maven", "$g:$a", v) ?: continue
            emit(EngineEvent.FindingFound(ctx.newFinding(
                FindingCategory.DEPENDENCY, "DEP-${adv.cve}", "Library rentan di dalam APK: $g:$a $v",
                "${adv.summary} (${adv.cve}). Versi aman: ${adv.fixedIn}+.", adv.severity,
                "Perbarui library ke ${adv.fixedIn}+ dan rilis ulang aplikasi.", Confidence.HIGH,
                filePath = e.path, snippet = "$g:$a:$v", cwe = "CWE-1104", owasp = "M2")))
        }
        val abis = ctx.entries.mapNotNull { abiRe.find(it.path)?.groupValues?.get(1) }.toSet()
        if (abis.isNotEmpty() && abis.none { it == "arm64-v8a" || it == "x86_64" })
            emit(EngineEvent.FindingFound(ctx.newFinding(
                FindingCategory.DEPENDENCY, "APK-ABI-001", "Library native tanpa dukungan 64-bit",
                "APK hanya memuat ABI: ${abis.joinToString()}. Perangkat modern dan Google Play mensyaratkan 64-bit.", Severity.MEDIUM,
                "Sertakan arm64-v8a (dan x86_64) pada build native.", Confidence.HIGH, snippet = abis.joinToString())))
        emit(EngineEvent.Note("Library Maven terdeteksi: $libs • ABI native: ${abis.ifEmpty { setOf("-") }.joinToString()}"))
        emit(EngineEvent.Progress(100))
    }
}
