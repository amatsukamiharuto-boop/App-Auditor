package id.appauditor

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import id.appauditor.engine.*
import id.appauditor.engine.security.ManifestEngine
import id.appauditor.model.*
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.util.Date

object InstalledApps {
    const val PREFIX = "app://"

    fun packageOf(uri: String) = uri.removePrefix(PREFIX)

    @Suppress("DEPRECATION")
    fun list(context: Context): List<InstalledAppInfo> {
        val pm = context.packageManager
        return pm.getInstalledApplications(0).mapNotNull { ai ->
            try {
                val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                val version = try { pm.getPackageInfo(ai.packageName, 0).versionName } catch (e: Exception) { null }
                InstalledAppInfo(ai.packageName, pm.getApplicationLabel(ai).toString(), version, system, java.io.File(ai.sourceDir).length())
            } catch (e: Exception) {
                null
            }
        }.sortedBy { it.label.lowercase() }
    }

    fun label(context: Context, pkg: String): String = try {
        val pm = context.packageManager
        @Suppress("DEPRECATION")
        "${pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0))} ($pkg)"
    } catch (e: Exception) {
        "$pkg (tidak terinstal)"
    }
}

/**
 * Audit konfigurasi aplikasi TERINSTAL lewat PackageManager (lebih andal daripada mengurai manifest biner):
 * flag aplikasi, targetSdk, permission, komponen ter-export, dan tanda tangan.
 */
class InstalledAppEngine(private val context: Context) : AuditEngine {
    override val id = "APP_MANIFEST"
    override val displayName = "Konfigurasi aplikasi terinstal"

    @Suppress("DEPRECATION")
    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val pkg = InstalledApps.packageOf(ctx.project.sourceUri)
        val pm = context.packageManager
        val signFlag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val info: PackageInfo = try {
            pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or signFlag)
        } catch (e: PackageManager.NameNotFoundException) {
            emit(EngineEvent.Note("Aplikasi $pkg tidak ditemukan (sudah dihapus?)."))
            emit(EngineEvent.Progress(100)); return@flow
        }
        val app = info.applicationInfo ?: run { emit(EngineEvent.Progress(100)); return@flow }
        val where = "$pkg (terinstal)"

        suspend fun f(cat: FindingCategory, rule: String, title: String, desc: String, sev: Severity, fix: String, cwe: String?, conf: Confidence = Confidence.HIGH, snip: String? = null) =
            emit(EngineEvent.FindingFound(ctx.newFinding(cat, rule, title, desc, sev, fix, conf, filePath = where, snippet = snip, cwe = cwe, owasp = "M8")))

        emit(EngineEvent.Progress(10, "Flag aplikasi"))
        val flags = app.flags
        if (flags and ApplicationInfo.FLAG_DEBUGGABLE != 0)
            f(FindingCategory.SECURITY_SAST, "MAN-DEBUG-001", "Aplikasi debuggable", "Paket terinstal bisa di-debug dan dimodifikasi saat runtime.", Severity.HIGH,
                "Rilis dengan android:debuggable=false (default pada build release).", "CWE-489")
        if (flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0)
            f(FindingCategory.SECURITY_SAST, "MAN-BACKUP-001", "allowBackup aktif", "Data aplikasi dapat diekstrak lewat backup.", Severity.MEDIUM,
                "Set allowBackup=false atau kecualikan data sensitif lewat dataExtractionRules.", "CWE-530")
        if (flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0)
            f(FindingCategory.SECURITY_SAST, "MAN-CLEAR-001", "Cleartext HTTP diizinkan", "Lalu lintas tanpa TLS diperbolehkan (eksplisit atau default karena targetSdk < 28).", Severity.MEDIUM,
                "Set usesCleartextTraffic=false dan naikkan targetSdk.", "CWE-319")
        if (flags and ApplicationInfo.FLAG_TEST_ONLY != 0)
            f(FindingCategory.SECURITY_SAST, "MAN-TESTONLY-001", "Paket testOnly", "Build testOnly tidak boleh didistribusikan.", Severity.LOW, "Rilis tanpa flag testOnly.", null)

        val target = app.targetSdkVersion
        when {
            target < 28 -> f(FindingCategory.SECURITY_SAST, "APP-TARGET-001", "targetSdk sangat lama ($target)", "Melewatkan banyak proteksi platform modern.", Severity.HIGH, "Naikkan targetSdk ke 34+.", "CWE-1104")
            target < 33 -> f(FindingCategory.SECURITY_SAST, "APP-TARGET-001", "targetSdk lama ($target)", "Belum memakai perilaku keamanan Android 13+.", Severity.MEDIUM, "Naikkan targetSdk ke 34+.", "CWE-1104")
            target < 34 -> f(FindingCategory.SECURITY_SAST, "APP-TARGET-001", "targetSdk belum terbaru ($target)", "Persyaratan Google Play terkini meminta 34+.", Severity.LOW, "Naikkan targetSdk.", null)
        }

        emit(EngineEvent.Progress(35, "Permission"))
        val risky = ManifestEngine().riskyPerms
        val perms = info.requestedPermissions ?: emptyArray()
        val pflags = info.requestedPermissionsFlags
        perms.forEachIndexed { i, p ->
            val short = p.removePrefix("android.permission.")
            val sev = risky[short] ?: return@forEachIndexed
            val granted = pflags != null && i < pflags.size && (pflags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            f(FindingCategory.PERMISSION, "MAN-PERM-001", "Permission sensitif: $short${if (granted) " (sedang diberikan)" else ""}",
                "Aplikasi meminta $p; status saat ini: ${if (granted) "DIBERIKAN" else "belum diberikan"}.", sev,
                "Pastikan benar-benar diperlukan; minta saat runtime dan gunakan alternatif yang lebih sempit.", "CWE-250")
        }

        emit(EngineEvent.Progress(60, "Komponen ter-export"))
        var shown = 0
        for (s in info.services.orEmpty()) if (s.exported && s.permission == null && shown++ < 20)
            f(FindingCategory.SECURITY_SAST, "MAN-EXPORT-002", "Service ter-export tanpa permission", "Service dapat dipanggil/di-bind aplikasi lain.", Severity.MEDIUM,
                "Set exported=false atau lindungi dengan permission bertipe signature.", "CWE-926", Confidence.MEDIUM, s.name)
        shown = 0
        for (r in info.receivers.orEmpty()) if (r.exported && r.permission == null && shown++ < 20)
            f(FindingCategory.SECURITY_SAST, "MAN-EXPORT-003", "Receiver ter-export tanpa permission", "Broadcast dapat dikirim aplikasi lain.", Severity.LOW,
                "Set exported=false atau tambahkan permission.", "CWE-926", Confidence.LOW, r.name)
        shown = 0
        for (p in info.providers.orEmpty()) if (p.exported && p.readPermission == null && p.writePermission == null && p.permission == null && shown++ < 20)
            f(FindingCategory.SECURITY_SAST, "MAN-EXPORT-004", "ContentProvider ter-export tanpa permission", "Data dapat dibaca/ditulis aplikasi lain.", Severity.HIGH,
                "Set exported=false atau definisikan readPermission/writePermission.", "CWE-926", Confidence.MEDIUM, p.name)

        emit(EngineEvent.Progress(80, "Tanda tangan"))
        val sigs: Array<Signature>? = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        for (sig in sigs.orEmpty()) {
            try {
                val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(sig.toByteArray())) as X509Certificate
                val subject = cert.subjectX500Principal.name
                if (subject.contains("Android Debug", true))
                    f(FindingCategory.SECURITY_SAST, "SIGN-DEBUG-001", "Ditandatangani dengan debug key", "Sertifikat debug publik; siapa pun dapat menandatangani APK pengganti.", Severity.HIGH,
                        "Tanda tangani rilis dengan keystore produksi (Play App Signing).", "CWE-321", snip = subject)
                val key = cert.publicKey
                if (key is RSAPublicKey && key.modulus.bitLength() < 2048)
                    f(FindingCategory.SECURITY_SAST, "SIGN-KEY-001", "Kunci RSA < 2048 bit", "Panjang kunci tanda tangan lemah (${key.modulus.bitLength()} bit).", Severity.HIGH,
                        "Buat keystore baru RSA 2048+/EC dan gunakan key rotation.", "CWE-326")
                val alg = cert.sigAlgName.uppercase()
                if (alg.contains("MD5") || alg.contains("SHA1"))
                    f(FindingCategory.SECURITY_SAST, "SIGN-ALG-001", "Algoritma sertifikat lemah (${cert.sigAlgName})", "Sertifikat ditandatangani dengan hash lemah.", Severity.MEDIUM,
                        "Gunakan sertifikat SHA-256.", "CWE-328")
                if (cert.notAfter.before(Date()))
                    f(FindingCategory.SECURITY_SAST, "SIGN-EXP-001", "Sertifikat penandatangan kedaluwarsa", "Masa berlaku berakhir ${cert.notAfter}.", Severity.MEDIUM,
                        "Rotasi sertifikat dan rilis pembaruan.", "CWE-298")
            } catch (e: Exception) { /* sertifikat tidak terbaca */ }
        }
        emit(EngineEvent.Progress(100))
    }
}
