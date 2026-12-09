package id.appauditor.engine.security

import id.appauditor.engine.*
import id.appauditor.model.*
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

class ManifestEngine : AuditEngine {
    override val id = "MANIFEST"
    override val displayName = "Permission & Manifest Android"

    internal val riskyPerms = mapOf(
        "MANAGE_EXTERNAL_STORAGE" to Severity.MEDIUM, "SYSTEM_ALERT_WINDOW" to Severity.MEDIUM,
        "READ_SMS" to Severity.MEDIUM, "SEND_SMS" to Severity.MEDIUM, "RECEIVE_SMS" to Severity.MEDIUM,
        "READ_CALL_LOG" to Severity.MEDIUM, "WRITE_CALL_LOG" to Severity.MEDIUM,
        "REQUEST_INSTALL_PACKAGES" to Severity.MEDIUM, "QUERY_ALL_PACKAGES" to Severity.LOW,
        "ACCESS_BACKGROUND_LOCATION" to Severity.MEDIUM, "ACCESS_FINE_LOCATION" to Severity.LOW,
        "RECORD_AUDIO" to Severity.LOW, "CAMERA" to Severity.LOW, "READ_CONTACTS" to Severity.LOW,
        "WRITE_CONTACTS" to Severity.LOW, "READ_PHONE_STATE" to Severity.LOW, "GET_ACCOUNTS" to Severity.LOW,
        "READ_EXTERNAL_STORAGE" to Severity.LOW, "WRITE_EXTERNAL_STORAGE" to Severity.LOW
    )
    private val perm = Regex("""<uses-permission[^>]*android:name\s*=\s*"android\.permission\.(\w+)"""")
    private val component = Regex("""<(activity|activity-alias|service|receiver|provider)\b[^>]*>""", RegexOption.DOT_MATCHES_ALL)
    private val app = Regex("""<application\b[^>]*>""", RegexOption.DOT_MATCHES_ALL)

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        scanTextFiles(ctx, { it.name == "AndroidManifest.xml" }) { entry, text ->
            val path = normalizePath(entry.path)
            fun f(rule: String, title: String, desc: String, sev: Severity, fix: String, offset: Int, snip: String, cwe: String?, cat: FindingCategory = FindingCategory.PERMISSION) =
                EngineEvent.FindingFound(ctx.newFinding(cat, rule, title, desc, sev, fix, Confidence.HIGH, path, lineOfOffset(text, offset), null, snip, null, cwe, "M8"))

            for (m in perm.findAll(text)) {
                val p = m.groupValues[1]
                val sev = riskyPerms[p] ?: continue
                emit(f("MAN-PERM-001", "Permission sensitif: $p", "Aplikasi meminta android.permission.$p.", sev,
                    "Pastikan permission benar-benar diperlukan, minta saat runtime dengan konteks jelas, dan gunakan alternatif yang lebih sempit (mis. Photo Picker, SAF).",
                    m.range.first, m.value, "CWE-250"))
            }
            val appTag = app.find(text)
            if (appTag != null) {
                val t = appTag.value
                val off = appTag.range.first
                if (Regex("""android:debuggable\s*=\s*"true"""").containsMatchIn(t))
                    emit(f("MAN-DEBUG-001", "android:debuggable=true", "Build rilis yang debuggable dapat diinspeksi/dimodifikasi.", Severity.HIGH,
                        "Hapus atribut ini dari manifest utama; biarkan build type debug yang mengaturnya.", off, t.take(200), "CWE-489", FindingCategory.SECURITY_SAST))
                if (Regex("""android:usesCleartextTraffic\s*=\s*"true"""").containsMatchIn(t))
                    emit(f("MAN-CLEAR-001", "Cleartext traffic diizinkan", "Aplikasi mengizinkan HTTP tanpa enkripsi.", Severity.MEDIUM,
                        "Set false dan batasi pengecualian domain lewat network_security_config.", off, t.take(200), "CWE-319", FindingCategory.SECURITY_SAST))
                if (!Regex("""android:allowBackup\s*=\s*"false"""").containsMatchIn(t))
                    emit(f("MAN-BACKUP-001", "allowBackup tidak dimatikan", "Data aplikasi dapat diambil lewat adb backup / cloud backup.", Severity.MEDIUM,
                        "Set android:allowBackup=\"false\" atau definisikan dataExtractionRules/fullBackupContent yang mengecualikan data sensitif.", off, t.take(200), "CWE-530", FindingCategory.SECURITY_SAST))
            }
            for (m in component.findAll(text)) {
                val t = m.value
                if (Regex("""android:exported\s*=\s*"true"""").containsMatchIn(t) && !t.contains("android:permission") && !t.contains("MAIN"))
                    emit(f("MAN-EXPORT-001", "Komponen ter-export tanpa permission", "Komponen dapat dipanggil aplikasi lain tanpa pembatasan.", Severity.LOW,
                        "Set exported=false bila tidak perlu, atau lindungi dengan android:permission bertipe signature.", m.range.first, t.take(200), "CWE-926", FindingCategory.SECURITY_SAST))
            }
        }
    }
}
