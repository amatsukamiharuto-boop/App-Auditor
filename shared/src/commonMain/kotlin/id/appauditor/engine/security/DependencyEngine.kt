package id.appauditor.engine.security

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.util.compareVersions
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.serialization.json.*

/** Advisori bawaan (subset kecil CVE terkenal). Perluas lewat daftar ini atau muat dari JSON. */
data class Advisory(
    val ecosystem: String, val name: String, val fixedIn: String,
    val cve: String, val severity: Severity, val summary: String
)

object AdvisoryDb {
    val all = listOf(
        Advisory("maven", "org.apache.logging.log4j:log4j-core", "2.17.1", "CVE-2021-44228", Severity.CRITICAL, "Log4Shell: eksekusi kode jarak jauh via JNDI lookup"),
        Advisory("maven", "commons-collections:commons-collections", "3.2.2", "CVE-2015-7501", Severity.HIGH, "Deserialisasi tidak aman memungkinkan RCE"),
        Advisory("maven", "org.springframework:spring-beans", "5.3.18", "CVE-2022-22965", Severity.CRITICAL, "Spring4Shell: RCE lewat data binding"),
        Advisory("maven", "com.google.code.gson:gson", "2.8.9", "CVE-2022-25647", Severity.MEDIUM, "Deserialisasi data tak tepercaya dapat memicu DoS"),
        Advisory("npm", "lodash", "4.17.21", "CVE-2021-23337", Severity.HIGH, "Command injection pada _.template"),
        Advisory("npm", "minimist", "1.2.6", "CVE-2021-44906", Severity.CRITICAL, "Prototype pollution"),
        Advisory("npm", "node-fetch", "2.6.7", "CVE-2022-0235", Severity.HIGH, "Kebocoran header sensitif pada redirect"),
        Advisory("npm", "axios", "0.21.2", "CVE-2021-3749", Severity.HIGH, "ReDoS pada trim")
    )
}

class DependencyEngine(private val advisories: List<Advisory> = AdvisoryDb.all) : AuditEngine {
    override val id = "DEP"
    override val displayName = "Kerentanan Dependensi"

    private val gradleDep = Regex("""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath|kapt|ksp)\s*\(?\s*["']([\w.\-]+):([\w.\-]+):([\w.\-+]+)["']""")

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val manifests = setOf("build.gradle", "build.gradle.kts", "package.json")
        scanTextFiles(ctx, { it.name in manifests }) { entry, text ->
            val path = normalizePath(entry.path)
            if (entry.name == "package.json") {
                val deps = parsePackageJson(text)
                deps.forEach { (name, version) -> check("npm", name, version, text, path, ctx)?.let { emit(EngineEvent.FindingFound(it)) } }
            } else {
                var line = 0
                for (l in text.lineSequence()) {
                    line++
                    val m = gradleDep.find(l) ?: continue
                    val (g, a, v) = m.destructured
                    check("maven", "$g:$a", v, l, path, ctx, line)?.let { emit(EngineEvent.FindingFound(it)) }
                }
            }
        }
    }

    private fun parsePackageJson(text: String): Map<String, String> = try {
        val root = Json.parseToJsonElement(text).jsonObject
        buildMap {
            for (section in listOf("dependencies", "devDependencies")) {
                root[section]?.jsonObject?.forEach { (k, v) ->
                    (v as? JsonPrimitive)?.contentOrNull?.let { put(k, it.trimStart('^', '~', '>', '=', ' ')) }
                }
            }
        }
    } catch (e: Exception) {
        emptyMap()
    }

    private fun check(eco: String, name: String, version: String, snippet: String, path: String, ctx: AuditContext, line: Int? = null): Finding? {
        val adv = advisories.firstOrNull { it.ecosystem == eco && it.name == name } ?: return null
        if (version.firstOrNull()?.isDigit() != true || compareVersions(version, adv.fixedIn) >= 0) return null
        return ctx.newFinding(
            FindingCategory.DEPENDENCY, "DEP-${adv.cve}", "Dependensi rentan: $name $version",
            "${adv.summary} (${adv.cve}). Versi aman: ${adv.fixedIn}+.", adv.severity,
            "Perbarui $name ke versi ${adv.fixedIn} atau lebih baru dan jalankan ulang test.",
            Confidence.HIGH, path, line, line, snippet.take(200), null, "CWE-1104", "A06:2021"
        )
    }
}
