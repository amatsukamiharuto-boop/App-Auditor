package id.appauditor.engine.quality

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.vfs.FileTypes
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/** Linting heuristik: bukan pengganti compiler/detekt, tetapi cepat dan tanpa dependensi toolchain. */
class LintEngine : AuditEngine {
    override val id = "LINT"
    override val displayName = "Code Quality & Lint"

    private val cLike = setOf("kt", "kts", "java", "js", "jsx", "ts", "tsx", "c", "cpp", "h", "cs", "go", "rs", "swift", "dart", "scala", "php")
    private val jvm = setOf("kt", "java", "kts")

    private class LineRule(val id: String, val title: String, val sev: Severity, val re: Regex, val fix: String, val exts: Set<String>?, val cwe: String? = null)

    private val lineRules = listOf(
        LineRule("LINT-PRINTST-001", "printStackTrace() di kode produksi", Severity.LOW, Regex("""\.printStackTrace\(\)"""),
            "Gunakan logger terstruktur dan tangani exception secara eksplisit.", setOf("kt", "java"), "CWE-209"),
        LineRule("LINT-TODO-001", "Penanda TODO/FIXME tertinggal", Severity.LOW, Regex("""\b(TODO|FIXME|HACK|XXX)\b"""),
            "Selesaikan atau pindahkan ke issue tracker.", cLike + setOf("py")),
        LineRule("LINT-GLOBALSCOPE-001", "GlobalScope.launch (risiko kebocoran coroutine)", Severity.MEDIUM, Regex("""GlobalScope\.(launch|async)"""),
            "Gunakan scope terikat lifecycle (viewModelScope/lifecycleScope/CoroutineScope sendiri) dan batalkan saat selesai.", setOf("kt")),
        LineRule("LINT-ASYNCTASK-001", "AsyncTask deprecated", Severity.LOW, Regex("""extends\s+AsyncTask|:\s*AsyncTask<"""),
            "Ganti dengan coroutines/Executor.", jvm),
        LineRule("LINT-SYSOUT-001", "System.out / console.log tertinggal", Severity.LOW, Regex("""System\.(out|err)\.print|\bconsole\.(log|debug)\("""),
            "Gunakan logger dengan level dan hapus dari rilis.", jvm + setOf("js", "ts", "jsx", "tsx")),
        LineRule("LINT-EQ-001", "Perbandingan longgar (==) di JavaScript", Severity.LOW, Regex("""[^=!<>]==[^=]|!=[^=]"""),
            "Gunakan === dan !==.", setOf("js", "jsx")),
        LineRule("LINT-BUSYWAIT-001", "Thread.sleep di kode (potensi blokir UI)", Severity.LOW, Regex("""Thread\.sleep\("""),
            "Gunakan delay() (coroutines) atau scheduler; jangan blokir main thread.", jvm),
        LineRule("LINT-STATICCTX-001", "Field static menyimpan Context/Activity/View (memory leak)", Severity.MEDIUM,
            Regex("""static\s+(private\s+|public\s+|protected\s+)?(final\s+)?(Context|Activity|View|Fragment)\s+\w+\s*(;|=)"""),
            "Simpan applicationContext atau WeakReference; jangan menahan Activity/View di field static.", setOf("java")),
        LineRule("LINT-LATEINIT-CTX-001", "lateinit var Context/Activity/View di companion/object (memory leak)", Severity.MEDIUM,
            Regex("""lateinit\s+var\s+\w+\s*:\s*(Context|Activity|View|Fragment)\b"""),
            "Hindari referensi global ke komponen UI; gunakan applicationContext/WeakReference.", setOf("kt"))
    )

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        scanTextFiles(ctx, { FileTypes.isCode(it) }) { entry, text ->
            val path = normalizePath(entry.path)
            var count = 0
            suspend fun add(cat: FindingCategory, id: String, title: String, desc: String, sev: Severity, fix: String, line: Int?, snip: String?, cwe: String?, conf: Confidence = Confidence.MEDIUM) {
                count++
                emit(EngineEvent.FindingFound(ctx.newFinding(cat, id, title, desc, sev, fix, conf, path, line, line, snip, null, cwe, null)))
            }

            // 1) Aturan per-baris
            val applicable = lineRules.filter { it.exts == null || entry.extension in it.exts }
            var n = 0
            val perRule = HashMap<String, Int>()
            for (line in text.lineSequence()) {
                n++
                if (line.length > 1000) continue
                val t = line.trimStart()
                if (t.startsWith("//") && !t.contains("TODO") && !t.contains("FIXME")) continue
                for (r in applicable) {
                    if (r.id == "LINT-EQ-001" && (t.startsWith("//") || t.startsWith("*"))) continue
                    if ((perRule[r.id] ?: 0) >= 5) continue
                    if (r.re.containsMatchIn(line)) {
                        perRule[r.id] = (perRule[r.id] ?: 0) + 1
                        add(FindingCategory.CODE_QUALITY, r.id, r.title, "Pola terdeteksi pada baris ini.", r.sev, r.fix, n, line, r.cwe, Confidence.MEDIUM)
                    }
                }
            }

            // 2) Catch kosong
            if (entry.extension in jvm + setOf("js", "ts", "cs", "php")) {
                for (m in Regex("""catch\s*(\([^)]*\))?\s*\{\s*\}""").findAll(text).take(5))
                    add(FindingCategory.CODE_QUALITY, "LINT-EMPTYCATCH-001", "Blok catch kosong (error ditelan)",
                        "Exception diabaikan tanpa log atau penanganan.", Severity.MEDIUM,
                        "Log error, tangani, atau lempar ulang; tambahkan komentar bila memang disengaja.", lineOfOffset(text, m.range.first), m.value, "CWE-390")
            }

            // 3) Receiver tanpa unregister (leak)
            if (entry.extension in jvm && text.contains("registerReceiver(") && !text.contains("unregisterReceiver("))
                add(FindingCategory.CODE_QUALITY, "LINT-LEAK-RECEIVER-001", "registerReceiver tanpa unregisterReceiver",
                    "BroadcastReceiver yang tidak di-unregister membocorkan Context.", Severity.MEDIUM,
                    "Unregister di lifecycle yang sepadan (onStop/onDestroy).", lineOfOffset(text, text.indexOf("registerReceiver(")), null, "CWE-401", Confidence.LOW)

            // 4) Operator !! berlebihan
            if (entry.extension == "kt") {
                val bangs = Regex("""\w!!""").findAll(text).count()
                if (bangs > 5) add(FindingCategory.CODE_QUALITY, "LINT-NPE-001", "Penggunaan !! berlebihan ($bangs kali)",
                    "Operator !! berisiko NullPointerException.", Severity.LOW, "Gunakan ?., ?:, requireNotNull, atau desain ulang nullability.", null, null, "CWE-476")
            }

            // 5) File terlalu panjang
            val lines = text.count { it == '\n' } + 1
            if (lines > 1000) add(FindingCategory.CODE_QUALITY, "LINT-LONGFILE-001", "File sangat panjang ($lines baris)",
                "File besar sulit dirawat dan diuji.", Severity.LOW, "Pecah menjadi kelas/modul dengan tanggung jawab tunggal.", null, null, null)

            // 6) Kurung tidak seimbang (heuristik sintaks)
            if (entry.extension in cLike) {
                BracketChecker.check(text)?.let { (line, msg) ->
                    add(FindingCategory.CODE_QUALITY, "LINT-SYNTAX-001", "Kemungkinan error sintaks: $msg",
                        "Kurung/kurawal tidak seimbang (heuristik, konfirmasi dengan compiler).", Severity.HIGH,
                        "Periksa pasangan { } ( ) [ ] di sekitar baris ini.", line, null, null, Confidence.LOW)
                }
            }
        }
    }

}

object BracketChecker {
    /** Mengembalikan (baris, pesan) bila tidak seimbang, null bila baik. Melewati string & komentar. */
    fun check(text: String): Pair<Int, String>? {
        val stack = ArrayList<Pair<Char, Int>>()
        var i = 0
        var line = 1
        val n = text.length
        while (i < n) {
            val c = text[i]
            when {
                c == '\n' -> { line++; i++ }
                c == '/' && i + 1 < n && text[i + 1] == '/' -> { while (i < n && text[i] != '\n') i++ }
                c == '/' && i + 1 < n && text[i + 1] == '*' -> {
                    i += 2
                    while (i + 1 < n && !(text[i] == '*' && text[i + 1] == '/')) { if (text[i] == '\n') line++; i++ }
                    i += 2
                }
                c == '"' && text.startsWith("\"\"\"", i) -> {
                    i += 3
                    while (i < n && !text.startsWith("\"\"\"", i)) { if (text[i] == '\n') line++; i++ }
                    i += 3
                }
                c == '"' || c == '\'' -> {
                    i++
                    while (i < n && text[i] != c && text[i] != '\n') { if (text[i] == '\\') i++; i++ }
                    i++
                }
                c == '`' -> { i++; while (i < n && text[i] != '`') { if (text[i] == '\n') line++; i++ }; i++ }
                c == '{' || c == '(' || c == '[' -> { stack.add(c to line); i++ }
                c == '}' || c == ')' || c == ']' -> {
                    val open = when (c) { '}' -> '{'; ')' -> '('; else -> '[' }
                    if (stack.isEmpty()) return line to "'$c' tanpa pasangan pembuka"
                    val top = stack.removeAt(stack.lastIndex)
                    if (top.first != open) return line to "'$c' tidak cocok dengan '${top.first}' di baris ${top.second}"
                    i++
                }
                else -> i++
            }
        }
        return stack.firstOrNull()?.let { it.second to "'${it.first}' tidak ditutup" }
    }
}
