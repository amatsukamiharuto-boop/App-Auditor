package id.appauditor.engine.security

import id.appauditor.model.Confidence
import id.appauditor.model.FindingCategory
import id.appauditor.model.Severity

class Rule(
    val id: String,
    val title: String,
    val description: String,
    val severity: Severity,
    val regex: Regex,
    val remediation: String,
    val cwe: String? = null,
    val owasp: String? = null,
    val confidence: Confidence = Confidence.MEDIUM,
    val extensions: Set<String>? = null,
    val exclude: Regex? = null,
    val category: FindingCategory = FindingCategory.SECURITY_SAST
)

object SastRules {
    private val I = RegexOption.IGNORE_CASE
    private val jvm = setOf("kt", "kts", "java", "scala")
    private val web = setOf("js", "jsx", "ts", "tsx", "html", "htm", "vue", "php")
    private val srcAll = jvm + web + setOf("py", "rb", "go", "cs", "swift", "dart", "c", "cpp", "sh")

    val all: List<Rule> = listOf(
        // ---------------- Hardcoded secrets ----------------
        Rule(
            "SEC-SECRET-001", "Kredensial hardcoded di source code",
            "Nilai yang menyerupai password/token/API key tertulis langsung di kode.",
            Severity.HIGH,
            Regex("""(api[_-]?key|apikey|secret|passwd|password|pwd|token|auth[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["'][^"'\s]{8,}["']""", I),
            "Pindahkan ke secret manager / environment variable / BuildConfig dari file yang tidak di-commit, lalu rotasi kredensial yang sudah bocor.",
            "CWE-798", "A07:2021", Confidence.MEDIUM,
            exclude = Regex("""(example|changeme|your[_-]|xxxx|placeholder|<|\{\{|BuildConfig|getenv|process\.env|\*{4}|R\.string)""", I)
        ),
        Rule(
            "SEC-SECRET-002", "AWS Access Key ID terdeteksi", "Pola AKIA… cocok dengan format access key AWS.",
            Severity.CRITICAL, Regex("""\bAKIA[0-9A-Z]{16}\b"""),
            "Cabut key di IAM, buat key baru, dan simpan lewat role/secret manager.", "CWE-798", "A07:2021", Confidence.HIGH
        ),
        Rule(
            "SEC-SECRET-003", "Private key tertanam", "Blok PEM private key ditemukan di dalam repositori.",
            Severity.CRITICAL, Regex("""-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"""),
            "Hapus dari repositori (termasuk riwayat git), terbitkan ulang key/sertifikat, simpan di keystore aman.",
            "CWE-321", "A02:2021", Confidence.HIGH
        ),
        Rule(
            "SEC-SECRET-004", "Google API key terdeteksi", "Pola AIza… cocok dengan format API key Google.",
            Severity.HIGH, Regex("""AIza[0-9A-Za-z_\-]{35}"""),
            "Batasi key (package name/SHA-1/referrer), pindahkan dari source, dan rotasi.", "CWE-798", "A07:2021", Confidence.HIGH
        ),
        Rule(
            "SEC-SECRET-005", "Token GitHub/Slack terdeteksi", "Format token layanan pihak ketiga ditemukan.",
            Severity.CRITICAL, Regex("""\bgh[pousr]_[A-Za-z0-9]{36,}\b|xox[baprs]-[0-9A-Za-z\-]{10,}"""),
            "Cabut token segera dan buat ulang dengan scope minimum.", "CWE-798", "A07:2021", Confidence.HIGH
        ),
        Rule(
            "SEC-SECRET-006", "JWT tertanam", "Token JWT ditulis langsung di kode.", Severity.MEDIUM,
            Regex("""eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"""),
            "Jangan menyimpan token di source; ambil saat runtime dan pastikan masa berlakunya singkat.", "CWE-798", "A07:2021"
        ),
        Rule(
            "SEC-SECRET-007", "Connection string berisi kredensial", "URL database/jdbc memuat user:password.",
            Severity.HIGH, Regex("""(jdbc:[a-z]+://|mongodb(\+srv)?://|postgres(ql)?://|mysql://|redis://)[^\s"']*:[^\s"'@/]+@""", I),
            "Gunakan environment variable atau secret manager untuk kredensial database.", "CWE-798", "A07:2021",
            exclude = Regex("""(user:pass|username:password|<|\{|\$)""", I)
        ),
        // ---------------- SQL Injection ----------------
        Rule(
            "SEC-SQLI-001", "Potensi SQL Injection (konkatenasi string)",
            "Query SQL dirangkai dengan operator + dari variabel.", Severity.HIGH,
            Regex("""["'](select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^"']*["']\s*\+\s*[\w.(]""", I),
            "Gunakan prepared statement / parameter binding (?) atau query builder ORM; jangan menyambung input ke SQL.",
            "CWE-89", "A03:2021", Confidence.MEDIUM, srcAll
        ),
        Rule(
            "SEC-SQLI-002", "Potensi SQL Injection (string template)",
            "Query SQL memakai interpolasi variabel di dalam string.", Severity.HIGH,
            Regex("""(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)[^"]*\$\{?\w""", I),
            "Gunakan parameter binding. Validasi nama tabel/kolom dinamis dengan allowlist.",
            "CWE-89", "A03:2021", Confidence.MEDIUM, jvm + setOf("js", "ts", "php", "rb", "swift")
        ),
        Rule(
            "SEC-SQLI-003", "Potensi SQL Injection (Python format)", "execute() menerima f-string atau format %.",
            Severity.HIGH, Regex("""\.(execute|executemany)\s*\(\s*(f["']|["'][^"']*%s[^"']*["']\s*%\s)""", I),
            "Gunakan cursor.execute(sql, params) dengan placeholder.", "CWE-89", "A03:2021", Confidence.MEDIUM, setOf("py")
        ),
        // ---------------- XSS / injeksi sisi klien ----------------
        Rule(
            "SEC-XSS-001", "Penulisan innerHTML/outerHTML", "Penugasan innerHTML dapat mengeksekusi script jika input tidak disanitasi.",
            Severity.MEDIUM, Regex("""\.(inner|outer)HTML\s*\+?=(?!=)"""),
            "Gunakan textContent atau sanitasi dengan library (mis. DOMPurify).", "CWE-79", "A03:2021", Confidence.MEDIUM, web
        ),
        Rule(
            "SEC-XSS-002", "document.write()", "document.write menyisipkan markup mentah.", Severity.MEDIUM,
            Regex("""document\.writeln?\s*\("""), "Gunakan manipulasi DOM yang aman.", "CWE-79", "A03:2021", Confidence.MEDIUM, web
        ),
        Rule(
            "SEC-XSS-003", "Render HTML mentah (React/Vue)", "dangerouslySetInnerHTML / v-html merender HTML tanpa escaping.",
            Severity.MEDIUM, Regex("""dangerouslySetInnerHTML|v-html\s*="""),
            "Hindari, atau sanitasi dulu input dengan allowlist tag.", "CWE-79", "A03:2021", Confidence.MEDIUM, web
        ),
        Rule(
            "SEC-XSS-004", "Penggunaan eval()", "eval mengeksekusi string sebagai kode.", Severity.HIGH,
            Regex("""\beval\s*\("""), "Ganti dengan parser/JSON.parse atau lookup eksplisit.", "CWE-95", "A03:2021",
            Confidence.MEDIUM, web + setOf("py", "php", "rb")
        ),
        Rule(
            "SEC-WEBVIEW-001", "WebView mengaktifkan JavaScript", "setJavaScriptEnabled(true) memperbesar permukaan serangan XSS.",
            Severity.MEDIUM, Regex("""setJavaScriptEnabled\(\s*true\s*\)"""),
            "Aktifkan hanya bila perlu, muat konten tepercaya (HTTPS), dan batasi navigasi.", "CWE-749", "M7", Confidence.MEDIUM, jvm
        ),
        Rule(
            "SEC-WEBVIEW-002", "addJavascriptInterface()", "Mengekspos objek native ke JavaScript.",
            Severity.MEDIUM, Regex("""addJavascriptInterface\s*\("""),
            "Pastikan hanya konten tepercaya yang dimuat dan beri anotasi @JavascriptInterface pada method minimum.", "CWE-749", "M7",
            Confidence.MEDIUM, jvm
        ),
        Rule(
            "SEC-WEBVIEW-003", "Akses file dari URL file://", "setAllowFileAccessFromFileURLs/UniversalAccess = true.",
            Severity.HIGH, Regex("""setAllow(FileAccessFromFileURLs|UniversalAccessFromFileURLs)\(\s*true\s*\)"""),
            "Set ke false.", "CWE-200", "M7", Confidence.HIGH, jvm
        ),
        // ---------------- Kriptografi / TLS ----------------
        Rule(
            "SEC-CRYPTO-001", "Hash lemah (MD5/SHA-1)", "MD5 dan SHA-1 tidak aman untuk integritas atau password.",
            Severity.MEDIUM, Regex("""MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"""", I),
            "Gunakan SHA-256+ untuk integritas; untuk password gunakan bcrypt/scrypt/Argon2.", "CWE-327", "A02:2021", Confidence.HIGH, jvm
        ),
        Rule(
            "SEC-CRYPTO-002", "Cipher lemah / mode ECB", "DES/RC4 atau AES default (ECB) tidak aman.",
            Severity.HIGH, Regex("""Cipher\.getInstance\(\s*"(DES|DESede|RC4|Blowfish)\b|Cipher\.getInstance\(\s*"AES(/ECB[^"]*)?"\s*\)"""),
            "Gunakan AES/GCM/NoPadding dengan IV acak unik per enkripsi.", "CWE-327", "A02:2021", Confidence.HIGH, jvm
        ),
        Rule(
            "SEC-TLS-001", "Validasi sertifikat/hostname dimatikan", "TrustManager/HostnameVerifier menerima semua sertifikat.",
            Severity.HIGH,
            Regex("""ALLOW_ALL_HOSTNAME_VERIFIER|[Tt]rustAll(Certs|Manager)|InsecureTrustManager|checkServerTrusted\([^)]*\)\s*\{\s*\}"""),
            "Gunakan trust store sistem; untuk dev gunakan CA debug, bukan bypass di kode rilis.", "CWE-295", "M5", Confidence.HIGH, jvm
        ),
        Rule(
            "SEC-TLS-002", "Error SSL diabaikan di WebView", "handler.proceed() pada onReceivedSslError.",
            Severity.HIGH, Regex("""handler\??\.proceed\(\)"""),
            "Panggil handler.cancel() dan tampilkan peringatan ke pengguna.", "CWE-295", "M5", Confidence.HIGH, jvm
        ),
        // ---------------- Penyimpanan & logging ----------------
        Rule(
            "SEC-STORE-001", "File dapat dibaca/ditulis aplikasi lain", "MODE_WORLD_READABLE/WRITEABLE.",
            Severity.HIGH, Regex("""MODE_WORLD_(READABLE|WRITEABLE)"""),
            "Gunakan MODE_PRIVATE dan FileProvider untuk berbagi.", "CWE-732", "M9", Confidence.HIGH, jvm
        ),
        Rule(
            "SEC-STORE-002", "Data sensitif di SharedPreferences tanpa enkripsi",
            "Key berisi password/token disimpan plaintext.", Severity.MEDIUM,
            Regex("""putString\(\s*"[^"]*(password|passwd|token|secret)[^"]*"""", I),
            "Gunakan EncryptedSharedPreferences / Android Keystore.", "CWE-312", "M9", Confidence.MEDIUM, jvm
        ),
        Rule(
            "SEC-LOG-001", "Data sensitif ditulis ke log", "Log memuat password/token/secret.", Severity.MEDIUM,
            Regex("""(Log\.[dviwe]|println|console\.log|logger\.\w+)\s*\(.*(password|passwd|secret|token)""", I),
            "Hapus atau samarkan nilai sensitif sebelum logging.", "CWE-532", "A09:2021", Confidence.LOW, srcAll,
            exclude = Regex("""(tokenizer|tokens\b|getToken\(\)\s*==\s*null)""", I)
        ),
        // ---------------- Command / deserialization / jaringan ----------------
        Rule(
            "SEC-CMD-001", "Eksekusi perintah OS", "Runtime.exec / os.system / shell=True / child_process.exec.",
            Severity.MEDIUM,
            Regex("""Runtime\.getRuntime\(\)\.exec\(|\bos\.system\(|subprocess\.(call|run|Popen)\(.*shell\s*=\s*True|child_process\.exec\("""),
            "Gunakan API dengan argumen terpisah (bukan string shell) dan validasi input dengan allowlist.",
            "CWE-78", "A03:2021", Confidence.LOW, srcAll
        ),
        Rule(
            "SEC-DESER-001", "Deserialisasi tidak aman", "ObjectInputStream / pickle.load pada data tak tepercaya.",
            Severity.MEDIUM, Regex("""new\s+ObjectInputStream\(|\bObjectInputStream\(|pickle\.loads?\("""),
            "Gunakan format data (JSON) dengan skema, atau filter kelas yang diizinkan.", "CWE-502", "A08:2021", Confidence.LOW, srcAll
        ),
        Rule(
            "SEC-NET-001", "URL HTTP tanpa enkripsi", "Endpoint http:// mengirim data tanpa TLS.", Severity.LOW,
            Regex("""["']http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|www\.w3\.org|schemas\.|[\w.-]*example\.)[\w.-]+\.[a-z]{2,}"""),
            "Gunakan HTTPS dan aktifkan HSTS pada server.", "CWE-319", "A02:2021", Confidence.MEDIUM, srcAll,
            exclude = Regex("""(xmlns|schemas\.android|apache\.org|w3\.org|license|\.dtd)""", I)
        )
    )
}
