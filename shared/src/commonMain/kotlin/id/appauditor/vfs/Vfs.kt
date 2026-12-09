package id.appauditor.vfs

import kotlinx.coroutines.CoroutineDispatcher
import okio.BufferedSource

/** Dispatcher untuk I/O blocking (actual: Dispatchers.IO di Android & Desktop). */
expect val ioDispatcher: CoroutineDispatcher

/** path = path relatif (separator '/'); handle = URI SAF atau path absolut. */
data class SourceEntry(val path: String, val size: Long, val handle: String) {
    val name: String get() = path.substringAfterLast('/')
    val extension: String get() = name.substringAfterLast('.', "").lowercase()
}

class FileFilter(
    val ignoredDirs: Set<String> = DEFAULT_IGNORED_DIRS,
    val maxEntries: Int = 200_000
) {
    fun isIgnoredDir(name: String) = name in ignoredDirs

    companion object {
        val DEFAULT_IGNORED_DIRS = setOf(
            ".git", ".svn", ".hg", "node_modules", "build", ".gradle", ".idea", "dist-newstyle",
            "__pycache__", ".venv", "venv", "Pods", ".dart_tool", "target", ".next", ".cache", "DerivedData"
        )
    }
}

object FileTypes {
    val code = setOf(
        "kt", "kts", "java", "js", "jsx", "ts", "tsx", "py", "php", "rb", "go", "cs", "swift", "dart",
        "c", "cpp", "h", "rs", "scala", "gradle", "vue", "sh", "sql"
    )
    val config = setOf("xml", "json", "yml", "yaml", "properties", "env", "toml", "ini", "conf", "html", "htm", "css", "txt", "md")
    val images = setOf("png", "jpg", "jpeg", "webp", "gif", "bmp", "svg", "ico")
    val media = setOf("mp3", "mp4", "wav", "ogg", "webm", "mov", "m4a", "avi")
    val fonts = setOf("ttf", "otf", "woff", "woff2")
    val web = setOf("js", "css", "html", "wasm")
    val logs = setOf("log", "trace", "crash", "out")

    fun isScannable(e: SourceEntry) = e.extension in code || e.extension in config || e.name == ".env"
    fun isCode(e: SourceEntry) = e.extension in code
}

interface SourceProvider {
    /** Daftar semua file (tanpa isi) kecuali folder yang diabaikan. */
    suspend fun walk(filter: FileFilter = FileFilter()): List<SourceEntry>

    /** Buka stream streaming; pemanggil WAJIB menutupnya. */
    fun open(entry: SourceEntry): BufferedSource
}

/** Baca seluruh teks file kecil. Mengembalikan null jika terlalu besar atau terdeteksi biner. */
fun SourceProvider.readTextOrNull(entry: SourceEntry, maxBytes: Long): String? {
    if (entry.size > maxBytes) return null
    val src = open(entry)
    try {
        val text = src.readUtf8()
        val nul = text.indexOf('\u0000')
        return if (nul in 0..1023) null else text
    } finally {
        src.close()
    }
}

/** Provider di memori — dipakai unit test. */
class InMemorySourceProvider(private val files: Map<String, String>) : SourceProvider {
    override suspend fun walk(filter: FileFilter): List<SourceEntry> =
        files.map { (p, c) -> SourceEntry(p, c.encodeToByteArray().size.toLong(), p) }

    override fun open(entry: SourceEntry): BufferedSource =
        okio.Buffer().apply { writeUtf8(files.getValue(entry.handle)) }
}

/** Provider yang mengetahui ukuran total paket (APK + split). */
interface ApkSized { val apkBytes: Long }
