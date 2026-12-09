package id.appauditor.vfs

import android.content.Context
import kotlinx.coroutines.withContext
import okio.BufferedSource
import okio.buffer
import okio.source
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FilterInputStream
import java.util.zip.ZipFile

/**
 * Membaca APK yang SUDAH TERINSTAL (base.apk + split) langsung dari lokasi paketnya.
 * File APK aplikasi non-sistem dapat dibaca aplikasi lain; data privat aplikasi (/data/data) tidak bisa — dan tidak dibaca.
 * Path entry: base → "classes.dex"; split → "split_xxx.apk!/lib/arm64-v8a/libx.so". handle = "idx|namaEntry".
 */
class InstalledApkSourceProvider(private val context: Context, private val packageName: String) : SourceProvider, ApkSized {

    private fun apkFiles(): List<File> {
        @Suppress("DEPRECATION")
        val ai = context.packageManager.getApplicationInfo(packageName, 0)
        return listOf(File(ai.sourceDir)) + (ai.splitSourceDirs?.map { File(it) } ?: emptyList())
    }

    override val apkBytes: Long get() = try { apkFiles().sumOf { it.length() } } catch (e: Exception) { 0L }

    override suspend fun walk(filter: FileFilter): List<SourceEntry> = withContext(ioDispatcher) {
        val out = ArrayList<SourceEntry>()
        apkFiles().forEachIndexed { idx, f ->
            val prefix = if (idx == 0) "" else f.name + "!/"
            ZipFile(f).use { zf ->
                val en = zf.entries()
                while (en.hasMoreElements() && out.size < filter.maxEntries) {
                    val e = en.nextElement()
                    if (e.isDirectory) continue
                    out.add(SourceEntry(prefix + e.name, maxOf(e.size, 0L), "$idx|${e.name}"))
                }
            }
        }
        out
    }

    override fun open(entry: SourceEntry): BufferedSource {
        val idx = entry.handle.substringBefore('|').toInt()
        val name = entry.handle.substringAfter('|')
        val zf = ZipFile(apkFiles()[idx])
        val ze = zf.getEntry(name)
        if (ze == null) { zf.close(); throw FileNotFoundException(name) }
        val stream = object : FilterInputStream(zf.getInputStream(ze)) {
            override fun close() { try { super.close() } finally { zf.close() } }
        }
        return stream.source().buffer()
    }
}
