package id.appauditor.vfs

import kotlinx.coroutines.withContext
import okio.BufferedSource
import okio.buffer
import okio.source
import java.io.File

class LocalFsSourceProvider(private val root: File) : SourceProvider {

    override suspend fun walk(filter: FileFilter): List<SourceEntry> = withContext(ioDispatcher) {
        val out = ArrayList<SourceEntry>()
        if (!root.isDirectory) return@withContext out
        root.walkTopDown()
            .onEnter { it == root || !filter.isIgnoredDir(it.name) }
            .filter { it.isFile }
            .forEach {
                if (out.size >= filter.maxEntries) return@forEach
                out.add(SourceEntry(it.relativeTo(root).path.replace(File.separatorChar, '/'), it.length(), it.absolutePath))
            }
        out
    }

    override fun open(entry: SourceEntry): BufferedSource = File(entry.handle).source().buffer()
}
