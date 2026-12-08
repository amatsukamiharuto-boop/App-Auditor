package id.appauditor.vfs

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import kotlinx.coroutines.withContext
import okio.BufferedSource
import okio.buffer
import okio.source

/**
 * Storage Access Framework: bekerja seragam di Android 8.0 (API 26) s.d. terbaru tanpa
 * READ_EXTERNAL_STORAGE / MANAGE_EXTERNAL_STORAGE. Query langsung ke DocumentsContract
 * (jauh lebih cepat daripada DocumentFile.listFiles()).
 */
class SafSourceProvider(private val context: Context, private val treeUri: Uri) : SourceProvider {

    override suspend fun walk(filter: FileFilter): List<SourceEntry> = withContext(ioDispatcher) {
        val out = ArrayList<SourceEntry>()
        val rootId = DocumentsContract.getTreeDocumentId(treeUri)
        val stack = ArrayDeque<Pair<String, String>>() // docId, prefix
        stack.addLast(rootId to "")
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE
        )
        while (stack.isNotEmpty() && out.size < filter.maxEntries) {
            val (docId, prefix) = stack.removeLast()
            val children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
            val cursor = try {
                context.contentResolver.query(children, projection, null, null, null)
            } catch (e: Exception) {
                null
            } ?: continue
            cursor.use { c ->
                while (c.moveToNext() && out.size < filter.maxEntries) {
                    val id = c.getString(0) ?: continue
                    val name = c.getString(1) ?: continue
                    val mime = c.getString(2)
                    val size = if (c.isNull(3)) 0L else c.getLong(3)
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        if (!filter.isIgnoredDir(name)) stack.addLast(id to "$prefix$name/")
                    } else {
                        val uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, id)
                        out.add(SourceEntry("$prefix$name", size, uri.toString()))
                    }
                }
            }
        }
        out
    }

    override fun open(entry: SourceEntry): BufferedSource {
        val stream = context.contentResolver.openInputStream(Uri.parse(entry.handle))
            ?: throw java.io.FileNotFoundException(entry.path)
        return stream.source().buffer()
    }
}
