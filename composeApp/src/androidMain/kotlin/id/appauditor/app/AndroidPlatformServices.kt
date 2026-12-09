package id.appauditor.app

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import app.cash.sqldelight.db.SqlDriver
import id.appauditor.AndroidPdfRenderer
import id.appauditor.InstalledAppEngine
import id.appauditor.InstalledApps
import id.appauditor.engine.AuditEngine
import id.appauditor.model.InstalledAppInfo
import id.appauditor.vfs.InstalledApkSourceProvider
import id.appauditor.createAndroidDriver
import id.appauditor.platform.PlatformServices
import id.appauditor.reporting.ReportLine
import id.appauditor.vfs.SafSourceProvider
import id.appauditor.vfs.SourceProvider
import java.io.File

class AndroidPlatformServices(private val app: Application) : PlatformServices {
    override val platformName = "Android"

    /** Diisi MainActivity (ActivityResultLauncher harus didaftarkan pada Activity). */
    var directoryPicker: (((String?) -> Unit) -> Unit)? = null

    override fun createDriver(): SqlDriver = createAndroidDriver(app)
    override fun createProvider(uri: String): SourceProvider =
        if (uri.startsWith(InstalledApps.PREFIX)) InstalledApkSourceProvider(app, InstalledApps.packageOf(uri))
        else SafSourceProvider(app, Uri.parse(uri))

    override val supportsInstalledApps: Boolean get() = true
    override fun listInstalledApps(): List<InstalledAppInfo> = InstalledApps.list(app)
    override fun extraEngines(): List<AuditEngine> = listOf(InstalledAppEngine(app))

    override fun pickDirectory(onPicked: (String?) -> Unit) {
        val picker = directoryPicker
        if (picker == null) onPicked(null) else picker(onPicked)
    }

    override fun displayName(uri: String): String =
        if (uri.startsWith(InstalledApps.PREFIX)) InstalledApps.label(app, InstalledApps.packageOf(uri)) else
        try { Uri.decode(Uri.parse(uri).lastPathSegment ?: uri) } catch (e: Exception) { uri }

    private fun reportsDir(): File {
        // getExternalFilesDir tidak butuh izin penyimpanan di API 26+; fallback ke storage internal.
        val base = app.getExternalFilesDir(null) ?: app.filesDir
        return File(base, "reports").apply { mkdirs() }
    }

    override fun saveReport(fileName: String, bytes: ByteArray): String {
        val f = File(reportsDir(), fileName)
        f.writeBytes(bytes)
        return f.absolutePath
    }

    override fun shareReport(location: String) {
        try {
            val file = File(location)
            val uri = FileProvider.getUriForFile(app, "${app.packageName}.fileprovider", file)
            val mime = if (file.extension.equals("pdf", true)) "application/pdf" else "text/csv"
            val send = Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            app.startActivity(Intent.createChooser(send, "Bagikan laporan").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) { /* file tetap tersimpan; pengguna diberi tahu lokasinya lewat snackbar */ }
    }

    override fun renderPdf(lines: List<ReportLine>): ByteArray = AndroidPdfRenderer.render(lines)

    override fun onScanActivity(active: Boolean, percent: Int, text: String) {
        if (active) ScanForegroundService.update(app, percent, text) else ScanForegroundService.stop(app)
    }
}
