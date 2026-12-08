package id.appauditor.app

import app.cash.sqldelight.db.SqlDriver
import id.appauditor.DesktopPdfRenderer
import id.appauditor.appDataDir
import id.appauditor.createDesktopDriver
import id.appauditor.platform.PlatformServices
import id.appauditor.reporting.ReportLine
import id.appauditor.vfs.LocalFsSourceProvider
import id.appauditor.vfs.SourceProvider
import java.awt.Desktop
import java.io.File
import javax.swing.JFileChooser

class DesktopPlatformServices : PlatformServices {
    override val platformName = "Desktop"

    override fun createDriver(): SqlDriver = createDesktopDriver()
    override fun createProvider(uri: String): SourceProvider = LocalFsSourceProvider(File(uri))

    override fun pickDirectory(onPicked: (String?) -> Unit) {
        val chooser = JFileChooser().apply {
            fileSelectionMode = JFileChooser.DIRECTORIES_ONLY
            dialogTitle = "Pilih folder"
        }
        onPicked(if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) chooser.selectedFile.absolutePath else null)
    }

    override fun displayName(uri: String): String = uri

    override fun saveReport(fileName: String, bytes: ByteArray): String {
        val dir = File(appDataDir(), "reports").apply { mkdirs() }
        val f = File(dir, fileName)
        f.writeBytes(bytes)
        return f.absolutePath
    }

    override fun shareReport(location: String) {
        try {
            if (Desktop.isDesktopSupported()) Desktop.getDesktop().open(File(location).parentFile)
        } catch (e: Exception) { /* file tetap tersimpan */ }
    }

    override fun renderPdf(lines: List<ReportLine>): ByteArray = DesktopPdfRenderer.render(lines)

    override fun onScanActivity(active: Boolean, percent: Int, text: String) { /* tidak diperlukan di desktop */ }
}
