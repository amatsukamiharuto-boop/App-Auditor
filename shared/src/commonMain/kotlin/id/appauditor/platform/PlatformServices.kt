package id.appauditor.platform

import app.cash.sqldelight.db.SqlDriver
import id.appauditor.reporting.ReportLine
import id.appauditor.vfs.SourceProvider

/** Kontrak yang diimplementasikan per platform (Android / Desktop). */
interface PlatformServices {
    val platformName: String

    /** Driver SQLite dengan foreign_keys=ON dan skema sudah dibuat. */
    fun createDriver(): SqlDriver

    /** URI SAF (Android) atau path absolut (Desktop) → SourceProvider. */
    fun createProvider(uri: String): SourceProvider

    /** Tampilkan pemilih folder; callback null jika dibatalkan. */
    fun pickDirectory(onPicked: (String?) -> Unit)

    fun displayName(uri: String): String

    /** Simpan laporan; mengembalikan lokasi (path/URI) untuk ditampilkan & dibagikan. */
    fun saveReport(fileName: String, bytes: ByteArray): String
    fun shareReport(location: String)

    fun renderPdf(lines: List<ReportLine>): ByteArray

    /** Dipanggil saat scan mulai/selesai agar Android bisa memakai foreground service. */
    fun onScanActivity(active: Boolean, percent: Int, text: String)
}
