package id.appauditor

import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import com.lowagie.text.Document
import com.lowagie.text.Font
import com.lowagie.text.FontFactory
import com.lowagie.text.PageSize
import com.lowagie.text.Paragraph
import com.lowagie.text.pdf.PdfWriter
import id.appauditor.db.AppAuditorDb
import id.appauditor.reporting.LineStyle
import id.appauditor.reporting.ReportLine
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Properties

fun appDataDir(): File = File(System.getProperty("user.home"), "AppAuditor").apply { mkdirs() }

fun createDesktopDriver(): SqlDriver {
    val file = File(appDataDir(), "appauditor.db")
    val isNew = !file.exists()
    val props = Properties().apply { put("foreign_keys", "true") }
    val driver = JdbcSqliteDriver("jdbc:sqlite:${file.absolutePath}", props)
    if (isNew) AppAuditorDb.Schema.create(driver).value
    return driver
}

object DesktopPdfRenderer {
    fun render(lines: List<ReportLine>): ByteArray {
        val out = ByteArrayOutputStream()
        val doc = Document(PageSize.A4, 40f, 40f, 40f, 40f)
        PdfWriter.getInstance(doc, out)
        doc.open()
        val title = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18f)
        val heading = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 13f)
        val body = FontFactory.getFont(FontFactory.HELVETICA, 9.5f)
        val mono = FontFactory.getFont(FontFactory.COURIER, 8.5f)
        for (l in lines) {
            val font: Font = when (l.style) { LineStyle.TITLE -> title; LineStyle.HEADING -> heading; LineStyle.MONO -> mono; LineStyle.BODY -> body }
            val p = Paragraph(if (l.text.isEmpty()) " " else l.text, font)
            if (l.style == LineStyle.HEADING) p.spacingBefore = 6f
            doc.add(p)
        }
        doc.close()
        return out.toByteArray()
    }
}
