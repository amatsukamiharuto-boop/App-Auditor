package id.appauditor

import android.content.Context
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import androidx.sqlite.db.SupportSQLiteDatabase
import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.driver.android.AndroidSqliteDriver
import id.appauditor.db.AppAuditorDb
import id.appauditor.reporting.LineStyle
import id.appauditor.reporting.ReportLine
import java.io.ByteArrayOutputStream

/** Driver SQLite Android dengan foreign key aktif (wajib agar ON DELETE CASCADE bekerja). */
fun createAndroidDriver(context: Context): SqlDriver =
    AndroidSqliteDriver(
        schema = AppAuditorDb.Schema,
        context = context.applicationContext,
        name = "appauditor.db",
        callback = object : AndroidSqliteDriver.Callback(AppAuditorDb.Schema) {
            override fun onOpen(db: SupportSQLiteDatabase) {
                super.onOpen(db)
                db.setForeignKeyConstraintsEnabled(true)
            }
        }
    )

/** PDF A4 memakai android.graphics.pdf.PdfDocument (tersedia sejak API 19) — tanpa dependensi tambahan. */
object AndroidPdfRenderer {
    private const val W = 595
    private const val H = 842
    private const val MARGIN = 40f

    fun render(lines: List<ReportLine>): ByteArray {
        val doc = PdfDocument()
        val title = Paint().apply { textSize = 20f; typeface = Typeface.DEFAULT_BOLD; isAntiAlias = true }
        val heading = Paint().apply { textSize = 14f; typeface = Typeface.DEFAULT_BOLD; isAntiAlias = true }
        val body = Paint().apply { textSize = 9.5f; isAntiAlias = true }
        val mono = Paint().apply { textSize = 8.5f; typeface = Typeface.MONOSPACE; isAntiAlias = true }

        var pageNo = 1
        var page = doc.startPage(PdfDocument.PageInfo.Builder(W, H, pageNo).create())
        var canvas = page.canvas
        var y = MARGIN

        fun newPage() {
            doc.finishPage(page)
            pageNo++
            page = doc.startPage(PdfDocument.PageInfo.Builder(W, H, pageNo).create())
            canvas = page.canvas
            y = MARGIN
        }

        for (line in lines) {
            val paint = when (line.style) { LineStyle.TITLE -> title; LineStyle.HEADING -> heading; LineStyle.MONO -> mono; LineStyle.BODY -> body }
            val lh = paint.textSize * 1.35f
            var text = line.text
            if (text.isEmpty()) { y += lh; if (y > H - MARGIN) newPage(); continue }
            if (line.style == LineStyle.HEADING) y += 6f
            while (text.isNotEmpty()) {
                if (y + lh > H - MARGIN) newPage()
                val n = paint.breakText(text, true, W - 2 * MARGIN, null).coerceAtLeast(1)
                canvas.drawText(text.substring(0, n), MARGIN, y + paint.textSize, paint)
                y += lh
                text = text.substring(n)
            }
        }
        doc.finishPage(page)
        val out = ByteArrayOutputStream()
        doc.writeTo(out)
        doc.close()
        return out.toByteArray()
    }
}
