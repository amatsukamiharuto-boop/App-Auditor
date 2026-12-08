package id.appauditor.engine.perfa11y

import id.appauditor.engine.*
import id.appauditor.model.*
import id.appauditor.util.newId
import id.appauditor.util.nowMs
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlin.math.pow

object ContrastChecker {
    /** Parse #RGB, #RRGGBB, #AARRGGBB → (r,g,b) 0..255. Null jika bukan literal warna. */
    fun parse(hex: String): Triple<Int, Int, Int>? {
        val h = hex.trim().removePrefix("#")
        return try {
            when (h.length) {
                3 -> Triple(h[0].digitToInt(16) * 17, h[1].digitToInt(16) * 17, h[2].digitToInt(16) * 17)
                6 -> Triple(h.substring(0, 2).toInt(16), h.substring(2, 4).toInt(16), h.substring(4, 6).toInt(16))
                8 -> Triple(h.substring(2, 4).toInt(16), h.substring(4, 6).toInt(16), h.substring(6, 8).toInt(16))
                else -> null
            }
        } catch (e: NumberFormatException) {
            null
        }
    }

    private fun lin(c: Int): Double {
        val s = c / 255.0
        return if (s <= 0.03928) s / 12.92 else ((s + 0.055) / 1.055).pow(2.4)
    }

    fun luminance(c: Triple<Int, Int, Int>) = 0.2126 * lin(c.first) + 0.7152 * lin(c.second) + 0.0722 * lin(c.third)

    fun ratio(a: Triple<Int, Int, Int>, b: Triple<Int, Int, Int>): Double {
        val la = luminance(a)
        val lb = luminance(b)
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }
}

class A11yEngine : AuditEngine {
    override val id = "A11Y"
    override val displayName = "Aksesibilitas"

    private val element = Regex("""<([A-Za-z][\w.]*)\s([^<>]*?)/?>""", RegexOption.DOT_MATCHES_ALL)
    private val attr = Regex("""([\w:.\-]+)\s*=\s*"([^"]*)"""")
    private val imgTags = setOf("ImageView", "ImageButton", "androidx.appcompat.widget.AppCompatImageView", "androidx.appcompat.widget.AppCompatImageButton",
        "com.google.android.material.floatingactionbutton.FloatingActionButton")
    private val tapTags = setOf("Button", "ImageButton", "CheckBox", "Switch", "ToggleButton", "RadioButton", "androidx.appcompat.widget.AppCompatButton",
        "com.google.android.material.button.MaterialButton", "com.google.android.material.floatingactionbutton.FloatingActionButton")

    override fun run(ctx: AuditContext): Flow<EngineEvent> = flow {
        val xmlLayout = { p: String -> normalizePath(p).let { it.contains("/res/layout") || it.startsWith("res/layout") } }
        scanTextFiles(ctx, { e ->
            (e.extension == "xml" && xmlLayout(e.path)) || e.extension in setOf("html", "htm", "vue", "jsx", "tsx", "kt", "css")
        }) { entry, text ->
            val path = normalizePath(entry.path)
            suspend fun issue(check: String, wcag: String?, sev: Severity, desc: String, fix: String, offset: Int, ref: String?, measured: Double? = null, expected: Double? = null) {
                emit(EngineEvent.A11yFound(AccessibilityIssue(newId(), ctx.scanJobId, check, wcag, sev, desc, path, lineOfOffset(text, offset), ref, measured, expected, fix, nowMs())))
            }

            when (entry.extension) {
                "xml" -> {
                    for (m in element.findAll(text)) {
                        val tag = m.groupValues[1]
                        val attrs = attr.findAll(m.groupValues[2]).associate { it.groupValues[1] to it.groupValues[2] }
                        val short = tag.substringAfterLast('.')
                        val ref = "$short${attrs["android:id"]?.let { " $it" } ?: ""}"
                        val off = m.range.first
                        val clickable = attrs["android:clickable"] == "true" || tag in tapTags

                        if (tag in imgTags && attrs["android:contentDescription"] == null && attrs["android:importantForAccessibility"] != "no")
                            issue("A11Y-LABEL-001", "1.1.1", if (clickable) Severity.HIGH else Severity.MEDIUM,
                                "$short tanpa contentDescription.", "Tambahkan android:contentDescription yang bermakna, atau importantForAccessibility=\"no\" bila dekoratif.", off, ref)

                        if ((short == "EditText" || short == "AppCompatEditText") && attrs["android:hint"] == null &&
                            attrs["android:contentDescription"] == null && attrs["android:labelFor"] == null)
                            issue("A11Y-LABEL-002", "3.3.2", Severity.MEDIUM, "Kolom input tanpa hint/label.",
                                "Tambahkan android:hint atau label dengan android:labelFor.", off, ref)

                        if (clickable) {
                            fun dp(k: String) = attrs[k]?.takeIf { it.endsWith("dp") }?.removeSuffix("dp")?.toDoubleOrNull()
                            val w = dp("android:layout_width")
                            val h = dp("android:layout_height")
                            val minH = dp("android:minHeight") ?: 0.0
                            val minW = dp("android:minWidth") ?: 0.0
                            val small = (w != null && w < 48 && minW < 48) || (h != null && h < 48 && minH < 48)
                            if (small) issue("A11Y-TARGET-001", "2.5.8", Severity.MEDIUM,
                                "Target sentuh lebih kecil dari 48dp (${w ?: "?"}x${h ?: "?"}).",
                                "Gunakan minimal 48dp x 48dp (padding atau minWidth/minHeight).", off, ref, minOf(w ?: 48.0, h ?: 48.0), 48.0)
                        }

                        attrs["android:textSize"]?.let { ts ->
                            val v = ts.filter { it.isDigit() || it == '.' }.toDoubleOrNull()
                            if (ts.endsWith("px") || ts.endsWith("dp") && !ts.endsWith("sp"))
                                issue("A11Y-TEXT-001", "1.4.4", Severity.LOW, "Ukuran teks memakai ${ts.takeLast(2)}, tidak mengikuti pengaturan font pengguna.",
                                    "Gunakan satuan sp.", off, ref)
                            else if (ts.endsWith("sp") && v != null && v < 12)
                                issue("A11Y-TEXT-002", "1.4.4", Severity.LOW, "Teks sangat kecil (${ts}).", "Gunakan minimal 12sp.", off, ref, v, 12.0)
                        }

                        val fg = attrs["android:textColor"]?.let { ContrastChecker.parse(it) }
                        val bg = attrs["android:background"]?.let { ContrastChecker.parse(it) }
                        if (fg != null && bg != null) {
                            val r = ContrastChecker.ratio(fg, bg)
                            if (r < 4.5) issue("A11Y-CONTRAST-001", "1.4.3", if (r < 3.0) Severity.HIGH else Severity.MEDIUM,
                                "Rasio kontras ${((r * 100).toInt()) / 100.0}:1 di bawah 4.5:1.", "Gunakan pasangan warna dengan kontras ≥ 4.5:1 (≥ 3:1 untuk teks besar).", off, ref, r, 4.5)
                        }
                    }
                }
                "html", "htm", "vue", "jsx", "tsx" -> {
                    for (m in Regex("""<img\b(?![^>]*\balt\s*=)[^>]*>""", RegexOption.IGNORE_CASE).findAll(text).take(30))
                        issue("A11Y-ALT-001", "1.1.1", Severity.MEDIUM, "Gambar tanpa atribut alt.", "Tambahkan alt deskriptif (alt=\"\" bila dekoratif).", m.range.first, "<img>")
                    if (entry.extension in setOf("html", "htm")) {
                        for (m in Regex("""<html\b(?![^>]*\blang\s*=)[^>]*>""", RegexOption.IGNORE_CASE).findAll(text))
                            issue("A11Y-LANG-001", "3.1.1", Severity.LOW, "Elemen <html> tanpa atribut lang.", "Tambahkan lang=\"id\" (atau bahasa halaman).", m.range.first, "<html>")
                    }
                    for (m in Regex("""<input\b(?![^>]*(aria-label|aria-labelledby|\bid\s*=|type\s*=\s*["']?(hidden|submit|button|image)))[^>]*>""", RegexOption.IGNORE_CASE).findAll(text).take(30))
                        issue("A11Y-LABEL-003", "3.3.2", Severity.MEDIUM, "Input tanpa label terkait.", "Gunakan <label for> atau aria-label.", m.range.first, "<input>")
                    for (m in Regex("""<(div|span)\b(?![^>]*\brole\s*=)[^>]*\bon[cC]lick\b""").findAll(text).take(30))
                        issue("A11Y-ROLE-001", "4.1.2", Severity.LOW, "Elemen non-interaktif dipakai sebagai tombol tanpa role.", "Gunakan <button> atau tambahkan role dan dukungan keyboard.", m.range.first, "<${m.groupValues[1]}>")
                    for (m in Regex("""user-scalable\s*=\s*no|maximum-scale\s*=\s*1(\.0)?\b""", RegexOption.IGNORE_CASE).findAll(text))
                        issue("A11Y-ZOOM-001", "1.4.4", Severity.MEDIUM, "Zoom halaman dinonaktifkan pada meta viewport.", "Hapus user-scalable=no / maximum-scale=1.", m.range.first, "meta viewport")
                }
                "css" -> {
                    for (m in Regex("""outline\s*:\s*(none|0)\b""", RegexOption.IGNORE_CASE).findAll(text).take(20))
                        issue("A11Y-FOCUS-001", "2.4.7", Severity.LOW, "Indikator fokus dihapus.", "Sediakan gaya :focus-visible yang jelas.", m.range.first, "css")
                }
                "kt" -> {
                    for (m in Regex("""contentDescription\s*=\s*null""").findAll(text).take(20))
                        issue("A11Y-COMPOSE-001", "1.1.1", Severity.LOW, "contentDescription = null pada Image/Icon.", "Pastikan elemen benar-benar dekoratif; bila interaktif beri deskripsi.", m.range.first, "Compose")
                }
            }
        }
    }
}
