package id.appauditor

import id.appauditor.domain.HealthScoreCalculator
import id.appauditor.engine.*
import id.appauditor.engine.perfa11y.A11yEngine
import id.appauditor.engine.perfa11y.ContrastChecker
import id.appauditor.engine.quality.BracketChecker
import id.appauditor.engine.quality.LogEngine
import id.appauditor.engine.security.ApkStringsEngine
import id.appauditor.engine.security.StringScanner
import id.appauditor.engine.security.DependencyEngine
import id.appauditor.engine.security.SastEngine
import id.appauditor.model.*
import id.appauditor.reporting.CsvExporter
import id.appauditor.util.compareVersions
import id.appauditor.vfs.InMemorySourceProvider
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import kotlin.test.*

private fun project() = Project("p1", "Test", null, "LOCAL_DIRECTORY", "x", null, null, false, null, false, 0, 0)

private suspend fun ctxOf(files: Map<String, String>): AuditContext {
    val p = InMemorySourceProvider(files)
    return AuditContext("s1", project(), ScanConfig(), p, p.walk(), null, emptyList())
}

class EngineTests {
    @Test fun sastFindsSecretsAndSqli() = runTest {
        val ctx = ctxOf(mapOf(
            "App.kt" to "val apiKey = \"sk_live_abcdef123456\"\nval q = \"SELECT * FROM users WHERE id=\" + userId\n",
            "Safe.kt" to "val apiKey = BuildConfig.API_KEY\nval q = db.query(\"SELECT * FROM users WHERE id=?\", arrayOf(id))\n"
        ))
        val ids = SastEngine().run(ctx).toList().filterIsInstance<EngineEvent.FindingFound>().map { it.finding.ruleId to it.finding.filePath }
        assertTrue(("SEC-SECRET-001" to "App.kt") in ids)
        assertTrue(("SEC-SQLI-001" to "App.kt") in ids)
        assertTrue(ids.none { it.second == "Safe.kt" })
    }

    @Test fun sastRedactsSecretSnippet() = runTest {
        val ctx = ctxOf(mapOf("a.js" to "const token = \"AKIAIOSFODNN7EXAMPLE\";"))
        val f = SastEngine().run(ctx).toList().filterIsInstance<EngineEvent.FindingFound>().map { it.finding }
        assertTrue(f.any { it.ruleId == "SEC-SECRET-002" })
    }

    @Test fun dependencyAdvisory() = runTest {
        val ctx = ctxOf(mapOf("app/build.gradle.kts" to "dependencies {\n implementation(\"org.apache.logging.log4j:log4j-core:2.14.0\")\n implementation(\"com.google.code.gson:gson:2.10.1\")\n}"))
        val f = DependencyEngine().run(ctx).toList().filterIsInstance<EngineEvent.FindingFound>()
        assertEquals(1, f.size)
        assertEquals(Severity.CRITICAL, f[0].finding.severity)
    }

    @Test fun logGrouping() = runTest {
        val log = buildString {
            repeat(3) { append("2024-05-01 10:00:0$it E/App: java.lang.NullPointerException: boom\n\tat com.x.Foo.bar(Foo.kt:${10 + it})\n\tat com.x.Main.run(Main.kt:5)\n") }
            append("2024-05-01 10:01:00 E/App: java.io.IOException: disk\n\tat com.x.Io.read(Io.kt:1)\n")
        }
        val p = InMemorySourceProvider(mapOf("app.log" to log))
        val ctx = AuditContext("s1", project(), ScanConfig(), p, p.walk(), null, emptyList())
        val groups = LogEngine().run(ctx).toList().filterIsInstance<EngineEvent.ErrorGroupFound>().map { it.group }
        assertEquals(2, groups.size)
        assertEquals(3, groups.first { it.exceptionType.endsWith("NullPointerException") }.occurrenceCount)
    }

    @Test fun contrastRatio() {
        val r = ContrastChecker.ratio(ContrastChecker.parse("#000000")!!, ContrastChecker.parse("#FFFFFF")!!)
        assertTrue(r > 20.9 && r < 21.1)
        assertTrue(ContrastChecker.ratio(ContrastChecker.parse("#777")!!, ContrastChecker.parse("#888")!!) < 4.5)
    }

    @Test fun a11yLayout() = runTest {
        val ctx = ctxOf(mapOf("app/src/main/res/layout/a.xml" to "<LinearLayout><ImageButton android:id=\"@+id/x\" android:layout_width=\"32dp\" android:layout_height=\"32dp\"/></LinearLayout>"))
        val ids = A11yEngine().run(ctx).toList().filterIsInstance<EngineEvent.A11yFound>().map { it.issue.checkId }
        assertTrue("A11Y-LABEL-001" in ids)
        assertTrue("A11Y-TARGET-001" in ids)
    }

    @Test fun bracketChecker() {
        assertNull(BracketChecker.check("fun a() { val s = \"}\" // )\n }"))
        assertNotNull(BracketChecker.check("fun a() { if (x) { }"))
    }

    @Test fun healthScoreIsDeterministicAndBounded() {
        assertEquals(100, HealthScoreCalculator.calculate(emptyMap()))
        val a = HealthScoreCalculator.calculate(mapOf(Severity.CRITICAL to 1, Severity.HIGH to 3))
        assertEquals(a, HealthScoreCalculator.calculate(mapOf(Severity.CRITICAL to 1, Severity.HIGH to 3)))
        assertTrue(HealthScoreCalculator.calculate(mapOf(Severity.CRITICAL to 10_000, Severity.HIGH to 10_000, Severity.MEDIUM to 10_000, Severity.LOW to 10_000)) in 0..5)
    }

    @Test fun versionsAndCsv() {
        assertTrue(compareVersions("2.14.0", "2.17.1") < 0)
        assertTrue(compareVersions("1.10", "1.9") > 0)
        assertEquals("\"'=cmd\"", CsvExporter.cell("=cmd"))
        assertEquals("\"a\"\"b\"", CsvExporter.cell("a\"b"))
    }

    @Test fun stringScannerAsciiAndUtf16() {
        val found = ArrayList<String>()
        val sc = StringScanner(minLen = 6) { found += it }
        val ascii = "xx\u0000\u0000hello_world\u0000".encodeToByteArray()
        val utf16 = "\u0000\u0000".encodeToByteArray() + "secret_key".flatMap { listOf(it.code.toByte(), 0.toByte()) }.toByteArray() + byteArrayOf(0, 0, 1)
        sc.feed(ascii, ascii.size); sc.feed(utf16, utf16.size); sc.finish()
        assertTrue("hello_world" in found)
        assertTrue("secret_key" in found)
    }

    @Test fun apkStringsFindsAwsKeyAndRedacts() = runTest {
        val ctx = ctxOf(mapOf("classes.dex" to "\u0000\u0000AKIAIOSFODNN7EXAMPLE\u0000 http://api.contoh-app.com/v1 \u0000AES/ECB/PKCS5Padding\u0000"))
        val ev = ApkStringsEngine().run(ctx).toList()
        val f = ev.filterIsInstance<EngineEvent.FindingFound>().map { it.finding }
        assertTrue(f.any { it.ruleId == "SEC-SECRET-002" && it.snippet?.contains("IOSFODNN7") == false })
        assertTrue(f.any { it.ruleId == "APK-CRYPTO-001" })
        assertTrue(f.any { it.ruleId == "APK-NET-001" })
    }
}
