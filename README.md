# App Auditor

Aplikasi audit keamanan, kualitas kode, log error, performa, dan aksesibilitas.
Kotlin Multiplatform + Compose Multiplatform → **Android 8.0+ (API 26+)** dan **Desktop (JVM 17)**.

## Struktur
```
shared/       KMP: model, VFS (SAF/NIO), engine audit, data (SQLDelight), domain (orchestrator, health score), reporting (CSV/PDF)
composeApp/   KMP: UI Compose + shell Android (MainActivity, foreground service) + shell Desktop (Main.kt)
```
Aliran dependensi: `composeApp (UI/state) → shared/domain → shared/engine + shared/data + shared/vfs`.
Engine tidak mengenal UI; UI tidak mengenal detail engine.

## Menjalankan
Prasyarat: JDK 17, Android Studio (Koala+) atau IntelliJ IDEA, Android SDK 34.
```
gradle wrapper --gradle-version 8.9      # sekali saja, membuat gradlew + gradle-wrapper.jar
./gradlew :shared:desktopTest            # unit test engine
./gradlew :composeApp:run                # Desktop
./gradlew :composeApp:assembleDebug      # Android APK
```
Atau buka folder ini di Android Studio / IntelliJ (wrapper dibuat otomatis).

## Engine & aturan
| Engine | ID | Isi |
|---|---|---|
| SAST | SAST | 30+ aturan regex: secrets (AWS/Google/GitHub/Slack/JWT/private key/connection string), SQLi, XSS/WebView, kripto lemah, TLS bypass, penyimpanan/log sensitif, command exec, deserialisasi, HTTP; deteksi entropi |
| Dependensi | DEP | `build.gradle(.kts)` + `package.json` vs daftar advisory bawaan (`AdvisoryDb`, mudah diperluas) |
| Manifest | MANIFEST | Permission sensitif, debuggable, allowBackup, cleartext, komponen exported |
| DAST | DAST | HTTPS/TLS, header keamanan, cookie flags, CORS. **Wajib centang otorisasi**, non-destruktif, rate limit |
| Lint | LINT | Heuristik kualitas, leak, catch kosong, sintaks (kurung tak seimbang) |
| Duplikasi | DUP | Jendela 8 baris ternormalisasi (hash) |
| Log | LOG | Java/Kotlin/Android logcat/Python → grup error, akar masalah, rekomendasi |
| Performa | PERF | Ukuran aset, bundle web, respons & payload endpoint (3x GET, median) |
| Aksesibilitas | A11Y | Layout XML Android (label, target 48dp, ukuran teks, kontras WCAG), HTML/JSX, Compose |

## Health Score
`skor = 100 − Σ penalti_severity`, dengan `penalti = cap × (1 − e^(−n/k))`

| Severity | cap | k |
|---|---|---|
| Critical | 40 | 2 |
| High | 30 | 6 |
| Medium | 20 | 15 |
| Low | 10 | 40 |

Deterministik, 0–100, dan satu kategori tidak bisa menjatuhkan skor ke 0 sendirian. Temuan, grup error log, dan isu a11y dihitung.

## Kompatibilitas Android 8.0+
- Akses file lewat **Storage Access Framework** (`SafSourceProvider`) → seragam API 26–35, tanpa izin penyimpanan.
- File dibaca streaming (okio), batas 2 MB/file teks, 50 MB/file log; ZIP tidak diekstrak penuh.
- Scan di `Dispatchers.IO`; temuan ditulis ke SQLite per 100 item; daftar temuan dipaginasi (50/halaman).
- `ScanForegroundService` (tipe `dataSync`) + NotificationChannel (wajib API 26+); `POST_NOTIFICATIONS` diminta di API 33+.
- Skema SQLite kompatibel 3.18 (Android 8.0): tanpa UPSERT/window function. `foreign_keys=ON` diaktifkan di driver.
- PDF Android memakai `android.graphics.pdf.PdfDocument`; Desktop memakai OpenPDF.
- Laporan disimpan di `getExternalFilesDir()` (tanpa izin) dan dibagikan via `FileProvider`.
- `network_security_config.xml` mengizinkan cleartext agar target HTTP dapat diaudit. Ubah ke `false` bila tidak perlu.

## Audit aplikasi terinstal (Android)
Di form proyek pilih **Aplikasi terinstal** → pilih dari daftar. Audit membaca APK yang terpasang (base + split) langsung dari perangkat:
- **APP_MANIFEST** (PackageManager): debuggable, allowBackup, cleartext, targetSdk, permission sensitif (+status diberikan), service/receiver/provider ter-export, tanda tangan (debug key, RSA < 2048, hash lemah, kedaluwarsa).
- **APK_STR**: string di `classes*.dex`, `resources.arsc`, assets, res/raw, `.so` → secret (AWS/PEM/token/JWT/DB URL/Google key), URL HTTP, indikator API berisiko; daftar host backend.
- **APK_LIB**: library Maven (`pom.properties`) vs advisori + cek ABI 64-bit.
- **PERF**: ukuran APK, aset terbesar.
Tidak tersedia untuk APK terinstal: lint, duplikasi, analisis log, aksesibilitas layout (layout di APK berformat biner). Hanya audit aplikasi milik Anda atau yang Anda berwenang. Izin `QUERY_ALL_PACKAGES` dibatasi kebijakan Google Play.

## Batasan versi 1.0 (jujur)
- Belum dikompilasi di lingkungan penyusun (tanpa akses Maven) — build pertama mungkin butuh perbaikan kecil.
- Sumber: **folder** atau **aplikasi terinstal**. Belum ada pembaca file ZIP/APK/AAB lepas.
- Tanpa dekompilasi: temuan di dalam APK berbasis string, bukan analisis kode; false positive/negative mungkin terjadi pada aplikasi yang di-obfuscate.
- Pengukuran startup/memori runtime belum ada (butuh instrumentasi perangkat); yang ada: aset, bundle, respons, payload.
- DAST: belum membaca tanggal kedaluwarsa sertifikat; hanya mendeteksi kegagalan validasi TLS.
- Belum ada tabel suppression rule & WorkManager (scan terjadwal); status temuan (OPEN/ACK/FALSE_POSITIVE/FIXED) sudah ada.
- Advisori dependensi hanya subset kecil; perluas `AdvisoryDb`.
- Aturan SAST berbasis regex → ada false positive/negative; tiap temuan punya `confidence`.
