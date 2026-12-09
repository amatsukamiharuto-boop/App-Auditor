@file:OptIn(ExperimentalMaterial3Api::class)

package id.appauditor.app.ui

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.appauditor.app.AppController
import id.appauditor.app.DashboardState
import id.appauditor.model.*
import id.appauditor.util.formatBytes
import id.appauditor.util.formatTime
import id.appauditor.domain.ScanPlan
import id.appauditor.vfs.ioDispatcher
import kotlinx.coroutines.withContext

// ===================================================== PROYEK
@Composable
fun ProjectsScreen(c: AppController) {
    val projects by c.projects.collectAsState()
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Proyek Audit", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            Button(onClick = { c.push(id.appauditor.app.Screen.ProjectForm(null)) }) { Text("+ Proyek baru") }
        }
        Spacer(Modifier.height(12.dp))
        if (projects.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Belum ada proyek. Buat proyek pertama untuk mulai mengaudit.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(projects, key = { it.id }) { p ->
                Card(Modifier.fillMaxWidth().clickable { c.push(id.appauditor.app.Screen.ProjectDetail(p.id)) }) {
                    Column(Modifier.padding(14.dp)) {
                        Text(p.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        p.description?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                        Text(c.services.displayName(p.sourceUri), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("Diperbarui ${formatTime(p.updatedAt)}", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

@Composable
fun ProjectFormScreen(c: AppController, projectId: String?) {
    var loaded by remember { mutableStateOf(projectId == null) }
    var existing by remember { mutableStateOf<Project?>(null) }
    var name by remember { mutableStateOf("") }
    var desc by remember { mutableStateOf("") }
    var source by remember { mutableStateOf("") }
    var logSource by remember { mutableStateOf("") }
    var platform by remember { mutableStateOf<String?>(null) }
    var url by remember { mutableStateOf("") }
    var dast by remember { mutableStateOf(false) }
    var showPicker by remember { mutableStateOf(false) }

    LaunchedEffect(projectId) {
        if (projectId != null) {
            c.loadProject(projectId)?.let { p ->
                existing = p; name = p.name; desc = p.description ?: ""; source = p.sourceUri; logSource = p.logSourceUri ?: ""
                platform = p.platformHint; url = p.targetBaseUrl ?: ""; dast = p.dastAuthorized
            }
            loaded = true
        }
    }
    if (!loaded) { Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }; return }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(if (projectId == null) "Proyek baru" else "Ubah proyek", style = MaterialTheme.typography.headlineSmall)
        OutlinedTextField(name, { name = it }, label = { Text("Nama proyek") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(desc, { desc = it }, label = { Text("Deskripsi (opsional)") }, modifier = Modifier.fillMaxWidth())

        val isApp = source.startsWith("app://")
        if (c.services.supportsInstalledApps) {
            Text("Jenis sumber", fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(selected = !isApp, onClick = { if (isApp) source = "" }, label = { Text("Folder source code") })
                FilterChip(selected = isApp, onClick = { showPicker = true }, label = { Text("Aplikasi terinstal") })
            }
        }
        if (isApp) {
            Text(c.services.displayName(source), fontSize = 14.sp, fontWeight = FontWeight.Medium)
            OutlinedButton(onClick = { showPicker = true }) { Text("Ganti aplikasi") }
            Text("Audit membaca APK yang terpasang di perangkat ini: izin, flag keamanan, tanda tangan, komponen ter-export, library rentan, serta secret/URL di dalam APK. Kode sumber, lint, dan log runtime tidak tersedia untuk APK terinstal.",
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            Text("Sumber kode (folder)", fontWeight = FontWeight.SemiBold)
            Text(if (source.isBlank()) "Belum dipilih" else c.services.displayName(source), fontSize = 13.sp)
            OutlinedButton(onClick = { c.services.pickDirectory { if (it != null) source = it } }) { Text("Pilih folder proyek") }

            Text("Folder log (opsional)", fontWeight = FontWeight.SemiBold)
            Text(if (logSource.isBlank()) "Tidak ada — file .log di folder proyek tetap dibaca" else c.services.displayName(logSource), fontSize = 13.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { c.services.pickDirectory { if (it != null) logSource = it } }) { Text("Pilih folder log") }
                if (logSource.isNotBlank()) TextButton(onClick = { logSource = "" }) { Text("Hapus") }
            }
        }
        if (showPicker) AppPickerDialog(c, onDismiss = { showPicker = false }) { a ->
            source = "app://${a.packageName}"; logSource = ""; platform = "ANDROID"
            if (name.isBlank()) name = a.label
            showPicker = false
        }

        Text("Platform", fontWeight = FontWeight.SemiBold)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("ANDROID", "WEB", "BACKEND", "DESKTOP", "OTHER").forEach { p ->
                FilterChip(selected = platform == p, onClick = { platform = if (platform == p) null else p }, label = { Text(p.lowercase().replaceFirstChar { it.uppercase() }, fontSize = 12.sp) })
            }
        }

        HorizontalDivider()
        Text("DAST (opsional)", fontWeight = FontWeight.SemiBold)
        OutlinedTextField(url, { url = it }, label = { Text("URL target (https://…)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(dast, { dast = it })
            Text("Saya berwenang menguji target ini. Pemeriksaan bersifat non-destruktif (header, TLS, cookie, CORS) dengan rate limit.", fontSize = 13.sp)
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { c.saveProject(existing, name, desc, source, platform, url, dast, logSource) }) { Text("Simpan") }
            OutlinedButton(onClick = { c.back() }) { Text("Batal") }
        }
    }
}

@Composable
fun ProjectDetailScreen(c: AppController, projectId: String) {
    var project by remember { mutableStateOf<Project?>(null) }
    val scans by c.scansOf(projectId).collectAsState(emptyList())
    var type by remember { mutableStateOf(ScanType.FULL) }
    var confirmDelete by remember { mutableStateOf(false) }
    LaunchedEffect(projectId) { project = c.loadProject(projectId) }
    val p = project ?: run { Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }; return }

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text(p.name, style = MaterialTheme.typography.headlineSmall)
            Text(c.services.displayName(p.sourceUri), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 8.dp)) {
                OutlinedButton(onClick = { c.push(id.appauditor.app.Screen.ProjectForm(p.id)) }) { Text("Ubah") }
                OutlinedButton(onClick = { confirmDelete = true }) { Text("Hapus") }
            }
            SectionTitle("Jenis scan")
        }
        items(ScanPlan.supportedTypes(p.sourceType), key = { it.name }) { t ->
            Row(Modifier.fillMaxWidth().clickable { type = t }, verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = type == t, onClick = { type = t })
                Column { Text(t.label, fontWeight = FontWeight.Medium); Text(t.description, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
        }
        item {
            Button(onClick = { c.startScan(p.id, type) }, modifier = Modifier.fillMaxWidth()) { Text("Mulai scan") }
            SectionTitle("Riwayat audit")
            if (scans.isEmpty()) Text("Belum ada scan.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        items(scans, key = { it.id }) { s ->
            Card(Modifier.fillMaxWidth().clickable(enabled = s.status == ScanStatus.COMPLETED) { c.openScan(s.id) }) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("${s.scanType.label} • ${s.status.name}", fontWeight = FontWeight.Medium)
                        Text(formatTime(s.queuedAt), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (s.status == ScanStatus.COMPLETED)
                            Text("C ${s.criticalCount} • H ${s.highCount} • M ${s.mediumCount} • L ${s.lowCount}", fontSize = 12.sp)
                        s.errorMessage?.let { Text(it, fontSize = 11.sp, color = MaterialTheme.colorScheme.error) }
                    }
                    s.healthScore?.let { Text("$it", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = scoreColor(it)) }
                    TextButton(onClick = { c.deleteScan(s.id) }) { Text("Hapus") }
                }
            }
        }
    }
    if (confirmDelete) AlertDialog(
        onDismissRequest = { confirmDelete = false },
        title = { Text("Hapus proyek?") },
        text = { Text("Seluruh riwayat scan, temuan, dan laporan proyek ini akan dihapus permanen.") },
        confirmButton = { TextButton(onClick = { confirmDelete = false; c.deleteProject(p.id); c.back() }) { Text("Hapus") } },
        dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Batal") } }
    )
}

// ===================================================== PROGRESS
@Composable
fun ScanProgressScreen(c: AppController) {
    val p by c.progress.collectAsState()
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        Text("Scan berjalan", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(20.dp))
        LinearProgressIndicator(progress = { (p?.percent ?: 0) / 100f }, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(8.dp))
        Text("${p?.percent ?: 0}% — ${p?.stage ?: "Menyiapkan…"}")
        p?.message?.let { Text(it, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1) }
        Spacer(Modifier.height(24.dp))
        OutlinedButton(onClick = { c.cancelScan() }) { Text("Batalkan scan") }
    }
}

// ===================================================== DASHBOARD
@Composable
fun DashboardScreen(c: AppController) {
    val d by c.dashboard.collectAsState()
    val exporting by c.exporting.collectAsState()
    val state = d ?: run { Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }; return }
    var tab by remember { mutableStateOf(0) }
    val tabs = listOf("Temuan", "Error log (${state.errors.size})", "Performa (${state.metrics.size})", "A11y (${state.a11y.size})")

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            HealthScoreGauge(state.scan.healthScore)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(state.project?.name ?: "-", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("${state.scan.scanType.label} • ${state.scan.filesScanned} file", fontSize = 12.sp)
                Severity.entries.forEach { s ->
                    val n = when (s) { Severity.CRITICAL -> state.scan.criticalCount; Severity.HIGH -> state.scan.highCount; Severity.MEDIUM -> state.scan.mediumCount; Severity.LOW -> state.scan.lowCount }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) { SeverityChip(s, Modifier.width(78.dp)); Text("$n") }
                }
                if (state.newSincePrevious != null) Text("Dibanding scan sebelumnya: ${state.newSincePrevious} baru, ${state.fixedSincePrevious} teratasi", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { c.export("PDF") }, enabled = !exporting) { Text("Ekspor PDF") }
            OutlinedButton(onClick = { c.export("CSV") }, enabled = !exporting) { Text("Ekspor CSV") }
            if (exporting) CircularProgressIndicator(Modifier.size(24.dp))
        }
        ScrollableTabRow(selectedTabIndex = tab, edgePadding = 8.dp) {
            tabs.forEachIndexed { i, t -> Tab(selected = tab == i, onClick = { tab = i }, text = { Text(t, fontSize = 13.sp) }) }
        }
        when (tab) {
            0 -> FindingsTab(c, state)
            1 -> ErrorsTab(state)
            2 -> MetricsTab(state)
            else -> A11yTab(state)
        }
    }
}

@Composable
private fun FindingsTab(c: AppController, state: DashboardState) {
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            FilterChip(state.severity == null && state.category == null, { c.setFilters(null, null) }, { Text("Semua") })
            Severity.entries.forEach { s -> FilterChip(state.severity == s, { c.setFilters(if (state.severity == s) null else s, state.category) }, { Text(s.label) }) }
        }
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            FindingCategory.entries.forEach { k -> FilterChip(state.category == k, { c.setFilters(state.severity, if (state.category == k) null else k) }, { Text(k.label, fontSize = 12.sp) }) }
        }
        Text("${state.findings.size} dari ${state.totalFindings} temuan", fontSize = 12.sp, modifier = Modifier.padding(12.dp, 6.dp))
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(state.findings, key = { it.id }) { f ->
                Card(Modifier.fillMaxWidth().clickable { c.openFinding(f) }) {
                    Column(Modifier.padding(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SeverityChip(f.severity)
                            Text(f.title, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f), fontSize = 14.sp)
                        }
                        Text("${f.ruleId}  ${f.filePath ?: f.endpoint ?: ""}${f.lineStart?.let { ":$it" } ?: ""}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (f.status != FindingStatus.OPEN) Text(f.status.name, fontSize = 11.sp, color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
            if (state.findings.size < state.totalFindings) item { OutlinedButton(onClick = { c.loadMore() }, modifier = Modifier.fillMaxWidth()) { Text("Muat lebih banyak") } }
            if (state.findings.isEmpty() && !state.loading) item { Text("Tidak ada temuan untuk filter ini.", modifier = Modifier.padding(16.dp)) }
        }
    }
}

@Composable
private fun ErrorsTab(state: DashboardState) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (state.errors.isEmpty()) item { Text("Tidak ada error runtime terdeteksi (atau tidak ada file log).") }
        items(state.errors, key = { it.id }) { e ->
            Card(Modifier.fillMaxWidth()) {
                SelectionContainer {
                    Column(Modifier.padding(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SeverityChip(e.severity); Text("${e.occurrenceCount}×", fontWeight = FontWeight.Bold)
                            Text(e.exceptionType, fontSize = 13.sp, modifier = Modifier.weight(1f))
                        }
                        Text(e.messageSample, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        e.rootCause?.let { LabeledValue("Akar masalah", it) }
                        e.recommendation?.let { LabeledValue("Rekomendasi", it) }
                        e.stackSample?.let { Text(it, fontSize = 10.sp, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        e.sourceLog?.let { Text(it, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricsTab(state: DashboardState) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (state.metrics.isEmpty()) item { Text("Tidak ada metrik performa pada scan ini.") }
        items(state.metrics, key = { it.id }) { m ->
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(m.key, fontWeight = FontWeight.Medium, fontSize = 13.sp)
                        val v = if (m.unit == "bytes") formatBytes(m.value.toLong()) else "${(m.value * 10).toLong() / 10.0} ${m.unit}"
                        Text(v, style = MaterialTheme.typography.titleMedium)
                        m.detailsJson?.takeIf { it.length > 2 }?.let { Text(it.take(300), fontSize = 10.sp, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    }
                    Text(m.rating.name.replace('_', ' '), color = ratingColor(m.rating), fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun A11yTab(state: DashboardState) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (state.a11y.isEmpty()) item { Text("Tidak ada isu aksesibilitas terdeteksi.") }
        items(state.a11y, key = { it.id }) { a ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SeverityChip(a.severity); Text("${a.checkId}${a.wcagRef?.let { " • WCAG $it" } ?: ""}", fontSize = 12.sp)
                    }
                    Text(a.description, fontSize = 13.sp)
                    Text("${a.filePath ?: ""}${a.lineStart?.let { ":$it" } ?: ""} ${a.elementRef ?: ""}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    LabeledValue("Perbaikan", a.remediation)
                }
            }
        }
    }
}

// ===================================================== DETAIL TEMUAN
@Composable
fun FindingDetailScreen(c: AppController) {
    val f by c.selectedFinding.collectAsState()
    val finding = f ?: return
    SelectionContainer {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SeverityChip(finding.severity); Text(finding.category.label, fontSize = 12.sp); Text("Keyakinan: ${finding.confidence.name}", fontSize = 12.sp)
            }
            Text(finding.title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            LabeledValue("Aturan", finding.ruleId)
            LabeledValue("Lokasi", "${finding.filePath ?: finding.endpoint ?: "-"}${finding.lineStart?.let { ":$it" } ?: ""}")
            LabeledValue("Deskripsi", finding.description)
            finding.snippet?.let {
                Text("Cuplikan", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.small) {
                    Text(it, fontFamily = FontFamily.Monospace, fontSize = 12.sp, modifier = Modifier.padding(10.dp).fillMaxWidth())
                }
            }
            LabeledValue("Langkah perbaikan", finding.remediation)
            LabeledValue("CWE", finding.cweId)
            LabeledValue("OWASP", finding.owaspRef)
            HorizontalDivider(Modifier.padding(vertical = 8.dp))
            Text("Status: ${finding.status.name}", fontWeight = FontWeight.SemiBold)
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FindingStatus.entries.forEach { s ->
                    FilterChip(finding.status == s, { c.setFindingStatus(finding, s) }, { Text(s.name.replace('_', ' '), fontSize = 12.sp) })
                }
            }
        }
    }
}

@Composable
fun AppPickerDialog(c: AppController, onDismiss: () -> Unit, onPick: (InstalledAppInfo) -> Unit) {
    var apps by remember { mutableStateOf<List<InstalledAppInfo>?>(null) }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { apps = withContext(ioDispatcher) { c.services.listInstalledApps() } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pilih aplikasi terinstal") },
        text = {
            Column {
                OutlinedTextField(query, { query = it }, label = { Text("Cari nama atau package") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(showSystem, { showSystem = it }); Text("Tampilkan aplikasi sistem", fontSize = 13.sp)
                }
                val list = apps
                if (list == null) CircularProgressIndicator(Modifier.padding(16.dp)) else {
                    val shown = list.filter { (showSystem || !it.isSystem) && (query.isBlank() || it.label.contains(query, true) || it.packageName.contains(query, true)) }
                    if (shown.isEmpty()) Text("Tidak ada aplikasi yang cocok. Jika daftar kosong, perangkat mungkin membatasi izin QUERY_ALL_PACKAGES.", fontSize = 12.sp)
                    LazyColumn(Modifier.heightIn(max = 360.dp)) {
                        items(shown, key = { it.packageName }) { a ->
                            Column(Modifier.fillMaxWidth().clickable { onPick(a) }.padding(vertical = 8.dp)) {
                                Text(a.label, fontWeight = FontWeight.Medium)
                                Text("${a.packageName} • v${a.versionName ?: "?"} • ${formatBytes(a.apkBytes)}", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Tutup") } }
    )
}
