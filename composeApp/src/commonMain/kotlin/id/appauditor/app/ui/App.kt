@file:OptIn(ExperimentalMaterial3Api::class)

package id.appauditor.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import id.appauditor.app.AppController
import id.appauditor.app.Screen

@Composable
expect fun PlatformBackHandler(enabled: Boolean, onBack: () -> Unit)

@Composable
fun AppTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = lightColorScheme()) { Surface(color = MaterialTheme.colorScheme.background) { content() } }
}

@Composable
fun AppRoot(c: AppController) {
    val stack by c.stack.collectAsState()
    val message by c.message.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    val screen = stack.last()

    PlatformBackHandler(enabled = stack.size > 1) { c.back() }
    LaunchedEffect(message) {
        message?.let { snackbar.showSnackbar(it); c.toast(null) }
    }

    AppTheme {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbar) },
            topBar = {
                TopAppBar(
                    title = { Text("App Auditor") },
                    navigationIcon = { if (stack.size > 1 && screen !is Screen.Progress) TextButton(onClick = { c.back() }) { Text("‹ Kembali") } }
                )
            }
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxSize()) {
                when (screen) {
                    Screen.Projects -> ProjectsScreen(c)
                    is Screen.ProjectForm -> ProjectFormScreen(c, screen.projectId)
                    is Screen.ProjectDetail -> ProjectDetailScreen(c, screen.projectId)
                    is Screen.Progress -> ScanProgressScreen(c)
                    is Screen.Dashboard -> DashboardScreen(c)
                    Screen.FindingDetail -> FindingDetailScreen(c)
                }
            }
        }
    }
}
