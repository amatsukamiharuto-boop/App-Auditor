package id.appauditor.app

import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import id.appauditor.app.ui.AppRoot

fun main() = application {
    val controller = AppController(DesktopPlatformServices())
    Window(onCloseRequest = ::exitApplication, title = "App Auditor", state = rememberWindowState(width = 1000.dp, height = 760.dp)) {
        AppRoot(controller)
    }
}
