package id.appauditor.app

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import id.appauditor.app.ui.AppRoot

class MainActivity : ComponentActivity() {
    private var pending: ((String?) -> Unit)? = null

    private val treePicker = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        val cb = pending
        pending = null
        if (uri == null) { cb?.invoke(null); return@registerForActivityResult }
        try {
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } catch (e: SecurityException) { /* izin sementara tetap berlaku selama proses hidup */ }
        cb?.invoke(uri.toString())
    }

    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as AppAuditorApplication
        app.services.directoryPicker = { cb -> pending = cb; treePicker.launch(null) }
        if (Build.VERSION.SDK_INT >= 33) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        setContent { AppRoot(app.controller) }
    }

    override fun onDestroy() {
        (application as AppAuditorApplication).services.directoryPicker = null
        super.onDestroy()
    }
}
