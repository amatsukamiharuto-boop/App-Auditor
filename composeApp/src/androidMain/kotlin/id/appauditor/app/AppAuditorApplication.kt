package id.appauditor.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager

class AppAuditorApplication : Application() {
    val services: AndroidPlatformServices by lazy { AndroidPlatformServices(this) }
    val controller: AppController by lazy { AppController(services) }

    override fun onCreate() {
        super.onCreate()
        // NotificationChannel wajib sejak Android 8.0 (API 26) — minSdk kita 26, jadi tanpa percabangan.
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(ScanForegroundService.CHANNEL_ID, "Progres scan", NotificationManager.IMPORTANCE_LOW)
        )
    }
}
