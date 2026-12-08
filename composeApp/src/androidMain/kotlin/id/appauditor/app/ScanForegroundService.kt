package id.appauditor.app

import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/** Menjaga proses tetap hidup selama scan panjang berjalan di background. */
class ScanForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val percent = intent?.getIntExtra(EXTRA_PERCENT, 0) ?: 0
        val text = intent?.getStringExtra(EXTRA_TEXT) ?: "Memindai…"
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val n = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setContentTitle("App Auditor — scan berjalan")
            .setContentText("$percent% • $text")
            .setProgress(100, percent, false)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        ServiceCompat.startForeground(this, NOTIF_ID, n, type)
        return START_NOT_STICKY
    }

    companion object {
        const val CHANNEL_ID = "scan_progress"
        private const val NOTIF_ID = 1001
        private const val EXTRA_PERCENT = "percent"
        private const val EXTRA_TEXT = "text"

        fun update(context: Context, percent: Int, text: String) {
            val i = Intent(context, ScanForegroundService::class.java).putExtra(EXTRA_PERCENT, percent).putExtra(EXTRA_TEXT, text)
            try { ContextCompat.startForegroundService(context, i) } catch (e: Exception) { /* app di background tanpa izin start FGS */ }
        }

        fun stop(context: Context) { context.stopService(Intent(context, ScanForegroundService::class.java)) }
    }
}
