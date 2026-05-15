package org.min.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.min.android.MinApp
import org.min.android.R
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent

/**
 * Foreground Service — драйвер node lifecycle (Phase 4d). Владелец NodeApi —
 * MinApp (app-scoped singleton, decision A): Service ссылается, НЕ создаёт/не
 * `destroy()`'ит (отклонение от blueprint-sketch, обосновано в CONTINUITY).
 * Единственный consumer `recvEvent` → fan-out в SharedFlow для UI.
 */
class MinService : Service() {

    private lateinit var nodeApi: NodeApi
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _events = MutableSharedFlow<NodeEvent>(replay = 0, extraBufferCapacity = 256)
    private val events = _events.asSharedFlow()
    private val peers = mutableSetOf<String>()

    override fun onCreate() {
        super.onCreate()
        nodeApi = MinApp.from(this).nodeApi
        createChannel()
        ServiceCompat.startForeground(
            this,
            NOTIF_ID,
            buildNotification(getString(R.string.svc_notif_idle)),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
        )
        scope.launch { eventLoop() }
    }

    private suspend fun eventLoop() {
        while (scope.isActive) {
            val ev = runCatching { nodeApi.recvEvent() }.getOrNull()
            if (ev == null) {
                delay(250)
                continue
            }
            when (ev) {
                is NodeEvent.PeerConnected -> peers.add(ev.addr)
                is NodeEvent.PeerDisconnected -> peers.remove(ev.addr)
                else -> {}
            }
            updateNotification()
            _events.emit(ev)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val identity = MinApp.from(this).activeIdentity
        when (intent?.action) {
            ACTION_START_LISTEN -> {
                val addr = intent.getStringExtra(EXTRA_ADDR) ?: DEFAULT_LISTEN
                if (identity != null) {
                    scope.launch { runCatching { nodeApi.startListen(identity, addr, ASPECT) } }
                }
            }
            ACTION_START_CLIENT -> {
                val addr = intent.getStringExtra(EXTRA_ADDR)
                if (identity != null && addr != null) {
                    scope.launch { runCatching { nodeApi.startClient(identity, addr, ASPECT) } }
                }
            }
            ACTION_STOP -> {
                scope.launch { runCatching { nodeApi.stop() } }
                peers.clear()
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            else -> {} // null intent = restart after kill → idle
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder = MinBinder(nodeApi, events, this)

    override fun onDestroy() {
        // Останавливаем node-loop, но НЕ destroy() — nodeApi app-scoped (decision A).
        runBlocking { runCatching { nodeApi.stop() } }
        scope.cancel()
        super.onDestroy()
    }

    private fun createChannel() {
        val ch = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.svc_channel),
            NotificationManager.IMPORTANCE_LOW,
        )
        getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
    }

    private fun updateNotification() {
        val text =
            if (peers.isEmpty()) getString(R.string.svc_notif_idle)
            else getString(R.string.svc_peers, peers.size)
        getSystemService(NotificationManager::class.java)
            .notify(NOTIF_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val stopIntent = PendingIntent.getService(
            this,
            0,
            Intent(this, MinService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.svc_notif_title))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, getString(R.string.svc_stop), stopIntent)
            .build()
    }

    companion object {
        private const val NOTIF_ID = 1
        private const val CHANNEL_ID = "min_fg"
        private const val ASPECT = "delivery"
        private const val DEFAULT_LISTEN = "0.0.0.0:4242"
        const val ACTION_START_LISTEN = "org.min.android.START_LISTEN"
        const val ACTION_START_CLIENT = "org.min.android.START_CLIENT"
        const val ACTION_STOP = "org.min.android.STOP"
        const val EXTRA_ADDR = "addr"
    }
}
