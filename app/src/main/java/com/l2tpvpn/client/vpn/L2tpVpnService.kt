package com.l2tpvpn.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.l2tpvpn.client.MainActivity
import com.l2tpvpn.client.R
import com.l2tpvpn.client.data.ProfileStorage
import com.l2tpvpn.client.protocol.EngineCallbacks
import com.l2tpvpn.client.protocol.L2tpIpsecEngine
import com.l2tpvpn.client.protocol.TunChannel
import com.l2tpvpn.client.protocol.VpnConnectionState
import com.l2tpvpn.client.protocol.VpnProfile
import com.l2tpvpn.client.protocol.VpnTrafficStats
import com.l2tpvpn.client.protocol.ppp.PppNegotiatedNetwork
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket

class L2tpVpnService : VpnService() {

    @Volatile private var engine: L2tpIpsecEngine? = null
    @Volatile private var workerThread: Thread? = null
    private lateinit var storage: ProfileStorage

    override fun onCreate() {
        super.onCreate()
        storage = ProfileStorage(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID)
                val profile = storage.findById(profileId) ?: storage.loadProfiles().firstOrNull()
                if (profile == null) {
                    VpnStateHolder.updateState(VpnConnectionState.ERROR, errorMessage = "Профиль VPN не найден")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startVpn(profile)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        VpnStateHolder.logger.w("SERVICE", "VPN permission revoked by system")
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn(profile: VpnProfile) {
        stopActiveEngineOnly()
        VpnStateHolder.debugLoggingEnabled = profile.debugLogging
        VpnStateHolder.updateState(
            state = VpnConnectionState.CONNECTING_IKE,
            profileId = profile.id,
            profileName = profile.name,
            errorMessage = null
        )
        startForegroundWithType(buildNotification("Подключение к ${profile.name}..."))

        val callbacks = object : EngineCallbacks {
            override fun protectSocket(socket: DatagramSocket): Boolean = protect(socket)

            override fun openTun(network: PppNegotiatedNetwork, profile: VpnProfile): TunChannel {
                val builder = Builder()
                    .setSession(profile.name)
                    .setMtu(minOf(profile.mtu, network.negotiatedMru).coerceIn(VpnProfile.MIN_MTU, VpnProfile.MAX_MTU))
                    .addAddress(network.clientIp, 32)
                    .addRoute("0.0.0.0", 0)
                    .setBlocking(true)

                val dnsList = profile.dnsServers.ifEmpty {
                    network.dnsServers.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
                }
                for (dns in dnsList) {
                    runCatching { builder.addDnsServer(dns) }
                }

                // Prevent our own VPN app sockets from looping into the TUN interface
                runCatching { builder.addDisallowedApplication(packageName) }

                val pfd = builder.establish()
                    ?: throw IllegalStateException("Android отклонил создание VPN-интерфейса (TUN)")
                return ParcelTunChannel(pfd)
            }

            override fun onStateChanged(state: VpnConnectionState, errorMessage: String?) {
                VpnStateHolder.updateState(
                    state = state,
                    profileId = profile.id,
                    profileName = profile.name,
                    errorMessage = errorMessage
                )
                val notifText = when (state) {
                    VpnConnectionState.CONNECTING_IKE -> "IPsec (IKEv1) рукопожатие..."
                    VpnConnectionState.CONNECTING_L2TP -> "Установка L2TP-туннеля..."
                    VpnConnectionState.CONNECTING_PPP -> "Авторизация PPP..."
                    VpnConnectionState.CONNECTED -> "Подключено: ${profile.name}"
                    VpnConnectionState.DISCONNECTING -> "Отключение..."
                    VpnConnectionState.DISCONNECTED, VpnConnectionState.ERROR -> null
                }
                if (notifText != null) {
                    updateNotification(notifText)
                } else {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                L2tpTileService.requestTileUpdate(this@L2tpVpnService)
            }

            override fun onStatsUpdated(stats: VpnTrafficStats) {
                VpnStateHolder.updateStats(stats)
            }
        }

        val newEngine = L2tpIpsecEngine(profile, callbacks, VpnStateHolder.logger)
        engine = newEngine
        val thread = Thread({
            newEngine.runBlocking()
        }, "L2tpVpn-Engine").apply {
            isDaemon = true
            start()
        }
        workerThread = thread
    }

    private fun stopActiveEngineOnly() {
        engine?.stop()
        engine = null
        workerThread?.interrupt()
        workerThread = null
    }

    private fun stopVpn() {
        stopActiveEngineOnly()
        VpnStateHolder.updateState(VpnConnectionState.DISCONNECTED)
        stopForeground(STOP_FOREGROUND_REMOVE)
        L2tpTileService.requestTileUpdate(this)
        stopSelf()
    }

    private fun startForegroundWithType(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(contentText: String): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, L2tpVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_tile)
            .setContentTitle("L2TP/IPsec VPN")
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openAppIntent)
            .addAction(0, "Отключить", disconnectIntent)
            .build()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Статус VPN-подключения",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Отображает состояние активного L2TP/IPsec VPN-туннеля"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private class ParcelTunChannel(private val pfd: ParcelFileDescriptor) : TunChannel {
        private val input = FileInputStream(pfd.fileDescriptor)
        private val output = FileOutputStream(pfd.fileDescriptor)

        override fun readPacket(buffer: ByteArray): Int = input.read(buffer)

        override fun writePacket(packet: ByteArray, length: Int) {
            output.write(packet, 0, length)
        }

        override fun close() {
            runCatching { input.close() }
            runCatching { output.close() }
            runCatching { pfd.close() }
        }
    }

    companion object {
        const val ACTION_CONNECT = "com.l2tpvpn.client.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.l2tpvpn.client.ACTION_DISCONNECT"
        const val EXTRA_PROFILE_ID = "profile_id"
        private const val CHANNEL_ID = "l2tp_vpn_status_channel"
        private const val NOTIFICATION_ID = 1001

        fun startConnect(context: Context, profileId: String) {
            val intent = Intent(context, L2tpVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_PROFILE_ID, profileId)
            }
            context.startForegroundService(intent)
        }

        fun startDisconnect(context: Context) {
            val intent = Intent(context, L2tpVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }
    }
}
