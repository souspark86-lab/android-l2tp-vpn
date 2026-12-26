package com.l2tpvpn.client.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.l2tpvpn.client.MainActivity
import com.l2tpvpn.client.data.ProfileStorage
import com.l2tpvpn.client.protocol.VpnConnectionState

class L2tpTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val status = VpnStateHolder.status.value
        val active = status.state == VpnConnectionState.CONNECTED ||
            status.state == VpnConnectionState.CONNECTING_IKE ||
            status.state == VpnConnectionState.CONNECTING_L2TP ||
            status.state == VpnConnectionState.CONNECTING_PPP

        if (active) {
            L2tpVpnService.startDisconnect(this)
            refreshTile()
            return
        }

        val storage = ProfileStorage(this)
        val selected = storage.findById(storage.getSelectedProfileId()) ?: storage.loadProfiles().firstOrNull()
        val prepareIntent = VpnService.prepare(this)
        if (selected == null || prepareIntent != null) {
            // Need profile creation or user VPN consent — open main activity
            val appIntent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = android.app.PendingIntent.getActivity(
                    this,
                    2,
                    appIntent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(appIntent)
            }
            return
        }

        L2tpVpnService.startConnect(this, selected.id)
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val status = VpnStateHolder.status.value
        tile.state = when (status.state) {
            VpnConnectionState.CONNECTED -> Tile.STATE_ACTIVE
            VpnConnectionState.CONNECTING_IKE,
            VpnConnectionState.CONNECTING_L2TP,
            VpnConnectionState.CONNECTING_PPP,
            VpnConnectionState.DISCONNECTING -> Tile.STATE_ACTIVE
            VpnConnectionState.DISCONNECTED,
            VpnConnectionState.ERROR -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (status.state) {
                VpnConnectionState.CONNECTED -> status.activeProfileName ?: "Подключено"
                VpnConnectionState.CONNECTING_IKE,
                VpnConnectionState.CONNECTING_L2TP,
                VpnConnectionState.CONNECTING_PPP -> "Подключение..."
                else -> "Отключено"
            }
        }
        tile.updateTile()
    }

    companion object {
        fun requestTileUpdate(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, L2tpTileService::class.java))
            }
        }
    }
}
