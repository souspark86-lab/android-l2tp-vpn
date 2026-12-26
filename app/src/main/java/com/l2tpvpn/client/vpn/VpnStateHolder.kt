package com.l2tpvpn.client.vpn

import com.l2tpvpn.client.protocol.LogLevel
import com.l2tpvpn.client.protocol.VpnConnectionState
import com.l2tpvpn.client.protocol.VpnLogEntry
import com.l2tpvpn.client.protocol.VpnLogger
import com.l2tpvpn.client.protocol.VpnStatus
import com.l2tpvpn.client.protocol.VpnTrafficStats
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Shared in-process state holder bridging L2tpVpnService, MainActivity UI, and Quick Settings Tile.
 */
object VpnStateHolder {
    private const val MAX_LOG_ENTRIES = 400

    private val _status = MutableStateFlow(VpnStatus())
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _logs = MutableStateFlow<List<VpnLogEntry>>(emptyList())
    val logs: StateFlow<List<VpnLogEntry>> = _logs.asStateFlow()

    @Volatile
    var debugLoggingEnabled: Boolean = false

    val logger: VpnLogger = object : VpnLogger {
        override fun log(level: LogLevel, tag: String, message: String) {
            if (level == LogLevel.DEBUG && !debugLoggingEnabled) return
            val entry = VpnLogEntry(
                timestampMs = System.currentTimeMillis(),
                level = level,
                tag = tag,
                message = message
            )
            _logs.update { current ->
                if (current.size >= MAX_LOG_ENTRIES) {
                    current.drop(current.size - MAX_LOG_ENTRIES + 1) + entry
                } else {
                    current + entry
                }
            }
        }
    }

    fun updateState(
        state: VpnConnectionState,
        profileId: String? = _status.value.activeProfileId,
        profileName: String? = _status.value.activeProfileName,
        errorMessage: String? = null
    ) {
        _status.update { current ->
            val resetStats = state == VpnConnectionState.DISCONNECTED || state == VpnConnectionState.ERROR
            current.copy(
                state = state,
                activeProfileId = if (state == VpnConnectionState.DISCONNECTED) null else profileId,
                activeProfileName = if (state == VpnConnectionState.DISCONNECTED) null else profileName,
                errorMessage = errorMessage,
                stats = if (resetStats) VpnTrafficStats() else current.stats
            )
        }
    }

    fun updateStats(stats: VpnTrafficStats) {
        _status.update { it.copy(stats = stats) }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}
