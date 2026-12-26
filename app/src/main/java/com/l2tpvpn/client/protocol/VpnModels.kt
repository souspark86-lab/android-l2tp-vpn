package com.l2tpvpn.client.protocol

import java.util.UUID

data class VpnProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val serverAddress: String,
    val psk: String,
    val username: String,
    val password: String,
    val dnsServers: List<String> = emptyList(),
    val mtu: Int = DEFAULT_MTU,
    val debugLogging: Boolean = false
) {
    companion object {
        const val DEFAULT_MTU = 1300
        const val MIN_MTU = 1200
        const val MAX_MTU = 1460
    }
}

enum class VpnConnectionState {
    DISCONNECTED,
    CONNECTING_IKE,
    CONNECTING_L2TP,
    CONNECTING_PPP,
    CONNECTED,
    DISCONNECTING,
    ERROR
}

enum class LogLevel {
    DEBUG,
    INFO,
    WARN,
    ERROR
}

data class VpnLogEntry(
    val timestampMs: Long = System.currentTimeMillis(),
    val level: LogLevel,
    val tag: String,
    val message: String
)

data class VpnTrafficStats(
    val bytesRx: Long = 0L,
    val bytesTx: Long = 0L,
    val packetsRx: Long = 0L,
    val packetsTx: Long = 0L,
    val connectedSinceMs: Long = 0L,
    val assignedIp: String = "",
    val peerIp: String = "",
    val dnsServers: List<String> = emptyList(),
    val cipherSuite: String = ""
)

data class VpnStatus(
    val state: VpnConnectionState = VpnConnectionState.DISCONNECTED,
    val activeProfileId: String? = null,
    val activeProfileName: String? = null,
    val errorMessage: String? = null,
    val stats: VpnTrafficStats = VpnTrafficStats()
)

interface VpnLogger {
    fun log(level: LogLevel, tag: String, message: String)
    fun d(tag: String, message: String) = log(LogLevel.DEBUG, tag, message)
    fun i(tag: String, message: String) = log(LogLevel.INFO, tag, message)
    fun w(tag: String, message: String) = log(LogLevel.WARN, tag, message)
    fun e(tag: String, message: String) = log(LogLevel.ERROR, tag, message)
}
