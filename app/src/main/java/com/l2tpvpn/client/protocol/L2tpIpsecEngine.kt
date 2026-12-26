package com.l2tpvpn.client.protocol

import com.l2tpvpn.client.protocol.esp.EspCipher
import com.l2tpvpn.client.protocol.ike.IkeConstants
import com.l2tpvpn.client.protocol.ike.IkeSession
import com.l2tpvpn.client.protocol.ike.IkeTransport
import com.l2tpvpn.client.protocol.ike.ReceivedDatagram
import com.l2tpvpn.client.protocol.l2tp.L2tpPacket
import com.l2tpvpn.client.protocol.l2tp.L2tpPacketCodec
import com.l2tpvpn.client.protocol.l2tp.L2tpSession
import com.l2tpvpn.client.protocol.l2tp.L2tpTransport
import com.l2tpvpn.client.protocol.ppp.PppCodec
import com.l2tpvpn.client.protocol.ppp.PppConstants
import com.l2tpvpn.client.protocol.ppp.PppNegotiatedNetwork
import com.l2tpvpn.client.protocol.ppp.PppSession
import com.l2tpvpn.client.protocol.ppp.PppTransport
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

interface TunChannel : Closeable {
    /** Reads one IP packet into [buffer], returning byte count or <=0 on EOF/closed. */
    fun readPacket(buffer: ByteArray): Int
    /** Writes one raw IP packet to the TUN interface. */
    fun writePacket(packet: ByteArray, length: Int)
}

interface EngineCallbacks {
    fun protectSocket(socket: DatagramSocket): Boolean
    fun openTun(network: PppNegotiatedNetwork, profile: VpnProfile): TunChannel
    fun onStateChanged(state: VpnConnectionState, errorMessage: String? = null)
    fun onStatsUpdated(stats: VpnTrafficStats)
}

/**
 * Full userspace L2TP/IPsec PSK VPN engine.
 * Runs IKEv1 (UDP 500 -> NAT-T UDP 4500) -> ESP -> L2TPv2 -> PPP (LCP/MS-CHAPv2/CHAP/PAP/IPCP) -> TUN data plane.
 */
class L2tpIpsecEngine(
    private val profile: VpnProfile,
    private val callbacks: EngineCallbacks,
    private val logger: VpnLogger
) {
    private val tag = "ENGINE"
    private val running = AtomicBoolean(false)
    private val stopped = AtomicBoolean(false)

    private val bytesRx = AtomicLong(0L)
    private val bytesTx = AtomicLong(0L)
    private val packetsRx = AtomicLong(0L)
    private val packetsTx = AtomicLong(0L)

    @Volatile private var udpSocket: DatagramSocket? = null
    @Volatile private var tunChannel: TunChannel? = null
    @Volatile private var ikeSession: IkeSession? = null
    @Volatile private var l2tpSession: L2tpSession? = null
    @Volatile private var pppSession: PppSession? = null

    fun runBlocking() {
        if (!running.compareAndSet(false, true)) return
        stopped.set(false)

        try {
            callbacks.onStateChanged(VpnConnectionState.CONNECTING_IKE)
            logger.i(tag, "Resolving server '${profile.serverAddress}'")
            val serverInet = resolveIpv4(profile.serverAddress)
            val serverIpBytes = serverInet.address
            logger.i(tag, "Resolved ${profile.serverAddress} -> ${serverInet.hostAddress}")

            val socket = DatagramSocket(0)
            udpSocket = socket
            if (!callbacks.protectSocket(socket)) {
                logger.w(tag, "VpnService.protect(socket) returned false; continuing")
            }

            val localIpBytes = detectLocalIpv4(serverInet)
            logger.d(tag, "Local IPv4 for IKE ID: ${InetAddress.getByAddress(localIpBytes).hostAddress}")

            val ikeTransport = object : IkeTransport {
                override val localIpv4: ByteArray = localIpBytes
                override val remoteIpv4: ByteArray = serverIpBytes

                override fun sendIkePort500(packet: ByteArray) {
                    socket.send(DatagramPacket(packet, packet.size, serverInet, IkeConstants.IKE_PORT))
                }

                override fun sendPort4500(packet: ByteArray) {
                    socket.send(DatagramPacket(packet, packet.size, serverInet, IkeConstants.NAT_T_PORT))
                }

                override fun receive(timeoutMs: Int): ReceivedDatagram? {
                    if (stopped.get()) return null
                    val buf = ByteArray(4096)
                    val pkt = DatagramPacket(buf, buf.size)
                    socket.soTimeout = timeoutMs.coerceAtLeast(50)
                    return try {
                        socket.receive(pkt)
                        ReceivedDatagram(buf.copyOf(pkt.length), pkt.port)
                    } catch (_: SocketTimeoutException) {
                        null
                    }
                }
            }

            // Step 1: IKEv1 Phase 1 + Phase 2 -> ESP Cipher
            val ike = IkeSession(ikeTransport, profile.psk, logger)
            ikeSession = ike
            val esp = ike.establish()
            if (stopped.get()) return

            // Step 2: L2TPv2 Control Handshake over ESP/UDP 4500
            callbacks.onStateChanged(VpnConnectionState.CONNECTING_L2TP)
            val sendLock = Any()
            fun sendEsp4500(l2tpRaw: ByteArray) {
                val espPkt = esp.encryptL2tpPacket(l2tpRaw)
                synchronized(sendLock) {
                    socket.send(DatagramPacket(espPkt, espPkt.size, serverInet, IkeConstants.NAT_T_PORT))
                }
            }

            fun receiveL2tpFromSocket(timeoutMs: Int): ByteArray? {
                val deadline = System.currentTimeMillis() + timeoutMs
                val rxBuf = ByteArray(4096)
                while (!stopped.get() && System.currentTimeMillis() < deadline) {
                    val rem = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(50)
                    socket.soTimeout = rem
                    val dp = DatagramPacket(rxBuf, rxBuf.size)
                    try {
                        socket.receive(dp)
                    } catch (_: SocketTimeoutException) {
                        return null
                    }
                    if (dp.length < 4) continue
                    // Check Non-ESP marker (runtime IKE Informational / DPD)
                    if (rxBuf[0] == 0.toByte() && rxBuf[1] == 0.toByte() && rxBuf[2] == 0.toByte() && rxBuf[3] == 0.toByte()) {
                        val shouldClose = ike.handleRuntimeIkePacket(rxBuf.copyOfRange(4, dp.length))
                        if (shouldClose) throw IllegalStateException("IPsec-сессия закрыта сервером")
                        continue
                    }
                    val l2tpPayload = esp.decryptL2tpPacket(rxBuf, dp.length)
                    if (l2tpPayload != null) return l2tpPayload
                }
                return null
            }

            val l2tpTransport = object : L2tpTransport {
                override fun sendL2tp(packet: ByteArray) = sendEsp4500(packet)
                override fun receiveL2tp(timeoutMs: Int): ByteArray? = receiveL2tpFromSocket(timeoutMs)
            }

            val l2tp = L2tpSession(l2tpTransport, logger)
            l2tpSession = l2tp
            l2tp.establish()
            if (stopped.get()) return

            // Step 3: PPP (LCP -> Auth -> IPCP) over L2TP Data
            callbacks.onStateChanged(VpnConnectionState.CONNECTING_PPP)
            val pppTransport = object : PppTransport {
                override fun sendPpp(frameBytes: ByteArray) {
                    sendEsp4500(l2tp.wrapPppData(frameBytes))
                }

                override fun receivePpp(timeoutMs: Int): ByteArray? {
                    val deadline = System.currentTimeMillis() + timeoutMs
                    while (!stopped.get() && System.currentTimeMillis() < deadline) {
                        val rem = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(50)
                        val l2tpRaw = receiveL2tpFromSocket(rem) ?: return null
                        when (val decoded = L2tpPacketCodec.decode(l2tpRaw)) {
                            is L2tpPacket.Data -> return decoded.payload
                            is L2tpPacket.Control -> {
                                if (l2tp.handleControlPacket(decoded)) {
                                    throw IllegalStateException("L2TP-сессия закрыта сервером")
                                }
                            }
                            null -> continue
                        }
                    }
                    return null
                }
            }

            val desiredMru = profile.mtu.coerceIn(VpnProfile.MIN_MTU, VpnProfile.MAX_MTU)
            val ppp = PppSession(
                transport = pppTransport,
                username = profile.username,
                password = profile.password,
                desiredMru = desiredMru,
                logger = logger
            )
            pppSession = ppp
            val network = ppp.establish(l2tp.earlyDataFrames)
            if (stopped.get()) return

            // Step 4: Open Android TUN interface & enter data plane
            val tun = callbacks.openTun(network, profile)
            tunChannel = tun

            val connectedSince = System.currentTimeMillis()
            val effectiveDns = profile.dnsServers.ifEmpty {
                network.dnsServers.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
            }
            val baseStats = VpnTrafficStats(
                connectedSinceMs = connectedSince,
                assignedIp = network.clientIp,
                peerIp = network.peerIp,
                dnsServers = effectiveDns,
                cipherSuite = ike.negotiatedCipherSummary
            )
            callbacks.onStatsUpdated(baseStats)
            callbacks.onStateChanged(VpnConnectionState.CONNECTED)
            logger.i(tag, "VPN tunnel UP! Assigned IP=${network.clientIp}, DNS=$effectiveDns")

            // Uplink worker thread: TUN -> PPP -> L2TP -> ESP -> UDP 4500
            val uplinkThread = Thread({
                val tunBuf = ByteArray(4096)
                try {
                    while (!stopped.get()) {
                        val n = tun.readPacket(tunBuf)
                        if (n <= 0) break
                        // Only forward IPv4 packets over PPP IPv4 (0x0021)
                        val ipVersion = (tunBuf[0].toInt() ushr 4) and 0x0F
                        if (ipVersion != 4) continue

                        val ipPacket = tunBuf.copyOf(n)
                        val pppFrame = PppCodec.encodeFrame(PppConstants.PROTO_IPV4, ipPacket)
                        sendEsp4500(l2tp.wrapPppData(pppFrame))
                        bytesTx.addAndGet(n.toLong())
                        packetsTx.incrementAndGet()
                    }
                } catch (e: Exception) {
                    if (!stopped.get()) {
                        logger.w(tag, "Uplink loop ended: ${e.message}")
                    }
                }
            }, "L2tpVpn-Uplink").apply {
                isDaemon = true
                start()
            }

            // Downlink + keepalive loop on current thread
            val rxBuf = ByteArray(4096)
            var lastStatsEmit = System.currentTimeMillis()
            var lastLcpEcho = System.currentTimeMillis()
            var lastDpd = System.currentTimeMillis()
            var lastL2tpHello = System.currentTimeMillis()

            while (!stopped.get()) {
                val now = System.currentTimeMillis()
                if (now - lastStatsEmit >= 1000L) {
                    callbacks.onStatsUpdated(
                        baseStats.copy(
                            bytesRx = bytesRx.get(),
                            bytesTx = bytesTx.get(),
                            packetsRx = packetsRx.get(),
                            packetsTx = packetsTx.get()
                        )
                    )
                    lastStatsEmit = now
                }
                if (now - lastLcpEcho >= 20_000L) {
                    runCatching { ppp.sendEchoRequest() }
                    lastLcpEcho = now
                }
                if (now - lastDpd >= 30_000L) {
                    runCatching { ike.sendDpdProbe() }
                    lastDpd = now
                }
                if (now - lastL2tpHello >= 45_000L) {
                    runCatching { l2tp.sendHello() }
                    lastL2tpHello = now
                }

                socket.soTimeout = 1000
                val dp = DatagramPacket(rxBuf, rxBuf.size)
                try {
                    socket.receive(dp)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (e: Exception) {
                    if (stopped.get()) break
                    throw e
                }

                if (dp.length < 4) continue
                if (rxBuf[0] == 0.toByte() && rxBuf[1] == 0.toByte() && rxBuf[2] == 0.toByte() && rxBuf[3] == 0.toByte()) {
                    if (ike.handleRuntimeIkePacket(rxBuf.copyOfRange(4, dp.length))) {
                        logger.w(tag, "Server terminated IPsec SA")
                        break
                    }
                    continue
                }

                val l2tpRaw = esp.decryptL2tpPacket(rxBuf, dp.length) ?: continue
                when (val l2tpPkt = L2tpPacketCodec.decode(l2tpRaw)) {
                    is L2tpPacket.Control -> {
                        if (l2tp.handleControlPacket(l2tpPkt)) {
                            logger.w(tag, "Server closed L2TP tunnel")
                            break
                        }
                    }
                    is L2tpPacket.Data -> {
                        val pppFrame = PppCodec.decodeFrame(l2tpPkt.payload) ?: continue
                        if (pppFrame.protocol == PppConstants.PROTO_IPV4) {
                            tun.writePacket(pppFrame.payload, pppFrame.payload.size)
                            bytesRx.addAndGet(pppFrame.payload.size.toLong())
                            packetsRx.incrementAndGet()
                        } else {
                            if (ppp.handleRuntimeControlFrame(pppFrame)) {
                                logger.w(tag, "Server terminated PPP session")
                                break
                            }
                        }
                    }
                    null -> continue
                }
            }

            uplinkThread.interrupt()
        } catch (e: Exception) {
            if (!stopped.get()) {
                val msg = e.message ?: "Неизвестная ошибка подключения"
                logger.e(tag, "VPN error: $msg")
                callbacks.onStateChanged(VpnConnectionState.ERROR, msg)
            }
        } finally {
            teardown()
            running.set(false)
            if (stopped.get()) {
                callbacks.onStateChanged(VpnConnectionState.DISCONNECTED)
            }
        }
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        logger.i(tag, "Stopping VPN tunnel...")
        callbacks.onStateChanged(VpnConnectionState.DISCONNECTING)
        teardown()
    }

    private fun teardown() {
        runCatching { pppSession?.sendTerminate() }
        runCatching { l2tpSession?.disconnect() }
        runCatching { ikeSession?.sendDeleteSAs() }
        runCatching { tunChannel?.close() }
        runCatching { udpSocket?.close() }
        tunChannel = null
        udpSocket = null
    }

    private fun resolveIpv4(host: String): Inet4Address {
        val all = InetAddress.getAllByName(host.trim())
        return all.filterIsInstance<Inet4Address>().firstOrNull()
            ?: throw IllegalArgumentException("Не удалось получить IPv4-адрес для '$host'")
    }

    private fun detectLocalIpv4(remote: Inet4Address): ByteArray {
        return runCatching {
            DatagramSocket().use { probe ->
                callbacks.protectSocket(probe)
                probe.connect(remote, IkeConstants.IKE_PORT)
                val addr = probe.localAddress
                if (addr is Inet4Address && !addr.isAnyLocalAddress) {
                    addr.address
                } else {
                    byteArrayOf(10, 0, 0, 2)
                }
            }
        }.getOrElse { byteArrayOf(10, 0, 0, 2) }
    }
}
