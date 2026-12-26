package com.l2tpvpn.client.protocol.l2tp

import com.l2tpvpn.client.protocol.VpnLogger
import com.l2tpvpn.client.protocol.crypto.CryptoUtils

interface L2tpTransport {
    fun sendL2tp(packet: ByteArray)
    fun receiveL2tp(timeoutMs: Int): ByteArray?
}

/**
 * RFC 2661 L2TPv2 control & data session manager.
 * Handles SCCRQ/SCCRP/SCCCN and ICRQ/ICRP/ICCN handshake, ZLB ACKs, HELLO keepalives,
 * and clean CDN/StopCCN teardown.
 */
class L2tpSession(
    private val transport: L2tpTransport,
    private val logger: VpnLogger,
    private val hostName: String = "AndroidL2tpClient"
) {
    private val tag = "L2TP"
    val localTunnelId: Int = randomNonZeroU16()
    val localSessionId: Int = randomNonZeroU16()
    var remoteTunnelId: Int = 0
        private set
    var remoteSessionId: Int = 0
        private set

    private var nextNs: Int = 0
    private var nextNr: Int = 0
    private val ctrlLock = Any()

    // Buffered PPP data frames that arrived during the final L2TP handshake step
    val earlyDataFrames = ArrayDeque<ByteArray>()

    fun establish() {
        logger.i(tag, "Starting L2TPv2 tunnel handshake (localTunnel=$localTunnelId, localSession=$localSessionId)")

        // 1. SCCRQ -> expect SCCRP
        val sccrq = nextControlPacket(
            tunnelId = 0,
            sessionId = 0,
            avps = listOf(
                L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_SCCRQ),
                L2tpAvp.u16(L2tpConstants.AVP_PROTOCOL_VERSION, 0x0100),
                L2tpAvp.str(L2tpConstants.AVP_HOST_NAME, hostName),
                L2tpAvp.u32(L2tpConstants.AVP_FRAMING_CAPABILITIES, 3),
                L2tpAvp.u32(L2tpConstants.AVP_BEARER_CAPABILITIES, 3, mandatory = false),
                L2tpAvp.str(L2tpConstants.AVP_VENDOR_NAME, "AndroidL2tpVpn", mandatory = false),
                L2tpAvp.u16(L2tpConstants.AVP_ASSIGNED_TUNNEL_ID, localTunnelId),
                L2tpAvp.u16(L2tpConstants.AVP_RECEIVE_WINDOW_SIZE, 4)
            )
        )
        val sccrp = sendControlAndWait(sccrq, L2tpConstants.MSG_SCCRP)
        remoteTunnelId = sccrp.avps.firstOrNull { it.type == L2tpConstants.AVP_ASSIGNED_TUNNEL_ID }?.u16Value
            ?: throw L2tpException("Сервер не вернул Assigned Tunnel ID в SCCRP")
        logger.i(tag, "Received SCCRP (remoteTunnel=$remoteTunnelId)")

        // 2. SCCCN (no mandatory response other than ZLB; we send it and proceed to ICRQ)
        val scccn = nextControlPacket(
            tunnelId = remoteTunnelId,
            sessionId = 0,
            avps = listOf(
                L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_SCCCN)
            )
        )
        transport.sendL2tp(L2tpPacketCodec.encodeControl(scccn))
        logger.d(tag, "Sent SCCCN")

        // 3. ICRQ -> expect ICRP
        val icrq = nextControlPacket(
            tunnelId = remoteTunnelId,
            sessionId = 0,
            avps = listOf(
                L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_ICRQ),
                L2tpAvp.u16(L2tpConstants.AVP_ASSIGNED_SESSION_ID, localSessionId),
                L2tpAvp.u32(L2tpConstants.AVP_CALL_SERIAL_NUMBER, 1)
            )
        )
        val icrp = sendControlAndWait(icrq, L2tpConstants.MSG_ICRP)
        remoteSessionId = icrp.avps.firstOrNull { it.type == L2tpConstants.AVP_ASSIGNED_SESSION_ID }?.u16Value
            ?: throw L2tpException("Сервер не вернул Assigned Session ID в ICRP")
        logger.i(tag, "Received ICRP (remoteSession=$remoteSessionId)")

        // 4. ICCN
        val iccn = nextControlPacket(
            tunnelId = remoteTunnelId,
            sessionId = remoteSessionId,
            avps = listOf(
                L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_ICCN),
                L2tpAvp.u32(L2tpConstants.AVP_TX_CONNECT_SPEED, 100_000_000),
                L2tpAvp.u32(L2tpConstants.AVP_FRAMING_TYPE, 1),
                L2tpAvp.u32(L2tpConstants.AVP_RX_CONNECT_SPEED, 100_000_000, mandatory = false)
            )
        )
        transport.sendL2tp(L2tpPacketCodec.encodeControl(iccn))
        logger.i(tag, "Sent ICCN — L2TPv2 session established")
    }

    fun wrapPppData(pppFrame: ByteArray): ByteArray {
        return L2tpPacketCodec.encodeData(remoteTunnelId, remoteSessionId, pppFrame)
    }

    /**
     * Handles an incoming L2TP control packet during runtime.
     * Returns true if the remote server closed the call or tunnel (CDN / StopCCN).
     */
    fun handleControlPacket(packet: L2tpPacket.Control): Boolean {
        if (packet.isZlb) return false
        synchronized(ctrlLock) {
            if (packet.ns == nextNr) {
                nextNr = (nextNr + 1) and 0xFFFF
            }
            sendZlbLocked()
        }
        return when (packet.messageType) {
            L2tpConstants.MSG_HELLO -> {
                logger.d(tag, "Received L2TP HELLO, replied with ZLB")
                false
            }
            L2tpConstants.MSG_CDN -> {
                logger.w(tag, "Received L2TP CDN (Call Disconnect Notify)")
                true
            }
            L2tpConstants.MSG_STOPCCN -> {
                logger.w(tag, "Received L2TP StopCCN (Tunnel Stop)")
                true
            }
            else -> {
                logger.d(tag, "Received L2TP control msgType=${packet.messageType}")
                false
            }
        }
    }

    fun sendHello() {
        val hello = nextControlPacket(
            tunnelId = remoteTunnelId,
            sessionId = 0,
            avps = listOf(L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_HELLO))
        )
        transport.sendL2tp(L2tpPacketCodec.encodeControl(hello))
    }

    fun disconnect() {
        runCatching {
            if (remoteTunnelId != 0 && remoteSessionId != 0) {
                val cdn = nextControlPacket(
                    tunnelId = remoteTunnelId,
                    sessionId = remoteSessionId,
                    avps = listOf(
                        L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_CDN),
                        L2tpAvp.u16(L2tpConstants.AVP_ASSIGNED_SESSION_ID, localSessionId),
                        L2tpAvp.u16(L2tpConstants.AVP_RESULT_CODE, 3) // Administrative disconnect
                    )
                )
                transport.sendL2tp(L2tpPacketCodec.encodeControl(cdn))
            }
            if (remoteTunnelId != 0) {
                val stopCcn = nextControlPacket(
                    tunnelId = remoteTunnelId,
                    sessionId = 0,
                    avps = listOf(
                        L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_STOPCCN),
                        L2tpAvp.u16(L2tpConstants.AVP_ASSIGNED_TUNNEL_ID, localTunnelId),
                        L2tpAvp.u16(L2tpConstants.AVP_RESULT_CODE, 6) // Requester is being shut down
                    )
                )
                transport.sendL2tp(L2tpPacketCodec.encodeControl(stopCcn))
            }
            logger.i(tag, "Sent L2TP CDN & StopCCN")
        }
    }

    private fun nextControlPacket(tunnelId: Int, sessionId: Int, avps: List<L2tpAvp>): L2tpPacket.Control {
        synchronized(ctrlLock) {
            val ns = nextNs
            nextNs = (nextNs + 1) and 0xFFFF
            return L2tpPacket.Control(
                tunnelId = tunnelId,
                sessionId = sessionId,
                ns = ns,
                nr = nextNr,
                avps = avps
            )
        }
    }

    private fun sendZlbLocked() {
        val zlb = L2tpPacket.Control(
            tunnelId = remoteTunnelId,
            sessionId = 0,
            ns = nextNs,
            nr = nextNr,
            avps = emptyList()
        )
        transport.sendL2tp(L2tpPacketCodec.encodeControl(zlb))
    }

    private fun sendControlAndWait(outgoing: L2tpPacket.Control, expectedMsgType: Int): L2tpPacket.Control {
        val encoded = L2tpPacketCodec.encodeControl(outgoing)
        val timeouts = intArrayOf(2000, 2500, 3000, 4000)
        for (attempt in timeouts.indices) {
            transport.sendL2tp(encoded)
            val deadline = System.currentTimeMillis() + timeouts[attempt]
            while (System.currentTimeMillis() < deadline) {
                val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                val raw = transport.receiveL2tp(remaining) ?: break
                val pkt = L2tpPacketCodec.decode(raw) ?: continue
                when (pkt) {
                    is L2tpPacket.Data -> {
                        earlyDataFrames.addLast(pkt.payload)
                    }
                    is L2tpPacket.Control -> {
                        if (pkt.isZlb) continue
                        synchronized(ctrlLock) {
                            if (pkt.ns == nextNr) {
                                nextNr = (nextNr + 1) and 0xFFFF
                            }
                        }
                        if (pkt.messageType == L2tpConstants.MSG_STOPCCN || pkt.messageType == L2tpConstants.MSG_CDN) {
                            synchronized(ctrlLock) { sendZlbLocked() }
                            throw L2tpException("Сервер разорвал L2TP-соединение (msgType=${pkt.messageType})")
                        }
                        if (pkt.messageType == expectedMsgType) {
                            return pkt
                        }
                    }
                }
            }
            logger.w(tag, "Retrying L2TP control msgType=${outgoing.messageType} (attempt ${attempt + 2}/${timeouts.size})")
        }
        throw L2tpException("Таймаут ожидания L2TP ответа (msgType=$expectedMsgType)")
    }

    private fun randomNonZeroU16(): Int {
        var v = 0
        while (v == 0) {
            val b = CryptoUtils.randomBytes(2)
            v = ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
        }
        return v
    }
}

class L2tpException(message: String) : Exception(message)
