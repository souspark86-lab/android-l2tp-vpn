package com.l2tpvpn.client.protocol.ppp

import com.l2tpvpn.client.protocol.VpnLogger
import com.l2tpvpn.client.protocol.crypto.CryptoUtils
import com.l2tpvpn.client.protocol.crypto.MsChapV2
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

object PppConstants {
    const val PROTO_IPV4 = 0x0021
    const val PROTO_IPCP = 0x8021
    const val PROTO_IPV6CP = 0x8057
    const val PROTO_CCP = 0x80FD
    const val PROTO_LCP = 0xC021
    const val PROTO_PAP = 0xC023
    const val PROTO_CHAP = 0xC223

    // LCP / IPCP codes
    const val CODE_CONF_REQ = 1
    const val CODE_CONF_ACK = 2
    const val CODE_CONF_NAK = 3
    const val CODE_CONF_REJ = 4
    const val CODE_TERM_REQ = 5
    const val CODE_TERM_ACK = 6
    const val CODE_CODE_REJ = 7
    const val CODE_PROTO_REJ = 8
    const val CODE_ECHO_REQ = 9
    const val CODE_ECHO_REP = 10

    // LCP options
    const val LCP_OPT_MRU = 1
    const val LCP_OPT_ACCM = 2
    const val LCP_OPT_AUTH_PROTO = 3
    const val LCP_OPT_MAGIC_NUMBER = 5
    const val LCP_OPT_PFC = 7
    const val LCP_OPT_ACFC = 8

    // CHAP algorithms
    const val CHAP_ALGO_MD5 = 0x05
    const val CHAP_ALGO_MSCHAPV2 = 0x81

    // CHAP codes
    const val CHAP_CHALLENGE = 1
    const val CHAP_RESPONSE = 2
    const val CHAP_SUCCESS = 3
    const val CHAP_FAILURE = 4

    // PAP codes
    const val PAP_AUTH_REQ = 1
    const val PAP_AUTH_ACK = 2
    const val PAP_AUTH_NAK = 3

    // IPCP options
    const val IPCP_OPT_IP_COMPRESSION = 2
    const val IPCP_OPT_IP_ADDRESS = 3
    const val IPCP_OPT_PRIMARY_DNS = 129
    const val IPCP_OPT_SECONDARY_DNS = 131
}

data class PppFrame(
    val protocol: Int,
    val payload: ByteArray
)

data class PppOption(
    val type: Int,
    val data: ByteArray
)

data class PppControlPacket(
    val code: Int,
    val id: Int,
    val data: ByteArray
)

object PppCodec {
    fun encodeFrame(protocol: Int, payload: ByteArray): ByteArray {
        val out = ByteArray(4 + payload.size)
        out[0] = 0xFF.toByte()
        out[1] = 0x03.toByte()
        out[2] = ((protocol ushr 8) and 0xFF).toByte()
        out[3] = (protocol and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 4, payload.size)
        return out
    }

    fun decodeFrame(raw: ByteArray, length: Int = raw.size): PppFrame? {
        var pos = 0
        if (length >= 2 && (raw[0].toInt() and 0xFF) == 0xFF && (raw[1].toInt() and 0xFF) == 0x03) {
            pos = 2
        }
        if (pos >= length) return null
        val first = raw[pos].toInt() and 0xFF
        val protocol = if ((first and 0x01) != 0) {
            // Protocol-Field-Compression (1 byte)
            pos += 1
            first
        } else {
            if (pos + 2 > length) return null
            val p = (first shl 8) or (raw[pos + 1].toInt() and 0xFF)
            pos += 2
            p
        }
        return PppFrame(protocol, raw.copyOfRange(pos, length))
    }

    fun encodeControl(code: Int, id: Int, data: ByteArray): ByteArray {
        val len = 4 + data.size
        val out = ByteArray(len)
        out[0] = code.toByte()
        out[1] = id.toByte()
        out[2] = ((len ushr 8) and 0xFF).toByte()
        out[3] = (len and 0xFF).toByte()
        System.arraycopy(data, 0, out, 4, data.size)
        return out
    }

    fun decodeControl(payload: ByteArray): PppControlPacket? {
        if (payload.size < 4) return null
        val code = payload[0].toInt() and 0xFF
        val id = payload[1].toInt() and 0xFF
        val len = ((payload[2].toInt() and 0xFF) shl 8) or (payload[3].toInt() and 0xFF)
        if (len < 4 || len > payload.size) return null
        return PppControlPacket(code, id, payload.copyOfRange(4, len))
    }

    fun encodeOptions(options: List<PppOption>): ByteArray {
        val out = ByteArrayOutputStream()
        for (opt in options) {
            out.write(opt.type)
            out.write(2 + opt.data.size)
            out.write(opt.data)
        }
        return out.toByteArray()
    }

    fun decodeOptions(data: ByteArray): List<PppOption> {
        val list = mutableListOf<PppOption>()
        var pos = 0
        while (pos + 2 <= data.size) {
            val type = data[pos].toInt() and 0xFF
            val len = data[pos + 1].toInt() and 0xFF
            if (len < 2 || pos + len > data.size) break
            list.add(PppOption(type, data.copyOfRange(pos + 2, pos + len)))
            pos += len
        }
        return list
    }
}

data class PppNegotiatedNetwork(
    val clientIp: String,
    val peerIp: String,
    val dnsServers: List<String>,
    val negotiatedMru: Int
)

interface PppTransport {
    fun sendPpp(frameBytes: ByteArray)
    fun receivePpp(timeoutMs: Int): ByteArray?
}

enum class AuthMode {
    NONE,
    PAP,
    CHAP_MD5,
    MSCHAPV2
}

/**
 * Full PPP session state machine supporting LCP, PAP, CHAP-MD5, MS-CHAPv2 (RFC 2759),
 * IPCP (client IP & DNS negotiation), LCP Echo keepalive, and clean LCP termination.
 */
class PppSession(
    private val transport: PppTransport,
    private val username: String,
    private val password: String,
    private val desiredMru: Int,
    private val logger: VpnLogger
) {
    private val tag = "PPP"
    private val localMagic = ByteBuffer.wrap(CryptoUtils.randomBytes(4)).int

    private var idCounter = 1
    private fun nextId(): Int {
        val v = idCounter
        idCounter = (idCounter + 1) and 0xFF
        if (idCounter == 0) idCounter = 1
        return v
    }

    private var lcpLocalAcked = false
    private var lcpPeerAcked = false
    private var authMode = AuthMode.NONE
    private var authDone = false

    private var ipcpLocalAcked = false
    private var ipcpPeerAcked = false

    private var requestedMru = desiredMru
    private var includeMruOption = true
    private var includeMagicOption = true

    private var clientIpBytes = byteArrayOf(0, 0, 0, 0)
    private var peerIpBytes = byteArrayOf(0, 0, 0, 0)
    private var primaryDnsBytes = byteArrayOf(0, 0, 0, 0)
    private var secondaryDnsBytes = byteArrayOf(0, 0, 0, 0)
    private var requestPrimaryDns = true
    private var requestSecondaryDns = true

    private var lastMsChapPeerChallenge: ByteArray? = null
    private var lastMsChapAuthChallenge: ByteArray? = null
    private var lastMsChapNtResponse: ByteArray? = null

    fun establish(earlyFrames: ArrayDeque<ByteArray> = ArrayDeque()): PppNegotiatedNetwork {
        logger.i(tag, "Starting PPP negotiation (LCP -> Auth -> IPCP)")

        var lcpReqId = sendLcpConfReq()
        var lastTxTime = System.currentTimeMillis()
        var ipcpStarted = false
        var ipcpReqId = 0
        var papSent = false
        val overallDeadline = System.currentTimeMillis() + 25_000L

        while (System.currentTimeMillis() < overallDeadline) {
            // Check completion
            if (lcpLocalAcked && lcpPeerAcked && authDone && ipcpLocalAcked && ipcpPeerAcked) {
                val clientIp = formatIpv4(clientIpBytes)
                val peerIp = formatIpv4(peerIpBytes)
                val dnsList = buildList {
                    if (!primaryDnsBytes.all { it == 0.toByte() }) add(formatIpv4(primaryDnsBytes))
                    if (!secondaryDnsBytes.all { it == 0.toByte() }) add(formatIpv4(secondaryDnsBytes))
                }
                logger.i(tag, "PPP established: IP=$clientIp, Peer=$peerIp, DNS=$dnsList, MRU=$requestedMru")
                return PppNegotiatedNetwork(
                    clientIp = clientIp,
                    peerIp = peerIp,
                    dnsServers = dnsList,
                    negotiatedMru = requestedMru
                )
            }

            // Trigger Auth or IPCP transitions
            if (lcpLocalAcked && lcpPeerAcked) {
                if (!authDone && authMode == AuthMode.NONE) {
                    authDone = true
                }
                if (!authDone && authMode == AuthMode.PAP && !papSent) {
                    sendPapAuthRequest()
                    papSent = true
                    lastTxTime = System.currentTimeMillis()
                }
                if (authDone && !ipcpStarted) {
                    logger.i(tag, "Authentication complete, starting IPCP")
                    ipcpReqId = sendIpcpConfReq()
                    ipcpStarted = true
                    lastTxTime = System.currentTimeMillis()
                }
            }

            // Retransmit if stalled for >2.5s
            val now = System.currentTimeMillis()
            if (now - lastTxTime > 2500L) {
                when {
                    !lcpLocalAcked -> {
                        logger.d(tag, "Retransmitting LCP Configure-Request")
                        lcpReqId = sendLcpConfReq()
                    }
                    !authDone && authMode == AuthMode.PAP -> {
                        logger.d(tag, "Retransmitting PAP Authenticate-Request")
                        sendPapAuthRequest()
                    }
                    authDone && !ipcpLocalAcked -> {
                        logger.d(tag, "Retransmitting IPCP Configure-Request")
                        ipcpReqId = sendIpcpConfReq()
                    }
                }
                lastTxTime = now
            }

            val raw = if (earlyFrames.isNotEmpty()) {
                earlyFrames.removeFirst()
            } else {
                transport.receivePpp(500)
            } ?: continue

            val frame = PppCodec.decodeFrame(raw) ?: continue
            when (frame.protocol) {
                PppConstants.PROTO_LCP -> {
                    lcpReqId = handleLcp(frame.payload, lcpReqId)
                }
                PppConstants.PROTO_PAP -> {
                    handlePap(frame.payload)
                }
                PppConstants.PROTO_CHAP -> {
                    handleChap(frame.payload)
                }
                PppConstants.PROTO_IPCP -> {
                    if (lcpLocalAcked && lcpPeerAcked) {
                        // Some servers immediately send IPCP right after CHAP success
                        if (!authDone && authMode == AuthMode.NONE) authDone = true
                        ipcpReqId = handleIpcp(frame.payload, ipcpReqId)
                        if (!ipcpStarted && authDone) {
                            ipcpReqId = sendIpcpConfReq()
                            ipcpStarted = true
                            lastTxTime = System.currentTimeMillis()
                        }
                    }
                }
                PppConstants.PROTO_CCP, PppConstants.PROTO_IPV6CP -> {
                    logger.d(tag, "Rejecting unsupported NCP protocol 0x${frame.protocol.toString(16)}")
                    sendLcpProtocolReject(frame.protocol, frame.payload)
                }
            }
        }

        throw PppException("Таймаут согласования PPP (LCP=$lcpLocalAcked/$lcpPeerAcked, Auth=$authDone, IPCP=$ipcpLocalAcked/$ipcpPeerAcked)")
    }

    /**
     * Handles non-IPv4 PPP control frames during active VPN tunnel operation.
     * Returns true if the server sent LCP Terminate-Request (tunnel should close).
     */
    fun handleRuntimeControlFrame(frame: PppFrame): Boolean {
        when (frame.protocol) {
            PppConstants.PROTO_LCP -> {
                val pkt = PppCodec.decodeControl(frame.payload) ?: return false
                when (pkt.code) {
                    PppConstants.CODE_ECHO_REQ -> {
                        logger.d(tag, "Received LCP Echo-Request, sending Echo-Reply")
                        val replyData = ByteBuffer.allocate(4).putInt(localMagic).array()
                        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_ECHO_REP, pkt.id, replyData)
                    }
                    PppConstants.CODE_ECHO_REP -> {
                        logger.d(tag, "Received LCP Echo-Reply")
                    }
                    PppConstants.CODE_TERM_REQ -> {
                        logger.w(tag, "Received LCP Terminate-Request from server")
                        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_TERM_ACK, pkt.id, ByteArray(0))
                        return true
                    }
                }
            }
            PppConstants.PROTO_CCP, PppConstants.PROTO_IPV6CP -> {
                sendLcpProtocolReject(frame.protocol, frame.payload)
            }
        }
        return false
    }

    fun sendEchoRequest() {
        val data = ByteBuffer.allocate(4).putInt(localMagic).array()
        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_ECHO_REQ, nextId(), data)
    }

    fun sendTerminate() {
        runCatching {
            sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_TERM_REQ, nextId(), ByteArray(0))
            logger.i(tag, "Sent LCP Terminate-Request")
        }
    }

    private fun sendLcpConfReq(): Int {
        val id = nextId()
        val opts = mutableListOf<PppOption>()
        if (includeMruOption) {
            opts.add(PppOption(PppConstants.LCP_OPT_MRU, byteArrayOf((requestedMru ushr 8).toByte(), requestedMru.toByte())))
        }
        if (includeMagicOption) {
            opts.add(PppOption(PppConstants.LCP_OPT_MAGIC_NUMBER, ByteBuffer.allocate(4).putInt(localMagic).array()))
        }
        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_CONF_REQ, id, PppCodec.encodeOptions(opts))
        return id
    }

    private fun handleLcp(payload: ByteArray, currentReqId: Int): Int {
        val pkt = PppCodec.decodeControl(payload) ?: return currentReqId
        when (pkt.code) {
            PppConstants.CODE_CONF_REQ -> {
                val options = PppCodec.decodeOptions(pkt.data)
                val rejected = mutableListOf<PppOption>()
                val naked = mutableListOf<PppOption>()
                var peerAuth = AuthMode.NONE

                for (opt in options) {
                    when (opt.type) {
                        PppConstants.LCP_OPT_MRU, PppConstants.LCP_OPT_ACCM, PppConstants.LCP_OPT_MAGIC_NUMBER -> {
                            // Accept
                        }
                        PppConstants.LCP_OPT_AUTH_PROTO -> {
                            if (opt.data.size >= 2) {
                                val proto = ((opt.data[0].toInt() and 0xFF) shl 8) or (opt.data[1].toInt() and 0xFF)
                                val algo = if (opt.data.size >= 3) opt.data[2].toInt() and 0xFF else 0
                                when {
                                    proto == PppConstants.PROTO_CHAP && algo == PppConstants.CHAP_ALGO_MSCHAPV2 -> {
                                        peerAuth = AuthMode.MSCHAPV2
                                    }
                                    proto == PppConstants.PROTO_CHAP && algo == PppConstants.CHAP_ALGO_MD5 -> {
                                        peerAuth = AuthMode.CHAP_MD5
                                    }
                                    proto == PppConstants.PROTO_PAP -> {
                                        peerAuth = AuthMode.PAP
                                    }
                                    else -> {
                                        // Suggest MS-CHAPv2
                                        naked.add(
                                            PppOption(
                                                PppConstants.LCP_OPT_AUTH_PROTO,
                                                byteArrayOf(0xC2.toByte(), 0x23, PppConstants.CHAP_ALGO_MSCHAPV2.toByte())
                                            )
                                        )
                                    }
                                }
                            } else {
                                rejected.add(opt)
                            }
                        }
                        else -> {
                            rejected.add(opt)
                        }
                    }
                }

                when {
                    rejected.isNotEmpty() -> {
                        logger.d(tag, "Sending LCP Configure-Reject for options ${rejected.map { it.type }}")
                        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_CONF_REJ, pkt.id, PppCodec.encodeOptions(rejected))
                    }
                    naked.isNotEmpty() -> {
                        logger.d(tag, "Sending LCP Configure-Nak proposing MS-CHAPv2")
                        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_CONF_NAK, pkt.id, PppCodec.encodeOptions(naked))
                    }
                    else -> {
                        authMode = peerAuth
                        lcpPeerAcked = true
                        logger.i(tag, "LCP peer Configure-Request ACKed (authMode=$authMode)")
                        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_CONF_ACK, pkt.id, pkt.data)
                    }
                }
            }
            PppConstants.CODE_CONF_ACK -> {
                if (pkt.id == currentReqId) {
                    lcpLocalAcked = true
                    logger.i(tag, "LCP our Configure-Request ACKed")
                }
            }
            PppConstants.CODE_CONF_NAK -> {
                for (opt in PppCodec.decodeOptions(pkt.data)) {
                    if (opt.type == PppConstants.LCP_OPT_MRU && opt.data.size >= 2) {
                        requestedMru = ((opt.data[0].toInt() and 0xFF) shl 8) or (opt.data[1].toInt() and 0xFF)
                    }
                }
                return sendLcpConfReq()
            }
            PppConstants.CODE_CONF_REJ -> {
                for (opt in PppCodec.decodeOptions(pkt.data)) {
                    if (opt.type == PppConstants.LCP_OPT_MRU) includeMruOption = false
                    if (opt.type == PppConstants.LCP_OPT_MAGIC_NUMBER) includeMagicOption = false
                }
                return sendLcpConfReq()
            }
            PppConstants.CODE_ECHO_REQ -> {
                val replyData = ByteBuffer.allocate(4).putInt(localMagic).array()
                sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_ECHO_REP, pkt.id, replyData)
            }
            PppConstants.CODE_TERM_REQ -> {
                sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_TERM_ACK, pkt.id, ByteArray(0))
                throw PppException("Сервер завершил PPP-соединение (LCP Terminate)")
            }
        }
        return currentReqId
    }

    private fun sendPapAuthRequest() {
        val userBytes = username.toByteArray(StandardCharsets.UTF_8)
        val passBytes = password.toByteArray(StandardCharsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(userBytes.size)
        out.write(userBytes)
        out.write(passBytes.size)
        out.write(passBytes)
        sendControl(PppConstants.PROTO_PAP, PppConstants.PAP_AUTH_REQ, nextId(), out.toByteArray())
        logger.i(tag, "Sent PAP Authenticate-Request for user '$username'")
    }

    private fun handlePap(payload: ByteArray) {
        val pkt = PppCodec.decodeControl(payload) ?: return
        when (pkt.code) {
            PppConstants.PAP_AUTH_ACK -> {
                authDone = true
                logger.i(tag, "PAP authentication succeeded")
            }
            PppConstants.PAP_AUTH_NAK -> {
                val msg = if (pkt.data.isNotEmpty()) {
                    val len = pkt.data[0].toInt() and 0xFF
                    String(pkt.data, 1, minOf(len, pkt.data.size - 1), StandardCharsets.UTF_8)
                } else ""
                throw PppException("Ошибка PAP-авторизации (проверьте логин/пароль)${if (msg.isNotBlank()) ": $msg" else ""}")
            }
        }
    }

    private fun handleChap(payload: ByteArray) {
        val pkt = PppCodec.decodeControl(payload) ?: return
        when (pkt.code) {
            PppConstants.CHAP_CHALLENGE -> {
                if (pkt.data.isEmpty()) return
                val valueSize = pkt.data[0].toInt() and 0xFF
                if (1 + valueSize > pkt.data.size) return
                val challenge = pkt.data.copyOfRange(1, 1 + valueSize)
                val userBytes = username.toByteArray(StandardCharsets.UTF_8)

                if (authMode == AuthMode.MSCHAPV2 || valueSize == 16 && authMode != AuthMode.CHAP_MD5) {
                    val peerChallenge = CryptoUtils.randomBytes(16)
                    val ntResponse = MsChapV2.generateNtResponse(
                        authenticatorChallenge = challenge,
                        peerChallenge = peerChallenge,
                        userName = username,
                        password = password
                    )
                    lastMsChapAuthChallenge = challenge
                    lastMsChapPeerChallenge = peerChallenge
                    lastMsChapNtResponse = ntResponse

                    val respValue = ByteArray(49)
                    System.arraycopy(peerChallenge, 0, respValue, 0, 16)
                    // bytes 16..23 reserved (0)
                    System.arraycopy(ntResponse, 0, respValue, 24, 24)
                    respValue[48] = 0 // flags

                    val out = ByteArrayOutputStream()
                    out.write(49)
                    out.write(respValue)
                    out.write(userBytes)
                    sendControl(PppConstants.PROTO_CHAP, PppConstants.CHAP_RESPONSE, pkt.id, out.toByteArray())
                    logger.i(tag, "Sent MS-CHAPv2 Response for user '$username'")
                } else {
                    // CHAP-MD5: MD5(id || password || challenge)
                    val digest = CryptoUtils.md5(
                        byteArrayOf(pkt.id.toByte()),
                        password.toByteArray(StandardCharsets.UTF_8),
                        challenge
                    )
                    val out = ByteArrayOutputStream()
                    out.write(digest.size)
                    out.write(digest)
                    out.write(userBytes)
                    sendControl(PppConstants.PROTO_CHAP, PppConstants.CHAP_RESPONSE, pkt.id, out.toByteArray())
                    logger.i(tag, "Sent CHAP-MD5 Response for user '$username'")
                }
            }
            PppConstants.CHAP_SUCCESS -> {
                val msg = String(pkt.data, StandardCharsets.UTF_8)
                if (authMode == AuthMode.MSCHAPV2) {
                    val ntResp = lastMsChapNtResponse
                    val peerCh = lastMsChapPeerChallenge
                    val authCh = lastMsChapAuthChallenge
                    if (ntResp != null && peerCh != null && authCh != null) {
                        val valid = MsChapV2.verifyAuthenticatorResponse(password, ntResp, peerCh, authCh, username, msg)
                        if (!valid) {
                            logger.w(tag, "MS-CHAPv2 server authenticator response did not match (msg='$msg')")
                        }
                    }
                    // RFC 2759 Section 6: acknowledge MS-CHAPv2 Success with 4-byte Success Response
                    sendControl(PppConstants.PROTO_CHAP, PppConstants.CHAP_SUCCESS, pkt.id, ByteArray(0))
                }
                authDone = true
                logger.i(tag, "CHAP authentication succeeded ($authMode)")
            }
            PppConstants.CHAP_FAILURE -> {
                val msg = String(pkt.data, StandardCharsets.UTF_8)
                throw PppException("Ошибка авторизации (проверьте логин/пароль): $msg")
            }
        }
    }

    private fun sendIpcpConfReq(): Int {
        val id = nextId()
        val opts = mutableListOf(
            PppOption(PppConstants.IPCP_OPT_IP_ADDRESS, clientIpBytes)
        )
        if (requestPrimaryDns) {
            opts.add(PppOption(PppConstants.IPCP_OPT_PRIMARY_DNS, primaryDnsBytes))
        }
        if (requestSecondaryDns) {
            opts.add(PppOption(PppConstants.IPCP_OPT_SECONDARY_DNS, secondaryDnsBytes))
        }
        sendControl(PppConstants.PROTO_IPCP, PppConstants.CODE_CONF_REQ, id, PppCodec.encodeOptions(opts))
        return id
    }

    private fun handleIpcp(payload: ByteArray, currentReqId: Int): Int {
        val pkt = PppCodec.decodeControl(payload) ?: return currentReqId
        when (pkt.code) {
            PppConstants.CODE_CONF_REQ -> {
                val options = PppCodec.decodeOptions(pkt.data)
                val rejected = mutableListOf<PppOption>()
                for (opt in options) {
                    when (opt.type) {
                        PppConstants.IPCP_OPT_IP_ADDRESS -> {
                            if (opt.data.size == 4) {
                                peerIpBytes = opt.data.copyOf()
                            } else {
                                rejected.add(opt)
                            }
                        }
                        else -> rejected.add(opt)
                    }
                }
                if (rejected.isNotEmpty()) {
                    sendControl(PppConstants.PROTO_IPCP, PppConstants.CODE_CONF_REJ, pkt.id, PppCodec.encodeOptions(rejected))
                } else {
                    ipcpPeerAcked = true
                    logger.i(tag, "IPCP peer Configure-Request ACKed (peerIp=${formatIpv4(peerIpBytes)})")
                    sendControl(PppConstants.PROTO_IPCP, PppConstants.CODE_CONF_ACK, pkt.id, pkt.data)
                }
            }
            PppConstants.CODE_CONF_ACK -> {
                if (pkt.id == currentReqId) {
                    ipcpLocalAcked = true
                    logger.i(tag, "IPCP our Configure-Request ACKed (clientIp=${formatIpv4(clientIpBytes)})")
                }
            }
            PppConstants.CODE_CONF_NAK -> {
                for (opt in PppCodec.decodeOptions(pkt.data)) {
                    if (opt.data.size != 4) continue
                    when (opt.type) {
                        PppConstants.IPCP_OPT_IP_ADDRESS -> clientIpBytes = opt.data.copyOf()
                        PppConstants.IPCP_OPT_PRIMARY_DNS -> primaryDnsBytes = opt.data.copyOf()
                        PppConstants.IPCP_OPT_SECONDARY_DNS -> secondaryDnsBytes = opt.data.copyOf()
                    }
                }
                logger.d(tag, "IPCP Configure-Nak received -> clientIp=${formatIpv4(clientIpBytes)}, dns1=${formatIpv4(primaryDnsBytes)}")
                return sendIpcpConfReq()
            }
            PppConstants.CODE_CONF_REJ -> {
                for (opt in PppCodec.decodeOptions(pkt.data)) {
                    when (opt.type) {
                        PppConstants.IPCP_OPT_PRIMARY_DNS -> requestPrimaryDns = false
                        PppConstants.IPCP_OPT_SECONDARY_DNS -> requestSecondaryDns = false
                    }
                }
                return sendIpcpConfReq()
            }
        }
        return currentReqId
    }

    private fun sendLcpProtocolReject(rejectedProto: Int, rejectedPayload: ByteArray) {
        val out = ByteArray(2 + rejectedPayload.size)
        out[0] = ((rejectedProto ushr 8) and 0xFF).toByte()
        out[1] = (rejectedProto and 0xFF).toByte()
        System.arraycopy(rejectedPayload, 0, out, 2, rejectedPayload.size)
        sendControl(PppConstants.PROTO_LCP, PppConstants.CODE_PROTO_REJ, nextId(), out)
    }

    private fun sendControl(protocol: Int, code: Int, id: Int, data: ByteArray) {
        val ctrl = PppCodec.encodeControl(code, id, data)
        transport.sendPpp(PppCodec.encodeFrame(protocol, ctrl))
    }

    private fun formatIpv4(bytes: ByteArray): String = InetAddress.getByAddress(bytes).hostAddress ?: "0.0.0.0"
}

class PppException(message: String) : Exception(message)
