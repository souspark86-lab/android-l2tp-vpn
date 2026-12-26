package com.l2tpvpn.client.protocol.ike

import com.l2tpvpn.client.protocol.VpnLogger
import com.l2tpvpn.client.protocol.crypto.CryptoUtils
import com.l2tpvpn.client.protocol.crypto.DhGroup
import com.l2tpvpn.client.protocol.esp.EspCipher
import com.l2tpvpn.client.protocol.esp.EspSaConfig
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger

interface IkeTransport {
    val localIpv4: ByteArray
    val remoteIpv4: ByteArray
    fun sendIkePort500(packet: ByteArray)
    fun sendPort4500(packet: ByteArray)
    fun receive(timeoutMs: Int): ReceivedDatagram?
}

data class ReceivedDatagram(
    val data: ByteArray,
    val sourcePort: Int
)

enum class NatTVariant(val natDPayloadType: Int, val natOaPayloadType: Int, val udpTransportEncap: Int, val udpTunnelEncap: Int) {
    RFC3947(
        natDPayloadType = IkeConstants.PAYLOAD_NAT_D_RFC3947,
        natOaPayloadType = IkeConstants.PAYLOAD_NAT_OA_RFC3947,
        udpTransportEncap = IkeConstants.ENCAP_UDP_TRANSPORT_RFC3947,
        udpTunnelEncap = IkeConstants.ENCAP_UDP_TUNNEL_RFC3947
    ),
    DRAFT02(
        natDPayloadType = IkeConstants.PAYLOAD_NAT_D_DRAFT02,
        natOaPayloadType = IkeConstants.PAYLOAD_NAT_OA_DRAFT02,
        udpTransportEncap = IkeConstants.ENCAP_UDP_TRANSPORT_DRAFT02,
        udpTunnelEncap = IkeConstants.ENCAP_UDP_TUNNEL_DRAFT02
    )
}

/**
 * Full IKEv1 (RFC 2409) Main Mode + Quick Mode + NAT-T (RFC 3947) + DPD (RFC 3706)
 * initiator for L2TP/IPsec PSK VPNs.
 */
class IkeSession(
    private val transport: IkeTransport,
    private val psk: String,
    private val logger: VpnLogger
) {
    private val tag = "IKE"
    private val initCookie = CryptoUtils.randomBytes(8)
    private var respCookie = ByteArray(8)

    private lateinit var phase1Enc: IkeEncAlgo
    private lateinit var phase1Hash: IkeHashAlgo
    private lateinit var phase1Dh: DhGroup
    private var natTVariant: NatTVariant = NatTVariant.RFC3947
    private var useNatT: Boolean = false
    private var peerSupportsDpd: Boolean = false

    private lateinit var skeyid: ByteArray
    private lateinit var skeyidD: ByteArray
    private lateinit var skeyidA: ByteArray
    private lateinit var skeyidE: ByteArray
    private lateinit var phase1EncKey: ByteArray
    private lateinit var phase1Iv: ByteArray
    private lateinit var lastPhase1Block: ByteArray

    private var currentInboundSpi: ByteArray? = null
    private var currentOutboundSpi: ByteArray? = null
    private val dpdSeq = AtomicInteger(1)

    var negotiatedCipherSummary: String = ""
        private set

    /**
     * Runs Phase 1 (Main Mode) and Phase 2 (Quick Mode) and returns an initialized [EspCipher].
     */
    fun establish(): EspCipher {
        runPhase1MainMode()
        return runPhase2QuickMode()
    }

    private fun runPhase1MainMode() {
        logger.i(tag, "Starting IKEv1 Phase 1 (Main Mode) with PSK")
        val saBody = buildPhase1SaBody()

        // --- Main Mode Message 1: SA + Vendor IDs (NAT-T RFC3947, draft-02, DPD) ---
        val msg1 = IkePacketCodec.buildMessage(
            initiatorCookie = initCookie,
            responderCookie = ByteArray(8),
            exchangeType = IkeConstants.EXCHANGE_MAIN_MODE,
            payloads = listOf(
                IkeRawPayload(IkeConstants.PAYLOAD_SA, saBody),
                IkeRawPayload(IkeConstants.PAYLOAD_VENDOR_ID, IkeConstants.VID_RFC3947_NATT),
                IkeRawPayload(IkeConstants.PAYLOAD_VENDOR_ID, IkeConstants.VID_DRAFT02_NATT),
                IkeRawPayload(IkeConstants.PAYLOAD_VENDOR_ID, IkeConstants.VID_DRAFT02_ALT_NATT),
                IkeRawPayload(IkeConstants.PAYLOAD_VENDOR_ID, IkeConstants.VID_DPD)
            )
        )

        val (hdr2, payloads2) = sendAndReceiveIke(msg1, usePort4500 = false) { hdr, _ ->
            hdr.initiatorCookie.contentEquals(initCookie) &&
                hdr.exchangeType == IkeConstants.EXCHANGE_MAIN_MODE &&
                !hdr.responderCookie.all { it == 0.toByte() }
        }
        respCookie = hdr2.responderCookie

        // Parse chosen Phase 1 SA
        val saPayload2 = payloads2.firstOrNull { it.type == IkeConstants.PAYLOAD_SA }
            ?: throw IkeException("Сервер не вернул SA в Phase 1 Msg 2")
        parseChosenPhase1Proposal(saPayload2.body)

        // Check Vendor IDs for NAT-T and DPD
        val vids = payloads2.filter { it.type == IkeConstants.PAYLOAD_VENDOR_ID }.map { it.body }
        var hasRfc3947 = false
        var hasDraft02 = false
        for (vid in vids) {
            when {
                vid.contentEquals(IkeConstants.VID_RFC3947_NATT) -> hasRfc3947 = true
                vid.contentEquals(IkeConstants.VID_DRAFT02_NATT) ||
                    vid.contentEquals(IkeConstants.VID_DRAFT02_ALT_NATT) -> hasDraft02 = true
                vid.contentEquals(IkeConstants.VID_DPD) -> peerSupportsDpd = true
            }
        }
        when {
            hasRfc3947 -> {
                useNatT = true
                natTVariant = NatTVariant.RFC3947
            }
            hasDraft02 -> {
                useNatT = true
                natTVariant = NatTVariant.DRAFT02
            }
            else -> {
                throw IkeException("Сервер не поддерживает NAT-T (UDP 4500), необходимый на Android без root")
            }
        }

        logger.i(
            tag,
            "Phase 1 proposal accepted: ${phase1Enc.label} / ${phase1Hash.name} / DH${phase1Dh.id}, NAT-T=${natTVariant.name}, DPD=$peerSupportsDpd"
        )

        // --- Main Mode Message 3: KE + Nonce + NAT-D (remote + forced-mismatch local) ---
        val (dhPriv, dhPubI) = phase1Dh.generateKeyPair()
        val nonceI = CryptoUtils.randomBytes(20)

        val remoteNatD = computeNatDHash(transport.remoteIpv4, IkeConstants.IKE_PORT)
        // Intentionally mismatch local NAT-D hash so responder ALWAYS switches to UDP 4500 NAT-T,
        // allowing unrooted Android VpnService to transport ESP over UDP 4500.
        val forcedLocalNatD = computeNatDHash(byteArrayOf(0, 0, 0, 0), 0)

        val msg3 = IkePacketCodec.buildMessage(
            initiatorCookie = initCookie,
            responderCookie = respCookie,
            exchangeType = IkeConstants.EXCHANGE_MAIN_MODE,
            payloads = listOf(
                IkeRawPayload(IkeConstants.PAYLOAD_KE, dhPubI),
                IkeRawPayload(IkeConstants.PAYLOAD_NONCE, nonceI),
                IkeRawPayload(natTVariant.natDPayloadType, remoteNatD),
                IkeRawPayload(natTVariant.natDPayloadType, forcedLocalNatD)
            )
        )

        val (_, payloads4) = sendAndReceiveIke(msg3, usePort4500 = false) { hdr, payloads ->
            hdr.initiatorCookie.contentEquals(initCookie) &&
                hdr.responderCookie.contentEquals(respCookie) &&
                hdr.exchangeType == IkeConstants.EXCHANGE_MAIN_MODE &&
                payloads.any { it.type == IkeConstants.PAYLOAD_KE }
        }

        val dhPubR = payloads4.firstOrNull { it.type == IkeConstants.PAYLOAD_KE }?.body
            ?: throw IkeException("Сервер не вернул KE в Phase 1 Msg 4")
        val nonceR = payloads4.firstOrNull { it.type == IkeConstants.PAYLOAD_NONCE }?.body
            ?: throw IkeException("Сервер не вернул Nonce в Phase 1 Msg 4")

        // Derive Phase 1 keying material (RFC 2409 Section 5.5 & Appendix B)
        val gxy = phase1Dh.computeSharedSecret(dhPriv, dhPubR)
        derivePhase1Keys(gxy, nonceI, nonceR, dhPubI, dhPubR)

        // --- Main Mode Message 5 (encrypted, sent over UDP 4500 with Non-ESP marker): IDii + HASH_I ---
        val idiiBody = IkePacketCodec.encodeIdIpv4(transport.localIpv4, protocolId = 0, port = 0)
        val hashI = phase1Hash.prf(skeyid, dhPubI, dhPubR, initCookie, respCookie, saBody, idiiBody)

        val msg5PlainPayloads = mutableListOf(
            IkeRawPayload(IkeConstants.PAYLOAD_ID, idiiBody),
            IkeRawPayload(IkeConstants.PAYLOAD_HASH, hashI)
        )
        // Include INITIAL-CONTACT to tell server to replace any stale SA from our IP
        msg5PlainPayloads.add(
            IkeRawPayload(
                IkeConstants.PAYLOAD_NOTIFY,
                IkePacketCodec.encodeNotify(
                    protocolId = IkeConstants.PROTO_ISAKMP,
                    notifyType = IkeConstants.NOTIFY_INITIAL_CONTACT,
                    spi = initCookie + respCookie
                )
            )
        )

        val (msg5, newIvAfter5) = buildEncryptedMessage(
            exchangeType = IkeConstants.EXCHANGE_MAIN_MODE,
            messageId = 0,
            iv = phase1Iv,
            payloads = msg5PlainPayloads
        )
        phase1Iv = newIvAfter5

        val (hdr6, rawBody6) = sendAndReceiveEncryptedIke(msg5, usePort4500 = useNatT) { hdr ->
            hdr.initiatorCookie.contentEquals(initCookie) &&
                hdr.responderCookie.contentEquals(respCookie) &&
                hdr.exchangeType == IkeConstants.EXCHANGE_MAIN_MODE &&
                (hdr.flags and IkeConstants.FLAG_ENCRYPTION) != 0
        }

        val (plain6, newIvAfter6) = decryptMessageBody(rawBody6, phase1Iv)
        phase1Iv = newIvAfter6
        lastPhase1Block = newIvAfter6.copyOf()

        val payloads6 = IkePacketCodec.decodePayloads(hdr6.nextPayload, plain6)
        val idirBody = payloads6.firstOrNull { it.type == IkeConstants.PAYLOAD_ID }?.body
            ?: throw IkeException("Ошибка проверки PSK или отсутствует ID в Phase 1 Msg 6 (проверьте общий ключ PSK)")
        val hashR = payloads6.firstOrNull { it.type == IkeConstants.PAYLOAD_HASH }?.body
            ?: throw IkeException("Отсутствует HASH_R в Phase 1 Msg 6 (проверьте общий ключ PSK)")

        val expectedHashR = phase1Hash.prf(skeyid, dhPubR, dhPubI, respCookie, initCookie, saBody, idirBody)
        if (!CryptoUtils.constantTimeEquals(hashR, expectedHashR)) {
            throw IkeException("Ошибка аутентификации сервера (неверный общий ключ PSK)")
        }
        logger.i(tag, "IKEv1 Phase 1 (Main Mode) established successfully")
    }

    private fun runPhase2QuickMode(): EspCipher {
        logger.i(tag, "Starting IKEv1 Phase 2 (Quick Mode) for L2TP/ESP")
        val msgId = nextNonZeroMessageId()
        val msgIdBytes = intToBytes(msgId)
        val inboundSpi = CryptoUtils.randomBytes(4).also {
            if (it.all { b -> b == 0.toByte() }) it[3] = 1
        }
        val nonceI = CryptoUtils.randomBytes(20)

        val saBody = buildPhase2SaBody(inboundSpi)
        val idciBody = IkePacketCodec.encodeIdIpv4(transport.localIpv4, protocolId = 17, port = IkeConstants.L2TP_PORT)
        val idcrBody = IkePacketCodec.encodeIdIpv4(transport.remoteIpv4, protocolId = 17, port = IkeConstants.L2TP_PORT)

        val afterHashPayloads = mutableListOf(
            IkeRawPayload(IkeConstants.PAYLOAD_SA, saBody),
            IkeRawPayload(IkeConstants.PAYLOAD_NONCE, nonceI),
            IkeRawPayload(IkeConstants.PAYLOAD_ID, idciBody),
            IkeRawPayload(IkeConstants.PAYLOAD_ID, idcrBody)
        )
        if (useNatT) {
            afterHashPayloads.add(IkeRawPayload(natTVariant.natOaPayloadType, IkePacketCodec.encodeNatOaIpv4(transport.localIpv4)))
            afterHashPayloads.add(IkeRawPayload(natTVariant.natOaPayloadType, IkePacketCodec.encodeNatOaIpv4(transport.remoteIpv4)))
        }

        val afterHashBytes = IkePacketCodec.encodePayloads(afterHashPayloads)
        val hash1 = phase1Hash.prf(skeyidA, msgIdBytes, afterHashBytes)

        var qmIv = computePhase2Iv(msgIdBytes)
        val qm1Payloads = listOf(IkeRawPayload(IkeConstants.PAYLOAD_HASH, hash1)) + afterHashPayloads
        val (qm1Msg, ivAfterQm1) = buildEncryptedMessage(
            exchangeType = IkeConstants.EXCHANGE_QUICK_MODE,
            messageId = msgId,
            iv = qmIv,
            payloads = qm1Payloads
        )
        qmIv = ivAfterQm1

        val (hdrQm2, rawQm2) = sendAndReceiveEncryptedIke(qm1Msg, usePort4500 = useNatT) { hdr ->
            hdr.initiatorCookie.contentEquals(initCookie) &&
                hdr.responderCookie.contentEquals(respCookie) &&
                hdr.exchangeType == IkeConstants.EXCHANGE_QUICK_MODE &&
                hdr.messageId == msgId &&
                (hdr.flags and IkeConstants.FLAG_ENCRYPTION) != 0
        }

        val (plainQm2, ivAfterQm2) = decryptMessageBody(rawQm2, qmIv)
        qmIv = ivAfterQm2

        // Verify HASH(2) per RFC 2409 Section 5.5
        val (hash2Payload, restWireBytes) = IkePacketCodec.extractRawPayloadBytesAfterFirst(hdrQm2.nextPayload, plainQm2)
        if (hash2Payload == null || hash2Payload.type != IkeConstants.PAYLOAD_HASH) {
            throw IkeException("Отсутствует HASH(2) в Phase 2 Quick Mode")
        }
        val expectedHash2 = phase1Hash.prf(skeyidA, msgIdBytes, nonceI, restWireBytes)
        if (!CryptoUtils.constantTimeEquals(hash2Payload.body, expectedHash2)) {
            throw IkeException("Неверная подпись HASH(2) в Phase 2 Quick Mode")
        }

        val payloadsQm2 = IkePacketCodec.decodePayloads(hdrQm2.nextPayload, plainQm2)
        val saQm2 = payloadsQm2.firstOrNull { it.type == IkeConstants.PAYLOAD_SA }
            ?: throw IkeException("Сервер не вернул ESP SA в Phase 2")
        val nonceR = payloadsQm2.firstOrNull { it.type == IkeConstants.PAYLOAD_NONCE }?.body
            ?: throw IkeException("Сервер не вернул Nonce в Phase 2")

        val chosen = parseChosenPhase2Proposal(saQm2.body)
        logger.i(
            tag,
            "Phase 2 ESP accepted: ${chosen.encAlgo.label} / ${chosen.authAlgo.label} / ${if (chosen.isTunnelMode) "Tunnel" else "Transport"}, " +
                "inSPI=${CryptoUtils.hex(inboundSpi)}, outSPI=${CryptoUtils.hex(chosen.outboundSpi)}"
        )

        // --- Quick Mode Message 3: HASH(3) = prf(SKEYID_a, 0x00 | M-ID | Ni_b | Nr_b) ---
        val hash3 = phase1Hash.prf(skeyidA, byteArrayOf(0x00), msgIdBytes, nonceI, nonceR)
        val (qm3Msg, _) = buildEncryptedMessage(
            exchangeType = IkeConstants.EXCHANGE_QUICK_MODE,
            messageId = msgId,
            iv = qmIv,
            payloads = listOf(IkeRawPayload(IkeConstants.PAYLOAD_HASH, hash3))
        )
        sendIkeRaw(qm3Msg, usePort4500 = useNatT)

        // Derive ESP KEYMAT for outbound (server's SPI) and inbound (our SPI)
        val totalKeyLen = chosen.encAlgo.keyLenBytes + chosen.authAlgo.keyLenBytes
        val outboundKeymat = derivePhase2Keymat(chosen.outboundSpi, nonceI, nonceR, totalKeyLen)
        val inboundKeymat = derivePhase2Keymat(inboundSpi, nonceI, nonceR, totalKeyLen)

        currentInboundSpi = inboundSpi
        currentOutboundSpi = chosen.outboundSpi
        negotiatedCipherSummary = "${phase1Enc.label} + ${chosen.encAlgo.label}/${chosen.authAlgo.label}"

        val espConfig = EspSaConfig(
            outboundSpi = chosen.outboundSpi,
            inboundSpi = inboundSpi,
            encAlgo = chosen.encAlgo,
            authAlgo = chosen.authAlgo,
            outboundEncKey = outboundKeymat.copyOfRange(0, chosen.encAlgo.keyLenBytes),
            outboundAuthKey = outboundKeymat.copyOfRange(chosen.encAlgo.keyLenBytes, totalKeyLen),
            inboundEncKey = inboundKeymat.copyOfRange(0, chosen.encAlgo.keyLenBytes),
            inboundAuthKey = inboundKeymat.copyOfRange(chosen.encAlgo.keyLenBytes, totalKeyLen),
            isTunnelMode = chosen.isTunnelMode,
            localIpv4 = transport.localIpv4,
            remoteIpv4 = transport.remoteIpv4
        )
        logger.i(tag, "IKEv1 Phase 2 (Quick Mode) complete — IPsec ESP tunnel ready")
        return EspCipher(espConfig)
    }

    /**
     * Handles incoming IKE packets on UDP 4500 while the tunnel is active (e.g., DPD R-U-THERE, Delete).
     * Returns true if the remote peer requested SA deletion (tunnel should tear down).
     */
    fun handleRuntimeIkePacket(ikeBytes: ByteArray): Boolean {
        if (ikeBytes.size < IkeHeader.SIZE) return false
        val hdr = IkeHeader.decode(ikeBytes)
        if (!hdr.initiatorCookie.contentEquals(initCookie) || !hdr.responderCookie.contentEquals(respCookie)) {
            return false
        }
        if (hdr.exchangeType != IkeConstants.EXCHANGE_INFORMATIONAL || (hdr.flags and IkeConstants.FLAG_ENCRYPTION) == 0) {
            return false
        }
        val cipherBody = ikeBytes.copyOfRange(IkeHeader.SIZE, minOf(hdr.totalLength, ikeBytes.size))
        if (cipherBody.isEmpty() || cipherBody.size % phase1Enc.blockSize != 0) return false

        val msgIdBytes = intToBytes(hdr.messageId)
        val iv = computePhase2Iv(msgIdBytes)
        val (plain, _) = decryptMessageBody(cipherBody, iv)
        val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, plain)

        for (p in payloads) {
            when (p.type) {
                IkeConstants.PAYLOAD_NOTIFY -> {
                    val notify = IkePacketCodec.decodeNotify(p.body) ?: continue
                    if (notify.notifyType == IkeConstants.NOTIFY_DPD_R_U_THERE) {
                        logger.d(tag, "Received DPD R-U-THERE, sending ACK")
                        sendDpdAck(notify.data)
                    } else if (notify.notifyType == IkeConstants.NOTIFY_DPD_R_U_THERE_ACK) {
                        logger.d(tag, "Received DPD R-U-THERE-ACK")
                    }
                }
                IkeConstants.PAYLOAD_DELETE -> {
                    logger.w(tag, "Received IPsec DELETE notification from server")
                    return true
                }
            }
        }
        return false
    }

    fun sendDpdProbe() {
        if (!peerSupportsDpd) return
        val seqBytes = intToBytes(dpdSeq.getAndIncrement())
        val notifyBody = IkePacketCodec.encodeNotify(
            protocolId = IkeConstants.PROTO_ISAKMP,
            notifyType = IkeConstants.NOTIFY_DPD_R_U_THERE,
            spi = initCookie + respCookie,
            data = seqBytes
        )
        sendInformational(IkeRawPayload(IkeConstants.PAYLOAD_NOTIFY, notifyBody))
    }

    private fun sendDpdAck(seqData: ByteArray) {
        val notifyBody = IkePacketCodec.encodeNotify(
            protocolId = IkeConstants.PROTO_ISAKMP,
            notifyType = IkeConstants.NOTIFY_DPD_R_U_THERE_ACK,
            spi = initCookie + respCookie,
            data = seqData
        )
        sendInformational(IkeRawPayload(IkeConstants.PAYLOAD_NOTIFY, notifyBody))
    }

    fun sendDeleteSAs() {
        runCatching {
            currentInboundSpi?.let { spi ->
                val espDel = IkePacketCodec.encodeDelete(IkeConstants.PROTO_IPSEC_ESP, listOf(spi))
                sendInformational(IkeRawPayload(IkeConstants.PAYLOAD_DELETE, espDel))
            }
            val ikeDel = IkePacketCodec.encodeDelete(IkeConstants.PROTO_ISAKMP, listOf(initCookie + respCookie))
            sendInformational(IkeRawPayload(IkeConstants.PAYLOAD_DELETE, ikeDel))
            logger.i(tag, "Sent IPsec/IKE Delete notifications")
        }
    }

    private fun sendInformational(payload: IkeRawPayload) {
        val msgId = nextNonZeroMessageId()
        val msgIdBytes = intToBytes(msgId)
        val payloadWire = IkePacketCodec.encodePayloads(listOf(payload))
        val hash = phase1Hash.prf(skeyidA, msgIdBytes, payloadWire)
        val iv = computePhase2Iv(msgIdBytes)
        val (msg, _) = buildEncryptedMessage(
            exchangeType = IkeConstants.EXCHANGE_INFORMATIONAL,
            messageId = msgId,
            iv = iv,
            payloads = listOf(IkeRawPayload(IkeConstants.PAYLOAD_HASH, hash), payload)
        )
        sendIkeRaw(msg, usePort4500 = useNatT)
    }

    private fun derivePhase1Keys(
        gxy: ByteArray,
        nonceI: ByteArray,
        nonceR: ByteArray,
        dhPubI: ByteArray,
        dhPubR: ByteArray
    ) {
        val pskBytes = psk.toByteArray(Charsets.UTF_8)
        skeyid = phase1Hash.prf(pskBytes, nonceI, nonceR)
        skeyidD = phase1Hash.prf(skeyid, gxy, initCookie, respCookie, byteArrayOf(0x00))
        skeyidA = phase1Hash.prf(skeyid, skeyidD, gxy, initCookie, respCookie, byteArrayOf(0x01))
        skeyidE = phase1Hash.prf(skeyid, skeyidA, gxy, initCookie, respCookie, byteArrayOf(0x02))

        // Expand Ka if SKEYID_e is shorter than encryption key length (RFC 2409 Appendix B)
        phase1EncKey = if (skeyidE.size >= phase1Enc.keyLenBytes) {
            skeyidE.copyOf(phase1Enc.keyLenBytes)
        } else {
            val out = ByteArrayOutputStream()
            var k = phase1Hash.prf(skeyidE, byteArrayOf(0x00))
            out.write(k)
            while (out.size() < phase1Enc.keyLenBytes) {
                k = phase1Hash.prf(skeyidE, k)
                out.write(k)
            }
            out.toByteArray().copyOf(phase1Enc.keyLenBytes)
        }

        phase1Iv = phase1Hash.hash(dhPubI, dhPubR).copyOf(phase1Enc.blockSize)
    }

    private fun derivePhase2Keymat(spi: ByteArray, nonceI: ByteArray, nonceR: ByteArray, neededLen: Int): ByteArray {
        val protoByte = byteArrayOf(IkeConstants.PROTO_IPSEC_ESP.toByte())
        val out = ByteArrayOutputStream()
        var k = phase1Hash.prf(skeyidD, protoByte, spi, nonceI, nonceR)
        out.write(k)
        while (out.size() < neededLen) {
            k = phase1Hash.prf(skeyidD, k, protoByte, spi, nonceI, nonceR)
            out.write(k)
        }
        return out.toByteArray().copyOf(neededLen)
    }

    private fun computePhase2Iv(msgIdBytes: ByteArray): ByteArray {
        return phase1Hash.hash(lastPhase1Block, msgIdBytes).copyOf(phase1Enc.blockSize)
    }

    private fun computeNatDHash(ipv4: ByteArray, port: Int): ByteArray {
        val portBytes = byteArrayOf(((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
        return phase1Hash.hash(initCookie, respCookie, ipv4, portBytes)
    }

    private fun buildEncryptedMessage(
        exchangeType: Int,
        messageId: Int,
        iv: ByteArray,
        payloads: List<IkeRawPayload>
    ): Pair<ByteArray, ByteArray> {
        val plainRaw = IkePacketCodec.encodePayloads(payloads)
        val blockSize = phase1Enc.blockSize
        val rem = plainRaw.size % blockSize
        val padded = if (rem == 0) {
            plainRaw
        } else {
            val padLen = blockSize - rem
            val buf = ByteArray(plainRaw.size + padLen)
            System.arraycopy(plainRaw, 0, buf, 0, plainRaw.size)
            buf[buf.size - 1] = padLen.toByte()
            buf
        }
        val encrypted = phase1Enc.encrypt(phase1EncKey, iv, padded)
        val nextIv = encrypted.copyOfRange(encrypted.size - blockSize, encrypted.size)
        val header = IkeHeader(
            initiatorCookie = initCookie,
            responderCookie = respCookie,
            nextPayload = payloads.first().type,
            exchangeType = exchangeType,
            flags = IkeConstants.FLAG_ENCRYPTION,
            messageId = messageId,
            totalLength = IkeHeader.SIZE + encrypted.size
        )
        return (header.encode() + encrypted) to nextIv
    }

    private fun decryptMessageBody(cipherBody: ByteArray, iv: ByteArray): Pair<ByteArray, ByteArray> {
        val blockSize = phase1Enc.blockSize
        require(cipherBody.isNotEmpty() && cipherBody.size % blockSize == 0) {
            "Invalid encrypted IKE payload length: ${cipherBody.size}"
        }
        val plain = phase1Enc.decrypt(phase1EncKey, iv, cipherBody)
        val nextIv = cipherBody.copyOfRange(cipherBody.size - blockSize, cipherBody.size)
        return plain to nextIv
    }

    private fun buildPhase1SaBody(): ByteArray {
        data class P1Combo(val enc: IkeEncAlgo, val hash: IkeHashAlgo, val dh: DhGroup)
        val combos = listOf(
            P1Combo(IkeEncAlgo.AES_256_CBC, IkeHashAlgo.SHA256, DhGroup.MODP_2048),
            P1Combo(IkeEncAlgo.AES_256_CBC, IkeHashAlgo.SHA1, DhGroup.MODP_2048),
            P1Combo(IkeEncAlgo.AES_128_CBC, IkeHashAlgo.SHA256, DhGroup.MODP_2048),
            P1Combo(IkeEncAlgo.AES_128_CBC, IkeHashAlgo.SHA1, DhGroup.MODP_2048),
            P1Combo(IkeEncAlgo.AES_256_CBC, IkeHashAlgo.SHA1, DhGroup.MODP_1024),
            P1Combo(IkeEncAlgo.AES_128_CBC, IkeHashAlgo.SHA1, DhGroup.MODP_1024),
            P1Combo(IkeEncAlgo.AES_256_CBC, IkeHashAlgo.SHA256, DhGroup.MODP_1536),
            P1Combo(IkeEncAlgo.AES_256_CBC, IkeHashAlgo.SHA1, DhGroup.MODP_1536),
            P1Combo(IkeEncAlgo.TRIPLE_DES_CBC, IkeHashAlgo.SHA1, DhGroup.MODP_1024)
        )
        val transforms = combos.mapIndexed { idx, c ->
            val attrs = mutableListOf(
                IkeAttribute.tv(IkeConstants.IKE_ATTR_ENCRYPTION, c.enc.id)
            )
            if (c.enc.id == IkeConstants.IKE_ENC_AES_CBC) {
                attrs.add(IkeAttribute.tv(IkeConstants.IKE_ATTR_KEY_LENGTH, c.enc.keyLenBytes * 8))
            }
            attrs.add(IkeAttribute.tv(IkeConstants.IKE_ATTR_HASH, c.hash.id))
            attrs.add(IkeAttribute.tv(IkeConstants.IKE_ATTR_AUTH_METHOD, IkeConstants.IKE_AUTH_PSK))
            attrs.add(IkeAttribute.tv(IkeConstants.IKE_ATTR_GROUP_DESC, c.dh.id))
            attrs.add(IkeAttribute.tv(IkeConstants.IKE_ATTR_LIFE_TYPE, IkeConstants.LIFE_TYPE_SECONDS))
            attrs.add(IkeAttribute.tlvInt(IkeConstants.IKE_ATTR_LIFE_DURATION, 28800))
            IkeTransform(number = idx + 1, transformId = IkeConstants.TRANSFORM_KEY_IKE, attributes = attrs)
        }
        return IkePacketCodec.encodeSaBody(
            listOf(
                IkeProposal(
                    number = 1,
                    protocolId = IkeConstants.PROTO_ISAKMP,
                    spi = ByteArray(0),
                    transforms = transforms
                )
            )
        )
    }

    private fun parseChosenPhase1Proposal(saBody: ByteArray) {
        val proposals = IkePacketCodec.decodeSaProposals(saBody)
        val tr = proposals.firstOrNull()?.transforms?.firstOrNull()
            ?: throw IkeException("Пустой SA в ответе Phase 1")
        var encId: Int? = null
        var keyBits: Int? = null
        var hashId: Int? = null
        var dhId: Int? = null
        for (attr in tr.attributes) {
            when (attr.type) {
                IkeConstants.IKE_ATTR_ENCRYPTION -> encId = attr.intValue
                IkeConstants.IKE_ATTR_KEY_LENGTH -> keyBits = attr.intValue
                IkeConstants.IKE_ATTR_HASH -> hashId = attr.intValue
                IkeConstants.IKE_ATTR_GROUP_DESC -> dhId = attr.intValue
            }
        }
        phase1Enc = IkeEncAlgo.fromTransform(encId ?: -1, keyBits)
            ?: throw IkeException("Неподдерживаемый шифр Phase 1: enc=$encId keyBits=$keyBits")
        phase1Hash = IkeHashAlgo.fromId(hashId ?: -1)
            ?: throw IkeException("Неподдерживаемый хэш Phase 1: hash=$hashId")
        phase1Dh = DhGroup.fromId(dhId ?: -1)
            ?: throw IkeException("Неподдерживаемая DH-группа Phase 1: group=$dhId")
    }

    private fun buildPhase2SaBody(inboundSpi: ByteArray): ByteArray {
        val encapTransport = if (useNatT) natTVariant.udpTransportEncap else IkeConstants.ENCAP_TRANSPORT
        val encapTunnel = if (useNatT) natTVariant.udpTunnelEncap else IkeConstants.ENCAP_TUNNEL

        fun buildTransforms(encapMode: Int): List<IkeTransform> {
            val combos = listOf(
                EspEncAlgo.AES_256_CBC to EspAuthAlgo.HMAC_SHA256_128,
                EspEncAlgo.AES_256_CBC to EspAuthAlgo.HMAC_SHA1_96,
                EspEncAlgo.AES_128_CBC to EspAuthAlgo.HMAC_SHA256_128,
                EspEncAlgo.AES_128_CBC to EspAuthAlgo.HMAC_SHA1_96,
                EspEncAlgo.TRIPLE_DES_CBC to EspAuthAlgo.HMAC_SHA1_96
            )
            return combos.mapIndexed { idx, (enc, auth) ->
                val attrs = mutableListOf(
                    IkeAttribute.tv(IkeConstants.IPSEC_ATTR_LIFE_TYPE, IkeConstants.LIFE_TYPE_SECONDS),
                    IkeAttribute.tlvInt(IkeConstants.IPSEC_ATTR_LIFE_DURATION, 3600),
                    IkeAttribute.tv(IkeConstants.IPSEC_ATTR_ENCAP_MODE, encapMode),
                    IkeAttribute.tv(IkeConstants.IPSEC_ATTR_AUTH_ALGO, auth.id)
                )
                if (enc.transformId == IkeConstants.ESP_AES) {
                    attrs.add(IkeAttribute.tv(IkeConstants.IPSEC_ATTR_KEY_LENGTH, enc.keyLenBytes * 8))
                }
                IkeTransform(number = idx + 1, transformId = enc.transformId, attributes = attrs)
            }
        }

        return IkePacketCodec.encodeSaBody(
            listOf(
                IkeProposal(1, IkeConstants.PROTO_IPSEC_ESP, inboundSpi, buildTransforms(encapTransport)),
                IkeProposal(2, IkeConstants.PROTO_IPSEC_ESP, inboundSpi, buildTransforms(encapTunnel))
            )
        )
    }

    private data class ChosenPhase2(
        val outboundSpi: ByteArray,
        val encAlgo: EspEncAlgo,
        val authAlgo: EspAuthAlgo,
        val isTunnelMode: Boolean
    )

    private fun parseChosenPhase2Proposal(saBody: ByteArray): ChosenPhase2 {
        val proposals = IkePacketCodec.decodeSaProposals(saBody)
        val prop = proposals.firstOrNull { it.protocolId == IkeConstants.PROTO_IPSEC_ESP }
            ?: throw IkeException("Отсутствует ESP proposal в Phase 2")
        val tr = prop.transforms.firstOrNull()
            ?: throw IkeException("Отсутствует ESP transform в Phase 2")
        if (prop.spi.size != 4) {
            throw IkeException("Некорректный размер SPI: ${prop.spi.size}")
        }
        var keyBits: Int? = null
        var authId: Int? = null
        var encapMode: Int = IkeConstants.ENCAP_UDP_TRANSPORT_RFC3947
        for (attr in tr.attributes) {
            when (attr.type) {
                IkeConstants.IPSEC_ATTR_KEY_LENGTH -> keyBits = attr.intValue
                IkeConstants.IPSEC_ATTR_AUTH_ALGO -> authId = attr.intValue
                IkeConstants.IPSEC_ATTR_ENCAP_MODE -> encapMode = attr.intValue
            }
        }
        val encAlgo = EspEncAlgo.fromTransform(tr.transformId, keyBits)
            ?: throw IkeException("Неподдерживаемый ESP шифр: id=${tr.transformId}, bits=$keyBits")
        val authAlgo = EspAuthAlgo.fromId(authId ?: -1)
            ?: throw IkeException("Неподдерживаемый ESP HMAC: id=$authId")
        val isTunnel = encapMode == IkeConstants.ENCAP_TUNNEL ||
            encapMode == IkeConstants.ENCAP_UDP_TUNNEL_RFC3947 ||
            encapMode == IkeConstants.ENCAP_UDP_TUNNEL_DRAFT02
        return ChosenPhase2(prop.spi, encAlgo, authAlgo, isTunnel)
    }

    private fun sendIkeRaw(ikePacket: ByteArray, usePort4500: Boolean) {
        if (usePort4500) {
            transport.sendPort4500(IkeConstants.NON_ESP_MARKER + ikePacket)
        } else {
            transport.sendIkePort500(ikePacket)
        }
    }

    private fun stripNonEspMarkerIfPresent(pkt: ReceivedDatagram): ByteArray? {
        val d = pkt.data
        if (pkt.sourcePort == IkeConstants.NAT_T_PORT) {
            if (d.size < 4 + IkeHeader.SIZE) return null
            if (d[0] == 0.toByte() && d[1] == 0.toByte() && d[2] == 0.toByte() && d[3] == 0.toByte()) {
                return d.copyOfRange(4, d.size)
            }
            return null // ESP packet, not IKE
        }
        if (d.size < IkeHeader.SIZE) return null
        return d
    }

    private fun sendAndReceiveIke(
        outgoing: ByteArray,
        usePort4500: Boolean,
        matcher: (IkeHeader, List<IkeRawPayload>) -> Boolean
    ): Pair<IkeHeader, List<IkeRawPayload>> {
        val timeouts = intArrayOf(2500, 3000, 4000, 5000)
        for (attempt in timeouts.indices) {
            sendIkeRaw(outgoing, usePort4500)
            val deadline = System.currentTimeMillis() + timeouts[attempt]
            while (System.currentTimeMillis() < deadline) {
                val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                val rx = transport.receive(remaining) ?: break
                val ikeBytes = stripNonEspMarkerIfPresent(rx) ?: continue
                val hdr = IkeHeader.decode(ikeBytes)
                if ((hdr.flags and IkeConstants.FLAG_ENCRYPTION) != 0) continue
                val endOffset = minOf(hdr.totalLength, ikeBytes.size)
                val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, ikeBytes, IkeHeader.SIZE, endOffset)
                checkForErrorNotify(hdr, payloads)
                if (matcher(hdr, payloads)) {
                    return hdr to payloads
                }
            }
            logger.w(tag, "Retrying IKE packet (attempt ${attempt + 2}/${timeouts.size})")
        }
        throw IkeException("Таймаут ожидания ответа IKE от сервера (проверьте адрес сервера и порты UDP 500/4500)")
    }

    private fun sendAndReceiveEncryptedIke(
        outgoing: ByteArray,
        usePort4500: Boolean,
        matcher: (IkeHeader) -> Boolean
    ): Pair<IkeHeader, ByteArray> {
        val timeouts = intArrayOf(2500, 3000, 4000, 5000)
        for (attempt in timeouts.indices) {
            sendIkeRaw(outgoing, usePort4500)
            val deadline = System.currentTimeMillis() + timeouts[attempt]
            while (System.currentTimeMillis() < deadline) {
                val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                val rx = transport.receive(remaining) ?: break
                val ikeBytes = stripNonEspMarkerIfPresent(rx) ?: continue
                val hdr = IkeHeader.decode(ikeBytes)
                if ((hdr.flags and IkeConstants.FLAG_ENCRYPTION) == 0) {
                    val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, ikeBytes, IkeHeader.SIZE, minOf(hdr.totalLength, ikeBytes.size))
                    checkForErrorNotify(hdr, payloads)
                    continue
                }
                if (matcher(hdr)) {
                    val endOffset = minOf(hdr.totalLength, ikeBytes.size)
                    return hdr to ikeBytes.copyOfRange(IkeHeader.SIZE, endOffset)
                }
            }
            logger.w(tag, "Retrying encrypted IKE packet (attempt ${attempt + 2}/${timeouts.size})")
        }
        throw IkeException("Таймаут ожидания зашифрованного ответа IKE (возможна ошибка PSK или блокировка UDP 4500)")
    }

    private fun checkForErrorNotify(hdr: IkeHeader, payloads: List<IkeRawPayload>) {
        if (hdr.exchangeType != IkeConstants.EXCHANGE_INFORMATIONAL) return
        for (p in payloads) {
            if (p.type == IkeConstants.PAYLOAD_NOTIFY) {
                val n = IkePacketCodec.decodeNotify(p.body) ?: continue
                when (n.notifyType) {
                    IkeConstants.NOTIFY_NO_PROPOSAL_CHOSEN ->
                        throw IkeException("Сервер отклонил параметры шифрования (NO_PROPOSAL_CHOSEN)")
                    IkeConstants.NOTIFY_AUTHENTICATION_FAILED ->
                        throw IkeException("Ошибка аутентификации IPsec (неверный PSK)")
                    in 1..16383 ->
                        throw IkeException("Сервер вернул ошибку IKE notify=${n.notifyType}")
                }
            }
        }
    }

    private fun nextNonZeroMessageId(): Int {
        var id = 0
        while (id == 0) {
            val b = CryptoUtils.randomBytes(4)
            id = ByteBuffer.wrap(b).int
        }
        return id
    }

    private fun intToBytes(value: Int): ByteArray = ByteBuffer.allocate(4).putInt(value).array()
}

class IkeException(message: String) : Exception(message)
