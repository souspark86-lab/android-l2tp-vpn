package com.l2tpvpn.client.protocol

import com.l2tpvpn.client.protocol.crypto.CryptoUtils
import com.l2tpvpn.client.protocol.crypto.DhGroup
import com.l2tpvpn.client.protocol.crypto.MsChapV2
import com.l2tpvpn.client.protocol.esp.EspCipher
import com.l2tpvpn.client.protocol.esp.EspSaConfig
import com.l2tpvpn.client.protocol.ike.EspAuthAlgo
import com.l2tpvpn.client.protocol.ike.EspEncAlgo
import com.l2tpvpn.client.protocol.ike.IkeConstants
import com.l2tpvpn.client.protocol.ike.IkeEncAlgo
import com.l2tpvpn.client.protocol.ike.IkeException
import com.l2tpvpn.client.protocol.ike.IkeHashAlgo
import com.l2tpvpn.client.protocol.ike.IkeHeader
import com.l2tpvpn.client.protocol.ike.IkePacketCodec
import com.l2tpvpn.client.protocol.ike.IkeProposal
import com.l2tpvpn.client.protocol.ike.IkeRawPayload
import com.l2tpvpn.client.protocol.ike.IkeSession
import com.l2tpvpn.client.protocol.ike.IkeTransport
import com.l2tpvpn.client.protocol.ike.ReceivedDatagram
import com.l2tpvpn.client.protocol.l2tp.L2tpAvp
import com.l2tpvpn.client.protocol.l2tp.L2tpConstants
import com.l2tpvpn.client.protocol.l2tp.L2tpPacket
import com.l2tpvpn.client.protocol.l2tp.L2tpPacketCodec
import com.l2tpvpn.client.protocol.l2tp.L2tpSession
import com.l2tpvpn.client.protocol.l2tp.L2tpTransport
import com.l2tpvpn.client.protocol.ppp.PppCodec
import com.l2tpvpn.client.protocol.ppp.PppConstants
import com.l2tpvpn.client.protocol.ppp.PppException
import com.l2tpvpn.client.protocol.ppp.PppOption
import com.l2tpvpn.client.protocol.ppp.PppSession
import com.l2tpvpn.client.protocol.ppp.PppTransport
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Full end-to-end loopback protocol verification:
 * IKEv1 Main Mode (PSK) -> NAT-T UDP 4500 -> IKEv1 Quick Mode -> ESP -> L2TPv2 -> PPP (MS-CHAPv2 + IPCP) -> IPv4 data.
 */
class FullProtocolHandshakeTest {

    private val testLogger = object : VpnLogger {
        override fun log(level: LogLevel, tag: String, message: String) {
            // Silent unless debugging
        }
    }

    @Test
    fun testFullIkeV1NatTAndEspTunnelWithSimulatedResponder() {
        val server = MockIkeResponder(psk = "SuperSecretPSK123")
        val clientIke = IkeSession(server.clientTransport, "SuperSecretPSK123", testLogger)

        val clientEsp = clientIke.establish()
        val serverEsp = server.serverEsp!!

        // Verify bidirectional L2TP/PPP/IPv4 traffic flows through negotiated ESP SAs!
        val l2tpServer = MockL2tpServer(expectedUser = "alex", expectedPass = "pass1234", serverEsp = serverEsp)

        val clientL2tpTransport = object : L2tpTransport {
            override fun sendL2tp(packet: ByteArray) {
                val espPkt = clientEsp.encryptL2tpPacket(packet)
                l2tpServer.onClientEspPacket(espPkt)
            }

            override fun receiveL2tp(timeoutMs: Int): ByteArray? {
                val espPkt = l2tpServer.serverToClientEsp.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS) ?: return null
                return clientEsp.decryptL2tpPacket(espPkt)
            }
        }

        val l2tpSession = L2tpSession(clientL2tpTransport, testLogger)
        l2tpSession.establish()
        assertEquals(777, l2tpSession.remoteTunnelId)
        assertEquals(888, l2tpSession.remoteSessionId)

        val pppTransport = object : PppTransport {
            override fun sendPpp(frameBytes: ByteArray) {
                clientL2tpTransport.sendL2tp(l2tpSession.wrapPppData(frameBytes))
            }

            override fun receivePpp(timeoutMs: Int): ByteArray? {
                val raw = clientL2tpTransport.receiveL2tp(timeoutMs) ?: return null
                val decoded = L2tpPacketCodec.decode(raw)
                return (decoded as? L2tpPacket.Data)?.payload
            }
        }

        val pppSession = PppSession(pppTransport, "alex", "pass1234", 1300, testLogger)
        val network = pppSession.establish(l2tpSession.earlyDataFrames)

        assertEquals("10.88.0.15", network.clientIp)
        assertEquals("10.88.0.1", network.peerIp)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), network.dnsServers)

        // Send a real IPv4 packet through PPP -> L2TP -> ESP -> Server -> echoed back!
        val sampleIpv4 = byteArrayOf(0x45, 0x00, 0x00, 0x1C, 0x12, 0x34, 0x00, 0x00, 0x40, 0x01, 0, 0, 10, 88, 0, 15, 1, 1, 1, 1)
        pppTransport.sendPpp(PppCodec.encodeFrame(PppConstants.PROTO_IPV4, sampleIpv4))
        val echoedPppRaw = pppTransport.receivePpp(1000)!!
        val echoedPpp = PppCodec.decodeFrame(echoedPppRaw)!!
        assertEquals(PppConstants.PROTO_IPV4, echoedPpp.protocol)
        assertArrayEquals(sampleIpv4, echoedPpp.payload)
    }

    @Test
    fun testWrongPskFailsPhase1Authentication() {
        val server = MockIkeResponder(psk = "CorrectPSK")
        val clientIke = IkeSession(server.clientTransport, "WrongPSK", testLogger)
        try {
            clientIke.establish()
            fail("Expected IkeException on wrong PSK")
        } catch (e: IkeException) {
            assertTrue(e.message!!.contains("PSK"))
        }
    }

    @Test
    fun testWrongPasswordFailsMsChapV2() {
        val server = MockIkeResponder(psk = "TestKey")
        val clientIke = IkeSession(server.clientTransport, "TestKey", testLogger)
        val clientEsp = clientIke.establish()
        val l2tpServer = MockL2tpServer(expectedUser = "alex", expectedPass = "realPassword", serverEsp = server.serverEsp!!)

        val clientL2tpTransport = object : L2tpTransport {
            override fun sendL2tp(packet: ByteArray) = l2tpServer.onClientEspPacket(clientEsp.encryptL2tpPacket(packet))
            override fun receiveL2tp(timeoutMs: Int): ByteArray? {
                val espPkt = l2tpServer.serverToClientEsp.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS) ?: return null
                return clientEsp.decryptL2tpPacket(espPkt)
            }
        }
        val l2tpSession = L2tpSession(clientL2tpTransport, testLogger)
        l2tpSession.establish()

        val pppTransport = object : PppTransport {
            override fun sendPpp(frameBytes: ByteArray) = clientL2tpTransport.sendL2tp(l2tpSession.wrapPppData(frameBytes))
            override fun receivePpp(timeoutMs: Int): ByteArray? {
                val raw = clientL2tpTransport.receiveL2tp(timeoutMs) ?: return null
                return (L2tpPacketCodec.decode(raw) as? L2tpPacket.Data)?.payload
            }
        }
        val pppSession = PppSession(pppTransport, "alex", "badPassword", 1300, testLogger)
        try {
            pppSession.establish(l2tpSession.earlyDataFrames)
            fail("Expected PppException on bad password")
        } catch (e: PppException) {
            assertTrue(e.message!!.contains("авторизации"))
        }
    }

    private class MockIkeResponder(private val psk: String) {
        private val rxQueue = LinkedBlockingQueue<ReceivedDatagram>()
        private val respCookie = CryptoUtils.randomBytes(8)
        private val serverIp = byteArrayOf(198.toByte(), 51, 100, 10)
        private val clientIp = byteArrayOf(192.toByte(), 168.toByte(), 1, 50)

        private var stage = 1
        private lateinit var initCookie: ByteArray
        private lateinit var saiBody: ByteArray
        private lateinit var dhPubI: ByteArray
        private lateinit var dhPubR: ByteArray
        private lateinit var skeyid: ByteArray
        private lateinit var skeyidD: ByteArray
        private lateinit var skeyidA: ByteArray
        private lateinit var encKey: ByteArray
        private lateinit var phase1Iv: ByteArray
        private lateinit var lastP1Block: ByteArray
        private lateinit var qmIv: ByteArray
        private lateinit var qmNonceI: ByteArray
        private lateinit var qmNonceR: ByteArray
        private lateinit var clientSpi: ByteArray
        private val serverSpi = CryptoUtils.fromHex("CAFEBABE")

        var serverEsp: EspCipher? = null

        val clientTransport = object : IkeTransport {
            override val localIpv4: ByteArray = clientIp
            override val remoteIpv4: ByteArray = serverIp

            override fun sendIkePort500(packet: ByteArray) = handleIncoming(packet, fromPort4500 = false)
            override fun sendPort4500(packet: ByteArray) = handleIncoming(packet.copyOfRange(4, packet.size), fromPort4500 = true)
            override fun receive(timeoutMs: Int): ReceivedDatagram? = rxQueue.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        }

        private fun handleIncoming(ikeBytes: ByteArray, fromPort4500: Boolean) {
            val hdr = IkeHeader.decode(ikeBytes)
            when (stage) {
                1 -> {
                    initCookie = hdr.initiatorCookie
                    val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, ikeBytes, IkeHeader.SIZE, hdr.totalLength)
                    saiBody = payloads.first { it.type == IkeConstants.PAYLOAD_SA }.body
                    val props = IkePacketCodec.decodeSaProposals(saiBody)
                    // Pick transform 1 (AES-256-CBC / SHA256 / DH14)
                    val chosenSa = IkePacketCodec.encodeSaBody(
                        listOf(IkeProposal(1, IkeConstants.PROTO_ISAKMP, ByteArray(0), listOf(props[0].transforms[0])))
                    )
                    val msg2 = IkePacketCodec.buildMessage(
                        initiatorCookie = initCookie,
                        responderCookie = respCookie,
                        exchangeType = IkeConstants.EXCHANGE_MAIN_MODE,
                        payloads = listOf(
                            IkeRawPayload(IkeConstants.PAYLOAD_SA, chosenSa),
                            IkeRawPayload(IkeConstants.PAYLOAD_VENDOR_ID, IkeConstants.VID_RFC3947_NATT),
                            IkeRawPayload(IkeConstants.PAYLOAD_VENDOR_ID, IkeConstants.VID_DPD)
                        )
                    )
                    stage = 2
                    rxQueue.offer(ReceivedDatagram(msg2, IkeConstants.IKE_PORT))
                }
                2 -> {
                    val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, ikeBytes, IkeHeader.SIZE, hdr.totalLength)
                    dhPubI = payloads.first { it.type == IkeConstants.PAYLOAD_KE }.body
                    val nonceI = payloads.first { it.type == IkeConstants.PAYLOAD_NONCE }.body

                    val (dhPrivR, pubR) = DhGroup.MODP_2048.generateKeyPair()
                    dhPubR = pubR
                    val nonceR = CryptoUtils.randomBytes(20)
                    val gxy = DhGroup.MODP_2048.computeSharedSecret(dhPrivR, dhPubI)

                    val hash = IkeHashAlgo.SHA256
                    skeyid = hash.prf(psk.toByteArray(), nonceI, nonceR)
                    skeyidD = hash.prf(skeyid, gxy, initCookie, respCookie, byteArrayOf(0x00))
                    skeyidA = hash.prf(skeyid, skeyidD, gxy, initCookie, respCookie, byteArrayOf(0x01))
                    val skeyidE = hash.prf(skeyid, skeyidA, gxy, initCookie, respCookie, byteArrayOf(0x02))
                    encKey = skeyidE.copyOf(32)
                    phase1Iv = hash.hash(dhPubI, dhPubR).copyOf(16)

                    val msg4 = IkePacketCodec.buildMessage(
                        initiatorCookie = initCookie,
                        responderCookie = respCookie,
                        exchangeType = IkeConstants.EXCHANGE_MAIN_MODE,
                        payloads = listOf(
                            IkeRawPayload(IkeConstants.PAYLOAD_KE, dhPubR),
                            IkeRawPayload(IkeConstants.PAYLOAD_NONCE, nonceR),
                            IkeRawPayload(IkeConstants.PAYLOAD_NAT_D_RFC3947, CryptoUtils.randomBytes(32)),
                            IkeRawPayload(IkeConstants.PAYLOAD_NAT_D_RFC3947, CryptoUtils.randomBytes(32))
                        )
                    )
                    stage = 3
                    rxQueue.offer(ReceivedDatagram(msg4, IkeConstants.IKE_PORT))
                }
                3 -> {
                    assertTrue("Msg 5 must switch to UDP 4500 NAT-T", fromPort4500)
                    val cipherBody = ikeBytes.copyOfRange(IkeHeader.SIZE, hdr.totalLength)
                    val plain = IkeEncAlgo.AES_256_CBC.decrypt(encKey, phase1Iv, cipherBody)
                    phase1Iv = cipherBody.copyOfRange(cipherBody.size - 16, cipherBody.size)
                    val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, plain)
                    val idii = payloads.firstOrNull { it.type == IkeConstants.PAYLOAD_ID }?.body
                    val hashI = payloads.firstOrNull { it.type == IkeConstants.PAYLOAD_HASH }?.body
                    val expectedHashI = IkeHashAlgo.SHA256.prf(skeyid, dhPubI, dhPubR, initCookie, respCookie, saiBody, idii ?: ByteArray(0))
                    if (idii == null || hashI == null || !CryptoUtils.constantTimeEquals(hashI, expectedHashI)) {
                        // Send unencrypted AUTHENTICATION_FAILED notify
                        val notify = IkePacketCodec.buildMessage(
                            initCookie, respCookie, IkeConstants.EXCHANGE_INFORMATIONAL,
                            payloads = listOf(
                                IkeRawPayload(
                                    IkeConstants.PAYLOAD_NOTIFY,
                                    IkePacketCodec.encodeNotify(IkeConstants.PROTO_ISAKMP, IkeConstants.NOTIFY_AUTHENTICATION_FAILED)
                                )
                            )
                        )
                        rxQueue.offer(ReceivedDatagram(IkeConstants.NON_ESP_MARKER + notify, IkeConstants.NAT_T_PORT))
                        return
                    }

                    val idir = IkePacketCodec.encodeIdIpv4(serverIp)
                    val hashR = IkeHashAlgo.SHA256.prf(skeyid, dhPubR, dhPubI, respCookie, initCookie, saiBody, idir)
                    val msg6Plain = IkePacketCodec.encodePayloads(
                        listOf(
                            IkeRawPayload(IkeConstants.PAYLOAD_ID, idir),
                            IkeRawPayload(IkeConstants.PAYLOAD_HASH, hashR)
                        )
                    )
                    val padded6 = pad16(msg6Plain)
                    val enc6 = IkeEncAlgo.AES_256_CBC.encrypt(encKey, phase1Iv, padded6)
                    phase1Iv = enc6.copyOfRange(enc6.size - 16, enc6.size)
                    lastP1Block = phase1Iv.copyOf()
                    val hdr6 = IkeHeader(
                        initCookie, respCookie, IkeConstants.PAYLOAD_ID,
                        exchangeType = IkeConstants.EXCHANGE_MAIN_MODE,
                        flags = IkeConstants.FLAG_ENCRYPTION,
                        totalLength = IkeHeader.SIZE + enc6.size
                    )
                    stage = 4
                    rxQueue.offer(ReceivedDatagram(IkeConstants.NON_ESP_MARKER + hdr6.encode() + enc6, IkeConstants.NAT_T_PORT))
                }
                4 -> {
                    val msgIdBytes = ByteBuffer.allocate(4).putInt(hdr.messageId).array()
                    qmIv = IkeHashAlgo.SHA256.hash(lastP1Block, msgIdBytes).copyOf(16)
                    val cipherBody = ikeBytes.copyOfRange(IkeHeader.SIZE, hdr.totalLength)
                    val plain = IkeEncAlgo.AES_256_CBC.decrypt(encKey, qmIv, cipherBody)
                    qmIv = cipherBody.copyOfRange(cipherBody.size - 16, cipherBody.size)
                    val payloads = IkePacketCodec.decodePayloads(hdr.nextPayload, plain)
                    val sa1 = IkePacketCodec.decodeSaProposals(payloads.first { it.type == IkeConstants.PAYLOAD_SA }.body)
                    clientSpi = sa1[0].spi
                    qmNonceI = payloads.first { it.type == IkeConstants.PAYLOAD_NONCE }.body
                    qmNonceR = CryptoUtils.randomBytes(20)
                    val idPayloads = payloads.filter { it.type == IkeConstants.PAYLOAD_ID }

                    val chosenSa2 = IkePacketCodec.encodeSaBody(
                        listOf(IkeProposal(1, IkeConstants.PROTO_IPSEC_ESP, serverSpi, listOf(sa1[0].transforms[0])))
                    )
                    val afterHash = listOf(
                        IkeRawPayload(IkeConstants.PAYLOAD_SA, chosenSa2),
                        IkeRawPayload(IkeConstants.PAYLOAD_NONCE, qmNonceR),
                        idPayloads[0],
                        idPayloads[1]
                    )
                    val afterHashWire = IkePacketCodec.encodePayloads(afterHash)
                    val hash2 = IkeHashAlgo.SHA256.prf(skeyidA, msgIdBytes, qmNonceI, afterHashWire)
                    val qm2Plain = IkePacketCodec.encodePayloads(listOf(IkeRawPayload(IkeConstants.PAYLOAD_HASH, hash2)) + afterHash)
                    val enc2 = IkeEncAlgo.AES_256_CBC.encrypt(encKey, qmIv, pad16(qm2Plain))
                    qmIv = enc2.copyOfRange(enc2.size - 16, enc2.size)

                    val hdr2 = IkeHeader(
                        initCookie, respCookie, IkeConstants.PAYLOAD_HASH,
                        exchangeType = IkeConstants.EXCHANGE_QUICK_MODE,
                        flags = IkeConstants.FLAG_ENCRYPTION,
                        messageId = hdr.messageId,
                        totalLength = IkeHeader.SIZE + enc2.size
                    )

                    val outKm = deriveKeymat(clientSpi, 64)
                    val inKm = deriveKeymat(serverSpi, 64)
                    serverEsp = EspCipher(
                        EspSaConfig(
                            outboundSpi = clientSpi,
                            inboundSpi = serverSpi,
                            encAlgo = EspEncAlgo.AES_256_CBC,
                            authAlgo = EspAuthAlgo.HMAC_SHA256_128,
                            outboundEncKey = outKm.copyOfRange(0, 32),
                            outboundAuthKey = outKm.copyOfRange(32, 64),
                            inboundEncKey = inKm.copyOfRange(0, 32),
                            inboundAuthKey = inKm.copyOfRange(32, 64)
                        )
                    )
                    stage = 5
                    rxQueue.offer(ReceivedDatagram(IkeConstants.NON_ESP_MARKER + hdr2.encode() + enc2, IkeConstants.NAT_T_PORT))
                }
            }
        }

        private fun deriveKeymat(spi: ByteArray, len: Int): ByteArray {
            val proto = byteArrayOf(IkeConstants.PROTO_IPSEC_ESP.toByte())
            val out = ByteArrayOutputStream()
            var k = IkeHashAlgo.SHA256.prf(skeyidD, proto, spi, qmNonceI, qmNonceR)
            out.write(k)
            while (out.size() < len) {
                k = IkeHashAlgo.SHA256.prf(skeyidD, k, proto, spi, qmNonceI, qmNonceR)
                out.write(k)
            }
            return out.toByteArray().copyOf(len)
        }

        private fun pad16(data: ByteArray): ByteArray {
            val rem = data.size % 16
            if (rem == 0) return data
            val out = ByteArray(data.size + (16 - rem))
            System.arraycopy(data, 0, out, 0, data.size)
            return out
        }
    }

    private class MockL2tpServer(
        private val expectedUser: String,
        private val expectedPass: String,
        private val serverEsp: EspCipher
    ) {
        val serverToClientEsp = LinkedBlockingQueue<ByteArray>()
        private var clientTunnelId = 0
        private var clientSessionId = 0
        private var ns = 0
        private var nr = 0
        private val authChallenge = CryptoUtils.randomBytes(16)

        fun onClientEspPacket(espPkt: ByteArray) {
            val l2tpRaw = serverEsp.decryptL2tpPacket(espPkt) ?: return
            when (val pkt = L2tpPacketCodec.decode(l2tpRaw)) {
                is L2tpPacket.Control -> handleL2tpControl(pkt)
                is L2tpPacket.Data -> handlePpp(pkt.payload)
                null -> Unit
            }
        }

        private fun sendL2tp(raw: ByteArray) {
            serverToClientEsp.offer(serverEsp.encryptL2tpPacket(raw))
        }

        private fun sendPpp(protocol: Int, payload: ByteArray) {
            val ppp = PppCodec.encodeFrame(protocol, payload)
            sendL2tp(L2tpPacketCodec.encodeData(clientTunnelId, clientSessionId, ppp))
        }

        private fun handleL2tpControl(pkt: L2tpPacket.Control) {
            if (pkt.isZlb) return
            nr = (pkt.ns + 1) and 0xFFFF
            when (pkt.messageType) {
                L2tpConstants.MSG_SCCRQ -> {
                    clientTunnelId = pkt.avps.first { it.type == L2tpConstants.AVP_ASSIGNED_TUNNEL_ID }.u16Value
                    val sccrp = L2tpPacket.Control(
                        tunnelId = clientTunnelId, sessionId = 0, ns = ns++, nr = nr,
                        avps = listOf(
                            L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_SCCRP),
                            L2tpAvp.u16(L2tpConstants.AVP_ASSIGNED_TUNNEL_ID, 777)
                        )
                    )
                    sendL2tp(L2tpPacketCodec.encodeControl(sccrp))
                }
                L2tpConstants.MSG_ICRQ -> {
                    clientSessionId = pkt.avps.first { it.type == L2tpConstants.AVP_ASSIGNED_SESSION_ID }.u16Value
                    val icrp = L2tpPacket.Control(
                        tunnelId = clientTunnelId, sessionId = clientSessionId, ns = ns++, nr = nr,
                        avps = listOf(
                            L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_ICRP),
                            L2tpAvp.u16(L2tpConstants.AVP_ASSIGNED_SESSION_ID, 888)
                        )
                    )
                    sendL2tp(L2tpPacketCodec.encodeControl(icrp))
                }
                L2tpConstants.MSG_ICCN -> {
                    // Kick off LCP requesting MS-CHAPv2
                    val lcpOpts = PppCodec.encodeOptions(
                        listOf(
                            PppOption(PppConstants.LCP_OPT_MRU, byteArrayOf(0x05, 0x14)),
                            PppOption(PppConstants.LCP_OPT_AUTH_PROTO, byteArrayOf(0xC2.toByte(), 0x23, PppConstants.CHAP_ALGO_MSCHAPV2.toByte()))
                        )
                    )
                    sendPpp(PppConstants.PROTO_LCP, PppCodec.encodeControl(PppConstants.CODE_CONF_REQ, 1, lcpOpts))
                }
            }
        }

        private fun handlePpp(raw: ByteArray) {
            val frame = PppCodec.decodeFrame(raw) ?: return
            when (frame.protocol) {
                PppConstants.PROTO_LCP -> {
                    val pkt = PppCodec.decodeControl(frame.payload) ?: return
                    when (pkt.code) {
                        PppConstants.CODE_CONF_REQ -> {
                            sendPpp(PppConstants.PROTO_LCP, PppCodec.encodeControl(PppConstants.CODE_CONF_ACK, pkt.id, pkt.data))
                        }
                        PppConstants.CODE_CONF_ACK -> {
                            // Send MS-CHAPv2 Challenge
                            val chal = byteArrayOf(16) + authChallenge + "server".toByteArray()
                            sendPpp(PppConstants.PROTO_CHAP, PppCodec.encodeControl(PppConstants.CHAP_CHALLENGE, 1, chal))
                        }
                    }
                }
                PppConstants.PROTO_CHAP -> {
                    val pkt = PppCodec.decodeControl(frame.payload) ?: return
                    if (pkt.code == PppConstants.CHAP_RESPONSE) {
                        val peerChallenge = pkt.data.copyOfRange(1, 17)
                        val ntResponse = pkt.data.copyOfRange(25, 49)
                        val user = String(pkt.data.copyOfRange(50, pkt.data.size))
                        val expectedNt = MsChapV2.generateNtResponse(authChallenge, peerChallenge, expectedUser, expectedPass)
                        if (user == expectedUser && CryptoUtils.constantTimeEquals(ntResponse, expectedNt)) {
                            val authResp = MsChapV2.generateAuthenticatorResponse(expectedPass, ntResponse, peerChallenge, authChallenge, expectedUser)
                            sendPpp(PppConstants.PROTO_CHAP, PppCodec.encodeControl(PppConstants.CHAP_SUCCESS, pkt.id, authResp.toByteArray()))
                            // Send server IPCP Conf-Req
                            val srvIpOpt = PppCodec.encodeOptions(listOf(PppOption(PppConstants.IPCP_OPT_IP_ADDRESS, byteArrayOf(10, 88, 0, 1))))
                            sendPpp(PppConstants.PROTO_IPCP, PppCodec.encodeControl(PppConstants.CODE_CONF_REQ, 1, srvIpOpt))
                        } else {
                            sendPpp(PppConstants.PROTO_CHAP, PppCodec.encodeControl(PppConstants.CHAP_FAILURE, pkt.id, "E=691 R=0".toByteArray()))
                        }
                    }
                }
                PppConstants.PROTO_IPCP -> {
                    val pkt = PppCodec.decodeControl(frame.payload) ?: return
                    if (pkt.code == PppConstants.CODE_CONF_REQ) {
                        val opts = PppCodec.decodeOptions(pkt.data)
                        val ipOpt = opts.first { it.type == PppConstants.IPCP_OPT_IP_ADDRESS }
                        if (ipOpt.data.all { it == 0.toByte() }) {
                            val nak = PppCodec.encodeOptions(
                                listOf(
                                    PppOption(PppConstants.IPCP_OPT_IP_ADDRESS, byteArrayOf(10, 88, 0, 15)),
                                    PppOption(PppConstants.IPCP_OPT_PRIMARY_DNS, byteArrayOf(1, 1, 1, 1)),
                                    PppOption(PppConstants.IPCP_OPT_SECONDARY_DNS, byteArrayOf(8, 8, 8, 8))
                                )
                            )
                            sendPpp(PppConstants.PROTO_IPCP, PppCodec.encodeControl(PppConstants.CODE_CONF_NAK, pkt.id, nak))
                        } else {
                            sendPpp(PppConstants.PROTO_IPCP, PppCodec.encodeControl(PppConstants.CODE_CONF_ACK, pkt.id, pkt.data))
                        }
                    }
                }
                PppConstants.PROTO_IPV4 -> {
                    // Echo IPv4 packet right back to client
                    sendPpp(PppConstants.PROTO_IPV4, frame.payload)
                }
            }
        }
    }
}
