package com.l2tpvpn.client.protocol

import com.l2tpvpn.client.protocol.crypto.CryptoUtils
import com.l2tpvpn.client.protocol.esp.EspCipher
import com.l2tpvpn.client.protocol.esp.EspSaConfig
import com.l2tpvpn.client.protocol.ike.EspAuthAlgo
import com.l2tpvpn.client.protocol.ike.EspEncAlgo
import com.l2tpvpn.client.protocol.ike.IkeAttribute
import com.l2tpvpn.client.protocol.ike.IkeConstants
import com.l2tpvpn.client.protocol.ike.IkePacketCodec
import com.l2tpvpn.client.protocol.ike.IkeProposal
import com.l2tpvpn.client.protocol.ike.IkeTransform
import com.l2tpvpn.client.protocol.l2tp.L2tpAvp
import com.l2tpvpn.client.protocol.l2tp.L2tpConstants
import com.l2tpvpn.client.protocol.l2tp.L2tpPacket
import com.l2tpvpn.client.protocol.l2tp.L2tpPacketCodec
import com.l2tpvpn.client.protocol.ppp.PppCodec
import com.l2tpvpn.client.protocol.ppp.PppConstants
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class EspAndPacketCodecTest {

    @Test
    fun testEspTransportAndTunnelRoundTripAndAntiReplay() {
        val suites = listOf(
            EspEncAlgo.AES_256_CBC to EspAuthAlgo.HMAC_SHA256_128,
            EspEncAlgo.AES_128_CBC to EspAuthAlgo.HMAC_SHA1_96,
            EspEncAlgo.TRIPLE_DES_CBC to EspAuthAlgo.HMAC_SHA1_96
        )

        for ((enc, auth) in suites) {
            for (tunnelMode in listOf(false, true)) {
                val spiAtoB = CryptoUtils.fromHex("11223344")
                val spiBtoA = CryptoUtils.fromHex("55667788")
                val encKeyA = CryptoUtils.randomBytes(enc.keyLenBytes)
                val authKeyA = CryptoUtils.randomBytes(auth.keyLenBytes)
                val encKeyB = CryptoUtils.randomBytes(enc.keyLenBytes)
                val authKeyB = CryptoUtils.randomBytes(auth.keyLenBytes)

                val clientEsp = EspCipher(
                    EspSaConfig(
                        outboundSpi = spiAtoB,
                        inboundSpi = spiBtoA,
                        encAlgo = enc,
                        authAlgo = auth,
                        outboundEncKey = encKeyA,
                        outboundAuthKey = authKeyA,
                        inboundEncKey = encKeyB,
                        inboundAuthKey = authKeyB,
                        isTunnelMode = tunnelMode,
                        localIpv4 = byteArrayOf(10, 0, 0, 2),
                        remoteIpv4 = byteArrayOf(198.toByte(), 51, 100, 1)
                    )
                )
                val serverEsp = EspCipher(
                    EspSaConfig(
                        outboundSpi = spiBtoA,
                        inboundSpi = spiAtoB,
                        encAlgo = enc,
                        authAlgo = auth,
                        outboundEncKey = encKeyB,
                        outboundAuthKey = authKeyB,
                        inboundEncKey = encKeyA,
                        inboundAuthKey = authKeyA,
                        isTunnelMode = tunnelMode,
                        localIpv4 = byteArrayOf(198.toByte(), 51, 100, 1),
                        remoteIpv4 = byteArrayOf(10, 0, 0, 2)
                    )
                )

                val l2tpPayload = L2tpPacketCodec.encodeData(123, 456, PppCodec.encodeFrame(PppConstants.PROTO_IPV4, byteArrayOf(0x45, 0, 0, 20)))
                val espPacket1 = clientEsp.encryptL2tpPacket(l2tpPayload)
                val decrypted1 = serverEsp.decryptL2tpPacket(espPacket1)
                assertNotNull(decrypted1)
                assertArrayEquals(l2tpPayload, decrypted1)

                // Replay of identical packet must be rejected
                assertNull(serverEsp.decryptL2tpPacket(espPacket1))

                // Tampered byte must be rejected
                val espPacket2 = clientEsp.encryptL2tpPacket(l2tpPayload)
                val tampered = espPacket2.copyOf()
                tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0xFF).toByte()
                assertNull(serverEsp.decryptL2tpPacket(tampered))

                // Untampered packet 2 still accepted
                assertArrayEquals(l2tpPayload, serverEsp.decryptL2tpPacket(espPacket2))
            }
        }
    }

    @Test
    fun testIkeSaProposalRoundTrip() {
        val original = listOf(
            IkeProposal(
                number = 1,
                protocolId = IkeConstants.PROTO_IPSEC_ESP,
                spi = CryptoUtils.fromHex("DEADBEEF"),
                transforms = listOf(
                    IkeTransform(
                        number = 1,
                        transformId = IkeConstants.ESP_AES,
                        attributes = listOf(
                            IkeAttribute.tv(IkeConstants.IPSEC_ATTR_ENCAP_MODE, IkeConstants.ENCAP_UDP_TRANSPORT_RFC3947),
                            IkeAttribute.tv(IkeConstants.IPSEC_ATTR_AUTH_ALGO, IkeConstants.IPSEC_AUTH_HMAC_SHA256_128),
                            IkeAttribute.tv(IkeConstants.IPSEC_ATTR_KEY_LENGTH, 256),
                            IkeAttribute.tlvInt(IkeConstants.IPSEC_ATTR_LIFE_DURATION, 3600)
                        )
                    )
                )
            )
        )
        val encoded = IkePacketCodec.encodeSaBody(original)
        val decoded = IkePacketCodec.decodeSaProposals(encoded)
        assertEquals(1, decoded.size)
        assertArrayEquals(CryptoUtils.fromHex("DEADBEEF"), decoded[0].spi)
        assertEquals(IkeConstants.ESP_AES, decoded[0].transforms[0].transformId)
        assertEquals(4, decoded[0].transforms[0].attributes.size)
        assertEquals(3600, decoded[0].transforms[0].attributes[3].intValue)
    }

    @Test
    fun testL2tpAndPppCodec() {
        val ctrl = L2tpPacket.Control(
            tunnelId = 10,
            sessionId = 20,
            ns = 3,
            nr = 4,
            avps = listOf(
                L2tpAvp.u16(L2tpConstants.AVP_MESSAGE_TYPE, L2tpConstants.MSG_SCCRQ),
                L2tpAvp.str(L2tpConstants.AVP_HOST_NAME, "TestHost")
            )
        )
        val encodedCtrl = L2tpPacketCodec.encodeControl(ctrl)
        val decodedCtrl = L2tpPacketCodec.decode(encodedCtrl) as L2tpPacket.Control
        assertEquals(10, decodedCtrl.tunnelId)
        assertEquals(20, decodedCtrl.sessionId)
        assertEquals(3, decodedCtrl.ns)
        assertEquals(4, decodedCtrl.nr)
        assertEquals(L2tpConstants.MSG_SCCRQ, decodedCtrl.messageType)

        // Test compressed PPP frame (without FF 03 and 1-byte protocol 0x21)
        val compressedPpp = byteArrayOf(0x21, 0x45, 0x00, 0x00, 0x14)
        val decodedPpp = PppCodec.decodeFrame(compressedPpp)!!
        assertEquals(PppConstants.PROTO_IPV4, decodedPpp.protocol)
        assertArrayEquals(byteArrayOf(0x45, 0x00, 0x00, 0x14), decodedPpp.payload)
    }
}
