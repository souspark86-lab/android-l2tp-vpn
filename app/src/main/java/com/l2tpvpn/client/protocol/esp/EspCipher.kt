package com.l2tpvpn.client.protocol.esp

import com.l2tpvpn.client.protocol.crypto.CryptoUtils
import com.l2tpvpn.client.protocol.ike.EspAuthAlgo
import com.l2tpvpn.client.protocol.ike.EspEncAlgo
import com.l2tpvpn.client.protocol.ike.IkeConstants
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger

data class EspSaConfig(
    val outboundSpi: ByteArray,
    val inboundSpi: ByteArray,
    val encAlgo: EspEncAlgo,
    val authAlgo: EspAuthAlgo,
    val outboundEncKey: ByteArray,
    val outboundAuthKey: ByteArray,
    val inboundEncKey: ByteArray,
    val inboundAuthKey: ByteArray,
    val isTunnelMode: Boolean = false,
    val localIpv4: ByteArray = byteArrayOf(0, 0, 0, 0),
    val remoteIpv4: ByteArray = byteArrayOf(0, 0, 0, 0)
)

/**
 * RFC 4303 IPsec ESP packet encrypter/decrypter with UDP-encapsulated L2TP framing
 * (RFC 3948) and 64-packet sliding anti-replay window.
 */
class EspCipher(val config: EspSaConfig) {
    private val outSeq = AtomicInteger(0)
    private var lastReplaySeq: Long = 0L
    private var replayBitmap: Long = 0L
    private val replayLock = Any()

    /**
     * Wraps an L2TPv2 packet inside UDP (1701 -> 1701, checksum 0 per RFC 3948)
     * and encrypts/authenticates it into an ESP packet ready to send over UDP 4500.
     */
    fun encryptL2tpPacket(l2tpPayload: ByteArray): ByteArray {
        val udpFrame = buildUdpFrame(
            srcPort = IkeConstants.L2TP_PORT,
            dstPort = IkeConstants.L2TP_PORT,
            payload = l2tpPayload
        )
        return if (config.isTunnelMode) {
            val ipFrame = buildIpv4Frame(
                srcIp = config.localIpv4,
                dstIp = config.remoteIpv4,
                protocol = 17,
                payload = udpFrame
            )
            encryptRawEsp(ipFrame, nextHeader = 4) // IPPROTO_IPIP
        } else {
            encryptRawEsp(udpFrame, nextHeader = 17) // IPPROTO_UDP
        }
    }

    /**
     * Decrypts and authenticates an incoming ESP packet from UDP 4500 and extracts the L2TPv2 payload.
     * Returns null if SPI does not match, authentication fails, replay detected, or packet is not UDP/L2TP.
     */
    fun decryptL2tpPacket(espPacket: ByteArray, length: Int = espPacket.size): ByteArray? {
        val (nextHeader, payload) = decryptRawEsp(espPacket, length) ?: return null
        return when (nextHeader) {
            17 -> extractUdpPayload(payload) // Transport mode: UDP header directly inside ESP
            4 -> {
                // Tunnel mode: IPv4 header + UDP header inside ESP
                if (payload.size < 20) return null
                val ihl = (payload[0].toInt() and 0x0F) * 4
                if (ihl < 20 || payload.size < ihl + 8) return null
                val proto = payload[9].toInt() and 0xFF
                if (proto != 17) return null
                extractUdpPayload(payload.copyOfRange(ihl, payload.size))
            }
            else -> null
        }
    }

    fun encryptRawEsp(payload: ByteArray, nextHeader: Int): ByteArray {
        val seq = outSeq.incrementAndGet()
        val blockSize = config.encAlgo.blockSize
        val iv = CryptoUtils.randomBytes(blockSize)

        // Plaintext = payload + padding + padLen(1) + nextHeader(1)
        val unpaddedLen = payload.size + 2
        val padLen = (blockSize - (unpaddedLen % blockSize)) % blockSize
        val plaintext = ByteArray(payload.size + padLen + 2)
        System.arraycopy(payload, 0, plaintext, 0, payload.size)
        for (i in 1..padLen) {
            plaintext[payload.size + i - 1] = i.toByte()
        }
        plaintext[plaintext.size - 2] = padLen.toByte()
        plaintext[plaintext.size - 1] = nextHeader.toByte()

        val ciphertext = config.encAlgo.encrypt(config.outboundEncKey, iv, plaintext)

        // ESP header (8) + IV (blockSize) + ciphertext + ICV
        val authPartLen = 8 + iv.size + ciphertext.size
        val icvLen = config.authAlgo.icvLenBytes
        val out = ByteArray(authPartLen + icvLen)

        System.arraycopy(config.outboundSpi, 0, out, 0, 4)
        out[4] = ((seq ushr 24) and 0xFF).toByte()
        out[5] = ((seq ushr 16) and 0xFF).toByte()
        out[6] = ((seq ushr 8) and 0xFF).toByte()
        out[7] = (seq and 0xFF).toByte()
        System.arraycopy(iv, 0, out, 8, iv.size)
        System.arraycopy(ciphertext, 0, out, 8 + iv.size, ciphertext.size)

        val icv = config.authAlgo.computeIcv(config.outboundAuthKey, out, 0, authPartLen)
        System.arraycopy(icv, 0, out, authPartLen, icvLen)
        return out
    }

    fun decryptRawEsp(espPacket: ByteArray, length: Int = espPacket.size): Pair<Int, ByteArray>? {
        val blockSize = config.encAlgo.blockSize
        val icvLen = config.authAlgo.icvLenBytes
        val minLen = 8 + blockSize + blockSize + icvLen
        if (length < minLen) return null

        // Verify inbound SPI
        for (i in 0 until 4) {
            if (espPacket[i] != config.inboundSpi[i]) return null
        }

        val seq = (((espPacket[4].toLong() and 0xFF) shl 24) or
            ((espPacket[5].toLong() and 0xFF) shl 16) or
            ((espPacket[6].toLong() and 0xFF) shl 8) or
            (espPacket[7].toLong() and 0xFF))

        val authPartLen = length - icvLen
        val cipherLen = authPartLen - 8 - blockSize
        if (cipherLen <= 0 || cipherLen % blockSize != 0) return null

        // Verify HMAC ICV first (Encrypt-then-MAC)
        val expectedIcv = config.authAlgo.computeIcv(config.inboundAuthKey, espPacket, 0, authPartLen)
        val receivedIcv = espPacket.copyOfRange(authPartLen, length)
        if (!CryptoUtils.constantTimeEquals(expectedIcv, receivedIcv)) return null

        // Check anti-replay window after authenticating packet
        if (!acceptSequence(seq)) return null

        val iv = espPacket.copyOfRange(8, 8 + blockSize)
        val ciphertext = espPacket.copyOfRange(8 + blockSize, authPartLen)
        val plaintext = config.encAlgo.decrypt(config.inboundEncKey, iv, ciphertext)
        if (plaintext.size < 2) return null

        val padLen = plaintext[plaintext.size - 2].toInt() and 0xFF
        val nextHeader = plaintext[plaintext.size - 1].toInt() and 0xFF
        val payloadLen = plaintext.size - 2 - padLen
        if (payloadLen < 0) return null

        return nextHeader to plaintext.copyOf(payloadLen)
    }

    private fun acceptSequence(seq: Long): Boolean = synchronized(replayLock) {
        if (seq == 0L) return false
        if (seq > lastReplaySeq) {
            val diff = seq - lastReplaySeq
            replayBitmap = if (diff < 64) {
                (replayBitmap shl diff.toInt()) or 1L
            } else {
                1L
            }
            lastReplaySeq = seq
            return true
        }
        val diff = lastReplaySeq - seq
        if (diff >= 64) return false
        val mask = 1L shl diff.toInt()
        if ((replayBitmap and mask) != 0L) return false
        replayBitmap = replayBitmap or mask
        return true
    }

    companion object {
        fun buildUdpFrame(srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
            val totalLen = 8 + payload.size
            val out = ByteArray(totalLen)
            out[0] = ((srcPort ushr 8) and 0xFF).toByte()
            out[1] = (srcPort and 0xFF).toByte()
            out[2] = ((dstPort ushr 8) and 0xFF).toByte()
            out[3] = (dstPort and 0xFF).toByte()
            out[4] = ((totalLen ushr 8) and 0xFF).toByte()
            out[5] = (totalLen and 0xFF).toByte()
            // RFC 3948 Section 3.1.2: UDP checksum 0 for IPv4 NAT-T compatibility
            out[6] = 0
            out[7] = 0
            System.arraycopy(payload, 0, out, 8, payload.size)
            return out
        }

        fun extractUdpPayload(udpFrame: ByteArray): ByteArray? {
            if (udpFrame.size < 8) return null
            val udpLen = ((udpFrame[4].toInt() and 0xFF) shl 8) or (udpFrame[5].toInt() and 0xFF)
            if (udpLen < 8 || udpLen > udpFrame.size) return null
            return udpFrame.copyOfRange(8, udpLen)
        }

        fun buildIpv4Frame(srcIp: ByteArray, dstIp: ByteArray, protocol: Int, payload: ByteArray): ByteArray {
            val totalLen = 20 + payload.size
            val buf = ByteBuffer.allocate(totalLen)
            buf.put(0x45.toByte()) // Version 4, IHL 5
            buf.put(0) // DSCP/ECN
            buf.putShort(totalLen.toShort())
            buf.putShort(0) // Identification
            buf.putShort(0x4000.toShort()) // Don't Fragment
            buf.put(64.toByte()) // TTL
            buf.put(protocol.toByte())
            buf.putShort(0) // Header checksum placeholder
            buf.put(srcIp, 0, 4)
            buf.put(dstIp, 0, 4)
            buf.put(payload)
            val arr = buf.array()
            val csum = ipv4Checksum(arr, 0, 20)
            arr[10] = ((csum ushr 8) and 0xFF).toByte()
            arr[11] = (csum and 0xFF).toByte()
            return arr
        }

        fun ipv4Checksum(data: ByteArray, offset: Int, length: Int): Int {
            var sum = 0
            var i = offset
            while (i < offset + length) {
                val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
                sum += word
                i += 2
            }
            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            return sum.inv() and 0xFFFF
        }
    }
}
