package com.l2tpvpn.client.protocol.l2tp

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

object L2tpConstants {
    const val FLAG_TYPE_CONTROL = 0x8000
    const val FLAG_LENGTH = 0x4000
    const val FLAG_SEQUENCE = 0x0800
    const val FLAG_OFFSET = 0x0200
    const val FLAG_PRIORITY = 0x0100
    const val VERSION_MASK = 0x000F
    const val VERSION_2 = 2

    const val CONTROL_FLAGS = FLAG_TYPE_CONTROL or FLAG_LENGTH or FLAG_SEQUENCE or VERSION_2 // 0xC802
    const val DATA_FLAGS = VERSION_2 // 0x0002

    // Control Message Types (AVP 0)
    const val MSG_SCCRQ = 1
    const val MSG_SCCRP = 2
    const val MSG_SCCCN = 3
    const val MSG_STOPCCN = 4
    const val MSG_HELLO = 6
    const val MSG_OCRQ = 7
    const val MSG_OCRP = 8
    const val MSG_OCCN = 9
    const val MSG_ICRQ = 10
    const val MSG_ICRP = 11
    const val MSG_ICCN = 12
    const val MSG_CDN = 14

    // AVP Types (Vendor ID = 0)
    const val AVP_MESSAGE_TYPE = 0
    const val AVP_RESULT_CODE = 1
    const val AVP_PROTOCOL_VERSION = 2
    const val AVP_FRAMING_CAPABILITIES = 3
    const val AVP_BEARER_CAPABILITIES = 4
    const val AVP_HOST_NAME = 7
    const val AVP_VENDOR_NAME = 8
    const val AVP_ASSIGNED_TUNNEL_ID = 9
    const val AVP_RECEIVE_WINDOW_SIZE = 10
    const val AVP_ASSIGNED_SESSION_ID = 14
    const val AVP_CALL_SERIAL_NUMBER = 15
    const val AVP_FRAMING_TYPE = 19
    const val AVP_TX_CONNECT_SPEED = 24
    const val AVP_RX_CONNECT_SPEED = 38
}

data class L2tpAvp(
    val type: Int,
    val value: ByteArray,
    val mandatory: Boolean = true,
    val vendorId: Int = 0
) {
    val u16Value: Int
        get() = if (value.size >= 2) ((value[0].toInt() and 0xFF) shl 8) or (value[1].toInt() and 0xFF) else 0

    companion object {
        fun u16(type: Int, value: Int, mandatory: Boolean = true): L2tpAvp = L2tpAvp(
            type = type,
            value = byteArrayOf(((value ushr 8) and 0xFF).toByte(), (value and 0xFF).toByte()),
            mandatory = mandatory
        )

        fun u32(type: Int, value: Int, mandatory: Boolean = true): L2tpAvp = L2tpAvp(
            type = type,
            value = ByteBuffer.allocate(4).putInt(value).array(),
            mandatory = mandatory
        )

        fun str(type: Int, text: String, mandatory: Boolean = true): L2tpAvp = L2tpAvp(
            type = type,
            value = text.toByteArray(Charsets.US_ASCII),
            mandatory = mandatory
        )
    }
}

sealed class L2tpPacket {
    data class Control(
        val tunnelId: Int,
        val sessionId: Int,
        val ns: Int,
        val nr: Int,
        val avps: List<L2tpAvp>
    ) : L2tpPacket() {
        val isZlb: Boolean get() = avps.isEmpty()
        val messageType: Int?
            get() = avps.firstOrNull { it.vendorId == 0 && it.type == L2tpConstants.AVP_MESSAGE_TYPE }?.u16Value
    }

    data class Data(
        val tunnelId: Int,
        val sessionId: Int,
        val payload: ByteArray
    ) : L2tpPacket()
}

object L2tpPacketCodec {

    fun encodeControl(packet: L2tpPacket.Control): ByteArray {
        val avpOut = ByteArrayOutputStream()
        for (avp in packet.avps) {
            val totalLen = 6 + avp.value.size
            val flagsAndLen = (if (avp.mandatory) 0x8000 else 0) or (totalLen and 0x03FF)
            avpOut.write((flagsAndLen ushr 8) and 0xFF)
            avpOut.write(flagsAndLen and 0xFF)
            avpOut.write((avp.vendorId ushr 8) and 0xFF)
            avpOut.write(avp.vendorId and 0xFF)
            avpOut.write((avp.type ushr 8) and 0xFF)
            avpOut.write(avp.type and 0xFF)
            avpOut.write(avp.value)
        }
        val avpBytes = avpOut.toByteArray()
        val totalLen = 12 + avpBytes.size
        val buf = ByteBuffer.allocate(totalLen)
        buf.putShort(L2tpConstants.CONTROL_FLAGS.toShort())
        buf.putShort(totalLen.toShort())
        buf.putShort(packet.tunnelId.toShort())
        buf.putShort(packet.sessionId.toShort())
        buf.putShort(packet.ns.toShort())
        buf.putShort(packet.nr.toShort())
        buf.put(avpBytes)
        return buf.array()
    }

    fun encodeData(tunnelId: Int, sessionId: Int, pppPayload: ByteArray): ByteArray {
        val out = ByteArray(6 + pppPayload.size)
        out[0] = ((L2tpConstants.DATA_FLAGS ushr 8) and 0xFF).toByte()
        out[1] = (L2tpConstants.DATA_FLAGS and 0xFF).toByte()
        out[2] = ((tunnelId ushr 8) and 0xFF).toByte()
        out[3] = (tunnelId and 0xFF).toByte()
        out[4] = ((sessionId ushr 8) and 0xFF).toByte()
        out[5] = (sessionId and 0xFF).toByte()
        System.arraycopy(pppPayload, 0, out, 6, pppPayload.size)
        return out
    }

    fun decode(data: ByteArray, length: Int = data.size): L2tpPacket? {
        if (length < 6) return null
        val flags = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        if ((flags and L2tpConstants.VERSION_MASK) != L2tpConstants.VERSION_2) return null

        val isControl = (flags and L2tpConstants.FLAG_TYPE_CONTROL) != 0
        val hasLength = (flags and L2tpConstants.FLAG_LENGTH) != 0
        val hasSeq = (flags and L2tpConstants.FLAG_SEQUENCE) != 0
        val hasOffset = (flags and L2tpConstants.FLAG_OFFSET) != 0

        var pos = 2
        val packetEnd = if (hasLength) {
            if (pos + 2 > length) return null
            val declaredLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            pos += 2
            minOf(declaredLen, length)
        } else {
            length
        }

        if (pos + 4 > packetEnd) return null
        val tunnelId = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        val sessionId = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
        pos += 4

        var ns = 0
        var nr = 0
        if (hasSeq) {
            if (pos + 4 > packetEnd) return null
            ns = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            nr = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            pos += 4
        }

        if (hasOffset) {
            if (pos + 2 > packetEnd) return null
            val offsetSize = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            pos += 2 + offsetSize
            if (pos > packetEnd) return null
        }

        if (!isControl) {
            return L2tpPacket.Data(
                tunnelId = tunnelId,
                sessionId = sessionId,
                payload = data.copyOfRange(pos, packetEnd)
            )
        }

        val avps = mutableListOf<L2tpAvp>()
        while (pos + 6 <= packetEnd) {
            val avpFlagsLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val mandatory = (avpFlagsLen and 0x8000) != 0
            val avpLen = avpFlagsLen and 0x03FF
            if (avpLen < 6 || pos + avpLen > packetEnd) break
            val vendorId = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            val attrType = ((data[pos + 4].toInt() and 0xFF) shl 8) or (data[pos + 5].toInt() and 0xFF)
            val value = data.copyOfRange(pos + 6, pos + avpLen)
            avps.add(L2tpAvp(attrType, value, mandatory, vendorId))
            pos += avpLen
        }

        return L2tpPacket.Control(
            tunnelId = tunnelId,
            sessionId = sessionId,
            ns = ns,
            nr = nr,
            avps = avps
        )
    }
}
