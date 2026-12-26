package com.l2tpvpn.client.protocol.ike

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

data class IkeHeader(
    val initiatorCookie: ByteArray,
    val responderCookie: ByteArray,
    val nextPayload: Int,
    val version: Int = IkeConstants.VERSION_1_0,
    val exchangeType: Int,
    val flags: Int = 0,
    val messageId: Int = 0,
    val totalLength: Int = 28
) {
    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(28)
        buf.put(initiatorCookie, 0, 8)
        buf.put(responderCookie, 0, 8)
        buf.put(nextPayload.toByte())
        buf.put(version.toByte())
        buf.put(exchangeType.toByte())
        buf.put(flags.toByte())
        buf.putInt(messageId)
        buf.putInt(totalLength)
        return buf.array()
    }

    companion object {
        const val SIZE = 28

        fun decode(data: ByteArray, offset: Int = 0): IkeHeader {
            require(data.size - offset >= SIZE) { "ISAKMP packet too short (${data.size - offset} bytes)" }
            val buf = ByteBuffer.wrap(data, offset, SIZE)
            val initCookie = ByteArray(8).also { buf.get(it) }
            val respCookie = ByteArray(8).also { buf.get(it) }
            val nextPayload = buf.get().toInt() and 0xFF
            val version = buf.get().toInt() and 0xFF
            val exchangeType = buf.get().toInt() and 0xFF
            val flags = buf.get().toInt() and 0xFF
            val messageId = buf.int
            val length = buf.int
            return IkeHeader(
                initiatorCookie = initCookie,
                responderCookie = respCookie,
                nextPayload = nextPayload,
                version = version,
                exchangeType = exchangeType,
                flags = flags,
                messageId = messageId,
                totalLength = length
            )
        }
    }
}

data class IkeRawPayload(
    val type: Int,
    val body: ByteArray
)

data class IkeAttribute(
    val type: Int,
    val valueBytes: ByteArray,
    val isBasic: Boolean = true
) {
    val intValue: Int
        get() {
            var v = 0
            for (b in valueBytes) {
                v = (v shl 8) or (b.toInt() and 0xFF)
            }
            return v
        }

    fun encode(): ByteArray {
        return if (isBasic && valueBytes.size <= 2) {
            val out = ByteArray(4)
            val tvType = type or 0x8000
            out[0] = ((tvType ushr 8) and 0xFF).toByte()
            out[1] = (tvType and 0xFF).toByte()
            val v = intValue
            out[2] = ((v ushr 8) and 0xFF).toByte()
            out[3] = (v and 0xFF).toByte()
            out
        } else {
            val out = ByteArray(4 + valueBytes.size)
            out[0] = ((type ushr 8) and 0x7F).toByte()
            out[1] = (type and 0xFF).toByte()
            out[2] = ((valueBytes.size ushr 8) and 0xFF).toByte()
            out[3] = (valueBytes.size and 0xFF).toByte()
            System.arraycopy(valueBytes, 0, out, 4, valueBytes.size)
            out
        }
    }

    companion object {
        fun tv(type: Int, value: Int): IkeAttribute = IkeAttribute(
            type = type,
            valueBytes = byteArrayOf(((value ushr 8) and 0xFF).toByte(), (value and 0xFF).toByte()),
            isBasic = true
        )

        fun tlvInt(type: Int, value: Int): IkeAttribute = IkeAttribute(
            type = type,
            valueBytes = ByteBuffer.allocate(4).putInt(value).array(),
            isBasic = false
        )

        fun decodeAll(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): List<IkeAttribute> {
            val list = mutableListOf<IkeAttribute>()
            var pos = offset
            val end = offset + length
            while (pos + 4 <= end) {
                val rawType = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
                val isTv = (rawType and 0x8000) != 0
                val attrType = rawType and 0x7FFF
                val lenOrVal = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
                if (isTv) {
                    list.add(
                        IkeAttribute(
                            type = attrType,
                            valueBytes = byteArrayOf(data[pos + 2], data[pos + 3]),
                            isBasic = true
                        )
                    )
                    pos += 4
                } else {
                    if (pos + 4 + lenOrVal > end) break
                    list.add(
                        IkeAttribute(
                            type = attrType,
                            valueBytes = data.copyOfRange(pos + 4, pos + 4 + lenOrVal),
                            isBasic = false
                        )
                    )
                    pos += 4 + lenOrVal
                }
            }
            return list
        }
    }
}

data class IkeTransform(
    val number: Int,
    val transformId: Int,
    val attributes: List<IkeAttribute>
)

data class IkeProposal(
    val number: Int,
    val protocolId: Int,
    val spi: ByteArray,
    val transforms: List<IkeTransform>
)

object IkePacketCodec {

    fun encodePayloads(payloads: List<IkeRawPayload>): ByteArray {
        val out = ByteArrayOutputStream()
        for (i in payloads.indices) {
            val p = payloads[i]
            val nextType = if (i + 1 < payloads.size) payloads[i + 1].type else IkeConstants.PAYLOAD_NONE
            val totalLen = 4 + p.body.size
            out.write(nextType)
            out.write(0)
            out.write((totalLen ushr 8) and 0xFF)
            out.write(totalLen and 0xFF)
            out.write(p.body)
        }
        return out.toByteArray()
    }

    fun decodePayloads(firstPayloadType: Int, data: ByteArray, offset: Int = 0, endOffset: Int = data.size): List<IkeRawPayload> {
        val result = mutableListOf<IkeRawPayload>()
        var currentType = firstPayloadType
        var pos = offset
        while (currentType != IkeConstants.PAYLOAD_NONE && pos + 4 <= endOffset) {
            val nextType = data[pos].toInt() and 0xFF
            val len = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            if (len < 4 || pos + len > endOffset) {
                break
            }
            val body = data.copyOfRange(pos + 4, pos + len)
            result.add(IkeRawPayload(currentType, body))
            pos += len
            currentType = nextType
        }
        return result
    }

    /**
     * Returns the exact wire bytes of payloads starting from index [fromIndex] (excluding padding).
     * Used for Quick Mode HASH(1) and HASH(2) verification per RFC 2409 Section 5.5.
     */
    fun extractRawPayloadBytesAfterFirst(firstPayloadType: Int, data: ByteArray): Pair<IkeRawPayload?, ByteArray> {
        if (firstPayloadType == IkeConstants.PAYLOAD_NONE || data.size < 4) return null to ByteArray(0)
        val firstNext = data[0].toInt() and 0xFF
        val firstLen = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if (firstLen < 4 || firstLen > data.size) return null to ByteArray(0)
        val first = IkeRawPayload(firstPayloadType, data.copyOfRange(4, firstLen))

        var pos = firstLen
        var currentType = firstNext
        while (currentType != IkeConstants.PAYLOAD_NONE && pos + 4 <= data.size) {
            val nextType = data[pos].toInt() and 0xFF
            val len = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            if (len < 4 || pos + len > data.size) break
            pos += len
            currentType = nextType
        }
        return first to data.copyOfRange(firstLen, pos)
    }

    fun buildMessage(
        initiatorCookie: ByteArray,
        responderCookie: ByteArray,
        exchangeType: Int,
        flags: Int = 0,
        messageId: Int = 0,
        payloads: List<IkeRawPayload>
    ): ByteArray {
        val body = encodePayloads(payloads)
        val firstType = payloads.firstOrNull()?.type ?: IkeConstants.PAYLOAD_NONE
        val header = IkeHeader(
            initiatorCookie = initiatorCookie,
            responderCookie = responderCookie,
            nextPayload = firstType,
            exchangeType = exchangeType,
            flags = flags,
            messageId = messageId,
            totalLength = IkeHeader.SIZE + body.size
        )
        return header.encode() + body
    }

    fun encodeSaBody(proposals: List<IkeProposal>): ByteArray {
        val out = ByteArrayOutputStream()
        // DOI (4) + Situation (4)
        out.write(ByteBuffer.allocate(8).putInt(IkeConstants.DOI_IPSEC).putInt(IkeConstants.SIT_IDENTITY_ONLY).array())

        for (pIdx in proposals.indices) {
            val prop = proposals[pIdx]
            val transformsOut = ByteArrayOutputStream()
            for (tIdx in prop.transforms.indices) {
                val tr = prop.transforms[tIdx]
                val attrsOut = ByteArrayOutputStream()
                for (attr in tr.attributes) {
                    attrsOut.write(attr.encode())
                }
                val attrBytes = attrsOut.toByteArray()
                val trLen = 8 + attrBytes.size
                val nextTr = if (tIdx + 1 < prop.transforms.size) IkeConstants.PAYLOAD_TRANSFORM else IkeConstants.PAYLOAD_NONE
                transformsOut.write(nextTr)
                transformsOut.write(0)
                transformsOut.write((trLen ushr 8) and 0xFF)
                transformsOut.write(trLen and 0xFF)
                transformsOut.write(tr.number)
                transformsOut.write(tr.transformId)
                transformsOut.write(0)
                transformsOut.write(0)
                transformsOut.write(attrBytes)
            }
            val transformsBytes = transformsOut.toByteArray()
            val propLen = 8 + prop.spi.size + transformsBytes.size
            val nextProp = if (pIdx + 1 < proposals.size) IkeConstants.PAYLOAD_PROPOSAL else IkeConstants.PAYLOAD_NONE
            out.write(nextProp)
            out.write(0)
            out.write((propLen ushr 8) and 0xFF)
            out.write(propLen and 0xFF)
            out.write(prop.number)
            out.write(prop.protocolId)
            out.write(prop.spi.size)
            out.write(prop.transforms.size)
            out.write(prop.spi)
            out.write(transformsBytes)
        }
        return out.toByteArray()
    }

    fun decodeSaProposals(saBody: ByteArray): List<IkeProposal> {
        if (saBody.size < 8) return emptyList()
        val proposals = mutableListOf<IkeProposal>()
        var pos = 8 // skip DOI(4) + Situation(4)
        while (pos + 8 <= saBody.size) {
            val nextProp = saBody[pos].toInt() and 0xFF
            val propLen = ((saBody[pos + 2].toInt() and 0xFF) shl 8) or (saBody[pos + 3].toInt() and 0xFF)
            if (propLen < 8 || pos + propLen > saBody.size) break
            val propNum = saBody[pos + 4].toInt() and 0xFF
            val protoId = saBody[pos + 5].toInt() and 0xFF
            val spiSize = saBody[pos + 6].toInt() and 0xFF
            val numTransforms = saBody[pos + 7].toInt() and 0xFF
            if (pos + 8 + spiSize > pos + propLen) break
            val spi = saBody.copyOfRange(pos + 8, pos + 8 + spiSize)

            val transforms = mutableListOf<IkeTransform>()
            var tPos = pos + 8 + spiSize
            val propEnd = pos + propLen
            var count = 0
            while (count < numTransforms && tPos + 8 <= propEnd) {
                val tLen = ((saBody[tPos + 2].toInt() and 0xFF) shl 8) or (saBody[tPos + 3].toInt() and 0xFF)
                if (tLen < 8 || tPos + tLen > propEnd) break
                val tNum = saBody[tPos + 4].toInt() and 0xFF
                val tId = saBody[tPos + 5].toInt() and 0xFF
                val attrs = IkeAttribute.decodeAll(saBody, tPos + 8, tLen - 8)
                transforms.add(IkeTransform(tNum, tId, attrs))
                tPos += tLen
                count++
            }
            proposals.add(IkeProposal(propNum, protoId, spi, transforms))
            pos += propLen
            if (nextProp == IkeConstants.PAYLOAD_NONE) break
        }
        return proposals
    }

    fun encodeIdIpv4(ipv4: ByteArray, protocolId: Int = 0, port: Int = 0): ByteArray {
        require(ipv4.size == 4) { "IPv4 address must be 4 bytes" }
        val buf = ByteBuffer.allocate(8)
        buf.put(IkeConstants.ID_IPV4_ADDR.toByte())
        buf.put(protocolId.toByte())
        buf.putShort(port.toShort())
        buf.put(ipv4)
        return buf.array()
    }

    fun encodeNatOaIpv4(ipv4: ByteArray): ByteArray {
        require(ipv4.size == 4) { "IPv4 address must be 4 bytes" }
        val buf = ByteBuffer.allocate(8)
        buf.put(IkeConstants.ID_IPV4_ADDR.toByte())
        buf.put(0)
        buf.putShort(0)
        buf.put(ipv4)
        return buf.array()
    }

    fun encodeNotify(protocolId: Int, notifyType: Int, spi: ByteArray = ByteArray(0), data: ByteArray = ByteArray(0)): ByteArray {
        val buf = ByteBuffer.allocate(8 + spi.size + data.size)
        buf.putInt(IkeConstants.DOI_IPSEC)
        buf.put(protocolId.toByte())
        buf.put(spi.size.toByte())
        buf.putShort(notifyType.toShort())
        buf.put(spi)
        buf.put(data)
        return buf.array()
    }

    data class DecodedNotify(
        val protocolId: Int,
        val notifyType: Int,
        val spi: ByteArray,
        val data: ByteArray
    )

    fun decodeNotify(body: ByteArray): DecodedNotify? {
        if (body.size < 8) return null
        val protoId = body[4].toInt() and 0xFF
        val spiSize = body[5].toInt() and 0xFF
        val notifyType = ((body[6].toInt() and 0xFF) shl 8) or (body[7].toInt() and 0xFF)
        if (8 + spiSize > body.size) return null
        val spi = body.copyOfRange(8, 8 + spiSize)
        val data = body.copyOfRange(8 + spiSize, body.size)
        return DecodedNotify(protoId, notifyType, spi, data)
    }

    fun encodeDelete(protocolId: Int, spis: List<ByteArray>): ByteArray {
        val spiSize = spis.firstOrNull()?.size ?: 0
        val buf = ByteBuffer.allocate(8 + spiSize * spis.size)
        buf.putInt(IkeConstants.DOI_IPSEC)
        buf.put(protocolId.toByte())
        buf.put(spiSize.toByte())
        buf.putShort(spis.size.toShort())
        for (spi in spis) {
            buf.put(spi)
        }
        return buf.array()
    }
}
