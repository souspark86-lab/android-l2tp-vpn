package com.l2tpvpn.client.protocol.crypto

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoUtils {
    val secureRandom = SecureRandom()

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also { secureRandom.nextBytes(it) }

    fun md5(vararg chunks: ByteArray): ByteArray = digest("MD5", chunks)
    fun sha1(vararg chunks: ByteArray): ByteArray = digest("SHA-1", chunks)
    fun sha256(vararg chunks: ByteArray): ByteArray = digest("SHA-256", chunks)
    fun sha384(vararg chunks: ByteArray): ByteArray = digest("SHA-384", chunks)
    fun sha512(vararg chunks: ByteArray): ByteArray = digest("SHA-512", chunks)

    private fun digest(algorithm: String, chunks: Array<out ByteArray>): ByteArray {
        val md = MessageDigest.getInstance(algorithm)
        for (chunk in chunks) {
            md.update(chunk)
        }
        return md.digest()
    }

    fun hmac(algorithm: String, key: ByteArray, vararg chunks: ByteArray): ByteArray {
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(key, algorithm))
        for (chunk in chunks) {
            mac.update(chunk)
        }
        return mac.doFinal()
    }

    fun hmacSha1(key: ByteArray, vararg chunks: ByteArray): ByteArray = hmac("HmacSHA1", key, *chunks)
    fun hmacSha256(key: ByteArray, vararg chunks: ByteArray): ByteArray = hmac("HmacSHA256", key, *chunks)
    fun hmacSha384(key: ByteArray, vararg chunks: ByteArray): ByteArray = hmac("HmacSHA384", key, *chunks)
    fun hmacSha512(key: ByteArray, vararg chunks: ByteArray): ByteArray = hmac("HmacSHA512", key, *chunks)

    fun aesCbcEncrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(plaintext)
    }

    fun aesCbcDecrypt(key: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(ciphertext)
    }

    fun tripleDesCbcEncrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "DESede"), IvParameterSpec(iv))
        return cipher.doFinal(plaintext)
    }

    fun tripleDesCbcDecrypt(key: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "DESede"), IvParameterSpec(iv))
        return cipher.doFinal(ciphertext)
    }

    fun desEcbEncrypt(key7: ByteArray, block8: ByteArray): ByteArray {
        require(key7.size == 7) { "DES raw key must be 7 bytes" }
        require(block8.size == 8) { "DES block must be 8 bytes" }
        val key8 = expandDesKey7To8(key7)
        val cipher = Cipher.getInstance("DES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key8, "DES"))
        return cipher.doFinal(block8)
    }

    /**
     * Expands a 56-bit (7-byte) key into a 64-bit (8-byte) DES key with odd parity bits,
     * per RFC 2759 Section 8.6.
     */
    fun expandDesKey7To8(k: ByteArray): ByteArray {
        val out = ByteArray(8)
        out[0] = (k[0].toInt() and 0xFE).toByte()
        out[1] = (((k[0].toInt() and 0x01) shl 7) or ((k[1].toInt() and 0xFC) ushr 1)).toByte()
        out[2] = (((k[1].toInt() and 0x03) shl 6) or ((k[2].toInt() and 0xF8) ushr 2)).toByte()
        out[3] = (((k[2].toInt() and 0x07) shl 5) or ((k[3].toInt() and 0xF0) ushr 3)).toByte()
        out[4] = (((k[3].toInt() and 0x0F) shl 4) or ((k[4].toInt() and 0xE0) ushr 4)).toByte()
        out[5] = (((k[4].toInt() and 0x1F) shl 3) or ((k[5].toInt() and 0xC0) ushr 5)).toByte()
        out[6] = (((k[5].toInt() and 0x3F) shl 2) or ((k[6].toInt() and 0x80) ushr 6)).toByte()
        out[7] = ((k[6].toInt() and 0x7F) shl 1).toByte()
        for (i in 0 until 8) {
            val v = out[i].toInt() and 0xFE
            if (Integer.bitCount(v) % 2 == 0) {
                out[i] = (v or 1).toByte()
            } else {
                out[i] = v.toByte()
            }
        }
        return out
    }

    /**
     * Pure Kotlin RFC 1320 MD4 implementation (required for MS-CHAPv2 NT password hash).
     */
    fun md4(input: ByteArray): ByteArray {
        val bitLen = input.size.toLong() * 8L
        val padLen = ((56 - (input.size + 1) % 64) + 64) % 64
        val padded = ByteArray(input.size + 1 + padLen + 8)
        System.arraycopy(input, 0, padded, 0, input.size)
        padded[input.size] = 0x80.toByte()
        for (i in 0 until 8) {
            padded[padded.size - 8 + i] = ((bitLen ushr (8 * i)) and 0xFF).toByte()
        }

        var a = 0x67452301
        var b = 0xEFCDAB89.toInt()
        var c = 0x98BADCFE.toInt()
        var d = 0x10325476

        val x = IntArray(16)
        var offset = 0
        while (offset < padded.size) {
            for (i in 0 until 16) {
                val j = offset + i * 4
                x[i] = (padded[j].toInt() and 0xFF) or
                    ((padded[j + 1].toInt() and 0xFF) shl 8) or
                    ((padded[j + 2].toInt() and 0xFF) shl 16) or
                    ((padded[j + 3].toInt() and 0xFF) shl 24)
            }

            val aa = a
            val bb = b
            val cc = c
            val dd = d

            // Round 1
            val s1 = intArrayOf(3, 7, 11, 19)
            for (i in 0 until 16 step 4) {
                a = Integer.rotateLeft(a + ((b and c) or (b.inv() and d)) + x[i], s1[0])
                d = Integer.rotateLeft(d + ((a and b) or (a.inv() and c)) + x[i + 1], s1[1])
                c = Integer.rotateLeft(c + ((d and a) or (d.inv() and b)) + x[i + 2], s1[2])
                b = Integer.rotateLeft(b + ((c and d) or (c.inv() and a)) + x[i + 3], s1[3])
            }

            // Round 2
            val s2 = intArrayOf(3, 5, 9, 13)
            for (i in 0 until 4) {
                a = Integer.rotateLeft(a + ((b and c) or (b and d) or (c and d)) + x[i] + 0x5A827999, s2[0])
                d = Integer.rotateLeft(d + ((a and b) or (a and c) or (b and c)) + x[i + 4] + 0x5A827999, s2[1])
                c = Integer.rotateLeft(c + ((d and a) or (d and b) or (a and b)) + x[i + 8] + 0x5A827999, s2[2])
                b = Integer.rotateLeft(b + ((c and d) or (c and a) or (d and a)) + x[i + 12] + 0x5A827999, s2[3])
            }

            // Round 3
            val s3 = intArrayOf(3, 9, 11, 15)
            val idx3 = intArrayOf(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
            for (i in 0 until 16 step 4) {
                a = Integer.rotateLeft(a + (b xor c xor d) + x[idx3[i]] + 0x6ED9EBA1, s3[0])
                d = Integer.rotateLeft(d + (a xor b xor c) + x[idx3[i + 1]] + 0x6ED9EBA1, s3[1])
                c = Integer.rotateLeft(c + (d xor a xor b) + x[idx3[i + 2]] + 0x6ED9EBA1, s3[2])
                b = Integer.rotateLeft(b + (c xor d xor a) + x[idx3[i + 3]] + 0x6ED9EBA1, s3[3])
            }

            a += aa
            b += bb
            c += cc
            d += dd
            offset += 64
        }

        val out = ByteArray(16)
        val state = intArrayOf(a, b, c, d)
        for (i in 0 until 4) {
            out[i * 4] = (state[i] and 0xFF).toByte()
            out[i * 4 + 1] = ((state[i] ushr 8) and 0xFF).toByte()
            out[i * 4 + 2] = ((state[i] ushr 16) and 0xFF).toByte()
            out[i * 4 + 3] = ((state[i] ushr 24) and 0xFF).toByte()
        }
        return out
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    fun toFixedUnsignedBytes(value: BigInteger, length: Int): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(length)
        if (raw.size == length) {
            System.arraycopy(raw, 0, out, 0, length)
        } else if (raw.size > length) {
            // Strip leading 0x00 sign byte(s)
            val srcOffset = raw.size - length
            System.arraycopy(raw, srcOffset, out, 0, length)
        } else {
            // Left-pad with 0x00
            val dstOffset = length - raw.size
            System.arraycopy(raw, 0, out, dstOffset, raw.size)
        }
        return out
    }

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun fromHex(hex: String): ByteArray {
        val clean = hex.replace("\\s+".toRegex(), "")
        require(clean.length % 2 == 0) { "Hex string must have even length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}

enum class DhGroup(val id: Int, val byteLength: Int, val generator: BigInteger, primeHex: String) {
    MODP_1024(
        id = 2,
        byteLength = 128,
        generator = BigInteger.valueOf(2),
        primeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
            "FFFFFFFFFFFFFFFF"
    ),
    MODP_1536(
        id = 5,
        byteLength = 192,
        generator = BigInteger.valueOf(2),
        primeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
            "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"
    ),
    MODP_2048(
        id = 14,
        byteLength = 256,
        generator = BigInteger.valueOf(2),
        primeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
    ),
    MODP_3072(
        id = 15,
        byteLength = 384,
        generator = BigInteger.valueOf(2),
        primeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64" +
            "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
            "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B" +
            "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
            "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31" +
            "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
    );

    val prime: BigInteger = BigInteger(primeHex, 16)

    fun generateKeyPair(): Pair<BigInteger, ByteArray> {
        val privBytes = CryptoUtils.randomBytes(minOf(byteLength, 32))
        val priv = BigInteger(1, privBytes).setBit(privBytes.size * 8 - 1)
        val pub = generator.modPow(priv, prime)
        return priv to CryptoUtils.toFixedUnsignedBytes(pub, byteLength)
    }

    fun computeSharedSecret(privateKey: BigInteger, peerPublicBytes: ByteArray): ByteArray {
        val peerPub = BigInteger(1, peerPublicBytes)
        val shared = peerPub.modPow(privateKey, prime)
        return CryptoUtils.toFixedUnsignedBytes(shared, byteLength)
    }

    companion object {
        fun fromId(id: Int): DhGroup? = entries.firstOrNull { it.id == id }
    }
}
