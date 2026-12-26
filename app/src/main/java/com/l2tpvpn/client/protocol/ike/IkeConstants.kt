package com.l2tpvpn.client.protocol.ike

import com.l2tpvpn.client.protocol.crypto.CryptoUtils

object IkeConstants {
    const val IKE_PORT = 500
    const val NAT_T_PORT = 4500
    const val L2TP_PORT = 1701

    const val VERSION_1_0 = 0x10
    const val DOI_IPSEC = 1
    const val SIT_IDENTITY_ONLY = 1

    // Exchange types
    const val EXCHANGE_MAIN_MODE = 2
    const val EXCHANGE_INFORMATIONAL = 5
    const val EXCHANGE_QUICK_MODE = 32

    // Flags
    const val FLAG_ENCRYPTION = 0x01
    const val FLAG_COMMIT = 0x02

    // Payload types
    const val PAYLOAD_NONE = 0
    const val PAYLOAD_SA = 1
    const val PAYLOAD_PROPOSAL = 2
    const val PAYLOAD_TRANSFORM = 3
    const val PAYLOAD_KE = 4
    const val PAYLOAD_ID = 5
    const val PAYLOAD_CERT = 6
    const val PAYLOAD_CR = 7
    const val PAYLOAD_HASH = 8
    const val PAYLOAD_SIG = 9
    const val PAYLOAD_NONCE = 10
    const val PAYLOAD_NOTIFY = 11
    const val PAYLOAD_DELETE = 12
    const val PAYLOAD_VENDOR_ID = 13
    const val PAYLOAD_NAT_D_RFC3947 = 20
    const val PAYLOAD_NAT_OA_RFC3947 = 21
    const val PAYLOAD_NAT_D_DRAFT02 = 130
    const val PAYLOAD_NAT_OA_DRAFT02 = 131

    // Protocol IDs
    const val PROTO_ISAKMP = 1
    const val PROTO_IPSEC_ESP = 3

    // IKE Phase 1 Transform ID
    const val TRANSFORM_KEY_IKE = 1

    // ESP Transform IDs (RFC 2407 / RFC 3602)
    const val ESP_3DES = 3
    const val ESP_AES = 12

    // IKE Phase 1 Attribute Types
    const val IKE_ATTR_ENCRYPTION = 1
    const val IKE_ATTR_HASH = 2
    const val IKE_ATTR_AUTH_METHOD = 3
    const val IKE_ATTR_GROUP_DESC = 4
    const val IKE_ATTR_LIFE_TYPE = 11
    const val IKE_ATTR_LIFE_DURATION = 12
    const val IKE_ATTR_KEY_LENGTH = 14

    // IKE Phase 1 Encryption IDs
    const val IKE_ENC_3DES_CBC = 5
    const val IKE_ENC_AES_CBC = 7

    // IKE Phase 1 Hash IDs
    const val IKE_HASH_SHA1 = 2
    const val IKE_HASH_SHA256 = 4
    const val IKE_HASH_SHA384 = 5
    const val IKE_HASH_SHA512 = 6

    // IKE Phase 1 Auth Method
    const val IKE_AUTH_PSK = 1

    // Life Type
    const val LIFE_TYPE_SECONDS = 1

    // IPsec Phase 2 Attribute Types (RFC 2407)
    const val IPSEC_ATTR_LIFE_TYPE = 1
    const val IPSEC_ATTR_LIFE_DURATION = 2
    const val IPSEC_ATTR_GROUP_DESC = 3
    const val IPSEC_ATTR_ENCAP_MODE = 4
    const val IPSEC_ATTR_AUTH_ALGO = 5
    const val IPSEC_ATTR_KEY_LENGTH = 6

    // IPsec Encapsulation Modes
    const val ENCAP_TUNNEL = 1
    const val ENCAP_TRANSPORT = 2
    const val ENCAP_UDP_TUNNEL_RFC3947 = 3
    const val ENCAP_UDP_TRANSPORT_RFC3947 = 4
    const val ENCAP_UDP_TUNNEL_DRAFT02 = 61443
    const val ENCAP_UDP_TRANSPORT_DRAFT02 = 61444

    // IPsec Auth Algorithms (RFC 2407 / RFC 4868)
    const val IPSEC_AUTH_HMAC_SHA1_96 = 2
    const val IPSEC_AUTH_HMAC_SHA256_128 = 5
    const val IPSEC_AUTH_HMAC_SHA384_192 = 6
    const val IPSEC_AUTH_HMAC_SHA512_256 = 7

    // ID Types
    const val ID_IPV4_ADDR = 1

    // Notify Message Types
    const val NOTIFY_NO_PROPOSAL_CHOSEN = 14
    const val NOTIFY_AUTHENTICATION_FAILED = 24
    const val NOTIFY_RESPONDER_LIFETIME = 24576
    const val NOTIFY_INITIAL_CONTACT = 24578
    const val NOTIFY_DPD_R_U_THERE = 36136
    const val NOTIFY_DPD_R_U_THERE_ACK = 36137

    // Standard Vendor IDs
    val VID_RFC3947_NATT = CryptoUtils.fromHex("4a131c81070358455c5728f20e95452f")
    val VID_DRAFT02_NATT = CryptoUtils.fromHex("90cb80913ebb696e086381b5ec427b1f")
    val VID_DRAFT02_ALT_NATT = CryptoUtils.fromHex("7d9419a65310ca6f2c179d9215529d56")
    val VID_DPD = CryptoUtils.fromHex("afcad71368a1f1c96b8696fc77570100")

    val NON_ESP_MARKER = byteArrayOf(0, 0, 0, 0)
}

enum class IkeHashAlgo(val id: Int, val digestLen: Int, val digestName: String, val hmacName: String) {
    SHA1(IkeConstants.IKE_HASH_SHA1, 20, "SHA-1", "HmacSHA1"),
    SHA256(IkeConstants.IKE_HASH_SHA256, 32, "SHA-256", "HmacSHA256"),
    SHA384(IkeConstants.IKE_HASH_SHA384, 48, "SHA-384", "HmacSHA384"),
    SHA512(IkeConstants.IKE_HASH_SHA512, 64, "SHA-512", "HmacSHA512");

    fun hash(vararg chunks: ByteArray): ByteArray = when (this) {
        SHA1 -> CryptoUtils.sha1(*chunks)
        SHA256 -> CryptoUtils.sha256(*chunks)
        SHA384 -> CryptoUtils.sha384(*chunks)
        SHA512 -> CryptoUtils.sha512(*chunks)
    }

    fun prf(key: ByteArray, vararg chunks: ByteArray): ByteArray = CryptoUtils.hmac(hmacName, key, *chunks)

    companion object {
        fun fromId(id: Int): IkeHashAlgo? = entries.firstOrNull { it.id == id }
    }
}

enum class IkeEncAlgo(val id: Int, val keyLenBytes: Int, val blockSize: Int, val label: String) {
    AES_256_CBC(IkeConstants.IKE_ENC_AES_CBC, 32, 16, "AES-256-CBC"),
    AES_128_CBC(IkeConstants.IKE_ENC_AES_CBC, 16, 16, "AES-128-CBC"),
    TRIPLE_DES_CBC(IkeConstants.IKE_ENC_3DES_CBC, 24, 8, "3DES-CBC");

    fun encrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray): ByteArray = when (this) {
        AES_256_CBC, AES_128_CBC -> CryptoUtils.aesCbcEncrypt(key, iv, plaintext)
        TRIPLE_DES_CBC -> CryptoUtils.tripleDesCbcEncrypt(key, iv, plaintext)
    }

    fun decrypt(key: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray = when (this) {
        AES_256_CBC, AES_128_CBC -> CryptoUtils.aesCbcDecrypt(key, iv, ciphertext)
        TRIPLE_DES_CBC -> CryptoUtils.tripleDesCbcDecrypt(key, iv, ciphertext)
    }

    companion object {
        fun fromTransform(encId: Int, keyBits: Int?): IkeEncAlgo? = when (encId) {
            IkeConstants.IKE_ENC_AES_CBC -> when (keyBits) {
                256 -> AES_256_CBC
                128, null -> AES_128_CBC
                else -> null
            }
            IkeConstants.IKE_ENC_3DES_CBC -> TRIPLE_DES_CBC
            else -> null
        }
    }
}

enum class EspEncAlgo(val transformId: Int, val keyLenBytes: Int, val blockSize: Int, val label: String) {
    AES_256_CBC(IkeConstants.ESP_AES, 32, 16, "ESP-AES-256"),
    AES_128_CBC(IkeConstants.ESP_AES, 16, 16, "ESP-AES-128"),
    TRIPLE_DES_CBC(IkeConstants.ESP_3DES, 24, 8, "ESP-3DES");

    fun encrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray): ByteArray = when (this) {
        AES_256_CBC, AES_128_CBC -> CryptoUtils.aesCbcEncrypt(key, iv, plaintext)
        TRIPLE_DES_CBC -> CryptoUtils.tripleDesCbcEncrypt(key, iv, plaintext)
    }

    fun decrypt(key: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray = when (this) {
        AES_256_CBC, AES_128_CBC -> CryptoUtils.aesCbcDecrypt(key, iv, ciphertext)
        TRIPLE_DES_CBC -> CryptoUtils.tripleDesCbcDecrypt(key, iv, ciphertext)
    }

    companion object {
        fun fromTransform(transformId: Int, keyBits: Int?): EspEncAlgo? = when (transformId) {
            IkeConstants.ESP_AES -> when (keyBits) {
                256 -> AES_256_CBC
                128, null -> AES_128_CBC
                else -> null
            }
            IkeConstants.ESP_3DES -> TRIPLE_DES_CBC
            else -> null
        }
    }
}

enum class EspAuthAlgo(val id: Int, val keyLenBytes: Int, val icvLenBytes: Int, val hmacName: String, val label: String) {
    HMAC_SHA1_96(IkeConstants.IPSEC_AUTH_HMAC_SHA1_96, 20, 12, "HmacSHA1", "HMAC-SHA1-96"),
    HMAC_SHA256_128(IkeConstants.IPSEC_AUTH_HMAC_SHA256_128, 32, 16, "HmacSHA256", "HMAC-SHA256-128"),
    HMAC_SHA384_192(IkeConstants.IPSEC_AUTH_HMAC_SHA384_192, 48, 24, "HmacSHA384", "HMAC-SHA384-192"),
    HMAC_SHA512_256(IkeConstants.IPSEC_AUTH_HMAC_SHA512_256, 64, 32, "HmacSHA512", "HMAC-SHA512-256");

    fun computeIcv(key: ByteArray, data: ByteArray, offset: Int = 0, length: Int = data.size - offset): ByteArray {
        val slice = if (offset == 0 && length == data.size) data else data.copyOfRange(offset, offset + length)
        return CryptoUtils.hmac(hmacName, key, slice).copyOf(icvLenBytes)
    }

    companion object {
        fun fromId(id: Int): EspAuthAlgo? = entries.firstOrNull { it.id == id }
    }
}
