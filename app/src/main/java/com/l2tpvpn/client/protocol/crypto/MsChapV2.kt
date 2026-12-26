package com.l2tpvpn.client.protocol.crypto

import java.nio.charset.StandardCharsets

/**
 * RFC 2759 MS-CHAPv2 authentication implementation.
 */
object MsChapV2 {
    private val MAGIC1 = "Magic server to client signing constant".toByteArray(StandardCharsets.US_ASCII)
    private val MAGIC2 = "Pad to make it do more than one iteration".toByteArray(StandardCharsets.US_ASCII)

    fun ntPasswordHash(password: String): ByteArray {
        val utf16le = password.toByteArray(StandardCharsets.UTF_16LE)
        return CryptoUtils.md4(utf16le)
    }

    fun hashNtPasswordHash(passwordHash: ByteArray): ByteArray = CryptoUtils.md4(passwordHash)

    fun challengeHash(
        peerChallenge: ByteArray,
        authenticatorChallenge: ByteArray,
        userName: String
    ): ByteArray {
        require(peerChallenge.size == 16) { "Peer challenge must be 16 bytes" }
        require(authenticatorChallenge.size == 16) { "Authenticator challenge must be 16 bytes" }
        // RFC 2759 Section 8.2: strip domain prefix if present (DOMAIN\user -> user)
        val bareUser = userName.substringAfterLast('\\')
        val digest = CryptoUtils.sha1(
            peerChallenge,
            authenticatorChallenge,
            bareUser.toByteArray(StandardCharsets.UTF_8)
        )
        return digest.copyOf(8)
    }

    fun challengeResponse(challenge8: ByteArray, passwordHash16: ByteArray): ByteArray {
        require(challenge8.size == 8) { "Challenge must be 8 bytes" }
        require(passwordHash16.size == 16) { "Password hash must be 16 bytes" }
        val zPasswordHash = ByteArray(21)
        System.arraycopy(passwordHash16, 0, zPasswordHash, 0, 16)

        val out = ByteArray(24)
        System.arraycopy(CryptoUtils.desEcbEncrypt(zPasswordHash.copyOfRange(0, 7), challenge8), 0, out, 0, 8)
        System.arraycopy(CryptoUtils.desEcbEncrypt(zPasswordHash.copyOfRange(7, 14), challenge8), 0, out, 8, 8)
        System.arraycopy(CryptoUtils.desEcbEncrypt(zPasswordHash.copyOfRange(14, 21), challenge8), 0, out, 16, 8)
        return out
    }

    fun generateNtResponse(
        authenticatorChallenge: ByteArray,
        peerChallenge: ByteArray,
        userName: String,
        password: String
    ): ByteArray {
        val challenge = challengeHash(peerChallenge, authenticatorChallenge, userName)
        val passwordHash = ntPasswordHash(password)
        return challengeResponse(challenge, passwordHash)
    }

    fun generateAuthenticatorResponse(
        password: String,
        ntResponse: ByteArray,
        peerChallenge: ByteArray,
        authenticatorChallenge: ByteArray,
        userName: String
    ): String {
        val passwordHash = ntPasswordHash(password)
        val passwordHashHash = hashNtPasswordHash(passwordHash)
        val digest1 = CryptoUtils.sha1(passwordHashHash, ntResponse, MAGIC1)
        val challenge = challengeHash(peerChallenge, authenticatorChallenge, userName)
        val digest2 = CryptoUtils.sha1(digest1, challenge, MAGIC2)
        return "S=" + CryptoUtils.hex(digest2).uppercase()
    }

    fun verifyAuthenticatorResponse(
        password: String,
        ntResponse: ByteArray,
        peerChallenge: ByteArray,
        authenticatorChallenge: ByteArray,
        userName: String,
        receivedMessage: String
    ): Boolean {
        val expected = generateAuthenticatorResponse(
            password = password,
            ntResponse = ntResponse,
            peerChallenge = peerChallenge,
            authenticatorChallenge = authenticatorChallenge,
            userName = userName
        )
        // Server message may be "S=<40 hex>" or "S=<40 hex> M=..."
        val token = receivedMessage.trim().split(" ").firstOrNull().orEmpty()
        return token.equals(expected, ignoreCase = true)
    }
}
