package com.l2tpvpn.client.protocol

import com.l2tpvpn.client.protocol.crypto.CryptoUtils
import com.l2tpvpn.client.protocol.crypto.DhGroup
import com.l2tpvpn.client.protocol.crypto.MsChapV2
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoAndMsChapV2Test {

    @Test
    fun testMd4Rfc1320Vectors() {
        assertEquals("31d6cfe0d16ae931b73c59d7e0c089c0", CryptoUtils.hex(CryptoUtils.md4("".toByteArray())))
        assertEquals("bde52cb31de33e46245e05fbdbd6fb24", CryptoUtils.hex(CryptoUtils.md4("a".toByteArray())))
        assertEquals("a448017aaf21d8525fc10ae87aa6729d", CryptoUtils.hex(CryptoUtils.md4("abc".toByteArray())))
        assertEquals("d9130a8164549fe818874806e1c7014b", CryptoUtils.hex(CryptoUtils.md4("message digest".toByteArray())))
        assertEquals(
            "d79e1c308aa5bbcdeea8ed63df412da9",
            CryptoUtils.hex(CryptoUtils.md4("abcdefghijklmnopqrstuvwxyz".toByteArray()))
        )
    }

    /**
     * Official RFC 2759 Section 9.2 MS-CHAPv2 test vector.
     */
    @Test
    fun testMsChapV2Rfc2759Vector() {
        val userName = "User"
        val password = "clientPass"
        val authChallenge = CryptoUtils.fromHex("5B5D7C7D7B3F2F3E3C2C602132262628")
        val peerChallenge = CryptoUtils.fromHex("21402324255E262A28295F2B3A337C7E")

        val expectedChallengeHash = CryptoUtils.fromHex("D02E4386BCE91226")
        val expectedNtResponse = CryptoUtils.fromHex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
        val expectedAuthResponse = "S=407A5589115FD0D6209F510FE9C04566932CDA56"

        val actualChallenge = MsChapV2.challengeHash(peerChallenge, authChallenge, userName)
        assertArrayEquals(expectedChallengeHash, actualChallenge)

        val actualNtResponse = MsChapV2.generateNtResponse(authChallenge, peerChallenge, userName, password)
        assertArrayEquals(expectedNtResponse, actualNtResponse)

        val actualAuthResponse = MsChapV2.generateAuthenticatorResponse(
            password = password,
            ntResponse = actualNtResponse,
            peerChallenge = peerChallenge,
            authenticatorChallenge = authChallenge,
            userName = userName
        )
        assertEquals(expectedAuthResponse, actualAuthResponse)
        assertTrue(
            MsChapV2.verifyAuthenticatorResponse(
                password = password,
                ntResponse = actualNtResponse,
                peerChallenge = peerChallenge,
                authenticatorChallenge = authChallenge,
                userName = userName,
                receivedMessage = "$expectedAuthResponse M=Welcome"
            )
        )
    }

    @Test
    fun testDiffieHellmanGroups() {
        for (group in listOf(DhGroup.MODP_1024, DhGroup.MODP_1536, DhGroup.MODP_2048)) {
            val (privA, pubA) = group.generateKeyPair()
            val (privB, pubB) = group.generateKeyPair()
            assertEquals(group.byteLength, pubA.size)
            assertEquals(group.byteLength, pubB.size)
            val secretA = group.computeSharedSecret(privA, pubB)
            val secretB = group.computeSharedSecret(privB, pubA)
            assertEquals(group.byteLength, secretA.size)
            assertArrayEquals(secretA, secretB)
        }
    }
}
