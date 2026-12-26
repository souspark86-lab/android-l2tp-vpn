package com.l2tpvpn.client.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.l2tpvpn.client.protocol.VpnProfile
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Persists VPN profiles (including PSK and user passwords) encrypted via Android Keystore AES-256-GCM.
 */
class ProfileStorage(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadProfiles(): List<VpnProfile> {
        val raw = prefs.getString(KEY_PROFILES_ENC, null) ?: return emptyList()
        return runCatching {
            val json = decryptString(raw)
            val arr = JSONArray(json)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val dnsArr = obj.optJSONArray("dnsServers")
                    val dnsList = buildList {
                        if (dnsArr != null) {
                            for (j in 0 until dnsArr.length()) {
                                val d = dnsArr.optString(j).trim()
                                if (d.isNotEmpty()) add(d)
                            }
                        }
                    }
                    add(
                        VpnProfile(
                            id = obj.getString("id"),
                            name = obj.getString("name"),
                            serverAddress = obj.getString("serverAddress"),
                            psk = obj.getString("psk"),
                            username = obj.getString("username"),
                            password = obj.getString("password"),
                            dnsServers = dnsList,
                            mtu = obj.optInt("mtu", VpnProfile.DEFAULT_MTU),
                            debugLogging = obj.optBoolean("debugLogging", false)
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun saveProfiles(profiles: List<VpnProfile>) {
        val arr = JSONArray()
        for (p in profiles) {
            val obj = JSONObject().apply {
                put("id", p.id)
                put("name", p.name)
                put("serverAddress", p.serverAddress)
                put("psk", p.psk)
                put("username", p.username)
                put("password", p.password)
                put("dnsServers", JSONArray(p.dnsServers))
                put("mtu", p.mtu)
                put("debugLogging", p.debugLogging)
            }
            arr.put(obj)
        }
        val encrypted = encryptString(arr.toString())
        prefs.edit().putString(KEY_PROFILES_ENC, encrypted).apply()
    }

    fun getSelectedProfileId(): String? = prefs.getString(KEY_SELECTED_ID, null)

    fun setSelectedProfileId(id: String?) {
        prefs.edit().putString(KEY_SELECTED_ID, id).apply()
    }

    fun findById(id: String?): VpnProfile? {
        if (id == null) return null
        return loadProfiles().firstOrNull { it.id == id }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun encryptString(plaintext: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decryptString(encoded: String): String {
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        val ivLen = combined[0].toInt() and 0xFF
        val iv = combined.copyOfRange(1, 1 + ivLen)
        val ciphertext = combined.copyOfRange(1 + ivLen, combined.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        val plain = cipher.doFinal(ciphertext)
        return String(plain, Charsets.UTF_8)
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "l2tp_vpn_profiles_master_key"
        private const val PREFS_NAME = "l2tp_vpn_secure_prefs"
        private const val KEY_PROFILES_ENC = "profiles_enc_v1"
        private const val KEY_SELECTED_ID = "selected_profile_id"
    }
}
