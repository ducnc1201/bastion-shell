package com.example.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class EncryptedBlob(
  val ciphertextBase64: String,
  val ivBase64: String,
)

data class VaultInitMaterial(
  val saltBase64: String,
  val iterations: Long,
  val verifierCiphertext: String,
  val verifierIv: String,
  val masterKeyBytes: ByteArray,
)

/**
 * Zero-knowledge client-side E2EE Vault Crypto Engine.
 * Derives a 256-bit Master Key from the user's Master Passphrase via PBKDF2-HMAC-SHA256,
 * encrypts/decrypts all sensitive records with AES-256-GCM, and optionally wraps the
 * Master Key in an Android Keystore Biometric-bound AES key for quick unlock.
 */
class VaultCryptoManager {
  private val random = SecureRandom()

  @Volatile
  private var unlockedKeyBytes: ByteArray? = null

  private val _isUnlocked = MutableStateFlow(false)
  val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

  fun createNewVaultMaterial(passphrase: String): VaultInitMaterial {
    val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
    val derived = deriveKey(passphrase, salt, DEFAULT_ITERATIONS)
    val verifierBlob = encryptWithRawKey(VERIFIER_PLAINTEXT, derived)
    return VaultInitMaterial(
      saltBase64 = Base64.encodeToString(salt, Base64.NO_WRAP),
      iterations = DEFAULT_ITERATIONS.toLong(),
      verifierCiphertext = verifierBlob.ciphertextBase64,
      verifierIv = verifierBlob.ivBase64,
      masterKeyBytes = derived,
    )
  }

  fun unlockWithPassphrase(
    passphrase: String,
    saltBase64: String,
    iterations: Int,
    verifierCiphertext: String,
    verifierIv: String,
  ): Boolean {
    return try {
      val salt = Base64.decode(saltBase64, Base64.DEFAULT)
      val candidate = deriveKey(passphrase, salt, iterations.coerceIn(100_000, 1_000_000))
      val decrypted = decryptWithRawKey(verifierCiphertext, verifierIv, candidate)
      if (decrypted == VERIFIER_PLAINTEXT) {
        setUnlockedKey(candidate)
        true
      } else {
        Arrays.fill(candidate, 0.toByte())
        false
      }
    } catch (_: Exception) {
      false
    }
  }

  fun setUnlockedKey(keyBytes: ByteArray) {
    lock()
    unlockedKeyBytes = keyBytes.copyOf()
    _isUnlocked.value = true
  }

  fun copyUnlockedKeyBytes(): ByteArray? = unlockedKeyBytes?.copyOf()

  fun lock() {
    unlockedKeyBytes?.let { Arrays.fill(it, 0.toByte()) }
    unlockedKeyBytes = null
    _isUnlocked.value = false
  }

  fun encryptString(plaintext: String): EncryptedBlob {
    val key = unlockedKeyBytes ?: throw IllegalStateException("Vault is locked")
    return encryptWithRawKey(plaintext, key)
  }

  fun decryptString(ciphertextBase64: String, ivBase64: String): String {
    if (ciphertextBase64.isBlank() || ivBase64.isBlank()) return ""
    val key = unlockedKeyBytes ?: throw IllegalStateException("Vault is locked")
    return decryptWithRawKey(ciphertextBase64, ivBase64, key)
  }

  fun encryptWithRawKey(plaintext: String, rawKey: ByteArray): EncryptedBlob {
    val iv = ByteArray(GCM_IV_BYTES).also { random.nextBytes(it) }
    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
    val secretKey = SecretKeySpec(rawKey, "AES")
    cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
    val ciphertext = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
    return EncryptedBlob(
      ciphertextBase64 = Base64.encodeToString(ciphertext, Base64.NO_WRAP),
      ivBase64 = Base64.encodeToString(iv, Base64.NO_WRAP),
    )
  }

  fun decryptWithRawKey(ciphertextBase64: String, ivBase64: String, rawKey: ByteArray): String {
    val iv = Base64.decode(ivBase64, Base64.DEFAULT)
    val ciphertext = Base64.decode(ciphertextBase64, Base64.DEFAULT)
    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
    val secretKey = SecretKeySpec(rawKey, "AES")
    cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
    val plaintext = cipher.doFinal(ciphertext)
    return String(plaintext, StandardCharsets.UTF_8)
  }

  // --- Android Keystore Biometric Quick-Unlock Wrapper ---

  fun createBiometricWrapCipher(): Cipher {
    val key = getOrCreateBiometricWrapKey()
    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher
  }

  fun createBiometricUnwrapCipher(ivBase64: String): Cipher {
    val key = getBiometricWrapKey() ?: throw IllegalStateException("Biometric quick-unlock key missing")
    val iv = Base64.decode(ivBase64, Base64.DEFAULT)
    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
    return cipher
  }

  fun wrapCurrentMasterKey(authenticatedCipher: Cipher): EncryptedBlob {
    val rawKey = unlockedKeyBytes ?: throw IllegalStateException("Vault must be unlocked to enable biometric unlock")
    val wrapped = authenticatedCipher.doFinal(rawKey)
    return EncryptedBlob(
      ciphertextBase64 = Base64.encodeToString(wrapped, Base64.NO_WRAP),
      ivBase64 = Base64.encodeToString(authenticatedCipher.iv, Base64.NO_WRAP),
    )
  }

  fun unwrapAndUnlockMasterKey(
    authenticatedCipher: Cipher,
    wrappedCiphertextBase64: String,
    verifierCiphertext: String,
    verifierIv: String,
  ): Boolean {
    return try {
      val wrappedBytes = Base64.decode(wrappedCiphertextBase64, Base64.DEFAULT)
      val rawKey = authenticatedCipher.doFinal(wrappedBytes)
      val check = decryptWithRawKey(verifierCiphertext, verifierIv, rawKey)
      if (check == VERIFIER_PLAINTEXT) {
        setUnlockedKey(rawKey)
        true
      } else {
        Arrays.fill(rawKey, 0.toByte())
        false
      }
    } catch (_: Exception) {
      false
    }
  }

  private fun getBiometricWrapKey(): SecretKey? {
    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    return ks.getKey(BIOMETRIC_WRAP_ALIAS, null) as? SecretKey
  }

  private fun getOrCreateBiometricWrapKey(): SecretKey {
    getBiometricWrapKey()?.let { return it }
    val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    val builder = KeyGenParameterSpec.Builder(
      BIOMETRIC_WRAP_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    }
    keyGenerator.init(builder.build())
    return keyGenerator.generateKey()
  }

  private fun deriveKey(passphrase: String, salt: ByteArray, iterations: Int): ByteArray {
    val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    val chars = passphrase.toCharArray()
    val spec = PBEKeySpec(chars, salt, iterations, 256)
    return try {
      factory.generateSecret(spec).encoded
    } finally {
      Arrays.fill(chars, '\u0000')
      spec.clearPassword()
    }
  }

  companion object {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val BIOMETRIC_WRAP_ALIAS = "bastion_vault_biometric_wrap_v1"
    private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val VERIFIER_PLAINTEXT = "BASTION_SHELL_VAULT_VERIFIER_V1"
    private const val SALT_BYTES = 16
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128
    const val DEFAULT_ITERATIONS = 310_000
  }
}
