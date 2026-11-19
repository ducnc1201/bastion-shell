package com.example.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

data class BiometricEnrolledKey(
  val keystoreAlias: String,
  val publicKeyOpenSsh: String,
  val fingerprintSha256: String,
  val isStrongBoxBacked: Boolean,
  val deviceModel: String,
)

/**
 * Generates and signs with hardware-backed non-exportable ECDSA P-256 keys inside
 * Android Keystore (StrongBox / TEE) gated by BiometricPrompt on every SSH sign challenge.
 */
object BiometricKeystoreManager {
  private const val ANDROID_KEYSTORE = "AndroidKeyStore"
  private const val ALIAS_PREFIX = "bastion_bio_ssh_"

  fun isBiometricAvailable(context: Context): Boolean {
    val manager = BiometricManager.from(context)
    return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
      BiometricManager.BIOMETRIC_SUCCESS
  }

  fun generateBiometricSshKey(label: String): BiometricEnrolledKey {
    val alias = "$ALIAS_PREFIX${UUID.randomUUID().toString().replace("-", "").take(16)}"
    var strongBoxUsed = false
    val keyPair = try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        strongBoxUsed = true
        generateInKeystore(alias, useStrongBox = true)
      } else {
        generateInKeystore(alias, useStrongBox = false)
      }
    } catch (_: StrongBoxUnavailableException) {
      strongBoxUsed = false
      generateInKeystore(alias, useStrongBox = false)
    } catch (_: Exception) {
      strongBoxUsed = false
      generateInKeystore(alias, useStrongBox = false)
    }

    val ecPub = keyPair.public as ECPublicKey
    val blob = SshKeyGenerator.encodeEcdsaP256PublicKeyBlob(ecPub)
    val comment = "${label.trim().ifEmpty { "biometric" }}@${Build.MODEL.replace(" ", "_")}"
    val openSsh = SshKeyGenerator.formatOpenSshPublicKey("ecdsa-sha2-nistp256", blob, comment)
    val fp = SshKeyGenerator.computeSha256Fingerprint(blob)
    return BiometricEnrolledKey(
      keystoreAlias = alias,
      publicKeyOpenSsh = openSsh,
      fingerprintSha256 = fp,
      isStrongBoxBacked = strongBoxUsed,
      deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
    )
  }

  fun hasKeyOnThisDevice(alias: String): Boolean {
    if (alias.isBlank()) return false
    return try {
      val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      ks.containsAlias(alias)
    } catch (_: Exception) {
      false
    }
  }

  fun deleteKey(alias: String) {
    if (alias.isBlank()) return
    try {
      val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      if (ks.containsAlias(alias)) {
        ks.deleteEntry(alias)
      }
    } catch (_: Exception) {
      // Ignore deletion errors for already-removed aliases
    }
  }

  fun getPublicKeyBlob(alias: String): ByteArray {
    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    val cert = ks.getCertificate(alias) ?: throw IllegalStateException("Biometric key not found on this device")
    val ecPub = cert.publicKey as ECPublicKey
    return SshKeyGenerator.encodeEcdsaP256PublicKeyBlob(ecPub)
  }

  fun initSignatureForBiometric(alias: String): Signature {
    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    val privateKey = ks.getKey(alias, null) as? java.security.PrivateKey
      ?: throw IllegalStateException("Biometric private key missing on this device")
    return Signature.getInstance("SHA256withECDSA").apply {
      initSign(privateKey)
    }
  }

  suspend fun authenticateAndSign(
    activity: FragmentActivity,
    alias: String,
    dataToSign: ByteArray,
    title: String,
    subtitle: String,
  ): ByteArray = suspendCancellableCoroutine { cont ->
    val executor = ContextCompat.getMainExecutor(activity)
    executor.execute {
      try {
        val signature = initSignatureForBiometric(alias)
        val cryptoObject = BiometricPrompt.CryptoObject(signature)
        val prompt = BiometricPrompt(
          activity,
          executor,
          object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
              try {
                val authedSig = result.cryptoObject?.signature
                  ?: throw IllegalStateException("Biometric CryptoObject missing")
                authedSig.update(dataToSign)
                val derSig = authedSig.sign()
                if (cont.isActive) cont.resume(SshKeyGenerator.wrapSshEcdsaSignatureBlob(derSig))
              } catch (e: Exception) {
                if (cont.isActive) cont.resumeWithException(e)
              }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
              if (cont.isActive) cont.resumeWithException(SecurityException("Biometric cancelled: $errString"))
            }
          },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
          .setTitle(title)
          .setSubtitle(subtitle)
          .setNegativeButtonText("Cancel")
          .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
          .build()
        prompt.authenticate(info, cryptoObject)
      } catch (e: Exception) {
        if (cont.isActive) cont.resumeWithException(e)
      }
    }
  }

  suspend fun authenticateCipher(
    activity: FragmentActivity,
    cipher: javax.crypto.Cipher,
    title: String,
    subtitle: String,
  ): javax.crypto.Cipher = suspendCancellableCoroutine { cont ->
    val executor = ContextCompat.getMainExecutor(activity)
    executor.execute {
      try {
        val cryptoObject = BiometricPrompt.CryptoObject(cipher)
        val prompt = BiometricPrompt(
          activity,
          executor,
          object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
              val authedCipher = result.cryptoObject?.cipher
              if (authedCipher != null && cont.isActive) {
                cont.resume(authedCipher)
              } else if (cont.isActive) {
                cont.resumeWithException(IllegalStateException("Authenticated cipher unavailable"))
              }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
              if (cont.isActive) cont.resumeWithException(SecurityException("Biometric cancelled: $errString"))
            }
          },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
          .setTitle(title)
          .setSubtitle(subtitle)
          .setNegativeButtonText("Use Passphrase")
          .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
          .build()
        prompt.authenticate(info, cryptoObject)
      } catch (e: Exception) {
        if (cont.isActive) cont.resumeWithException(e)
      }
    }
  }

  private fun generateInKeystore(alias: String, useStrongBox: Boolean): java.security.KeyPair {
    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
    val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .setUserAuthenticationRequired(true)

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    }
    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setIsStrongBoxBacked(true)
    }
    kpg.initialize(builder.build())
    return kpg.generateKeyPair()
  }
}
