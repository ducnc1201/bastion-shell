package com.example.crypto

import android.util.Base64
import com.example.data.model.KeyType
import com.jcraft.jsch.JSch
import com.jcraft.jsch.KeyPair as JSchKeyPair
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.util.OpenSSHPrivateKeyUtil
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

data class GeneratedKeyPair(
  val keyType: KeyType,
  val privateKeyOpenSshPem: String,
  val publicKeyOpenSsh: String,
  val fingerprintSha256: String,
)

data class ImportedKeyPair(
  val keyType: KeyType,
  val privateKeyPem: String,
  val publicKeyOpenSsh: String,
  val fingerprintSha256: String,
)

object SshKeyGenerator {
  private val secureRandom = SecureRandom()

  fun generateLocalKeyPair(keyType: KeyType, comment: String = "bastion-shell"): GeneratedKeyPair {
    val cleanComment = comment.trim().ifEmpty { "bastion-shell" }.replace(Regex("\\s+"), "_")
    return when (keyType) {
      KeyType.ED25519 -> generateEd25519(cleanComment)
      KeyType.ECDSA_P256 -> generateEcdsaP256(cleanComment)
      KeyType.RSA_4096 -> generateRsa(4096, cleanComment)
      else -> throw IllegalArgumentException("Use hardware enrollment for $keyType")
    }
  }

  private fun generateEd25519(comment: String): GeneratedKeyPair {
    val gen = Ed25519KeyPairGenerator()
    gen.init(Ed25519KeyGenerationParameters(secureRandom))
    val pair = gen.generateKeyPair()
    val privParams = pair.private as Ed25519PrivateKeyParameters
    val pubParams = pair.public as Ed25519PublicKeyParameters

    val rawPriv = OpenSSHPrivateKeyUtil.encodePrivateKey(privParams)
    val rawPub = OpenSSHPublicKeyUtil.encodePublicKey(pubParams)

    val pem = wrapOpenSshPrivatePem(rawPriv)
    val pubLine = "ssh-ed25519 ${Base64.encodeToString(rawPub, Base64.NO_WRAP)} $comment"
    val fingerprint = computeSha256Fingerprint(rawPub)
    return GeneratedKeyPair(KeyType.ED25519, pem, pubLine, fingerprint)
  }

  private fun generateEcdsaP256(comment: String): GeneratedKeyPair {
    val kpg = KeyPairGenerator.getInstance("EC")
    kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
    val kp = kpg.generateKeyPair()
    val privParams = PrivateKeyFactory.createKey(kp.private.encoded)
    val pubParams = PublicKeyFactory.createKey(kp.public.encoded)

    val rawPriv = OpenSSHPrivateKeyUtil.encodePrivateKey(privParams)
    val rawPub = OpenSSHPublicKeyUtil.encodePublicKey(pubParams)

    val pem = wrapOpenSshPrivatePem(rawPriv)
    val pubLine = "ecdsa-sha2-nistp256 ${Base64.encodeToString(rawPub, Base64.NO_WRAP)} $comment"
    val fingerprint = computeSha256Fingerprint(rawPub)
    return GeneratedKeyPair(KeyType.ECDSA_P256, pem, pubLine, fingerprint)
  }

  private fun generateRsa(bits: Int, comment: String): GeneratedKeyPair {
    val kpg = KeyPairGenerator.getInstance("RSA")
    kpg.initialize(bits, secureRandom)
    val kp = kpg.generateKeyPair()
    val privParams = PrivateKeyFactory.createKey(kp.private.encoded)
    val pubParams = PublicKeyFactory.createKey(kp.public.encoded)

    val rawPriv = OpenSSHPrivateKeyUtil.encodePrivateKey(privParams)
    val rawPub = OpenSSHPublicKeyUtil.encodePublicKey(pubParams)

    val pem = wrapOpenSshPrivatePem(rawPriv)
    val pubLine = "ssh-rsa ${Base64.encodeToString(rawPub, Base64.NO_WRAP)} $comment"
    val fingerprint = computeSha256Fingerprint(rawPub)
    return GeneratedKeyPair(KeyType.RSA_4096, pem, pubLine, fingerprint)
  }

  fun parseAndValidateImportedKey(
    privateKeyPem: String,
    passphrase: String = "",
    comment: String = "imported",
  ): ImportedKeyPair {
    val trimmed = privateKeyPem.trim()
    require(trimmed.contains("PRIVATE KEY")) { "Input does not appear to be a valid PEM/OpenSSH private key." }
    val jsch = JSch()
    val kpair = JSchKeyPair.load(jsch, trimmed.toByteArray(StandardCharsets.UTF_8), null)
    try {
      if (kpair.isEncrypted) {
        require(passphrase.isNotEmpty()) { "This private key is encrypted. Enter its passphrase to import." }
        require(kpair.decrypt(passphrase)) { "Incorrect key passphrase." }
      }
      val pubBlob = kpair.publicKeyBlob ?: throw IllegalArgumentException("Could not extract public key blob")
      val typeStr = when (kpair.keyType) {
        JSchKeyPair.ED25519 -> "ssh-ed25519"
        JSchKeyPair.ECDSA -> {
          val algName = readFirstSshString(pubBlob)
          algName.ifBlank { "ecdsa-sha2-nistp256" }
        }
        else -> "ssh-rsa"
      }
      val keyType = when (kpair.keyType) {
        JSchKeyPair.ED25519 -> KeyType.ED25519
        JSchKeyPair.ECDSA -> KeyType.ECDSA_P256
        else -> KeyType.RSA_4096
      }
      val cleanComment = comment.trim().ifEmpty { "imported" }.replace(Regex("\\s+"), "_")
      val pubLine = "$typeStr ${Base64.encodeToString(pubBlob, Base64.NO_WRAP)} $cleanComment"
      val fingerprint = computeSha256Fingerprint(pubBlob)
      return ImportedKeyPair(
        keyType = keyType,
        privateKeyPem = trimmed,
        publicKeyOpenSsh = pubLine,
        fingerprintSha256 = fingerprint,
      )
    } finally {
      kpair.dispose()
    }
  }

  // --- OpenSSH Wire Format Encoding Helpers ---

  fun encodeEcdsaP256PublicKeyBlob(publicKey: ECPublicKey): ByteArray {
    val w = publicKey.w
    val x = toFixedUnsignedBytes(w.affineX.toByteArray(), 32)
    val y = toFixedUnsignedBytes(w.affineY.toByteArray(), 32)
    val uncompressedPoint = ByteArray(65).apply {
      this[0] = 0x04
      System.arraycopy(x, 0, this, 1, 32)
      System.arraycopy(y, 0, this, 33, 32)
    }
    val out = ByteArrayOutputStream()
    val dos = DataOutputStream(out)
    writeSshString(dos, "ecdsa-sha2-nistp256")
    writeSshString(dos, "nistp256")
    writeSshBytes(dos, uncompressedPoint)
    return out.toByteArray()
  }

  fun encodeSkEd25519PublicKeyBlob(rawEd25519PubKey32: ByteArray, application: String = "ssh:"): ByteArray {
    require(rawEd25519PubKey32.size == 32) { "Ed25519 public key must be 32 bytes" }
    val out = ByteArrayOutputStream()
    val dos = DataOutputStream(out)
    writeSshString(dos, "sk-ssh-ed25519@openssh.com")
    writeSshBytes(dos, rawEd25519PubKey32)
    writeSshString(dos, application)
    return out.toByteArray()
  }

  fun encodeSkEcdsaP256PublicKeyBlob(uncompressedPoint65: ByteArray, application: String = "ssh:"): ByteArray {
    require(uncompressedPoint65.size == 65 && uncompressedPoint65[0] == 0x04.toByte()) {
      "ECDSA P-256 point must be 65-byte uncompressed format"
    }
    val out = ByteArrayOutputStream()
    val dos = DataOutputStream(out)
    writeSshString(dos, "sk-ecdsa-sha2-nistp256@openssh.com")
    writeSshString(dos, "nistp256")
    writeSshBytes(dos, uncompressedPoint65)
    writeSshString(dos, application)
    return out.toByteArray()
  }

  fun formatOpenSshPublicKey(algorithm: String, blob: ByteArray, comment: String): String {
    val cleanComment = comment.trim().ifEmpty { "bastion-shell" }.replace(Regex("\\s+"), "_")
    return "$algorithm ${Base64.encodeToString(blob, Base64.NO_WRAP)} $cleanComment"
  }

  fun computeSha256Fingerprint(publicKeyBlob: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(publicKeyBlob)
    val b64 = Base64.encodeToString(digest, Base64.NO_WRAP or Base64.NO_PADDING)
    return "SHA256:$b64"
  }

  fun writeSshString(dos: DataOutputStream, text: String) {
    writeSshBytes(dos, text.toByteArray(StandardCharsets.UTF_8))
  }

  fun writeSshBytes(dos: DataOutputStream, bytes: ByteArray) {
    dos.writeInt(bytes.size)
    dos.write(bytes)
  }

  /**
   * Converts ASN.1 DER ECDSA signature (SEQUENCE { INTEGER r, INTEGER s })
   * into OpenSSH wire format: string(mpint r || mpint s).
   */
  fun derEcdsaToSshSignatureInner(derSignature: ByteArray): ByteArray {
    var offset = 0
    require(derSignature.size >= 8 && derSignature[offset++] == 0x30.toByte()) { "Invalid DER sequence" }
    val seqLen = derSignature[offset++].toInt() and 0xFF
    if ((seqLen and 0x80) != 0) {
      val lenBytes = seqLen and 0x7F
      offset += lenBytes
    }
    require(derSignature[offset++] == 0x02.toByte()) { "Expected INTEGER r" }
    val rLen = derSignature[offset++].toInt() and 0xFF
    val rBytes = derSignature.copyOfRange(offset, offset + rLen)
    offset += rLen
    require(derSignature[offset++] == 0x02.toByte()) { "Expected INTEGER s" }
    val sLen = derSignature[offset++].toInt() and 0xFF
    val sBytes = derSignature.copyOfRange(offset, offset + sLen)

    val out = ByteArrayOutputStream()
    val dos = DataOutputStream(out)
    writeSshMpint(dos, rBytes)
    writeSshMpint(dos, sBytes)
    return out.toByteArray()
  }

  fun wrapSshEcdsaSignatureBlob(derSignature: ByteArray): ByteArray {
    val inner = derEcdsaToSshSignatureInner(derSignature)
    val out = ByteArrayOutputStream()
    val dos = DataOutputStream(out)
    writeSshString(dos, "ecdsa-sha2-nistp256")
    writeSshBytes(dos, inner)
    return out.toByteArray()
  }

  /**
   * Constructs OpenSSH SK signature blob:
   * string("sk-ssh-ed25519@openssh.com" | "sk-ecdsa-sha2-nistp256@openssh.com")
   * string(rawEd25519Sig | sshEcdsaInnerSig)
   * byte(flags)
   * uint32(counter)
   */
  fun wrapOpenSshSkSignatureBlob(
    sshKeyType: String,
    rawSignature: ByteArray,
    flags: Byte,
    counter: Long,
  ): ByteArray {
    val sigPayload = if (sshKeyType == "sk-ecdsa-sha2-nistp256@openssh.com") {
      derEcdsaToSshSignatureInner(rawSignature)
    } else {
      rawSignature
    }
    val out = ByteArrayOutputStream()
    val dos = DataOutputStream(out)
    writeSshString(dos, sshKeyType)
    writeSshBytes(dos, sigPayload)
    dos.writeByte(flags.toInt() and 0xFF)
    dos.writeInt(counter.toInt())
    return out.toByteArray()
  }

  private fun writeSshMpint(dos: DataOutputStream, rawUnsigned: ByteArray) {
    var start = 0
    while (start < rawUnsigned.size - 1 && rawUnsigned[start] == 0.toByte()) {
      start++
    }
    val stripped = rawUnsigned.copyOfRange(start, rawUnsigned.size)
    if (stripped.isNotEmpty() && (stripped[0].toInt() and 0x80) != 0) {
      dos.writeInt(stripped.size + 1)
      dos.writeByte(0)
      dos.write(stripped)
    } else {
      dos.writeInt(stripped.size)
      dos.write(stripped)
    }
  }

  private fun toFixedUnsignedBytes(src: ByteArray, length: Int): ByteArray {
    val out = ByteArray(length)
    val start = if (src.size > length) src.size - length else 0
    val copyLen = minOf(src.size, length)
    System.arraycopy(src, start, out, length - copyLen, copyLen)
    return out
  }

  private fun wrapOpenSshPrivatePem(raw: ByteArray): String {
    val b64 = Base64.encodeToString(raw, Base64.NO_WRAP)
    val wrapped = b64.chunked(70).joinToString("\n")
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n$wrapped\n-----END OPENSSH PRIVATE KEY-----\n"
  }

  private fun readFirstSshString(blob: ByteArray): String {
    if (blob.size < 4) return ""
    val len = ((blob[0].toInt() and 0xFF) shl 24) or
      ((blob[1].toInt() and 0xFF) shl 16) or
      ((blob[2].toInt() and 0xFF) shl 8) or
      (blob[3].toInt() and 0xFF)
    if (len <= 0 || 4 + len > blob.size) return ""
    return String(blob, 4, len, StandardCharsets.UTF_8)
  }
}
