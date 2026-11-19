package com.example.data.model

import androidx.annotation.Keep
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp
import org.json.JSONObject

enum class ProtocolType(val defaultPort: Int, val label: String) {
  SSH(22, "SSH"),
  SFTP(22, "SFTP"),
  FTP(21, "FTP"),
  VNC(5900, "VNC"),
  RDP(3389, "RDP");

  companion object {
    fun fromWire(raw: String?): ProtocolType =
      entries.firstOrNull { it.name == raw } ?: SSH
  }
}

enum class AuthMethod(val label: String) {
  PASSWORD("Password"),
  VAULT_KEY("Vault Key"),
  BIOMETRIC_KEY("Biometric Key"),
  FIDO2_SK("FIDO2 Key (SK)"),
  NONE("None / Anonymous");

  companion object {
    fun fromWire(raw: String?): AuthMethod =
      entries.firstOrNull { it.name == raw } ?: PASSWORD
  }
}

enum class KeyType(val displayName: String, val isHardware: Boolean, val isFido2: Boolean) {
  ED25519("Ed25519", false, false),
  ECDSA_P256("ECDSA P-256", false, false),
  RSA_4096("RSA 4096", false, false),
  BIOMETRIC_ECDSA("Biometric Keystore (ECDSA)", true, false),
  FIDO2_ED25519_SK("FIDO2 ed25519-sk", true, true),
  FIDO2_ECDSA_SK("FIDO2 ecdsa-sk", true, true);

  companion object {
    fun fromWire(raw: String?): KeyType =
      entries.firstOrNull { it.name == raw } ?: ED25519
  }
}

enum class ThemeMode(val label: String) {
  SYSTEM("System"),
  LIGHT("Light"),
  DARK("Dark");

  companion object {
    fun fromWire(raw: String?): ThemeMode =
      entries.firstOrNull { it.name == raw } ?: SYSTEM
  }
}

enum class TerminalPalette(val label: String) {
  BASTION_DARK("Bastion Dark"),
  SOLARIZED_DARK("Solarized"),
  NORD("Nord"),
  ADAPTIVE_LIGHT("Light");

  companion object {
    fun fromWire(raw: String?): TerminalPalette =
      entries.firstOrNull { it.name == raw } ?: BASTION_DARK
  }
}

sealed interface UiState<out T> {
  data object Loading : UiState<Nothing>
  data class Success<T>(val data: T) : UiState<T>
  data class Error(val message: String) : UiState<Nothing>
}

// --- Firestore Document Models (1:1 parity with firestore.rules) ---

@Keep
@IgnoreExtraProperties
data class VaultConfigDoc(
  @DocumentId val id: String = "config",
  val userId: String = "",
  val saltBase64: String = "",
  val iterations: Long = 310_000L,
  val verifierCiphertext: String = "",
  val verifierIv: String = "",
  val schemaVersion: Long = 1L,
  @ServerTimestamp val createdAt: Timestamp? = null,
  @ServerTimestamp val updatedAt: Timestamp? = null,
)

@Keep
@IgnoreExtraProperties
data class SessionProfileDoc(
  @DocumentId val id: String = "",
  val userId: String = "",
  val name: String = "",
  val groupName: String = "",
  val protocol: String = ProtocolType.SSH.name,
  val host: String = "",
  val port: Long = 22L,
  val username: String = "",
  val authType: String = AuthMethod.PASSWORD.name,
  val linkedKeyId: String = "",
  val pinned: Boolean = false,
  val encryptedSecrets: String = "",
  val secretsIv: String = "",
  val lastConnectedAt: Timestamp? = null,
  @ServerTimestamp val createdAt: Timestamp? = null,
  @ServerTimestamp val updatedAt: Timestamp? = null,
)

@Keep
@IgnoreExtraProperties
data class StoredKeyDoc(
  @DocumentId val id: String = "",
  val userId: String = "",
  val label: String = "",
  val keyType: String = KeyType.ED25519.name,
  val publicKeyOpenSsh: String = "",
  val fingerprintSha256: String = "",
  val deviceOnly: Boolean = false,
  val deviceLabel: String = "",
  val rpId: String = "",
  val encryptedKeyMaterial: String = "",
  val materialIv: String = "",
  @ServerTimestamp val createdAt: Timestamp? = null,
  @ServerTimestamp val updatedAt: Timestamp? = null,
)

@Keep
@IgnoreExtraProperties
data class KnownHostDoc(
  @DocumentId val id: String = "",
  val userId: String = "",
  val hostPort: String = "",
  val algorithm: String = "",
  val fingerprintSha256: String = "",
  val publicKeyBase64: String = "",
  @ServerTimestamp val createdAt: Timestamp? = null,
  @ServerTimestamp val updatedAt: Timestamp? = null,
)

// --- Decrypted In-Memory Payloads ---

data class ProfileSecrets(
  val password: String = "",
  val keyPassphrase: String = "",
  val ftpUseTls: Boolean = false,
  val ftpImplicitTls: Boolean = false,
  val ftpPassive: Boolean = true,
  val vncColorDepth: Int = 32,
  val vncViewOnly: Boolean = false,
  val rdpDomain: String = "",
  val rdpWidth: Int = 1280,
  val rdpHeight: Int = 720,
) {
  fun toJsonString(): String = JSONObject().apply {
    put("password", password)
    put("keyPassphrase", keyPassphrase)
    put("ftpUseTls", ftpUseTls)
    put("ftpImplicitTls", ftpImplicitTls)
    put("ftpPassive", ftpPassive)
    put("vncColorDepth", vncColorDepth)
    put("vncViewOnly", vncViewOnly)
    put("rdpDomain", rdpDomain)
    put("rdpWidth", rdpWidth)
    put("rdpHeight", rdpHeight)
  }.toString()

  companion object {
    fun fromJsonString(raw: String): ProfileSecrets {
      if (raw.isBlank()) return ProfileSecrets()
      return try {
        val obj = JSONObject(raw)
        ProfileSecrets(
          password = obj.optString("password", ""),
          keyPassphrase = obj.optString("keyPassphrase", ""),
          ftpUseTls = obj.optBoolean("ftpUseTls", false),
          ftpImplicitTls = obj.optBoolean("ftpImplicitTls", false),
          ftpPassive = obj.optBoolean("ftpPassive", true),
          vncColorDepth = obj.optInt("vncColorDepth", 32),
          vncViewOnly = obj.optBoolean("vncViewOnly", false),
          rdpDomain = obj.optString("rdpDomain", ""),
          rdpWidth = obj.optInt("rdpWidth", 1280),
          rdpHeight = obj.optInt("rdpHeight", 720),
        )
      } catch (_: Exception) {
        ProfileSecrets()
      }
    }
  }
}

data class SessionProfile(
  val id: String = "",
  val name: String,
  val groupName: String = "",
  val protocol: ProtocolType,
  val host: String,
  val port: Int,
  val username: String = "",
  val authMethod: AuthMethod = AuthMethod.PASSWORD,
  val linkedKeyId: String = "",
  val pinned: Boolean = false,
  val secrets: ProfileSecrets = ProfileSecrets(),
  val lastConnectedAt: Timestamp? = null,
)

data class Fido2KeyHandlePayload(
  val credentialIdBase64: String,
  val rpId: String = "ssh:",
  val userVerificationRequired: Boolean = false,
  val residentKey: Boolean = false,
  val coseAlgorithm: Int = -8, // -8 = Ed25519, -7 = ES256
  val rawPublicKeyBase64: String,
  val sshKeyType: String = "sk-ssh-ed25519@openssh.com",
) {
  fun toJsonString(): String = JSONObject().apply {
    put("credentialIdBase64", credentialIdBase64)
    put("rpId", rpId)
    put("userVerificationRequired", userVerificationRequired)
    put("residentKey", residentKey)
    put("coseAlgorithm", coseAlgorithm)
    put("rawPublicKeyBase64", rawPublicKeyBase64)
    put("sshKeyType", sshKeyType)
  }.toString()

  companion object {
    fun fromJsonString(raw: String): Fido2KeyHandlePayload? {
      if (raw.isBlank()) return null
      return try {
        val obj = JSONObject(raw)
        val credId = obj.optString("credentialIdBase64", "")
        if (credId.isBlank()) return null
        Fido2KeyHandlePayload(
          credentialIdBase64 = credId,
          rpId = obj.optString("rpId", "ssh:"),
          userVerificationRequired = obj.optBoolean("userVerificationRequired", false),
          residentKey = obj.optBoolean("residentKey", false),
          coseAlgorithm = obj.optInt("coseAlgorithm", -8),
          rawPublicKeyBase64 = obj.optString("rawPublicKeyBase64", ""),
          sshKeyType = obj.optString("sshKeyType", "sk-ssh-ed25519@openssh.com"),
        )
      } catch (_: Exception) {
        null
      }
    }
  }
}

data class VaultKey(
  val id: String,
  val label: String,
  val keyType: KeyType,
  val publicKeyOpenSsh: String,
  val fingerprintSha256: String,
  val deviceOnly: Boolean,
  val deviceLabel: String,
  val rpId: String,
  val decryptedPrivateKeyPem: String = "",
  val fido2Payload: Fido2KeyHandlePayload? = null,
  val keystoreAlias: String = "",
  val isAvailableOnThisDevice: Boolean = true,
  val createdAt: Timestamp? = null,
)
