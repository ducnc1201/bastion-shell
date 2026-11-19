package com.example.protocol

import android.util.Base64
import com.example.crypto.BiometricKeystoreManager
import com.example.crypto.SshKeyGenerator
import com.example.data.model.AuthMethod
import com.example.data.model.KnownHostDoc
import com.example.data.model.SessionProfile
import com.example.data.model.VaultKey
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.Identity
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.UserInfo
import java.nio.charset.StandardCharsets
import java.util.Properties
import kotlinx.coroutines.runBlocking

/**
 * Shared JSch Session Factory for SSH and SFTP supporting:
 * - Password authentication
 * - E2EE Synced Vault Private Keys (Ed25519 / ECDSA / RSA)
 * - Hardware-backed Android Biometric Keystore Keys (ECDSA P-256)
 * - External USB-C & NFC FIDO2 Security Keys (sk-ssh-ed25519@openssh.com & sk-ecdsa-sha2-nistp256@openssh.com)
 * - Synced TOFU Known-Hosts verification with interactive approval
 */
object SshAuthSupport {

  fun createConfiguredSession(
    profile: SessionProfile,
    linkedKey: VaultKey?,
    knownHostsProvider: () -> List<KnownHostDoc>,
    onPersistKnownHost: suspend (hostPort: String, algorithm: String, fp: String, pubBase64: String) -> Unit,
    hardwareCoordinator: HardwareAuthCoordinator,
  ): Session {
    val jsch = JSch()

    // Configure synced TOFU HostKeyRepository
    jsch.hostKeyRepository = SyncedTofuHostKeyRepository(
      knownHostsProvider = knownHostsProvider,
      onPersistKnownHost = onPersistKnownHost,
      hardwareCoordinator = hardwareCoordinator,
    )

    // Configure authentication identity
    when (profile.authMethod) {
      AuthMethod.VAULT_KEY -> {
        val key = linkedKey ?: throw IllegalStateException("Selected Vault key was not found.")
        require(key.decryptedPrivateKeyPem.isNotBlank()) { "Vault private key material is empty or locked." }
        val passBytes = profile.secrets.keyPassphrase
          .takeIf { it.isNotEmpty() }
          ?.toByteArray(StandardCharsets.UTF_8)
        jsch.addIdentity(
          key.label,
          key.decryptedPrivateKeyPem.toByteArray(StandardCharsets.UTF_8),
          key.publicKeyOpenSsh.toByteArray(StandardCharsets.UTF_8),
          passBytes,
        )
      }
      AuthMethod.BIOMETRIC_KEY -> {
        val key = linkedKey ?: throw IllegalStateException("Selected Biometric key was not found.")
        require(key.keystoreAlias.isNotBlank() && BiometricKeystoreManager.hasKeyOnThisDevice(key.keystoreAlias)) {
          "Biometric key '${key.label}' is hardware-bound to ${key.deviceLabel} and unavailable on this device."
        }
        jsch.addIdentity(
          BiometricKeystoreIdentity(
            key = key,
            hostLabel = "${profile.host}:${profile.port}",
            coordinator = hardwareCoordinator,
          ),
          null,
        )
      }
      AuthMethod.FIDO2_SK -> {
        val key = linkedKey ?: throw IllegalStateException("Selected FIDO2 Security Key was not found.")
        val payload = key.fido2Payload
          ?: throw IllegalStateException("FIDO2 key handle payload missing or vault is locked.")
        jsch.addIdentity(
          Fido2SkIdentity(
            keyLabel = key.label,
            hostLabel = "${profile.host}:${profile.port}",
            payload = payload,
            coordinator = hardwareCoordinator,
          ),
          null,
        )
      }
      AuthMethod.PASSWORD, AuthMethod.NONE -> {
        // Password set directly on session below
      }
    }

    val username = profile.username.trim().ifEmpty { "root" }
    val session = jsch.getSession(username, profile.host.trim(), profile.port)
    if (profile.authMethod == AuthMethod.PASSWORD && profile.secrets.password.isNotEmpty()) {
      session.setPassword(profile.secrets.password)
    }

    val config = Properties().apply {
      put("StrictHostKeyChecking", "ask")
      put("PreferredAuthentications", when (profile.authMethod) {
        AuthMethod.PASSWORD -> "password,keyboard-interactive,publickey"
        AuthMethod.VAULT_KEY, AuthMethod.BIOMETRIC_KEY, AuthMethod.FIDO2_SK -> "publickey,keyboard-interactive,password"
        AuthMethod.NONE -> "none,publickey,password"
      })
      put("PubkeyAcceptedAlgorithms",
        "sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,ssh-rsa"
      )
      put("server_host_key",
        "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,ssh-rsa"
      )
    }
    session.setConfig(config)
    session.serverAliveInterval = 25_000
    session.serverAliveCountMax = 3
    session.userInfo = object : UserInfo {
      override fun getPassphrase(): String? = profile.secrets.keyPassphrase.ifEmpty { null }
      override fun getPassword(): String? = profile.secrets.password.ifEmpty { null }
      override fun promptPassword(message: String?): Boolean = profile.secrets.password.isNotEmpty()
      override fun promptPassphrase(message: String?): Boolean = profile.secrets.keyPassphrase.isNotEmpty()
      override fun promptYesNo(message: String?): Boolean = true
      override fun showMessage(message: String?) {}
    }
    return session
  }

  private class BiometricKeystoreIdentity(
    private val key: VaultKey,
    private val hostLabel: String,
    private val coordinator: HardwareAuthCoordinator,
  ) : Identity {
    override fun setPassphrase(passphrase: ByteArray?): Boolean = true
    override fun getPublicKeyBlob(): ByteArray = BiometricKeystoreManager.getPublicKeyBlob(key.keystoreAlias)
    override fun getSignature(data: ByteArray): ByteArray = signBlocking(data)
    override fun getSignature(data: ByteArray, alg: String?): ByteArray = signBlocking(data)
    override fun getAlgName(): String = "ecdsa-sha2-nistp256"
    override fun getName(): String = key.label
    override fun isEncrypted(): Boolean = false
    override fun clear() {}

    private fun signBlocking(data: ByteArray): ByteArray = runBlocking {
      coordinator.requestBiometricSignature(
        keystoreAlias = key.keystoreAlias,
        keyLabel = key.label,
        hostLabel = hostLabel,
        dataToSign = data,
      )
    }
  }

  private class Fido2SkIdentity(
    private val keyLabel: String,
    private val hostLabel: String,
    private val payload: com.example.data.model.Fido2KeyHandlePayload,
    private val coordinator: HardwareAuthCoordinator,
  ) : Identity {
    override fun setPassphrase(passphrase: ByteArray?): Boolean = true

    override fun getPublicKeyBlob(): ByteArray {
      val rawPub = Base64.decode(payload.rawPublicKeyBase64, Base64.DEFAULT)
      return if (payload.sshKeyType == "sk-ecdsa-sha2-nistp256@openssh.com") {
        SshKeyGenerator.encodeSkEcdsaP256PublicKeyBlob(rawPub, payload.rpId)
      } else {
        SshKeyGenerator.encodeSkEd25519PublicKeyBlob(rawPub, payload.rpId)
      }
    }

    override fun getSignature(data: ByteArray): ByteArray = signBlocking(data)
    override fun getSignature(data: ByteArray, alg: String?): ByteArray = signBlocking(data)
    override fun getAlgName(): String = payload.sshKeyType
    override fun getName(): String = keyLabel
    override fun isEncrypted(): Boolean = false
    override fun clear() {}

    private fun signBlocking(data: ByteArray): ByteArray = runBlocking {
      val assertion = coordinator.requestFido2Assertion(
        keyLabel = keyLabel,
        hostLabel = hostLabel,
        payload = payload,
        dataToSign = data,
      )
      SshKeyGenerator.wrapOpenSshSkSignatureBlob(
        sshKeyType = payload.sshKeyType,
        rawSignature = assertion.rawSignature,
        flags = assertion.flags,
        counter = assertion.signCount,
      )
    }
  }

  private class SyncedTofuHostKeyRepository(
    private val knownHostsProvider: () -> List<KnownHostDoc>,
    private val onPersistKnownHost: suspend (String, String, String, String) -> Unit,
    private val hardwareCoordinator: HardwareAuthCoordinator,
  ) : HostKeyRepository {

    override fun check(host: String, key: ByteArray): Int {
      val fp = SshKeyGenerator.computeSha256Fingerprint(key)
      val alg = readAlgName(key)
      val pubB64 = Base64.encodeToString(key, Base64.NO_WRAP)
      val existing = knownHostsProvider().firstOrNull { it.hostPort.equals(host, ignoreCase = true) }

      if (existing != null && existing.fingerprintSha256 == fp) {
        return HostKeyRepository.OK
      }

      // Prompt user interactively via HardwareAuthCoordinator (TOFU or Host Key Changed warning)
      val approved = runBlocking {
        hardwareCoordinator.requestHostKeyApproval(
          hostPort = host,
          algorithm = alg,
          fingerprintSha256 = fp,
          publicKeyBase64 = pubB64,
          previousFingerprint = existing?.fingerprintSha256,
        )
      }
      if (approved) {
        runBlocking { onPersistKnownHost(host, alg, fp, pubB64) }
        return HostKeyRepository.OK
      }
      return if (existing != null) HostKeyRepository.CHANGED else HostKeyRepository.NOT_INCLUDED
    }

    override fun add(hostkey: HostKey?, ui: UserInfo?) {}
    override fun remove(host: String?, type: String?) {}
    override fun remove(host: String?, type: String?, key: ByteArray?) {}
    override fun getKnownHostsRepositoryID(): String = "bastion-firestore-known-hosts"
    override fun getHostKey(): Array<HostKey> = emptyArray()
    override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()

    private fun readAlgName(blob: ByteArray): String {
      if (blob.size < 4) return "ssh-key"
      val len = ((blob[0].toInt() and 0xFF) shl 24) or
        ((blob[1].toInt() and 0xFF) shl 16) or
        ((blob[2].toInt() and 0xFF) shl 8) or
        (blob[3].toInt() and 0xFF)
      if (len <= 0 || 4 + len > blob.size) return "ssh-key"
      return String(blob, 4, len, StandardCharsets.UTF_8)
    }
  }
}
