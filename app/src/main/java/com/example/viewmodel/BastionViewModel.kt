package com.example.viewmodel

import android.content.Context
import android.os.Build
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.crypto.BiometricKeystoreManager
import com.example.crypto.Fido2EnrollmentResult
import com.example.crypto.SshKeyGenerator
import com.example.crypto.VaultCryptoManager
import com.example.data.VaultRepository
import com.example.data.model.AuthMethod
import com.example.data.model.Fido2KeyHandlePayload
import com.example.data.model.KeyType
import com.example.data.model.KnownHostDoc
import com.example.data.model.ProfileSecrets
import com.example.data.model.ProtocolType
import com.example.data.model.SessionProfile
import com.example.data.model.SessionProfileDoc
import com.example.data.model.StoredKeyDoc
import com.example.data.model.TerminalPalette
import com.example.data.model.ThemeMode
import com.example.data.model.UiState
import com.example.data.model.VaultKey
import com.example.data.prefs.AppPreferences
import com.example.data.prefs.AppPreferencesRepository
import com.example.protocol.ActiveSessionTab
import com.example.protocol.HardwareAuthCoordinator
import com.example.protocol.SessionManager
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class BastionViewModel(
  private val currentUserId: String,
  private val vaultRepo: VaultRepository,
  private val prefsRepo: AppPreferencesRepository,
  private val cryptoManager: VaultCryptoManager,
  val hardwareCoordinator: HardwareAuthCoordinator,
  val isGuestMode: Boolean = false,
) : ViewModel() {

  val sessionManager = SessionManager(hardwareCoordinator)

  val activeTabs: StateFlow<List<ActiveSessionTab>> = sessionManager.tabs
  val activeTabId: StateFlow<String?> = sessionManager.activeTabId

  val preferences: StateFlow<AppPreferences> = prefsRepo.preferences.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000L),
    initialValue = AppPreferences(),
  )

  private val _toastMessage = MutableStateFlow<String?>(null)
  val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

  private val _isGeneratingKey = MutableStateFlow(false)
  val isGeneratingKey: StateFlow<Boolean> = _isGeneratingKey.asStateFlow()

  // Raw encrypted docs kept for Master Passphrase rotation
  private val rawProfilesFlow = vaultRepo.observeProfiles(currentUserId)
  private val rawKeysFlow = vaultRepo.observeKeys(currentUserId)

  val profilesState: StateFlow<UiState<List<SessionProfile>>> = combine(
    rawProfilesFlow,
    cryptoManager.isUnlocked,
  ) { docs, unlocked ->
    val mapped = docs.map { doc -> decryptProfileDoc(doc, unlocked) }
      .sortedWith(
        compareByDescending<SessionProfile> { it.pinned }
          .thenBy { it.groupName.lowercase() }
          .thenBy { it.name.lowercase() }
      )
    UiState.Success(mapped) as UiState<List<SessionProfile>>
  }.catch { error ->
    val fsError = generateSequence(error) { it.cause }
      .filterIsInstance<FirebaseFirestoreException>()
      .firstOrNull()
    if (fsError == null && error is CancellationException) throw error
    val root = fsError ?: error
    Log.w(TAG, "Error observing profiles", root)
    emit(UiState.Error(root.message ?: "Failed to load saved hosts"))
  }.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000L),
    initialValue = UiState.Loading,
  )

  val keysState: StateFlow<UiState<List<VaultKey>>> = combine(
    rawKeysFlow,
    cryptoManager.isUnlocked,
  ) { docs, unlocked ->
    val mapped = docs.map { doc -> decryptKeyDoc(doc, unlocked) }
      .sortedByDescending { it.createdAt?.seconds ?: 0L }
    UiState.Success(mapped) as UiState<List<VaultKey>>
  }.catch { error ->
    val fsError = generateSequence(error) { it.cause }
      .filterIsInstance<FirebaseFirestoreException>()
      .firstOrNull()
    if (fsError == null && error is CancellationException) throw error
    val root = fsError ?: error
    Log.w(TAG, "Error observing keys", root)
    emit(UiState.Error(root.message ?: "Failed to load key vault"))
  }.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000L),
    initialValue = UiState.Loading,
  )

  val knownHostsState: StateFlow<UiState<List<KnownHostDoc>>> = vaultRepo.observeKnownHosts(currentUserId)
    .map<List<KnownHostDoc>, UiState<List<KnownHostDoc>>> { list ->
      UiState.Success(list.sortedBy { it.hostPort.lowercase() })
    }
    .catch { error ->
      val fsError = generateSequence(error) { it.cause }
        .filterIsInstance<FirebaseFirestoreException>()
        .firstOrNull()
      if (fsError == null && error is CancellationException) throw error
      val root = fsError ?: error
      Log.w(TAG, "Error observing knownHosts", root)
      emit(UiState.Error(root.message ?: "Failed to load known hosts"))
    }
    .stateIn(
      scope = viewModelScope,
      started = SharingStarted.WhileSubscribed(5000L),
      initialValue = UiState.Loading,
    )

  fun clearToast() {
    _toastMessage.value = null
  }

  fun showToast(message: String) {
    _toastMessage.value = message
  }

  // --- Host Profile CRUD ---

  fun saveProfile(profile: SessionProfile, onSaved: () -> Unit = {}) {
    viewModelScope.launch {
      try {
        val secretsJson = profile.secrets.toJsonString()
        val enc = withContext(Dispatchers.Default) { cryptoManager.encryptString(secretsJson) }
        val doc = SessionProfileDoc(
          id = profile.id,
          userId = currentUserId,
          name = profile.name.trim(),
          groupName = profile.groupName.trim(),
          protocol = profile.protocol.name,
          host = profile.host.trim(),
          port = profile.port.toLong(),
          username = profile.username.trim(),
          authType = profile.authMethod.name,
          linkedKeyId = profile.linkedKeyId,
          pinned = profile.pinned,
          encryptedSecrets = enc.ciphertextBase64,
          secretsIv = enc.ivBase64,
        )
        val res = vaultRepo.saveProfile(doc)
        if (res.isSuccess) {
          _toastMessage.value = when {
            profile.id.isNotBlank() -> "Host profile updated"
            isGuestMode -> "Host profile saved locally"
            else -> "Host profile saved & synced"
          }
          onSaved()
        } else {
          _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Failed to save profile"
        }
      } catch (e: Exception) {
        _toastMessage.value = e.localizedMessage ?: "Encryption failed"
      }
    }
  }

  fun togglePin(profile: SessionProfile) {
    if (profile.id.isBlank()) return
    viewModelScope.launch {
      val res = vaultRepo.toggleProfilePinned(profile.id, !profile.pinned)
      if (res.isFailure) {
        _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Could not update favorite"
      }
    }
  }

  fun deleteProfile(profileId: String) {
    viewModelScope.launch {
      val res = vaultRepo.deleteProfile(profileId)
      _toastMessage.value = if (res.isSuccess) "Profile deleted" else (res.exceptionOrNull()?.localizedMessage ?: "Delete failed")
    }
  }

  // --- Multi-Protocol Session Launch ---

  fun launchProfile(profile: SessionProfile, onOpened: () -> Unit = {}) {
    val allKeys = (keysState.value as? UiState.Success)?.data ?: emptyList()
    val linkedKey = allKeys.firstOrNull { it.id == profile.linkedKeyId }
    sessionManager.openSession(
      profile = profile,
      linkedKey = linkedKey,
      knownHostsProvider = { (knownHostsState.value as? UiState.Success)?.data ?: emptyList() },
      onPersistKnownHost = { hostPort, alg, fp, pubB64 ->
        vaultRepo.upsertKnownHost(hostPort, alg, fp, pubB64)
      },
    )
    if (profile.id.isNotBlank()) {
      viewModelScope.launch { vaultRepo.markProfileConnected(profile.id) }
    }
    onOpened()
  }

  // --- Key Vault Management ---

  fun generateLocalSoftwareKey(label: String, keyType: KeyType, onDone: () -> Unit = {}) {
    val cleanLabel = label.trim()
    if (cleanLabel.isEmpty()) {
      _toastMessage.value = "Key label cannot be empty"
      return
    }
    viewModelScope.launch {
      _isGeneratingKey.value = true
      try {
        val generated = withContext(Dispatchers.Default) {
          SshKeyGenerator.generateLocalKeyPair(keyType, cleanLabel)
        }
        val enc = withContext(Dispatchers.Default) {
          cryptoManager.encryptString(generated.privateKeyOpenSshPem)
        }
        val doc = StoredKeyDoc(
          userId = currentUserId,
          label = cleanLabel,
          keyType = generated.keyType.name,
          publicKeyOpenSsh = generated.publicKeyOpenSsh,
          fingerprintSha256 = generated.fingerprintSha256,
          deviceOnly = false,
          deviceLabel = if (isGuestMode) "Local Encrypted Vault" else "Synced E2EE Vault",
          rpId = "",
          encryptedKeyMaterial = enc.ciphertextBase64,
          materialIv = enc.ivBase64,
        )
        val res = vaultRepo.createKey(doc)
        if (res.isSuccess) {
          _toastMessage.value = if (isGuestMode) {
            "${keyType.displayName} key created in local vault"
          } else {
            "${keyType.displayName} key created & synced"
          }
          onDone()
        } else {
          _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Failed to save key"
        }
      } catch (e: Exception) {
        _toastMessage.value = e.localizedMessage ?: "Key generation failed"
      } finally {
        _isGeneratingKey.value = false
      }
    }
  }

  fun importPemKey(label: String, pemText: String, passphrase: String, onDone: () -> Unit = {}) {
    val cleanLabel = label.trim()
    if (cleanLabel.isEmpty()) {
      _toastMessage.value = "Enter a label for the imported key"
      return
    }
    viewModelScope.launch {
      _isGeneratingKey.value = true
      try {
        val parsed = withContext(Dispatchers.Default) {
          SshKeyGenerator.parseAndValidateImportedKey(pemText, passphrase, cleanLabel)
        }
        val enc = withContext(Dispatchers.Default) {
          cryptoManager.encryptString(parsed.privateKeyPem)
        }
        val doc = StoredKeyDoc(
          userId = currentUserId,
          label = cleanLabel,
          keyType = parsed.keyType.name,
          publicKeyOpenSsh = parsed.publicKeyOpenSsh,
          fingerprintSha256 = parsed.fingerprintSha256,
          deviceOnly = false,
          deviceLabel = if (isGuestMode) "Imported (Local)" else "Imported & Synced",
          rpId = "",
          encryptedKeyMaterial = enc.ciphertextBase64,
          materialIv = enc.ivBase64,
        )
        val res = vaultRepo.createKey(doc)
        if (res.isSuccess) {
          _toastMessage.value = "Private key imported & encrypted in vault"
          onDone()
        } else {
          _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Failed to save imported key"
        }
      } catch (e: Exception) {
        _toastMessage.value = e.localizedMessage ?: "Invalid private key"
      } finally {
        _isGeneratingKey.value = false
      }
    }
  }

  fun enrollBiometricHardwareKey(context: Context, label: String, onDone: () -> Unit = {}) {
    val cleanLabel = label.trim().ifEmpty { "Device Biometric Key" }
    if (!BiometricKeystoreManager.isBiometricAvailable(context)) {
      _toastMessage.value = "Strong Biometric authentication is not configured on this device."
      return
    }
    viewModelScope.launch {
      _isGeneratingKey.value = true
      try {
        val enrolled = withContext(Dispatchers.Default) {
          BiometricKeystoreManager.generateBiometricSshKey(cleanLabel)
        }
        // Encrypt the Keystore alias reference (not the private key — the private key NEVER leaves TEE/StrongBox)
        val encAlias = withContext(Dispatchers.Default) {
          cryptoManager.encryptString(enrolled.keystoreAlias)
        }
        val backing = if (enrolled.isStrongBoxBacked) "StrongBox" else "TEE Keystore"
        val doc = StoredKeyDoc(
          userId = currentUserId,
          label = cleanLabel,
          keyType = KeyType.BIOMETRIC_ECDSA.name,
          publicKeyOpenSsh = enrolled.publicKeyOpenSsh,
          fingerprintSha256 = enrolled.fingerprintSha256,
          deviceOnly = true,
          deviceLabel = "${enrolled.deviceModel} ($backing)".take(80),
          rpId = "",
          encryptedKeyMaterial = encAlias.ciphertextBase64,
          materialIv = encAlias.ivBase64,
        )
        val res = vaultRepo.createKey(doc)
        if (res.isSuccess) {
          _toastMessage.value = "Biometric Keystore key enrolled ($backing)"
          onDone()
        } else {
          BiometricKeystoreManager.deleteKey(enrolled.keystoreAlias)
          _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Failed to register biometric key"
        }
      } catch (e: Exception) {
        _toastMessage.value = e.localizedMessage ?: "Biometric key enrollment failed"
      } finally {
        _isGeneratingKey.value = false
      }
    }
  }

  fun startFido2KeyEnrollment(
    label: String,
    preferEd25519: Boolean,
    rpId: String,
    residentKey: Boolean,
    userVerificationRequired: Boolean,
    onDone: () -> Unit = {},
  ) {
    val cleanLabel = label.trim().ifEmpty { "FIDO2 Security Key" }
    val cleanRpId = rpId.trim().ifEmpty { "ssh:" }.let { if (it.startsWith("ssh:")) it else "ssh:$it" }
    viewModelScope.launch {
      try {
        val result: Fido2EnrollmentResult = hardwareCoordinator.requestFido2Enrollment(
          label = cleanLabel,
          preferEd25519 = preferEd25519,
          rpId = cleanRpId,
          residentKey = residentKey,
          userVerificationRequired = userVerificationRequired,
        )
        val encHandle = withContext(Dispatchers.Default) {
          cryptoManager.encryptString(result.payload.toJsonString())
        }
        val doc = StoredKeyDoc(
          userId = currentUserId,
          label = cleanLabel,
          keyType = result.keyType.name,
          publicKeyOpenSsh = result.publicKeyOpenSsh,
          fingerprintSha256 = result.fingerprintSha256,
          deviceOnly = false, // FIDO2 key handles sync safely across devices; physical token still required to sign!
          deviceLabel = result.transportLabel.take(80),
          rpId = cleanRpId,
          encryptedKeyMaterial = encHandle.ciphertextBase64,
          materialIv = encHandle.ivBase64,
        )
        val res = vaultRepo.createKey(doc)
        if (res.isSuccess) {
          _toastMessage.value = if (isGuestMode) {
            "FIDO2 ${result.keyType.displayName} key handle saved locally"
          } else {
            "FIDO2 ${result.keyType.displayName} key handle enrolled & synced"
          }
          onDone()
        } else {
          _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Failed to save FIDO2 key handle"
        }
      } catch (e: CancellationException) {
        throw e
      } catch (e: Exception) {
        _toastMessage.value = e.localizedMessage ?: "FIDO2 enrollment cancelled"
      }
    }
  }

  fun deleteKey(key: VaultKey) {
    viewModelScope.launch {
      if (key.keyType == KeyType.BIOMETRIC_ECDSA && key.keystoreAlias.isNotBlank()) {
        BiometricKeystoreManager.deleteKey(key.keystoreAlias)
      }
      val res = vaultRepo.deleteKey(key.id)
      _toastMessage.value = if (res.isSuccess) "Key deleted from vault" else (res.exceptionOrNull()?.localizedMessage ?: "Delete failed")
    }
  }

  fun deleteKnownHost(hostId: String) {
    viewModelScope.launch {
      val res = vaultRepo.deleteKnownHost(hostId)
      _toastMessage.value = if (res.isSuccess) "Host key removed" else "Could not remove host key"
    }
  }

  // --- Master Vault Passphrase Rotation (Atomic Re-Encryption) ---

  fun rotateMasterPassphrase(newPassphrase: String, onDone: (Boolean) -> Unit) {
    if (newPassphrase.length < 8) {
      _toastMessage.value = "New passphrase must be at least 8 characters"
      onDone(false)
      return
    }
    viewModelScope.launch {
      try {
        val currentProfiles = (profilesState.value as? UiState.Success)?.data ?: emptyList()
        val currentKeys = (keysState.value as? UiState.Success)?.data ?: emptyList()

        val newMaterial = withContext(Dispatchers.Default) {
          cryptoManager.createNewVaultMaterial(newPassphrase)
        }
        val reencProfiles = withContext(Dispatchers.Default) {
          currentProfiles.map { p ->
            val blob = cryptoManager.encryptWithRawKey(p.secrets.toJsonString(), newMaterial.masterKeyBytes)
            Triple(p.id, blob.ciphertextBase64, blob.ivBase64)
          }
        }
        val reencKeys = withContext(Dispatchers.Default) {
          currentKeys.map { k ->
            val rawPlain = when {
              k.keyType == KeyType.BIOMETRIC_ECDSA -> k.keystoreAlias
              k.fido2Payload != null -> k.fido2Payload.toJsonString()
              else -> k.decryptedPrivateKeyPem
            }
            val blob = cryptoManager.encryptWithRawKey(rawPlain, newMaterial.masterKeyBytes)
            Triple(k.id, blob.ciphertextBase64, blob.ivBase64)
          }
        }
        val res = vaultRepo.rotateVaultAndReencrypt(
          saltBase64 = newMaterial.saltBase64,
          iterations = newMaterial.iterations,
          verifierCiphertext = newMaterial.verifierCiphertext,
          verifierIv = newMaterial.verifierIv,
          reencryptedProfiles = reencProfiles,
          reencryptedKeys = reencKeys,
        )
        if (res.isSuccess) {
          cryptoManager.setUnlockedKey(newMaterial.masterKeyBytes)
          prefsRepo.clearBiometricWrappedKey()
          _toastMessage.value = "Master Passphrase rotated & entire vault re-encrypted"
          onDone(true)
        } else {
          _toastMessage.value = res.exceptionOrNull()?.localizedMessage ?: "Rotation failed"
          onDone(false)
        }
      } catch (e: Exception) {
        _toastMessage.value = e.localizedMessage ?: "Rotation error"
        onDone(false)
      }
    }
  }

  // --- Preferences ---

  fun setThemeMode(mode: ThemeMode) = viewModelScope.launch { prefsRepo.setThemeMode(mode) }
  fun setDynamicColor(enabled: Boolean) = viewModelScope.launch { prefsRepo.setDynamicColor(enabled) }
  fun setTerminalPalette(palette: TerminalPalette) = viewModelScope.launch { prefsRepo.setTerminalPalette(palette) }
  fun setTerminalFontSize(sizeSp: Int) = viewModelScope.launch { prefsRepo.setTerminalFontSize(sizeSp) }
  fun setAutoLockMinutes(min: Int) = viewModelScope.launch { prefsRepo.setAutoLockMinutes(min) }

  // --- Decryption Helpers ---

  private fun decryptProfileDoc(doc: SessionProfileDoc, unlocked: Boolean): SessionProfile {
    val secrets = if (unlocked && doc.encryptedSecrets.isNotBlank() && doc.secretsIv.isNotBlank()) {
      runCatching { ProfileSecrets.fromJsonString(cryptoManager.decryptString(doc.encryptedSecrets, doc.secretsIv)) }
        .getOrDefault(ProfileSecrets())
    } else ProfileSecrets()
    return SessionProfile(
      id = doc.id,
      name = doc.name,
      groupName = doc.groupName,
      protocol = ProtocolType.fromWire(doc.protocol),
      host = doc.host,
      port = doc.port.toInt().coerceIn(1, 65535),
      username = doc.username,
      authMethod = AuthMethod.fromWire(doc.authType),
      linkedKeyId = doc.linkedKeyId,
      pinned = doc.pinned,
      secrets = secrets,
      lastConnectedAt = doc.lastConnectedAt,
    )
  }

  private fun decryptKeyDoc(doc: StoredKeyDoc, unlocked: Boolean): VaultKey {
    val keyType = KeyType.fromWire(doc.keyType)
    val plainMaterial = if (unlocked && doc.encryptedKeyMaterial.isNotBlank() && doc.materialIv.isNotBlank()) {
      runCatching { cryptoManager.decryptString(doc.encryptedKeyMaterial, doc.materialIv) }.getOrDefault("")
    } else ""

    return when {
      keyType == KeyType.BIOMETRIC_ECDSA -> VaultKey(
        id = doc.id,
        label = doc.label,
        keyType = keyType,
        publicKeyOpenSsh = doc.publicKeyOpenSsh,
        fingerprintSha256 = doc.fingerprintSha256,
        deviceOnly = true,
        deviceLabel = doc.deviceLabel.ifBlank { Build.MODEL },
        rpId = doc.rpId,
        keystoreAlias = plainMaterial,
        isAvailableOnThisDevice = plainMaterial.isNotBlank() && BiometricKeystoreManager.hasKeyOnThisDevice(plainMaterial),
        createdAt = doc.createdAt,
      )
      keyType.isFido2 -> VaultKey(
        id = doc.id,
        label = doc.label,
        keyType = keyType,
        publicKeyOpenSsh = doc.publicKeyOpenSsh,
        fingerprintSha256 = doc.fingerprintSha256,
        deviceOnly = false,
        deviceLabel = doc.deviceLabel,
        rpId = doc.rpId.ifBlank { "ssh:" },
        fido2Payload = Fido2KeyHandlePayload.fromJsonString(plainMaterial),
        isAvailableOnThisDevice = true,
        createdAt = doc.createdAt,
      )
      else -> VaultKey(
        id = doc.id,
        label = doc.label,
        keyType = keyType,
        publicKeyOpenSsh = doc.publicKeyOpenSsh,
        fingerprintSha256 = doc.fingerprintSha256,
        deviceOnly = false,
        deviceLabel = doc.deviceLabel,
        rpId = "",
        decryptedPrivateKeyPem = plainMaterial,
        isAvailableOnThisDevice = true,
        createdAt = doc.createdAt,
      )
    }
  }

  override fun onCleared() {
    super.onCleared()
    sessionManager.shutdown()
  }

  private companion object {
    const val TAG = "BastionVM"
  }
}
