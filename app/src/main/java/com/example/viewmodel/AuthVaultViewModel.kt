package com.example.viewmodel

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.crypto.VaultCryptoManager
import com.example.data.VaultRepository
import com.example.data.model.VaultConfigDoc
import com.example.data.prefs.AppPreferences
import com.example.data.prefs.AppPreferencesRepository
import com.google.firebase.firestore.FirebaseFirestoreException
import javax.crypto.Cipher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface VaultGateState {
  data object Loading : VaultGateState
  data object NeedsSetup : VaultGateState
  data class Locked(
    val config: VaultConfigDoc,
    val biometricQuickUnlockReady: Boolean,
    val wrappedKeyIv: String,
    val wrappedKeyCiphertext: String,
  ) : VaultGateState
  data class Unlocked(val config: VaultConfigDoc) : VaultGateState
  data class Error(val message: String) : VaultGateState
}

class AuthVaultViewModel(
  private val currentUserId: String,
  private val vaultRepo: VaultRepository,
  private val prefsRepo: AppPreferencesRepository,
  val cryptoManager: VaultCryptoManager,
) : ViewModel() {

  private val _busy = MutableStateFlow(false)
  val busy: StateFlow<Boolean> = _busy.asStateFlow()

  private val _errorBanner = MutableStateFlow<String?>(null)
  val errorBanner: StateFlow<String?> = _errorBanner.asStateFlow()

  val preferences: StateFlow<AppPreferences> = prefsRepo.preferences.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000L),
    initialValue = AppPreferences(),
  )

  private sealed interface ConfigLoadState {
    data object Loading : ConfigLoadState
    data class Loaded(val doc: VaultConfigDoc?) : ConfigLoadState
    data class Failed(val message: String) : ConfigLoadState
  }

  private val configFlow = vaultRepo.observeVaultConfig(currentUserId)
    .combine(MutableStateFlow(Unit)) { doc, _ -> ConfigLoadState.Loaded(doc) as ConfigLoadState }
    .catch { error ->
      val fsError = generateSequence(error) { it.cause }
        .filterIsInstance<FirebaseFirestoreException>()
        .firstOrNull()
      if (fsError == null && error is CancellationException) throw error
      val root = fsError ?: error
      Log.w(TAG, "Error observing vault config", root)
      emit(ConfigLoadState.Failed(root.message ?: "Failed to load vault configuration"))
    }

  val gateState: StateFlow<VaultGateState> = combine(
    configFlow,
    cryptoManager.isUnlocked,
    prefsRepo.preferences,
  ) { loadState, unlocked, prefs ->
    when (loadState) {
      is ConfigLoadState.Loading -> VaultGateState.Loading
      is ConfigLoadState.Failed -> VaultGateState.Error(loadState.message)
      is ConfigLoadState.Loaded -> {
        val doc = loadState.doc
        if (doc == null) {
          VaultGateState.NeedsSetup
        } else if (unlocked) {
          VaultGateState.Unlocked(doc)
        } else {
          val bioReady = prefs.biometricQuickUnlockUid == currentUserId &&
            prefs.wrappedMasterKeyCiphertext.isNotBlank() &&
            prefs.wrappedMasterKeyIv.isNotBlank()
          VaultGateState.Locked(
            config = doc,
            biometricQuickUnlockReady = bioReady,
            wrappedKeyIv = prefs.wrappedMasterKeyIv,
            wrappedKeyCiphertext = prefs.wrappedMasterKeyCiphertext,
          )
        }
      }
    }
  }.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000L),
    initialValue = VaultGateState.Loading,
  )

  fun clearError() {
    _errorBanner.value = null
  }

  fun createVault(passphrase: String, confirmPassphrase: String, onSuccess: () -> Unit = {}) {
    if (passphrase.length < 8) {
      _errorBanner.value = "Master vault passphrase must be at least 8 characters."
      return
    }
    if (passphrase != confirmPassphrase) {
      _errorBanner.value = "Passphrases do not match."
      return
    }
    viewModelScope.launch {
      _busy.value = true
      _errorBanner.value = null
      try {
        val initMaterial = withContext(Dispatchers.Default) {
          cryptoManager.createNewVaultMaterial(passphrase)
        }
        val res = vaultRepo.createVaultConfig(
          saltBase64 = initMaterial.saltBase64,
          iterations = initMaterial.iterations,
          verifierCiphertext = initMaterial.verifierCiphertext,
          verifierIv = initMaterial.verifierIv,
        )
        if (res.isSuccess) {
          cryptoManager.setUnlockedKey(initMaterial.masterKeyBytes)
          onSuccess()
        } else {
          _errorBanner.value = res.exceptionOrNull()?.localizedMessage ?: "Failed to initialize encrypted vault."
        }
      } finally {
        _busy.value = false
      }
    }
  }

  fun unlockWithPassphrase(passphrase: String) {
    val locked = gateState.value as? VaultGateState.Locked ?: return
    if (passphrase.isEmpty()) {
      _errorBanner.value = "Enter your Master Vault Passphrase."
      return
    }
    viewModelScope.launch {
      _busy.value = true
      _errorBanner.value = null
      try {
        val ok = withContext(Dispatchers.Default) {
          cryptoManager.unlockWithPassphrase(
            passphrase = passphrase,
            saltBase64 = locked.config.saltBase64,
            iterations = locked.config.iterations.toInt(),
            verifierCiphertext = locked.config.verifierCiphertext,
            verifierIv = locked.config.verifierIv,
          )
        }
        if (!ok) {
          _errorBanner.value = "Incorrect Master Vault Passphrase. Please try again."
        }
      } finally {
        _busy.value = false
      }
    }
  }

  fun completeBiometricQuickUnlock(authenticatedCipher: Cipher) {
    val locked = gateState.value as? VaultGateState.Locked ?: return
    viewModelScope.launch {
      _busy.value = true
      _errorBanner.value = null
      try {
        val ok = withContext(Dispatchers.Default) {
          cryptoManager.unwrapAndUnlockMasterKey(
            authenticatedCipher = authenticatedCipher,
            wrappedCiphertextBase64 = locked.wrappedKeyCiphertext,
            verifierCiphertext = locked.config.verifierCiphertext,
            verifierIv = locked.config.verifierIv,
          )
        }
        if (!ok) {
          prefsRepo.clearBiometricWrappedKey()
          _errorBanner.value = "Biometric unlock expired or passphrase changed on another device. Enter your Master Passphrase."
        }
      } finally {
        _busy.value = false
      }
    }
  }

  fun saveBiometricQuickUnlock(authenticatedCipher: Cipher, onDone: (Result<Unit>) -> Unit) {
    viewModelScope.launch {
      val result = runCatching {
        val blob = cryptoManager.wrapCurrentMasterKey(authenticatedCipher)
        prefsRepo.saveBiometricWrappedKey(currentUserId, blob.ciphertextBase64, blob.ivBase64)
      }
      onDone(result)
    }
  }

  fun disableBiometricQuickUnlock() {
    viewModelScope.launch { prefsRepo.clearBiometricWrappedKey() }
  }

  fun lockVault() {
    cryptoManager.lock()
  }

  private companion object {
    const val TAG = "AuthVaultVM"
  }
}
