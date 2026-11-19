package com.example.protocol

import android.nfc.Tag
import com.example.crypto.Fido2AssertionResult
import com.example.crypto.Fido2EnrollmentResult
import com.example.data.model.Fido2KeyHandlePayload
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow

data class HostKeyPrompt(
  val hostPort: String,
  val algorithm: String,
  val fingerprintSha256: String,
  val publicKeyBase64: String,
  val previousFingerprint: String?, // Non-null if key CHANGED (MITM warning!)
  val deferred: CompletableDeferred<Boolean>,
)

data class BiometricSignPrompt(
  val keystoreAlias: String,
  val keyLabel: String,
  val hostLabel: String,
  val dataToSign: ByteArray,
  val deferred: CompletableDeferred<ByteArray>,
)

data class Fido2SignPrompt(
  val keyLabel: String,
  val hostLabel: String,
  val payload: Fido2KeyHandlePayload,
  val dataToSign: ByteArray,
  val deferred: CompletableDeferred<Fido2AssertionResult>,
)

data class Fido2EnrollPrompt(
  val label: String,
  val preferEd25519: Boolean,
  val rpId: String,
  val residentKey: Boolean,
  val userVerificationRequired: Boolean,
  val deferred: CompletableDeferred<Fido2EnrollmentResult>,
)

/**
 * Coordinates interactive security prompts (TOFU Host Keys, BiometricPrompt CryptoObject signing,
 * and USB-C/NFC FIDO2 CTAP2 touch & PIN prompts) between background network threads and the UI.
 */
class HardwareAuthCoordinator {
  private val _hostKeyPrompt = MutableStateFlow<HostKeyPrompt?>(null)
  val hostKeyPrompt: StateFlow<HostKeyPrompt?> = _hostKeyPrompt.asStateFlow()

  private val _biometricPrompt = MutableStateFlow<BiometricSignPrompt?>(null)
  val biometricPrompt: StateFlow<BiometricSignPrompt?> = _biometricPrompt.asStateFlow()

  private val _fido2SignPrompt = MutableStateFlow<Fido2SignPrompt?>(null)
  val fido2SignPrompt: StateFlow<Fido2SignPrompt?> = _fido2SignPrompt.asStateFlow()

  private val _fido2EnrollPrompt = MutableStateFlow<Fido2EnrollPrompt?>(null)
  val fido2EnrollPrompt: StateFlow<Fido2EnrollPrompt?> = _fido2EnrollPrompt.asStateFlow()

  private val _nfcTags = MutableSharedFlow<Tag>(extraBufferCapacity = 4)
  val nfcTags: SharedFlow<Tag> = _nfcTags.asSharedFlow()

  fun onNfcTagDiscovered(tag: Tag) {
    _nfcTags.tryEmit(tag)
  }

  suspend fun requestHostKeyApproval(
    hostPort: String,
    algorithm: String,
    fingerprintSha256: String,
    publicKeyBase64: String,
    previousFingerprint: String?,
  ): Boolean {
    val deferred = CompletableDeferred<Boolean>()
    _hostKeyPrompt.value = HostKeyPrompt(
      hostPort = hostPort,
      algorithm = algorithm,
      fingerprintSha256 = fingerprintSha256,
      publicKeyBase64 = publicKeyBase64,
      previousFingerprint = previousFingerprint,
      deferred = deferred,
    )
    return try {
      deferred.await()
    } finally {
      if (_hostKeyPrompt.value?.deferred === deferred) {
        _hostKeyPrompt.value = null
      }
    }
  }

  fun resolveHostKeyPrompt(approved: Boolean) {
    val current = _hostKeyPrompt.value ?: return
    _hostKeyPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.complete(approved)
    }
  }

  suspend fun requestBiometricSignature(
    keystoreAlias: String,
    keyLabel: String,
    hostLabel: String,
    dataToSign: ByteArray,
  ): ByteArray {
    val deferred = CompletableDeferred<ByteArray>()
    _biometricPrompt.value = BiometricSignPrompt(
      keystoreAlias = keystoreAlias,
      keyLabel = keyLabel,
      hostLabel = hostLabel,
      dataToSign = dataToSign,
      deferred = deferred,
    )
    return try {
      deferred.await()
    } finally {
      if (_biometricPrompt.value?.deferred === deferred) {
        _biometricPrompt.value = null
      }
    }
  }

  fun completeBiometricSign(signatureBlob: ByteArray) {
    val current = _biometricPrompt.value ?: return
    _biometricPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.complete(signatureBlob)
    }
  }

  fun failBiometricSign(error: Throwable) {
    val current = _biometricPrompt.value ?: return
    _biometricPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.completeExceptionally(error)
    }
  }

  suspend fun requestFido2Assertion(
    keyLabel: String,
    hostLabel: String,
    payload: Fido2KeyHandlePayload,
    dataToSign: ByteArray,
  ): Fido2AssertionResult {
    val deferred = CompletableDeferred<Fido2AssertionResult>()
    _fido2SignPrompt.value = Fido2SignPrompt(
      keyLabel = keyLabel,
      hostLabel = hostLabel,
      payload = payload,
      dataToSign = dataToSign,
      deferred = deferred,
    )
    return try {
      deferred.await()
    } finally {
      if (_fido2SignPrompt.value?.deferred === deferred) {
        _fido2SignPrompt.value = null
      }
    }
  }

  fun completeFido2Sign(result: Fido2AssertionResult) {
    val current = _fido2SignPrompt.value ?: return
    _fido2SignPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.complete(result)
    }
  }

  fun failFido2Sign(error: Throwable) {
    val current = _fido2SignPrompt.value ?: return
    _fido2SignPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.completeExceptionally(error)
    }
  }

  suspend fun requestFido2Enrollment(
    label: String,
    preferEd25519: Boolean,
    rpId: String,
    residentKey: Boolean,
    userVerificationRequired: Boolean,
  ): Fido2EnrollmentResult {
    val deferred = CompletableDeferred<Fido2EnrollmentResult>()
    _fido2EnrollPrompt.value = Fido2EnrollPrompt(
      label = label,
      preferEd25519 = preferEd25519,
      rpId = rpId,
      residentKey = residentKey,
      userVerificationRequired = userVerificationRequired,
      deferred = deferred,
    )
    return try {
      deferred.await()
    } finally {
      if (_fido2EnrollPrompt.value?.deferred === deferred) {
        _fido2EnrollPrompt.value = null
      }
    }
  }

  fun completeFido2Enroll(result: Fido2EnrollmentResult) {
    val current = _fido2EnrollPrompt.value ?: return
    _fido2EnrollPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.complete(result)
    }
  }

  fun failFido2Enroll(error: Throwable) {
    val current = _fido2EnrollPrompt.value ?: return
    _fido2EnrollPrompt.value = null
    if (!current.deferred.isCompleted) {
      current.deferred.completeExceptionally(error)
    }
  }
}
