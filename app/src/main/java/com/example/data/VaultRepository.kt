package com.example.data

import com.example.data.model.KnownHostDoc
import com.example.data.model.SessionProfileDoc
import com.example.data.model.StoredKeyDoc
import com.example.data.model.VaultConfigDoc
import kotlinx.coroutines.flow.Flow

/**
 * Unified repository contract implemented by both [com.example.data.firebase.VaultFirestoreRepository]
 * (cloud-synced E2EE vault via Google Sign-In) and [com.example.data.local.LocalGuestVaultRepository]
 * (offline, device-local encrypted vault for Guest Mode without login).
 */
interface VaultRepository {
  fun observeVaultConfig(userId: String): Flow<VaultConfigDoc?>

  suspend fun createVaultConfig(
    saltBase64: String,
    iterations: Long,
    verifierCiphertext: String,
    verifierIv: String,
    schemaVersion: Long = 1L,
  ): Result<Unit>

  suspend fun rotateVaultAndReencrypt(
    saltBase64: String,
    iterations: Long,
    verifierCiphertext: String,
    verifierIv: String,
    reencryptedProfiles: List<Triple<String, String, String>>,
    reencryptedKeys: List<Triple<String, String, String>>,
  ): Result<Unit>

  fun observeProfiles(userId: String): Flow<List<SessionProfileDoc>>
  suspend fun saveProfile(doc: SessionProfileDoc): Result<String>
  suspend fun toggleProfilePinned(profileId: String, pinned: Boolean): Result<Unit>
  suspend fun markProfileConnected(profileId: String): Result<Unit>
  suspend fun deleteProfile(profileId: String): Result<Unit>

  fun observeKeys(userId: String): Flow<List<StoredKeyDoc>>
  suspend fun createKey(doc: StoredKeyDoc): Result<String>
  suspend fun renameKey(keyId: String, newLabel: String, deviceLabel: String): Result<Unit>
  suspend fun deleteKey(keyId: String): Result<Unit>

  fun observeKnownHosts(userId: String): Flow<List<KnownHostDoc>>
  suspend fun upsertKnownHost(
    hostPort: String,
    algorithm: String,
    fingerprintSha256: String,
    publicKeyBase64: String,
  ): Result<Unit>
  suspend fun deleteKnownHost(hostId: String): Result<Unit>
}
