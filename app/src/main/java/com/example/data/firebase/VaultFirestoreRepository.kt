package com.example.data.firebase

import android.content.Context
import com.example.R
import com.example.data.VaultRepository
import com.example.data.model.KnownHostDoc
import com.example.data.model.SessionProfileDoc
import com.example.data.model.StoredKeyDoc
import com.example.data.model.VaultConfigDoc
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await

class VaultFirestoreRepository(
  private val db: FirebaseFirestore,
  private val auth: FirebaseAuth = Firebase.auth,
) : VaultRepository {
  // CRITICAL: Always initialize with the named database from R.string.firestore_database_id
  constructor(context: Context) : this(
    FirebaseFirestore.getInstance(
      context.applicationContext.getString(R.string.firestore_database_id)
    )
  )

  private fun requireUserId(): String {
    return auth.currentUser?.uid
      ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")
  }

  private fun vaultConfigDoc(uid: String) =
    db.collection("users").document(uid).collection("vault").document("config")

  private fun profilesCol(uid: String) =
    db.collection("users").document(uid).collection("profiles")

  private fun keysCol(uid: String) =
    db.collection("users").document(uid).collection("keys")

  private fun knownHostsCol(uid: String) =
    db.collection("users").document(uid).collection("knownHosts")

  // --- Vault Config ---

  override fun observeVaultConfig(userId: String): Flow<VaultConfigDoc?> = flow {
    val path = "users/$userId/vault/config"
    emitAll(
      vaultConfigDoc(userId)
        .snapshots()
        .map { snapshot ->
          if (snapshot.exists()) {
            snapshot.toObject(VaultConfigDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
          } else {
            null
          }
        }
        .catch { error ->
          logFlowError(error, OperationType.GET, path, userId)
          throw error
        }
    )
  }

  override suspend fun createVaultConfig(
    saltBase64: String,
    iterations: Long,
    verifierCiphertext: String,
    verifierIv: String,
    schemaVersion: Long,
  ): Result<Unit> {
    var path = "users/unauthenticated/vault/config"
    return try {
      val uid = requireUserId()
      path = "users/$uid/vault/config"
      require(saltBase64.length in 1..256)
      require(iterations in 100_000L..1_000_000L)
      require(verifierCiphertext.length in 1..1024)
      require(verifierIv.length in 1..128)
      val payload = mapOf(
        "userId" to uid,
        "saltBase64" to saltBase64,
        "iterations" to iterations,
        "verifierCiphertext" to verifierCiphertext,
        "verifierIv" to verifierIv,
        "schemaVersion" to schemaVersion,
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp(),
      )
      vaultConfigDoc(uid).set(payload).await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.CREATE, path)
      Result.failure(e)
    }
  }

  override suspend fun rotateVaultAndReencrypt(
    saltBase64: String,
    iterations: Long,
    verifierCiphertext: String,
    verifierIv: String,
    reencryptedProfiles: List<Triple<String, String, String>>, // (profileId, encryptedSecrets, iv)
    reencryptedKeys: List<Triple<String, String, String>>, // (keyId, encryptedMaterial, iv)
  ): Result<Unit> {
    var path = "users/unauthenticated/vault/config"
    return try {
      val uid = requireUserId()
      path = "users/$uid/vault/config"
      val batch = db.batch()
      batch.update(
        vaultConfigDoc(uid),
        mapOf(
          "saltBase64" to saltBase64,
          "iterations" to iterations,
          "verifierCiphertext" to verifierCiphertext,
          "verifierIv" to verifierIv,
          "schemaVersion" to 1L,
          "updatedAt" to FieldValue.serverTimestamp(),
        ),
      )
      for ((profileId, encSecrets, iv) in reencryptedProfiles) {
        if (profileId.isNotBlank()) {
          batch.update(
            profilesCol(uid).document(profileId),
            mapOf(
              "encryptedSecrets" to encSecrets,
              "secretsIv" to iv,
              "updatedAt" to FieldValue.serverTimestamp(),
            ),
          )
        }
      }
      for ((keyId, encMat, iv) in reencryptedKeys) {
        if (keyId.isNotBlank()) {
          batch.update(
            keysCol(uid).document(keyId),
            mapOf(
              "encryptedKeyMaterial" to encMat,
              "materialIv" to iv,
              "updatedAt" to FieldValue.serverTimestamp(),
            ),
          )
        }
      }
      batch.commit().await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.UPDATE, path)
      Result.failure(e)
    }
  }

  // --- Session Profiles ---

  override fun observeProfiles(userId: String): Flow<List<SessionProfileDoc>> = flow {
    val path = "users/$userId/profiles"
    emitAll(
      profilesCol(userId)
        .snapshots()
        .map { snapshot ->
          snapshot.toObjects(
            SessionProfileDoc::class.java,
            DocumentSnapshot.ServerTimestampBehavior.ESTIMATE,
          )
        }
        .catch { error ->
          logFlowError(error, OperationType.LIST, path, userId)
          throw error
        }
    )
  }

  override suspend fun saveProfile(doc: SessionProfileDoc): Result<String> {
    var path = "users/unauthenticated/profiles"
    return try {
      val uid = requireUserId()
      val nameTrimmed = doc.name.trim().take(80)
      val hostTrimmed = doc.host.trim().take(255)
      require(nameTrimmed.isNotEmpty()) { "Profile name is required" }
      require(hostTrimmed.isNotEmpty()) { "Hostname is required" }
      val validPort = doc.port.coerceIn(1L, 65535L)

      val isNew = doc.id.isBlank()
      val docRef = if (isNew) profilesCol(uid).document() else profilesCol(uid).document(doc.id)
      path = docRef.path

      if (isNew) {
        val payload = mapOf(
          "userId" to uid,
          "name" to nameTrimmed,
          "groupName" to doc.groupName.trim().take(40),
          "protocol" to doc.protocol,
          "host" to hostTrimmed,
          "port" to validPort,
          "username" to doc.username.trim().take(128),
          "authType" to doc.authType,
          "linkedKeyId" to doc.linkedKeyId.take(128),
          "pinned" to doc.pinned,
          "encryptedSecrets" to doc.encryptedSecrets.take(16384),
          "secretsIv" to doc.secretsIv.take(128),
          "createdAt" to FieldValue.serverTimestamp(),
          "updatedAt" to FieldValue.serverTimestamp(),
        )
        docRef.set(payload).await()
      } else {
        val updates = mapOf(
          "name" to nameTrimmed,
          "groupName" to doc.groupName.trim().take(40),
          "protocol" to doc.protocol,
          "host" to hostTrimmed,
          "port" to validPort,
          "username" to doc.username.trim().take(128),
          "authType" to doc.authType,
          "linkedKeyId" to doc.linkedKeyId.take(128),
          "pinned" to doc.pinned,
          "encryptedSecrets" to doc.encryptedSecrets.take(16384),
          "secretsIv" to doc.secretsIv.take(128),
          "updatedAt" to FieldValue.serverTimestamp(),
        )
        docRef.update(updates).await()
      }
      Result.success(docRef.id)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, if (doc.id.isBlank()) OperationType.CREATE else OperationType.UPDATE, path)
      Result.failure(e)
    }
  }

  override suspend fun toggleProfilePinned(profileId: String, pinned: Boolean): Result<Unit> {
    var path = "users/unauthenticated/profiles/$profileId"
    return try {
      val uid = requireUserId()
      require(profileId.isNotBlank())
      val docRef = profilesCol(uid).document(profileId)
      path = docRef.path
      docRef.update(
        mapOf(
          "pinned" to pinned,
          "updatedAt" to FieldValue.serverTimestamp(),
        )
      ).await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.UPDATE, path)
      Result.failure(e)
    }
  }

  override suspend fun markProfileConnected(profileId: String): Result<Unit> {
    if (profileId.isBlank()) return Result.success(Unit)
    var path = "users/unauthenticated/profiles/$profileId"
    return try {
      val uid = requireUserId()
      val docRef = profilesCol(uid).document(profileId)
      path = docRef.path
      docRef.update(
        mapOf(
          "lastConnectedAt" to FieldValue.serverTimestamp(),
          "updatedAt" to FieldValue.serverTimestamp(),
        )
      ).await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.UPDATE, path)
      Result.failure(e)
    }
  }

  override suspend fun deleteProfile(profileId: String): Result<Unit> {
    var path = "users/unauthenticated/profiles/$profileId"
    return try {
      val uid = requireUserId()
      require(profileId.isNotBlank())
      val docRef = profilesCol(uid).document(profileId)
      path = docRef.path
      docRef.delete().await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.DELETE, path)
      Result.failure(e)
    }
  }

  // --- Stored Keys ---

  override fun observeKeys(userId: String): Flow<List<StoredKeyDoc>> = flow {
    val path = "users/$userId/keys"
    emitAll(
      keysCol(userId)
        .snapshots()
        .map { snapshot ->
          snapshot.toObjects(
            StoredKeyDoc::class.java,
            DocumentSnapshot.ServerTimestampBehavior.ESTIMATE,
          )
        }
        .catch { error ->
          logFlowError(error, OperationType.LIST, path, userId)
          throw error
        }
    )
  }

  override suspend fun createKey(doc: StoredKeyDoc): Result<String> {
    var path = "users/unauthenticated/keys"
    return try {
      val uid = requireUserId()
      val labelTrimmed = doc.label.trim().take(80)
      require(labelTrimmed.isNotEmpty()) { "Key label is required" }
      require(doc.publicKeyOpenSsh.isNotBlank()) { "Public key is required" }
      val docRef = if (doc.id.isNotBlank()) keysCol(uid).document(doc.id) else keysCol(uid).document()
      path = docRef.path
      val payload = mapOf(
        "userId" to uid,
        "label" to labelTrimmed,
        "keyType" to doc.keyType,
        "publicKeyOpenSsh" to doc.publicKeyOpenSsh.take(4096),
        "fingerprintSha256" to doc.fingerprintSha256.take(128),
        "deviceOnly" to doc.deviceOnly,
        "deviceLabel" to doc.deviceLabel.take(80),
        "rpId" to doc.rpId.take(128),
        "encryptedKeyMaterial" to doc.encryptedKeyMaterial.take(32768),
        "materialIv" to doc.materialIv.take(128),
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp(),
      )
      docRef.set(payload).await()
      Result.success(docRef.id)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.CREATE, path)
      Result.failure(e)
    }
  }

  override suspend fun renameKey(keyId: String, newLabel: String, deviceLabel: String): Result<Unit> {
    var path = "users/unauthenticated/keys/$keyId"
    return try {
      val uid = requireUserId()
      require(keyId.isNotBlank())
      val trimmed = newLabel.trim().take(80)
      require(trimmed.isNotEmpty())
      val docRef = keysCol(uid).document(keyId)
      path = docRef.path
      docRef.update(
        mapOf(
          "label" to trimmed,
          "deviceLabel" to deviceLabel.take(80),
          "updatedAt" to FieldValue.serverTimestamp(),
        )
      ).await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.UPDATE, path)
      Result.failure(e)
    }
  }

  override suspend fun deleteKey(keyId: String): Result<Unit> {
    var path = "users/unauthenticated/keys/$keyId"
    return try {
      val uid = requireUserId()
      require(keyId.isNotBlank())
      val docRef = keysCol(uid).document(keyId)
      path = docRef.path
      docRef.delete().await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.DELETE, path)
      Result.failure(e)
    }
  }

  // --- Known Hosts (TOFU) ---

  override fun observeKnownHosts(userId: String): Flow<List<KnownHostDoc>> = flow {
    val path = "users/$userId/knownHosts"
    emitAll(
      knownHostsCol(userId)
        .snapshots()
        .map { snapshot ->
          snapshot.toObjects(
            KnownHostDoc::class.java,
            DocumentSnapshot.ServerTimestampBehavior.ESTIMATE,
          )
        }
        .catch { error ->
          logFlowError(error, OperationType.LIST, path, userId)
          throw error
        }
    )
  }

  override suspend fun upsertKnownHost(
    hostPort: String,
    algorithm: String,
    fingerprintSha256: String,
    publicKeyBase64: String,
  ): Result<Unit> {
    val docId = sanitizeKnownHostId(hostPort)
    var path = "users/unauthenticated/knownHosts/$docId"
    return try {
      val uid = requireUserId()
      val docRef = knownHostsCol(uid).document(docId)
      path = docRef.path
      val existing = docRef.get().await()
      if (existing.exists()) {
        docRef.update(
          mapOf(
            "algorithm" to algorithm.take(64),
            "fingerprintSha256" to fingerprintSha256.take(128),
            "publicKeyBase64" to publicKeyBase64.take(4096),
            "updatedAt" to FieldValue.serverTimestamp(),
          )
        ).await()
      } else {
        docRef.set(
          mapOf(
            "userId" to uid,
            "hostPort" to hostPort.take(265),
            "algorithm" to algorithm.take(64),
            "fingerprintSha256" to fingerprintSha256.take(128),
            "publicKeyBase64" to publicKeyBase64.take(4096),
            "createdAt" to FieldValue.serverTimestamp(),
            "updatedAt" to FieldValue.serverTimestamp(),
          )
        ).await()
      }
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.WRITE, path)
      Result.failure(e)
    }
  }

  override suspend fun deleteKnownHost(hostId: String): Result<Unit> {
    var path = "users/unauthenticated/knownHosts/$hostId"
    return try {
      val uid = requireUserId()
      require(hostId.isNotBlank())
      val docRef = knownHostsCol(uid).document(hostId)
      path = docRef.path
      docRef.delete().await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.DELETE, path)
      Result.failure(e)
    }
  }

  private fun sanitizeKnownHostId(hostPort: String): String {
    val cleaned = hostPort.replace(Regex("[^a-zA-Z0-9_\\-]"), "_")
    return "kh_${cleaned.take(110)}"
  }

  private fun logFlowError(
    error: Throwable,
    operation: OperationType,
    path: String,
    expectedUid: String,
  ) {
    val firestoreError = generateSequence(error) { it.cause }
      .filterIsInstance<FirebaseFirestoreException>()
      .firstOrNull()
    if (firestoreError == null && error is CancellationException) return
    val toLog = firestoreError ?: (error as? Exception)
    if (toLog != null && auth.currentUser?.uid == expectedUid) {
      handleFirestoreError(toLog, operation, path)
    }
  }
}
