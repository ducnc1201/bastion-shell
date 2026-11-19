package com.example.data.local

import android.content.Context
import android.util.Log
import com.example.data.VaultRepository
import com.example.data.model.KnownHostDoc
import com.example.data.model.SessionProfileDoc
import com.example.data.model.StoredKeyDoc
import com.example.data.model.VaultConfigDoc
import com.google.firebase.Timestamp
import java.io.File
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * 100% device-local encrypted vault repository for Guest Mode (no Google Sign-In or Firestore).
 * All host secrets and private keys remain AES-256-GCM encrypted by [com.example.crypto.VaultCryptoManager]
 * before being written atomically to app-private internal storage.
 */
class LocalGuestVaultRepository(context: Context) : VaultRepository {

  private val storageFile = File(context.applicationContext.filesDir, FILE_NAME)
  private val mutex = Mutex()

  private data class LocalVaultSnapshot(
    val config: VaultConfigDoc? = null,
    val profiles: List<SessionProfileDoc> = emptyList(),
    val keys: List<StoredKeyDoc> = emptyList(),
    val knownHosts: List<KnownHostDoc> = emptyList(),
  )

  private val state = MutableStateFlow(loadFromDisk())

  override fun observeVaultConfig(userId: String): Flow<VaultConfigDoc?> =
    state.map { it.config }

  override suspend fun createVaultConfig(
    saltBase64: String,
    iterations: Long,
    verifierCiphertext: String,
    verifierIv: String,
    schemaVersion: Long,
  ): Result<Unit> = runCatching {
    require(saltBase64.length in 1..256)
    require(iterations in 100_000L..1_000_000L)
    require(verifierCiphertext.length in 1..1024)
    require(verifierIv.length in 1..128)
    val now = Timestamp.now()
    mutate { snap ->
      snap.copy(
        config = VaultConfigDoc(
          id = "config",
          userId = LOCAL_GUEST_UID,
          saltBase64 = saltBase64,
          iterations = iterations,
          verifierCiphertext = verifierCiphertext,
          verifierIv = verifierIv,
          schemaVersion = schemaVersion,
          createdAt = now,
          updatedAt = now,
        )
      )
    }
  }

  override suspend fun rotateVaultAndReencrypt(
    saltBase64: String,
    iterations: Long,
    verifierCiphertext: String,
    verifierIv: String,
    reencryptedProfiles: List<Triple<String, String, String>>,
    reencryptedKeys: List<Triple<String, String, String>>,
  ): Result<Unit> = runCatching {
    val now = Timestamp.now()
    val profileMap = reencryptedProfiles.associate { it.first to (it.second to it.third) }
    val keyMap = reencryptedKeys.associate { it.first to (it.second to it.third) }
    mutate { snap ->
      val currentCfg = snap.config ?: VaultConfigDoc(id = "config", userId = LOCAL_GUEST_UID, createdAt = now)
      snap.copy(
        config = currentCfg.copy(
          saltBase64 = saltBase64,
          iterations = iterations,
          verifierCiphertext = verifierCiphertext,
          verifierIv = verifierIv,
          schemaVersion = 1L,
          updatedAt = now,
        ),
        profiles = snap.profiles.map { p ->
          val pair = profileMap[p.id]
          if (pair != null) p.copy(encryptedSecrets = pair.first, secretsIv = pair.second, updatedAt = now) else p
        },
        keys = snap.keys.map { k ->
          val pair = keyMap[k.id]
          if (pair != null) k.copy(encryptedKeyMaterial = pair.first, materialIv = pair.second, updatedAt = now) else k
        },
      )
    }
  }

  override fun observeProfiles(userId: String): Flow<List<SessionProfileDoc>> =
    state.map { it.profiles }

  override suspend fun saveProfile(doc: SessionProfileDoc): Result<String> = runCatching {
    val nameTrimmed = doc.name.trim().take(80)
    val hostTrimmed = doc.host.trim().take(255)
    require(nameTrimmed.isNotEmpty()) { "Profile name is required" }
    require(hostTrimmed.isNotEmpty()) { "Hostname is required" }
    val validPort = doc.port.coerceIn(1L, 65535L)
    val now = Timestamp.now()
    val id = doc.id.ifBlank { UUID.randomUUID().toString() }

    mutate { snap ->
      val existing = snap.profiles.firstOrNull { it.id == id }
      val saved = SessionProfileDoc(
        id = id,
        userId = LOCAL_GUEST_UID,
        name = nameTrimmed,
        groupName = doc.groupName.trim().take(40),
        protocol = doc.protocol,
        host = hostTrimmed,
        port = validPort,
        username = doc.username.trim().take(128),
        authType = doc.authType,
        linkedKeyId = doc.linkedKeyId.take(128),
        pinned = doc.pinned,
        encryptedSecrets = doc.encryptedSecrets.take(16384),
        secretsIv = doc.secretsIv.take(128),
        lastConnectedAt = existing?.lastConnectedAt,
        createdAt = existing?.createdAt ?: now,
        updatedAt = now,
      )
      val next = snap.profiles.filterNot { it.id == id } + saved
      snap.copy(profiles = next)
    }
    id
  }

  override suspend fun toggleProfilePinned(profileId: String, pinned: Boolean): Result<Unit> = runCatching {
    require(profileId.isNotBlank())
    val now = Timestamp.now()
    mutate { snap ->
      snap.copy(
        profiles = snap.profiles.map { p ->
          if (p.id == profileId) p.copy(pinned = pinned, updatedAt = now) else p
        }
      )
    }
  }

  override suspend fun markProfileConnected(profileId: String): Result<Unit> = runCatching {
    if (profileId.isBlank()) return@runCatching
    val now = Timestamp.now()
    mutate { snap ->
      snap.copy(
        profiles = snap.profiles.map { p ->
          if (p.id == profileId) p.copy(lastConnectedAt = now, updatedAt = now) else p
        }
      )
    }
  }

  override suspend fun deleteProfile(profileId: String): Result<Unit> = runCatching {
    require(profileId.isNotBlank())
    mutate { snap -> snap.copy(profiles = snap.profiles.filterNot { it.id == profileId }) }
  }

  override fun observeKeys(userId: String): Flow<List<StoredKeyDoc>> =
    state.map { it.keys }

  override suspend fun createKey(doc: StoredKeyDoc): Result<String> = runCatching {
    val labelTrimmed = doc.label.trim().take(80)
    require(labelTrimmed.isNotEmpty()) { "Key label is required" }
    require(doc.publicKeyOpenSsh.isNotBlank()) { "Public key is required" }
    val now = Timestamp.now()
    val id = doc.id.ifBlank { UUID.randomUUID().toString() }
    val saved = StoredKeyDoc(
      id = id,
      userId = LOCAL_GUEST_UID,
      label = labelTrimmed,
      keyType = doc.keyType,
      publicKeyOpenSsh = doc.publicKeyOpenSsh.take(4096),
      fingerprintSha256 = doc.fingerprintSha256.take(128),
      deviceOnly = doc.deviceOnly,
      deviceLabel = doc.deviceLabel.take(80),
      rpId = doc.rpId.take(128),
      encryptedKeyMaterial = doc.encryptedKeyMaterial.take(32768),
      materialIv = doc.materialIv.take(128),
      createdAt = now,
      updatedAt = now,
    )
    mutate { snap -> snap.copy(keys = snap.keys.filterNot { it.id == id } + saved) }
    id
  }

  override suspend fun renameKey(keyId: String, newLabel: String, deviceLabel: String): Result<Unit> = runCatching {
    require(keyId.isNotBlank())
    val trimmed = newLabel.trim().take(80)
    require(trimmed.isNotEmpty())
    val now = Timestamp.now()
    mutate { snap ->
      snap.copy(
        keys = snap.keys.map { k ->
          if (k.id == keyId) k.copy(label = trimmed, deviceLabel = deviceLabel.take(80), updatedAt = now) else k
        }
      )
    }
  }

  override suspend fun deleteKey(keyId: String): Result<Unit> = runCatching {
    require(keyId.isNotBlank())
    mutate { snap -> snap.copy(keys = snap.keys.filterNot { it.id == keyId }) }
  }

  override fun observeKnownHosts(userId: String): Flow<List<KnownHostDoc>> =
    state.map { it.knownHosts }

  override suspend fun upsertKnownHost(
    hostPort: String,
    algorithm: String,
    fingerprintSha256: String,
    publicKeyBase64: String,
  ): Result<Unit> = runCatching {
    val docId = sanitizeKnownHostId(hostPort)
    val now = Timestamp.now()
    mutate { snap ->
      val existing = snap.knownHosts.firstOrNull { it.id == docId }
      val saved = KnownHostDoc(
        id = docId,
        userId = LOCAL_GUEST_UID,
        hostPort = hostPort.take(265),
        algorithm = algorithm.take(64),
        fingerprintSha256 = fingerprintSha256.take(128),
        publicKeyBase64 = publicKeyBase64.take(4096),
        createdAt = existing?.createdAt ?: now,
        updatedAt = now,
      )
      snap.copy(knownHosts = snap.knownHosts.filterNot { it.id == docId } + saved)
    }
  }

  override suspend fun deleteKnownHost(hostId: String): Result<Unit> = runCatching {
    require(hostId.isNotBlank())
    mutate { snap -> snap.copy(knownHosts = snap.knownHosts.filterNot { it.id == hostId }) }
  }

  private suspend fun mutate(transform: (LocalVaultSnapshot) -> LocalVaultSnapshot) {
    mutex.withLock {
      val updated = transform(state.value)
      withContext(Dispatchers.IO) {
        saveToDisk(updated)
      }
      state.value = updated
    }
  }

  private fun saveToDisk(snapshot: LocalVaultSnapshot) {
    val root = JSONObject()
    snapshot.config?.let { cfg ->
      root.put(
        "config",
        JSONObject().apply {
          put("saltBase64", cfg.saltBase64)
          put("iterations", cfg.iterations)
          put("verifierCiphertext", cfg.verifierCiphertext)
          put("verifierIv", cfg.verifierIv)
          put("schemaVersion", cfg.schemaVersion)
          put("createdAtSec", cfg.createdAt?.seconds ?: 0L)
          put("updatedAtSec", cfg.updatedAt?.seconds ?: 0L)
        }
      )
    }
    root.put(
      "profiles",
      JSONArray().apply {
        snapshot.profiles.forEach { p ->
          put(
            JSONObject().apply {
              put("id", p.id)
              put("name", p.name)
              put("groupName", p.groupName)
              put("protocol", p.protocol)
              put("host", p.host)
              put("port", p.port)
              put("username", p.username)
              put("authType", p.authType)
              put("linkedKeyId", p.linkedKeyId)
              put("pinned", p.pinned)
              put("encryptedSecrets", p.encryptedSecrets)
              put("secretsIv", p.secretsIv)
              put("lastConnectedAtSec", p.lastConnectedAt?.seconds ?: 0L)
              put("createdAtSec", p.createdAt?.seconds ?: 0L)
              put("updatedAtSec", p.updatedAt?.seconds ?: 0L)
            }
          )
        }
      }
    )
    root.put(
      "keys",
      JSONArray().apply {
        snapshot.keys.forEach { k ->
          put(
            JSONObject().apply {
              put("id", k.id)
              put("label", k.label)
              put("keyType", k.keyType)
              put("publicKeyOpenSsh", k.publicKeyOpenSsh)
              put("fingerprintSha256", k.fingerprintSha256)
              put("deviceOnly", k.deviceOnly)
              put("deviceLabel", k.deviceLabel)
              put("rpId", k.rpId)
              put("encryptedKeyMaterial", k.encryptedKeyMaterial)
              put("materialIv", k.materialIv)
              put("createdAtSec", k.createdAt?.seconds ?: 0L)
              put("updatedAtSec", k.updatedAt?.seconds ?: 0L)
            }
          )
        }
      }
    )
    root.put(
      "knownHosts",
      JSONArray().apply {
        snapshot.knownHosts.forEach { h ->
          put(
            JSONObject().apply {
              put("id", h.id)
              put("hostPort", h.hostPort)
              put("algorithm", h.algorithm)
              put("fingerprintSha256", h.fingerprintSha256)
              put("publicKeyBase64", h.publicKeyBase64)
              put("createdAtSec", h.createdAt?.seconds ?: 0L)
              put("updatedAtSec", h.updatedAt?.seconds ?: 0L)
            }
          )
        }
      }
    )

    val tmpFile = File(storageFile.parentFile, "$FILE_NAME.tmp")
    tmpFile.writeText(root.toString())
    if (!tmpFile.renameTo(storageFile)) {
      storageFile.writeText(root.toString())
      tmpFile.delete()
    }
  }

  private fun loadFromDisk(): LocalVaultSnapshot {
    if (!storageFile.exists()) return LocalVaultSnapshot()
    return try {
      val root = JSONObject(storageFile.readText())
      val cfgObj = root.optJSONObject("config")
      val config = cfgObj?.let {
        VaultConfigDoc(
          id = "config",
          userId = LOCAL_GUEST_UID,
          saltBase64 = it.optString("saltBase64", ""),
          iterations = it.optLong("iterations", 310_000L),
          verifierCiphertext = it.optString("verifierCiphertext", ""),
          verifierIv = it.optString("verifierIv", ""),
          schemaVersion = it.optLong("schemaVersion", 1L),
          createdAt = tsOrNull(it.optLong("createdAtSec", 0L)),
          updatedAt = tsOrNull(it.optLong("updatedAtSec", 0L)),
        )
      }

      val profilesArr = root.optJSONArray("profiles") ?: JSONArray()
      val profiles = buildList {
        for (i in 0 until profilesArr.length()) {
          val o = profilesArr.optJSONObject(i) ?: continue
          add(
            SessionProfileDoc(
              id = o.optString("id", ""),
              userId = LOCAL_GUEST_UID,
              name = o.optString("name", ""),
              groupName = o.optString("groupName", ""),
              protocol = o.optString("protocol", "SSH"),
              host = o.optString("host", ""),
              port = o.optLong("port", 22L),
              username = o.optString("username", ""),
              authType = o.optString("authType", "PASSWORD"),
              linkedKeyId = o.optString("linkedKeyId", ""),
              pinned = o.optBoolean("pinned", false),
              encryptedSecrets = o.optString("encryptedSecrets", ""),
              secretsIv = o.optString("secretsIv", ""),
              lastConnectedAt = tsOrNull(o.optLong("lastConnectedAtSec", 0L)),
              createdAt = tsOrNull(o.optLong("createdAtSec", 0L)),
              updatedAt = tsOrNull(o.optLong("updatedAtSec", 0L)),
            )
          )
        }
      }

      val keysArr = root.optJSONArray("keys") ?: JSONArray()
      val keys = buildList {
        for (i in 0 until keysArr.length()) {
          val o = keysArr.optJSONObject(i) ?: continue
          add(
            StoredKeyDoc(
              id = o.optString("id", ""),
              userId = LOCAL_GUEST_UID,
              label = o.optString("label", ""),
              keyType = o.optString("keyType", "ED25519"),
              publicKeyOpenSsh = o.optString("publicKeyOpenSsh", ""),
              fingerprintSha256 = o.optString("fingerprintSha256", ""),
              deviceOnly = o.optBoolean("deviceOnly", false),
              deviceLabel = o.optString("deviceLabel", ""),
              rpId = o.optString("rpId", ""),
              encryptedKeyMaterial = o.optString("encryptedKeyMaterial", ""),
              materialIv = o.optString("materialIv", ""),
              createdAt = tsOrNull(o.optLong("createdAtSec", 0L)),
              updatedAt = tsOrNull(o.optLong("updatedAtSec", 0L)),
            )
          )
        }
      }

      val khArr = root.optJSONArray("knownHosts") ?: JSONArray()
      val knownHosts = buildList {
        for (i in 0 until khArr.length()) {
          val o = khArr.optJSONObject(i) ?: continue
          add(
            KnownHostDoc(
              id = o.optString("id", ""),
              userId = LOCAL_GUEST_UID,
              hostPort = o.optString("hostPort", ""),
              algorithm = o.optString("algorithm", ""),
              fingerprintSha256 = o.optString("fingerprintSha256", ""),
              publicKeyBase64 = o.optString("publicKeyBase64", ""),
              createdAt = tsOrNull(o.optLong("createdAtSec", 0L)),
              updatedAt = tsOrNull(o.optLong("updatedAtSec", 0L)),
            )
          )
        }
      }

      LocalVaultSnapshot(config = config, profiles = profiles, keys = keys, knownHosts = knownHosts)
    } catch (e: Exception) {
      Log.w(TAG, "Failed to read local guest vault; starting clean", e)
      LocalVaultSnapshot()
    }
  }

  private fun tsOrNull(sec: Long): Timestamp? = if (sec > 0L) Timestamp(sec, 0) else null

  private fun sanitizeKnownHostId(hostPort: String): String {
    val cleaned = hostPort.replace(Regex("[^a-zA-Z0-9_\\-]"), "_")
    return "kh_${cleaned.take(110)}"
  }

  companion object {
    const val LOCAL_GUEST_UID = "local_guest"
    private const val FILE_NAME = "bastion_guest_vault.json"
    private const val TAG = "LocalGuestVaultRepo"
  }
}
