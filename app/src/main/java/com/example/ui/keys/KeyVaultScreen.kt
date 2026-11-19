package com.example.ui.keys

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CloudDone
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.crypto.BiometricKeystoreManager
import com.example.data.model.KeyType
import com.example.data.model.UiState
import com.example.data.model.VaultKey
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.viewmodel.BastionViewModel
import java.nio.charset.StandardCharsets

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun KeyVaultScreen(
  viewModel: BastionViewModel,
) {
  val context = LocalContext.current
  val keysState by viewModel.keysState.collectAsStateWithLifecycle()
  val isGenerating by viewModel.isGeneratingKey.collectAsStateWithLifecycle()
  val isGuestMode = viewModel.isGuestMode

  var showGenerateDialog by remember { mutableStateOf(false) }
  var showImportDialog by remember { mutableStateOf(false) }
  var showBiometricDialog by remember { mutableStateOf(false) }
  var showFido2Dialog by remember { mutableStateOf(false) }
  var inspectingKey by remember { mutableStateOf<VaultKey?>(null) }
  var exportingKey by remember { mutableStateOf<VaultKey?>(null) }
  var deletingKey by remember { mutableStateOf<VaultKey?>(null) }

  // Pending SAF file payload so a single CreateDocument launcher handles exporting .pub, PEM, JSON, or authorized_keys
  var pendingExportContent by remember { mutableStateOf<Pair<String, String>?>(null) }
  val exportFileLauncher = rememberLauncherForActivityResult(
    ActivityResultContracts.CreateDocument("*/*"),
  ) { uri ->
    val payload = pendingExportContent
    pendingExportContent = null
    if (uri != null && payload != null) {
      runCatching {
        context.contentResolver.openOutputStream(uri)?.use { out ->
          out.write(payload.first.toByteArray(StandardCharsets.UTF_8))
          out.flush()
        } ?: throw IllegalStateException("Could not open output stream")
      }.onSuccess {
        viewModel.showToast(payload.second)
      }.onFailure { err ->
        viewModel.showToast(err.localizedMessage ?: "Export failed")
      }
    }
  }

  val allLoadedKeys = (keysState as? UiState.Success)?.data ?: emptyList()

  Scaffold(
    topBar = {
      TopAppBar(
        title = {
          Column {
            Text("SSH Key Vault", style = MaterialTheme.typography.titleLarge)
            Text(
              text = if (isGuestMode) {
                "Local Encrypted Vault • Biometric • FIDO2 SK"
              } else {
                "E2EE Synced • Hardware Biometric • FIDO2 SK"
              },
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        },
        actions = {
          if (allLoadedKeys.isNotEmpty()) {
            IconButton(
              onClick = {
                val combined = allLoadedKeys
                  .mapNotNull { it.publicKeyOpenSsh.trim().takeIf { s -> s.isNotEmpty() } }
                  .joinToString("\n") + "\n"
                pendingExportContent = combined to "Exported ${allLoadedKeys.size} public key(s) to authorized_keys"
                exportFileLauncher.launch("bastion_authorized_keys.pub")
              },
              modifier = Modifier.testTag("keys_export_all_pub_button"),
            ) {
              Icon(
                imageVector = Icons.Rounded.FileDownload,
                contentDescription = "Export all public keys",
              )
            }
          }
        },
      )
    },
  ) { innerPadding ->
    Box(
      modifier = Modifier
        .fillMaxSize()
        .padding(innerPadding),
      contentAlignment = Alignment.TopCenter,
    ) {
      Column(
        modifier = Modifier
          .widthIn(max = 720.dp)
          .fillMaxSize(),
      ) {
        if (isGenerating) {
          LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }

        when (val state = keysState) {
          UiState.Loading -> {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
              CircularProgressIndicator()
            }
          }
          is UiState.Error -> {
            Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
              Text(state.message, color = MaterialTheme.colorScheme.error)
            }
          }
          is UiState.Success -> {
            val allKeys = state.data
            val softwareKeys = allKeys.filter { !it.keyType.isHardware }
            val biometricKeys = allKeys.filter { it.keyType == KeyType.BIOMETRIC_ECDSA }
            val fido2Keys = allKeys.filter { it.keyType.isFido2 }

            LazyColumn(
              modifier = Modifier.fillMaxSize(),
              contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp),
              verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              item(key = "actions_header") {
                KeyActionPanel(
                  onGenerate = { showGenerateDialog = true },
                  onImport = { showImportDialog = true },
                  onEnrollBiometric = { showBiometricDialog = true },
                  onEnrollFido2 = { showFido2Dialog = true },
                  enabled = !isGenerating,
                )
              }

              if (allKeys.isEmpty()) {
                item(key = "empty_vault") {
                  Card(
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    modifier = Modifier.fillMaxWidth(),
                  ) {
                    Column(
                      modifier = Modifier.fillMaxWidth().padding(28.dp),
                      horizontalAlignment = Alignment.CenterHorizontally,
                      verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                      Icon(
                        imageVector = Icons.Rounded.VpnKey,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(44.dp),
                      )
                      Text("No SSH Keys Yet", style = MaterialTheme.typography.titleMedium)
                      Text(
                        text = if (isGuestMode) {
                          "Generate an Ed25519 keypair in your local encrypted vault, enroll a hardware Biometric Keystore key, or pair a USB-C / NFC FIDO2 ed25519-sk security key."
                        } else {
                          "Generate an Ed25519 keypair synced across your devices, enroll a hardware Biometric Keystore key, or pair a USB-C / NFC FIDO2 ed25519-sk security key."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                      )
                    }
                  }
                }
              }

              if (softwareKeys.isNotEmpty()) {
                item(key = "hdr_synced") {
                  VaultSectionHeader(
                    icon = if (isGuestMode) Icons.Rounded.PhoneAndroid else Icons.Rounded.CloudDone,
                    title = if (isGuestMode) "Local Encrypted Keys (${softwareKeys.size})" else "Synced E2EE Keys (${softwareKeys.size})",
                    subtitle = "Encrypted with your Master Vault Passphrase • Exportable",
                  )
                }
                items(softwareKeys, key = { it.id }) { key ->
                  VaultKeyCard(
                    key = key,
                    onCopyPublicKey = {
                      copyToClipboard(context, key.label, key.publicKeyOpenSsh)
                      viewModel.showToast("OpenSSH public key copied")
                    },
                    onExport = { exportingKey = key },
                    onInspect = { inspectingKey = key },
                    onDelete = { deletingKey = key },
                  )
                }
              }

              if (fido2Keys.isNotEmpty()) {
                item(key = "hdr_fido2") {
                  VaultSectionHeader(
                    icon = Icons.Rounded.Nfc,
                    title = "FIDO2 Security Keys (${fido2Keys.size})",
                    subtitle = "OpenSSH ed25519-sk / ecdsa-sk via USB-C & NFC",
                  )
                }
                items(fido2Keys, key = { it.id }) { key ->
                  VaultKeyCard(
                    key = key,
                    onCopyPublicKey = {
                      copyToClipboard(context, key.label, key.publicKeyOpenSsh)
                      viewModel.showToast("FIDO2 public key copied")
                    },
                    onExport = { exportingKey = key },
                    onInspect = { inspectingKey = key },
                    onDelete = { deletingKey = key },
                  )
                }
              }

              if (biometricKeys.isNotEmpty()) {
                item(key = "hdr_biometric") {
                  VaultSectionHeader(
                    icon = Icons.Rounded.Fingerprint,
                    title = "Biometric Hardware Keys (${biometricKeys.size})",
                    subtitle = "Non-exportable TEE / StrongBox keys bound to device",
                  )
                }
                items(biometricKeys, key = { it.id }) { key ->
                  VaultKeyCard(
                    key = key,
                    onCopyPublicKey = {
                      copyToClipboard(context, key.label, key.publicKeyOpenSsh)
                      viewModel.showToast("Biometric public key copied")
                    },
                    onExport = { exportingKey = key },
                    onInspect = { inspectingKey = key },
                    onDelete = { deletingKey = key },
                  )
                }
              }
            }
          }
        }
      }
    }
  }

  if (showGenerateDialog) {
    GenerateKeypairDialog(
      isGuestMode = isGuestMode,
      onDismiss = { showGenerateDialog = false },
      onGenerate = { label, type ->
        showGenerateDialog = false
        viewModel.generateLocalSoftwareKey(label, type)
      },
    )
  }

  if (showImportDialog) {
    ImportPemKeyDialog(
      onDismiss = { showImportDialog = false },
      onImport = { label, pem, pass ->
        showImportDialog = false
        viewModel.importPemKey(label, pem, pass)
      },
    )
  }

  if (showBiometricDialog) {
    EnrollBiometricKeyDialog(
      biometricAvailable = BiometricKeystoreManager.isBiometricAvailable(context),
      onDismiss = { showBiometricDialog = false },
      onEnroll = { label ->
        showBiometricDialog = false
        viewModel.enrollBiometricHardwareKey(context, label)
      },
    )
  }

  if (showFido2Dialog) {
    EnrollFido2KeyDialog(
      isGuestMode = isGuestMode,
      onDismiss = { showFido2Dialog = false },
      onStartEnroll = { label, preferEd25519, rpId, resident, uv ->
        showFido2Dialog = false
        viewModel.startFido2KeyEnrollment(
          label = label,
          preferEd25519 = preferEd25519,
          rpId = rpId,
          residentKey = resident,
          userVerificationRequired = uv,
        )
      },
    )
  }

  inspectingKey?.let { key ->
    InspectKeyDialog(
      key = key,
      onCopy = {
        copyToClipboard(context, key.label, key.publicKeyOpenSsh)
        viewModel.showToast("Copied OpenSSH public key")
      },
      onExport = {
        inspectingKey = null
        exportingKey = key
      },
      onDismiss = { inspectingKey = null },
    )
  }

  exportingKey?.let { key ->
    ExportKeyDialog(
      key = key,
      onSavePublicKeyFile = {
        val fileName = "${suggestKeyBaseFileName(key)}.pub"
        pendingExportContent = (key.publicKeyOpenSsh.trim() + "\n") to "Public key exported ($fileName)"
        exportingKey = null
        exportFileLauncher.launch(fileName)
      },
      onCopyPublicKey = {
        copyToClipboard(context, "${key.label} (Public)", key.publicKeyOpenSsh)
        viewModel.showToast("OpenSSH public key copied")
      },
      onSharePublicKey = {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
          type = "text/plain"
          putExtra(Intent.EXTRA_SUBJECT, "SSH Public Key: ${key.label}")
          putExtra(Intent.EXTRA_TEXT, key.publicKeyOpenSsh)
        }
        runCatching {
          context.startActivity(Intent.createChooser(sendIntent, "Share SSH Public Key"))
        }.onFailure {
          viewModel.showToast("Unable to open share sheet")
        }
      },
      onSavePrivateKeyFile = {
        val fileName = suggestKeyBaseFileName(key)
        pendingExportContent = key.decryptedPrivateKeyPem to "Private key exported ($fileName)"
        exportingKey = null
        exportFileLauncher.launch(fileName)
      },
      onCopyPrivateKey = {
        copyToClipboard(context, "${key.label} (Private Key)", key.decryptedPrivateKeyPem)
        viewModel.showToast("Private key PEM copied to clipboard — clear clipboard after use")
      },
      onSaveFido2HandleFile = {
        val handleJson = key.fido2Payload?.toJsonString()
        if (!handleJson.isNullOrBlank()) {
          val fileName = "${suggestKeyBaseFileName(key)}_handle.json"
          pendingExportContent = handleJson to "FIDO2 key handle exported ($fileName)"
          exportingKey = null
          exportFileLauncher.launch(fileName)
        } else {
          viewModel.showToast("FIDO2 key handle payload unavailable")
        }
      },
      onDismiss = { exportingKey = null },
    )
  }

  deletingKey?.let { key ->
    AlertDialog(
      onDismissRequest = { deletingKey = null },
      icon = { Icon(Icons.Rounded.Delete, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
      title = { Text("Delete SSH Key?") },
      text = {
        Text(
          "Remove \"${key.label}\" (${key.keyType.displayName}) from your encrypted vault? " +
            if (key.keyType == KeyType.BIOMETRIC_ECDSA) "Its hardware Keystore private key on this device will also be permanently destroyed."
            else "Hosts linked to this key will no longer be able to authenticate with it.",
        )
      },
      confirmButton = {
        Button(
          onClick = {
            viewModel.deleteKey(key)
            deletingKey = null
          },
          colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
          modifier = Modifier.testTag("confirm_delete_key_button"),
        ) {
          Text("Delete")
        }
      },
      dismissButton = {
        TextButton(onClick = { deletingKey = null }) { Text("Cancel") }
      },
    )
  }
}

@Composable
private fun KeyActionPanel(
  onGenerate: () -> Unit,
  onImport: () -> Unit,
  onEnrollBiometric: () -> Unit,
  onEnrollFido2: () -> Unit,
  enabled: Boolean,
) {
  Card(
    shape = RoundedCornerShape(18.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Column(
      modifier = Modifier.padding(14.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Button(
          onClick = onGenerate,
          enabled = enabled,
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.weight(1f).height(48.dp).testTag("keys_generate_button"),
          contentPadding = PaddingValues(horizontal = 10.dp),
        ) {
          Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(Modifier.width(6.dp))
          Text("Generate", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        FilledTonalButton(
          onClick = onImport,
          enabled = enabled,
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.weight(1f).height(48.dp).testTag("keys_import_button"),
          contentPadding = PaddingValues(horizontal = 10.dp),
        ) {
          Icon(Icons.Rounded.FileUpload, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(Modifier.width(6.dp))
          Text("Import PEM", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
      }
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        FilledTonalButton(
          onClick = onEnrollBiometric,
          enabled = enabled,
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.weight(1f).height(48.dp).testTag("keys_biometric_button"),
          contentPadding = PaddingValues(horizontal = 10.dp),
        ) {
          Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(Modifier.width(6.dp))
          Text("Biometric", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        FilledTonalButton(
          onClick = onEnrollFido2,
          enabled = enabled,
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.weight(1f).height(48.dp).testTag("keys_fido2_button"),
          contentPadding = PaddingValues(horizontal = 10.dp),
        ) {
          Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(Modifier.width(6.dp))
          Text("FIDO2 SK", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
      }
    }
  }
}

@Composable
private fun VaultSectionHeader(
  icon: ImageVector,
  title: String,
  subtitle: String,
) {
  Row(
    modifier = Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 2.dp),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.spacedBy(10.dp),
  ) {
    Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
    Column {
      Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
      Text(subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
  }
}

@Composable
private fun VaultKeyCard(
  key: VaultKey,
  onCopyPublicKey: () -> Unit,
  onExport: () -> Unit,
  onInspect: () -> Unit,
  onDelete: () -> Unit,
) {
  val keyIcon = when {
    key.keyType == KeyType.BIOMETRIC_ECDSA -> Icons.Rounded.Fingerprint
    key.keyType.isFido2 -> Icons.Rounded.Security
    else -> Icons.Rounded.VpnKey
  }

  Card(
    shape = RoundedCornerShape(16.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    modifier = Modifier.fillMaxWidth().testTag("vault_key_card_${key.id}"),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(14.dp),
      verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Surface(
          shape = RoundedCornerShape(12.dp),
          color = MaterialTheme.colorScheme.primaryContainer,
          modifier = Modifier.size(40.dp),
        ) {
          Box(contentAlignment = Alignment.Center) {
            Icon(keyIcon, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimaryContainer, modifier = Modifier.size(22.dp))
          }
        }

        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
          Text(
            text = key.label,
            style = MaterialTheme.typography.titleMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
          Row(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Surface(
              shape = RoundedCornerShape(6.dp),
              color = MaterialTheme.colorScheme.secondaryContainer,
            ) {
              Text(
                text = key.keyType.displayName,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
              )
            }
            if (key.keyType == KeyType.BIOMETRIC_ECDSA && !key.isAvailableOnThisDevice) {
              Surface(
                shape = RoundedCornerShape(6.dp),
                color = MaterialTheme.colorScheme.errorContainer,
              ) {
                Text(
                  text = "Other Device",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onErrorContainer,
                  modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                )
              }
            }
          }
        }
      }

      if (key.fingerprintSha256.isNotBlank()) {
        Surface(
          shape = RoundedCornerShape(8.dp),
          color = MaterialTheme.colorScheme.surfaceContainerHigh,
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = key.fingerprintSha256,
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
          )
        }
      }

      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        val metaText = buildString {
          if (key.deviceLabel.isNotBlank()) append(key.deviceLabel)
          if (key.rpId.isNotBlank()) {
            if (isNotEmpty()) append(" • ")
            append("RP: ${key.rpId}")
          }
        }
        Text(
          text = metaText,
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
          maxLines = 1,
          overflow = TextOverflow.Ellipsis,
          modifier = Modifier.weight(1f),
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
          IconButton(onClick = onCopyPublicKey, modifier = Modifier.testTag("copy_key_${key.id}")) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy OpenSSH public key")
          }
          IconButton(onClick = onExport, modifier = Modifier.testTag("export_key_${key.id}")) {
            Icon(Icons.Rounded.FileDownload, contentDescription = "Export SSH key")
          }
          IconButton(onClick = onInspect, modifier = Modifier.testTag("inspect_key_${key.id}")) {
            Icon(Icons.Rounded.Visibility, contentDescription = "Inspect key details")
          }
          IconButton(onClick = onDelete, modifier = Modifier.testTag("delete_key_${key.id}")) {
            Icon(Icons.Rounded.Delete, contentDescription = "Delete key", tint = MaterialTheme.colorScheme.error)
          }
        }
      }
    }
  }
}

@Composable
private fun ExportKeyDialog(
  key: VaultKey,
  onSavePublicKeyFile: () -> Unit,
  onCopyPublicKey: () -> Unit,
  onSharePublicKey: () -> Unit,
  onSavePrivateKeyFile: () -> Unit,
  onCopyPrivateKey: () -> Unit,
  onSaveFido2HandleFile: () -> Unit,
  onDismiss: () -> Unit,
) {
  val hasExportablePrivateKey = !key.keyType.isHardware && key.decryptedPrivateKeyPem.isNotBlank()
  val hasFido2Handle = key.keyType.isFido2 && key.fido2Payload != null

  AlertDialog(
    onDismissRequest = onDismiss,
    icon = { Icon(Icons.Rounded.FileDownload, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
    title = { Text("Export \"${key.label}\"") },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        Text(
          text = "Public Key (OpenSSH .pub)",
          style = MaterialTheme.typography.titleSmall,
          fontWeight = FontWeight.SemiBold,
        )
        FilledTonalButton(
          onClick = onSavePublicKeyFile,
          modifier = Modifier.fillMaxWidth().height(48.dp).testTag("export_save_pub_button"),
        ) {
          Icon(Icons.Rounded.FileDownload, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(Modifier.width(8.dp))
          Text("Save .pub File")
        }
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedButton(
            onClick = onCopyPublicKey,
            modifier = Modifier.weight(1f).height(46.dp).testTag("export_copy_pub_button"),
          ) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text("Copy")
          }
          OutlinedButton(
            onClick = onSharePublicKey,
            modifier = Modifier.weight(1f).height(46.dp).testTag("export_share_pub_button"),
          ) {
            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text("Share")
          }
        }

        HorizontalDivider()

        when {
          hasExportablePrivateKey -> {
            Text(
              text = "Private Key (OpenSSH PEM)",
              style = MaterialTheme.typography.titleSmall,
              fontWeight = FontWeight.SemiBold,
            )
            Surface(
              shape = RoundedCornerShape(10.dp),
              color = MaterialTheme.colorScheme.errorContainer,
              modifier = Modifier.fillMaxWidth(),
            ) {
              Row(
                modifier = Modifier.padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top,
              ) {
                Icon(
                  Icons.Rounded.Warning,
                  contentDescription = null,
                  tint = MaterialTheme.colorScheme.onErrorContainer,
                  modifier = Modifier.size(18.dp),
                )
                Text(
                  text = "Private keys grant direct server access. Store exported PEM files in a secure location and delete temporary copies.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onErrorContainer,
                )
              }
            }
            Button(
              onClick = onSavePrivateKeyFile,
              colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
              modifier = Modifier.fillMaxWidth().height(48.dp).testTag("export_save_priv_button"),
            ) {
              Icon(Icons.Rounded.FileDownload, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(8.dp))
              Text("Save Private Key (PEM)")
            }
            OutlinedButton(
              onClick = onCopyPrivateKey,
              colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
              modifier = Modifier.fillMaxWidth().height(46.dp).testTag("export_copy_priv_button"),
            ) {
              Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(6.dp))
              Text("Copy Private Key PEM")
            }
          }
          hasFido2Handle -> {
            Text(
              text = "FIDO2 Key Handle Backup",
              style = MaterialTheme.typography.titleSmall,
              fontWeight = FontWeight.SemiBold,
            )
            Text(
              text = "The private key stays physically inside your FIDO2 security token and cannot be extracted. You can export the OpenSSH SK key handle metadata (.json) for backup.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(
              onClick = onSaveFido2HandleFile,
              modifier = Modifier.fillMaxWidth().height(48.dp).testTag("export_save_fido2_handle_button"),
            ) {
              Icon(Icons.Rounded.FileDownload, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(8.dp))
              Text("Save FIDO2 Key Handle (.json)")
            }
          }
          else -> {
            Surface(
              shape = RoundedCornerShape(10.dp),
              color = MaterialTheme.colorScheme.surfaceContainerHigh,
              modifier = Modifier.fillMaxWidth(),
            ) {
              Row(
                modifier = Modifier.padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top,
              ) {
                Icon(
                  Icons.Rounded.Lock,
                  contentDescription = null,
                  tint = MaterialTheme.colorScheme.primary,
                  modifier = Modifier.size(18.dp),
                )
                Text(
                  text = "Hardware-backed private keys live inside Android TEE / StrongBox and cannot be exported by design. You can export or share the OpenSSH .pub key above.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }
          }
        }
      }
    },
    confirmButton = {
      TextButton(onClick = onDismiss) { Text("Close") }
    },
  )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GenerateKeypairDialog(
  isGuestMode: Boolean,
  onDismiss: () -> Unit,
  onGenerate: (String, KeyType) -> Unit,
) {
  var label by remember { mutableStateOf("") }
  var selectedType by remember { mutableStateOf(KeyType.ED25519) }
  val softwareTypes = listOf(KeyType.ED25519, KeyType.ECDSA_P256, KeyType.RSA_4096)

  AlertDialog(
    onDismissRequest = onDismiss,
    icon = { Icon(Icons.Rounded.VpnKey, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
    title = { Text("Generate SSH Keypair") },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
          text = if (isGuestMode) {
            "Generated locally on your device and AES-256-GCM encrypted with your Master Vault Passphrase. You can export the .pub or PEM private key anytime."
          } else {
            "Generated locally on your device, then AES-256-GCM encrypted with your Master Passphrase before syncing across your devices."
          },
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
          value = label,
          onValueChange = { label = it },
          label = { Text("Key Label (e.g. Prod Servers)") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("gen_key_label_input"),
        )
        Text("Algorithm", style = MaterialTheme.typography.labelMedium)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
          softwareTypes.forEach { type ->
            FilterChip(
              selected = selectedType == type,
              onClick = { selectedType = type },
              label = { Text(type.displayName) },
              modifier = Modifier.testTag("gen_key_alg_${type.name}"),
            )
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = { onGenerate(label, selectedType) },
        enabled = label.trim().isNotEmpty(),
        modifier = Modifier.testTag("gen_key_confirm_button"),
      ) {
        Text(if (isGuestMode) "Generate Key" else "Generate & Sync")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}

@Composable
private fun ImportPemKeyDialog(
  onDismiss: () -> Unit,
  onImport: (String, String, String) -> Unit,
) {
  val context = LocalContext.current
  var label by remember { mutableStateOf("") }
  var pemText by remember { mutableStateOf("") }
  var passphrase by remember { mutableStateOf("") }
  var fileError by remember { mutableStateOf<String?>(null) }

  val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
    if (uri != null) {
      runCatching {
        context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: ""
      }.onSuccess { content ->
        pemText = content
        fileError = null
      }.onFailure { err ->
        fileError = err.localizedMessage ?: "Failed to read selected key file"
      }
    }
  }

  AlertDialog(
    onDismissRequest = onDismiss,
    icon = { Icon(Icons.Rounded.FileUpload, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
    title = { Text("Import Private Key") },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        OutlinedTextField(
          value = label,
          onValueChange = { label = it },
          label = { Text("Key Label") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("import_key_label_input"),
        )
        OutlinedButton(
          onClick = { filePicker.launch(arrayOf("*/*")) },
          modifier = Modifier.fillMaxWidth().testTag("import_key_file_button"),
        ) {
          Icon(Icons.Rounded.FileUpload, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(Modifier.width(8.dp))
          Text("Choose Key File (OpenSSH / PEM)")
        }
        fileError?.let {
          Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        OutlinedTextField(
          value = pemText,
          onValueChange = { pemText = it },
          label = { Text("Private Key PEM Content") },
          minLines = 4,
          maxLines = 6,
          textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
          modifier = Modifier.fillMaxWidth().testTag("import_key_pem_input"),
        )
        OutlinedTextField(
          value = passphrase,
          onValueChange = { passphrase = it },
          label = { Text("Key Passphrase (if encrypted)") },
          singleLine = true,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("import_key_passphrase_input"),
        )
      }
    },
    confirmButton = {
      Button(
        onClick = { onImport(label, pemText, passphrase) },
        enabled = label.trim().isNotEmpty() && pemText.trim().isNotEmpty(),
        modifier = Modifier.testTag("import_key_confirm_button"),
      ) {
        Text("Import & Encrypt")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}

@Composable
private fun EnrollBiometricKeyDialog(
  biometricAvailable: Boolean,
  onDismiss: () -> Unit,
  onEnroll: (String) -> Unit,
) {
  var label by remember { mutableStateOf("Device Biometric Key") }

  AlertDialog(
    onDismissRequest = onDismiss,
    icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
    title = { Text("Enroll Biometric Keystore Key") },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
          text = "Generates an ECDSA P-256 SSH key inside this device's hardware TEE / StrongBox Keystore. Every SSH login requires a live biometric confirmation, and the private key never leaves hardware.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (!biometricAvailable) {
          Surface(
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.errorContainer,
            modifier = Modifier.fillMaxWidth(),
          ) {
            Row(
              modifier = Modifier.padding(10.dp),
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Icon(Icons.Rounded.PhoneAndroid, contentDescription = null, tint = MaterialTheme.colorScheme.onErrorContainer)
              Text(
                text = "Strong Biometrics (fingerprint/face) must be enrolled in Android Settings first.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
              )
            }
          }
        }
        OutlinedTextField(
          value = label,
          onValueChange = { label = it },
          label = { Text("Key Label") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("bio_key_label_input"),
        )
      }
    },
    confirmButton = {
      Button(
        onClick = { onEnroll(label) },
        enabled = biometricAvailable && label.trim().isNotEmpty(),
        modifier = Modifier.testTag("bio_key_confirm_button"),
      ) {
        Text("Enroll Hardware Key")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}

@Composable
private fun EnrollFido2KeyDialog(
  isGuestMode: Boolean,
  onDismiss: () -> Unit,
  onStartEnroll: (String, Boolean, String, Boolean, Boolean) -> Unit,
) {
  var label by remember { mutableStateOf("YubiKey / FIDO2 SK") }
  var preferEd25519 by remember { mutableStateOf(true) }
  var rpId by remember { mutableStateOf("ssh:") }
  var residentKey by remember { mutableStateOf(false) }
  var userVerification by remember { mutableStateOf(false) }

  AlertDialog(
    onDismissRequest = onDismiss,
    icon = { Icon(Icons.Rounded.Usb, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
    title = { Text("Enroll FIDO2 Security Key") },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Text(
          text = if (isGuestMode) {
            "Create an OpenSSH hardware-backed key handle over USB-C CTAPHID or NFC ISO-DEP. The encrypted key handle is stored locally while your physical token remains required for every SSH login."
          } else {
            "Create an OpenSSH hardware-backed key handle over USB-C CTAPHID or NFC ISO-DEP. The encrypted key handle syncs across devices while your physical token remains required for every SSH login."
          },
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
          value = label,
          onValueChange = { label = it },
          label = { Text("Key Label") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("fido2_key_label_input"),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          FilterChip(
            selected = preferEd25519,
            onClick = { preferEd25519 = true },
            label = { Text("ed25519-sk") },
            modifier = Modifier.testTag("fido2_alg_ed25519"),
          )
          FilterChip(
            selected = !preferEd25519,
            onClick = { preferEd25519 = false },
            label = { Text("ecdsa-sk") },
            modifier = Modifier.testTag("fido2_alg_ecdsa"),
          )
        }
        OutlinedTextField(
          value = rpId,
          onValueChange = { rpId = it },
          label = { Text("OpenSSH Application / RP ID") },
          supportingText = { Text("Standard OpenSSH default is ssh:") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("fido2_rpid_input"),
        )
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Column(modifier = Modifier.weight(1f)) {
            Text("Discoverable (Resident Key)", style = MaterialTheme.typography.bodyMedium)
            Text("Store credential on the security key itself", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
          }
          Switch(checked = residentKey, onCheckedChange = { residentKey = it })
        }
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Column(modifier = Modifier.weight(1f)) {
            Text("Require PIN / User Verification", style = MaterialTheme.typography.bodyMedium)
            Text("Verify token PIN on every SSH assertion", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
          }
          Switch(checked = userVerification, onCheckedChange = { userVerification = it })
        }
      }
    },
    confirmButton = {
      Button(
        onClick = { onStartEnroll(label, preferEd25519, rpId, residentKey, userVerification) },
        enabled = label.trim().isNotEmpty(),
        modifier = Modifier.testTag("fido2_start_enroll_button"),
      ) {
        Text("Continue to USB-C / NFC")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}

@Composable
private fun InspectKeyDialog(
  key: VaultKey,
  onCopy: () -> Unit,
  onExport: () -> Unit,
  onDismiss: () -> Unit,
) {
  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(key.label) },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Text("Type: ${key.keyType.displayName}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        if (key.fingerprintSha256.isNotBlank()) {
          Text("SHA-256 Fingerprint", style = MaterialTheme.typography.labelSmall)
          Surface(
            shape = RoundedCornerShape(8.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier.fillMaxWidth(),
          ) {
            Text(
              text = key.fingerprintSha256,
              style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
              modifier = Modifier.padding(10.dp),
            )
          }
        }
        Text("OpenSSH authorized_keys Line", style = MaterialTheme.typography.labelSmall)
        Surface(
          shape = RoundedCornerShape(8.dp),
          color = MaterialTheme.colorScheme.surfaceContainerHigh,
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = key.publicKeyOpenSsh.ifBlank { "(Public key unavailable)" },
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
            modifier = Modifier.padding(10.dp),
          )
        }
      }
    },
    confirmButton = {
      Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilledTonalButton(onClick = onExport, modifier = Modifier.testTag("inspect_export_key_button")) {
          Icon(Icons.Rounded.FileDownload, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Export")
        }
        Button(onClick = onCopy, modifier = Modifier.testTag("inspect_copy_public_key")) {
          Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Copy Pub")
        }
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Close") }
    },
  )
}

private fun suggestKeyBaseFileName(key: VaultKey): String {
  val prefix = when (key.keyType) {
    KeyType.ED25519 -> "id_ed25519"
    KeyType.ECDSA_P256 -> "id_ecdsa"
    KeyType.RSA_4096 -> "id_rsa"
    KeyType.BIOMETRIC_ECDSA -> "id_ecdsa_biometric"
    KeyType.FIDO2_ED25519_SK -> "id_ed25519_sk"
    KeyType.FIDO2_ECDSA_SK -> "id_ecdsa_sk"
  }
  val safeLabel = key.label.lowercase()
    .replace(Regex("[^a-z0-9]+"), "_")
    .trim('_')
    .take(32)
  return if (safeLabel.isNotEmpty()) "${prefix}_$safeLabel" else prefix
}

private fun copyToClipboard(context: Context, label: String, text: String) {
  val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
  clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
}
