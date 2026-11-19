package com.example.ui.settings

import android.os.Build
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.VerifiedUser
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.crypto.BiometricKeystoreManager
import com.example.data.model.KnownHostDoc
import com.example.data.model.TerminalPalette
import com.example.data.model.ThemeMode
import com.example.data.model.UiState
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.viewmodel.AuthVaultViewModel
import com.example.viewmodel.BastionViewModel
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
  bastionViewModel: BastionViewModel,
  authVaultViewModel: AuthVaultViewModel,
  currentUserId: String,
  userEmail: String,
  userDisplayName: String,
  isGuestMode: Boolean = false,
  onLockVault: () -> Unit,
  onSignInWithGoogle: () -> Unit = {},
  onSignOut: () -> Unit,
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val prefs by bastionViewModel.preferences.collectAsStateWithLifecycle()
  val knownHostsState by bastionViewModel.knownHostsState.collectAsStateWithLifecycle()

  val biometricAvailable = remember(context) { BiometricKeystoreManager.isBiometricAvailable(context) }
  val biometricQuickUnlockEnabled = prefs.biometricQuickUnlockUid == currentUserId &&
    prefs.wrappedMasterKeyCiphertext.isNotBlank() &&
    prefs.wrappedMasterKeyIv.isNotBlank()

  val knownHosts = (knownHostsState as? UiState.Success)?.data ?: emptyList()

  var showRotateDialog by remember { mutableStateOf(false) }
  var showKnownHostsDialog by remember { mutableStateOf(false) }
  var showSignOutDialog by remember { mutableStateOf(false) }

  Scaffold(
    topBar = {
      TopAppBar(
        title = {
          Column {
            Text("Settings", style = MaterialTheme.typography.titleLarge)
            Text(
              text = "Appearance • Terminal • Zero-Knowledge Vault",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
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
      LazyColumn(
        modifier = Modifier
          .widthIn(max = 680.dp)
          .fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
      ) {
        // 1. Appearance & Material You
        item(key = "section_appearance") {
          SettingsCard(icon = Icons.Rounded.Palette, title = "Appearance & Material You") {
            Text("Theme Mode", style = MaterialTheme.typography.labelLarge)
            FlowRow(
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              ThemeMode.entries.forEach { mode ->
                FilterChip(
                  selected = prefs.themeMode == mode,
                  onClick = { bastionViewModel.setThemeMode(mode) },
                  label = { Text(mode.label) },
                  modifier = Modifier.testTag("settings_theme_${mode.name}"),
                )
              }
            }

            HorizontalDivider()

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text("Material You Dynamic Color", style = MaterialTheme.typography.bodyLarge)
                Text(
                  text = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    "Adapt app surfaces to your device wallpaper colors"
                  } else {
                    "Requires Android 12 or higher"
                  },
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              Switch(
                checked = prefs.dynamicColor,
                onCheckedChange = { bastionViewModel.setDynamicColor(it) },
                enabled = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S,
                modifier = Modifier.testTag("settings_dynamic_color_switch"),
              )
            }
          }
        }

        // 2. Terminal Defaults
        item(key = "section_terminal") {
          SettingsCard(icon = Icons.Rounded.Terminal, title = "Terminal Defaults") {
            Text("Color Palette", style = MaterialTheme.typography.labelLarge)
            FlowRow(
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              TerminalPalette.entries.forEach { palette ->
                FilterChip(
                  selected = prefs.terminalPalette == palette,
                  onClick = { bastionViewModel.setTerminalPalette(palette) },
                  label = { Text(palette.label) },
                  modifier = Modifier.testTag("settings_palette_${palette.name}"),
                )
              }
            }

            HorizontalDivider()

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text("Default Font Size", style = MaterialTheme.typography.bodyLarge)
              Text(
                text = "${prefs.terminalFontSizeSp} sp",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
              )
            }
            Slider(
              value = prefs.terminalFontSizeSp.toFloat(),
              onValueChange = { bastionViewModel.setTerminalFontSize(it.roundToInt()) },
              valueRange = 9f..22f,
              steps = 12,
              modifier = Modifier.testTag("settings_font_size_slider"),
            )
            Surface(
              shape = RoundedCornerShape(10.dp),
              color = MaterialTheme.colorScheme.surfaceContainerHighest,
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text(
                text = "bastion@prod-eu-01:~$ ssh -i id_ed25519_sk root@10.0.4.12",
                style = MaterialTheme.typography.bodySmall.copy(
                  fontFamily = JetBrainsMonoFontFamily,
                  fontSize = prefs.terminalFontSizeSp.sp,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(10.dp),
              )
            }
          }
        }

        // 3. Vault & E2EE Security
        item(key = "section_security") {
          SettingsCard(icon = Icons.Rounded.Security, title = "Zero-Knowledge Vault & Security") {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text("Biometric Quick-Unlock", style = MaterialTheme.typography.bodyLarge)
                Text(
                  text = if (biometricAvailable) {
                    "Wrap the derived AES-256 vault key in Android Keystore for fast biometric unlock on this device"
                  } else {
                    "Enroll device biometrics in Android Settings to enable"
                  },
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              Switch(
                checked = biometricQuickUnlockEnabled,
                enabled = biometricAvailable,
                onCheckedChange = { enable ->
                  if (!enable) {
                    authVaultViewModel.disableBiometricQuickUnlock()
                    bastionViewModel.showToast("Biometric quick-unlock disabled")
                  } else {
                    val activity = context as? FragmentActivity
                    if (activity == null) {
                      bastionViewModel.showToast("Activity unavailable for biometrics")
                      return@Switch
                    }
                    scope.launch {
                      try {
                        val cipher = authVaultViewModel.cryptoManager.createBiometricWrapCipher()
                        val authed = BiometricKeystoreManager.authenticateCipher(
                          activity = activity,
                          cipher = cipher,
                          title = "Enable Biometric Unlock",
                          subtitle = "Authenticate to protect your Bastion Vault key in hardware Keystore",
                        )
                        authVaultViewModel.saveBiometricQuickUnlock(authed) { res ->
                          bastionViewModel.showToast(
                            if (res.isSuccess) "Biometric quick-unlock enabled"
                            else res.exceptionOrNull()?.localizedMessage ?: "Could not enable biometric unlock",
                          )
                        }
                      } catch (e: Exception) {
                        bastionViewModel.showToast(e.localizedMessage ?: "Biometric setup cancelled")
                      }
                    }
                  }
                },
                modifier = Modifier.testTag("settings_biometric_unlock_switch"),
              )
            }

            HorizontalDivider()

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              FilledTonalButton(
                onClick = onLockVault,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f).height(48.dp).testTag("settings_lock_vault_button"),
              ) {
                Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Lock Vault")
              }
              OutlinedButton(
                onClick = { showRotateDialog = true },
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f).height(48.dp).testTag("settings_rotate_passphrase_button"),
              ) {
                Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Rotate Key", maxLines = 1, overflow = TextOverflow.Ellipsis)
              }
            }

            OutlinedButton(
              onClick = { showKnownHostsDialog = true },
              shape = RoundedCornerShape(12.dp),
              modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_known_hosts_button"),
            ) {
              Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(8.dp))
              Text(
                if (isGuestMode) "Manage Local SSH Known Hosts (${knownHosts.size})"
                else "Manage Synced SSH Known Hosts (${knownHosts.size})",
              )
            }
          }
        }

        // 4. Account & Sync (or Guest Mode)
        item(key = "section_account") {
          if (isGuestMode) {
            SettingsCard(icon = Icons.Rounded.PhoneAndroid, title = "Guest Mode (Local Only)") {
              Text(
                text = "You are using Bastion Shell without an account. All profiles, SSH keys, and known hosts are encrypted strictly on this device.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
              Button(
                onClick = onSignInWithGoogle,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_guest_google_signin_button"),
              ) {
                Icon(Icons.Rounded.AccountCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Sign In with Google for Cloud Sync")
              }
              OutlinedButton(
                onClick = { showSignOutDialog = true },
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_exit_guest_button"),
              ) {
                Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Exit Guest Mode")
              }
            }
          } else {
            SettingsCard(icon = Icons.Rounded.AccountCircle, title = "Cloud Sync Account") {
              Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                if (userDisplayName.isNotBlank()) {
                  Text(userDisplayName, style = MaterialTheme.typography.titleMedium)
                }
                Text(
                  text = userEmail.ifBlank { "Google Account Connected" },
                  style = MaterialTheme.typography.bodyMedium,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              OutlinedButton(
                onClick = { showSignOutDialog = true },
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_sign_out_button"),
              ) {
                Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Sign Out & Close All Sessions")
              }
            }
          }
        }
      }
    }
  }

  if (showRotateDialog) {
    RotatePassphraseDialog(
      onDismiss = { showRotateDialog = false },
      onRotate = { newPass, onComplete ->
        bastionViewModel.rotateMasterPassphrase(newPass) { ok ->
          onComplete()
          if (ok) showRotateDialog = false
        }
      },
    )
  }

  if (showKnownHostsDialog) {
    KnownHostsDialog(
      knownHosts = knownHosts,
      onDelete = { bastionViewModel.deleteKnownHost(it.id) },
      onDismiss = { showKnownHostsDialog = false },
    )
  }

  if (showSignOutDialog) {
    AlertDialog(
      onDismissRequest = { showSignOutDialog = false },
      icon = { Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
      title = { Text(if (isGuestMode) "Exit Guest Mode?" else "Sign Out?") },
      text = {
        Text(
          if (isGuestMode) {
            "All active sessions will be closed and your Master Vault key will be locked. Your encrypted local guest vault remains safely stored on this device."
          } else {
            "All active SSH, SFTP, FTP, VNC, and RDP sessions will be closed and your Master Vault key will be wiped from memory."
          },
        )
      },
      confirmButton = {
        Button(
          onClick = {
            showSignOutDialog = false
            onSignOut()
          },
          colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
          modifier = Modifier.testTag("confirm_sign_out_button"),
        ) {
          Text(if (isGuestMode) "Exit Guest Mode" else "Sign Out")
        }
      },
      dismissButton = {
        TextButton(onClick = { showSignOutDialog = false }) { Text("Cancel") }
      },
    )
  }
}

@Composable
private fun SettingsCard(
  icon: ImageVector,
  title: String,
  content: @Composable () -> Unit,
) {
  Card(
    shape = RoundedCornerShape(18.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
      }
      content()
    }
  }
}

@Composable
private fun RotatePassphraseDialog(
  onDismiss: () -> Unit,
  onRotate: (String, () -> Unit) -> Unit,
) {
  var newPass by remember { mutableStateOf("") }
  var confirmPass by remember { mutableStateOf("") }
  var busy by remember { mutableStateOf(false) }
  var error by remember { mutableStateOf<String?>(null) }

  AlertDialog(
    onDismissRequest = { if (!busy) onDismiss() },
    icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
    title = { Text("Rotate Master Passphrase") },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
          text = "Derives a brand-new salt and AES-256-GCM key, then atomically re-encrypts all synced profiles and SSH keys in your cloud vault.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
          value = newPass,
          onValueChange = { newPass = it; error = null },
          label = { Text("New Master Passphrase (min 8 chars)") },
          singleLine = true,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("rotate_new_passphrase"),
        )
        OutlinedTextField(
          value = confirmPass,
          onValueChange = { confirmPass = it; error = null },
          label = { Text("Confirm New Passphrase") },
          singleLine = true,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("rotate_confirm_passphrase"),
        )
        error?.let {
          Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          if (newPass.length < 8) {
            error = "Passphrase must be at least 8 characters."
            return@Button
          }
          if (newPass != confirmPass) {
            error = "Passphrases do not match."
            return@Button
          }
          busy = true
          onRotate(newPass) { busy = false }
        },
        enabled = !busy,
        modifier = Modifier.testTag("rotate_confirm_button"),
      ) {
        if (busy) {
          CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
          Spacer(Modifier.width(8.dp))
          Text("Re-encrypting...")
        } else {
          Text("Rotate & Re-encrypt")
        }
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel") }
    },
  )
}

@Composable
private fun KnownHostsDialog(
  knownHosts: List<KnownHostDoc>,
  onDelete: (KnownHostDoc) -> Unit,
  onDismiss: () -> Unit,
) {
  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text("Synced SSH Known Hosts") },
    text = {
      if (knownHosts.isEmpty()) {
        Text(
          text = "No trusted SSH host keys saved yet. Host fingerprints are added automatically when you trust a server on first connection (TOFU).",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      } else {
        LazyColumn(
          modifier = Modifier.fillMaxWidth().height(300.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          items(knownHosts, key = { it.id }) { host ->
            Surface(
              shape = RoundedCornerShape(12.dp),
              color = MaterialTheme.colorScheme.surfaceContainerHigh,
              modifier = Modifier.fillMaxWidth(),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                  Text(host.hostPort, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                  Text(host.algorithm, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                  Text(
                    text = host.fingerprintSha256,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                }
                IconButton(onClick = { onDelete(host) }, modifier = Modifier.testTag("delete_known_host_${host.id}")) {
                  Icon(Icons.Rounded.Delete, contentDescription = "Remove known host", tint = MaterialTheme.colorScheme.error)
                }
              }
            }
          }
        }
      }
    },
    confirmButton = {
      TextButton(onClick = onDismiss) { Text("Done") }
    },
  )
}
