package com.example.ui.auth

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.crypto.BiometricKeystoreManager
import com.example.data.firebase.attemptAutoSignIn
import com.example.data.firebase.onGoogleSignInClicked
import com.example.data.model.ProtocolType
import com.example.ui.components.ProtocolBadge
import com.example.viewmodel.AuthVaultViewModel
import com.example.viewmodel.VaultGateState
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AuthScreen(
  onAuthSuccess: () -> Unit,
  onContinueAsGuest: () -> Unit,
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val credentialManager = remember(context) { CredentialManager.create(context) }
  var isLoading by remember { mutableStateOf(false) }
  var errorMessage by remember { mutableStateOf<String?>(null) }

  LaunchedEffect(Unit) {
    attemptAutoSignIn(
      context = context,
      credentialManager = credentialManager,
      onAuthSuccess = onAuthSuccess,
      onUnauthenticated = {},
      scope = scope,
    )
  }

  val bgBrush = Brush.verticalGradient(
    colors = listOf(
      MaterialTheme.colorScheme.surfaceContainerLow,
      MaterialTheme.colorScheme.background,
      MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f),
    )
  )

  Box(
    modifier = Modifier
      .fillMaxSize()
      .background(bgBrush)
      .statusBarsPadding()
      .navigationBarsPadding()
      .padding(24.dp),
    contentAlignment = Alignment.Center,
  ) {
    Column(
      modifier = Modifier
        .widthIn(max = 460.dp)
        .fillMaxWidth()
        .verticalScroll(rememberScrollState()),
      horizontalAlignment = Alignment.CenterHorizontally,
      verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
      Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.primaryContainer,
        modifier = Modifier.size(84.dp),
      ) {
        Box(contentAlignment = Alignment.Center) {
          Icon(
            imageVector = Icons.Rounded.Terminal,
            contentDescription = "Bastion Shell logo",
            tint = MaterialTheme.colorScheme.onPrimaryContainer,
            modifier = Modifier.size(44.dp),
          )
        }
      }

      Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
          text = stringResource(R.string.app_name),
          style = MaterialTheme.typography.displaySmall,
          color = MaterialTheme.colorScheme.onBackground,
        )
        Text(
          text = "Multi-protocol terminal, remote desktop, and zero-knowledge E2EE key vault.",
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
          textAlign = TextAlign.Center,
        )
      }

      FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
        verticalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        ProtocolType.entries.forEach { ProtocolBadge(it) }
      }

      Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Column(
          modifier = Modifier.padding(20.dp),
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          FeatureRow(Icons.Rounded.Shield, "Zero-Knowledge Sync", "Keys and credentials are AES-256-GCM encrypted before cloud sync.")
          FeatureRow(Icons.Rounded.Fingerprint, "Biometric & FIDO2 SK", "Hardware TEE Keystore and USB-C/NFC ed25519-sk signing.")
          FeatureRow(Icons.Rounded.Key, "Local Key Generation", "Create Ed25519, ECDSA, and RSA keypairs right on your device.")
        }
      }

      errorMessage?.let { msg ->
        Surface(
          shape = RoundedCornerShape(12.dp),
          color = MaterialTheme.colorScheme.errorContainer,
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = msg,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onErrorContainer,
            modifier = Modifier.padding(12.dp),
          )
        }
      }

      Button(
        onClick = {
          errorMessage = null
          isLoading = true
          onGoogleSignInClicked(
            context = context,
            credentialManager = credentialManager,
            onAuthSuccess = {
              isLoading = false
              onAuthSuccess()
            },
            onAuthError = { msg ->
              isLoading = false
              errorMessage = msg
            },
            scope = scope,
            onAuthCancelled = { isLoading = false },
          )
        },
        enabled = !isLoading,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
          .fillMaxWidth()
          .height(54.dp)
          .testTag("google_sign_in_button"),
      ) {
        if (isLoading) {
          CircularProgressIndicator(
            modifier = Modifier.size(22.dp),
            color = MaterialTheme.colorScheme.onPrimary,
            strokeWidth = 2.dp,
          )
          Spacer(Modifier.width(10.dp))
          Text("Signing in...")
        } else {
          Text(stringResource(R.string.sign_in_google), style = MaterialTheme.typography.labelLarge)
        }
      }

      OutlinedButton(
        onClick = onContinueAsGuest,
        enabled = !isLoading,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
          .fillMaxWidth()
          .height(52.dp)
          .testTag("guest_mode_button"),
      ) {
        Icon(Icons.Rounded.PhoneAndroid, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text("Continue as Guest (Local Only)", style = MaterialTheme.typography.labelLarge)
      }

      Text(
        text = "Guest Mode stores your encrypted hosts and SSH keys strictly on this device with no account required. Sign in anytime to enable cross-device sync.",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
      )
    }
  }
}

@Composable
private fun FeatureRow(
  icon: androidx.compose.ui.graphics.vector.ImageVector,
  title: String,
  subtitle: String,
) {
  Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
    Surface(
      shape = RoundedCornerShape(10.dp),
      color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
      modifier = Modifier.size(36.dp),
    ) {
      Box(contentAlignment = Alignment.Center) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
      }
    }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
      Text(title, style = MaterialTheme.typography.titleSmall)
      Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
  }
}

@Composable
fun VaultGateScreen(
  viewModel: AuthVaultViewModel,
  userEmail: String,
  isGuestMode: Boolean = false,
  onSignOut: () -> Unit,
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val gateState by viewModel.gateState.collectAsStateWithLifecycle()
  val busy by viewModel.busy.collectAsStateWithLifecycle()
  val errorBanner by viewModel.errorBanner.collectAsStateWithLifecycle()

  var passphrase by remember { mutableStateOf("") }
  var confirmPassphrase by remember { mutableStateOf("") }
  var showPass by remember { mutableStateOf(false) }

  Box(
    modifier = Modifier
      .fillMaxSize()
      .background(MaterialTheme.colorScheme.background)
      .statusBarsPadding()
      .navigationBarsPadding()
      .imePadding()
      .padding(24.dp),
    contentAlignment = Alignment.Center,
  ) {
    Column(
      modifier = Modifier
        .widthIn(max = 440.dp)
        .fillMaxWidth()
        .verticalScroll(rememberScrollState()),
      horizontalAlignment = Alignment.CenterHorizontally,
      verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
      when (val state = gateState) {
        VaultGateState.Loading -> {
          CircularProgressIndicator()
          Text("Connecting to your encrypted vault...", style = MaterialTheme.typography.bodyMedium)
        }
        is VaultGateState.Error -> {
          Icon(Icons.Rounded.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(48.dp))
          Text("Vault Sync Error", style = MaterialTheme.typography.headlineSmall)
          Text(state.message, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
          TextButton(onClick = onSignOut) { Text("Sign Out") }
        }
        VaultGateState.NeedsSetup -> {
          Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.primaryContainer,
            modifier = Modifier.size(68.dp),
          ) {
            Box(contentAlignment = Alignment.Center) {
              Icon(Icons.Rounded.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimaryContainer, modifier = Modifier.size(34.dp))
            }
          }
          Text(
            text = if (isGuestMode) "Create Local Guest Vault" else stringResource(R.string.vault_title_setup),
            style = MaterialTheme.typography.headlineMedium,
          )
          Text(
            text = if (isGuestMode) {
              "Choose a Master Vault Passphrase to AES-256-GCM encrypt your SSH keys and host credentials locally on this device."
            } else {
              "Choose a Master Vault Passphrase for $userEmail. Your SSH keys and passwords are encrypted on-device before syncing across devices."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
          )

          val strength = computePassphraseStrength(passphrase)
          OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it; viewModel.clearError() },
            label = { Text("Master Vault Passphrase (min 8 chars)") },
            singleLine = true,
            visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
              IconButton(onClick = { showPass = !showPass }) {
                Icon(if (showPass) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, contentDescription = "Toggle visibility")
              }
            },
            modifier = Modifier.fillMaxWidth().testTag("vault_setup_passphrase"),
          )

          Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            LinearProgressIndicator(
              progress = { strength.first },
              modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
              color = when {
                strength.first < 0.4f -> MaterialTheme.colorScheme.error
                strength.first < 0.75f -> MaterialTheme.colorScheme.tertiary
                else -> MaterialTheme.colorScheme.primary
              },
            )
            Text(
              text = "Strength: ${strength.second}",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }

          OutlinedTextField(
            value = confirmPassphrase,
            onValueChange = { confirmPassphrase = it; viewModel.clearError() },
            label = { Text("Confirm Master Passphrase") },
            singleLine = true,
            visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { viewModel.createVault(passphrase, confirmPassphrase) }),
            modifier = Modifier.fillMaxWidth().testTag("vault_setup_confirm"),
          )

          errorBanner?.let { ErrorCard(it) }

          Button(
            onClick = { viewModel.createVault(passphrase, confirmPassphrase) },
            enabled = !busy && passphrase.length >= 8 && confirmPassphrase.isNotEmpty(),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("vault_create_button"),
          ) {
            if (busy) {
              CircularProgressIndicator(Modifier.size(20.dp), color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
              Spacer(Modifier.width(10.dp))
              Text("Deriving AES-256 Master Key...")
            } else {
              Text("Initialize Encrypted Vault")
            }
          }
          TextButton(onClick = onSignOut) {
            Text(if (isGuestMode) "Back to Sign In" else "Switch Google Account")
          }
        }
        is VaultGateState.Locked -> {
          Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.secondaryContainer,
            modifier = Modifier.size(68.dp),
          ) {
            Box(contentAlignment = Alignment.Center) {
              Icon(Icons.Rounded.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.onSecondaryContainer, modifier = Modifier.size(34.dp))
            }
          }
          Text(
            text = if (isGuestMode) "Unlock Local Vault" else stringResource(R.string.vault_title_unlock),
            style = MaterialTheme.typography.headlineMedium,
          )
          Text(
            text = if (isGuestMode) {
              "Local Guest Mode (Offline Only).\nEnter your Master Vault Passphrase to decrypt your local keys and host profiles."
            } else {
              "Signed in as $userEmail.\nEnter your Master Vault Passphrase to decrypt synced keys and profiles."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
          )

          OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it; viewModel.clearError() },
            label = { Text("Master Vault Passphrase") },
            singleLine = true,
            visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
              IconButton(onClick = { showPass = !showPass }) {
                Icon(if (showPass) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, contentDescription = "Toggle visibility")
              }
            },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { viewModel.unlockWithPassphrase(passphrase) }),
            modifier = Modifier.fillMaxWidth().testTag("vault_unlock_passphrase"),
          )

          errorBanner?.let { ErrorCard(it) }

          Button(
            onClick = { viewModel.unlockWithPassphrase(passphrase) },
            enabled = !busy && passphrase.isNotEmpty(),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("vault_unlock_button"),
          ) {
            if (busy) {
              CircularProgressIndicator(Modifier.size(20.dp), color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
              Spacer(Modifier.width(10.dp))
              Text("Unlocking...")
            } else {
              Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(8.dp))
              Text("Unlock Vault")
            }
          }

          if (state.biometricQuickUnlockReady && BiometricKeystoreManager.isBiometricAvailable(context)) {
            FilledTonalButton(
              onClick = {
                val activity = context as? FragmentActivity ?: return@FilledTonalButton
                scope.launch {
                  try {
                    val cipher = viewModel.cryptoManager.createBiometricUnwrapCipher(state.wrappedKeyIv)
                    val authed = BiometricKeystoreManager.authenticateCipher(
                      activity = activity,
                      cipher = cipher,
                      title = "Unlock Bastion Vault",
                      subtitle = "Verify biometrics to decrypt your key vault",
                    )
                    viewModel.completeBiometricQuickUnlock(authed)
                  } catch (_: Exception) {
                    // User dismissed or fell back to passphrase
                  }
                }
              },
              enabled = !busy,
              shape = RoundedCornerShape(14.dp),
              modifier = Modifier.fillMaxWidth().height(50.dp).testTag("vault_biometric_unlock_button"),
            ) {
              Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(20.dp))
              Spacer(Modifier.width(8.dp))
              Text(stringResource(R.string.vault_biometric_unlock))
            }
          }

          TextButton(onClick = onSignOut) {
            Text(if (isGuestMode) "Back to Sign In" else "Sign Out")
          }
        }
        is VaultGateState.Unlocked -> {}
      }
    }
  }
}

@Composable
private fun ErrorCard(message: String) {
  Surface(
    shape = RoundedCornerShape(12.dp),
    color = MaterialTheme.colorScheme.errorContainer,
    modifier = Modifier.fillMaxWidth(),
  ) {
    Text(
      text = message,
      style = MaterialTheme.typography.bodySmall,
      color = MaterialTheme.colorScheme.onErrorContainer,
      modifier = Modifier.padding(12.dp),
    )
  }
}

private fun computePassphraseStrength(pass: String): Pair<Float, String> {
  if (pass.isEmpty()) return 0f to "Enter a passphrase"
  var score = 0
  if (pass.length >= 8) score += 2
  if (pass.length >= 12) score += 2
  if (pass.length >= 16) score += 1
  if (pass.any { it.isUpperCase() } && pass.any { it.isLowerCase() }) score += 1
  if (pass.any { it.isDigit() }) score += 1
  if (pass.any { !it.isLetterOrDigit() }) score += 1
  val frac = (score / 8f).coerceIn(0.12f, 1f)
  val label = when {
    score <= 2 -> "Weak"
    score <= 4 -> "Fair"
    score <= 6 -> "Strong"
    else -> "Excellent"
  }
  return frac to label
}
