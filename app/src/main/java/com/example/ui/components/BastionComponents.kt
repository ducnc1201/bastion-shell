package com.example.ui.components

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DesktopWindows
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.ScreenShare
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.crypto.BiometricKeystoreManager
import com.example.crypto.Fido2Ctap2Engine
import com.example.data.model.ProtocolType
import com.example.protocol.ConnectionStatus
import com.example.protocol.HardwareAuthCoordinator
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ProtocolFtpColor
import com.example.ui.theme.ProtocolRdpColor
import com.example.ui.theme.ProtocolSftpColor
import com.example.ui.theme.ProtocolSshColor
import com.example.ui.theme.ProtocolVncColor
import com.example.ui.theme.StatusConnectedColor
import com.example.ui.theme.StatusConnectingColor
import com.example.ui.theme.StatusDisconnectedColor
import com.example.ui.theme.StatusErrorColor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

fun ProtocolType.accentColor(): Color = when (this) {
  ProtocolType.SSH -> ProtocolSshColor
  ProtocolType.SFTP -> ProtocolSftpColor
  ProtocolType.FTP -> ProtocolFtpColor
  ProtocolType.VNC -> ProtocolVncColor
  ProtocolType.RDP -> ProtocolRdpColor
}

fun ProtocolType.icon(): ImageVector = when (this) {
  ProtocolType.SSH -> Icons.Rounded.Terminal
  ProtocolType.SFTP -> Icons.Rounded.FolderOpen
  ProtocolType.FTP -> Icons.Rounded.Storage
  ProtocolType.VNC -> Icons.Rounded.ScreenShare
  ProtocolType.RDP -> Icons.Rounded.DesktopWindows
}

@Composable
fun ProtocolBadge(
  protocol: ProtocolType,
  modifier: Modifier = Modifier,
) {
  val accent = protocol.accentColor()
  Surface(
    modifier = modifier,
    shape = RoundedCornerShape(8.dp),
    color = accent.copy(alpha = 0.14f),
    contentColor = accent,
  ) {
    Row(
      modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
      Icon(
        imageVector = protocol.icon(),
        contentDescription = "${protocol.label} protocol",
        modifier = Modifier.size(14.dp),
      )
      Text(
        text = protocol.label,
        style = MaterialTheme.typography.labelSmall,
        fontWeight = FontWeight.Bold,
      )
    }
  }
}

@Composable
fun ConnectionStatusDot(
  status: ConnectionStatus,
  modifier: Modifier = Modifier,
) {
  val color = when (status) {
    ConnectionStatus.CONNECTED -> StatusConnectedColor
    ConnectionStatus.CONNECTING -> StatusConnectingColor
    ConnectionStatus.DISCONNECTED -> StatusDisconnectedColor
    ConnectionStatus.ERROR -> StatusErrorColor
  }
  val alpha = if (status == ConnectionStatus.CONNECTING) {
    val infinite = rememberInfiniteTransition(label = "pulse")
    val a by infinite.animateFloat(
      initialValue = 0.35f,
      targetValue = 1f,
      animationSpec = infiniteRepeatable(tween(650), RepeatMode.Reverse),
      label = "pulse_alpha",
    )
    a
  } else 1f

  Box(
    modifier = modifier
      .size(8.dp)
      .alpha(alpha)
      .clip(CircleShape)
      .background(color)
  )
}

@Composable
fun HardwarePromptOverlays(coordinator: HardwareAuthCoordinator) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val hostKeyPrompt by coordinator.hostKeyPrompt.collectAsStateWithLifecycle()
  val bioPrompt by coordinator.biometricPrompt.collectAsStateWithLifecycle()
  val fidoSignPrompt by coordinator.fido2SignPrompt.collectAsStateWithLifecycle()
  val fidoEnrollPrompt by coordinator.fido2EnrollPrompt.collectAsStateWithLifecycle()

  // 1. Automatic Android BiometricPrompt launcher for Hardware Keystore SSH signing
  LaunchedEffect(bioPrompt) {
    val req = bioPrompt ?: return@LaunchedEffect
    val activity = context as? FragmentActivity
    if (activity == null) {
      coordinator.failBiometricSign(IllegalStateException("Activity context unavailable for biometrics"))
      return@LaunchedEffect
    }
    try {
      val sigBlob = BiometricKeystoreManager.authenticateAndSign(
        activity = activity,
        alias = req.keystoreAlias,
        dataToSign = req.dataToSign,
        title = "Sign SSH Challenge",
        subtitle = "${req.keyLabel} • ${req.hostLabel}",
      )
      coordinator.completeBiometricSign(sigBlob)
    } catch (e: Exception) {
      coordinator.failBiometricSign(e)
    }
  }

  // 2. TOFU SSH Host Key Verification Dialog
  hostKeyPrompt?.let { req ->
    val isChanged = req.previousFingerprint != null
    AlertDialog(
      onDismissRequest = { coordinator.resolveHostKeyPrompt(false) },
      icon = {
        Icon(
          imageVector = if (isChanged) Icons.Rounded.Warning else Icons.Rounded.Security,
          contentDescription = null,
          tint = if (isChanged) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
        )
      },
      title = {
        Text(
          text = if (isChanged) "Host Key Changed!" else "Verify SSH Host Key",
          style = MaterialTheme.typography.titleLarge,
        )
      },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text(
            text = if (isChanged) {
              "WARNING: The host key for ${req.hostPort} has changed since your last connection. This may indicate a man-in-the-middle attack or a server reinstall."
            } else {
              "First time connecting to ${req.hostPort}. Confirm the server fingerprint below to trust and sync it to your vault:"
            },
            style = MaterialTheme.typography.bodyMedium,
            color = if (isChanged) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
          )
          Surface(
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
              Text(
                text = req.algorithm,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
              )
              Text(
                text = req.fingerprintSha256,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
              )
              if (req.previousFingerprint != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                  text = "Previous: ${req.previousFingerprint}",
                  style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                  color = MaterialTheme.colorScheme.error,
                )
              }
            }
          }
        }
      },
      confirmButton = {
        Button(
          onClick = { coordinator.resolveHostKeyPrompt(true) },
          colors = if (isChanged) {
            ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
          } else ButtonDefaults.buttonColors(),
          modifier = Modifier.testTag("tofu_trust_button"),
        ) {
          Text(if (isChanged) "Replace & Trust" else "Trust & Save")
        }
      },
      dismissButton = {
        TextButton(
          onClick = { coordinator.resolveHostKeyPrompt(false) },
          modifier = Modifier.testTag("tofu_reject_button"),
        ) {
          Text("Reject")
        }
      },
    )
  }

  // 3. FIDO2 USB-C / NFC SSH Assertion Prompt
  fidoSignPrompt?.let { req ->
    var pin by remember(req) { mutableStateOf("") }
    var statusText by remember(req) {
      mutableStateOf("Plug in your USB-C security key or hold your NFC security key to the back of this device.")
    }
    var busy by remember(req) { mutableStateOf(false) }

    LaunchedEffect(req) {
      coordinator.nfcTags.collectLatest { tag ->
        if (busy) return@collectLatest
        busy = true
        statusText = "Communicating with NFC FIDO2 security key..."
        try {
          val result = withContext(Dispatchers.IO) {
            Fido2Ctap2Engine.openNfcTransport(tag).use { transport ->
              Fido2Ctap2Engine.getOpenSshAssertion(
                transport = transport,
                payload = req.payload,
                sshDataToSign = req.dataToSign,
                pin = pin.ifBlank { null },
              )
            }
          }
          coordinator.completeFido2Sign(result)
        } catch (e: Exception) {
          statusText = e.localizedMessage ?: "NFC signing failed. Hold key steady and try again."
          busy = false
        }
      }
    }

    AlertDialog(
      onDismissRequest = { coordinator.failFido2Sign(SecurityException("FIDO2 authentication cancelled")) },
      icon = { Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
      title = { Text("Touch FIDO2 Security Key") },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
          Text(
            text = "${req.keyLabel} • ${req.hostLabel} (${req.payload.sshKeyType})",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary,
          )
          Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier.fillMaxWidth(),
          ) {
            Row(
              modifier = Modifier.padding(12.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              if (busy) {
                CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
              } else {
                Icon(Icons.Rounded.Nfc, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              }
              Text(statusText, style = MaterialTheme.typography.bodySmall)
            }
          }
          OutlinedTextField(
            value = pin,
            onValueChange = { pin = it },
            label = { Text(if (req.payload.userVerificationRequired) "FIDO2 PIN (required)" else "FIDO2 PIN (optional)") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("fido2_sign_pin_input"),
          )
          FilledTonalButton(
            onClick = {
              val usbDevice = Fido2Ctap2Engine.findConnectedFidoUsbDevice(context)
              if (usbDevice == null) {
                statusText = "No USB-C FIDO2 key detected. Plug in a security key or tap via NFC."
                return@FilledTonalButton
              }
              busy = true
              statusText = "Touch your USB-C security key now..."
              scope.launch {
                try {
                  val result = withContext(Dispatchers.IO) {
                    Fido2Ctap2Engine.openUsbTransport(context, usbDevice).use { transport ->
                      Fido2Ctap2Engine.getOpenSshAssertion(
                        transport = transport,
                        payload = req.payload,
                        sshDataToSign = req.dataToSign,
                        pin = pin.ifBlank { null },
                      )
                    }
                  }
                  coordinator.completeFido2Sign(result)
                } catch (e: Exception) {
                  statusText = e.localizedMessage ?: "USB-C FIDO2 sign failed."
                  busy = false
                }
              }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth().testTag("fido2_sign_usb_button"),
          ) {
            Icon(Icons.Rounded.Usb, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Authenticate via USB-C Key")
          }
        }
      },
      confirmButton = {},
      dismissButton = {
        TextButton(
          onClick = { coordinator.failFido2Sign(SecurityException("FIDO2 authentication cancelled")) },
          modifier = Modifier.testTag("fido2_sign_cancel_button"),
        ) {
          Text("Cancel")
        }
      },
    )
  }

  // 4. FIDO2 USB-C / NFC Key Enrollment Modal (MakeCredential -> ed25519-sk / ecdsa-sk)
  fidoEnrollPrompt?.let { req ->
    var pin by remember(req) { mutableStateOf("") }
    var statusText by remember(req) {
      mutableStateOf("Ready to enroll ${if (req.preferEd25519) "ed25519-sk" else "ecdsa-sk"} (${req.rpId}). Connect a USB-C FIDO2 key or tap an NFC key now.")
    }
    var busy by remember(req) { mutableStateOf(false) }

    LaunchedEffect(req) {
      coordinator.nfcTags.collectLatest { tag ->
        if (busy) return@collectLatest
        busy = true
        statusText = "Enrolling OpenSSH SK credential over NFC..."
        try {
          val result = withContext(Dispatchers.IO) {
            Fido2Ctap2Engine.openNfcTransport(tag).use { transport ->
              Fido2Ctap2Engine.makeOpenSshCredential(
                transport = transport,
                preferEd25519 = req.preferEd25519,
                rpId = req.rpId,
                userLabel = req.label,
                residentKey = req.residentKey,
                userVerificationRequired = req.userVerificationRequired,
                pin = pin.ifBlank { null },
              )
            }
          }
          coordinator.completeFido2Enroll(result)
        } catch (e: Exception) {
          statusText = e.localizedMessage ?: "NFC enrollment failed. Keep the key against the antenna and retry."
          busy = false
        }
      }
    }

    AlertDialog(
      onDismissRequest = { coordinator.failFido2Enroll(SecurityException("FIDO2 enrollment cancelled")) },
      icon = { Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
      title = { Text("Enroll FIDO2 Security Key") },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
          Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier
              .fillMaxWidth()
              .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp)),
          ) {
            Row(
              modifier = Modifier.padding(12.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              if (busy) {
                CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
              } else {
                Icon(Icons.Rounded.Nfc, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              }
              Text(statusText, style = MaterialTheme.typography.bodySmall)
            }
          }
          OutlinedTextField(
            value = pin,
            onValueChange = { pin = it },
            label = { Text("Security Key PIN (if configured)") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("fido2_enroll_pin_input"),
          )
          FilledTonalButton(
            onClick = {
              val usbDevice = Fido2Ctap2Engine.findConnectedFidoUsbDevice(context)
              if (usbDevice == null) {
                statusText = "No USB-C FIDO2 device detected yet. Plug in your key or tap it over NFC."
                return@FilledTonalButton
              }
              busy = true
              statusText = "Touch your USB-C security key to confirm key generation..."
              scope.launch {
                try {
                  val result = withContext(Dispatchers.IO) {
                    Fido2Ctap2Engine.openUsbTransport(context, usbDevice).use { transport ->
                      Fido2Ctap2Engine.makeOpenSshCredential(
                        transport = transport,
                        preferEd25519 = req.preferEd25519,
                        rpId = req.rpId,
                        userLabel = req.label,
                        residentKey = req.residentKey,
                        userVerificationRequired = req.userVerificationRequired,
                        pin = pin.ifBlank { null },
                      )
                    }
                  }
                  coordinator.completeFido2Enroll(result)
                } catch (e: Exception) {
                  statusText = e.localizedMessage ?: "USB-C enrollment failed."
                  busy = false
                }
              }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth().testTag("fido2_enroll_usb_button"),
          ) {
            Icon(Icons.Rounded.Usb, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Enroll Connected USB-C Key")
          }
        }
      },
      confirmButton = {},
      dismissButton = {
        TextButton(
          onClick = { coordinator.failFido2Enroll(SecurityException("FIDO2 enrollment cancelled")) },
          modifier = Modifier.testTag("fido2_enroll_cancel_button"),
        ) {
          Text("Cancel")
        }
      },
    )
  }
}
