package com.example.ui.workspace

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Mouse
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.protocol.ActiveSessionTab
import com.example.protocol.ConnectionStatus
import com.example.protocol.DesktopSpecialKey
import com.example.ui.theme.JetBrainsMonoFontFamily

@Composable
fun RemoteDesktopView(
  tab: ActiveSessionTab.DesktopTab,
) {
  val engine = tab.engine
  val status by engine.status.collectAsStateWithLifecycle()
  val errorMsg by engine.errorMessage.collectAsStateWithLifecycle()
  val frame by engine.frameState.collectAsStateWithLifecycle()
  val logs by engine.diagnosticsLog.collectAsStateWithLifecycle()

  var scale by remember { mutableFloatStateOf(1f) }
  var pan by remember { mutableStateOf(Offset.Zero) }
  var touchpadMode by remember { mutableStateOf(false) }
  var cursorPos by remember { mutableStateOf(Offset(100f, 100f)) }
  var showKeyboardBar by remember { mutableStateOf(false) }
  var keyInput by remember { mutableStateOf("") }
  var showDiagnostics by remember { mutableStateOf(false) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(Color(0xFF0A0E12))
      .imePadding(),
  ) {
    // Error / Disconnected Banner
    if (status == ConnectionStatus.ERROR || status == ConnectionStatus.DISCONNECTED) {
      Surface(
        color = if (status == ConnectionStatus.ERROR) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = Modifier.fillMaxWidth(),
      ) {
        Row(
          modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Text(
            text = errorMsg ?: "${tab.profile.protocol.label} session disconnected",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.weight(1f),
          )
          FilledTonalButton(onClick = { tab.reconnect() }) {
            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(4.dp))
            Text("Reconnect")
          }
        }
      }
    }

    // Live Framebuffer Canvas
    Box(
      modifier = Modifier
        .weight(1f)
        .fillMaxWidth(),
      contentAlignment = Alignment.Center,
    ) {
      val image = frame.image
      if (status == ConnectionStatus.CONNECTING && image == null) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
          CircularProgressIndicator()
          Text(
            text = "Establishing ${tab.profile.protocol.label} session to ${tab.profile.host}:${tab.profile.port}...",
            style = MaterialTheme.typography.bodySmall,
            color = Color(0xFFCBD5E1),
          )
        }
      } else if (image != null) {
        Canvas(
          modifier = Modifier
            .fillMaxSize()
            .pointerInput(frame.width, frame.height, touchpadMode, scale, pan) {
              detectTransformGestures { _, panChange, zoom, _ ->
                if (touchpadMode && zoom == 1f) {
                  val nx = (cursorPos.x + panChange.x).coerceIn(0f, frame.width.toFloat())
                  val ny = (cursorPos.y + panChange.y).coerceIn(0f, frame.height.toFloat())
                  cursorPos = Offset(nx, ny)
                  engine.sendPointerEvent(nx.toInt(), ny.toInt(), 0)
                } else {
                  scale = (scale * zoom).coerceIn(0.5f, 4f)
                  pan += panChange
                }
              }
            }
            .pointerInput(frame.width, frame.height, touchpadMode, scale, pan) {
              detectTapGestures(
                onTap = { tapOffset ->
                  val (rx, ry) = if (touchpadMode) {
                    cursorPos.x.toInt() to cursorPos.y.toInt()
                  } else {
                    mapCanvasToRemote(tapOffset, size.width.toFloat(), size.height.toFloat(), frame.width, frame.height, scale, pan)
                  }
                  cursorPos = Offset(rx.toFloat(), ry.toFloat())
                  engine.sendPointerEvent(rx, ry, 1) // Left button down
                  engine.sendPointerEvent(rx, ry, 0) // Release
                },
                onLongPress = { tapOffset ->
                  val (rx, ry) = if (touchpadMode) {
                    cursorPos.x.toInt() to cursorPos.y.toInt()
                  } else {
                    mapCanvasToRemote(tapOffset, size.width.toFloat(), size.height.toFloat(), frame.width, frame.height, scale, pan)
                  }
                  cursorPos = Offset(rx.toFloat(), ry.toFloat())
                  engine.sendPointerEvent(rx, ry, 4) // Right button down
                  engine.sendPointerEvent(rx, ry, 0) // Release
                },
              )
            }
            .testTag("remote_desktop_canvas"),
        ) {
          val fitScale = minOf(size.width / frame.width.toFloat(), size.height / frame.height.toFloat())
          val drawW = frame.width * fitScale
          val drawH = frame.height * fitScale
          val baseLeft = (size.width - drawW) / 2f
          val baseTop = (size.height - drawH) / 2f

          withTransform({
            translate(pan.x, pan.y)
            scale(scale, scale, pivot = Offset(size.width / 2f, size.height / 2f))
          }) {
            drawImage(
              image = image,
              dstOffset = IntOffset(baseLeft.toInt(), baseTop.toInt()),
              dstSize = IntSize(drawW.toInt(), drawH.toInt()),
            )
            if (touchpadMode) {
              val cx = baseLeft + (cursorPos.x / frame.width.toFloat()) * drawW
              val cy = baseTop + (cursorPos.y / frame.height.toFloat()) * drawH
              drawCircle(Color.White, radius = 6f, center = Offset(cx, cy))
              drawCircle(Color(0xFF0F6275), radius = 4f, center = Offset(cx, cy))
            }
          }
        }
      } else {
        Text(
          text = "Waiting for remote display surface...",
          style = MaterialTheme.typography.bodySmall,
          color = Color(0xFF94A3B8),
        )
      }
    }

    // Collapsible Keyboard Input Bar
    if (showKeyboardBar) {
      Surface(color = MaterialTheme.colorScheme.surfaceContainerHigh, modifier = Modifier.fillMaxWidth()) {
        Row(
          modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedTextField(
            value = keyInput,
            onValueChange = { keyInput = it },
            placeholder = { Text("Send text to remote desktop...") },
            singleLine = true,
            modifier = Modifier.weight(1f).testTag("desktop_text_input"),
          )
          IconButton(
            onClick = {
              if (keyInput.isNotEmpty()) {
                engine.sendKeyText(keyInput)
                keyInput = ""
              }
            },
          ) {
            Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Send text")
          }
        }
      }
    }

    // Bottom Control Toolbar
    Surface(color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .horizontalScroll(rememberScrollState())
          .padding(horizontal = 10.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        FilterChip(
          selected = touchpadMode,
          onClick = { touchpadMode = !touchpadMode },
          leadingIcon = {
            Icon(
              if (touchpadMode) Icons.Rounded.Mouse else Icons.Rounded.TouchApp,
              contentDescription = null,
              modifier = Modifier.size(16.dp),
            )
          },
          label = { Text(if (touchpadMode) "Touchpad" else "Direct Touch") },
        )
        FilterChip(
          selected = showKeyboardBar,
          onClick = { showKeyboardBar = !showKeyboardBar },
          leadingIcon = { Icon(Icons.Rounded.Keyboard, contentDescription = null, modifier = Modifier.size(16.dp)) },
          label = { Text("Keyboard") },
        )
        listOf(
          DesktopSpecialKey.CTRL_ALT_DEL,
          DesktopSpecialKey.ESCAPE,
          DesktopSpecialKey.TAB,
          DesktopSpecialKey.SUPER,
          DesktopSpecialKey.ENTER,
        ).forEach { special ->
          FilledTonalButton(
            onClick = { engine.sendSpecialKey(special) },
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
            shape = RoundedCornerShape(10.dp),
          ) {
            Text(special.label, style = MaterialTheme.typography.labelSmall)
          }
        }
        IconButton(onClick = { scale = 1f; pan = Offset.Zero }) {
          Icon(Icons.Rounded.Refresh, contentDescription = "Reset zoom")
        }
        IconButton(onClick = { showDiagnostics = true }) {
          Icon(Icons.Rounded.Info, contentDescription = "Session diagnostics")
        }
      }
    }
  }

  if (showDiagnostics) {
    AlertDialog(
      onDismissRequest = { showDiagnostics = false },
      title = { Text("${tab.profile.protocol.label} Session Diagnostics") },
      text = {
        Column(
          modifier = Modifier.verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
          Text(
            text = "Resolution: ${frame.width}x${frame.height} • Frames: ${frame.frameVersion}",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary,
          )
          Spacer(Modifier.height(6.dp))
          logs.forEach { entry ->
            Text(
              text = entry,
              style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
            )
          }
        }
      },
      confirmButton = { TextButton(onClick = { showDiagnostics = false }) { Text("Close") } },
    )
  }
}

private fun mapCanvasToRemote(
  tap: Offset,
  canvasW: Float,
  canvasH: Float,
  fbW: Int,
  fbH: Int,
  scale: Float,
  pan: Offset,
): Pair<Int, Int> {
  if (fbW <= 0 || fbH <= 0 || canvasW <= 0f || canvasH <= 0f) return 0 to 0
  val fitScale = minOf(canvasW / fbW.toFloat(), canvasH / fbH.toFloat())
  val drawW = fbW * fitScale
  val drawH = fbH * fitScale
  val baseLeft = (canvasW - drawW) / 2f
  val baseTop = (canvasH - drawH) / 2f

  val unpannedX = (tap.x - pan.x - canvasW / 2f) / scale + canvasW / 2f
  val unpannedY = (tap.y - pan.y - canvasH / 2f) / scale + canvasH / 2f

  val rx = ((unpannedX - baseLeft) / drawW * fbW).toInt().coerceIn(0, fbW - 1)
  val ry = ((unpannedY - baseTop) / drawH * fbH).toInt().coerceIn(0, fbH - 1)
  return rx to ry
}
