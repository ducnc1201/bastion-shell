package com.example.ui.workspace

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.compose.material.icons.rounded.ZoomOut
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.model.TerminalPalette
import com.example.protocol.ActiveSessionTab
import com.example.protocol.ConnectionStatus
import com.example.protocol.TerminalEmulator
import com.example.ui.theme.AdaptiveLightTerminalColors
import com.example.ui.theme.BastionDarkTerminalColors
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.NordTerminalColors
import com.example.ui.theme.SolarizedDarkTerminalColors

@Composable
fun SshTerminalView(
  tab: ActiveSessionTab.SshTab,
  palette: TerminalPalette,
  defaultFontSizeSp: Int,
  onToast: (String) -> Unit,
) {
  val snapshot by tab.engine.emulator.snapshot.collectAsStateWithLifecycle()
  val status by tab.status.collectAsStateWithLifecycle()
  val errorMsg by tab.errorMessage.collectAsStateWithLifecycle()

  val scheme = when (palette) {
    TerminalPalette.BASTION_DARK -> BastionDarkTerminalColors
    TerminalPalette.SOLARIZED_DARK -> SolarizedDarkTerminalColors
    TerminalPalette.NORD -> NordTerminalColors
    TerminalPalette.ADAPTIVE_LIGHT -> AdaptiveLightTerminalColors
  }

  var fontSizeSp by remember(defaultFontSizeSp) { mutableIntStateOf(defaultFontSizeSp) }
  var ctrlArmed by remember { mutableStateOf(false) }
  var altArmed by remember { mutableStateOf(false) }
  var commandInput by remember { mutableStateOf("") }

  val listState = rememberLazyListState()
  val clipboard = LocalClipboardManager.current

  LaunchedEffect(snapshot.version) {
    if (snapshot.lines.isNotEmpty()) {
      listState.scrollToItem(snapshot.lines.lastIndex)
    }
  }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(scheme.background)
      .imePadding(),
  ) {
    // Disconnected / Error Banner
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
            text = errorMsg ?: "Session disconnected",
            style = MaterialTheme.typography.bodySmall,
            color = if (status == ConnectionStatus.ERROR) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
          )
          FilledTonalButton(
            onClick = { tab.reconnect() },
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
            modifier = Modifier.testTag("ssh_reconnect_button"),
          ) {
            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(4.dp))
            Text("Reconnect")
          }
        }
      }
    }

    // Live ANSI Terminal Viewport
    LazyColumn(
      state = listState,
      modifier = Modifier
        .weight(1f)
        .fillMaxWidth()
        .horizontalScroll(rememberScrollState())
        .padding(horizontal = 10.dp, vertical = 8.dp),
    ) {
      itemsIndexed(snapshot.lines) { idx, cells ->
        val cursorCol = if (idx == snapshot.cursorRow) snapshot.cursorCol else null
        val rendered = remember(cells, cursorCol, scheme) {
          TerminalEmulator.renderLine(cells, cursorCol, scheme)
        }
        Text(
          text = rendered,
          style = TextStyle(
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = fontSizeSp.sp,
            lineHeight = (fontSizeSp + 4).sp,
            color = scheme.foreground,
          ),
          softWrap = false,
        )
      }
    }

    // Direct Terminal Input Bar (supports soft keyboard & raw typing)
    Surface(
      color = MaterialTheme.colorScheme.surfaceContainerHigh,
      tonalElevation = 2.dp,
      modifier = Modifier.fillMaxWidth(),
    ) {
      Column {
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 10.dp, vertical = 6.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Text(
            text = ">_",
            style = TextStyle(
              fontFamily = JetBrainsMonoFontFamily,
              fontWeight = FontWeight.Bold,
              color = MaterialTheme.colorScheme.primary,
            ),
          )
          Box(
            modifier = Modifier
              .weight(1f)
              .background(MaterialTheme.colorScheme.surfaceContainerLowest, RoundedCornerShape(10.dp))
              .padding(horizontal = 10.dp, vertical = 8.dp),
          ) {
            if (commandInput.isEmpty()) {
              Text(
                text = if (ctrlArmed) "CTRL + key..." else "Type command or input...",
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            BasicTextField(
              value = commandInput,
              onValueChange = { next ->
                if ((ctrlArmed || altArmed) && next.length == 1) {
                  val ch = next[0]
                  if (ctrlArmed) {
                    val code = ch.uppercaseChar().code - 64
                    if (code in 1..31) tab.engine.sendBytes(byteArrayOf(code.toByte()))
                    ctrlArmed = false
                  } else if (altArmed) {
                    tab.engine.sendInput("\u001B$ch")
                    altArmed = false
                  }
                  commandInput = ""
                } else {
                  commandInput = next
                }
              },
              singleLine = true,
              textStyle = TextStyle(
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 14.sp,
                color = MaterialTheme.colorScheme.onSurface,
              ),
              cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
              keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
              keyboardActions = KeyboardActions(
                onSend = {
                  tab.engine.sendInput(commandInput + "\r")
                  commandInput = ""
                }
              ),
              modifier = Modifier.fillMaxWidth().testTag("ssh_command_input"),
            )
          }
          IconButton(
            onClick = {
              tab.engine.sendInput(commandInput + "\r")
              commandInput = ""
            },
            modifier = Modifier.testTag("ssh_send_button"),
          ) {
            Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Send command", tint = MaterialTheme.colorScheme.primary)
          }
        }

        // Extra-Key Developer Accessory Row
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 8.dp, vertical = 6.dp),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          AccessoryKey("ESC") { tab.engine.sendBytes(byteArrayOf(0x1B)) }
          AccessoryKey("TAB") { tab.engine.sendBytes(byteArrayOf(0x09)) }
          AccessoryKey("CTRL", active = ctrlArmed) { ctrlArmed = !ctrlArmed }
          AccessoryKey("ALT", active = altArmed) { altArmed = !altArmed }
          AccessoryKey("^C") { tab.engine.sendBytes(byteArrayOf(0x03)) }
          AccessoryKey("^D") { tab.engine.sendBytes(byteArrayOf(0x04)) }
          AccessoryKey("^L") { tab.engine.sendBytes(byteArrayOf(0x0C)) }
          AccessoryKey("↑") { tab.engine.sendInput("\u001B[A") }
          AccessoryKey("↓") { tab.engine.sendInput("\u001B[B") }
          AccessoryKey("←") { tab.engine.sendInput("\u001B[D") }
          AccessoryKey("→") { tab.engine.sendInput("\u001B[C") }
          AccessoryKey("|") { tab.engine.sendInput("|") }
          AccessoryKey("/") { tab.engine.sendInput("/") }
          AccessoryKey("~") { tab.engine.sendInput("~") }
          AccessoryKey("-") { tab.engine.sendInput("-") }
          IconButton(
            onClick = {
              clipboard.setText(AnnotatedString(tab.engine.emulator.getPlainText()))
              onToast("Terminal buffer copied")
            },
            modifier = Modifier.size(36.dp),
          ) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy terminal output", modifier = Modifier.size(18.dp))
          }
          IconButton(
            onClick = {
              clipboard.getText()?.text?.let { pasted ->
                tab.engine.sendInput(pasted)
              }
            },
            modifier = Modifier.size(36.dp),
          ) {
            Icon(Icons.Rounded.ContentPaste, contentDescription = "Paste to terminal", modifier = Modifier.size(18.dp))
          }
          IconButton(
            onClick = { fontSizeSp = (fontSizeSp - 1).coerceAtLeast(9) },
            modifier = Modifier.size(36.dp),
          ) {
            Icon(Icons.Rounded.ZoomOut, contentDescription = "Decrease font size", modifier = Modifier.size(18.dp))
          }
          IconButton(
            onClick = { fontSizeSp = (fontSizeSp + 1).coerceAtMost(22) },
            modifier = Modifier.size(36.dp),
          ) {
            Icon(Icons.Rounded.ZoomIn, contentDescription = "Increase font size", modifier = Modifier.size(18.dp))
          }
        }
      }
    }
  }
}

@Composable
private fun AccessoryKey(
  label: String,
  active: Boolean = false,
  onClick: () -> Unit,
) {
  Surface(
    shape = RoundedCornerShape(8.dp),
    color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHighest,
    contentColor = if (active) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
    modifier = Modifier
      .height(34.dp)
      .clickable(onClick = onClick),
  ) {
    Box(
      modifier = Modifier.padding(horizontal = 10.dp),
      contentAlignment = Alignment.Center,
    ) {
      Text(
        text = label,
        style = MaterialTheme.typography.labelSmall,
        fontWeight = FontWeight.SemiBold,
      )
    }
  }
}
