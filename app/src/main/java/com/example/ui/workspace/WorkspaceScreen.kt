package com.example.ui.workspace

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.model.UiState
import com.example.protocol.ActiveSessionTab
import com.example.ui.components.ConnectionStatusDot
import com.example.ui.components.accentColor
import com.example.ui.components.icon
import com.example.ui.hosts.QuickConnectDialog
import com.example.viewmodel.BastionViewModel

@Composable
fun WorkspaceScreen(
  viewModel: BastionViewModel,
  onNavigateToHosts: () -> Unit,
) {
  val tabs by viewModel.activeTabs.collectAsStateWithLifecycle()
  val activeTabId by viewModel.activeTabId.collectAsStateWithLifecycle()
  val prefs by viewModel.preferences.collectAsStateWithLifecycle()
  val keysState by viewModel.keysState.collectAsStateWithLifecycle()
  var showQuickConnect by remember { mutableStateOf(false) }

  val availableKeys = (keysState as? UiState.Success)?.data ?: emptyList()
  val activeTab = tabs.firstOrNull { it.tabId == activeTabId } ?: tabs.firstOrNull()

  Column(
    modifier = Modifier
      .fillMaxSize()
      .statusBarsPadding(),
  ) {
    // Unified Multi-Tab Strip across SSH, SFTP, FTP, VNC, and RDP
    Surface(
      color = MaterialTheme.colorScheme.surfaceContainer,
      tonalElevation = 2.dp,
      modifier = Modifier.fillMaxWidth(),
    ) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Row(
          modifier = Modifier
            .weight(1f)
            .horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          if (tabs.isEmpty()) {
            Text(
              text = "Unified Workspace",
              style = MaterialTheme.typography.titleMedium,
              modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            )
          } else {
            tabs.forEach { tab ->
              SessionTabChip(
                tab = tab,
                selected = tab.tabId == activeTab?.tabId,
                onSelect = { viewModel.sessionManager.selectTab(tab.tabId) },
                onClose = { viewModel.sessionManager.closeTab(tab.tabId) },
              )
            }
          }
        }
        IconButton(
          onClick = { showQuickConnect = true },
          modifier = Modifier.testTag("workspace_new_tab_button"),
        ) {
          Icon(Icons.Rounded.Add, contentDescription = "Open new session tab")
        }
      }
    }
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

    // Active Tab Content
    if (activeTab == null) {
      Box(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        contentAlignment = Alignment.Center,
      ) {
        Column(
          horizontalAlignment = Alignment.CenterHorizontally,
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          Surface(
            shape = RoundedCornerShape(22.dp),
            color = MaterialTheme.colorScheme.secondaryContainer,
            modifier = Modifier.size(72.dp),
          ) {
            Box(contentAlignment = Alignment.Center) {
              Icon(
                Icons.Rounded.Terminal,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.size(36.dp),
              )
            }
          }
          Text("No Active Sessions", style = MaterialTheme.typography.titleLarge)
          Text(
            text = "Open multiple SSH shells, SFTP/FTP browsers, or VNC/RDP desktops simultaneously in this unified multi-tab workspace.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(onClick = onNavigateToHosts) { Text("Pick a Saved Host") }
            FilledTonalButton(onClick = { showQuickConnect = true }) { Text("Quick Connect") }
          }
        }
      }
    } else {
      Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
        when (activeTab) {
          is ActiveSessionTab.SshTab -> SshTerminalView(
            tab = activeTab,
            palette = prefs.terminalPalette,
            defaultFontSizeSp = prefs.terminalFontSizeSp,
            onToast = viewModel::showToast,
          )
          is ActiveSessionTab.FileTab -> FileBrowserView(
            tab = activeTab,
            onToast = viewModel::showToast,
          )
          is ActiveSessionTab.DesktopTab -> RemoteDesktopView(tab = activeTab)
        }
      }
    }
  }

  if (showQuickConnect) {
    QuickConnectDialog(
      keys = availableKeys,
      onDismiss = { showQuickConnect = false },
      onConnect = { profile, saveToVault ->
        showQuickConnect = false
        if (saveToVault) viewModel.saveProfile(profile)
        viewModel.launchProfile(profile)
      },
    )
  }
}

@Composable
private fun SessionTabChip(
  tab: ActiveSessionTab,
  selected: Boolean,
  onSelect: () -> Unit,
  onClose: () -> Unit,
) {
  val status by tab.status.collectAsStateWithLifecycle()
  val accent = tab.profile.protocol.accentColor()

  Surface(
    shape = RoundedCornerShape(12.dp),
    color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
    contentColor = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
    modifier = Modifier
      .height(38.dp)
      .clickable(onClick = onSelect)
      .testTag("session_tab_${tab.tabId}"),
  ) {
    Row(
      modifier = Modifier.padding(start = 10.dp, end = 4.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
      ConnectionStatusDot(status)
      Icon(
        imageVector = tab.profile.protocol.icon(),
        contentDescription = null,
        tint = accent,
        modifier = Modifier.size(15.dp),
      )
      Text(
        text = tab.profile.name.ifBlank { tab.profile.host },
        style = MaterialTheme.typography.labelMedium,
        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )
      IconButton(
        onClick = onClose,
        modifier = Modifier.size(28.dp).testTag("close_tab_${tab.tabId}"),
      ) {
        Icon(Icons.Rounded.Close, contentDescription = "Close tab", modifier = Modifier.size(14.dp))
      }
    }
  }
}
