package com.example.ui.hosts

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.model.AuthMethod
import com.example.data.model.KeyType
import com.example.data.model.ProfileSecrets
import com.example.data.model.ProtocolType
import com.example.data.model.SessionProfile
import com.example.data.model.UiState
import com.example.data.model.VaultKey
import com.example.ui.components.ProtocolBadge
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.viewmodel.BastionViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HostsScreen(
  viewModel: BastionViewModel,
  onOpenWorkspace: () -> Unit,
  onLockVault: () -> Unit,
) {
  val profilesState by viewModel.profilesState.collectAsStateWithLifecycle()
  val keysState by viewModel.keysState.collectAsStateWithLifecycle()
  val activeTabs by viewModel.activeTabs.collectAsStateWithLifecycle()

  var searchQuery by remember { mutableStateOf("") }
  var selectedProtocol by remember { mutableStateOf<ProtocolType?>(null) }
  var editingProfile by remember { mutableStateOf<SessionProfile?>(null) }
  var showEditor by remember { mutableStateOf(false) }
  var showQuickConnect by remember { mutableStateOf(false) }

  val availableKeys = (keysState as? UiState.Success)?.data ?: emptyList()

  Scaffold(
    topBar = {
      TopAppBar(
        title = {
          Column {
            Text("Hosts", style = MaterialTheme.typography.headlineSmall)
            val subtitle = when {
              activeTabs.isNotEmpty() && viewModel.isGuestMode ->
                "Guest (Local) • ${activeTabs.size} active session${if (activeTabs.size == 1) "" else "s"}"
              activeTabs.isNotEmpty() ->
                "${activeTabs.size} active session${if (activeTabs.size == 1) "" else "s"}"
              viewModel.isGuestMode -> "Guest Mode • Local Encrypted Vault"
              else -> null
            }
            if (subtitle != null) {
              Text(
                subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = if (activeTabs.isNotEmpty()) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }
        },
        actions = {
          FilledTonalButton(
            onClick = { showQuickConnect = true },
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            modifier = Modifier.testTag("quick_connect_button"),
          ) {
            Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(4.dp))
            Text("Quick")
          }
          IconButton(
            onClick = onLockVault,
            modifier = Modifier.testTag("lock_vault_button"),
          ) {
            Icon(Icons.Rounded.Lock, contentDescription = "Lock encrypted vault")
          }
        },
      )
    },
    floatingActionButton = {
      ExtendedFloatingActionButton(
        onClick = {
          editingProfile = null
          showEditor = true
        },
        icon = { Icon(Icons.Rounded.Add, contentDescription = null) },
        text = { Text("Add Host") },
        modifier = Modifier.testTag("add_host_fab"),
      )
    },
  ) { innerPadding ->
    Column(
      modifier = Modifier
        .fillMaxSize()
        .padding(innerPadding),
    ) {
      // Search + Protocol Filter Chips
      OutlinedTextField(
        value = searchQuery,
        onValueChange = { searchQuery = it },
        placeholder = { Text("Search host, group, or username...") },
        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
        trailingIcon = {
          if (searchQuery.isNotEmpty()) {
            IconButton(onClick = { searchQuery = "" }) {
              Icon(Icons.Rounded.Close, contentDescription = "Clear search")
            }
          }
        },
        singleLine = true,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
          .fillMaxWidth()
          .padding(horizontal = 16.dp, vertical = 6.dp)
          .testTag("hosts_search_input"),
      )

      Row(
        modifier = Modifier
          .fillMaxWidth()
          .horizontalScroll(rememberScrollState())
          .padding(horizontal = 16.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        FilterChip(
          selected = selectedProtocol == null,
          onClick = { selectedProtocol = null },
          label = { Text("All") },
        )
        ProtocolType.entries.forEach { proto ->
          FilterChip(
            selected = selectedProtocol == proto,
            onClick = { selectedProtocol = if (selectedProtocol == proto) null else proto },
            label = { Text(proto.label) },
          )
        }
      }

      when (val state = profilesState) {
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
          val filtered = state.data.filter { profile ->
            val matchesProto = selectedProtocol == null || profile.protocol == selectedProtocol
            val q = searchQuery.trim().lowercase()
            val matchesQuery = q.isEmpty() ||
              profile.name.lowercase().contains(q) ||
              profile.host.lowercase().contains(q) ||
              profile.groupName.lowercase().contains(q) ||
              profile.username.lowercase().contains(q)
            matchesProto && matchesQuery
          }

          if (filtered.isEmpty()) {
            EmptyHostsPlaceholder(
              hasSearch = searchQuery.isNotBlank() || selectedProtocol != null,
              onAddHost = { editingProfile = null; showEditor = true },
              onQuickConnect = { showQuickConnect = true },
            )
          } else {
            LazyColumn(
              contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
              verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              items(filtered, key = { it.id }) { profile ->
                val linkedKey = availableKeys.firstOrNull { it.id == profile.linkedKeyId }
                HostProfileCard(
                  profile = profile,
                  linkedKey = linkedKey,
                  onConnect = { viewModel.launchProfile(profile, onOpenWorkspace) },
                  onEdit = { editingProfile = profile; showEditor = true },
                  onTogglePin = { viewModel.togglePin(profile) },
                  onDelete = { viewModel.deleteProfile(profile.id) },
                )
              }
            }
          }
        }
      }
    }
  }

  if (showEditor) {
    ProfileEditorDialog(
      initial = editingProfile,
      keys = availableKeys,
      onDismiss = { showEditor = false },
      onSave = { profile ->
        viewModel.saveProfile(profile) { showEditor = false }
      },
    )
  }

  if (showQuickConnect) {
    QuickConnectDialog(
      keys = availableKeys,
      onDismiss = { showQuickConnect = false },
      onConnect = { profile, saveToVault ->
        showQuickConnect = false
        if (saveToVault) {
          viewModel.saveProfile(profile)
        }
        viewModel.launchProfile(profile, onOpenWorkspace)
      },
    )
  }
}

@Composable
private fun HostProfileCard(
  profile: SessionProfile,
  linkedKey: VaultKey?,
  onConnect: () -> Unit,
  onEdit: () -> Unit,
  onTogglePin: () -> Unit,
  onDelete: () -> Unit,
) {
  var menuOpen by remember { mutableStateOf(false) }

  Card(
    shape = RoundedCornerShape(18.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    modifier = Modifier
      .fillMaxWidth()
      .clickable(onClick = onConnect)
      .testTag("host_card_${profile.id}"),
  ) {
    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          modifier = Modifier.weight(1f),
        ) {
          ProtocolBadge(profile.protocol)
          Text(
            text = profile.name,
            style = MaterialTheme.typography.titleMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
          IconButton(onClick = onTogglePin) {
            Icon(
              imageVector = Icons.Rounded.PushPin,
              contentDescription = "Pin host",
              tint = if (profile.pinned) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
              modifier = Modifier.size(20.dp),
            )
          }
          Box {
            IconButton(onClick = { menuOpen = true }) {
              Icon(Icons.Rounded.MoreVert, contentDescription = "Host options")
            }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
              DropdownMenuItem(
                text = { Text("Connect") },
                leadingIcon = { Icon(Icons.Rounded.Terminal, contentDescription = null) },
                onClick = { menuOpen = false; onConnect() },
              )
              DropdownMenuItem(
                text = { Text("Edit Profile") },
                leadingIcon = { Icon(Icons.Rounded.Edit, contentDescription = null) },
                onClick = { menuOpen = false; onEdit() },
              )
              DropdownMenuItem(
                text = { Text("Delete") },
                leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
                onClick = { menuOpen = false; onDelete() },
              )
            }
          }
        }
      }

      val endpoint = buildString {
        if (profile.username.isNotBlank()) append("${profile.username}@")
        append(profile.host)
        append(":${profile.port}")
      }
      Text(
        text = endpoint,
        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )

      Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        if (profile.groupName.isNotBlank()) {
          Surface(
            shape = RoundedCornerShape(6.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHighest,
          ) {
            Text(
              text = profile.groupName,
              style = MaterialTheme.typography.labelSmall,
              modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            )
          }
        }
        Surface(
          shape = RoundedCornerShape(6.dp),
          color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.7f),
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
          ) {
            Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(12.dp))
            Text(
              text = linkedKey?.label ?: profile.authMethod.label,
              style = MaterialTheme.typography.labelSmall,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }
      }
    }
  }
}

@Composable
private fun EmptyHostsPlaceholder(
  hasSearch: Boolean,
  onAddHost: () -> Unit,
  onQuickConnect: () -> Unit,
) {
  Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
    Column(
      horizontalAlignment = Alignment.CenterHorizontally,
      verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
      Surface(
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f),
        modifier = Modifier.size(72.dp),
      ) {
        Box(contentAlignment = Alignment.Center) {
          Icon(
            Icons.Rounded.Terminal,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(36.dp),
          )
        }
      }
      Text(
        text = if (hasSearch) "No Matching Hosts" else "Your Host Directory is Empty",
        style = MaterialTheme.typography.titleLarge,
      )
      Text(
        text = if (hasSearch) {
          "Try clearing the search query or protocol filter."
        } else {
          "Save SSH, SFTP, FTP, VNC, or RDP profiles in your E2EE vault, or jump straight into a Quick Connect session."
        },
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      if (!hasSearch) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
          Button(onClick = onAddHost, modifier = Modifier.testTag("empty_add_host_button")) {
            Text("Add First Host")
          }
          FilledTonalButton(onClick = onQuickConnect) {
            Text("Quick Connect")
          }
        }
      }
    }
  }
}

@Composable
fun ProfileEditorDialog(
  initial: SessionProfile?,
  keys: List<VaultKey>,
  onDismiss: () -> Unit,
  onSave: (SessionProfile) -> Unit,
) {
  var name by remember { mutableStateOf(initial?.name ?: "") }
  var groupName by remember { mutableStateOf(initial?.groupName ?: "") }
  var protocol by remember { mutableStateOf(initial?.protocol ?: ProtocolType.SSH) }
  var host by remember { mutableStateOf(initial?.host ?: "") }
  var portText by remember { mutableStateOf((initial?.port ?: protocol.defaultPort).toString()) }
  var username by remember { mutableStateOf(initial?.username ?: "") }
  var authMethod by remember { mutableStateOf(initial?.authMethod ?: AuthMethod.PASSWORD) }
  var linkedKeyId by remember { mutableStateOf(initial?.linkedKeyId ?: "") }
  var password by remember { mutableStateOf(initial?.secrets?.password ?: "") }
  var keyPassphrase by remember { mutableStateOf(initial?.secrets?.keyPassphrase ?: "") }
  var ftpUseTls by remember { mutableStateOf(initial?.secrets?.ftpUseTls ?: false) }
  var ftpPassive by remember { mutableStateOf(initial?.secrets?.ftpPassive ?: true) }
  var vncViewOnly by remember { mutableStateOf(initial?.secrets?.vncViewOnly ?: false) }
  var rdpDomain by remember { mutableStateOf(initial?.secrets?.rdpDomain ?: "") }
  var rdpResIndex by remember { mutableStateOf(1) }
  val rdpPresets = listOf(1024 to 768, 1280 to 720, 1440 to 900, 1920 to 1080)

  val filteredKeys = remember(keys, authMethod) {
    when (authMethod) {
      AuthMethod.VAULT_KEY -> keys.filter { !it.keyType.isHardware }
      AuthMethod.BIOMETRIC_KEY -> keys.filter { it.keyType == KeyType.BIOMETRIC_ECDSA }
      AuthMethod.FIDO2_SK -> keys.filter { it.keyType.isFido2 }
      else -> emptyList()
    }
  }

  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(if (initial == null) "New Host Profile" else "Edit Host Profile") },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        // Protocol Selector
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          ProtocolType.entries.forEach { proto ->
            FilterChip(
              selected = protocol == proto,
              onClick = {
                val oldDefault = protocol.defaultPort.toString()
                protocol = proto
                if (portText == oldDefault || portText.isBlank()) {
                  portText = proto.defaultPort.toString()
                }
                if (proto != ProtocolType.SSH && proto != ProtocolType.SFTP && authMethod != AuthMethod.PASSWORD && authMethod != AuthMethod.NONE) {
                  authMethod = AuthMethod.PASSWORD
                }
              },
              label = { Text(proto.label) },
            )
          }
        }

        OutlinedTextField(
          value = name,
          onValueChange = { name = it },
          label = { Text("Profile Name *") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("profile_name_input"),
        )
        OutlinedTextField(
          value = groupName,
          onValueChange = { groupName = it },
          label = { Text("Group / Environment (optional)") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          OutlinedTextField(
            value = host,
            onValueChange = { host = it },
            label = { Text("Host / IP *") },
            singleLine = true,
            modifier = Modifier.weight(2f).testTag("profile_host_input"),
          )
          OutlinedTextField(
            value = portText,
            onValueChange = { portText = it.filter { ch -> ch.isDigit() } },
            label = { Text("Port") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.weight(1f).testTag("profile_port_input"),
          )
        }
        if (protocol != ProtocolType.VNC) {
          OutlinedTextField(
            value = username,
            onValueChange = { username = it },
            label = { Text("Username") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("profile_user_input"),
          )
        }

        // Auth Method Selector
        val allowedAuths = when (protocol) {
          ProtocolType.SSH, ProtocolType.SFTP -> listOf(
            AuthMethod.PASSWORD,
            AuthMethod.VAULT_KEY,
            AuthMethod.BIOMETRIC_KEY,
            AuthMethod.FIDO2_SK,
          )
          ProtocolType.FTP, ProtocolType.VNC -> listOf(AuthMethod.PASSWORD, AuthMethod.NONE)
          ProtocolType.RDP -> listOf(AuthMethod.PASSWORD)
        }
        Text("Authentication", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          allowedAuths.forEach { method ->
            FilterChip(
              selected = authMethod == method,
              onClick = { authMethod = method },
              label = { Text(method.label) },
            )
          }
        }

        if (authMethod == AuthMethod.PASSWORD) {
          OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text("Password (E2EE encrypted)") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("profile_password_input"),
          )
        } else if (authMethod != AuthMethod.NONE) {
          if (filteredKeys.isEmpty()) {
            Text(
              text = "No ${authMethod.label} entries in your Key Vault yet. Create or enroll one in the Keys tab.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.tertiary,
            )
          } else {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
              filteredKeys.forEach { key ->
                val selected = linkedKeyId == key.id
                Surface(
                  shape = RoundedCornerShape(10.dp),
                  color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                  modifier = Modifier
                    .fillMaxWidth()
                    .clickable { linkedKeyId = key.id },
                ) {
                  Row(
                    modifier = Modifier.padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Column(Modifier.weight(1f)) {
                      Text(key.label, style = MaterialTheme.typography.labelLarge)
                      Text(key.keyType.displayName, style = MaterialTheme.typography.labelSmall)
                    }
                    if (selected) {
                      Text("Selected", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    }
                  }
                }
              }
            }
          }
          if (authMethod == AuthMethod.VAULT_KEY) {
            OutlinedTextField(
              value = keyPassphrase,
              onValueChange = { keyPassphrase = it },
              label = { Text("Private Key Passphrase (if encrypted)") },
              visualTransformation = PasswordVisualTransformation(),
              singleLine = true,
              modifier = Modifier.fillMaxWidth(),
            )
          }
        }

        // Protocol-Specific Options
        when (protocol) {
          ProtocolType.FTP -> {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
              Text("Use Explicit TLS (FTPS)", style = MaterialTheme.typography.bodyMedium)
              Switch(checked = ftpUseTls, onCheckedChange = { ftpUseTls = it })
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
              Text("Passive Mode (PASV)", style = MaterialTheme.typography.bodyMedium)
              Switch(checked = ftpPassive, onCheckedChange = { ftpPassive = it })
            }
          }
          ProtocolType.VNC -> {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
              Text("View-Only Mode", style = MaterialTheme.typography.bodyMedium)
              Switch(checked = vncViewOnly, onCheckedChange = { vncViewOnly = it })
            }
          }
          ProtocolType.RDP -> {
            OutlinedTextField(
              value = rdpDomain,
              onValueChange = { rdpDomain = it },
              label = { Text("Windows Domain (optional)") },
              singleLine = true,
              modifier = Modifier.fillMaxWidth(),
            )
            Text("Desktop Resolution", style = MaterialTheme.typography.labelMedium)
            Row(
              modifier = Modifier.horizontalScroll(rememberScrollState()),
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              rdpPresets.forEachIndexed { idx, (w, h) ->
                FilterChip(
                  selected = rdpResIndex == idx,
                  onClick = { rdpResIndex = idx },
                  label = { Text("${w}x$h") },
                )
              }
            }
          }
          else -> {}
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          val (rw, rh) = rdpPresets.getOrElse(rdpResIndex) { 1280 to 720 }
          onSave(
            SessionProfile(
              id = initial?.id ?: "",
              name = name.trim().ifEmpty { host.trim() },
              groupName = groupName.trim(),
              protocol = protocol,
              host = host.trim(),
              port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: protocol.defaultPort,
              username = username.trim(),
              authMethod = authMethod,
              linkedKeyId = if (authMethod == AuthMethod.PASSWORD || authMethod == AuthMethod.NONE) "" else linkedKeyId,
              pinned = initial?.pinned ?: false,
              secrets = ProfileSecrets(
                password = password,
                keyPassphrase = keyPassphrase,
                ftpUseTls = ftpUseTls,
                ftpPassive = ftpPassive,
                vncViewOnly = vncViewOnly,
                rdpDomain = rdpDomain.trim(),
                rdpWidth = rw,
                rdpHeight = rh,
              ),
            )
          )
        },
        enabled = host.isNotBlank(),
        modifier = Modifier.testTag("profile_save_button"),
      ) {
        Text("Save Profile")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}

@Composable
fun QuickConnectDialog(
  keys: List<VaultKey>,
  onDismiss: () -> Unit,
  onConnect: (SessionProfile, Boolean) -> Unit,
) {
  var protocol by remember { mutableStateOf(ProtocolType.SSH) }
  var host by remember { mutableStateOf("") }
  var portText by remember { mutableStateOf("22") }
  var username by remember { mutableStateOf("") }
  var password by remember { mutableStateOf("") }
  var selectedKeyId by remember { mutableStateOf("") }
  var saveProfile by remember { mutableStateOf(false) }

  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text("Quick Connect") },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          ProtocolType.entries.forEach { proto ->
            FilterChip(
              selected = protocol == proto,
              onClick = {
                protocol = proto
                portText = proto.defaultPort.toString()
              },
              label = { Text(proto.label) },
            )
          }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          OutlinedTextField(
            value = host,
            onValueChange = { host = it },
            label = { Text("Host or IP *") },
            singleLine = true,
            modifier = Modifier.weight(2f).testTag("quick_host_input"),
          )
          OutlinedTextField(
            value = portText,
            onValueChange = { portText = it.filter { ch -> ch.isDigit() } },
            label = { Text("Port") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.weight(1f),
          )
        }
        if (protocol != ProtocolType.VNC) {
          OutlinedTextField(
            value = username,
            onValueChange = { username = it },
            label = { Text("Username") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("quick_user_input"),
          )
        }
        OutlinedTextField(
          value = password,
          onValueChange = { password = it },
          label = { Text("Password (optional if using key)") },
          visualTransformation = PasswordVisualTransformation(),
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
        if ((protocol == ProtocolType.SSH || protocol == ProtocolType.SFTP) && keys.isNotEmpty()) {
          Text("Or pick a Key from Vault", style = MaterialTheme.typography.labelMedium)
          Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            FilterChip(
              selected = selectedKeyId.isEmpty(),
              onClick = { selectedKeyId = "" },
              label = { Text("Password") },
            )
            keys.forEach { k ->
              FilterChip(
                selected = selectedKeyId == k.id,
                onClick = { selectedKeyId = k.id },
                label = { Text(k.label) },
              )
            }
          }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
          Checkbox(checked = saveProfile, onCheckedChange = { saveProfile = it })
          Text("Save profile to encrypted vault", style = MaterialTheme.typography.bodySmall)
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          val pickedKey = keys.firstOrNull { it.id == selectedKeyId }
          val auth = when {
            pickedKey == null -> if (password.isEmpty() && protocol != ProtocolType.RDP) AuthMethod.NONE else AuthMethod.PASSWORD
            pickedKey.keyType == KeyType.BIOMETRIC_ECDSA -> AuthMethod.BIOMETRIC_KEY
            pickedKey.keyType.isFido2 -> AuthMethod.FIDO2_SK
            else -> AuthMethod.VAULT_KEY
          }
          onConnect(
            SessionProfile(
              name = host.trim(),
              protocol = protocol,
              host = host.trim(),
              port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: protocol.defaultPort,
              username = username.trim(),
              authMethod = auth,
              linkedKeyId = pickedKey?.id ?: "",
              secrets = ProfileSecrets(password = password),
            ),
            saveProfile,
          )
        },
        enabled = host.isNotBlank(),
        modifier = Modifier.testTag("quick_connect_submit"),
      ) {
        Text("Connect")
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}
