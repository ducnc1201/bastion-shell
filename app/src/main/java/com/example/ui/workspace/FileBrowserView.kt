package com.example.ui.workspace

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.CreateNewFolder
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.DriveFileRenameOutline
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.protocol.ActiveSessionTab
import com.example.protocol.ConnectionStatus
import com.example.protocol.RemoteFileEntry
import com.example.ui.theme.JetBrainsMonoFontFamily

@Composable
fun FileBrowserView(
  tab: ActiveSessionTab.FileTab,
  onToast: (String) -> Unit,
) {
  val context = LocalContext.current
  val engine = tab.engine
  val status by engine.status.collectAsStateWithLifecycle()
  val errorMsg by engine.errorMessage.collectAsStateWithLifecycle()
  val currentPath by engine.currentPath.collectAsStateWithLifecycle()
  val entries by engine.entries.collectAsStateWithLifecycle()
  val isLoadingDir by engine.isLoadingDir.collectAsStateWithLifecycle()
  val transfer by engine.transferProgress.collectAsStateWithLifecycle()

  var showMkdirDialog by remember { mutableStateOf(false) }
  var renameTarget by remember { mutableStateOf<RemoteFileEntry?>(null) }
  var chmodTarget by remember { mutableStateOf<RemoteFileEntry?>(null) }
  var pendingDownload by remember { mutableStateOf<RemoteFileEntry?>(null) }

  // Zero-permission Android SAF Upload picker
  val uploadPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
    if (uri == null) return@rememberLauncherForActivityResult
    val resolver = context.contentResolver
    var fileName = "upload_${System.currentTimeMillis()}"
    var fileSize = -1L
    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
      if (cursor.moveToFirst()) {
        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
        if (nameIdx >= 0) fileName = cursor.getString(nameIdx) ?: fileName
        if (sizeIdx >= 0) fileSize = cursor.getLong(sizeIdx)
      }
    }
    val stream = resolver.openInputStream(uri)
    if (stream != null) {
      engine.uploadStream(fileName, fileSize, stream) { res ->
        onToast(if (res.isSuccess) "Uploaded $fileName" else "Upload failed: ${res.exceptionOrNull()?.localizedMessage}")
      }
    } else {
      onToast("Could not read selected file")
    }
  }

  // Zero-permission Android SAF Download saver
  val downloadPicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri: Uri? ->
    val target = pendingDownload
    pendingDownload = null
    if (uri == null || target == null) return@rememberLauncherForActivityResult
    val stream = context.contentResolver.openOutputStream(uri)
    if (stream != null) {
      engine.downloadToStream(target, stream) { res ->
        onToast(if (res.isSuccess) "Downloaded ${target.name}" else "Download failed: ${res.exceptionOrNull()?.localizedMessage}")
      }
    } else {
      onToast("Could not create destination file")
    }
  }

  Column(modifier = Modifier.fillMaxSize()) {
    // Path & Actions Bar
    Surface(
      color = MaterialTheme.colorScheme.surfaceContainer,
      modifier = Modifier.fillMaxWidth(),
    ) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        IconButton(onClick = { engine.navigateUp() }, enabled = status == ConnectionStatus.CONNECTED) {
          Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Parent directory")
        }
        Text(
          text = currentPath,
          style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
          maxLines = 1,
          overflow = TextOverflow.Ellipsis,
          modifier = Modifier.weight(1f).padding(horizontal = 4.dp),
        )
        IconButton(onClick = { engine.refresh() }, enabled = status == ConnectionStatus.CONNECTED) {
          Icon(Icons.Rounded.Refresh, contentDescription = "Refresh directory")
        }
        IconButton(
          onClick = { showMkdirDialog = true },
          enabled = status == ConnectionStatus.CONNECTED,
          modifier = Modifier.testTag("file_mkdir_button"),
        ) {
          Icon(Icons.Rounded.CreateNewFolder, contentDescription = "New folder")
        }
        IconButton(
          onClick = { uploadPicker.launch(arrayOf("*/*")) },
          enabled = status == ConnectionStatus.CONNECTED,
          modifier = Modifier.testTag("file_upload_button"),
        ) {
          Icon(Icons.Rounded.UploadFile, contentDescription = "Upload file")
        }
      }
    }

    // Active Transfer Progress Bar
    if (transfer.active) {
      Surface(color = MaterialTheme.colorScheme.primaryContainer, modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
          Text(
            text = "${if (transfer.isUpload) "Uploading" else "Downloading"} ${transfer.fileName} (${formatBytes(transfer.bytesTransferred)})",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onPrimaryContainer,
          )
          if (transfer.totalBytes > 0) {
            LinearProgressIndicator(
              progress = { (transfer.bytesTransferred.toFloat() / transfer.totalBytes).coerceIn(0f, 1f) },
              modifier = Modifier.fillMaxWidth(),
            )
          } else {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
          }
        }
      }
    }

    // Error / Reconnect Banner
    if (status == ConnectionStatus.ERROR || status == ConnectionStatus.DISCONNECTED || errorMsg != null) {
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
            text = errorMsg ?: "Disconnected",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.weight(1f),
          )
          FilledTonalButton(onClick = { tab.reconnect() }) {
            Text("Reconnect")
          }
        }
      }
    }

    // File Listing
    when {
      status == ConnectionStatus.CONNECTING || isLoadingDir -> {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
          Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
            CircularProgressIndicator()
            Text(
              text = if (status == ConnectionStatus.CONNECTING) "Connecting ${tab.profile.protocol.label}..." else "Listing $currentPath...",
              style = MaterialTheme.typography.bodyMedium,
            )
          }
        }
      }
      entries.isEmpty() -> {
        Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
          Text("Directory is empty", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
      }
      else -> {
        LazyColumn(
          contentPadding = PaddingValues(12.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
          modifier = Modifier.fillMaxSize(),
        ) {
          items(entries, key = { it.fullPath }) { entry ->
            FileRowCard(
              entry = entry,
              supportsChmod = engine.supportsChmod,
              onOpen = {
                if (entry.isDirectory) {
                  engine.navigateTo(entry.fullPath)
                } else {
                  pendingDownload = entry
                  downloadPicker.launch(entry.name)
                }
              },
              onDownload = {
                pendingDownload = entry
                downloadPicker.launch(entry.name)
              },
              onRename = { renameTarget = entry },
              onChmod = { chmodTarget = entry },
              onDelete = {
                engine.deleteEntry(entry) { res ->
                  onToast(if (res.isSuccess) "Deleted ${entry.name}" else "Delete failed: ${res.exceptionOrNull()?.localizedMessage}")
                }
              },
            )
          }
        }
      }
    }
  }

  if (showMkdirDialog) {
    var folderName by remember { mutableStateOf("") }
    AlertDialog(
      onDismissRequest = { showMkdirDialog = false },
      title = { Text("Create Remote Directory") },
      text = {
        OutlinedTextField(
          value = folderName,
          onValueChange = { folderName = it },
          label = { Text("Folder Name") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
      },
      confirmButton = {
        Button(
          onClick = {
            showMkdirDialog = false
            engine.createDirectory(folderName) { res ->
              onToast(if (res.isSuccess) "Created folder $folderName" else "Mkdir failed: ${res.exceptionOrNull()?.localizedMessage}")
            }
          },
          enabled = folderName.isNotBlank(),
        ) { Text("Create") }
      },
      dismissButton = { TextButton(onClick = { showMkdirDialog = false }) { Text("Cancel") } },
    )
  }

  renameTarget?.let { target ->
    var newName by remember(target) { mutableStateOf(target.name) }
    AlertDialog(
      onDismissRequest = { renameTarget = null },
      title = { Text("Rename") },
      text = {
        OutlinedTextField(
          value = newName,
          onValueChange = { newName = it },
          label = { Text("New Name") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
      },
      confirmButton = {
        Button(
          onClick = {
            renameTarget = null
            engine.renameEntry(target, newName) { res ->
              onToast(if (res.isSuccess) "Renamed to $newName" else "Rename failed: ${res.exceptionOrNull()?.localizedMessage}")
            }
          },
          enabled = newName.isNotBlank(),
        ) { Text("Rename") }
      },
      dismissButton = { TextButton(onClick = { renameTarget = null }) { Text("Cancel") } },
    )
  }

  chmodTarget?.let { target ->
    var octal by remember(target) { mutableStateOf("755") }
    AlertDialog(
      onDismissRequest = { chmodTarget = null },
      title = { Text("Change Permissions (chmod)") },
      text = {
        OutlinedTextField(
          value = octal,
          onValueChange = { octal = it.filter { ch -> ch in '0'..'7' }.take(4) },
          label = { Text("Octal Mode (e.g., 644 or 755)") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
      },
      confirmButton = {
        Button(
          onClick = {
            chmodTarget = null
            engine.chmodEntry(target, octal) { res ->
              onToast(if (res.isSuccess) "Updated mode to $octal" else "chmod failed: ${res.exceptionOrNull()?.localizedMessage}")
            }
          },
          enabled = octal.length >= 3,
        ) { Text("Apply") }
      },
      dismissButton = { TextButton(onClick = { chmodTarget = null }) { Text("Cancel") } },
    )
  }
}

@Composable
private fun FileRowCard(
  entry: RemoteFileEntry,
  supportsChmod: Boolean,
  onOpen: () -> Unit,
  onDownload: () -> Unit,
  onRename: () -> Unit,
  onChmod: () -> Unit,
  onDelete: () -> Unit,
) {
  var menuOpen by remember { mutableStateOf(false) }

  Card(
    shape = RoundedCornerShape(14.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    modifier = Modifier.fillMaxWidth().clickable(onClick = onOpen),
  ) {
    Row(
      modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
      Icon(
        imageVector = if (entry.isDirectory) Icons.Rounded.Folder else Icons.AutoMirrored.Rounded.InsertDriveFile,
        contentDescription = null,
        tint = if (entry.isDirectory) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
      )
      Column(modifier = Modifier.weight(1f)) {
        Text(entry.name, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        val meta = buildString {
          if (!entry.isDirectory) append(formatBytes(entry.sizeBytes))
          if (entry.permissions.isNotBlank()) {
            if (isNotEmpty()) append("  •  ")
            append(entry.permissions)
          }
        }
        if (meta.isNotBlank()) {
          Text(
            text = meta,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }
      Box {
        IconButton(onClick = { menuOpen = true }) {
          Icon(Icons.Rounded.MoreVert, contentDescription = "File actions")
        }
        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
          if (!entry.isDirectory) {
            DropdownMenuItem(
              text = { Text("Download") },
              leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
              onClick = { menuOpen = false; onDownload() },
            )
          }
          DropdownMenuItem(
            text = { Text("Rename") },
            leadingIcon = { Icon(Icons.Rounded.DriveFileRenameOutline, contentDescription = null) },
            onClick = { menuOpen = false; onRename() },
          )
          if (supportsChmod) {
            DropdownMenuItem(
              text = { Text("Permissions (chmod)") },
              leadingIcon = { Icon(Icons.Rounded.Security, contentDescription = null) },
              onClick = { menuOpen = false; onChmod() },
            )
          }
          DropdownMenuItem(
            text = { Text("Delete") },
            leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
            onClick = { menuOpen = false; onDelete() },
          )
        }
      }
    }
  }
}

private fun formatBytes(bytes: Long): String {
  if (bytes < 1024) return "$bytes B"
  val kb = bytes / 1024.0
  if (kb < 1024) return "%.1f KB".format(kb)
  val mb = kb / 1024.0
  if (mb < 1024) return "%.1f MB".format(mb)
  return "%.2f GB".format(mb / 1024.0)
}
