package com.example.protocol

import com.example.data.model.KnownHostDoc
import com.example.data.model.SessionProfile
import com.example.data.model.VaultKey
import com.jcraft.jsch.ChannelSftp
import com.jcraft.jsch.Session
import com.jcraft.jsch.SftpProgressMonitor
import java.io.InputStream
import java.io.OutputStream
import java.util.Vector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.apache.commons.net.ftp.FTP
import org.apache.commons.net.ftp.FTPClient
import org.apache.commons.net.ftp.FTPReply
import org.apache.commons.net.ftp.FTPSClient

data class RemoteFileEntry(
  val name: String,
  val fullPath: String,
  val isDirectory: Boolean,
  val sizeBytes: Long,
  val permissions: String,
  val modifiedEpochMs: Long,
)

data class TransferProgress(
  val active: Boolean = false,
  val fileName: String = "",
  val isUpload: Boolean = true,
  val bytesTransferred: Long = 0L,
  val totalBytes: Long = -1L,
)

interface RemoteFileSessionEngine {
  val status: StateFlow<ConnectionStatus>
  val errorMessage: StateFlow<String?>
  val currentPath: StateFlow<String>
  val entries: StateFlow<List<RemoteFileEntry>>
  val transferProgress: StateFlow<TransferProgress>
  val isLoadingDir: StateFlow<Boolean>
  val supportsChmod: Boolean

  fun connect()
  fun disconnect()
  fun navigateTo(path: String)
  fun navigateUp()
  fun refresh()
  fun createDirectory(name: String, onDone: (Result<Unit>) -> Unit)
  fun renameEntry(entry: RemoteFileEntry, newName: String, onDone: (Result<Unit>) -> Unit)
  fun deleteEntry(entry: RemoteFileEntry, onDone: (Result<Unit>) -> Unit)
  fun chmodEntry(entry: RemoteFileEntry, octalPermissions: String, onDone: (Result<Unit>) -> Unit)
  fun uploadStream(fileName: String, totalBytes: Long, input: InputStream, onDone: (Result<Unit>) -> Unit)
  fun downloadToStream(entry: RemoteFileEntry, output: OutputStream, onDone: (Result<Unit>) -> Unit)
}

class SftpSessionEngine(
  private val profile: SessionProfile,
  private val linkedKey: VaultKey?,
  private val knownHostsProvider: () -> List<KnownHostDoc>,
  private val onPersistKnownHost: suspend (String, String, String, String) -> Unit,
  private val hardwareCoordinator: HardwareAuthCoordinator,
  private val scope: CoroutineScope,
) : RemoteFileSessionEngine {

  private val _status = MutableStateFlow(ConnectionStatus.CONNECTING)
  override val status = _status.asStateFlow()

  private val _errorMessage = MutableStateFlow<String?>(null)
  override val errorMessage = _errorMessage.asStateFlow()

  private val _currentPath = MutableStateFlow("/")
  override val currentPath = _currentPath.asStateFlow()

  private val _entries = MutableStateFlow<List<RemoteFileEntry>>(emptyList())
  override val entries = _entries.asStateFlow()

  private val _transferProgress = MutableStateFlow(TransferProgress())
  override val transferProgress = _transferProgress.asStateFlow()

  private val _isLoadingDir = MutableStateFlow(false)
  override val isLoadingDir = _isLoadingDir.asStateFlow()

  override val supportsChmod: Boolean = true

  private var session: Session? = null
  private var sftp: ChannelSftp? = null

  override fun connect() {
    disconnect()
    _status.value = ConnectionStatus.CONNECTING
    _errorMessage.value = null
    scope.launch(Dispatchers.IO) {
      try {
        val sess = SshAuthSupport.createConfiguredSession(
          profile = profile,
          linkedKey = linkedKey,
          knownHostsProvider = knownHostsProvider,
          onPersistKnownHost = onPersistKnownHost,
          hardwareCoordinator = hardwareCoordinator,
        )
        session = sess
        sess.connect(15_000)
        val ch = sess.openChannel("sftp") as ChannelSftp
        ch.connect(10_000)
        sftp = ch
        _status.value = ConnectionStatus.CONNECTED
        val pwd = ch.pwd() ?: "/"
        loadDirectoryLocked(pwd)
      } catch (e: Exception) {
        _errorMessage.value = e.localizedMessage ?: "SFTP connection failed"
        _status.value = ConnectionStatus.ERROR
        cleanup()
      }
    }
  }

  override fun disconnect() {
    cleanup()
    if (_status.value != ConnectionStatus.ERROR) {
      _status.value = ConnectionStatus.DISCONNECTED
    }
  }

  override fun navigateTo(path: String) {
    scope.launch(Dispatchers.IO) { loadDirectoryLocked(path) }
  }

  override fun navigateUp() {
    val cur = _currentPath.value.trimEnd('/')
    val parent = cur.substringBeforeLast('/', "").ifEmpty { "/" }
    navigateTo(parent)
  }

  override fun refresh() {
    navigateTo(_currentPath.value)
  }

  override fun createDirectory(name: String, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val result = runCatching {
        val ch = sftp ?: error("SFTP disconnected")
        ch.mkdir(joinPath(_currentPath.value, name.trim()))
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(result) }
    }
  }

  override fun renameEntry(entry: RemoteFileEntry, newName: String, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val result = runCatching {
        val ch = sftp ?: error("SFTP disconnected")
        ch.rename(entry.fullPath, joinPath(_currentPath.value, newName.trim()))
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(result) }
    }
  }

  override fun deleteEntry(entry: RemoteFileEntry, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val result = runCatching {
        val ch = sftp ?: error("SFTP disconnected")
        if (entry.isDirectory) ch.rmdir(entry.fullPath) else ch.rm(entry.fullPath)
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(result) }
    }
  }

  override fun chmodEntry(entry: RemoteFileEntry, octalPermissions: String, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val result = runCatching {
        val ch = sftp ?: error("SFTP disconnected")
        val mode = octalPermissions.trim().toInt(8)
        ch.chmod(mode, entry.fullPath)
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(result) }
    }
  }

  override fun uploadStream(fileName: String, totalBytes: Long, input: InputStream, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      _transferProgress.value = TransferProgress(true, fileName, isUpload = true, 0L, totalBytes)
      val result = runCatching {
        val ch = sftp ?: error("SFTP disconnected")
        val dest = joinPath(_currentPath.value, fileName)
        var transferred = 0L
        input.use { stream ->
          ch.put(
            stream,
            dest,
            object : SftpProgressMonitor {
              override fun init(op: Int, src: String?, dest: String?, max: Long) {}
              override fun count(count: Long): Boolean {
                transferred += count
                _transferProgress.value = _transferProgress.value.copy(bytesTransferred = transferred)
                return true
              }
              override fun end() {}
            },
          )
        }
        loadDirectoryLocked(_currentPath.value)
      }
      _transferProgress.value = TransferProgress(active = false)
      withContext(Dispatchers.Main) { onDone(result) }
    }
  }

  override fun downloadToStream(entry: RemoteFileEntry, output: OutputStream, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      _transferProgress.value = TransferProgress(true, entry.name, isUpload = false, 0L, entry.sizeBytes)
      val result = runCatching {
        val ch = sftp ?: error("SFTP disconnected")
        var transferred = 0L
        output.use { out ->
          ch.get(
            entry.fullPath,
            out,
            object : SftpProgressMonitor {
              override fun init(op: Int, src: String?, dest: String?, max: Long) {}
              override fun count(count: Long): Boolean {
                transferred += count
                _transferProgress.value = _transferProgress.value.copy(bytesTransferred = transferred)
                return true
              }
              override fun end() {}
            },
          )
        }
      }
      _transferProgress.value = TransferProgress(active = false)
      withContext(Dispatchers.Main) { onDone(result) }
    }
  }

  private fun loadDirectoryLocked(path: String) {
    val ch = sftp ?: return
    _isLoadingDir.value = true
    try {
      ch.cd(path)
      val resolved = ch.pwd() ?: path
      _currentPath.value = resolved
      @Suppress("UNCHECKED_CAST")
      val raw = ch.ls(resolved) as Vector<ChannelSftp.LsEntry>
      val list = raw
        .filter { it.filename != "." && it.filename != ".." }
        .map { item ->
          RemoteFileEntry(
            name = item.filename,
            fullPath = joinPath(resolved, item.filename),
            isDirectory = item.attrs.isDir,
            sizeBytes = item.attrs.size,
            permissions = item.attrs.permissionsString ?: "",
            modifiedEpochMs = item.attrs.mTime.toLong() * 1000L,
          )
        }
        .sortedWith(compareByDescending<RemoteFileEntry> { it.isDirectory }.thenBy { it.name.lowercase() })
      _entries.value = list
      _errorMessage.value = null
    } catch (e: Exception) {
      _errorMessage.value = e.localizedMessage ?: "Failed to list directory"
    } finally {
      _isLoadingDir.value = false
    }
  }

  private fun cleanup() {
    try { sftp?.disconnect() } catch (_: Exception) {}
    sftp = null
    try { session?.disconnect() } catch (_: Exception) {}
    session = null
  }
}

class FtpSessionEngine(
  private val profile: SessionProfile,
  private val scope: CoroutineScope,
) : RemoteFileSessionEngine {

  private val _status = MutableStateFlow(ConnectionStatus.CONNECTING)
  override val status = _status.asStateFlow()

  private val _errorMessage = MutableStateFlow<String?>(null)
  override val errorMessage = _errorMessage.asStateFlow()

  private val _currentPath = MutableStateFlow("/")
  override val currentPath = _currentPath.asStateFlow()

  private val _entries = MutableStateFlow<List<RemoteFileEntry>>(emptyList())
  override val entries = _entries.asStateFlow()

  private val _transferProgress = MutableStateFlow(TransferProgress())
  override val transferProgress = _transferProgress.asStateFlow()

  private val _isLoadingDir = MutableStateFlow(false)
  override val isLoadingDir = _isLoadingDir.asStateFlow()

  override val supportsChmod: Boolean = false

  private var client: FTPClient? = null

  override fun connect() {
    disconnect()
    _status.value = ConnectionStatus.CONNECTING
    _errorMessage.value = null
    scope.launch(Dispatchers.IO) {
      try {
        val ftp: FTPClient = if (profile.secrets.ftpUseTls) {
          FTPSClient(profile.secrets.ftpImplicitTls)
        } else {
          FTPClient()
        }
        ftp.controlEncoding = "UTF-8"
        ftp.connectTimeout = 15_000
        ftp.connect(profile.host.trim(), profile.port)
        if (!FTPReply.isPositiveCompletion(ftp.replyCode)) {
          throw IllegalStateException("FTP server refused connection (${ftp.replyString.trim()})")
        }
        if (ftp is FTPSClient && !profile.secrets.ftpImplicitTls) {
          ftp.execPBSZ(0)
          ftp.execPROT("P")
        }
        val user = profile.username.trim().ifEmpty { "anonymous" }
        val pass = profile.secrets.password.ifEmpty { if (user == "anonymous") "bastion@local" else "" }
        if (!ftp.login(user, pass)) {
          throw SecurityException("FTP login failed: ${ftp.replyString.trim()}")
        }
        ftp.setFileType(FTP.BINARY_FILE_TYPE)
        if (profile.secrets.ftpPassive) ftp.enterLocalPassiveMode() else ftp.enterLocalActiveMode()
        client = ftp
        _status.value = ConnectionStatus.CONNECTED
        val pwd = ftp.printWorkingDirectory() ?: "/"
        loadDirectoryLocked(pwd)
      } catch (e: Exception) {
        _errorMessage.value = e.localizedMessage ?: "FTP connection failed"
        _status.value = ConnectionStatus.ERROR
        cleanup()
      }
    }
  }

  override fun disconnect() {
    scope.launch(Dispatchers.IO) { cleanup() }
    if (_status.value != ConnectionStatus.ERROR) {
      _status.value = ConnectionStatus.DISCONNECTED
    }
  }

  override fun navigateTo(path: String) {
    scope.launch(Dispatchers.IO) { loadDirectoryLocked(path) }
  }

  override fun navigateUp() {
    val cur = _currentPath.value.trimEnd('/')
    val parent = cur.substringBeforeLast('/', "").ifEmpty { "/" }
    navigateTo(parent)
  }

  override fun refresh() {
    navigateTo(_currentPath.value)
  }

  override fun createDirectory(name: String, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val res = runCatching {
        val ftp = client ?: error("FTP disconnected")
        if (!ftp.makeDirectory(name.trim())) error(ftp.replyString.trim())
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(res) }
    }
  }

  override fun renameEntry(entry: RemoteFileEntry, newName: String, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val res = runCatching {
        val ftp = client ?: error("FTP disconnected")
        if (!ftp.rename(entry.fullPath, joinPath(_currentPath.value, newName.trim()))) {
          error(ftp.replyString.trim())
        }
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(res) }
    }
  }

  override fun deleteEntry(entry: RemoteFileEntry, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      val res = runCatching {
        val ftp = client ?: error("FTP disconnected")
        val ok = if (entry.isDirectory) ftp.removeDirectory(entry.fullPath) else ftp.deleteFile(entry.fullPath)
        if (!ok) error(ftp.replyString.trim())
        loadDirectoryLocked(_currentPath.value)
      }
      withContext(Dispatchers.Main) { onDone(res) }
    }
  }

  override fun chmodEntry(entry: RemoteFileEntry, octalPermissions: String, onDone: (Result<Unit>) -> Unit) {
    onDone(Result.failure(UnsupportedOperationException("CHMOD is only available over SFTP")))
  }

  override fun uploadStream(fileName: String, totalBytes: Long, input: InputStream, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      _transferProgress.value = TransferProgress(true, fileName, isUpload = true, 0L, totalBytes)
      val res = runCatching {
        val ftp = client ?: error("FTP disconnected")
        val remotePath = joinPath(_currentPath.value, fileName)
        input.use { stream ->
          val out = ftp.storeFileStream(remotePath) ?: error(ftp.replyString.trim())
          val buf = ByteArray(16_384)
          var total = 0L
          out.use { os ->
            while (true) {
              val n = stream.read(buf)
              if (n <= 0) break
              os.write(buf, 0, n)
              total += n
              _transferProgress.value = _transferProgress.value.copy(bytesTransferred = total)
            }
          }
          if (!ftp.completePendingCommand()) error(ftp.replyString.trim())
        }
        loadDirectoryLocked(_currentPath.value)
      }
      _transferProgress.value = TransferProgress(active = false)
      withContext(Dispatchers.Main) { onDone(res) }
    }
  }

  override fun downloadToStream(entry: RemoteFileEntry, output: OutputStream, onDone: (Result<Unit>) -> Unit) {
    scope.launch(Dispatchers.IO) {
      _transferProgress.value = TransferProgress(true, entry.name, isUpload = false, 0L, entry.sizeBytes)
      val res = runCatching {
        val ftp = client ?: error("FTP disconnected")
        output.use { out ->
          val stream = ftp.retrieveFileStream(entry.fullPath) ?: error(ftp.replyString.trim())
          val buf = ByteArray(16_384)
          var total = 0L
          stream.use { ins ->
            while (true) {
              val n = ins.read(buf)
              if (n <= 0) break
              out.write(buf, 0, n)
              total += n
              _transferProgress.value = _transferProgress.value.copy(bytesTransferred = total)
            }
          }
          if (!ftp.completePendingCommand()) error(ftp.replyString.trim())
        }
      }
      _transferProgress.value = TransferProgress(active = false)
      withContext(Dispatchers.Main) { onDone(res) }
    }
  }

  private fun loadDirectoryLocked(path: String) {
    val ftp = client ?: return
    _isLoadingDir.value = true
    try {
      ftp.changeWorkingDirectory(path)
      val resolved = ftp.printWorkingDirectory() ?: path
      _currentPath.value = resolved
      val list = ftp.listFiles(resolved)
        .filter { it != null && it.name != "." && it.name != ".." }
        .map { f ->
          RemoteFileEntry(
            name = f.name,
            fullPath = joinPath(resolved, f.name),
            isDirectory = f.isDirectory,
            sizeBytes = f.size,
            permissions = f.rawListing?.take(10) ?: "",
            modifiedEpochMs = f.timestamp?.timeInMillis ?: 0L,
          )
        }
        .sortedWith(compareByDescending<RemoteFileEntry> { it.isDirectory }.thenBy { it.name.lowercase() })
      _entries.value = list
      _errorMessage.value = null
    } catch (e: Exception) {
      _errorMessage.value = e.localizedMessage ?: "Failed to list FTP directory"
    } finally {
      _isLoadingDir.value = false
    }
  }

  private fun cleanup() {
    try {
      client?.let {
        if (it.isConnected) {
          runCatching { it.logout() }
          runCatching { it.disconnect() }
        }
      }
    } catch (_: Exception) {}
    client = null
  }
}

private fun joinPath(base: String, name: String): String {
  val cleanBase = base.trimEnd('/')
  return if (cleanBase.isEmpty()) "/$name" else "$cleanBase/$name"
}
