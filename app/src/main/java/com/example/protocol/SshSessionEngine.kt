package com.example.protocol

import com.example.data.model.KnownHostDoc
import com.example.data.model.SessionProfile
import com.example.data.model.VaultKey
import com.jcraft.jsch.ChannelShell
import com.jcraft.jsch.Session
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

enum class ConnectionStatus {
  CONNECTING,
  CONNECTED,
  DISCONNECTED,
  ERROR,
}

class SshSessionEngine(
  private val profile: SessionProfile,
  private val linkedKey: VaultKey?,
  private val knownHostsProvider: () -> List<KnownHostDoc>,
  private val onPersistKnownHost: suspend (String, String, String, String) -> Unit,
  private val hardwareCoordinator: HardwareAuthCoordinator,
  private val scope: CoroutineScope,
) {
  val emulator = TerminalEmulator(initialCols = 84, initialRows = 28)

  private val _status = MutableStateFlow(ConnectionStatus.CONNECTING)
  val status: StateFlow<ConnectionStatus> = _status.asStateFlow()

  private val _errorMessage = MutableStateFlow<String?>(null)
  val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

  private var session: Session? = null
  private var channel: ChannelShell? = null
  private var outputStream: OutputStream? = null
  private var readerJob: Job? = null

  fun connect() {
    disconnect()
    _status.value = ConnectionStatus.CONNECTING
    _errorMessage.value = null
    emulator.appendSystemNotice("Connecting via SSH to ${profile.username.ifBlank { "root" }}@${profile.host}:${profile.port} (${profile.authMethod.label})...")

    readerJob = scope.launch(Dispatchers.IO) {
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

        val ch = sess.openChannel("shell") as ChannelShell
        ch.setPtyType("xterm-256color")
        val snap = emulator.snapshot.value
        ch.setPtySize(snap.cols, snap.rows, 0, 0)
        val input: InputStream = ch.inputStream
        outputStream = ch.outputStream
        channel = ch
        ch.connect(10_000)

        _status.value = ConnectionStatus.CONNECTED
        val buf = ByteArray(4096)
        while (isActive && ch.isConnected) {
          val n = input.read(buf)
          if (n <= 0) break
          emulator.feed(String(buf, 0, n, StandardCharsets.UTF_8))
        }
        if (_status.value == ConnectionStatus.CONNECTED) {
          _status.value = ConnectionStatus.DISCONNECTED
          emulator.appendSystemNotice("SSH session closed by remote host.")
        }
      } catch (e: Exception) {
        val msg = e.localizedMessage ?: e.javaClass.simpleName
        _errorMessage.value = msg
        _status.value = ConnectionStatus.ERROR
        emulator.appendSystemNotice("SSH error: $msg")
      } finally {
        cleanupTransport()
      }
    }
  }

  fun sendInput(text: String) {
    val bytes = text.toByteArray(StandardCharsets.UTF_8)
    sendBytes(bytes)
  }

  fun sendBytes(bytes: ByteArray) {
    scope.launch(Dispatchers.IO) {
      try {
        outputStream?.let { out ->
          out.write(bytes)
          out.flush()
        }
      } catch (e: Exception) {
        _errorMessage.value = e.localizedMessage
      }
    }
  }

  fun resizePty(cols: Int, rows: Int) {
    emulator.resize(cols, rows)
    scope.launch(Dispatchers.IO) {
      try {
        channel?.takeIf { it.isConnected }?.setPtySize(cols, rows, 0, 0)
      } catch (_: Exception) {
      }
    }
  }

  fun disconnect() {
    readerJob?.cancel()
    readerJob = null
    cleanupTransport()
    if (_status.value != ConnectionStatus.ERROR) {
      _status.value = ConnectionStatus.DISCONNECTED
    }
  }

  private fun cleanupTransport() {
    try {
      outputStream?.close()
    } catch (_: Exception) {
    }
    outputStream = null
    try {
      channel?.disconnect()
    } catch (_: Exception) {
    }
    channel = null
    try {
      session?.disconnect()
    } catch (_: Exception) {
    }
    session = null
  }
}
