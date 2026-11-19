package com.example.protocol

import com.example.data.model.KnownHostDoc
import com.example.data.model.ProtocolType
import com.example.data.model.SessionProfile
import com.example.data.model.VaultKey
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed class ActiveSessionTab(
  val tabId: String,
  val profile: SessionProfile,
) {
  abstract val status: StateFlow<ConnectionStatus>
  abstract val errorMessage: StateFlow<String?>
  abstract fun reconnect()
  abstract fun close()

  class SshTab(
    tabId: String,
    profile: SessionProfile,
    val engine: SshSessionEngine,
  ) : ActiveSessionTab(tabId, profile) {
    override val status = engine.status
    override val errorMessage = engine.errorMessage
    override fun reconnect() = engine.connect()
    override fun close() = engine.disconnect()
  }

  class FileTab(
    tabId: String,
    profile: SessionProfile,
    val engine: RemoteFileSessionEngine,
  ) : ActiveSessionTab(tabId, profile) {
    override val status = engine.status
    override val errorMessage = engine.errorMessage
    override fun reconnect() = engine.connect()
    override fun close() = engine.disconnect()
  }

  class DesktopTab(
    tabId: String,
    profile: SessionProfile,
    val engine: RemoteDesktopSessionEngine,
  ) : ActiveSessionTab(tabId, profile) {
    override val status = engine.status
    override val errorMessage = engine.errorMessage
    override fun reconnect() = engine.connect()
    override fun close() = engine.disconnect()
  }
}

/**
 * Manages live concurrent multi-protocol tabs across SSH, SFTP, FTP, VNC, and RDP.
 * Keeps sockets, terminal scrollback, directory state, and framebuffers alive across tab switches.
 */
class SessionManager(
  val hardwareCoordinator: HardwareAuthCoordinator,
) {
  private val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

  private val _tabs = MutableStateFlow<List<ActiveSessionTab>>(emptyList())
  val tabs: StateFlow<List<ActiveSessionTab>> = _tabs.asStateFlow()

  private val _activeTabId = MutableStateFlow<String?>(null)
  val activeTabId: StateFlow<String?> = _activeTabId.asStateFlow()

  fun openSession(
    profile: SessionProfile,
    linkedKey: VaultKey?,
    knownHostsProvider: () -> List<KnownHostDoc>,
    onPersistKnownHost: suspend (String, String, String, String) -> Unit,
  ): ActiveSessionTab {
    val tabId = "tab_${UUID.randomUUID().toString().take(8)}"
    val tab: ActiveSessionTab = when (profile.protocol) {
      ProtocolType.SSH -> {
        val engine = SshSessionEngine(
          profile = profile,
          linkedKey = linkedKey,
          knownHostsProvider = knownHostsProvider,
          onPersistKnownHost = onPersistKnownHost,
          hardwareCoordinator = hardwareCoordinator,
          scope = managerScope,
        )
        engine.connect()
        ActiveSessionTab.SshTab(tabId, profile, engine)
      }
      ProtocolType.SFTP -> {
        val engine = SftpSessionEngine(
          profile = profile,
          linkedKey = linkedKey,
          knownHostsProvider = knownHostsProvider,
          onPersistKnownHost = onPersistKnownHost,
          hardwareCoordinator = hardwareCoordinator,
          scope = managerScope,
        )
        engine.connect()
        ActiveSessionTab.FileTab(tabId, profile, engine)
      }
      ProtocolType.FTP -> {
        val engine = FtpSessionEngine(profile = profile, scope = managerScope)
        engine.connect()
        ActiveSessionTab.FileTab(tabId, profile, engine)
      }
      ProtocolType.VNC -> {
        val engine = VncSessionEngine(profile = profile, scope = managerScope)
        engine.connect()
        ActiveSessionTab.DesktopTab(tabId, profile, engine)
      }
      ProtocolType.RDP -> {
        val engine = RdpSessionEngine(profile = profile, scope = managerScope)
        engine.connect()
        ActiveSessionTab.DesktopTab(tabId, profile, engine)
      }
    }
    _tabs.value = _tabs.value + tab
    _activeTabId.value = tabId
    return tab
  }

  fun selectTab(tabId: String) {
    if (_tabs.value.any { it.tabId == tabId }) {
      _activeTabId.value = tabId
    }
  }

  fun closeTab(tabId: String) {
    val current = _tabs.value
    val target = current.firstOrNull { it.tabId == tabId } ?: return
    target.close()
    val updated = current.filterNot { it.tabId == tabId }
    _tabs.value = updated
    if (_activeTabId.value == tabId) {
      _activeTabId.value = updated.lastOrNull()?.tabId
    }
  }

  fun closeAll() {
    _tabs.value.forEach { it.close() }
    _tabs.value = emptyList()
    _activeTabId.value = null
  }

  fun shutdown() {
    closeAll()
    managerScope.cancel()
  }
}
