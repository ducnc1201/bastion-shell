package com.example

import android.nfc.NfcAdapter
import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.crypto.VaultCryptoManager
import com.example.data.VaultRepository
import com.example.data.firebase.VaultFirestoreRepository
import com.example.data.firebase.authStateFlow
import com.example.data.firebase.onGoogleSignInClicked
import com.example.data.firebase.signOutUser
import com.example.data.local.LocalGuestVaultRepository
import com.example.data.prefs.AppPreferences
import com.example.data.prefs.AppPreferencesRepository
import com.example.protocol.HardwareAuthCoordinator
import com.example.ui.auth.AuthScreen
import com.example.ui.auth.VaultGateScreen
import com.example.ui.components.HardwarePromptOverlays
import com.example.ui.hosts.HostsScreen
import com.example.ui.keys.KeyVaultScreen
import com.example.ui.settings.SettingsScreen
import com.example.ui.theme.BastionShellTheme
import com.example.ui.workspace.WorkspaceScreen
import com.example.viewmodel.AuthVaultViewModel
import com.example.viewmodel.BastionViewModel
import com.example.viewmodel.VaultGateState
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import kotlinx.coroutines.launch

private enum class MainTab(val label: String, val icon: ImageVector, val testTag: String) {
  HOSTS("Hosts", Icons.Rounded.Dns, "nav_hosts"),
  WORKSPACE("Workspace", Icons.Rounded.Terminal, "nav_workspace"),
  KEYS("Keys", Icons.Rounded.Key, "nav_keys"),
  SETTINGS("Settings", Icons.Rounded.Settings, "nav_settings"),
}

class MainActivity : FragmentActivity() {

  private val hardwareCoordinator = HardwareAuthCoordinator()
  private var nfcAdapter: NfcAdapter? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge()
    nfcAdapter = runCatching { NfcAdapter.getDefaultAdapter(this) }.getOrNull()

    setContent {
      BastionRootApp(hardwareCoordinator = hardwareCoordinator)
    }
  }

  override fun onResume() {
    super.onResume()
    runCatching {
      nfcAdapter?.enableReaderMode(
        this,
        { tag -> hardwareCoordinator.onNfcTagDiscovered(tag) },
        NfcAdapter.FLAG_READER_NFC_A or
          NfcAdapter.FLAG_READER_NFC_B or
          NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
        null,
      )
    }
  }

  override fun onPause() {
    super.onPause()
    runCatching { nfcAdapter?.disableReaderMode(this) }
  }
}

@Composable
private fun BastionRootApp(
  hardwareCoordinator: HardwareAuthCoordinator,
) {
  val context = LocalContext.current
  val appContext = remember(context) { context.applicationContext }
  val scope = rememberCoroutineScope()
  val prefsRepo = remember(appContext) { AppPreferencesRepository(appContext) }
  val prefs by prefsRepo.preferences.collectAsStateWithLifecycle(initialValue = AppPreferences())

  BastionShellTheme(
    themeMode = prefs.themeMode,
    dynamicColor = prefs.dynamicColor,
  ) {
    val authFlow = remember { Firebase.auth.authStateFlow() }
    val currentUser by authFlow.collectAsStateWithLifecycle(initialValue = Firebase.auth.currentUser)

    val user = currentUser
    when {
      user != null -> {
        key("cloud_${user.uid}") {
          BastionVaultHost(
            sessionKey = "cloud_${user.uid}",
            userId = user.uid,
            userEmail = user.email.orEmpty(),
            userDisplayName = user.displayName.orEmpty(),
            isGuestMode = false,
            prefsRepo = prefsRepo,
            hardwareCoordinator = hardwareCoordinator,
          )
        }
      }
      prefs.guestModeActive -> {
        key("guest_${LocalGuestVaultRepository.LOCAL_GUEST_UID}") {
          BastionVaultHost(
            sessionKey = "guest_${LocalGuestVaultRepository.LOCAL_GUEST_UID}",
            userId = LocalGuestVaultRepository.LOCAL_GUEST_UID,
            userEmail = "Local Guest",
            userDisplayName = "Guest User",
            isGuestMode = true,
            prefsRepo = prefsRepo,
            hardwareCoordinator = hardwareCoordinator,
          )
        }
      }
      else -> {
        AuthScreen(
          onAuthSuccess = {
            scope.launch { prefsRepo.setGuestMode(false) }
          },
          onContinueAsGuest = {
            scope.launch { prefsRepo.setGuestMode(true) }
          },
        )
      }
    }
  }
}

@Composable
private fun BastionVaultHost(
  sessionKey: String,
  userId: String,
  userEmail: String,
  userDisplayName: String,
  isGuestMode: Boolean,
  prefsRepo: AppPreferencesRepository,
  hardwareCoordinator: HardwareAuthCoordinator,
) {
  val context = LocalContext.current
  val appContext = remember(context) { context.applicationContext }
  val scope = rememberCoroutineScope()
  val credentialManager = remember(context) { CredentialManager.create(context) }

  val vaultRepo: VaultRepository = remember(sessionKey, appContext) {
    if (isGuestMode) {
      LocalGuestVaultRepository(appContext)
    } else {
      VaultFirestoreRepository(appContext)
    }
  }
  val cryptoManager = remember(sessionKey) { VaultCryptoManager() }

  val authVaultViewModel: AuthVaultViewModel = viewModel(
    key = "auth_vault_$sessionKey",
    factory = viewModelFactory {
      initializer {
        AuthVaultViewModel(
          currentUserId = userId,
          vaultRepo = vaultRepo,
          prefsRepo = prefsRepo,
          cryptoManager = cryptoManager,
        )
      }
    },
  )

  val bastionViewModel: BastionViewModel = viewModel(
    key = "bastion_$sessionKey",
    factory = viewModelFactory {
      initializer {
        BastionViewModel(
          currentUserId = userId,
          vaultRepo = vaultRepo,
          prefsRepo = prefsRepo,
          cryptoManager = cryptoManager,
          hardwareCoordinator = hardwareCoordinator,
          isGuestMode = isGuestMode,
        )
      }
    },
  )

  val gateState by authVaultViewModel.gateState.collectAsStateWithLifecycle()

  val performSignOutOrExitGuest: () -> Unit = {
    if (isGuestMode) {
      bastionViewModel.sessionManager.closeAll()
      authVaultViewModel.lockVault()
      scope.launch { prefsRepo.setGuestMode(false) }
    } else {
      signOutUser(
        credentialManager = credentialManager,
        scope = scope,
        onBeforeSignOut = {
          bastionViewModel.sessionManager.closeAll()
          authVaultViewModel.lockVault()
        },
      )
    }
  }

  val performGuestUpgradeToGoogle: () -> Unit = {
    onGoogleSignInClicked(
      context = context,
      credentialManager = credentialManager,
      onAuthSuccess = {
        bastionViewModel.sessionManager.closeAll()
        authVaultViewModel.lockVault()
        scope.launch { prefsRepo.setGuestMode(false) }
      },
      onAuthError = { msg ->
        bastionViewModel.showToast(msg)
      },
      scope = scope,
    )
  }

  if (gateState !is VaultGateState.Unlocked) {
    VaultGateScreen(
      viewModel = authVaultViewModel,
      userEmail = userEmail.ifBlank { "Signed-in User" },
      isGuestMode = isGuestMode,
      onSignOut = performSignOutOrExitGuest,
    )
  } else {
    BastionMainShell(
      bastionViewModel = bastionViewModel,
      authVaultViewModel = authVaultViewModel,
      hardwareCoordinator = hardwareCoordinator,
      userId = userId,
      userEmail = userEmail,
      userDisplayName = userDisplayName,
      isGuestMode = isGuestMode,
      onLockVault = {
        bastionViewModel.sessionManager.closeAll()
        authVaultViewModel.lockVault()
      },
      onSignInWithGoogle = performGuestUpgradeToGoogle,
      onSignOut = performSignOutOrExitGuest,
    )
  }
}

@Composable
private fun BastionMainShell(
  bastionViewModel: BastionViewModel,
  authVaultViewModel: AuthVaultViewModel,
  hardwareCoordinator: HardwareAuthCoordinator,
  userId: String,
  userEmail: String,
  userDisplayName: String,
  isGuestMode: Boolean,
  onLockVault: () -> Unit,
  onSignInWithGoogle: () -> Unit,
  onSignOut: () -> Unit,
) {
  var currentTab by rememberSaveable { mutableStateOf(MainTab.HOSTS) }
  val activeTabs by bastionViewModel.activeTabs.collectAsStateWithLifecycle()
  val toastMessage by bastionViewModel.toastMessage.collectAsStateWithLifecycle()
  val snackbarHostState = remember { SnackbarHostState() }

  LaunchedEffect(toastMessage) {
    val msg = toastMessage ?: return@LaunchedEffect
    snackbarHostState.showSnackbar(msg)
    bastionViewModel.clearToast()
  }

  BackHandler(enabled = currentTab != MainTab.HOSTS) {
    currentTab = MainTab.HOSTS
  }

  BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val useNavigationRail = maxWidth >= 600.dp

    if (useNavigationRail) {
      Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
      ) { innerPadding ->
        Row(
          modifier = Modifier
            .fillMaxSize()
            .padding(innerPadding),
        ) {
          NavigationRail(modifier = Modifier.fillMaxHeight()) {
            MainTab.entries.forEach { tab ->
              NavigationRailItem(
                selected = currentTab == tab,
                onClick = { currentTab = tab },
                icon = { TabIconWithBadge(tab = tab, activeSessionCount = activeTabs.size) },
                label = { Text(tab.label) },
                modifier = Modifier.testTag(tab.testTag),
              )
            }
          }
          Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
            TabContent(
              currentTab = currentTab,
              bastionViewModel = bastionViewModel,
              authVaultViewModel = authVaultViewModel,
              userId = userId,
              userEmail = userEmail,
              userDisplayName = userDisplayName,
              isGuestMode = isGuestMode,
              onSelectTab = { currentTab = it },
              onLockVault = onLockVault,
              onSignInWithGoogle = onSignInWithGoogle,
              onSignOut = onSignOut,
            )
          }
        }
      }
    } else {
      Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
          NavigationBar {
            MainTab.entries.forEach { tab ->
              NavigationBarItem(
                selected = currentTab == tab,
                onClick = { currentTab = tab },
                icon = { TabIconWithBadge(tab = tab, activeSessionCount = activeTabs.size) },
                label = { Text(tab.label) },
                modifier = Modifier.testTag(tab.testTag),
              )
            }
          }
        },
      ) { innerPadding ->
        Box(
          modifier = Modifier
            .fillMaxSize()
            .padding(bottom = innerPadding.calculateBottomPadding()),
        ) {
          TabContent(
            currentTab = currentTab,
            bastionViewModel = bastionViewModel,
            authVaultViewModel = authVaultViewModel,
            userId = userId,
            userEmail = userEmail,
            userDisplayName = userDisplayName,
            isGuestMode = isGuestMode,
            onSelectTab = { currentTab = it },
            onLockVault = onLockVault,
            onSignInWithGoogle = onSignInWithGoogle,
            onSignOut = onSignOut,
          )
        }
      }
    }

    HardwarePromptOverlays(coordinator = hardwareCoordinator)
  }
}

@Composable
private fun TabIconWithBadge(
  tab: MainTab,
  activeSessionCount: Int,
) {
  if (tab == MainTab.WORKSPACE && activeSessionCount > 0) {
    BadgedBox(
      badge = {
        Badge { Text(activeSessionCount.toString()) }
      },
    ) {
      Icon(tab.icon, contentDescription = tab.label)
    }
  } else {
    Icon(tab.icon, contentDescription = tab.label)
  }
}

@Composable
private fun TabContent(
  currentTab: MainTab,
  bastionViewModel: BastionViewModel,
  authVaultViewModel: AuthVaultViewModel,
  userId: String,
  userEmail: String,
  userDisplayName: String,
  isGuestMode: Boolean,
  onSelectTab: (MainTab) -> Unit,
  onLockVault: () -> Unit,
  onSignInWithGoogle: () -> Unit,
  onSignOut: () -> Unit,
) {
  when (currentTab) {
    MainTab.HOSTS -> HostsScreen(
      viewModel = bastionViewModel,
      onOpenWorkspace = { onSelectTab(MainTab.WORKSPACE) },
      onLockVault = onLockVault,
    )
    MainTab.WORKSPACE -> WorkspaceScreen(
      viewModel = bastionViewModel,
      onNavigateToHosts = { onSelectTab(MainTab.HOSTS) },
    )
    MainTab.KEYS -> KeyVaultScreen(
      viewModel = bastionViewModel,
    )
    MainTab.SETTINGS -> SettingsScreen(
      bastionViewModel = bastionViewModel,
      authVaultViewModel = authVaultViewModel,
      currentUserId = userId,
      userEmail = userEmail,
      userDisplayName = userDisplayName,
      isGuestMode = isGuestMode,
      onLockVault = onLockVault,
      onSignInWithGoogle = onSignInWithGoogle,
      onSignOut = onSignOut,
    )
  }
}
