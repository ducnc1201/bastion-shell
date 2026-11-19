package com.example.data.prefs

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.model.TerminalPalette
import com.example.data.model.ThemeMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.bastionDataStore: DataStore<Preferences> by preferencesDataStore(name = "bastion_prefs")

data class AppPreferences(
  val themeMode: ThemeMode = ThemeMode.SYSTEM,
  val dynamicColor: Boolean = true,
  val terminalPalette: TerminalPalette = TerminalPalette.BASTION_DARK,
  val terminalFontSizeSp: Int = 13,
  val autoLockMinutes: Int = 15,
  val biometricQuickUnlockUid: String = "",
  val wrappedMasterKeyCiphertext: String = "",
  val wrappedMasterKeyIv: String = "",
  val guestModeActive: Boolean = false,
)

class AppPreferencesRepository(private val context: Context) {
  private val dataStore = context.applicationContext.bastionDataStore

  val preferences: Flow<AppPreferences> = dataStore.data.map { prefs ->
    AppPreferences(
      themeMode = ThemeMode.fromWire(prefs[KEY_THEME_MODE]),
      dynamicColor = prefs[KEY_DYNAMIC_COLOR] ?: true,
      terminalPalette = TerminalPalette.fromWire(prefs[KEY_TERMINAL_PALETTE]),
      terminalFontSizeSp = (prefs[KEY_TERMINAL_FONT_SIZE] ?: 13).coerceIn(9, 24),
      autoLockMinutes = (prefs[KEY_AUTO_LOCK_MINUTES] ?: 15).coerceIn(1, 120),
      biometricQuickUnlockUid = prefs[KEY_BIO_UNLOCK_UID] ?: "",
      wrappedMasterKeyCiphertext = prefs[KEY_BIO_WRAPPED_KEY] ?: "",
      wrappedMasterKeyIv = prefs[KEY_BIO_WRAPPED_IV] ?: "",
      guestModeActive = prefs[KEY_GUEST_MODE_ACTIVE] ?: false,
    )
  }

  suspend fun setThemeMode(mode: ThemeMode) {
    dataStore.edit { it[KEY_THEME_MODE] = mode.name }
  }

  suspend fun setDynamicColor(enabled: Boolean) {
    dataStore.edit { it[KEY_DYNAMIC_COLOR] = enabled }
  }

  suspend fun setTerminalPalette(palette: TerminalPalette) {
    dataStore.edit { it[KEY_TERMINAL_PALETTE] = palette.name }
  }

  suspend fun setTerminalFontSize(sizeSp: Int) {
    dataStore.edit { it[KEY_TERMINAL_FONT_SIZE] = sizeSp.coerceIn(9, 24) }
  }

  suspend fun setAutoLockMinutes(minutes: Int) {
    dataStore.edit { it[KEY_AUTO_LOCK_MINUTES] = minutes.coerceIn(1, 120) }
  }

  suspend fun setGuestMode(active: Boolean) {
    dataStore.edit { it[KEY_GUEST_MODE_ACTIVE] = active }
  }

  suspend fun saveBiometricWrappedKey(uid: String, ciphertextBase64: String, ivBase64: String) {
    dataStore.edit {
      it[KEY_BIO_UNLOCK_UID] = uid
      it[KEY_BIO_WRAPPED_KEY] = ciphertextBase64
      it[KEY_BIO_WRAPPED_IV] = ivBase64
    }
  }

  suspend fun clearBiometricWrappedKey() {
    dataStore.edit {
      it.remove(KEY_BIO_UNLOCK_UID)
      it.remove(KEY_BIO_WRAPPED_KEY)
      it.remove(KEY_BIO_WRAPPED_IV)
    }
  }

  companion object {
    private val KEY_THEME_MODE = stringPreferencesKey("theme_mode")
    private val KEY_DYNAMIC_COLOR = booleanPreferencesKey("dynamic_color")
    private val KEY_TERMINAL_PALETTE = stringPreferencesKey("terminal_palette")
    private val KEY_TERMINAL_FONT_SIZE = intPreferencesKey("terminal_font_size")
    private val KEY_AUTO_LOCK_MINUTES = intPreferencesKey("auto_lock_minutes")
    private val KEY_BIO_UNLOCK_UID = stringPreferencesKey("bio_unlock_uid")
    private val KEY_BIO_WRAPPED_KEY = stringPreferencesKey("bio_wrapped_key")
    private val KEY_BIO_WRAPPED_IV = stringPreferencesKey("bio_wrapped_iv")
    private val KEY_GUEST_MODE_ACTIVE = booleanPreferencesKey("guest_mode_active")
  }
}
