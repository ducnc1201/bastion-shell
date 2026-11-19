package com.example.ui.theme

import androidx.compose.ui.graphics.Color

// Adaptive Material You Fallback Palette — Architectural Slate & Electric Teal
val BastionLightPrimary = Color(0xFF0F6275)
val BastionLightOnPrimary = Color(0xFFFFFFFF)
val BastionLightPrimaryContainer = Color(0xFFBBEBF7)
val BastionLightOnPrimaryContainer = Color(0xFF001F27)

val BastionLightSecondary = Color(0xFF45616E)
val BastionLightOnSecondary = Color(0xFFFFFFFF)
val BastionLightSecondaryContainer = Color(0xFFC8E6F5)
val BastionLightOnSecondaryContainer = Color(0xFF031E29)

val BastionLightTertiary = Color(0xFFA85719)
val BastionLightOnTertiary = Color(0xFFFFFFFF)
val BastionLightTertiaryContainer = Color(0xFFFFDBC5)
val BastionLightOnTertiaryContainer = Color(0xFF361500)

val BastionLightBackground = Color(0xFFF6F8FA)
val BastionLightOnBackground = Color(0xFF141C21)
val BastionLightSurface = Color(0xFFF6F8FA)
val BastionLightOnSurface = Color(0xFF141C21)
val BastionLightSurfaceVariant = Color(0xFFDDE4EA)
val BastionLightOnSurfaceVariant = Color(0xFF404A52)
val BastionLightSurfaceContainerLowest = Color(0xFFFFFFFF)
val BastionLightSurfaceContainerLow = Color(0xFFF0F4F7)
val BastionLightSurfaceContainer = Color(0xFFE9EEF2)
val BastionLightSurfaceContainerHigh = Color(0xFFE2E8ED)
val BastionLightSurfaceContainerHighest = Color(0xFFDCE3E9)
val BastionLightOutline = Color(0xFF6F7A83)
val BastionLightOutlineVariant = Color(0xFFC2CCD4)
val BastionLightError = Color(0xFFBA1A1A)
val BastionLightOnError = Color(0xFFFFFFFF)

// Dark Palette
val BastionDarkPrimary = Color(0xFF56CBE3)
val BastionDarkOnPrimary = Color(0xFF003642)
val BastionDarkPrimaryContainer = Color(0xFF004E5F)
val BastionDarkOnPrimaryContainer = Color(0xFFBBEBF7)

val BastionDarkSecondary = Color(0xFFA6C8DA)
val BastionDarkOnSecondary = Color(0xFF153340)
val BastionDarkSecondaryContainer = Color(0xFF2D4A57)
val BastionDarkOnSecondaryContainer = Color(0xFFC8E6F5)

val BastionDarkTertiary = Color(0xFFF5A664)
val BastionDarkOnTertiary = Color(0xFF4B2100)
val BastionDarkTertiaryContainer = Color(0xFF6D3504)
val BastionDarkOnTertiaryContainer = Color(0xFFFFDBC5)

val BastionDarkBackground = Color(0xFF0D1217)
val BastionDarkOnBackground = Color(0xFFE0E7EC)
val BastionDarkSurface = Color(0xFF0D1217)
val BastionDarkOnSurface = Color(0xFFE0E7EC)
val BastionDarkSurfaceVariant = Color(0xFF29343D)
val BastionDarkOnSurfaceVariant = Color(0xFFAAB7C2)
val BastionDarkSurfaceContainerLowest = Color(0xFF090D11)
val BastionDarkSurfaceContainerLow = Color(0xFF121920)
val BastionDarkSurfaceContainer = Color(0xFF172028)
val BastionDarkSurfaceContainerHigh = Color(0xFF202B35)
val BastionDarkSurfaceContainerHighest = Color(0xFF293642)
val BastionDarkOutline = Color(0xFF7B8894)
val BastionDarkOutlineVariant = Color(0xFF374450)
val BastionDarkError = Color(0xFFFFB4AB)
val BastionDarkOnError = Color(0xFF690005)

// Protocol Semantic Accents
val ProtocolSshColor = Color(0xFF0E9AA7)
val ProtocolSftpColor = Color(0xFF1B9E77)
val ProtocolFtpColor = Color(0xFFD97706)
val ProtocolVncColor = Color(0xFF7C5CFC)
val ProtocolRdpColor = Color(0xFF2563EB)

// Live Connection Status Indicators
val StatusConnectedColor = Color(0xFF22C55E)
val StatusConnectingColor = Color(0xFFF59E0B)
val StatusDisconnectedColor = Color(0xFF94A3B8)
val StatusErrorColor = Color(0xFFEF4444)

// Terminal Palette Tokens
data class TerminalColorScheme(
  val background: Color,
  val foreground: Color,
  val cursor: Color,
  val selection: Color,
  val ansiPalette: List<Color>,
)

val BastionDarkTerminalColors =
  TerminalColorScheme(
    background = Color(0xFF0B1015),
    foreground = Color(0xFFE3ECF2),
    cursor = Color(0xFF56CBE3),
    selection = Color(0x4456CBE3),
    ansiPalette = listOf(
      Color(0xFF1D2630), Color(0xFFF87171), Color(0xFF4ADE80), Color(0xFFFACC15),
      Color(0xFF60A5FA), Color(0xFFC084FC), Color(0xFF22D3EE), Color(0xFFCBD5E1),
      Color(0xFF64748B), Color(0xFFFCA5A5), Color(0xFF86EFAC), Color(0xFFFDE047),
      Color(0xFF93C5FD), Color(0xFFD8B4FE), Color(0xFF67E8F9), Color(0xFFF8FAFC),
    ),
  )

val SolarizedDarkTerminalColors =
  TerminalColorScheme(
    background = Color(0xFF002B36),
    foreground = Color(0xFF93A1A1),
    cursor = Color(0xFF2AA198),
    selection = Color(0x442AA198),
    ansiPalette = listOf(
      Color(0xFF073642), Color(0xFFDC322F), Color(0xFF859900), Color(0xFFB58900),
      Color(0xFF268BD2), Color(0xFFD33682), Color(0xFF2AA198), Color(0xFFEEE8D5),
      Color(0xFF586E75), Color(0xFFCB4B16), Color(0xFF586E75), Color(0xFF657B83),
      Color(0xFF839496), Color(0xFF6C71C4), Color(0xFF93A1A1), Color(0xFFFDF6E3),
    ),
  )

val NordTerminalColors =
  TerminalColorScheme(
    background = Color(0xFF2E3440),
    foreground = Color(0xFFD8DEE9),
    cursor = Color(0xFF88C0D0),
    selection = Color(0x4488C0D0),
    ansiPalette = listOf(
      Color(0xFF3B4252), Color(0xFFBF616A), Color(0xFFA3BE8C), Color(0xFFEBCB8B),
      Color(0xFF81A1C1), Color(0xFFB48EAD), Color(0xFF88C0D0), Color(0xFFE5E9F0),
      Color(0xFF4C566A), Color(0xFFBF616A), Color(0xFFA3BE8C), Color(0xFFEBCB8B),
      Color(0xFF81A1C1), Color(0xFFB48EAD), Color(0xFF8FBCBB), Color(0xFFECEFF4),
    ),
  )

val AdaptiveLightTerminalColors =
  TerminalColorScheme(
    background = Color(0xFFF8FAFC),
    foreground = Color(0xFF0F172A),
    cursor = Color(0xFF0F6275),
    selection = Color(0x330F6275),
    ansiPalette = listOf(
      Color(0xFF1E293B), Color(0xFFDC2626), Color(0xFF15803D), Color(0xFFB45309),
      Color(0xFF1D4ED8), Color(0xFF7E22CE), Color(0xFF0E7490), Color(0xFF475569),
      Color(0xFF64748B), Color(0xFFEF4444), Color(0xFF16A34A), Color(0xFFD97706),
      Color(0xFF2563EB), Color(0xFF9333EA), Color(0xFF0891B2), Color(0xFF0F172A),
    ),
  )
