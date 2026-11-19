package com.example.ui.theme

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import com.example.data.model.ThemeMode

private val BastionDarkColorScheme = darkColorScheme(
  primary = BastionDarkPrimary,
  onPrimary = BastionDarkOnPrimary,
  primaryContainer = BastionDarkPrimaryContainer,
  onPrimaryContainer = BastionDarkOnPrimaryContainer,
  secondary = BastionDarkSecondary,
  onSecondary = BastionDarkOnSecondary,
  secondaryContainer = BastionDarkSecondaryContainer,
  onSecondaryContainer = BastionDarkOnSecondaryContainer,
  tertiary = BastionDarkTertiary,
  onTertiary = BastionDarkOnTertiary,
  tertiaryContainer = BastionDarkTertiaryContainer,
  onTertiaryContainer = BastionDarkOnTertiaryContainer,
  background = BastionDarkBackground,
  onBackground = BastionDarkOnBackground,
  surface = BastionDarkSurface,
  onSurface = BastionDarkOnSurface,
  surfaceVariant = BastionDarkSurfaceVariant,
  onSurfaceVariant = BastionDarkOnSurfaceVariant,
  surfaceContainerLowest = BastionDarkSurfaceContainerLowest,
  surfaceContainerLow = BastionDarkSurfaceContainerLow,
  surfaceContainer = BastionDarkSurfaceContainer,
  surfaceContainerHigh = BastionDarkSurfaceContainerHigh,
  surfaceContainerHighest = BastionDarkSurfaceContainerHighest,
  outline = BastionDarkOutline,
  outlineVariant = BastionDarkOutlineVariant,
  error = BastionDarkError,
  onError = BastionDarkOnError,
)

private val BastionLightColorScheme = lightColorScheme(
  primary = BastionLightPrimary,
  onPrimary = BastionLightOnPrimary,
  primaryContainer = BastionLightPrimaryContainer,
  onPrimaryContainer = BastionLightOnPrimaryContainer,
  secondary = BastionLightSecondary,
  onSecondary = BastionLightOnSecondary,
  secondaryContainer = BastionLightSecondaryContainer,
  onSecondaryContainer = BastionLightOnSecondaryContainer,
  tertiary = BastionLightTertiary,
  onTertiary = BastionLightOnTertiary,
  tertiaryContainer = BastionLightTertiaryContainer,
  onTertiaryContainer = BastionLightOnTertiaryContainer,
  background = BastionLightBackground,
  onBackground = BastionLightOnBackground,
  surface = BastionLightSurface,
  onSurface = BastionLightOnSurface,
  surfaceVariant = BastionLightSurfaceVariant,
  onSurfaceVariant = BastionLightOnSurfaceVariant,
  surfaceContainerLowest = BastionLightSurfaceContainerLowest,
  surfaceContainerLow = BastionLightSurfaceContainerLow,
  surfaceContainer = BastionLightSurfaceContainer,
  surfaceContainerHigh = BastionLightSurfaceContainerHigh,
  surfaceContainerHighest = BastionLightSurfaceContainerHighest,
  outline = BastionLightOutline,
  outlineVariant = BastionLightOutlineVariant,
  error = BastionLightError,
  onError = BastionLightOnError,
)

@Composable
fun BastionShellTheme(
  themeMode: ThemeMode = ThemeMode.SYSTEM,
  dynamicColor: Boolean = true,
  content: @Composable () -> Unit,
) {
  val darkTheme = when (themeMode) {
    ThemeMode.SYSTEM -> isSystemInDarkTheme()
    ThemeMode.LIGHT -> false
    ThemeMode.DARK -> true
  }

  val colorScheme = when {
    dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
      val context = LocalContext.current
      if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    }
    darkTheme -> BastionDarkColorScheme
    else -> BastionLightColorScheme
  }

  val view = LocalView.current
  if (!view.isInEditMode) {
    SideEffect {
      val window = (view.context as? Activity)?.window ?: return@SideEffect
      val controller = WindowCompat.getInsetsController(window, view)
      controller.isAppearanceLightStatusBars = !darkTheme
      controller.isAppearanceLightNavigationBars = !darkTheme
    }
  }

  MaterialTheme(
    colorScheme = colorScheme,
    typography = BastionTypography,
    content = content,
  )
}
