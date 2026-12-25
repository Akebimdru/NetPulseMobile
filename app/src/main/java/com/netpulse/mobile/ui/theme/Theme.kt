package com.netpulse.mobile.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColors = darkColorScheme(
    primary = WifiColor, onPrimary = Ink, primaryContainer = Color(0xFF163D56),
    onPrimaryContainer = Color(0xFFC5EDFF), secondary = VpnColor, onSecondary = Ink,
    background = Ink, onBackground = Mist, surface = Panel, onSurface = Mist,
    surfaceVariant = Color(0xFF1C2B40), onSurfaceVariant = Color(0xFFADBED4),
    outline = Color(0xFF63758C), error = Color(0xFFFFB4AB)
)
private val LightColors = lightColorScheme(
    primary = Color(0xFF00658A), onPrimary = Color.White,
    secondary = Color(0xFF006B4F), background = Color(0xFFF4F7FC),
    surface = Color.White, onSurface = Ink, onBackground = Ink,
    surfaceVariant = Color(0xFFE3EAF4), onSurfaceVariant = Color(0xFF40536B),
    outline = Color(0xFF6F8095)
)

@Composable
fun NetPulseTheme(darkTheme: Boolean = true, content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (darkTheme) DarkColors else LightColors, typography = NetPulseTypography, content = content)
}
