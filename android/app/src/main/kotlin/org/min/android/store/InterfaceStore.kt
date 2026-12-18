// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.min.android.ui.theme.MESSAGE_TEXT_DEFAULT_SP
import org.min.android.ui.theme.MESSAGE_TEXT_SP_RANGE

/**
 * IFACE-BACKING: persistent backing for the "Interface" screen
 * ([org.min.android.ui.settings.InterfaceSettingsScreen]). This is
 * NOT a secret UI configuration (theme/accent/message text size/wallpaper/delivery details),
 * therefore plain `SharedPreferences` (like the [MinApp] flags), without Keystore sealing.
 *
 * The fields hold a snapshot in Compose snapshot state (`mutableStateOf`): a write
 * through the setter updates BOTH the prefs (survives a restart) AND the state (a live
 * recomposition of the theme/chats without a restart). One instance per process
 * ([MinApp.interfaceStore]) — all Composables observe the same state.
 */
class InterfaceStore(private val prefs: SharedPreferences) {

    /** Theme mode: follow the system / force light / force dark. */
    enum class ThemeMode { SYSTEM, LIGHT, DARK }

    // The backing is held in private `_` fields; outwards there is a read-only `val` with
    // a getter; mutation only through `setX(...)`. This way Kotlin does not generate a
    // public `setX` accessor of the property, which would clash on the JVM signature
    // with the explicit `fun setX(...)` (platform declaration clash).
    private var _themeMode by mutableStateOf(loadThemeMode())

    /** Theme mode: follow the system / force light / force dark. */
    val themeMode: ThemeMode get() = _themeMode

    private var _accentIndex by mutableIntStateOf(prefs.getInt(KEY_ACCENT, 0))

    /** Accent colour index `[0..3]` (see `AccentChoices*` in `ui/theme/Color.kt`). */
    val accentIndex: Int get() = _accentIndex

    private var _messageTextSp by mutableIntStateOf(loadMessageTextSp())

    /**
     * TASK-815: the size of message text in sp ([MESSAGE_TEXT_SP_RANGE]); the
     * rest of the text follows the phone's font size.
     */
    val messageTextSp: Int get() = _messageTextSp

    private var _showRead by mutableStateOf(prefs.getBoolean(KEY_SHOW_READ, true))

    /** Whether to show the read ticks in bubbles (MSGR-READ). */
    val showRead: Boolean get() = _showRead

    private var _wallpaper by mutableIntStateOf(prefs.getInt(KEY_WALLPAPER, 0))

    /** Chat wallpaper colour index `[0..5]` (0 = none; see `chatWallpaperColor`). */
    val wallpaper: Int get() = _wallpaper

    private var _wallpaperPattern by mutableIntStateOf(prefs.getInt(KEY_WALLPAPER_PATTERN, 0))

    /** TASK-815: the pattern over the wallpaper, chosen apart from its colour (0 = none; see `WallpaperPattern`). */
    val wallpaperPattern: Int get() = _wallpaperPattern

    fun setThemeMode(mode: ThemeMode) {
        _themeMode = mode
        prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
    }

    fun setAccentIndex(index: Int) {
        _accentIndex = index
        prefs.edit().putInt(KEY_ACCENT, index).apply()
    }

    fun setMessageTextSp(sp: Int) {
        val size = sp.coerceIn(MESSAGE_TEXT_SP_RANGE)
        _messageTextSp = size
        prefs.edit().putInt(KEY_MESSAGE_TEXT_SP, size).apply()
    }

    fun setShowRead(value: Boolean) {
        _showRead = value
        prefs.edit().putBoolean(KEY_SHOW_READ, value).apply()
    }

    fun setWallpaper(index: Int) {
        _wallpaper = index
        prefs.edit().putInt(KEY_WALLPAPER, index).apply()
    }

    fun setWallpaperPattern(index: Int) {
        _wallpaperPattern = index
        prefs.edit().putInt(KEY_WALLPAPER_PATTERN, index).apply()
    }

    /**
     * TASK-815: the size, or the one the old S/M/L scale gave messages (S→13,
     * M→15, L→17: bodyLarge's 15 sp times 0.85 / 1 / 1.15, rounded), stored
     * once as a size, so a restart reads it and the index is gone.
     */
    private fun loadMessageTextSp(): Int {
        if (!prefs.contains(KEY_MESSAGE_TEXT_SP) && prefs.contains(KEY_TEXT_SIZE)) {
            val migrated = SML_SIZES.getOrElse(prefs.getInt(KEY_TEXT_SIZE, -1)) { MESSAGE_TEXT_DEFAULT_SP }
            prefs.edit().putInt(KEY_MESSAGE_TEXT_SP, migrated).remove(KEY_TEXT_SIZE).apply()
            return migrated
        }
        return prefs.getInt(KEY_MESSAGE_TEXT_SP, MESSAGE_TEXT_DEFAULT_SP).coerceIn(MESSAGE_TEXT_SP_RANGE)
    }

    private fun loadThemeMode(): ThemeMode =
        prefs.getString(KEY_THEME_MODE, null)
            ?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() }
            ?: ThemeMode.SYSTEM

    companion object {
        const val KEY_THEME_MODE = "iface_theme_mode"
        const val KEY_ACCENT = "iface_accent_index"
        // The S/M/L index of the app-wide scale before TASK-815; read once, to migrate.
        const val KEY_TEXT_SIZE = "iface_text_size"
        const val KEY_MESSAGE_TEXT_SP = "iface_message_text_sp"

        // Message text sizes of the old S/M/L indexes, in sp.
        private val SML_SIZES = listOf(13, 15, 17)
        const val KEY_SHOW_READ = "iface_show_read"
        const val KEY_WALLPAPER = "iface_wallpaper"
        const val KEY_WALLPAPER_PATTERN = "iface_wallpaper_pattern"
    }
}
