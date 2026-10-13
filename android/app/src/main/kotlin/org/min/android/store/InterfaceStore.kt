// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * IFACE-BACKING: persistent backing for the "Interface" screen
 * ([org.min.android.ui.settings.InterfaceSettingsScreen]). This is
 * NOT a secret UI configuration (theme/accent/text size/wallpaper/delivery details),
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

    private var _textSize by mutableIntStateOf(prefs.getInt(KEY_TEXT_SIZE, DEFAULT_TEXT_SIZE))

    /** Text size `[0..2]` (S/M/L) → [textScale]. */
    val textSize: Int get() = _textSize

    private var _showRead by mutableStateOf(prefs.getBoolean(KEY_SHOW_READ, true))

    /** Whether to show the read ticks in bubbles (MSGR-READ). */
    val showRead: Boolean get() = _showRead

    private var _deliveryDetailed by mutableStateOf(prefs.getBoolean(KEY_DELIVERY_DETAILED, false))

    /** Detailed delivery statuses (false = minimal, a neutral tick). */
    val deliveryDetailed: Boolean get() = _deliveryDetailed

    private var _autoplayNotes by mutableStateOf(prefs.getBoolean(KEY_AUTOPLAY, false))

    /** Auto-play of voice/video circles (stubbed — there is no trigger). */
    val autoplayNotes: Boolean get() = _autoplayNotes

    private var _wallpaper by mutableIntStateOf(prefs.getInt(KEY_WALLPAPER, 0))

    /** Chat wallpaper index `[0..2]` (0 = none; see `chatWallpaperColor`). */
    val wallpaper: Int get() = _wallpaper

    /** Typography multiplier from [textSize] (S=0.85, M=1.0, L=1.15). */
    val textScale: Float
        get() = TEXT_SCALES.getOrElse(textSize) { 1f }

    fun setThemeMode(mode: ThemeMode) {
        _themeMode = mode
        prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
    }

    fun setAccentIndex(index: Int) {
        _accentIndex = index
        prefs.edit().putInt(KEY_ACCENT, index).apply()
    }

    fun setTextSize(size: Int) {
        _textSize = size
        prefs.edit().putInt(KEY_TEXT_SIZE, size).apply()
    }

    fun setShowRead(value: Boolean) {
        _showRead = value
        prefs.edit().putBoolean(KEY_SHOW_READ, value).apply()
    }

    fun setDeliveryDetailed(value: Boolean) {
        _deliveryDetailed = value
        prefs.edit().putBoolean(KEY_DELIVERY_DETAILED, value).apply()
    }

    fun setAutoplayNotes(value: Boolean) {
        _autoplayNotes = value
        prefs.edit().putBoolean(KEY_AUTOPLAY, value).apply()
    }

    fun setWallpaper(index: Int) {
        _wallpaper = index
        prefs.edit().putInt(KEY_WALLPAPER, index).apply()
    }

    private fun loadThemeMode(): ThemeMode =
        prefs.getString(KEY_THEME_MODE, null)
            ?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() }
            ?: ThemeMode.SYSTEM

    companion object {
        const val KEY_THEME_MODE = "iface_theme_mode"
        const val KEY_ACCENT = "iface_accent_index"
        const val KEY_TEXT_SIZE = "iface_text_size"
        const val KEY_SHOW_READ = "iface_show_read"
        const val KEY_DELIVERY_DETAILED = "iface_delivery_detailed"
        const val KEY_AUTOPLAY = "iface_autoplay_notes"
        const val KEY_WALLPAPER = "iface_wallpaper"

        private const val DEFAULT_TEXT_SIZE = 1 // M
        private val TEXT_SCALES = listOf(0.85f, 1f, 1.15f)
    }
}
