package org.min.android

import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * IFACE-BACKING: персистентный backing для экрана «Интерфейс»
 * ([org.min.android.ui.settings.InterfaceSettingsScreen]). Это
 * НЕ-секретная UI-конфигурация (тема/акцент/размер текста/обои/делив-детали),
 * поэтому plain `SharedPreferences` (как [MinApp] флаги), без Keystore-sealing.
 *
 * Поля держат снапшот в Compose-snapshot-state (`mutableStateOf`): запись
 * сеттером обновляет И prefs (переживает рестарт), И state (живая
 * перекомпозиция темы/чатов без рестарта). Один инстанс на процесс
 * ([MinApp.interfaceStore]) — все Composable наблюдают одну и ту же state.
 */
class InterfaceStore(private val prefs: SharedPreferences) {

    /** Режим темы: следовать системе / форсить светлую / форсить тёмную. */
    enum class ThemeMode { SYSTEM, LIGHT, DARK }

    var themeMode: ThemeMode by mutableStateOf(loadThemeMode())
        private set

    /** Индекс акцент-цвета `[0..3]` (см. `AccentChoices*` в `ui/theme/Color.kt`). */
    var accentIndex: Int by mutableIntStateOf(prefs.getInt(KEY_ACCENT, 0))
        private set

    /** Размер текста `[0..2]` (S/M/L) → [textScale]. */
    var textSize: Int by mutableIntStateOf(prefs.getInt(KEY_TEXT_SIZE, DEFAULT_TEXT_SIZE))
        private set

    /** Показывать ли read-галочки в пузырях (MSGR-READ). */
    var showRead: Boolean by mutableStateOf(prefs.getBoolean(KEY_SHOW_READ, true))
        private set

    /** Подробные статусы доставки (false = минимально, нейтральная галочка). */
    var deliveryDetailed: Boolean by mutableStateOf(prefs.getBoolean(KEY_DELIVERY_DETAILED, false))
        private set

    /** Автовоспроизведение голосовых/видео-кружков (stubbed — нет триггера). */
    var autoplayNotes: Boolean by mutableStateOf(prefs.getBoolean(KEY_AUTOPLAY, false))
        private set

    /** Индекс обоев чата `[0..2]` (0 = нет; см. `chatWallpaperColor`). */
    var wallpaper: Int by mutableIntStateOf(prefs.getInt(KEY_WALLPAPER, 0))
        private set

    /** Множитель типографики из [textSize] (S=0.85, M=1.0, L=1.15). */
    val textScale: Float
        get() = TEXT_SCALES.getOrElse(textSize) { 1f }

    fun setThemeMode(mode: ThemeMode) {
        themeMode = mode
        prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
    }

    fun setAccentIndex(index: Int) {
        accentIndex = index
        prefs.edit().putInt(KEY_ACCENT, index).apply()
    }

    fun setTextSize(size: Int) {
        textSize = size
        prefs.edit().putInt(KEY_TEXT_SIZE, size).apply()
    }

    fun setShowRead(value: Boolean) {
        showRead = value
        prefs.edit().putBoolean(KEY_SHOW_READ, value).apply()
    }

    fun setDeliveryDetailed(value: Boolean) {
        deliveryDetailed = value
        prefs.edit().putBoolean(KEY_DELIVERY_DETAILED, value).apply()
    }

    fun setAutoplayNotes(value: Boolean) {
        autoplayNotes = value
        prefs.edit().putBoolean(KEY_AUTOPLAY, value).apply()
    }

    fun setWallpaper(index: Int) {
        wallpaper = index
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
