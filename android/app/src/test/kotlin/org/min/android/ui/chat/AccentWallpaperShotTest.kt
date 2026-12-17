// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.Density
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.ui.settings.InterfaceSettingsScreen
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.MinTheme
import org.min.android.ui.theme.chatWallpaperColor
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-814: "Appearance" and a chat feed with every wallpaper, in both
 * themes, with swatches 1 and 3 — my bubble follows the accent, both bubbles
 * stand out from the wallpaper. For the agent's eyes
 * (`build/outputs/roborazzi/accent/`); not a golden, nothing is compared.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h740dp")
class AccentWallpaperShotTest(private val dark: Boolean, private val accent: Int, private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    private val id get() = "${if (dark) "dark" else "light"}_accent${accent + 1}" + if (fontScale != 1f) "_font$fontScale" else ""

    private fun render(content: @androidx.compose.runtime.Composable () -> Unit) {
        compose.setContent {
            MinTheme(useDarkTheme = dark, accentIndex = accent) {
                val base = LocalDensity.current
                CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale), content = content)
            }
        }
        compose.waitForIdle()
    }

    @Test
    fun appearance() {
        val store = (RuntimeEnvironment.getApplication() as MinApp).interfaceStore
        store.setAccentIndex(accent)
        store.setWallpaper(1)
        render { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/accent/appearance_$id.png")
    }

    @Test
    fun feed_on_every_wallpaper() {
        val theirs = ChatMsg("1", mine = false, text = "Привет! Ты рядом?", timeMs = 0, lxmfTimestampF64 = 1.0)
        val mine = ChatMsg("2", mine = true, text = "Да, через пять минут буду у входа", timeMs = 0, status = MsgStatus.DELIVERED, lxmfTimestampF64 = 2.0)
        render {
            Column(Modifier.fillMaxWidth()) {
                for (wallpaper in 0..2) {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .background(chatWallpaperColor(wallpaper, MaterialTheme.colorScheme.background))
                            .padding(vertical = MinSpacing.s8),
                    ) {
                        Bubble(theirs)
                        Bubble(mine)
                    }
                }
            }
        }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/accent/feed_$id.png")
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "dark={0} accent={1} font={2}")
        fun variants(): List<Array<Any>> = listOf(false, true).flatMap { dark ->
            listOf(0, 2).map { arrayOf<Any>(dark, it, 1f) }
        } + listOf(arrayOf<Any>(false, 0, 1.3f))
    }
}
