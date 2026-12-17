// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.ui.WithFontScale
import org.min.android.ui.chat.Bubble
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.MinTheme
import org.min.android.ui.theme.chatWallpaper
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-815: "Appearance" round 3, the wallpaper screen and a chat feed on
 * two wallpapers with patterns, in both themes, at font 1.0 and 1.3. For the
 * agent's eyes (`build/outputs/roborazzi/815/`); not a golden, nothing is
 * compared. Tall frames, so one picture holds the whole screen.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h1200dp")
class AppearanceRound3ShotTest(private val dark: Boolean, private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    private val id get() = (if (dark) "dark" else "light") + "_font$fontScale"

    private fun render(content: @Composable () -> Unit) {
        val store = (RuntimeEnvironment.getApplication() as MinApp).interfaceStore
        compose.setContent {
            WithFontScale(fontScale) {
                MinTheme(useDarkTheme = dark, accentIndex = store.accentIndex, messageTextSp = store.messageTextSp, content = content)
            }
        }
        compose.waitForIdle()
    }

    private fun pick(color: Int, pattern: Int, sizeSp: Int = 15) {
        val store = (RuntimeEnvironment.getApplication() as MinApp).interfaceStore
        store.setWallpaper(color)
        store.setWallpaperPattern(pattern)
        store.setMessageTextSp(sizeSp)
    }

    @Test
    fun appearance() {
        pick(color = 1, pattern = 1)
        render { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/815/appearance_$id.png")
    }

    @Test
    fun appearance_large_messages() {
        pick(color = 3, pattern = 3, sizeSp = 20)
        render { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/815/appearance_20sp_$id.png")
    }

    @Test
    fun wallpaper_screen() {
        pick(color = 1, pattern = 1)
        render { WallpaperSettingsScreen(onBack = {}) }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/815/wallpaper_$id.png")
    }

    @Test
    fun chat_on_two_wallpapers() {
        val theirs = ChatMsg("1", mine = false, text = "Привет! Ты уже дома?", timeMs = 0, lxmfTimestampF64 = 1.0)
        val mine = ChatMsg("2", mine = true, text = "Да, скоро позвоню", timeMs = 0, status = MsgStatus.DELIVERED, lxmfTimestampF64 = 2.0)
        val more = ChatMsg("3", mine = false, text = "Захвати, пожалуйста, хлеба по дороге", timeMs = 0, lxmfTimestampF64 = 3.0)
        render {
            Column(Modifier.fillMaxSize()) {
                // Warm with the mesh, green with the waves: two colours, two patterns.
                for ((color, pattern) in listOf(1 to 1, 3 to 3)) {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .chatWallpaper(chatWallpaper(color, pattern))
                            .padding(vertical = MinSpacing.s16),
                        verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
                    ) {
                        Bubble(theirs)
                        Bubble(mine)
                        Bubble(more)
                    }
                }
            }
        }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/815/chat_$id.png")
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "dark={0} font={1}")
        fun variants(): List<Array<Any>> = listOf(false, true).flatMap { dark -> listOf(1f, 1.3f).map { arrayOf<Any>(dark, it) } }
    }
}
