// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.Composable
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performTextInput
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.WithFontScale
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-726: the search in Settings — the magnifier on the tab, the empty
 * query, a query found by a synonym («пароль» finds the app lock), one typed
 * in the wrong layout and one that finds nothing — in both themes at font
 * 1.0 and 1.3 on a 360 dp phone. For the agent's eyes
 * (`build/outputs/roborazzi/726/`); not a golden, nothing is compared.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h800dp")
class SettingsSearchShotTest(private val dark: Boolean, private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    private val id get() = (if (dark) "dark" else "light") + "_font$fontScale"

    private fun render(content: @Composable () -> Unit) {
        compose.setContent { WithFontScale(fontScale) { MinTheme(useDarkTheme = dark, content = content) } }
        compose.waitForIdle()
    }

    private fun search(query: String, name: String) {
        render { SettingsSearchScreen(onBack = {}, onOpen = {}) }
        if (query.isNotEmpty()) compose.onNode(hasSetTextAction()).performTextInput(query)
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/726/${name}_$id.png")
    }

    @Test
    fun hub_with_the_magnifier() {
        render { SettingsScreen({}, {}, {}, {}, {}, {}, {}) }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/726/hub_$id.png")
    }

    @Test
    fun empty_query() = search("", "empty")

    @Test
    fun synonym_hit() = search("пароль", "password")

    @Test
    fun wrong_layout() = search("ntvf", "layout")

    @Test
    fun nothing_found() = search("кошка", "nothing")

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "dark={0} font={1}")
        fun variants(): List<Array<Any>> = listOf(false, true).flatMap { dark -> listOf(1f, 1.3f).map { arrayOf<Any>(dark, it) } }
    }
}
