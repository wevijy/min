// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.LARGE_FONT_SCALE
import org.min.android.ui.WithFontScale
import org.min.android.ui.assertWholeText
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceList
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-453 AC#2, in Russian (2026-10-26, emulator, 360 dp, font 1.3): the
 * upload strip of «Data and storage» clipped «Кроме BLE» and «По кнопке», the
 * size strip clipped «256 МБ», a privacy title ended in «сооб…», and the
 * header of «Recovery and backup» in «резервн…». The texts are the app's own
 * Russian strings. TASK-674: the upload mode and the sizes are a list of
 * choices in a sheet now, the theme a strip; the same question is asked of
 * them.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real font metrics: legacy mode never breaks a line
class RussianLargeFontCutTest {

    @get:Rule
    val compose = createComposeRule()

    private fun narrowLargeFont(content: @Composable () -> Unit) {
        compose.setContent {
            WithFontScale(LARGE_FONT_SCALE) {
                MinTheme { Box(Modifier.width(360.dp)) { content() } }
            }
        }
    }

    @Test
    fun the_upload_choices_are_whole() {
        val choices = listOf(
            Choice("Всегда", "И по Bluetooth — большой файл займёт его на часы"),
            Choice("Кроме Bluetooth", "Через Wi-Fi и интернет"),
            Choice("Вручную", "Кнопкой у файла в чате"),
            Choice("Никогда", "Файл получат, только пока вы в сети"),
        )
        narrowLargeFont {
            ChoiceList(title = "Через почтовый узел", choices = choices, selected = 1, onSelect = {})
        }
        choices.forEach {
            compose.assertWholeText(it.label)
            compose.assertWholeText(it.detail!!)
        }
    }

    @Test
    fun the_size_choices_are_whole() {
        val labels = listOf("1 МБ", "4 МБ", "16 МБ", "64 МБ", "256 МБ")
        narrowLargeFont {
            ChoiceList(title = "Файлы до", choices = labels.map { Choice(it) }, selected = 2, onSelect = {})
        }
        labels.forEach { compose.assertWholeText(it) }
    }

    @Test
    fun the_segments_of_a_strip_are_one_height() {
        val labels = listOf("Как в телефоне", "Светлая", "Тёмная")
        narrowLargeFont {
            SegmentRow(title = "Тема", options = labels, selected = 1, onSelect = {})
        }
        // The selectable segment is the text's parent; its height is what the selection paints.
        val heights = labels.map { label ->
            compose.onAllNodesWithText(label, useUnmergedTree = true)
                .fetchSemanticsNodes().single().parent!!.boundsInRoot.height
        }
        assertEquals("segment heights $heights", 1, heights.distinct().size)
    }

    @Test
    fun a_long_row_title_is_whole() {
        val title = "Просить не пересылать мои сообщения"
        narrowLargeFont {
            // As in «Privacy»: an icon on the left, a switch on the right.
            MinRow(
                title = title,
                subtitle = "Min собеседника спрячет пересылку ваших сообщений",
                left = { Box(Modifier.size(48.dp)) },
                right = { Box(Modifier.size(width = 52.dp, height = 32.dp)) },
            )
        }
        compose.assertWholeText(title)
    }

    @Test
    fun a_settings_row_with_info_and_switch_keeps_its_title_whole() {
        val title = "Скрывать экран от скриншотов"
        val sub = "Своё окно Min — серое в списке приложений"
        narrowLargeFont {
            // TASK-674: icon, title, (i) and a switch in one row, as in «Privacy».
            SettingsRow(
                title = title,
                subtitle = sub,
                icon = MinIcons.Phone,
                trailing = Trailing.Switch(true),
                info = InfoCard(MinIcons.Phone, R.string.s_scrsec, listOf(R.string.s_scrsec_info_1)),
                onToggle = {},
            )
        }
        compose.assertWholeText(title)
        compose.assertWholeText(sub)
    }

    @Test
    fun a_long_screen_header_is_whole() {
        val title = "Восстановление и резервная копия"
        narrowLargeFont { ScreenHeader(title = title, onBack = {}) }
        compose.assertWholeText(title)
    }
}
