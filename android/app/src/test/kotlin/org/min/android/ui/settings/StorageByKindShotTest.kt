// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.StorageRead
import org.min.android.ui.WithFontScale
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FileKind
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage
import uniffi.min_ffi.KindFilesUsage

/**
 * TASK-813 step 2: "Data and storage" with the files of chats by kind, and
 * the delete sheet with kinds and sides to tick, in both themes at font 1.0
 * and 1.3 on a 360 dp phone, on the numbers of the design's round 3. For
 * the agent's eyes (`build/outputs/roborazzi/813/`); not a golden.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h2200dp")
class StorageByKindShotTest(private val dark: Boolean, private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    private val id get() = (if (dark) "dark" else "light") + "_font$fontScale"

    private fun mib(mib: Long, files: Int) = FilesTally((mib shl 20).toULong(), files.toULong())

    private val kinds = listOf(
        KindFilesUsage(FileKind.PHOTO, received = mib(420, 160), sent = mib(220, 78)),
        KindFilesUsage(FileKind.VIDEO, received = mib(600, 11), sent = mib(120, 3)),
        KindFilesUsage(FileKind.VOICE, received = mib(30, 60), sent = mib(18, 36)),
        KindFilesUsage(FileKind.DOCUMENT, received = mib(70, 30), sent = mib(22, 11)),
        KindFilesUsage(FileKind.OTHER, received = mib(10, 7), sent = mib(2, 2)),
    )

    private val usage = FilesUsage(
        held = mib(1_846, 412),
        pinned = mib(310, 13),
        noted = mib(24, 6),
        received = mib(1_130, 268),
        sent = mib(382, 130),
        partial = mib(120, 2),
        chats = listOf(
            ChatFilesUsage("aa", held = mib(820, 160), pinned = mib(0, 0), received = mib(600, 120), sent = mib(220, 40), kinds = kinds),
            ChatFilesUsage("bb", held = mib(590, 128), pinned = mib(180, 7), received = mib(330, 100), sent = mib(80, 21), kinds = kinds),
            ChatFilesUsage("cc", held = mib(412, 123), pinned = mib(130, 6), received = mib(200, 90), sent = mib(82, 27), kinds = kinds),
        ),
        kinds = kinds,
    )

    private fun shot(name: String, content: @Composable () -> Unit) {
        compose.setContent { WithFontScale(fontScale) { MinTheme(useDarkTheme = dark, content = content) } }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/813/${name}_$id.png")
    }

    @Test
    fun storage_by_kind() = shot("storage") {
        Column(Modifier.background(MaterialTheme.colorScheme.background)) {
            StorageContent(
                read = StorageRead.Read(usage, mib(46, 12)),
                names = mapOf("aa" to "Аня", "bb" to "Семья", "cc" to "Миша"),
                busy = false,
                holdSecs = 30uL * 86_400uL,
                onClear = {},
                onAsk = {},
            )
        }
    }

    @Test
    fun sheet_with_kinds() = shot("sheet") {
        Column(Modifier.background(MaterialTheme.colorScheme.surface).padding(MinSpacing.s12)) {
            ChatFilesDeleteBody(
                DeleteAsk(null, null, kinds, setOf(FileKind.PHOTO, FileKind.VIDEO, FileKind.DOCUMENT, FileKind.OTHER)),
                onDelete = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun sheet_of_one_chat() = shot("sheet_chat") {
        Column(Modifier.background(MaterialTheme.colorScheme.surface).padding(MinSpacing.s12)) {
            ChatFilesDeleteBody(
                DeleteAsk("bb", "Семья", kinds, kinds.map { it.kind }.toSet()),
                onDelete = {},
                onDismiss = {},
            )
        }
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "dark={0} font={1}")
        fun variants(): List<Array<Any>> = listOf(false, true).flatMap { dark -> listOf(1f, 1.3f).map { arrayOf<Any>(dark, it) } }
    }
}
