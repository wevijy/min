// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.CacheClear
import org.min.android.service.ClearRequest
import org.min.android.service.StorageRead
import org.min.android.service.kindsWithFiles
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FileKind
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage
import uniffi.min_ffi.KindFilesUsage

/**
 * TASK-813 step 2, the screen's wiring: the clear each control of "Data
 * and storage" asks for. "Clear cache" asks for the cache and nothing of
 * the chats (the gap step 1 left: no test read that line); the kinds
 * ticked on the screen open the sheet ticked the same; and the sheet runs
 * the clear of the kinds and sides ticked in it, in its chat.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w360dp-h800dp")
class StorageByKindTest {

    @get:Rule
    val compose = createComposeRule()

    private fun t(bytes: Long, files: Int) = FilesTally(bytes.toULong(), files.toULong())

    private val zero = t(0, 0)

    /** Every kind but video, each size distinct; voice only received. */
    private val kinds = listOf(
        KindFilesUsage(FileKind.PHOTO, received = t(1_000, 2), sent = t(200, 1)),
        KindFilesUsage(FileKind.VIDEO, received = zero, sent = zero),
        KindFilesUsage(FileKind.VOICE, received = t(30, 3), sent = zero),
        KindFilesUsage(FileKind.DOCUMENT, received = t(4_000, 1), sent = t(500, 1)),
        KindFilesUsage(FileKind.OTHER, received = t(60, 1), sent = t(7, 1)),
    )

    private val usage = FilesUsage(
        held = t(5_797, 11),
        pinned = zero,
        noted = zero,
        received = t(5_090, 7),
        sent = t(707, 3),
        partial = t(4_321, 1),
        chats = listOf(
            ChatFilesUsage("aa", held = t(5_797, 11), pinned = zero, received = t(5_090, 7), sent = t(707, 3), kinds = kinds),
        ),
        kinds = kinds,
    )

    private fun screen(onClear: (ClearRequest) -> Unit = {}, onAsk: (DeleteAsk) -> Unit = {}) {
        compose.setContent {
            // In a scrolling column, as on the screen: alone, the groups would lie on each other.
            MinTheme(useDarkTheme = false) {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    StorageContent(
                        read = StorageRead.Read(usage, t(46, 2)),
                        names = mapOf("aa" to "Аня"),
                        busy = false,
                        holdSecs = 0uL,
                        onClear = onClear,
                        onAsk = onAsk,
                    )
                }
            }
        }
    }

    private fun tap(tag: String) = compose.onNodeWithTag(tag, useUnmergedTree = true).performScrollTo().performClick()

    /** The gap from step 1: the cache button asks for the cache, in every chat, of no kind. */
    @Test
    fun the_cache_button_asks_for_the_cache() {
        val asked = mutableListOf<ClearRequest>()
        screen(onClear = { asked += it })

        compose.onNodeWithTag("setting:${Setting.CLEAR_CACHE.name}").performScrollTo().assertIsEnabled()
        tap("setting:${Setting.CLEAR_CACHE.name}")

        assertEquals(listOf(ClearRequest(FilesClearScope.CACHE, kinds = null, peerHashHex = null)), asked)
        assertEquals("the same as the named request", listOf(CacheClear), asked)
    }

    /**
     * The kinds with files are listed, every one ticked at first; unticking
     * voice opens the sheet without it, and a kind with no files (video)
     * is not offered.
     */
    @Test
    fun the_kinds_ticked_open_the_sheet() {
        val asks = mutableListOf<DeleteAsk>()
        screen(onAsk = { asks += it })

        tap(kindTag(FileKind.VOICE))
        tap("setting:${Setting.DELETE_CHAT_FILES.name}")

        val listed = listOf(FileKind.PHOTO, FileKind.VOICE, FileKind.DOCUMENT, FileKind.OTHER)
        assertEquals(1, asks.size)
        assertEquals(null, asks[0].peerHashHex)
        assertEquals(listed, asks[0].kinds.map { it.kind })
        assertEquals(setOf(FileKind.PHOTO, FileKind.DOCUMENT, FileKind.OTHER), asks[0].ticked)
        assertEquals("no row for video", 0, compose.onAllNodes(hasTestTag(kindTag(FileKind.VIDEO))).fetchSemanticsNodes().size)
    }

    /**
     * The sheet of one chat runs the clear of the kinds and the sides still
     * ticked in it: photo unticked, sent unticked — the received documents,
     * voice and other of that chat.
     */
    @Test
    fun the_sheet_clears_the_kinds_and_sides_ticked() {
        val asked = mutableListOf<ClearRequest>()
        // Ticked as the screen hands it over, video too; the sheet lists no video.
        val ask = DeleteAsk("aa", "Аня", kindsWithFiles(kinds), kinds.map { it.kind }.toSet())
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    ChatFilesDeleteBody(ask, onDelete = { asked += it }, onDismiss = {})
                }
            }
        }

        tap(kindTag(FileKind.PHOTO))
        tap(DELETE_SHEET_SENT_TAG)
        tap(DELETE_SHEET_CONFIRM_TAG)

        val left = listOf(FileKind.VOICE, FileKind.DOCUMENT, FileKind.OTHER)
        assertEquals(listOf(ClearRequest(FilesClearScope.RECEIVED, kinds = left, peerHashHex = "aa")), asked)
    }
}
