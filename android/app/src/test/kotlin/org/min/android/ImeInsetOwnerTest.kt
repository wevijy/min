// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-190 P1: on API 35 the keyboard covered the message field.
 *
 * Measured on the emulator (API 35, 1080x2400) before the fix: with the
 * keyboard open the field sat at y 1478..1625 while the keyboard began at
 * y 1499, and the screen header had left the screen (bounds `[0,0][0,0]`) —
 * the system was panning the window. `enableEdgeToEdge()` stops the window
 * from being resized for the keyboard, so the IME inset reaches the content
 * only as an inset; the root excluded it (`safeDrawing.exclude(ime)`) on the
 * belief that the window resized, and nothing applied it at all.
 *
 * The rule, in three parts:
 * - the manifest asks for `adjustResize`, so the system delivers the IME
 *   inset instead of panning the window;
 * - the root of `MainActivity` applies `safeDrawing` including the IME —
 *   exactly one owner of the keyboard inset;
 * - no screen adds an inset of its own (`imePadding`, `safeDrawingPadding`,
 *   `navigationBarsPadding`, `windowInsetsPadding`): a second owner is the
 *   double inset of FT-net bug-3 (an empty strip above the keyboard).
 *
 * What this test does not see: the pixels. The device measurement is in the
 * TASK-190 notes; this test keeps the shape that produced it.
 */
class ImeInsetOwnerTest {

    private fun manifestText(): String {
        val candidates = listOf(File("src/main"), File("app/src/main"), File("android/app/src/main"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("no src/main (cwd=${File(".").absolutePath}) — instrument broken", root != null)
        val manifest = File(root, "AndroidManifest.xml")
        assertTrue("no ${manifest.path}", manifest.isFile)
        return manifest.readText()
    }

    @Test
    fun main_activity_asks_for_adjust_resize() {
        val text = manifestText()
        val start = text.indexOf("""android:name=".MainActivity"""")
        assertTrue("no MainActivity in the manifest", start >= 0)
        val tagEnd = text.indexOf('>', start)
        val tag = text.substring(start, tagEnd)
        assertTrue(
            "MainActivity has no android:windowSoftInputMode=\"adjustResize\": " +
                "under edge-to-edge the system pans the window and the keyboard covers the field",
            tag.contains("""android:windowSoftInputMode="adjustResize""""),
        )
    }

    @Test
    fun the_root_owns_the_keyboard_inset() {
        val masked = MainSourceTree.masked(MainSourceTree.file("MainActivity.kt").readText())
        assertTrue(
            "MainActivity root no longer pads by WindowInsets.safeDrawing — instrument looks at the wrong shape",
            masked.contains("WindowInsets.safeDrawing"),
        )
        assertTrue(
            "the root excludes the IME from its inset: nothing else applies it, the keyboard covers the field",
            !masked.contains("exclude(WindowInsets.ime)"),
        )
    }

    /**
     * TASK-415: the media viewer is a dialog, a window of its own, laid out
     * edge to edge under hidden system bars (`decorFitsSystemWindows =
     * false`). MainActivity's root does not reach that window, so its panels
     * own its insets — one owner per window, as above.
     */
    private val ownWindowFiles = setOf(
        "ui/chat/ImageViewerDialog.kt",
        "ui/chat/VideoPlayerDialog.kt",
        "ui/chat/MediaViewerChrome.kt",
        // TASK-691: the photo preview, its own edge-to-edge window with a caption field.
        "ui/chat/PhotoSendPreview.kt",
        // TASK-806: every bottom sheet is a window of its own, which Material lays
        // out edge to edge; MinSheet keeps it under the status bar and gives its
        // content the bottom inset — the sheet window's one owner.
        "ui/components/MinSheet.kt",
        // TASK-402: the crop screen of the profile photo, an edge-to-edge dialog.
        "ui/identity/PhotoCropScreen.kt",
    )

    @Test
    fun the_exception_holds_only_for_edge_to_edge_dialogs() {
        for (
            path in listOf(
                "ui/chat/ImageViewerDialog.kt",
                "ui/chat/VideoPlayerDialog.kt",
                "ui/chat/PhotoSendPreview.kt",
                "ui/identity/PhotoCropScreen.kt",
            )
        ) {
            val masked = MainSourceTree.masked(MainSourceTree.file(path).readText())
            assertTrue(
                "$path no longer opens an edge-to-edge dialog — its insets are the root's again",
                masked.contains("decorFitsSystemWindows = false"),
            )
        }
    }

    @Test
    fun no_screen_adds_an_inset_of_its_own() {
        val screens = MainSourceTree.files().filter {
            val path = MainSourceTree.relative(it)
            path.startsWith("ui") && path !in ownWindowFiles
        }
        // Counter of what was read: zero files reads as "instrument broken".
        assertTrue("no ui/** sources found", screens.size > 10)
        val inset = Regex("""\.(imePadding|safeDrawingPadding|navigationBarsPadding|windowInsetsPadding)\s*\(""")
        val offenders = screens.flatMap { file ->
            val text = file.readText()
            inset.findAll(MainSourceTree.masked(text)).map {
                "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, it.range.first)} ${it.groupValues[1]}"
            }.toList()
        }
        assertEquals(
            "a screen applies an inset the root already owns — double inset (scanned ${screens.size} files)",
            emptyList<String>(),
            offenders,
        )
    }
}
