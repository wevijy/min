// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.ContentValues
import android.provider.MediaStore
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.io.File

/**
 * TASK-443 (decided 2026-11-03): "Delete all data" may also erase `Download/Min`,
 * where "Share" leaves plain copies. Only the copies Min wrote there go:
 * another folder of Downloads, and a file another app put in `Download/Min`,
 * stay.
 */
@RunWith(RobolectricTestRunner::class)
class MinDownloadsTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val app = RuntimeEnvironment.getApplication()
    private val media: FakeMediaStore = Robolectric.setupContentProvider(FakeMediaStore::class.java, MediaStore.AUTHORITY)

    private fun item(name: String) = ExportItem(name, "video/mp4", 3) { _, len -> ByteArray(len) }

    @Test
    fun eraseRemovesOnlyMinCopiesInDownloadsMin() = runBlocking {
        MinDownloads.copy(app.contentResolver, item("a.mp4"))
        MinDownloads.copy(app.contentResolver, item("b.mp4"))
        // Min's own file in another folder of Downloads.
        app.contentResolver.insert(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            ContentValues().apply {
                put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/Other")
                put(MediaStore.MediaColumns.DISPLAY_NAME, "keep.txt")
            },
        )
        media.putForeign("Download/Min/", "theirs.mp4", owner = "org.example.other")
        media.putForeign("Download/Min/", "orphan.mp4", owner = null)
        assertEquals(5, media.rows.size)

        val erased = MinDownloads.eraseOwn(app.contentResolver, app.packageName)

        assertEquals("both copies Min wrote in Download/Min", 2, erased)
        assertEquals(
            listOf("keep.txt", "theirs.mp4", "orphan.mp4"),
            media.rows.values.map { it.string(MediaStore.MediaColumns.DISPLAY_NAME) },
        )
    }

    /** TASK-879: the dialog promises the folder, not only the files in it. */
    @Test
    fun anEmptyDownloadsFolderGoesAndOneWithFilesStays() {
        val dir = tmp.newFolder("Min")
        val foreign = File(dir, "theirs.mp4").apply { writeText("x") }

        assertFalse("a file that is not Min's is left", MinDownloads.removeFolder(dir))
        assertTrue("and is not touched", foreign.exists())

        foreign.delete()
        assertTrue("an empty folder goes", MinDownloads.removeFolder(dir))
        assertFalse(dir.exists())
        assertTrue("no folder at all is the same as gone", MinDownloads.removeFolder(dir))
    }
}
