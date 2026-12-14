// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.provider.MediaStore
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.FileProxyProvider
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-641 (10, the rest), the security review of `263920230`: a received
 * file keeps the type its sender stated (`min-lxmf` `mime_ok` takes any
 * `kind/sub`), so an app sent as `photo.jpg` with the APK type reaches every
 * way a file leaves Min with that type: "Open" (the provider's `getType`),
 * "Share" (the intent and the copy in Downloads) and "Save to Downloads"
 * (the MediaStore row). None may publish the APK type for a name that is not
 * `.apk`, or the system installer takes the file. A named `.apk` and a plain
 * video keep their types: the control.
 */
@RunWith(RobolectricTestRunner::class)
class DisguisedApkHandOutTest {

    private val app = RuntimeEnvironment.getApplication()
    private val media: FakeMediaStore = Robolectric.setupContentProvider(FakeMediaStore::class.java, MediaStore.AUTHORITY)

    init {
        Robolectric.setupContentProvider(FileProxyProvider::class.java, "${app.packageName}.files")
    }

    @After
    fun forget() = FileProxyProvider.forgetAll()

    private fun item(name: String, mime: String) = ExportItem(name, mime, 3) { _, len -> ByteArray(len) }

    private val disguised = item("photo.jpg", APK_MIME)
    private val controls = listOf(item("Yasno-1.12.apk", APK_MIME) to APK_MIME, item("clip.mp4", "video/mp4") to "video/mp4")

    private fun savedType(name: String) = media.rows.values
        .single { it.string(MediaStore.MediaColumns.DISPLAY_NAME) == name }
        .string(MediaStore.MediaColumns.MIME_TYPE)

    @Test
    fun open_publishes_no_apk_type_for_another_name() {
        val type = { e: ExportItem -> app.contentResolver.getType(FileProxyProvider.uriFor(app, e)) }
        assertEquals("getType of photo.jpg", OCTET, type(disguised))
        controls.forEach { (e, want) -> assertEquals("control ${e.name}", want, type(e)) }
    }

    @Test
    fun share_sends_no_apk_type_for_another_name() = runBlocking {
        val share = { e: ExportItem -> runBlocking { plainShareIntent(e) { MinDownloads.copy(app.contentResolver, it) } } }
        assertEquals("the intent's type", OCTET, share(disguised)?.type)
        assertEquals("the copy's type in Downloads", OCTET, savedType("photo.jpg"))
        controls.forEach { (e, want) ->
            assertEquals("control ${e.name}", want, share(e)?.type)
            assertEquals("control ${e.name} copy", want, savedType(e.name))
        }
    }

    @Test
    fun save_writes_no_apk_type_for_another_name() = runBlocking {
        MinDownloads.copy(app.contentResolver, disguised)
        assertEquals("the saved row's type", OCTET, savedType("photo.jpg"))
        controls.forEach { (e, want) ->
            MinDownloads.copy(app.contentResolver, e)
            assertEquals("control ${e.name}", want, savedType(e.name))
        }
    }

    private companion object {
        const val OCTET = "application/octet-stream"
    }
}
