// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.media.ImageAttachment
import org.min.android.service.NodeViewModel
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

/**
 * TASK-708: "Send original" for a camera photo of megabytes ended in a bare
 * "failed" mark. The node refuses a picture over the inline cap before the
 * queue (`attach_refusal`, `INLINE_ATTACHMENT_OVER_CAP`) with a `Failed`
 * receipt, and the chat turns that receipt into the mark and nothing else.
 * Now the chat refuses such a picture first and says why.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OriginalPhotoSendTest {

    /** JPEG magic, then filler: only the size matters on this path. */
    private fun jpeg(size: Int): ByteArray = ByteArray(size).also {
        it[0] = 0xFF.toByte()
        it[1] = 0xD8.toByte()
        it[2] = 0xFF.toByte()
        it[3] = 0xE0.toByte()
    }

    private fun noticeFor(bytes: ByteArray, isSaved: Boolean): Int? {
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        inlineImageRefusal(bytes, isSaved)?.let(vm::showError)
        return vm.state.value.error
    }

    @Test
    fun an_original_photo_is_sent_or_refused_visibly() {
        // Phone photos: 2–8 MB, typically 3–6 MB; and one byte past the cap.
        val sizes = listOf(ImageAttachment.MAX_INLINE_BYTES + 1, 2 * MB, 3 * MB, 6 * MB, 8 * MB)
        var checked = 0
        for (size in sizes) {
            val original = jpeg(size)
            assertEquals("premise: typed as a JPEG", "jpg", ImageAttachment.typeOf(original))
            assertEquals(
                "an original of $size B to a peer must be refused in words, not end in a bare mark",
                R.string.image_send_over_inline_cap,
                noticeFor(original, isSaved = false),
            )
            checked++
        }
        assertEquals(sizes.size, checked)
    }

    /** Live control: the same path lets a shrunk photo through, up to the cap itself. */
    @Test
    fun a_shrunk_photo_still_goes() {
        for (size in listOf(30 * 1024, 200 * 1024, ImageAttachment.MAX_INLINE_BYTES)) {
            assertNull("a picture of $size B goes", noticeFor(jpeg(size), isSaved = false))
        }
    }

    /** A note in Saved never reaches the wire; the store's larger cap holds it. */
    @Test
    fun an_original_into_saved_is_not_refused() {
        assertNull(noticeFor(jpeg(3 * MB), isSaved = true))
    }

    /** Two copies of one number drift silently: the cap is the LXMF parse cap of one `bin`. */
    @Test
    fun the_inline_cap_is_the_lxmf_parse_cap() {
        val rust = java.io.File("../../crates/min-lxmf/src/consts.rs").readText()
        assertTrue(
            "MAX_INLINE_ATTACHMENT_BYTES no longer is the bin parse cap",
            "pub const MAX_INLINE_ATTACHMENT_BYTES: usize = MAX_BIN_OR_STR_BYTES as usize;" in rust,
        )
        val value = rust.substringAfter("pub(crate) const MAX_BIN_OR_STR_BYTES: u32 = ")
            .substringBefore(";").replace("_", "").trim().toInt()
        assertEquals(value, ImageAttachment.MAX_INLINE_BYTES)
    }

    private companion object {
        const val MB = 1_000_000
    }
}
