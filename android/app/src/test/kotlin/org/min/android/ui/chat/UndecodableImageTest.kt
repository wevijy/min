// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
 * TASK-554 AC#2: a picked file that is not a picture used to end in
 * silence (`encoded == null -> Unit`); `image_send_undecodable` had no
 * reader. Now the chat hands it to the notice host.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class UndecodableImageTest {

    @Test
    fun undecodableImageShowsNotice() {
        val notAPicture = "just some text, not a picture".toByteArray()
        val encoded = ImageAttachment.recompress(notAPicture)
        assertNull("premise: the bytes do not decode as an image", encoded)

        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        undecodableImageNotice(encoded)?.let(vm::showError)
        assertEquals(R.string.image_send_undecodable, vm.state.value.error)
    }
}
