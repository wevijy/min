// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.media.fullPhotoHash
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore

/**
 * TASK-402: a contact's full photo, once it arrived, is the picture of its
 * avatar over the micro-avatar, and the contact removing it takes it away.
 * (`AvatarReceived` writes the Keystore-sealed prefs, which Robolectric has
 * no Keystore for, so the micro half is checked on the state itself.)
 */
@RunWith(RobolectricTestRunner::class)
class ContactPhotoReduceTest {

    private val peer = "ab".repeat(16)
    private val micro = ByteArray(190) { 1 }
    private val full = ByteArray(12_000) { 2 }

    private fun photo(bytes: ByteArray) =
        NodeEvent.More(NodeEventMore.ContactPhoto(peerHashHex = peer, photo = bytes))

    @Test
    fun the_full_photo_is_drawn_over_the_micro() {
        val both = NodeUiState(peerAvatars = mapOf(peer to micro), peerPhotos = mapOf(peer to full))
        assertArrayEquals(full, both.photoOf(peer))
        assertArrayEquals("control: the micro without a full photo", micro, both.copy(peerPhotos = emptyMap()).photoOf(peer))
        assertNull("nobody else's", both.photoOf("cd".repeat(16)))
    }

    @Test
    fun a_contact_photo_arrives_and_goes() {
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        assertNull("control: no picture yet", vm.state.value.photoOf(peer))
        vm.reduce(photo(full))
        assertArrayEquals("the full photo is shown", full, vm.state.value.photoOf(peer))
        vm.reduce(photo(ByteArray(0)))
        assertNull("removed: no full photo any more", vm.state.value.photoOf(peer))
    }

    private fun large(version: ByteArray, bytes: ByteArray) =
        NodeEvent.More(NodeEventMore.ContactPhotoLarge(peerHashHex = peer, version = version, photo = bytes))

    /**
     * TASK-830: the large photo is kept for the full photo it was cut with;
     * one of another version is dropped, and a new full photo takes the old
     * large one away.
     */
    @Test
    fun a_large_photo_is_kept_only_beside_its_full_photo() {
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        val big = ByteArray(90_000) { 3 }
        vm.reduce(photo(full))
        vm.reduce(large(fullPhotoHash(ByteArray(5)), big))
        assertNull("another version is dropped", vm.state.value.peerLargePhotos[peer])
        vm.reduce(large(fullPhotoHash(full), big))
        assertArrayEquals("its own version is kept", big, vm.state.value.peerLargePhotos[peer])
        vm.reduce(photo(ByteArray(12_000) { 4 }))
        assertNull("a new full photo takes the old large one away", vm.state.value.peerLargePhotos[peer])
    }
}
