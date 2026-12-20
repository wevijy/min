// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore
import uniffi.min_ffi.PeerLink

/**
 * TASK-854: the core takes a contact's nearby mark off on a live
 * connection when the neighbour no longer shows the pair (a delete or block
 * on its side). Nearby drops that contact from that link at once; another
 * contact on another link, and the link itself, stay.
 */
@RunWith(RobolectricTestRunner::class)
class ContactNotNearbyReduceTest {

    private val anya = "ab".repeat(16)
    private val misha = "cd".repeat(16)
    private val bleAnya = "ble://" + "11".repeat(16)
    private val bleMisha = "ble://" + "22".repeat(16)

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun nearby(vm: NodeViewModel) = vm.state.value.nearby.map { it.hashHex }.toSet()

    @Test
    fun a_contact_that_no_longer_shows_the_pair_leaves_nearby() {
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        vm.contacts.addContact(anya)
        vm.contacts.addContact(misha)
        vm.reduce(NodeEvent.ContactNearby(peerHashHex = anya, addr = bleAnya, link = PeerLink.BLE))
        vm.reduce(NodeEvent.ContactNearby(peerHashHex = misha, addr = bleMisha, link = PeerLink.BLE))
        assertEquals("control: both are marked", setOf(anya, misha), nearby(vm))

        vm.reduce(NodeEvent.More(NodeEventMore.ContactNotNearby(peerHashHex = anya, addr = bleAnya)))
        assertEquals("the mark is off; the other contact stays", setOf(misha), nearby(vm))

        vm.reduce(NodeEvent.More(NodeEventMore.ContactNotNearby(peerHashHex = misha, addr = bleAnya)))
        assertEquals("another link's mark is not this contact's", setOf(misha), nearby(vm))
    }
}
