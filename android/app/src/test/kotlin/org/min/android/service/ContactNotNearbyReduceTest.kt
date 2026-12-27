// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.di.AppContainer
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.store.ContactStore
import org.min.android.security.sealedContactPrefs
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi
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

    /**
     * TASK-896: Back closes the screen and its model (Android 11), the service
     * and the links stay. The core told of the contact once, to the model that
     * is gone; the new one takes the mark from the service.
     */
    @Test
    fun a_reopened_screen_shows_the_contact_still_nearby() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val peers = LivePeers()
        val told = NodeEvent.ContactNearby(peerHashHex = anya, addr = bleAnya, link = PeerLink.BLE)
        val before = NodeViewModel(app)
        ShadowLooper.idleMainLooper()
        before.contacts.addContact(anya)
        peers.onEvent(told)
        before.reduce(told)
        assertEquals("control: the first screen", setOf(anya), nearby(before))

        val reopened = NodeViewModel(app)
        AppContainer.setBinder(
            MinBinder(
                nodeApi = NodeApi(NoHandle),
                events = MutableSharedFlow(),
                transportError = MutableSharedFlow(),
                peers = peers.flow,
                nodeDowns = peers.nodeDowns,
                contentLost = MutableStateFlow(0),
                toldNow = peers::told,
                service = MinService(),
            ),
        )
        try {
            ShadowLooper.idleMainLooper()
            assertEquals(setOf(anya), nearby(reopened))
        } finally {
            AppContainer.setBinder(null)
        }
    }

    /**
     * TASK-860: whoever took this phone's card is marked by the core while it
     * is still a request, and the mark is told once. It is not shown then
     * (control), and shows with the acceptance, under the name known by then
     * and not the address it was marked with.
     */
    @Test
    fun a_request_marked_nearby_shows_once_it_is_a_contact() {
        val requests = AppContainer.requests
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        try {
            requests.onEvent(NodeEvent.ContactRequest(anya))
            vm.reduce(NodeEvent.ContactNearby(peerHashHex = anya, addr = bleAnya, link = PeerLink.BLE))
            ShadowLooper.idleMainLooper()
            assertEquals("control: a request is not shown nearby", emptySet<String>(), nearby(vm))

            vm.reduce(NodeEvent.ProfileReceived(anya, "Аня", "", 1_000))
            vm.contacts.addContact(anya)
            requests.settle(anya)
            ShadowLooper.idleMainLooper()
            assertEquals(listOf(anya to "Аня"), vm.state.value.nearby.map { it.hashHex to it.name })
        } finally {
            requests.settle(anya)
        }
    }

    /**
     * TASK-873: the service keeps a profile before the screens hear of it, so
     * the screens' own keeping finds nothing new. The request shows the name
     * all the same, and not only after some later event.
     */
    @Test
    fun a_request_shows_the_name_the_service_kept_first() {
        val requests = AppContainer.requests
        val app = RuntimeEnvironment.getApplication() as MinApp
        val prefs = app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        val serviceBook = ContactStore(sealedContactPrefs(prefs))
        val vm = NodeViewModel(app)
        ShadowLooper.idleMainLooper()
        try {
            requests.onEvent(NodeEvent.ContactRequest(misha))
            ShadowLooper.idleMainLooper()
            fun shown() = vm.state.value.requests.map { it.name }
            assertEquals("control: the request is shown, unnamed", 1, shown().size)
            assertFalse("Миша" in shown())

            val profile = NodeEvent.ProfileReceived(misha, "Миша", "", 1_000)
            assertTrue("the service", keepPeerProfile(serviceBook, profile))
            vm.reduce(profile)
            assertEquals(listOf("Миша"), shown())
        } finally {
            requests.settle(misha)
        }
    }
}
