// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.security.sealedContactPrefs
import org.min.android.store.PropagationNodeStore
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-930: a removed node went on as the one that keeps my mail, and stood
 * in the list as "found on the network" with nothing to open or remove.
 */
@RunWith(RobolectricTestRunner::class)
class DeleteNodeTest {

    private val goneId = addrHex("9a")
    private val stayingId = addrHex("5e")
    private val gone = "min://node?h=203.0.113.7&p=4242&id=$goneId&n=Kolya"
    private val staying = "min://node?h=203.0.113.8&p=4242&id=$stayingId&n=Olya"

    private val app get() = RuntimeEnvironment.getApplication() as MinApp
    private fun heard() =
        PropagationNodeStore(sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)))

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun phoneWithTwoNodes(mailOn: String): NodeViewModel {
        app.nodeAddresses = listOf(gone, staying)
        app.propagationNodeHex = mailOn
        heard().record(goneId, "node", 0, true, 1_000)
        heard().record(stayingId, "node", 0, true, 1_000)
        val vm = NodeViewModel(app)
        assertEquals("scene", 2, vm.state.value.propagationNodes.size)
        return vm
    }

    @Test
    fun a_deleted_node_keeps_neither_the_mail_nor_a_row() {
        val vm = phoneWithTwoNodes(mailOn = goneId.uppercase())
        vm.deleteNode(gone)
        assertEquals(listOf(staying), app.nodeAddresses)
        assertNull(app.propagationNodeHex)
        assertEquals(listOf(stayingId), vm.state.value.propagationNodes.map { it.destinationHashHex })
        assertEquals("after a restart too", listOf(stayingId), heard().known().map { it.destinationHashHex })
    }

    @Test
    fun the_mail_on_another_node_stays() {
        val vm = phoneWithTwoNodes(mailOn = stayingId)
        vm.deleteNode(gone)
        assertEquals(stayingId, app.propagationNodeHex)
    }
}
