// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiException

/**
 * TASK-502: a reaction and the reset of a secure session, with no node to
 * take them. The reaction tap returned without a word when the service was
 * not bound, and logged `NotRunning` when it was; the reset closed the
 * desync prompt before the call and logged its refusal. Both now leave a
 * notice in [NodeUiState.error], which the notice host shows (TASK-516).
 *
 * The arm with the service not bound runs here; the `NotRunning` arm is
 * the same notice, chosen by [refusalNotice], checked on its own.
 */
@RunWith(RobolectricTestRunner::class)
class PeerSignalsWithoutNodeTest {

    private class MemoryPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private val app = RuntimeEnvironment.getApplication() as MinApp
    private val state = MutableStateFlow(NodeUiState())
    private val signals = PeerSignals(app, CoroutineScope(Dispatchers.Unconfined), state, ContactStore(MemoryPrefs()))

    @Test
    fun react_with_no_node_is_not_silent() {
        assertNull("premise: the service is not bound", AppContainer.binder.value)
        assertNull("control: no notice before the tap", state.value.error)

        signals.react("ab".repeat(16), 1_700_000_000.0, "👍")

        assertEquals(R.string.err_service_connecting, state.value.error)
    }

    @Test
    fun a_refused_reaction_says_the_network_is_off() {
        assertEquals(
            R.string.err_needs_network,
            refusalNotice(FfiException.NotRunning("node is not running"), R.string.err_reaction_failed),
        )
        assertEquals(
            R.string.err_reaction_failed,
            refusalNotice(FfiException.Store("disk"), R.string.err_reaction_failed),
        )
    }

    @Test
    fun a_reset_with_no_node_does_not_close_the_prompt_silently() {
        assertNull("premise: the service is not bound", AppContainer.binder.value)
        state.value = NodeUiState(desyncPrompt = DesyncInfo("cd".repeat(32), "Boris", 3, 5))

        signals.resetRatchet("cd".repeat(32))

        assertEquals(R.string.err_service_connecting, state.value.error)
    }
}
