// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import android.os.Looper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

/**
 * TASK-190: the phrase step is saved state and survives process death, the
 * phrase in the view model does not — the step came back as an empty grid.
 * The phrase is now read again; when it cannot be, onboarding ends instead.
 *
 * Not covered here: the screen wiring on a real restored process (needs a
 * device), and a successful FFI read (no native library on the JVM).
 */
@RunWith(RobolectricTestRunner::class)
class PhraseRestoreTest {

    @Test
    fun the_phrase_is_read_again_for_the_active_identity() = runBlocking {
        val asked = mutableListOf<String>()
        val phrase = readPhraseAgain("alice") { asked += it; "w1 w2 w3" }
        assertEquals("w1 w2 w3", phrase)
        assertEquals(listOf("alice"), asked)
    }

    @Test
    fun a_failed_read_or_no_identity_gives_no_phrase() = runBlocking {
        assertNull(readPhraseAgain("alice") { error("sealed entropy missing") })
        assertNull(readPhraseAgain(null) { error("must not be asked") })
    }

    @Test
    fun without_a_phrase_to_read_the_view_model_says_it_is_lost() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        assertNull("premise: no active identity", app.activeIdentity)
        val vm = OnboardingViewModel(app)
        vm.restorePhrase()
        val deadline = System.currentTimeMillis() + 5_000
        while (!vm.state.value.phraseLost && System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        assertTrue("phrase step never gave up: ${vm.state.value}", vm.state.value.phraseLost)
        assertNull(vm.state.value.mnemonic)
    }
}
