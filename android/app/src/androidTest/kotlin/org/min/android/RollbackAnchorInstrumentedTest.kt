// SPDX-License-Identifier: Apache-2.0
package org.min.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File as JFile
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.security.AnchorFile
import org.min.android.security.AnchorVerdict
import org.min.android.security.KeystoreAnchorKeys
import org.min.android.security.NodeAnchorFile
import org.min.android.security.RollbackAnchor
import uniffi.min_ffi.NodeApi

/**
 * TASK-177 on-device: the anchor's Keystore half is real here — keys are
 * created, listed back by alias and deleted in `AndroidKeyStore`, which the
 * plain-JVM test fakes. The first arm keeps the file half a fake; the second
 * runs it through FFI on a real `messages.db`, as the service does.
 */
@RunWith(AndroidJUnit4::class)
class RollbackAnchorInstrumentedTest {

    private val identity = "anchor_test_${System.nanoTime()}"
    private val keys = KeystoreAnchorKeys(identity, "test${System.nanoTime()}")

    private class File : AnchorFile {
        var generation = 0L
        var forgets = 0
        override fun generation(): Long = generation
        override fun record(generation: Long) {
            this.generation = generation
        }
        override suspend fun forgetRolledBack() {
            forgets++
        }
    }

    private val dir = JFile(
        InstrumentationRegistry.getInstrumentation().targetContext.cacheDir,
        "anchor-${System.nanoTime()}",
    ).apply { mkdirs() }

    @After
    fun dropKeys() {
        keys.held().forEach(keys::delete)
        dir.deleteRecursively()
    }

    @Test
    fun a_file_put_back_behind_the_keystore_reads_as_rolled_back() = runBlocking {
        val file = File()
        assertEquals(AnchorVerdict.UNANCHORED, RollbackAnchor.check(file, keys))
        assertEquals(setOf(1L), keys.held())
        val copy = file.generation

        assertEquals(AnchorVerdict.INTACT, RollbackAnchor.check(file, keys))
        assertEquals("the old key is gone", setOf(2L), keys.held())

        file.generation = copy
        assertEquals(AnchorVerdict.ROLLED_BACK, RollbackAnchor.check(file, keys))
        assertEquals(1, file.forgets)
        assertEquals(setOf(3L), keys.held())
        assertEquals(3L, file.generation)
    }

    @Test
    fun the_file_half_through_ffi_moves_and_reads_a_rollback() = runBlocking {
        val api = NodeApi(dir.absolutePath, ByteArray(32) { (it * 3 + 7).toByte() })
        api.identityCreate(identity, false)
        val file = NodeAnchorFile(api, identity)

        assertEquals(AnchorVerdict.UNANCHORED, RollbackAnchor.check(file, keys))
        assertEquals(AnchorVerdict.INTACT, RollbackAnchor.check(file, keys))
        assertEquals(2L, file.generation())

        // An old copy of the file carries the old number.
        api.setRollbackAnchor(identity, 1uL)
        assertEquals(AnchorVerdict.ROLLED_BACK, RollbackAnchor.check(file, keys))
        assertEquals(setOf(3L), keys.held())
        assertEquals(3L, file.generation())
    }
}
