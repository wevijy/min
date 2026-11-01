// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/** Reversible non-crypto sealer; a blob without `F:` models a crypto failure. */
private class FakeLockSealer : ValueSealer {
    var seals = 0
    override fun seal(plaintext: String): String {
        seals++
        return "F:$plaintext"
    }
    override fun unseal(blob: String): String? =
        if (blob.startsWith("F:")) blob.removePrefix("F:") else null
}

/** In-memory [LockStore] (in the app: `min_prefs`). */
private class FakeLockStore : LockStore {
    val strings = HashMap<String, String>()
    val bools = HashMap<String, Boolean>()
    val ints = HashMap<String, Int>()
    override fun string(key: String): String? = strings[key]
    override fun bool(key: String): Boolean = bools[key] ?: false
    override fun int(key: String): Int = ints[key] ?: 0
    override fun write(
        strings: Map<String, String?>,
        bools: Map<String, Boolean>,
        ints: Map<String, Int>,
    ): Boolean {
        strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
        this.bools.putAll(bools)
        this.ints.putAll(ints)
        return true
    }
}

/**
 * META-1: the backup/restore path reaches `active_identity` through
 * [LockStore], not through [MinApp.activeIdentity]; without the decorator it
 * would write the name back in the clear.
 */
class SealingLockStoreTest {

    private val key = "active_identity"

    @Test
    fun sealed_key_is_sealed_on_disk_and_read_back() {
        val inner = FakeLockStore()
        val store = SealingLockStore(inner, FakeLockSealer(), setOf(key))
        store.write(strings = mapOf(key to "alice"))
        assertEquals("s1c:F:alice", inner.strings[key])
        assertEquals("alice", store.string(key))
    }

    @Test
    fun other_keys_pass_through() {
        val inner = FakeLockStore()
        val store = SealingLockStore(inner, FakeLockSealer(), setOf(key))
        store.write(strings = mapOf("pin_hash" to "x"), bools = mapOf("b" to true), ints = mapOf("i" to 3))
        assertEquals("x", inner.strings["pin_hash"])
        assertEquals("x", store.string("pin_hash"))
        assertEquals(true, store.bool("b"))
        assertEquals(3, store.int("i"))
    }

    @Test
    fun unsealed_value_reads_as_missing_and_is_left_alone() {
        val inner = FakeLockStore()
        inner.strings[key] = "bob"
        val sealer = FakeLockSealer()
        val store = SealingLockStore(inner, sealer, setOf(key))
        assertNull(store.string(key))
        assertEquals("bob", inner.strings[key])
        assertEquals(0, sealer.seals)
        // Control: a sealed value under the same key reads back.
        store.write(strings = mapOf(key to "bob"))
        assertEquals("bob", store.string(key))
    }

    @Test
    fun null_removes_and_corrupt_reads_null() {
        val inner = FakeLockStore()
        val store = SealingLockStore(inner, FakeLockSealer(), setOf(key))
        store.write(strings = mapOf(key to "alice"))
        store.write(strings = mapOf(key to null))
        assertFalse(inner.strings.containsKey(key))
        inner.strings[key] = "s1c:garbage"
        assertNull(store.string(key))
    }
}
