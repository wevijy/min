// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore

/**
 * A reversible non-crypto [ValueSealer] for plain JVM (the Keystore is unavailable).
 * The marker `"F:"` models "its own format"; its absence → `null` —
 * a simulation of a crypto failure on a foreign/broken blob.
 */
private class FakeSealer : ValueSealer {
    override fun seal(plaintext: String): String = "F:$plaintext"
    override fun unseal(blob: String): String? =
        if (blob.startsWith("F:")) blob.removePrefix("F:") else null
}

/** The in-memory lower layer (in the app — SharedPreferences). */
private class FakeInnerPrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

/**
 * SEC-1c: the decorator that seals the address book. The crypto primitive
 * (Keystore) is verified on the device; here — the decorator logic and the
 * legacy migration on the [ValueSealer] seam (an honest boundary, as with SEC-1 Tier-2).
 */
class SealingContactPrefsTest {

    @Test
    fun put_seals_on_disk_get_unseals() {
        val inner = FakeInnerPrefs()
        val sealed = SealingContactPrefs(inner, FakeSealer())
        sealed.putString("contact.h", "Alice")
        // On the "disk" — a sentinel + a sealed body, not a bare key-value.
        // (The crypto opacity of the production sealer is proven by the on-device proof;
        // the fake is deliberately reversible.)
        val onDisk = inner.map["contact.h"]!!
        assertTrue(onDisk.startsWith("s1c:"))
        assertEquals("s1c:F:Alice", onDisk)
        // A read transparently returns the source.
        assertEquals("Alice", sealed.getString("contact.h"))
    }

    @Test
    fun unsealed_value_reads_as_missing_and_is_left_alone() {
        val inner = FakeInnerPrefs()
        // A foreign write: plaintext directly, without a sentinel.
        inner.putString("contact.h", "Bob")
        val sealed = SealingContactPrefs(inner, FakeSealer())
        assertNull(sealed.getString("contact.h"))
        assertEquals("Bob", inner.map["contact.h"])
        // Control: a sealed value under the same key reads back.
        sealed.putString("contact.h", "Bob")
        assertEquals("Bob", sealed.getString("contact.h"))
    }

    @Test
    fun corrupt_sealed_value_returns_null_not_throw() {
        val inner = FakeInnerPrefs()
        // The sentinel is there, but the body is not in the FakeSealer format → unseal=null.
        inner.putString("contact.h", "s1c:garbage")
        val sealed = SealingContactPrefs(inner, FakeSealer())
        assertNull(sealed.getString("contact.h")) // treat as missing, no throw
    }

    @Test
    fun missing_key_is_null() {
        val sealed = SealingContactPrefs(FakeInnerPrefs(), FakeSealer())
        assertNull(sealed.getString("contact.absent"))
    }

    @Test
    fun remove_passes_through() {
        val inner = FakeInnerPrefs()
        val sealed = SealingContactPrefs(inner, FakeSealer())
        sealed.putString("contact.h", "Carol")
        sealed.remove("contact.h")
        assertNull(inner.map["contact.h"])
        assertNull(sealed.getString("contact.h"))
    }

    @Test
    fun contactstore_semantics_hold_through_seal_layer() {
        // The existing ContactStore invariants do not break under the decorator.
        val store = ContactStore(SealingContactPrefs(FakeInnerPrefs(), FakeSealer()))
        store.setName("aabbccddeeff00112233445566778899", "  Dave  ")
        assertEquals("Dave", store.nameFor("aabbccddeeff00112233445566778899")) // trim
        store.setName("aabbccddeeff00112233445566778899", null)
        assertNull(store.nameFor("aabbccddeeff00112233445566778899")) // null clears
    }

    @Test
    fun persists_across_new_decorator_same_inner() {
        val inner = FakeInnerPrefs()
        ContactStore(SealingContactPrefs(inner, FakeSealer())).setName("h", "Eve")
        // A new decorator + store over the same lower layer — a simulation of a restart.
        assertEquals("Eve", ContactStore(SealingContactPrefs(inner, FakeSealer())).nameFor("h"))
    }

    /**
     * TASK-190: names are read in composition (every group bubble, member
     * list, dialog) and each read was a Keystore decrypt on the main thread.
     * An unchanged value is opened once; a new write, from this decorator or
     * from another one over the same prefs, is still seen at once.
     */
    @Test
    fun an_unchanged_value_is_unsealed_once() {
        val inner = FakeInnerPrefs()
        val sealer = CountingSealer()
        val reader = SealingContactPrefs(inner, sealer)
        reader.putString("contact.h", "Alice")
        repeat(5) { assertEquals("Alice", reader.getString("contact.h")) }
        assertEquals(1, sealer.unseals)
    }

    @Test
    fun a_write_through_another_decorator_is_seen() {
        val inner = FakeInnerPrefs()
        val sealer = CountingSealer()
        val reader = SealingContactPrefs(inner, sealer)
        val writer = SealingContactPrefs(inner, sealer)
        writer.putString("contact.h", "Alice")
        assertEquals("Alice", reader.getString("contact.h"))
        writer.putString("contact.h", "Alice") // same text, fresh blob (as GCM's IV)
        writer.putString("contact.h", "Bob")
        assertEquals("Bob", reader.getString("contact.h"))
        writer.remove("contact.h")
        assertNull(reader.getString("contact.h"))
    }
}

/** Like the Keystore sealer, every seal yields a fresh blob; counts unseals. */
private class CountingSealer : ValueSealer {
    private var nonce = 0
    var unseals = 0
    override fun seal(plaintext: String): String = "C:${nonce++}:$plaintext"
    override fun unseal(blob: String): String? {
        unseals++
        return blob.split(":", limit = 3).takeIf { it.size == 3 && it[0] == "C" }?.get(2)
    }
}
