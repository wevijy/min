// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakePropagationNodePrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

private const val N1 = "aa11bb22cc33dd44ee55ff667788990011223344aabbccdd"
private const val N2 = "0011223344556677aabbccddeeff00112233445566778899"

class PropagationNodeStoreTest {

    @Test
    fun known_empty_by_default() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        assertTrue(s.known().isEmpty())
    }

    @Test
    fun record_then_known_roundtrip() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        s.record(N1, "min-relay-1", 12, true, 1_000L)
        val known = s.known()
        assertEquals(1, known.size)
        val info = known[0]
        assertEquals(N1, info.destinationHashHex)
        assertEquals("min-relay-1", info.name)
        assertEquals(12, info.stampCost)
        assertTrue(info.enabled)
        assertEquals(1_000L, info.lastSeenMs)
    }

    @Test
    fun record_disabled_node_roundtrips_enabled_false() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        s.record(N1, "min-relay-1", 12, false, 1_000L)
        assertEquals(false, s.known().single().enabled)
    }

    @Test
    fun re_record_overwrites_previous_fields() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        s.record(N1, "old-name", 5, true, 1_000L)
        s.record(N1, "new-name", 20, false, 2_000L)
        val known = s.known()
        // A repeated record must not produce duplicates in the index.
        assertEquals(1, known.size)
        val info = known[0]
        assertEquals("new-name", info.name)
        assertEquals(20, info.stampCost)
        assertEquals(false, info.enabled)
        assertEquals(2_000L, info.lastSeenMs)
    }

    @Test
    fun hash_is_normalized_to_lowercase() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        s.record(N1.uppercase(), "min-relay-1", 1, true, 1L)
        assertEquals(N1, s.known().single().destinationHashHex)
    }

    @Test
    fun multiple_nodes_all_appear_in_known() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        s.record(N1, "a", 1, true, 1L)
        s.record(N2, "b", 2, false, 2L)
        val hashes = s.known().map { it.destinationHashHex }.toSet()
        assertEquals(setOf(N1, N2), hashes)
    }

    @Test
    fun persists_across_new_store_same_prefs() {
        val prefs = FakePropagationNodePrefs()
        PropagationNodeStore(prefs).record(N1, "min-relay-1", 12, true, 1_000L)
        val rehydrated = PropagationNodeStore(prefs).known()
        assertEquals(1, rehydrated.size)
        assertEquals(N1, rehydrated[0].destinationHashHex)
        assertEquals("min-relay-1", rehydrated[0].name)
    }

    @Test
    fun blank_hash_is_ignored() {
        val s = PropagationNodeStore(FakePropagationNodePrefs())
        s.record("   ", "x", 1, true, 1L)
        assertTrue(s.known().isEmpty())
    }

    @Test
    fun a_forgotten_node_comes_back_with_its_next_announce() {
        val prefs = FakePropagationNodePrefs()
        val s = PropagationNodeStore(prefs)
        s.record(N1, "gone", 0, true, 1_000L)
        s.record(N2, "stays", 0, true, 1_000L)
        s.forget(N1.uppercase())
        assertEquals(listOf(N2), s.known().map { it.destinationHashHex })
        assertTrue("nothing of it is left", prefs.map.keys.none { N1 in it })

        s.record(N1, "back", 0, true, 2_000L)
        assertEquals(listOf("stays", "back"), s.known().map { it.name })
    }
}
