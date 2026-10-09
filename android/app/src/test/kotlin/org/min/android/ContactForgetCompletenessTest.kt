// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.lang.reflect.Modifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `CONTACT-FORGET-KEY-LIST-HAND-MAINTAINED` — a tripwire on the completeness of "forget
 * contact".
 *
 * The invariant "forget = wipe all traces" was held by a hand-written list: 11
 * key builders and 11 `remove` calls in [ContactStore.forget], matching today and
 * not linked to each other. The next edit that adds a key would leave the
 * "forgotten" contact with a sealed mark linking the dest-hash to metadata,
 * — and nobody would turn red.
 *
 * The link is made mechanical here rather than in production: the list of key builders
 * is taken by **reflection** (private `(String) -> String`), and `forget`
 * is run on a recording fake. A mismatch of the sets = a red test with the
 * name of the missing key.
 *
 * The count is held neither in the name nor in the header (proof barriers, item 4):
 * the expected number is taken by the same instrument as the actual one.
 */
class ContactForgetCompletenessTest {

    private class RecordingPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        val removed = mutableSetOf<String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }

        override fun remove(key: String) {
            removed += key
            map.remove(key)
        }
    }

    /** All private key builders of the contact, taken from the class itself. */
    private fun keyBuilders(cls: Class<*>): List<java.lang.reflect.Method> =
        cls.declaredMethods.filter {
            !it.isSynthetic &&
                Modifier.isPrivate(it.modifiers) &&
                it.parameterCount == 1 &&
                it.parameterTypes[0] == String::class.java &&
                it.returnType == String::class.java
        }

    @Test
    fun forget_removes_every_key_the_class_can_build() {
        val hash = "aabbccddeeff00112233445566778899"
        val builders = keyBuilders(ContactStore::class.java)
        assertTrue(
            "рефлексия не нашла ни одного построителя ключа — сломан сам прибор",
            builders.isNotEmpty(),
        )
        val expected = builders.map { m ->
            m.isAccessible = true
            m.invoke(ContactStore(RecordingPrefs()), hash) as String
        }.toSortedSet()

        val prefs = RecordingPrefs()
        ContactStore(prefs).forget(hash)

        val missed = expected - prefs.removed
        assertTrue(
            "forget() не снимает ключи: $missed (построителей ${expected.size}, " +
                "снято ${prefs.removed.size})",
            missed.isEmpty(),
        )
        assertEquals(
            "forget() снимает ключи, которых класс не строит: ${prefs.removed - expected}",
            expected,
            prefs.removed.toSortedSet(),
        )
    }

    @Test
    fun group_forget_removes_every_key_it_can_build() {
        // GroupStore — the same class of defect: three keys, three `remove`s, the link
        // is manual. The index key is built without an argument and so does not get into the
        // sample; it is checked separately below.
        val gid = "00ff00ff00ff00ff"
        val builders = keyBuilders(GroupStore::class.java)
            // `gid()` is a normalizer, not a key builder: it has no
            // `group.` prefix. We cut by the result, not by the name.
            .filter { m ->
                m.isAccessible = true
                (m.invoke(GroupStore(RecordingPrefs()), gid) as String).startsWith("group.")
            }
        assertTrue("построителей ключей группы не найдено", builders.isNotEmpty())
        val expected = builders.map { m ->
            m.invoke(GroupStore(RecordingPrefs()), gid) as String
        }.toSortedSet()

        val prefs = RecordingPrefs()
        GroupStore(prefs).forget(gid)
        val missed = expected - prefs.removed
        assertTrue("GroupStore.forget() не снимает: $missed", missed.isEmpty())
    }

    @Test
    fun group_forget_also_drops_the_index_entry() {
        // The index is not per-key, but without it the "forgotten" group would remain in the
        // group list of the screen.
        val prefs = RecordingPrefs()
        val store = GroupStore(prefs)
        store.setName("00FF00FF00FF00FF", "Крыша")
        assertEquals(listOf("00ff00ff00ff00ff"), store.allGroupIds())
        store.forget("00ff00ff00ff00ff")
        assertEquals(emptyList<String>(), store.allGroupIds())
    }
}
