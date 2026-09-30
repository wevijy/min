// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Обратимый не-крипто [ValueSealer] для plain-JVM (Keystore недоступен).
 * Маркер `"F:"` моделирует «свой формат»; его отсутствие → `null` —
 * имитация крипто-провала на чужом/битом blob.
 */
private class FakeSealer : ValueSealer {
    override fun seal(plaintext: String): String = "F:$plaintext"
    override fun unseal(blob: String): String? =
        if (blob.startsWith("F:")) blob.removePrefix("F:") else null
}

/** In-memory нижний слой (в app — SharedPreferences). */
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
 * SEC-1c: декоратор запечатывания адресной книги. Крипто-примитив
 * (Keystore) верифицируется on-device; здесь — decorator-логика и
 * legacy-миграция на [ValueSealer]-шве (честная граница, как SEC-1 Tier-2).
 */
class SealingContactPrefsTest {

    @Test
    fun put_seals_on_disk_get_unseals() {
        val inner = FakeInnerPrefs()
        val sealed = SealingContactPrefs(inner, FakeSealer())
        sealed.putString("contact.h", "Alice")
        // На «диске» — sentinel + запечатанный body, не голый ключ-value.
        // (Крипто-непрозрачность боевого sealer доказывает on-device proof,
        // fake обратим намеренно.)
        val onDisk = inner.map["contact.h"]!!
        assertTrue(onDisk.startsWith("s1c:"))
        assertEquals("s1c:F:Alice", onDisk)
        // Чтение прозрачно возвращает исходник.
        assertEquals("Alice", sealed.getString("contact.h"))
    }

    @Test
    fun legacy_plaintext_is_migrated_on_read() {
        val inner = FakeInnerPrefs()
        // Имитация записи ДО SEC-1c: plaintext напрямую, без sentinel.
        inner.putString("contact.h", "Bob")
        val sealed = SealingContactPrefs(inner, FakeSealer())
        // Первое чтение: отдаёт исходник И переписывает запечатанным.
        assertEquals("Bob", sealed.getString("contact.h"))
        assertEquals("s1c:F:Bob", inner.map["contact.h"])
        // Повторное чтение идёт уже по sealed-пути — тот же результат.
        assertEquals("Bob", sealed.getString("contact.h"))
    }

    @Test
    fun corrupt_sealed_value_returns_null_not_throw() {
        val inner = FakeInnerPrefs()
        // Sentinel есть, но body не в формате FakeSealer → unseal=null.
        inner.putString("contact.h", "s1c:garbage")
        val sealed = SealingContactPrefs(inner, FakeSealer())
        assertNull(sealed.getString("contact.h")) // treat-missing, без throw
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
        // Существующие ContactStore-инварианты не ломаются под декоратором.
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
        // Новый декоратор+стор над тем же нижним слоем — имитация рестарта.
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
