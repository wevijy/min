// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.lang.reflect.Modifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `CONTACT-FORGET-KEY-LIST-HAND-MAINTAINED` — трипвайр на полноту «забыть
 * контакт».
 *
 * Инвариант «забыть = снести все следы» держался ручным списком: 11
 * key-builder'ов и 11 `remove` в [ContactStore.forget], совпадающих сегодня и
 * ничем не связанных. Следующая правка, добавляющая ключ, оставила бы у
 * «забытого» контакта запечатанную метку, связывающую dest-hash с
 * метаданными, — и никто бы не покраснел.
 *
 * Связь делается механической здесь, а не в проде: перечень key-builder'ов
 * снимается **рефлексией** (приватные `(String) -> String`), а `forget`
 * прогоняется на записывающем фейке. Расхождение множеств = красный тест с
 * именем недостающего ключа.
 *
 * Счёт держится не в имени и не в заголовке (`Барьеры доказательства`, 4):
 * ожидаемое число снимается тем же прибором, что и фактическое.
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

    /** Все приватные построители ключей контакта, снятые с самого класса. */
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
        // GroupStore — тот же класс дефекта: три ключа, три `remove`, связь
        // ручная. Индексный ключ строится без аргумента и потому в выборку не
        // попадает; он проверен отдельно ниже.
        val gid = "00ff00ff00ff00ff"
        val builders = keyBuilders(GroupStore::class.java)
            // `gid()` — нормализатор, а не построитель ключа: у него нет
            // префикса `group.`. Отсекаем по результату, а не по имени.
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
        // Индекс — не per-key, но без него «забытая» группа осталась бы в
        // списке экрана групп.
        val prefs = RecordingPrefs()
        val store = GroupStore(prefs)
        store.setName("00FF00FF00FF00FF", "Крыша")
        assertEquals(listOf("00ff00ff00ff00ff"), store.allGroupIds())
        store.forget("00ff00ff00ff00ff")
        assertEquals(emptyList<String>(), store.allGroupIds())
    }
}
