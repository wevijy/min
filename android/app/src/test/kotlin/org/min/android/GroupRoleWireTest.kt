// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `KOTLIN-RUST-CONST-DUPLICATES-UNGUARDED` — детектор расхождения байта роли
 * через границу Rust↔Kotlin.
 *
 * `GroupRole.toU8()` ([GroupStore]) — вторая копия `Role::to_u8`
 * (`crates/min-node/src/roles.rs`), и едет она по FFI в `changeGroupRole` и
 * `GroupRolesSnapshot`. Компилятор за FFI-границу не смотрит, а расхождение
 * проявилось бы **не отказом**: `GroupRole.fromU8` fail-safe'ит неизвестный
 * байт в `Member`, то есть владелец группы тихо стал бы участником.
 *
 * Соответствие приезжает из самого Rust-исходника
 * (`BuildConfig.RUST_ROLE_WIRE_BYTES`, парсится в `app/build.gradle.kts`),
 * поэтому третьей копии числа здесь нет — есть сверка двух имеющихся.
 */
class GroupRoleWireTest {

    private fun rustMapping(): Map<String, Int> =
        BuildConfig.RUST_ROLE_WIRE_BYTES
            .split(",")
            .filter { it.isNotBlank() }
            .associate { entry ->
                val (name, byte) = entry.split("=")
                name to byte.toInt()
            }

    @Test
    fun every_rust_variant_maps_to_the_same_byte_in_kotlin() {
        val rust = rustMapping()
        // Мощность против независимого счёта: разобранных пар должно быть
        // столько же, сколько запятых+1 в исходной строке (шаблон мог не
        // взять форму ветки — это «парсер не знает формы», а не «ролей меньше»).
        assertEquals(
            "разобрано пар меньше, чем их в BuildConfig: ${BuildConfig.RUST_ROLE_WIRE_BYTES}",
            BuildConfig.RUST_ROLE_WIRE_BYTES.count { it == ',' } + 1,
            rust.size,
        )
        assertTrue("Rust-стороны не видно вовсе", rust.isNotEmpty())

        var checked = 0
        for ((name, byte) in rust) {
            val role = GroupRole.valueOf(name)
            assertEquals(
                "wire-байт роли $name разошёлся с Rust",
                byte.toUByte(),
                role.toU8(),
            )
            assertEquals("fromU8($byte) обязан вернуть $name", role, GroupRole.fromU8(byte.toUByte()))
            checked++
        }
        assertEquals("проверено ролей", rust.size, checked)
    }

    @Test
    fun the_two_sides_know_the_same_set_of_roles() {
        // Односторонней сверки мало: новая роль в Rust без пары в Kotlin
        // приехала бы как `Member`, новая в Kotlin — уехала бы байтом,
        // которого Rust не знает.
        assertEquals(
            GroupRole.values().map { it.name }.toSortedSet(),
            rustMapping().keys.toSortedSet(),
        )
    }

    @Test
    fun wire_bytes_are_distinct() {
        val bytes = rustMapping().values
        assertEquals("два имени на один байт = неразличимые роли", bytes.size, bytes.toSet().size)
    }
}
