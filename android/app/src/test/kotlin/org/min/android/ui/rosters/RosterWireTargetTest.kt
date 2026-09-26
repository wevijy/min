// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.addrHex
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo

/**
 * ROSTER-DESTHASH: адрес wire-сигнала roster'а обязан быть тем, который
 * посчитал Rust, и НЕ обязан ничему в ключевом материале.
 *
 * Тест — контрфакт к мёртвому зеркалу `pubkeyHexToDestHashHex`: оно выводило
 * адрес из `memberIdentityHex`, требуя ровно 128 символов, и на живом
 * hybrid-hex молча отдавало `null`. Поэтому каждая проверка прогоняется на
 * ДВУХ формах ключа разной длины: любая попытка снова что-то вычислить в
 * Kotlin даст на них разные ответы и упадёт здесь.
 */
class RosterWireTargetTest {

    private companion object {
        /**
         * Форма, в которой FFI реально отдаёт identity (hybrid: core ‖ ML-DSA
         * pub). Точная длина тесту не важна и намеренно ни с чем не сверяется —
         * важно лишь, что она НЕ равна 128 символам, на которые было
         * рассчитано снятое зеркало.
         */
        const val HYBRID_HEX_LIKE = "ab"
        const val HYBRID_HEX_REPEATS = 1008

        /** Старая (core-64) форма — ровно то, что зеркало умело переваривать. */
        const val CORE_HEX_REPEATS = 64
    }

    private fun member(identityHex: String, destHashHex: String) = RosterMemberInfo(
        memberIdentityHex = identityHex,
        memberDestHashHex = destHashHex,
        role = FfiRosterRole.MEMBER,
        addedAtMs = 0,
    )

    private fun roster(identityHex: String, destHashHex: String) = RosterInfo(
        rosterIdHex = "00112233445566778899aabbccddeeff",
        ownerIdentityHex = identityHex,
        ownerDestHashHex = destHashHex,
        name = "ch",
        policy = FfiRosterPolicy.CHANNEL,
        myRole = FfiRosterRole.MEMBER,
        createdAtMs = 0,
        joinedAtMs = 0,
    )

    @Test
    fun member_wire_target_is_the_address_rust_computed() {
        val dest = addrHex("a1b2c3d4")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        assertEquals(dest, memberWireTarget(member(hybrid, dest)))
    }

    @Test
    fun member_wire_target_does_not_depend_on_identity_material() {
        // Один и тот же адрес при двух разных ключевых блобах: адрес не
        // выводится из ключа на Kotlin-стороне — он приходит готовым.
        val dest = addrHex("a1b2c3d4")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        val core = HYBRID_HEX_LIKE.repeat(CORE_HEX_REPEATS)
        assertEquals(memberWireTarget(member(core, dest)), memberWireTarget(member(hybrid, dest)))
        assertEquals(dest, memberWireTarget(member(core, dest)))
    }

    @Test
    fun owner_wire_target_is_the_address_rust_computed() {
        val dest = addrHex("beef")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        assertEquals(dest, ownerWireTarget(roster(hybrid, dest)))
    }

    @Test
    fun owner_wire_target_does_not_depend_on_identity_material() {
        val dest = addrHex("beef")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        val core = HYBRID_HEX_LIKE.repeat(CORE_HEX_REPEATS)
        assertEquals(ownerWireTarget(roster(core, dest)), ownerWireTarget(roster(hybrid, dest)))
        assertEquals(dest, ownerWireTarget(roster(core, dest)))
    }
}
