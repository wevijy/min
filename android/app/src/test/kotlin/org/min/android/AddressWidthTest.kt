// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * WIDTH-DRIFT S2 (FFI-CONST-SYNC) — детектор расхождения ширины адреса через
 * границу Rust↔Kotlin.
 *
 * Kotlin-компилятор ширину проверить не может: `min-identity::ADDRESS_LEN`
 * лежит за FFI-границей. Прод-код от неё уже производен
 * (`BuildConfig.RUST_ADDRESS_LEN` → [AddressWidth]), поэтому сам по себе он
 * при смене ширины не сломается — он молча поедет. Молча — плохо: ширина
 * адреса не настройка, а соглашение всех участников сети, её смена = hard
 * cutover (совместимость с уже разосланными QR/визитками, ёмкость QR,
 * формат safety-number, хранимая адресная книга). Поэтому здесь стоит
 * tripwire: **ширина, под которую Kotlin-сторона реально проверена**.
 *
 * Разъехалось ⇒ этот тест красный. Что делать: пройти по потребителям
 * [AddressWidth] (`ContactHash`, `NodeConfig`, `SafetyNumber`,
 * `MinService.parseBleUrlId`, `BleRadioManager`, `BleChallengeStateMachine`),
 * убедиться, что ширина везде производна и cutover продуман, и только тогда
 * поднять число ниже.
 */
class AddressWidthTest {

    /**
     * Ширина адреса (байт), под которую Kotlin-сторона проверена.
     * Поднимается ВРУЧНУЮ и только вместе с ревью cutover'а — см. KDoc класса.
     */
    private val reviewedAddressBytes = 24

    @Test
    fun rust_address_len_matches_the_width_kotlin_was_reviewed_for() {
        assertEquals(
            "Ширина адреса в Rust (min-identity::ADDRESS_LEN = " +
                "${BuildConfig.RUST_ADDRESS_LEN}) разошлась с той, под которую " +
                "проверена Kotlin-сторона ($reviewedAddressBytes). Это hard " +
                "cutover, а не настройка: пройди потребителей AddressWidth и " +
                "подними reviewedAddressBytes осознанно.",
            reviewedAddressBytes,
            BuildConfig.RUST_ADDRESS_LEN,
        )
    }

    @Test
    fun address_width_is_derived_from_rust_not_hardcoded() {
        assertEquals(BuildConfig.RUST_ADDRESS_LEN, AddressWidth.BYTES)
        assertEquals(AddressWidth.BYTES * 2, AddressWidth.HEX_CHARS)
    }

    @Test
    fun address_is_wider_than_rns_truncated_hash() {
        // Зеркало compile-time инварианта min-identity (ADDRESS_LEN >
        // TRUNCATED_HASH_LEN): пока ширины разные, адрес нельзя перепутать с
        // msg_hash/packet_hash/link_id, которые остаются 16-байтовыми.
        assertTrue(
            "адрес (${AddressWidth.BYTES}B) обязан быть шире RNS truncated_hash (16B)",
            AddressWidth.BYTES > 16,
        )
    }

    @Test
    fun generated_test_addresses_have_the_current_width() {
        assertEquals(AddressWidth.HEX_CHARS, addrHex().length)
        assertEquals(AddressWidth.HEX_CHARS, addrHex("AABBCCDDEEFF00112233445566778899").length)
        // Grouped-форма IdentityScreen проходит нормализацию без потерь.
        assertEquals(addrHex(), ContactHash.normalize(addrHexGrouped()))
    }
}
