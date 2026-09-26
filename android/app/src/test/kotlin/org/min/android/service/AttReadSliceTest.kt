// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * `BLE-GATT-READ-IGNORES-OFFSET` — арифметика ATT READ_BLOB.
 *
 * Обработчик `onCharacteristicReadRequest` отдавал ВЕСЬ буфер на любой
 * `offset`, то есть на дочитывание длинного значения клиент получал снова
 * начало. Сам колбэк тянет BLE-стэк, поэтому здесь проверяется вынесенная
 * из него функция сдвига.
 */
class AttReadSliceTest {

    private val value = byteArrayOf(1, 2, 3, 4, 5)

    @Test
    fun zero_offset_returns_the_whole_value() {
        assertArrayEquals(value, attReadSlice(value, 0))
    }

    @Test
    fun blob_read_continues_from_the_offset_not_from_the_start() {
        // Ровно этот случай и был сломан: раньше ответ был `1,2,3,4,5`.
        assertArrayEquals(byteArrayOf(3, 4, 5), attReadSlice(value, 2))
        assertArrayEquals(byteArrayOf(5), attReadSlice(value, 4))
    }

    @Test
    fun offset_at_the_end_is_a_legal_empty_tail() {
        // ATT: сдвиг, равный длине, — корректное «больше ничего нет».
        assertArrayEquals(ByteArray(0), attReadSlice(value, value.size))
    }

    @Test
    fun offset_past_the_end_or_negative_is_invalid_not_empty() {
        // Различаем «конец значения» и «неверный сдвиг»: второе обязано
        // приехать клиенту как GATT_INVALID_OFFSET.
        assertNull(attReadSlice(value, value.size + 1))
        assertNull(attReadSlice(value, -1))
    }

    @Test
    fun empty_value_has_only_the_zero_offset() {
        assertArrayEquals(ByteArray(0), attReadSlice(ByteArray(0), 0))
        assertNull(attReadSlice(ByteArray(0), 1))
    }
}
