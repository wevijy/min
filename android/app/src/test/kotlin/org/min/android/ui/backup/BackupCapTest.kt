// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `BACKUP-IMPORT-CAP-EXCEEDS-DEVICE-MEMORY` — потолок импорта выводится из
 * кучи, а не из литерала.
 *
 * Литерал-трипвайр здесь намеренный: тест, привязанный к константе по имени,
 * следует за ней и от смены значения не краснеет
 * — он сверяет константу с ней же. Поэтому ожидания
 * записаны числами.
 */
class BackupCapTest {

    private val mib = 1024L * 1024

    @Test
    fun cap_is_an_eighth_of_the_heap_in_the_ordinary_range() {
        // Литералы, не константы: 192 МиБ кучи → 24 МиБ потолка.
        assertEquals(24 * mib, backupCapBytes(192 * mib))
        assertEquals(32 * mib, backupCapBytes(256 * mib))
    }

    @Test
    fun a_fat_heap_does_not_lift_the_cap_past_the_ceiling() {
        assertEquals(64 * mib, backupCapBytes(2048 * mib))
        assertEquals(64 * mib, backupCapBytes(Long.MAX_VALUE / 2))
    }

    @Test
    fun a_thin_heap_does_not_drop_the_cap_below_the_floor() {
        assertEquals(4 * mib, backupCapBytes(16 * mib))
        assertEquals(4 * mib, backupCapBytes(0))
    }

    @Test
    fun the_old_flat_cap_is_no_longer_reachable_on_any_heap() {
        // Ровно тот дефект, который закрывается: 256 МиБ не выдаётся никогда,
        // и на реальных кучах Android потолок ниже самой кучи с запасом.
        val heaps = listOf(64L, 128, 192, 256, 384, 512, 1024, 4096).map { it * mib }
        var considered = 0
        for (heap in heaps) {
            considered++
            val cap = backupCapBytes(heap)
            assertTrue("потолок $cap ≥ 256 МиБ при куче $heap", cap < 256 * mib)
            assertTrue("потолок $cap не оставляет запаса от кучи $heap", cap * 4 <= heap || cap == 4 * mib)
        }
        assertEquals("рассмотрено куч", heaps.size, considered)
    }

    @Test
    fun cap_is_monotone_in_the_heap() {
        var prev = 0L
        var considered = 0
        for (mb in listOf(8L, 16, 32, 64, 128, 256, 512, 1024, 2048)) {
            considered++
            val cap = backupCapBytes(mb * mib)
            assertTrue("потолок упал при росте кучи: $prev → $cap", cap >= prev)
            prev = cap
        }
        assertEquals(9, considered)
    }

    @Test
    fun read_capped_accepts_exactly_the_cap_and_rejects_one_byte_more() {
        val cap = 1024L
        val atCap = ByteArray(cap.toInt()) { 7 }
        val overCap = ByteArray(cap.toInt() + 1) { 7 }
        val read = readCapped(ByteArrayInputStream(atCap), cap)
        assertNotNull("файл ровно по потолку обязан читаться", read)
        assertEquals(cap.toInt(), read!!.size)
        assertNull("файл на байт больше потолка обязан отвергаться", readCapped(ByteArrayInputStream(overCap), cap))
    }

    @Test
    fun read_capped_refuses_a_file_that_would_not_fit_the_heap() {
        // До правки поток в 100 МиБ проходил потолок 256 МиБ и убивал процесс
        // на устройстве с кучей 192 МиБ. Теперь его отвергает сам потолок.
        val cap = backupCapBytes(192 * mib)
        val oversized = object : java.io.InputStream() {
            var left = 100L * mib
            override fun read(): Int = if (left-- > 0) 0 else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (left <= 0) return -1
                val n = minOf(len.toLong(), left).toInt()
                left -= n
                return n
            }
        }
        assertNull(readCapped(oversized, cap))
    }
}
