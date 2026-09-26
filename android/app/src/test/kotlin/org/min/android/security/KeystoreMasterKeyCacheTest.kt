// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

/**
 * `UI-EVENT-REDUCE-BLOCKS-MAIN-ON-KEYSTORE` — сколько раз мы лезем в
 * `AndroidKeyStore`.
 *
 * Каждый seal/unseal открывал хранилище заново, а редьюсер делает их пачками
 * на главном потоке (`refreshGroups` — 3 на группу, `nameFor()` — до двух на
 * входящее сообщение). Само хранилище в plain-JVM недоступно, поэтому здесь
 * проверяется шов кэша: загрузчик обязан быть позван **один раз на alias**.
 */
class KeystoreMasterKeyCacheTest {

    private fun key(seed: Byte): SecretKey = SecretKeySpec(ByteArray(32) { seed }, "AES")

    /** Каждый тест — свой alias: кэш процесс-глобален по построению. */
    private fun alias(name: String) = "test_${name}_${System.nanoTime()}"

    @Test
    fun repeated_calls_open_the_keystore_once() {
        val a = alias("repeat")
        val loads = AtomicInteger()
        val first = cachedMasterKey(a) { loads.incrementAndGet(); key(1) }
        repeat(19) {
            assertSame("тот же handle, без повторного open", first, cachedMasterKey(a) { loads.incrementAndGet(); key(1) })
        }
        assertEquals("20 обращений — одно открытие хранилища", 1, loads.get())
    }

    @Test
    fun different_aliases_stay_isolated() {
        // Key-isolation по доменам (app-lock / sealed prefs / device-DEK) —
        // осознанная политика, кэш её ломать не имеет права.
        val one = alias("iso_one")
        val two = alias("iso_two")
        val kOne = cachedMasterKey(one) { key(1) }
        val kTwo = cachedMasterKey(two) { key(2) }
        assertEquals(
            "разные alias — разные ключи",
            false,
            kOne.encoded.contentEquals(kTwo.encoded),
        )
        assertSame(kOne, cachedMasterKey(one) { key(9) })
        assertSame(kTwo, cachedMasterKey(two) { key(9) })
    }

    @Test
    fun concurrent_callers_all_get_the_same_handle() {
        // Редьюсер и композиция читают запечатанное с разных потоков.
        val a = alias("race")
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val results = java.util.Collections.synchronizedList(mutableListOf<SecretKey>())
        repeat(threads) {
            pool.submit {
                start.await()
                results.add(cachedMasterKey(a) { key(7) })
            }
        }
        start.countDown()
        pool.shutdown()
        assertEquals(true, pool.awaitTermination(10, TimeUnit.SECONDS))
        assertEquals("рассмотрено потоков", threads, results.size)
        val distinct = results.distinctBy { System.identityHashCode(it) }
        assertEquals("все потоки обязаны получить ОДИН handle", 1, distinct.size)
    }
}
