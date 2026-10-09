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
 * `UI-EVENT-REDUCE-BLOCKS-MAIN-ON-KEYSTORE` — how many times we reach into
 * `AndroidKeyStore`.
 *
 * Each seal/unseal reopened the store, and the reducer does them in batches
 * on the main thread (`refreshGroups` — 3 per group, `nameFor()` — up to two per
 * incoming message). The store itself is unavailable in plain JVM, so here we
 * check the cache seam: the loader must be called **once per alias**.
 */
class KeystoreMasterKeyCacheTest {

    private fun key(seed: Byte): SecretKey = SecretKeySpec(ByteArray(32) { seed }, "AES")

    /** Each test gets its own alias: the cache is process-global by construction. */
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
        // Key isolation by domain (app-lock / sealed prefs / device DEK) is
        // a deliberate policy; the cache has no right to break it.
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
        // The reducer and composition read sealed data from different threads.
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
