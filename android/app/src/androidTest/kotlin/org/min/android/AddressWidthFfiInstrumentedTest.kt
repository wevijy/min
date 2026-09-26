// SPDX-License-Identifier: Apache-2.0
package org.min.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.min_ffi.addressLen

/**
 * WIDTH-DRIFT S2 — сверка ширины адреса с **живым** `libmin_ffi.so`.
 *
 * Что доказывает сверх JVM-теста `AddressWidthTest`: тот сравнивает
 * [AddressWidth] с числом, вытащенным из Rust-**исходника** на этапе Gradle-
 * конфигурации, а этот — с числом, которое отдаёт реально загруженная
 * нативная библиотека. Разойтись они могут ровно в том случае, ради которого
 * тест и написан: APK собран поверх устаревшего `.so` (в проекте уже был
 * прецедент stale sideload'а — `versionCode` статичен и подмену не выдаёт).
 *
 * **Граница (честно):** on-device, в JVM-гейт не входит — гоняется
 * `./gradlew connectedDebugAndroidTest` на эмуляторе/устройстве.
 */
@RunWith(AndroidJUnit4::class)
class AddressWidthFfiInstrumentedTest {

    @Test
    fun ffi_address_len_matches_kotlin_constant() {
        assertEquals(
            "ширина адреса из загруженного libmin_ffi.so разошлась с " +
                "AddressWidth — вероятен stale .so в APK",
            AddressWidth.BYTES,
            addressLen().toInt(),
        )
    }
}
