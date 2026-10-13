// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.min_ffi.addressLen

/**
 * WIDTH-DRIFT S2 — cross-check of the address width against the **live** `libmin_ffi.so`.
 *
 * What it proves beyond the JVM test `AddressWidthTest`: that one compares
 * [AddressWidth] with a number extracted from the Rust **source** at the Gradle
 * configuration stage, while this one compares it with the number that the actually loaded
 * native library reports. They can diverge exactly in the case the test was written for:
 * the APK was built on top of a stale `.so` (the project already had a stale-sideload
 * precedent: `versionCode` is static and does not reveal the swap).
 *
 * **Boundary (honestly):** on-device, not part of the JVM gate; it runs with
 * `./gradlew connectedDebugAndroidTest` on an emulator or device.
 */
@RunWith(AndroidJUnit4::class)
class AddressWidthFfiInstrumentedTest {

    @Test
    fun ffi_address_len_matches_kotlin_constant() {
        assertEquals(
            "address width from the loaded libmin_ffi.so diverged from " +
                "AddressWidth — a stale .so in the APK is likely",
            AddressWidth.BYTES,
            addressLen().toInt(),
        )
    }
}
