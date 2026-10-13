// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.identity.AddressWidth
import org.min.android.service.BleRadioManager
import uniffi.min_ffi.NodeApi

/**
 * Step 6 S6a-runtime — on-device honest-boundary smoke.
 *
 * It proves what **neither S6a (pure-Rust in-process) nor
 * `compileDebugKotlin` covers**: the regenerated `min_ffi.kt` +
 * the real `libmin_ffi.so` actually load on Android, the new BLE-FFI
 * (`blePowerMode`/`startBle`/`stop`) is JNI-callable through the real
 * uniffi bridge (it catches an ABI mismatch / `UnsatisfiedLinkError` —
 * compile does not), `startBle` really brings up the transport at
 * runtime, and [BleRadioManager] is instantiated and its no-radio
 * graceful degradation does NOT crash on a device without BLE silicon.
 *
 * **Boundary (honest):** the emulator has no BLE radio → real
 * scan/advertise/GATT/MTU/battery = **S6b** (≥2 physical devices,
 * the SEC-1 Tier-2/NOTIFY N1 pattern). This test does NOT claim a radio —
 * it claims that all the non-radio runtime integration executes.
 */
@RunWith(AndroidJUnit4::class)
class BleRuntimeIntegrationInstrumentedTest {

    private val ctx: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    private lateinit var dir: File

    @Before
    fun setup() {
        dir = File(ctx.filesDir, "s6a_ble_rt_itest").apply {
            deleteRecursively()
            mkdirs()
        }
    }

    @After
    fun teardown() {
        dir.deleteRecursively()
    }

    @Test
    fun ble_ffi_surface_loads_and_radio_degrades_gracefully_on_device() = runBlocking {
        val dek = ByteArray(32) { (it * 5 + 1).toByte() }
        val api = NodeApi(dir.absolutePath, dek)

        // (1) The new sync BLE-FFI is called through the real JNI/uniffi bridge
        //     (default = "balanced"; an ABI mismatch would fail here).
        assertEquals("balanced", api.blePowerMode())

        // (2) A real identity + startBle really bring up the BLE transport
        //     at runtime (node_loop over MultiTransport[Iface::Ble] +
        //     FFI port wiring) — it returns ble://<hex> (our id-hash,
        //     width from AddressWidth; WIDTH-DRIFT S1 — the literal 32/16 here mirrored
        //     exactly the assumption that made the parse in MinService
        //     always return null).
        api.identityCreate("alice", false, false)
        val url = api.startBle("alice", "delivery")
        assertTrue("startBle → ble://<hex${AddressWidth.HEX_CHARS}>, got: $url",
            url.startsWith("ble://") &&
                url.removePrefix("ble://").length == AddressWidth.HEX_CHARS)

        // (3) BleRadioManager is instantiated and .start() goes through the
        //     no-radio graceful path WITHOUT crashing on a BLE-less emulator
        //     (adapter null/disabled or no permissions → Timber.w + return;
        //     no scan/advertise at all — that is S6b).
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val radio = BleRadioManager(ctx, api, scope, api.blePowerMode())
        radio.start()   // must not throw on a device without BLE
        radio.stop()         // idempotent teardown without a crash
        scope.cancel()

        // (4) Clean stop of the FFI node (the event channel closes normally).
        api.stop()
    }
}
