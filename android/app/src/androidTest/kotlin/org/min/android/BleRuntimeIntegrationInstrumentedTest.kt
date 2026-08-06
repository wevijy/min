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
import org.min.android.service.BleRadioManager
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeApi

/**
 * Шаг 6 S6a-runtime — on-device honest-boundary smoke.
 *
 * Доказывает то, что **ни S6a (pure-Rust in-process), ни
 * `compileDebugKotlin` НЕ покрывают**: регенерённый `min_ffi.kt` +
 * боевой `libmin_ffi.so` реально грузятся на Android, новый BLE-FFI
 * (`blePowerMode`/`startBle`/`stop`) JNI-вызываем через настоящий
 * uniffi-мост (ловит ABI-mismatch / `UnsatisfiedLinkError` —
 * compile это не ловит), `startBle` реально поднимает транспорт в
 * runtime, а [BleRadioManager] инстанцируется и его no-radio
 * graceful-degradation НЕ крашит на устройстве без BLE-силикона.
 *
 * **Граница (честно):** эмулятор не имеет BLE-радио → реальные
 * scan/advertise/GATT/MTU/battery = **S6b** (≥2 физ-устройства,
 * паттерн SEC-1 Tier-2/NOTIFY N1). Этот тест НЕ заявляет радио —
 * он заявляет, что вся не-радио runtime-интеграция исполняется.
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

        // (1) Новый sync BLE-FFI вызываем через настоящий JNI/uniffi-мост
        //     (default = "balanced"; ABI-mismatch здесь бы упал).
        assertEquals("balanced", api.blePowerMode())

        // (2) Реальная identity + startBle реально поднимает BLE-транспорт
        //     в runtime (node_loop поверх MultiTransport[Iface::Ble] +
        //     FFI port-wiring) — возвращает ble://<hex> (наш id-hash,
        //     ширина из AddressWidth; WIDTH-DRIFT S1 — литерал 32/16 здесь
        //     зеркалил ровно ту посылку, из-за которой парс в MinService
        //     всегда давал null).
        api.identityCreate("alice", false, false)
        val url = api.startBle("alice", "delivery")
        assertTrue("startBle → ble://<hex${AddressWidth.HEX_CHARS}>, got: $url",
            url.startsWith("ble://") &&
                url.removePrefix("ble://").length == AddressWidth.HEX_CHARS)
        val ownId = ByteArray(AddressWidth.BYTES) {
            url.removePrefix("ble://").substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }

        // (3) BleRadioManager инстанцируется и .start() отрабатывает
        //     no-radio graceful path БЕЗ краша на BLE-less эмуляторе
        //     (adapter null/disabled или нет прав → Timber.w + return;
        //     никаких scan/advertise — это S6b).
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val radio = BleRadioManager(ctx, api, scope, api.blePowerMode())
        radio.start(ownId)   // не должно бросить на устройстве без BLE
        radio.stop()         // идемпотентный teardown без краша
        scope.cancel()

        // (4) Чистый stop FFI-узла (канал событий закрывается штатно).
        api.stop()
    }

    /**
     * Шаг 6 S7 — комбинированный `start_ble_auto` JNI-вызываем на
     * устройстве через настоящий uniffi-мост.
     *
     * **Что доказывает:** регенерённый binding + `.so` содержат новый
     * `startBleAuto`-символ, он реально достижим из Kotlin и доходит
     * до своей логики (Wi-Fi link-local discovery), возвращая
     * структурный `FfiException`, а НЕ `UnsatisfiedLinkError`/краш.
     *
     * **Граница (честно):** Wi-Fi-half (`find_link_local`) на эмуляторе
     * фейлится — нет multicast-capable link-local iface; это
     * **pre-existing `start_auto` honest-boundary** (его doc-comment:
     * «live e2e ... в CI не покрывается»), НЕ дефект S7. Реальный
     * комбинированный BLE+Wi-Fi runtime = S6b (железо); движок
     * `MultiTransport[Ble,Auto]`+node_loop доказан S6a `ble_relay_e2e`.
     */
    // Block-body + runBlocking как statement (НЕ expression-body):
    // expression-body с не-Unit последним выражением манглит имя
    // (`-dXXX`) и метод перестаёт быть `void` → JUnit InvalidTestClass.
    @Test
    fun start_ble_auto_ffi_symbol_jni_callable_on_device() {
        runBlocking {
            val dek = ByteArray(32) { (it * 3 + 2).toByte() }
            val api = NodeApi(dir.absolutePath, dek)
            api.identityCreate("bob", false, false)

            var threw = false
            try {
                // Эмулятор без usable link-local iface ⇒ Wi-Fi-half
                // фейлится структурным FfiException (не крашем). Главное —
                // символ JNI-достижим и логика исполняется.
                api.startBleAuto("bob", "nonexistent-iface-zzz", "delivery")
            } catch (e: FfiException) {
                threw = true
            }
            assertTrue(
                "startBleAuto должен быть JNI-вызываем и вернуть FfiException " +
                    "(Wi-Fi-half на эмуляторе — pre-existing start_auto-граница)",
                threw,
            )
            runCatching { api.stop() }
        }
    }
}
